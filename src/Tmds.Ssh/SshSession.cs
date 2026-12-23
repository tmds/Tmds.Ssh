// This file is part of Tmds.Ssh which is released under MIT.
// See file LICENSE for full license details.

using System.Buffers;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;

namespace Tmds.Ssh;

sealed partial class SshSession
{
    private readonly SshClient _client;
    private readonly string? _destination;
    private readonly SshConfigSettings? _sshConfigOptions;
    private readonly Lock _gate = new();
    private readonly CancellationTokenSource _abortCts;   // Used to stop all operations
    private readonly CancellationTokenSource _closedCts;  // Used to inform the user when the connection is closed.
    private SshClientSettings? _settings;
    private bool _disposed;
    private Channel<Packet>? _sendQueue;              // Multiple senders push into the queue
    private Task? _runningConnectionTask;                  // Task that encompasses all operations
    private Exception? _abortReason;                       // Reason why the client stopped
    private readonly Dictionary<uint, SshChannel> _channels = new Dictionary<uint, SshChannel>();
    private readonly SequencePool _sequencePool = new SequencePool();
    private SemaphoreSlim? _keyReExchangeSemaphore;
    private const int BitsPerAllocatedItem = sizeof(int) * 8;
    private readonly List<int> _allocatedChannels = new List<int>();
    private readonly Queue<(TaskCompletionSource<GlobalRequestReply>? Tcs, bool ReturnPayload)> _pendingGlobalRequestReplies = new();
    private readonly SshLoggers _loggers;
    private int _keepAliveMax;
    private int _keepAliveCount;
    private Dictionary<ListenAddress, RemoteListenerInfo>? _remoteListeners;
    private string? _forwardAgentAddress;  // Address of the agent to forward, or 'null' when no agent address could be determined.
    private bool _forwardAgentChannels;
    private X11Forwarding? _x11Forwarding;
    private static readonly ExecuteOptions SftpExecuteOptions = new() { ForwardAgent = ForwardMode.Off, ForwardX11 = ForwardMode.Off };

    record struct ListenAddress(Name ForwardType, string Address, ushort Port)
    { }

    record struct RemoteListenerInfo(ChannelWriter<RemoteConnection> Writer, int? WindowSize)
    { }

    internal struct GlobalRequestReply
    {
        public required MessageId Id { get; init; }
        public required byte[] Payload { get; init; }
    }

    private ILogger<SshClient> Logger => _loggers.SshClientLogger;

    public SshConnectionInfo ConnectionInfo { get; }

    internal SshSession(
        SshClientSettings? settings,
        string? destination,
        SshConfigSettings? configSettings, SshClient client, SshLoggers loggers, bool isNonInteractive = false)
    {
        _abortCts = new CancellationTokenSource();
        _closedCts = new CancellationTokenSource();

        _settings = settings;
        _destination = destination;
        _sshConfigOptions = configSettings;

        ConnectionInfo = new SshConnectionInfo();
        ConnectionInfo.IsNonInteractive = isNonInteractive;

        _client = client;
        _loggers = loggers;
    }

    public CancellationToken ConnectionAborting
    {
        get
        {
            ThrowIfDisposed();
            ThrowIfNeverConnected();

            return _abortCts.Token;
        }
    }

    public CancellationToken ConnectionClosed
    {
        get
        {
            ThrowIfDisposed();
            ThrowIfNeverConnected();

            return _closedCts.Token;
        }
    }

    public async Task ConnectAsync(ConnectCallback? connect, ConnectContext? context, TimeSpan connectTimeout, CancellationToken ct = default)
    {
        Task task;
        // ConnectAsync can be cancelled by calling Dispose.
        lock (_gate)
        {
            ThrowIfDisposed();

            // SshSession allows a single ConnectAsync operation.
            if (_runningConnectionTask != null)
            {
                ThrowHelper.ThrowInvalidOperation("Connect may be called once.");
            }

            // ConnectAsync waits for this Task.
            var connectionCompletedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            task = connectionCompletedTcs.Task;

            _runningConnectionTask = RunConnectionAsync(connect, context, connectTimeout, ct, connectionCompletedTcs);
        }

        await task;
    }

    private async Task<SshConnection> EstablishConnectionAsync(ConnectCallback? connect, ConnectContext? ctx, ConnectCancellation connectCancellation, CancellationToken ct)
    {
        Debug.Assert(_settings is not null);

        if (ctx is null)
        {
            ctx = new SshConnectContext(_settings, ConnectionInfo, _loggers);
        }

        ctx.ConnectCancellation = connectCancellation;

        Stream stream = await Connect.ConnectAsync(connect, _settings.Proxy, ctx, ct).ConfigureAwait(false);

        return new StreamSshConnection(Logger, _sequencePool, stream);
    }

    private async Task RunConnectionAsync(ConnectCallback? connect, ConnectContext? connectContext, TimeSpan connectTimeout, CancellationToken connectCt, TaskCompletionSource<bool> connectTcs)
    {
        SshConnection? connection = null;
        ConnectCancellation? connectCancellation = null;

        try
        {
            string host;
            int? port;
            string? userName;
            if (_settings is not null)
            {
                userName = _settings.UserName;
                host = _settings.HostName;
                port = _settings.Port;
            }
            else
            {
                Debug.Assert(_destination is not null);
                Debug.Assert(_sshConfigOptions is not null);
                (userName, host, port) = SshClientSettings.ParseDestination(_destination);

                if (string.IsNullOrEmpty(host) && _sshConfigOptions.OptionsOrDefault?.TryGetValue(SshConfigOption.Hostname, out SshConfigOptionValue value) == true)
                {
                    host = value.FirstValue ?? "";
                }
            }
            ConnectionInfo.HostName = host;
            ConnectionInfo.Port = port ?? 22;
            ConnectionInfo.UserName = userName ?? "";

            // Cancel when:
            // * Dispose is called (_abortCts)
            // * CancellationToken parameter from ConnectAsync (connectCt)
            // * Timeout from connectTimeout, SshClientSettions.ConnectTimeout.
            connectCancellation = new ConnectCancellation(connectTimeout, connectCt, _abortCts.Token, outer: connectContext?.ConnectCancellation);

            bool isProxy = connectContext is not null;
            Debug.Assert(!isProxy || connectContext is ProxyConnectContext);

            if (_settings is null)
            {
                Debug.Assert(_destination is not null);
                Debug.Assert(_sshConfigOptions is not null);
                try
                {
                    _settings = await SshClientSettings.LoadFromConfigAsync(userName, host, port, _sshConfigOptions, connectCancellation.Token).ConfigureAwait(false);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    throw new SshConnectFailedException(ConnectFailedReason.Unexpected, $"Cannot load the ssh configuration: {e.Message}", ConnectionInfo, e);
                }
                try
                {
                    _sshConfigOptions.PostConfigure?.Invoke(new SshConfigSettings.PostConfigureContext(isProxy, _settings));
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    throw SshConnectFailedException.FromUserCallback("PostConfigure callback", e, ConnectionInfo);
                }
            }

            // Normalize the hostname to lowercase.
            ConnectionInfo.HostName = _settings.HostName.ToLowerInvariant();
            ConnectionInfo.Port = _settings.Port;
            ConnectionInfo.UserName = _settings.UserName;
            ConnectionInfo.IsNonInteractive = ConnectionInfo.IsNonInteractive
                || _settings.NonInteractive
                || (_settings.SetNonInteractiveWhenConsoleIsRedirected && (Console.IsInputRedirected || Console.IsOutputRedirected));
            ConnectionInfo.IsProxy = isProxy;

            _forwardAgentAddress = string.IsNullOrEmpty(_settings.ForwardAgentAddress)
                ? SshAgent.DefaultAddress
                : _settings.ForwardAgentAddress;

            // Update the timeout to _settings.ConnectTimeout taking into account the elapsed time.
            TimeSpan settingsConnectTimeout = _settings.ConnectTimeout;
            if (settingsConnectTimeout != connectTimeout)
            {
                connectCancellation.UpdateTimeout(settingsConnectTimeout);
            }

            // Connect to the remote host
            connection = await EstablishConnectionAsync(connect, connectContext, connectCancellation, connectCancellation.Token).ConfigureAwait(false);

            // Setup ssh connection
            await ProtocolVersionExchangeAsync(connection, connectCancellation.Token).ConfigureAwait(false);

            KeyExchangeContext context = CreateKeyExchangeContext(connection, isInitialKex: true, connectCancellation: connectCancellation);

            using Packet localExchangeInitMsg = CreateKeyExchangeInitMessage(context);
            await connection.SendPacketAsync(localExchangeInitMsg.Clone(), connectCancellation.Token).ConfigureAwait(false);
            {
                using Packet remoteExchangeInitMsg = await connection.ReceivePacketAsync(connectCancellation.Token).ConfigureAwait(false);
                ThrowHelper.ThrowIfConnectionClosedOrDisconnected(remoteExchangeInitMsg);
                await PerformKeyExchangeAsync(context, remoteExchangeInitMsg, localExchangeInitMsg, connectCancellation.Token).ConfigureAwait(false);
            }

            await AuthenticateAsync(connection, connectCancellation).ConfigureAwait(false);

            connection.EnableCompression(authenticated: true);

            // Allow sending.
            var sendQueue = Channel.CreateUnbounded<Packet>(new UnboundedChannelOptions
            {
                SingleWriter = false, // Enable different channels to write concurrently.
                SingleReader = true,  // Only reader is the send loop.
                AllowSynchronousContinuations = true // Allow direct sending when send is queued.
            });
            // Ensure we don't miss the abort.
            Volatile.Write(ref _sendQueue, sendQueue);
            if (Volatile.Read(ref _abortReason) is not null)
            {
                sendQueue.Writer.TryComplete(_abortReason);
            }
            // ConnectAsync completed successfully.
            connectTcs.SetResult(true);
        }
        catch (Exception e)
        {
            // The connection is only set when the network connection was established;
            // this distinguishes a failure to connect from a connection that was lost
            // while establishing the SSH connection.
            bool connectionEstablished = connection is not null;
            connection?.Dispose();

            // In case the operation was canceled, change the exception based on the
            // token that triggered the cancellation.
            // We want to throw SshConnectFailedException, except when the user CancellationToken was cancelled.
            if (e is OperationCanceledException)
            {
                if (connectCt.IsCancellationRequested)
                {
                    // Throw OperationCancelledException.
                    Logger.CouldNotConnect(ConnectionInfo.HostName, ConnectionInfo.Port, e);

                    connectTcs.SetCanceled();
                    return;
                }
                else if (_abortCts.IsCancellationRequested)
                {
                    // The abort reason carries the cause; the OperationCanceledException only says 'The operation was canceled'.
                    // In production, the only abort source during connect is disposing the SshClient.
                    string description = _abortReason is ObjectDisposedException
                        ? "The connect operation was aborted because the SshClient was disposed."
                        : $"The connect operation was aborted: {_abortReason!.Message}";
                    e = new SshConnectFailedException(ConnectFailedReason.ConnectionAborted, description, ConnectionInfo, _abortReason!);
                }
                else if (connectCancellation is not null && connectCancellation.Token.IsCancellationRequested)
                {
                    TimeSpan timeout = _settings?.ConnectTimeout ?? connectTimeout;
                    e = new SshConnectFailedException(ConnectFailedReason.Timeout, $"The connect operation timed out after {timeout}.", ConnectionInfo, new TimeoutException());
                }
                else
                {
                    e = new SshConnectFailedException(ConnectFailedReason.Unexpected, $"An unexpected error occurred: {e.Message}", ConnectionInfo, e);
                }
            }
            else if (e is SshConnectFailedException)
            { }
            else if (e is SocketException or IOException or ConnectionClosedException)
            {
                string description = connectionEstablished
                    ? $"The connection to '{ConnectionInfo.HostName}:{ConnectionInfo.Port}' was lost: {e.Message}"
                    : $"The connection to '{ConnectionInfo.HostName}:{ConnectionInfo.Port}' could not be established: {e.Message}";
                e = new SshConnectFailedException(ConnectFailedReason.NetworkFailed, description, ConnectionInfo, e);
            }
            else if (e is ProtocolException or InvalidDataException)
            {
                e = new SshConnectFailedException(ConnectFailedReason.ProtocolError, e.Message, ConnectionInfo, e);
            }
            else
            {
                e = new SshConnectFailedException(ConnectFailedReason.Unexpected, $"An unexpected error occurred: {e.Message}", ConnectionInfo, e);
            }

            // ConnectAsync failed.
            Logger.CouldNotConnect(ConnectionInfo.HostName, ConnectionInfo.Port, e);

            Abort(e, isConnecting: true);

            _ = _closedCts.CancelAsync();

            connectTcs.SetException(e);
            return;
        }
        finally
        {
            connectCancellation?.Dispose();
        }

        try
        {
            await HandleConnectionAsync(connection, ConnectionInfo).ConfigureAwait(false);
        }
        finally
        {
            _ = _closedCts.CancelAsync();
        }
    }

    private async Task HandleConnectionAsync(SshConnection connection, SshConnectionInfo ConnectionInfo)
    {
        Task sendTask = SendLoopAsync(connection);
        Task receiveTask = ReceiveLoopAsync(connection, ConnectionInfo);
        await Task.WhenAll(sendTask, receiveTask).ConfigureAwait(false);
        connection.Dispose();

        // The lock guards adding new channels
        // and channels can't be once the connection aborted.
        lock (_gate)
        {
            Debug.Assert(_abortReason is not null);
        }
        foreach (var channel in _channels)
        {
            channel.Value.OnConnectionClosed();
        }
    }

    private SshChannel CreateChannel(Type channelType, int? windowSize, Action<SshChannel>? onAbort = null, uint remoteChannel = 0, int sendMaxPacket = 0, uint sendWindow = 0)
    {
        lock (_gate)
        {
            ThrowIfNotConnected();

            int ws = windowSize ?? _settings!.DefaultWindowSize;

            uint channelNumber = AllocateChannel();
            var channelContext = new SshChannel(this, _sequencePool, channelNumber, channelType, ws, onAbort, remoteChannel, sendMaxPacket, sendWindow);
            _channels[channelNumber] = channelContext;

            return channelContext;
        }
    }

    private Task<GlobalRequestReply> SendGlobalRequestAsync(Packet packet, bool wantReply, bool ignoreReply = false, bool wantPayload = false, bool runSync = false)
    {
        if (!wantReply)
        {
            TrySendPacket(packet);
            return Task.FromResult(default(GlobalRequestReply));
        }

        TaskCompletionSource<GlobalRequestReply>? tcs = ignoreReply ? null : new(!runSync ? TaskCreationOptions.RunContinuationsAsynchronously : TaskCreationOptions.None);
        lock (_pendingGlobalRequestReplies)
        {
            _pendingGlobalRequestReplies.Enqueue((tcs, wantPayload));
            bool packetQueued = TrySendPacketCore(packet);
            if (tcs is null)
            {
                return Task.FromResult(default(GlobalRequestReply));
            }
            if (!packetQueued)
            {
                // We don't remove this because a queue is a FIFO.
                tcs.SetException(CreateCloseException());
            }
        }

        return tcs.Task;
    }

    internal void TrySendPacket(Packet packet)
        => TrySendPacketCore(packet);

    internal bool TrySendPacketCore(Packet packet)
    {
        Channel<Packet>? sendQueue = _sendQueue;

        if (sendQueue == null)
        {
            // Trying to send before ConnectAsync completed.
            ThrowNeverConnected();
        }

        if (!sendQueue!.Writer.TryWrite(packet))
        {
            packet.Dispose();
            return false;
        }

        return true;
    }

    private async Task SendLoopAsync(SshConnection connection)
    {
        try
        {
            CancellationToken abortToken = _abortCts.Token;
            while (true)
            {
                // Don't pass abortToken so the Channel can pool the AsyncOperation.
                // On Abort, the queue gets completed.
                using var pkt = await _sendQueue!.Reader.ReadAsync().ConfigureAwait(false);

                bool isKexInit = pkt.MessageId == MessageId.SSH_MSG_KEXINIT;

                // If we weren't canceled by send.CancellationToken, do the send.
                // We use abortToken instead of send.CancellationToken because
                // we can't allow partial sends unless we're aborting the connection.
                await connection.SendPacketAsync(pkt.Move(), abortToken).ConfigureAwait(false);

                if (isKexInit)
                {
                    SemaphoreSlim? kexInitSent = _keyReExchangeSemaphore;
                    Debug.Assert(kexInitSent is not null);
                    // Assign _keyReExchangeSemaphore before releasing kexInitSent.
                    var keyExchangeComplete = _keyReExchangeSemaphore = new SemaphoreSlim(0, 1);
                    // Signal to the receive loop the packet is sent.
                    kexInitSent.Release();
                    // Wait for the receive loop to complete the key exchange.
                    await keyExchangeComplete.WaitAsync(abortToken).ConfigureAwait(false);
                    await Task.Yield(); // Move of the receive loop.
                }
            }
        }
        catch (Exception e) // Happens on Abort.
        {
            Abort(e); // In case the Exception was not caused by Abort.
        }
        finally
        {
            // Empty _sendQueue and prevent new sends.
            _sendQueue!.Writer.TryComplete();

            while (_sendQueue.Reader.TryRead(out Packet packet))
            {
                packet.Dispose();
            }

            // Do this after we've completed the sendQueue writer
            // so SendGlobalRequestAsync can act upon not being able to send when enqueueing.
            lock (_pendingGlobalRequestReplies)
            {
                while (_pendingGlobalRequestReplies.TryDequeue(out var item))
                {
                    // Use Try as we're competing with the read loop and SendGlobalRequestAsync (for failed sends).
                    item.Tcs?.TrySetException(CreateCloseException());
                }
            }
        }
    }

    private async Task ReceiveLoopAsync(SshConnection connection, SshConnectionInfo ConnectionInfo)
    {
        Debug.Assert(_settings is not null);

        try
        {
            EnableKeepAlive(connection, _settings.KeepAliveCountMax, _settings.KeepAliveInterval);

            CancellationToken abortToken = _abortCts.Token;
            while (true)
            {
                using var packet = await connection.ReceivePacketAsync(abortToken, maxLength: Constants.MaxPacketLength).ConfigureAwait(false);
                if (packet.IsEmpty)
                {
                    Abort(SentinelExceptions.ClosedByPeer);
                    break;
                }

                MessageId msgId = packet.MessageId!.Value;

                if (msgId == MessageId.SSH_MSG_KEXINIT)
                {
                    // Key Re-Exchange: https://tools.ietf.org/html/rfc4253#section-9.
                    // The peer requested a key exchange. We queue a SSH_MSG_KEXINIT and when the send loop detects it
                    // it will stop sending other packets until we release the key exchange semaphore to signal the key exchange is completed.
                    KeyExchangeContext context = CreateKeyExchangeContext(connection, isInitialKex: false, connectCancellation: null);
                    using Packet clientKexInitMsg = CreateKeyExchangeInitMessage(context);

                    // Assign _keyReExchangeSemaphore before sending packet through the send queue.
                    var kexInitSent = _keyReExchangeSemaphore = new SemaphoreSlim(0, 1);
                    // Wait for the send loop to send the packet.
                    TrySendPacket(clientKexInitMsg.Clone());
                    await kexInitSent.WaitAsync(abortToken).ConfigureAwait(false);

                    // Send loop has re-assigned _keyReExchangeSemaphore for us to signal kex completion.
                    var kexComplete = _keyReExchangeSemaphore;
                    _keyReExchangeSemaphore = null;
                    // The send loop waits for us to signal kex completion.
                    try
                    {
                        await PerformKeyExchangeAsync(context, serverKexInitMsg: packet, clientKexInitMsg, abortToken).ConfigureAwait(false);
                    }
                    finally
                    {
                        kexComplete.Release();
                    }
                }
                else
                {
                    HandleNonKexPacket(msgId, packet.Move());
                }
            }
        }
        catch (Exception ex)
        {
            Abort(ex);
        }
    }

    private void EnableKeepAlive(SshConnection connection, int serverAliveCountMax, TimeSpan serverAliveInterval)
    {
        int period = (int)serverAliveInterval.TotalMilliseconds;
        if (serverAliveCountMax > 0 && period > 0)
        {
            _keepAliveMax = serverAliveCountMax;
            connection.EnableKeepAlive(period, OnKeepAlive);
        }
    }

    private void OnKeepAlive()
    {
        if (_keepAliveCount++ > _keepAliveMax)
        {
            Abort(SentinelExceptions.ClosedByKeepAliveTimeout);
        }
        else
        {
            Task sendTask = SendGlobalRequestAsync(_sequencePool.CreateKeepAliveMessage(), wantReply: true, ignoreReply: true);
            Debug.Assert(sendTask.IsCompletedSuccessfully);
            sendTask.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing).GetAwaiter().GetResult();
        }
    }

    internal void HandleNonKexPacket(MessageId msgId, Packet _p)
    {
        using Packet packet = _p; // Ensure dispose

        // Connection Protocol: https://tools.ietf.org/html/rfc4254.
        switch (msgId)
        {
            case MessageId.SSH_MSG_CHANNEL_OPEN_CONFIRMATION:
            case MessageId.SSH_MSG_CHANNEL_OPEN_FAILURE:
            case MessageId.SSH_MSG_CHANNEL_WINDOW_ADJUST:
            case MessageId.SSH_MSG_CHANNEL_DATA:
            case MessageId.SSH_MSG_CHANNEL_EXTENDED_DATA:
            case MessageId.SSH_MSG_CHANNEL_EOF:
            case MessageId.SSH_MSG_CHANNEL_CLOSE:
            case MessageId.SSH_MSG_CHANNEL_REQUEST:
            case MessageId.SSH_MSG_CHANNEL_SUCCESS:
            case MessageId.SSH_MSG_CHANNEL_FAILURE:
                uint channelNumber = GetChannelNumber(packet);
                SshChannel channel;
                lock (_gate)
                {
                    channel = _channels[channelNumber];
                }
                channel.QueueReceivedPacket(packet.Move());
                if (msgId is MessageId.SSH_MSG_CHANNEL_CLOSE or
                                MessageId.SSH_MSG_CHANNEL_OPEN_FAILURE)
                {
                    lock (_gate)
                    {
                        FreeChannel(channelNumber);
                        _channels.Remove(channelNumber);
                    }
                }
                break;
            case MessageId.SSH_MSG_GLOBAL_REQUEST:
                TrySendPacket(_sequencePool.CreateRequestFailureMessage());
                break;
            case MessageId.SSH_MSG_DEBUG:
            case MessageId.SSH_MSG_IGNORE:
                break;
            case MessageId.SSH_MSG_DISCONNECT:
                HandleDisconnectMessage(packet);
                break;
            case MessageId.SSH_MSG_REQUEST_SUCCESS:
            case MessageId.SSH_MSG_REQUEST_FAILURE:
                HandleGlobalRequestReply(packet);
                break;
            case MessageId.SSH_MSG_CHANNEL_OPEN:
                HandleChannelOpen(packet);
                break;
            default:
                ThrowHelper.ThrowProtocolUnexpectedMessageId(msgId);
                break;
        }

        static uint GetChannelNumber(ReadOnlyPacket packet)
        {
            var reader = packet.GetReader();
            reader.ReadMessageId();
            return reader.ReadUInt32();
        }
    }

    private void HandleGlobalRequestReply(ReadOnlyPacket packet)
    {
        _keepAliveCount = 0;

        (TaskCompletionSource<GlobalRequestReply>? Tcs, bool ReturnPayload) item;
        lock (_pendingGlobalRequestReplies)
        {
            _pendingGlobalRequestReplies.TryDequeue(out item);
        }
        item.Tcs?.SetResult(new GlobalRequestReply { Id = packet.MessageId!.Value, Payload = item.ReturnPayload ? packet.Payload.ToArray() : Array.Empty<byte>() });
    }

    private void HandleChannelOpen(ReadOnlyPacket packet)
    {
        /*
            byte      SSH_MSG_CHANNEL_OPEN
            string    channel type in US-ASCII only
            uint32    sender channel
            uint32    initial window size
            uint32    maximum packet size
            ....      channel type specific data follows
         */
        var reader = packet.GetReader();
        reader.ReadMessageId(MessageId.SSH_MSG_CHANNEL_OPEN);
        Name channelType = reader.ReadName();
        uint remoteChannel = reader.ReadUInt32();
        uint initialWindowSize = reader.ReadUInt32();
        int maxPacketSize = SshChannel.ValidateMaxPacketSize(reader.ReadUInt32());

        ListenAddress listenAddress = default;

        if (channelType == AlgorithmNames.ForwardTcpIp)
        {
            /*
                string    address that was connected
                uint32    port that was connected
                string    originator IP address
                uint32    originator port
            */
            string address = reader.ReadUtf8String();
            uint port = reader.ReadUInt32();
            if (port <= ushort.MaxValue)
            {
                listenAddress = new ListenAddress(channelType, address, (ushort)port);
            }
        }
        else if (channelType == AlgorithmNames.ForwardStreamLocal)
        {
            /*
                string          socket path
                string          reserved for future use
            */
            string path = reader.ReadUtf8String();
            listenAddress = new ListenAddress(channelType, path, 0);
        }
        else if (channelType == AlgorithmNames.AuthAgent)
        {
            // The server opens these channels in response to 'auth-agent-req@openssh.com'.
            if (_forwardAgentChannels)
            {
                // Connecting to the agent is async, so don't handle the channel on the receive loop.
                // The channel gets confirmed when we're connected to the agent, and refused when we're not.
                _ = ForwardAgentChannelAsync(remoteChannel, maxPacketSize, initialWindowSize);

                return;
            }
        }
        else if (channelType == AlgorithmNames.X11)
        {
            /*
                string    originator address (e.g., "192.168.7.38")
                uint32    originator port
            */
            string originatorAddress = reader.ReadUtf8String();
            uint originatorPort = reader.ReadUInt32();

            // The peer can only open an X11 channel after we requested X11 forwarding,
            // which assigns the field, so no lock is needed to read it.
            X11Forwarding? x11Forwarding = _x11Forwarding;

            // Only accept X11 channels when we've requested X11 forwarding.
            if (x11Forwarding?.HasAuthBindings == true)
            {
                SshChannel channel = CreateChannel(typeof(SshDataStream), windowSize: null, onAbort: null, remoteChannel, maxPacketSize, initialWindowSize);
                channel.TrySendChannelOpenConfirmationMessage(remoteChannel);
                x11Forwarding.HandleConnection(new SshDataStream(channel), originatorAddress, originatorPort, _abortCts.Token);
                return;
            }
        }

        if (listenAddress != default)
        {
            RemoteListenerInfo listenerInfo = default;
            lock (_gate)
            {
                _remoteListeners?.TryGetValue(listenAddress, out listenerInfo);
            }

            if (listenerInfo.Writer is not null)
            {
                SshChannel channel = CreateChannel(typeof(SshDataStream), listenerInfo.WindowSize, onAbort: null, remoteChannel, maxPacketSize, initialWindowSize);
                channel.TrySendChannelOpenConfirmationMessage(remoteChannel);
                SshDataStream sshDataStream = new SshDataStream(channel);

                RemoteEndPoint? remoteEndPoint = null;
                if (channelType == AlgorithmNames.ForwardTcpIp)
                {
                    /*
                        string    originator IP address
                        uint32    originator port
                    */
                    string originatorIP = reader.ReadUtf8String();
                    uint originatorPort = reader.ReadUInt32();
                    IPAddress.TryParse(originatorIP, out  IPAddress? originatorIPAddress);
                    remoteEndPoint = new RemoteIPEndPoint(originatorIPAddress ?? IPAddress.Broadcast, originatorPort <= ushort.MaxValue ? (int)originatorPort : 0);
                }

                if (!listenerInfo.Writer.TryWrite(new RemoteConnection(sshDataStream, remoteEndPoint)))
                {
                    // Listener stopped, close the channel.
                    sshDataStream.Dispose();
                }
                return;
            }
        }

        TrySendPacket(_sequencePool.CreateChannelOpenFailureMessage(remoteChannel));
    }

    // Handles a channel the server opened for 'auth-agent@openssh.com' by forwarding it to the local SSH agent.
    private async Task ForwardAgentChannelAsync(uint remoteChannel, int sendMaxPacket, uint sendWindow)
    {
        Debug.Assert(_forwardAgentAddress is not null);
        CancellationToken ct = _abortCts.Token;

        SshAgent agent = new SshAgent(_sequencePool);
        try
        {
            await agent.ConnectAsync(_forwardAgentAddress, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            agent.Dispose();
            // We have no agent to forward to, refuse the channel.
            if (!ct.IsCancellationRequested)
            {
                Logger.CannotConnectToSshAgent(ex);
            }
            TrySendPacket(_sequencePool.CreateChannelOpenFailureMessage(remoteChannel));
            return;
        }

        try
        {
            using (agent)
            {
                // Binding tells the agent this connection is forwarded, which enables it to
                // apply the constraints of keys that are restricted to specific destinations.
                // When the agent doesn't accept it, we still forward, like the OpenSSH client does.
                if (!await agent.TryBindSessionAsync(ConnectionInfo, isForwarding: true, ct).ConfigureAwait(false))
                {
                    Logger.SshAgentSessionBindFailed();
                }

                Logger.AgentForwardConnection();

                SshChannel channel = CreateChannel(typeof(SshDataStream), windowSize: null, onAbort: null, remoteChannel, sendMaxPacket, sendWindow);
                channel.TrySendChannelOpenConfirmationMessage(remoteChannel);

                using SshDataStream stream = new SshDataStream(channel);

                await ForwardHelper.ForwardStreamsAsync(stream, agent.InnerStream).ConfigureAwait(false);

                Logger.AgentForwardConnectionClosed();
            }
        }
        catch (Exception ex)
        {
            if (!ct.IsCancellationRequested)
            {
                Logger.AgentForwardConnectionAborted(ex);
            }
        }
    }

    // Copies data between two streams until either side stops sending.
    private void HandleDisconnectMessage(ReadOnlyPacket packet)
        => ThrowHelper.ThrowDisconnect(packet);

    // This method will just cut the connection.
    public void Dispose()
    {
        Task? runningConnectionTask = null;
        lock (_gate)
        {
            _disposed = true;
            runningConnectionTask = _runningConnectionTask;
        }
        if (_abortReason == null)
        {
            Abort(SentinelExceptions.ClientDisposedException);
        }
        if (runningConnectionTask != null)
        {
            runningConnectionTask.GetAwaiter().GetResult();
        }
    }

    private void ThrowIfDisposed()
    {
        if (_disposed)
        {
            throw SshClient.NewObjectDisposedException();
        }
    }

    private void Abort(Exception reason, bool isConnecting = false)
    {
        if (reason == null)
        {
            ThrowHelper.ThrowArgumentNull(nameof(reason));
        }

        // Capture the first exception to call Abort.
        // Once we cancel the token, we'll get more Abort calls.
        if (Interlocked.CompareExchange(ref _abortReason, reason, null) == null)
        {
            if (!isConnecting)
            {
                if (reason is ObjectDisposedException)
                {
                    Logger.ClientClosedConnection();
                }
                else
                {
                    Logger.ConnectionAborted(reason);
                }

                // Notify the SshClient about the disconnect before making other changes
                // that will propagate to the user.
                // This ensures we'll create a new session when the user retries an operation (when AutoReconnect is set).
                _client.OnSessionDisconnect(this);
            }

            Volatile.Read(ref _sendQueue)?.Writer.TryComplete(reason);
            _abortCts.Cancel();

            lock (_gate)
            { }
        }
    }

    internal Packet RentPacket()
        => _sequencePool.RentPacket();

    private void ThrowNewConnectionClosedException()
    {
        throw CreateCloseException();
    }

    internal SshException CreateCloseException()
    {
        if (_abortReason == null)
        {
            ThrowHelper.ThrowInvalidOperation("Connection not closed");
        }
        if (_abortReason == SentinelExceptions.ClosedByPeer)
        {
            return new SshConnectionClosedException(SshConnectionClosedException.ConnectionClosedByPeer);
        }
        else if (_abortReason == SentinelExceptions.ClosedByKeepAliveTimeout)
        {
            return new SshConnectionClosedException(SshConnectionClosedException.ConnectionClosedByKeepAliveTimeout);
        }
        else if (_abortReason == SentinelExceptions.ClientDisposedException)
        {
            return new SshConnectionClosedException(SshConnectionClosedException.ConnectionClosedByDispose, _abortReason);
        }
        else if (_abortReason is DisconnectException or ConnectionClosedException)
        {
            return new SshConnectionClosedException(SshConnectionClosedException.ConnectionClosedByPeer, _abortReason);
        }
        else
        {
            return new SshConnectionClosedException(SshConnectionClosedException.ConnectionClosedByAbort, _abortReason);
        }
    }

    internal void ThrowIfNotConnected()
    {
        ThrowIfDisposed();

        if (_abortReason != null)
        {
            ThrowNewConnectionClosedException();
        }

        ThrowIfNeverConnected();
    }

    private void ThrowIfNeverConnected()
    {
        if (!HasConnected)
        {
            ThrowNeverConnected();
        }
    }

    [DoesNotReturn]
    private void ThrowNeverConnected()
    {
        ThrowHelper.ThrowInvalidOperation("Not connected.");
    }

    private uint AllocateChannel()
    {
        for (int i = 0; i < _allocatedChannels.Count; i++)
        {
            int v = _allocatedChannels[i];
            if (v != -1)
            {
                for (int j = 0; j < BitsPerAllocatedItem; j++)
                {
                    if ((v & 1) == 0)
                    {
                        int mask = 1 << j;
                        _allocatedChannels[i] = _allocatedChannels[i] | mask;
                        return unchecked((uint)(i * BitsPerAllocatedItem + j));
                    }
                    v >>= 1;
                }
            }
        }
        _allocatedChannels.Add(1);
        return unchecked((uint)((_allocatedChannels.Count - 1) * BitsPerAllocatedItem));
    }

    private void FreeChannel(uint nr)
    {
        int nri = unchecked((int)nr);
        int i = nri / BitsPerAllocatedItem;
        int mask = 1 << (nri % BitsPerAllocatedItem);
        _allocatedChannels[i] = _allocatedChannels[i] & ~mask;
    }

    public async Task<ISshChannel> OpenRemoteProcessChannelAsync(Type channelType, string command, ExecuteOptions? options, CancellationToken cancellationToken)
    {
        SshChannel channel = CreateChannel(channelType, options?.WindowSize);
        try
        {
            await OpenSessionAsync(channel, options, cancellationToken).ConfigureAwait(false);

            // Request command execution.
            {
                channel.TrySendExecCommandMessage(command);
                await channel.ReceiveChannelRequestSuccessAsync("Failed to execute command.", cancellationToken).ConfigureAwait(false);
            }

            return channel;
        }
        catch
        {
            channel.Dispose();
            throw;
        }
    }

    public async Task<ISshChannel> OpenRemoteShellChannelAsync(Type channelType, ExecuteOptions? options, CancellationToken cancellationToken)
    {
        SshChannel channel = CreateChannel(channelType, options?.WindowSize);
        try
        {
            await OpenSessionAsync(channel, options, cancellationToken).ConfigureAwait(false);

            // Request command execution.
            {
                channel.TrySendShellRequestMessage();
                await channel.ReceiveChannelRequestSuccessAsync("Failed to start shell.", cancellationToken).ConfigureAwait(false);
            }

            return channel;
        }
        catch
        {
            channel.Dispose();
            throw;
        }
    }

    public async Task OpenSessionAsync(SshChannel channel, ExecuteOptions? options, CancellationToken cancellationToken)
    {
        Debug.Assert(_settings is not null);

        // Open the session channel.
        {
            channel.TrySendChannelOpenSessionMessage();
            await channel.ReceiveChannelOpenConfirmationAsync(cancellationToken).ConfigureAwait(false);
        }

        ForwardMode forwardAgent = options?.ForwardAgent ?? _settings.ForwardAgent;
        if (forwardAgent != ForwardMode.Off)
        {
            await RequestAgentForwardingAsync(channel, isRequired: forwardAgent == ForwardMode.Require, cancellationToken).ConfigureAwait(false);
        }

        string? term = null;
        if (options?.AllocateTerminal == true)
        {
            term = options.TerminalType;
            channel.TrySendChannelPtyRequestMessage(term, options.TerminalSize, options.GetTerminalModeString());
            await channel.ReceiveChannelRequestSuccessAsync("Failed to allocate pseudoterminal.", cancellationToken).ConfigureAwait(false);
        }

        ForwardMode forwardX11 = options?.ForwardX11 ?? _settings.ForwardX11;
        if (forwardX11 != ForwardMode.Off)
        {
            await RequestX11ForwardingAsync(channel, isRequired: forwardX11 == ForwardMode.Require, cancellationToken).ConfigureAwait(false);
        }

        await SetEnvironmentVariablesAsync(_settings.EnvironmentVariablesOrDefault).ConfigureAwait(false);
        await SetEnvironmentVariablesAsync(options?.EnvironmentVariablesOrDefault).ConfigureAwait(false);

        ValueTask SetEnvironmentVariablesAsync(Dictionary<string, string>? environmentVariables)
        {
            if (environmentVariables is null)
            {
                return default;
            }

            foreach (var envvar in environmentVariables)
            {
                if (envvar.Value is null)
                {
                    continue;
                }

                // Don't set TERM to another value than TerminalType.
                if (term is not null && envvar.Key == "TERM" && envvar.Value != term)
                {
                    Logger.SkipEnvironmentVariable(envvar.Key);
                    continue;
                }

                // Like 'ssh' we don't wait for a reply. This could be made an option.
                // SSH servers are not likely to accept environment variables, so often the reply is "failure".
                channel.TrySendEnvMessage(envvar.Key, envvar.Value);
            }
            return default;
        }
    }

    public async Task<SshDataStream> OpenTcpConnectionChannelAsync(string host, int port, int? windowSize, CancellationToken cancellationToken)
    {
        SshChannel channel = CreateChannel(typeof(SshDataStream), windowSize);
        try
        {
            IPAddress originatorIP = IPAddress.Any;
            int originatorPort = 0;
            channel.TrySendChannelOpenDirectTcpIpMessage(host, (uint)port, originatorIP, (uint)originatorPort);
            await channel.ReceiveChannelOpenConfirmationAsync(cancellationToken).ConfigureAwait(false);

            return new SshDataStream(channel);
        }
        catch
        {
            channel.Dispose();
            throw;
        }
    }

    public async Task<SshDataStream> OpenUnixConnectionChannelAsync(string path, int? windowSize, CancellationToken cancellationToken)
    {
        SshChannel channel = CreateChannel(typeof(SshDataStream), windowSize);
        try
        {
            channel.TrySendChannelOpenDirectStreamLocalMessage(path);
            await channel.ReceiveChannelOpenConfirmationAsync(cancellationToken).ConfigureAwait(false);

            return new SshDataStream(channel);
        }
        catch
        {
            channel.Dispose();
            throw;
        }
    }

    public async Task<ISshChannel> OpenSftpClientChannelAsync(Action<SshChannel> onAbort, int? windowSize, CancellationToken cancellationToken)
        => await OpenSubsystemChannelAsync(typeof(SftpChannel), onAbort, "sftp", SftpExecuteOptions, windowSize, cancellationToken).ConfigureAwait(false);

    public async Task<ISshChannel> OpenRemoteSubsystemChannelAsync(Type channelType, string subsystem, ExecuteOptions? options, CancellationToken cancellationToken)
        => await OpenSubsystemChannelAsync(channelType, null, subsystem, options, windowSize: null, cancellationToken).ConfigureAwait(false);

    private async Task RequestX11ForwardingAsync(SshChannel channel, bool isRequired, CancellationToken cancellationToken)
    {
        Debug.Assert(_settings is not null);

        try
        {
            X11Forwarding x11Forwarding;
            lock (_gate)
            {
                x11Forwarding = _x11Forwarding ??= new X11Forwarding(_settings.X11Display, Logger);
            }

            X11Forwarding.AuthBinding authBinding = await x11Forwarding.GetOrCreateAuthBindingAsync(_settings.ForwardX11Trusted, _settings.XAuthorityFilePath, _settings.XAuthLocation, _settings.ForwardX11Timeout, cancellationToken).ConfigureAwait(false);

            channel.TrySendX11RequestMessage(X11Forwarding.AuthenticationProtocol, authBinding.FakeCookieHex, x11Forwarding.ScreenNumber);
            await channel.ReceiveChannelRequestSuccessAsync("Failed to request X11 forwarding.", cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Logger.X11ForwardSetupFailed(ex.Message);
            if (isRequired)
            {
                throw ex is SshChannelException ? ex : new SshChannelException("X11 forwarding setup failed.", ex);
            }
        }
    }

    private async Task RequestAgentForwardingAsync(SshChannel channel, bool isRequired, CancellationToken cancellationToken)
    {
        try
        {
            if (_forwardAgentAddress is null)
            {
                var ex = new SshChannelException("Agent forwarding setup failed: no agent available.");
                Logger.AgentForwardSetupFailed(ex);
                if (isRequired)
                {
                    throw ex;
                }
                return;
            }

            using SshAgent agent = new SshAgent(_sequencePool);
            await agent.ConnectAsync(_forwardAgentAddress, cancellationToken).ConfigureAwait(false);

            channel.TrySendAuthAgentRequestMessage(wantReply: isRequired);
            if (isRequired)
            {
                await channel.ReceiveChannelRequestSuccessAsync("Server refused agent forwarding.", cancellationToken).ConfigureAwait(false);
            }
            _forwardAgentChannels = true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Logger.AgentForwardSetupFailed(ex);
            if (isRequired)
            {
                throw ex is SshChannelException ? ex : new SshChannelException("Agent forwarding setup failed.", ex);
            }
        }
    }

    private async Task<ISshChannel> OpenSubsystemChannelAsync(Type channelType, Action<SshChannel>? onAbort, string subsystem, ExecuteOptions? options, int? windowSize, CancellationToken cancellationToken)
    {
        Debug.Assert(_settings is not null);

        SshChannel channel = CreateChannel(channelType, windowSize ?? options?.WindowSize, onAbort);
        try
        {
            await OpenSessionAsync(channel, options, cancellationToken).ConfigureAwait(false);

            // Request subsystem execution.
            {
                channel.TrySendExecSubsystemMessage(subsystem);
                await channel.ReceiveChannelRequestSuccessAsync($"Failed to execute {subsystem} subsystem.", cancellationToken).ConfigureAwait(false);
            }

            return channel;
        }
        catch
        {
            channel.Dispose();
            throw;
        }
    }

    public async Task<ushort> StartRemoteForwardAsync(Name forwardType, string address, ushort port, ChannelWriter<RemoteConnection> listener, int? windowSize, CancellationToken cancellationToken)
    {
        address = ReplaceAnyAddress(forwardType, address);

        Task<GlobalRequestReply> pendingReply;
        if (forwardType == AlgorithmNames.ForwardTcpIp)
        {
            pendingReply = SendGlobalRequestAsync(_sequencePool.CreateTcpIpForwardMessage(address, port), wantReply: true, wantPayload: port == 0, runSync: true);
        }
        else if (forwardType == AlgorithmNames.ForwardStreamLocal)
        {
            pendingReply = SendGlobalRequestAsync(_sequencePool.CreateStreamLocalForwardMessage(address), wantReply: true, runSync: true);
        }
        else
        {
            throw new IndexOutOfRangeException(forwardType);
        }

        try
        {
            await pendingReply.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            _ = HandleReplyAsync(pendingReply, onCancel: true);

            throw;
        }

        try
        {
            return await HandleReplyAsync(pendingReply, onCancel: false).ConfigureAwait(false);
        }
        finally
        {
            // We complete the request from the receive loop to update the remote listeners Dictionary.
            // To prevent our caller from blocking that loop, this method MUST Yield before returning.
            await Task.Yield();
        }

        async Task<ushort> HandleReplyAsync(Task<GlobalRequestReply> pendingReply, bool onCancel)
        {
            try
            {
                GlobalRequestReply reply = await pendingReply.ConfigureAwait(false);

                if (reply.Id != MessageId.SSH_MSG_REQUEST_SUCCESS)
                {
                    throw new SshException($"Request to start forward failed on the server with {reply.Id}.");
                }

                if (forwardType == AlgorithmNames.ForwardTcpIp && port == 0)
                {
                    SequenceReader reader = new(reply.Payload);
                    reader.ReadMessageId();
                    port = (ushort)reader.ReadUInt32();
                }

                ListenAddress listenAddress = new ListenAddress(forwardType, address, port);
                if (onCancel)
                {
                    SendRemoteForwardCancel(listenAddress);
                }
                else
                {
                    lock (_gate)
                    {
                        _remoteListeners ??= new();
                        _remoteListeners[listenAddress] = new RemoteListenerInfo(listener, windowSize);
                    }
                }

                return port;
            }
            catch when (onCancel)
            {
                return 0;
            }
        }
    }

    public void StopRemoteForward(Name forwardType, string address, ushort port)
    {
        address = ReplaceAnyAddress(forwardType, address);

        bool sendCancel;
        ListenAddress listenAddress = new ListenAddress(forwardType, address, port);
        lock (_gate)
        {
            sendCancel = _remoteListeners?.Remove(listenAddress) == true;
        }

        if (sendCancel)
        {
            SendRemoteForwardCancel(listenAddress);
        }
    }

    private void SendRemoteForwardCancel(ListenAddress listenAddress)
    {
        Name forwardType = listenAddress.ForwardType;
        if (forwardType == AlgorithmNames.ForwardTcpIp)
        {
            TrySendPacket(_sequencePool.CreateCancelTcpIpForwardMessage(listenAddress.Address, listenAddress.Port));
        }
        else if (forwardType == AlgorithmNames.ForwardStreamLocal)
        {
            TrySendPacket(_sequencePool.CreateCancelLocalStreamForwardMessage(listenAddress.Address));
        }
        else
        {
            throw new IndexOutOfRangeException(forwardType);
        }
    }

    private static string ReplaceAnyAddress(Name forwardType, string address)
    {
        // The client API uses '*' for indicating connections are accepted on all IPv4 and all IPv6 addresses
        // Here we map it to the protcol value (which is an empty string).
        // https://datatracker.ietf.org/doc/html/rfc4254#section-7.1
        if (forwardType == AlgorithmNames.ForwardTcpIp && address == Constants.AnyAddress)
        {
            address = "";
        }
        return address;
    }

    // For testing.
    internal void ForceConnectionClose()
    {
        Debug.Assert(_runningConnectionTask is not null);
        Abort(new Exception("Connection closed by test."));
        _runningConnectionTask.WaitAsync(TimeSpan.FromSeconds(30)).GetAwaiter().GetResult();
    }

    private bool HasConnected =>
        _sendQueue != null;
}
