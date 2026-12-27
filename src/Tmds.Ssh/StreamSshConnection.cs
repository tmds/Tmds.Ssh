// This file is part of Tmds.Ssh which is released under MIT.
// See file LICENSE for full license details.

using System.Diagnostics;
using System.Buffers;
using System.Runtime.CompilerServices;
using System.Text;
using Microsoft.Extensions.Logging;

namespace Tmds.Ssh;

sealed class StreamSshConnection : SshConnection
{
    private static ReadOnlySpan<byte> NewLine => new byte[] { (byte)'\r', (byte)'\n' };

    private readonly ILogger<SshClient> _logger;

    public Stream InnerStream
    {
        get
        {
            // Check no data was buffered past the last protocol exchange that would be lost by bypassing the connection.
            Debug.Assert(_filled == _consumed);
            return _stream;
        }
    }
    private readonly Stream _stream;
    private byte[]? _receiveBuffer;
    private int _consumed;
    private int _filled;
    private readonly Sequence _sendBuffer;
    private IPacketDecryptor _decryptor;
    private IPacketEncryptor _encryptor;
    private ICompressor? _compressor;
    private IDecompressor? _decompressor;
    private CompressionAlgorithm? _compressorAlgorithm;
    private CompressionAlgorithm? _decompressorAlgorithm;
    private uint _sendSequenceNumber;
    private uint _receiveSequenceNumber;
    private int _keepAlivePeriod;
    private Action? _keepAliveCallback;
    private Timer? _keepAliveTimer;
    private int _lastReceivedTime;

    private ReadOnlySpan<byte> Unconsumed
        => _receiveBuffer is null ? default : _receiveBuffer.AsSpan(_consumed, _filled - _consumed);

    public override void EnableKeepAlive(int period, Action callback)
    {
        if (period > 0)
        {
            if (_keepAliveTimer is not null)
            {
                throw new InvalidOperationException();
            }

            _keepAlivePeriod = period;
            _keepAliveCallback = callback;
            _lastReceivedTime = GetTime();
            _keepAliveTimer = new Timer(o => ((StreamSshConnection)o!).OnKeepAliveTimerCallback(), this, -1, -1);
            // Start timer after assigning the variable to ensure it is set when the callback is invoked.
            _keepAliveTimer.Change(_keepAlivePeriod, _keepAlivePeriod);
        }
    }

    private static int GetTime()
        => Environment.TickCount;

    private static int GetElapsed(int previous)
        => Math.Max(GetTime() - previous, 0);

    private void OnKeepAliveTimerCallback()
    {
        Debug.Assert(_keepAliveTimer is not null);
        Debug.Assert(_keepAliveCallback is not null);

        int elapsedTime = GetElapsed(_lastReceivedTime);
        lock (_keepAliveTimer)
        {
            // Synchronize with dispose.
            if (_keepAlivePeriod < 0)
            {
                return;
            }

            if (elapsedTime < _keepAlivePeriod)
            {
                // Wait for the period to expire.
                _keepAliveTimer.Change(_keepAlivePeriod - elapsedTime, _keepAlivePeriod);
                return;
            }
            else
            {
                _keepAliveTimer.Change(_keepAlivePeriod, _keepAlivePeriod);
            }
        }

        _keepAliveCallback();
    }

    public StreamSshConnection(ILogger<SshClient> logger, SequencePool sequencePool, Stream stream) :
        base(sequencePool)
    {
        if (!stream.CanRead || !stream.CanWrite)
        {
            throw new ArgumentException("Stream must be readable and writable", nameof(stream));
        }

        _logger = logger;
        _stream = stream;
        _sendBuffer = sequencePool.RentSequence();
        _decryptor = new NonePacketDecryptor(SequencePool);
        _encryptor = new NonePacketEncryptor();
    }

    public override async ValueTask<string> ReceiveLineAsync(int maxLength, CancellationToken ct)
    {
        while (true)
        {
            if (TryParseLine(maxLength, out string? line))
            {
                return line!;
            }

            int received = await ReceiveAsync(ct, maxLength).ConfigureAwait(false);
            if (received == 0)
            {
                throw new ConnectionClosedException("Peer closed connection while receiving line.");
            }
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<int> ReceiveAsync(CancellationToken ct, int maxLength)
    {
        byte[]? buffer = _receiveBuffer;
        if (buffer is null)
        {
            // The buffer starts small and grows (by doubling) to fit the largest packet received.
            _receiveBuffer = buffer = ArrayPool<byte>.Shared.Rent(Constants.PreferredBufferSize);
        }

        // Compact the buffer when its available space cannot receive a full packet.
        // There is nothing to compact when no bytes were consumed yet.
        int length = _filled - _consumed;
        int available = buffer.Length - _filled;
        if (available < maxLength)
        {
            // Compact.
            if (_consumed > 0)
            {
                buffer.AsSpan(_consumed, length).CopyTo(buffer);
                _consumed = 0;
                _filled = length;
                available = buffer.Length - length;
            }
            // Resize.
            else if (available == 0)
            {
                if (buffer.Length > maxLength)
                {
                    ThrowHelper.ThrowProtocolPacketTooLong();
                }
                byte[] newBuffer = ArrayPool<byte>.Shared.Rent(buffer.Length * 2);
                buffer.AsSpan(0, _filled).CopyTo(newBuffer);
                ArrayPool<byte>.Shared.Return(buffer);
                _receiveBuffer = buffer = newBuffer;
                available = newBuffer.Length - _filled;
            }
        }

        int received = await _stream.ReadAsync(buffer.AsMemory(_filled, available), ct).ConfigureAwait(false);
        _filled += received;

        return received;
    }

    private bool TryParseLine(int maxLength, out string? line)
    {
        ReadOnlySpan<byte> data = Unconsumed;
        bool lineExpected = data.Length >= maxLength;
        if (lineExpected)
        {
            // Don't look at more than maxLength data.
            data = data.Slice(0, maxLength);
        }

        int newLineIndex = data.IndexOf(NewLine);
        if (newLineIndex >= 0)
        {
            try
            {
                line = ProtocolEncoding.UTF8.GetString(data.Slice(0, newLineIndex));
            }
            catch (DecoderFallbackException)
            {
                ThrowHelper.ThrowDataInvalidUtf8();
                throw;
            }
            _consumed += newLineIndex + NewLine.Length;
            return true;
        }

        if (lineExpected)
        {
            throw new ProtocolException($"Line delimited by '\\r\\n' exceeds {maxLength}");
        }

        line = null;
        return false;
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    public async override ValueTask<Packet> ReceivePacketAsync(CancellationToken ct, int maxLength)
    {
        while (true)
        {
            if (_decryptor.TryDecrypt(Unconsumed, _receiveSequenceNumber, maxLength, out int bytesConsumed, out Packet packet))
            {
                _consumed += bytesConsumed;

                _lastReceivedTime = GetTime();

                _receiveSequenceNumber++;

                if (_decompressor is IDecompressor decompressor)
                {
                    using var compressed = packet;
                    Sequence decompressedSequence = SequencePool.RentSequence();
                    packet = new Packet(decompressedSequence);
                    decompressor.Decompress(compressed.Payload, decompressedSequence, maxLength);
                }

                using Packet p = packet;
                _logger.PacketReceived(packet);
                return p.Move();
            }

            int received = await ReceiveAsync(ct, maxLength).ConfigureAwait(false);
            if (received == 0)
            {
                if (_filled == _consumed)
                {
                    return new Packet(null);
                }
                else
                {
                    throw new ConnectionClosedException("Peer closed connection while receiving packet.");
                }
            }
        }
    }

    public override async ValueTask SendPacketAsync(Packet packet, CancellationToken ct)
    {
        _logger.PacketSend(packet);

        if (_compressor is ICompressor compressor)
        {
            using var uncompressed = packet;
            Sequence compressedSequence = SequencePool.RentSequence();
            packet = new Packet(compressedSequence);
            compressor.Compress(uncompressed.Payload, compressedSequence);
        }

        _encryptor.Encrypt(_sendSequenceNumber, packet.Move(), _sendBuffer);
        var encryptedData = _sendBuffer.AsReadOnlySequence();

        if (encryptedData.IsSingleSegment)
        {
            await _stream.WriteAsync(encryptedData.First, ct).ConfigureAwait(false);
        }
        else
        {
            foreach (var memory in encryptedData)
            {
                await _stream.WriteAsync(memory, ct).ConfigureAwait(false);
            }
        }

        _sendSequenceNumber = unchecked(_sendSequenceNumber + 1);
        _sendBuffer.Clear();
    }

    public override async ValueTask WriteLineAsync(string line, CancellationToken ct)
    {
        line += "\r\n";
        await _stream.WriteAsync(Encoding.UTF8.GetBytes(line), ct).ConfigureAwait(false);
    }

    public override void SetCompressionAlgorithms(CompressionAlgorithm? clientToServer, CompressionAlgorithm? serverToClient)
    {
        _compressor?.Dispose();
        _compressor = null;
        _decompressor?.Dispose();
        _decompressor = null;
        _compressorAlgorithm = clientToServer;
        _decompressorAlgorithm = serverToClient;

        // This is called when a key exchange completes. Return the receive buffer to the pool
        // so it is rented again (starting small, growing with the traffic) when new data is received.
        // This releases the memory the buffer grew to for earlier traffic.
        // When bytes are still buffered (the peer may have pipelined data after its
        // SSH_MSG_NEWKEYS), the buffer is kept because those bytes must not be lost.
        if (_receiveBuffer is not null && _filled == _consumed)
        {
            ArrayPool<byte>.Shared.Return(_receiveBuffer);
            _receiveBuffer = null;
            _filled = 0;
            _consumed = 0;
        }
    }

    public override void EnableCompression(bool authenticated)
    {
        // All supported compression algorithms enable compression only after auth completed successfully.
        if (!authenticated)
        {
            return;
        }

        Debug.Assert(_compressor is null);
        Debug.Assert(_decompressor is null);

        if (_compressorAlgorithm is not null)
        {
            _compressor = _compressorAlgorithm.CreateCompressor();
        }
        if (_decompressorAlgorithm is not null)
        {
            _decompressor = _decompressorAlgorithm.CreateDecompressor();
        }
    }

    public override void SetEncryptorDecryptor(IPacketEncryptor packetEncoder, IPacketDecryptor packetDecoder, bool resetSequenceNumbers, bool throwIfReceiveSNZero)
    {
        _encryptor?.Dispose();
        _decryptor?.Dispose();
        _encryptor = packetEncoder;
        _decryptor = packetDecoder;

        if (resetSequenceNumbers)
        {
            if (_receiveSequenceNumber == 0 && throwIfReceiveSNZero)
            {
                ThrowHelper.ThrowDataValueOutOfRange();
            }
            _sendSequenceNumber = 0;
            _receiveSequenceNumber = 0;
        }
    }

    public override void Dispose()
    {
        if (_keepAliveTimer is not null)
        {
            lock (_keepAliveTimer)
            {
                _keepAlivePeriod = -1;
                _keepAliveTimer.Dispose();
            }
        }
        _keepAliveTimer?.Dispose();
        if (_receiveBuffer is not null)
        {
            ArrayPool<byte>.Shared.Return(_receiveBuffer);
            _receiveBuffer = null;
        }
        _sendBuffer.Dispose();
        _encryptor.Dispose();
        _decryptor.Dispose();
        _compressor?.Dispose();
        _decompressor?.Dispose();
        _stream.Dispose();
    }
}
