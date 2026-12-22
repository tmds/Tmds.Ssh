// This file is part of Tmds.Ssh which is released under MIT.
// See file LICENSE for full license details.

namespace Tmds.Ssh;

/// <summary>
/// Settings for configuring SshClient.
/// </summary>
public sealed partial class SshClientSettings
{
    private int _port = DefaultPort;
    private string _hostName = "";
    private string _userName = "";
    private List<Credential>? _credentials;
    private TimeSpan _connectTimeout = DefaultConnectTimeout;
    private TimeSpan _keepAliveInterval = TimeSpan.Zero;
    private int _keepAliveCountMax = 3;
    private List<string>? _userKnownHostsFilePaths;
    private List<string>? _globalKnownHostsFilePaths;
    private Dictionary<string, string>? _environmentVariables;
    private AlgorithmList? _keyExchangeAlgorithms;
    private AlgorithmList? _serverHostKeyAlgorithms;
    private AlgorithmList? _publicKeyAcceptedAlgorithms;
    private AlgorithmList? _encryptionAlgorithmsClientToServer;
    private AlgorithmList? _encryptionAlgorithmsServerToClient;
    private AlgorithmList? _macAlgorithmsClientToServer;
    private AlgorithmList? _macAlgorithmsServerToClient;
    private AlgorithmList? _compressionAlgorithmsClientToServer;
    private AlgorithmList? _compressionAlgorithmsServerToClient;
    private AlgorithmList? _caSignatureAlgorithms;
    private int _defaultWindowSize = Constants.DefaultWindowSize;
    private TimeSpan _forwardX11Timeout = DefaultForwardX11Timeout;
    private string _xauthLocation = DefaultXAuthLocation;

    // Avoid allocations from the public getters.
    internal IReadOnlyList<Credential> CredentialsOrDefault
        => _credentials ?? DefaultCredentials;
    internal IReadOnlyList<string> UserKnownHostsFilePathsOrDefault
        => _userKnownHostsFilePaths ?? DefaultUserKnownHostsFilePaths;
    internal IReadOnlyList<string> GlobalKnownHostsFilePathsOrDefault
        => _globalKnownHostsFilePaths ?? DefaultGlobalKnownHostsFilePaths;
    internal Dictionary<string, string>? EnvironmentVariablesOrDefault
        => _environmentVariables;
    internal List<Name> KeyExchangeAlgorithmsOrDefault
        => _keyExchangeAlgorithms?.AsNameList(SupportedKeyExchangeAlgorithms) ?? DefaultKeyExchangeAlgorithms;
    internal List<Name> ServerHostKeyAlgorithmsOrDefault
        => _serverHostKeyAlgorithms?.AsNameList(SupportedServerHostKeyAlgorithms) ?? DefaultServerHostKeyAlgorithms;
    internal List<Name>? ClientKeyAlgorithmsOrDefault
        => _publicKeyAcceptedAlgorithms?.AsNameList(SupportedClientKeyAlgorithms) ?? DefaultClientKeyAlgorithms;
    internal List<Name> EncryptionAlgorithmsClientToServerOrDefault
        => _encryptionAlgorithmsClientToServer?.AsNameList(SupportedEncryptionAlgorithms) ?? DefaultEncryptionAlgorithms;
    internal List<Name> EncryptionAlgorithmsServerToClientOrDefault
        => _encryptionAlgorithmsServerToClient?.AsNameList(SupportedEncryptionAlgorithms) ?? DefaultEncryptionAlgorithms;
    internal List<Name> MacAlgorithmsClientToServerOrDefault
        => _macAlgorithmsClientToServer?.AsNameList(SupportedMacAlgorithms) ?? DefaultMacAlgorithms;
    internal List<Name> MacAlgorithmsServerToClientOrDefault
        => _macAlgorithmsServerToClient?.AsNameList(SupportedMacAlgorithms) ?? DefaultMacAlgorithms;
    internal List<Name> EnabledCompressionAlgorithmsClientToServer
        => (!EnableCompression || !AllowCompressionSideChannel) ? CompressionAlgorithmsDisabled
            : _compressionAlgorithmsClientToServer?.AsNameList(SupportedCompressionAlgorithms) ?? DefaultCompressionAlgorithms;
    internal List<Name> EnabledCompressionAlgorithmsServerToClient
        => (!EnableCompression || !AllowCompressionSideChannel) ? CompressionAlgorithmsDisabled
            : _compressionAlgorithmsServerToClient?.AsNameList(SupportedCompressionAlgorithms) ?? DefaultCompressionAlgorithms;
    internal List<Name> ServerHostKeyCertificateAlgorithmsOrDefault
        => _caSignatureAlgorithms?.AsNameList(SupportedServerHostKeyCertificateAlgorithms) ?? DefaultServerHostKeyCertificateAlgorithms;

    /// <summary>
    /// Creates default settings.
    /// </summary>
    public SshClientSettings() :
        this("", allowEmptyHostname: true)
    { }

    /// <summary>
    /// Creates settings for the specified destination.
    /// </summary>
    /// <param name="destination">The destination in format [user@]host[:port].</param>
    public SshClientSettings(string destination) :
        this(destination, allowEmptyHostname: false)
    { }

    private SshClientSettings(string destination, bool allowEmptyHostname)
    {
        (string? username, string host, int? port) = ParseDestination(destination, allowEmptyHostname);

        _hostName = host;
        _userName = username ?? Environment.UserName;
        _port = port ?? DefaultPort;
    }

    internal static (string? user, string host, int? port) ParseDestination(string destination, bool allowEmptyHostname = false)
    {
        ArgumentNullException.ThrowIfNull(destination);

        string? user = null;
        int? port = null;
        string host;
        if (destination.StartsWith("ssh://", StringComparison.InvariantCulture))
        {
            // ssh uris are defined in https://datatracker.ietf.org/doc/html/draft-ietf-secsh-scp-sftp-ssh-uri-04
            if (!Uri.TryCreate(destination, UriKind.Absolute, out Uri? uri))
            {
                throw new FormatException($"SSH URI '{destination}' is not a valid URI.");
            }
            port = uri.IsDefaultPort ? DefaultPort : uri.Port;
            host = uri.IdnHost;
            if (host.Length == 0)
            {
                throw new ArgumentException("SSH URI includes no hostname.", nameof(destination));
            }
            ReadOnlySpan<char> userSpan = uri.UserInfo;
            if (userSpan.Length > 0)
            {
                int delimPos = userSpan.IndexOf(';');
                if (delimPos != -1)
                {
                    userSpan = userSpan.Slice(0, delimPos);
                }
                if (userSpan.Contains(':'))
                {
                    throw new ArgumentException("SSH URI must not include a password.", nameof(destination));
                }
                if (userSpan.Length > 0)
                {
                    user = userSpan.ToString();
                }
            }
            if (uri.AbsolutePath != "/")
            {
                 throw new ArgumentException("SSH URI must not include a path.", nameof(destination));
            }
            if (uri.Query.Length > 0)
            {
                throw new ArgumentException("SSH URI must not include a query.", nameof(destination));
            }
            if (uri.Fragment.Length > 0)
            {
                throw new ArgumentException("SSH URI must not include a fragment.", nameof(destination));
            }
        }
        else
        {
            ReadOnlySpan<char> span = destination.AsSpan();
            // Anything before the last '@' is considered the user.
            int atPos = destination.LastIndexOf("@");
            if (atPos != -1)
            {
                user = destination.Substring(0, atPos);
                span = span.Slice(atPos + 1);
            }

            // Host is an IPv6 address.
            if (span.Length > 0 && span[0] == '[')
            {
                int endOfIPv6Address = span.IndexOf(']');
                if (endOfIPv6Address == -1)
                {
                    throw new FormatException($"IPv6 address in '{destination}' is not terminated by ']'.");
                }
                host = span.Slice(1, endOfIPv6Address - 1).ToString();
                span = span.Slice(endOfIPv6Address + 1);
            }
            else
            {
                int colonPos = span.LastIndexOf(":");
                if (colonPos == -1)
                {
                    colonPos = span.Length;
                }
                host = span.Slice(0, colonPos).ToString();
                span = span.Slice(colonPos);
            }
            if (span.Length > 0)
            {
                if (span[0] != ':' || !int.TryParse(span.Slice(1), out int portValue))
                {
                    throw new FormatException($"Can not parse port number from '{destination}'.");
                }
                ArgumentValidation.ValidatePort(portValue, allowZero: false, nameof(destination));
                port = portValue;
            }
            ArgumentValidation.ValidateHost(host, allowEmptyHostname, nameof(destination));
        }

        return (user, host, port);
    }

    /// <summary>
    /// Gets or sets the username.
    /// </summary>
    /// <remarks>
    /// Defaults to <see cref="Environment.UserName"/>.
    /// </remarks>
    public string UserName
    {
        get => _userName;
        set
        {
            ArgumentNullException.ThrowIfNull(value);
            _userName = value;
        }
    }

    /// <summary>
    /// Gets or sets the hostname or IP address of the server.
    /// </summary>
    public string HostName
    {
        get => _hostName;
        set
        {
            ArgumentValidation.ValidateHost(value, allowEmpty: false, nameof(value));
            _hostName = value;
        }
    }

    /// <summary>
    /// Gets or sets the credentials for authentication.
    /// </summary>
    /// <remarks>
    /// Defaults to <see cref="DefaultCredentials"/>.
    /// </remarks>
    public List<Credential> Credentials
    {
        get => _credentials ??= new List<Credential>(DefaultCredentials);
        set
        {
            ArgumentNullException.ThrowIfNull(value);
            foreach (var item in value)
            {
                ArgumentNullException.ThrowIfNull(item);
            }
            _credentials = value;
        }
    }

    /// <summary>
    /// Gets or sets the connection timeout.
    /// </summary>
    /// <remarks>
    /// Defaults to 15 seconds.
    /// </remarks>
    public TimeSpan ConnectTimeout
    {
        get => _connectTimeout;
        set
        {
            ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(value, TimeSpan.Zero);
            _connectTimeout = value;
        }
    }

    /// <summary>
    /// Gets or sets the maximum number of keep-alive messages before disconnecting.
    /// </summary>
    /// <remarks>
    /// Defaults to 3.
    /// </remarks>
    public int KeepAliveCountMax
    {
        get => _keepAliveCountMax;
        set
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(value, 0);
            _keepAliveCountMax = value;
        }
    }

    /// <summary>
    /// Gets or sets the interval between keep-alive messages.
    /// </summary>
    /// <remarks>
    /// Defaults to <see cref="TimeSpan.Zero"/>.
    /// </remarks>
    public TimeSpan KeepAliveInterval
    {
        get => _keepAliveInterval;
        set
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(value, TimeSpan.Zero);
            _keepAliveInterval = value;
        }
    }

    internal void Validate()
    {
        if (_hostName is null)
        {
            throw new ArgumentException($"{nameof(HostName)} contains 'null'.", $"{nameof(HostName)}");
        }
        if (_credentials is not null)
        {
            foreach (var item in _credentials)
            {
                if (item is null)
                {
                    throw new ArgumentException($"{nameof(Credentials)} contains 'null'.", $"{nameof(Credentials)}");
                }
            }
        }
        if (_userKnownHostsFilePaths is not null)
        {
            foreach (var item in _userKnownHostsFilePaths)
            {
                if (item is null)
                {
                    throw new ArgumentException($"{nameof(UserKnownHostsFilePaths)} contains 'null'.", $"{nameof(UserKnownHostsFilePaths)}");
                }
            }
        }
        if (_globalKnownHostsFilePaths is not null)
        {
            foreach (var item in _globalKnownHostsFilePaths)
            {
                if (item is null)
                {
                    throw new ArgumentException($"{nameof(GlobalKnownHostsFilePaths)} contains 'null'.", $"{nameof(GlobalKnownHostsFilePaths)}");
                }
            }
        }
        if (_environmentVariables is not null)
        {
            foreach (var item in _environmentVariables)
            {
                if (item.Key.Length == 0)
                {
                    throw new ArgumentException($"{nameof(EnvironmentVariables)} contains empty key.", $"{nameof(EnvironmentVariables)}");
                }
                if (item.Value is null)
                {
                    throw new ArgumentException($"{nameof(EnvironmentVariables)} contains 'null' value for key '{item.Key}'.", $"{nameof(EnvironmentVariables)}");
                }
            }
        }
    }

    internal SshClientSettings CreateSettingsForProxy(string destination)
    {
        SshClientSettings settings = new SshClientSettings(destination)
        {
            ConnectTimeout = ConnectTimeout,
        };

        // Credentials.
        if (_credentials is not null)
        {
            settings.Credentials = Credentials;
        }

        // Host auth.
        settings.HostAuthentication = HostAuthentication;
        settings.BannerHandler = BannerHandler;
        if (_globalKnownHostsFilePaths is not null)
        {
            settings.GlobalKnownHostsFilePaths = GlobalKnownHostsFilePaths;
        }
        if (_userKnownHostsFilePaths is not null)
        {
            settings.UserKnownHostsFilePaths = UserKnownHostsFilePaths;
        }
        settings.UpdateKnownHostsFileAfterAuthentication = UpdateKnownHostsFileAfterAuthentication;

        return settings;
    }

    /// <summary>
    /// Gets or sets the server port.
    /// </summary>
    /// <remarks>
    /// Defaults to 22.
    /// </remarks>
    public int Port
    {
        get => _port;
        set
        {
            ArgumentValidation.ValidatePort(value, allowZero: false, nameof(value));
            _port = value;
        }
    }

    /// <summary>
    /// Gets or sets the paths to user known hosts files.
    /// </summary>
    /// <remarks>
    /// Defaults to <see cref="DefaultUserKnownHostsFilePaths"/>.
    /// </remarks>
    public List<string> UserKnownHostsFilePaths
    {
        get => _userKnownHostsFilePaths ??= new List<string>(DefaultUserKnownHostsFilePaths);
        set
        {
            ArgumentNullException.ThrowIfNull(value);
            _userKnownHostsFilePaths = value;
        }
    }

    /// <summary>
    /// Gets or sets the paths to global known hosts files.
    /// </summary>
    /// <remarks>
    /// Defaults to <see cref="DefaultGlobalKnownHostsFilePaths"/>.
    /// </remarks>
    public List<string> GlobalKnownHostsFilePaths
    {
        get => _globalKnownHostsFilePaths ??= new List<string>(DefaultGlobalKnownHostsFilePaths);
        set
        {
            ArgumentNullException.ThrowIfNull(value);
            _globalKnownHostsFilePaths = value;
        }
    }

    /// <summary>
    /// Gets or sets whether to update the known hosts file after authentication.
    /// </summary>
    /// <remarks>
    /// Defaults to <see langword="false"/>.
    /// </remarks>
    public bool UpdateKnownHostsFileAfterAuthentication { get; set; } = false;

    /// <summary>
    /// Gets or sets the <see cref="HostAuthentication"/> delegate.
    /// </summary>
    /// <remarks>
    /// This delegate is not called when the host key is known to be trusted or revoked.
    /// </remarks>
    public HostAuthentication? HostAuthentication { get; set; }

    /// <summary>
    /// Gets or sets the <see cref="Tmds.Ssh.BannerHandler"/> delegate.
    /// </summary>
    /// <remarks>
    /// <para>Defaults to a handler that logs the banner at <c>Information</c> level using <see cref="BannerMessageContext.Log"/>.</para>
    /// <para>Custom handlers can call <see cref="BannerMessageContext.Log"/> to log the banner.</para>
    /// <para>Set to <see langword="null"/> to ignore banners.</para>
    /// </remarks>
    public BannerHandler? BannerHandler { get; set; } = DefaultBannerHandler;

    /// <summary>
    /// Gets or sets whether to forward the SSH agent to the server.
    /// </summary>
    /// <remarks>
    /// <para>Defaults to <see cref="ForwardMode.Off"/>.</para>
    /// <para>When set to <see cref="ForwardMode.Request"/>, agent forwarding setup failures (e.g., no agent available) are logged and the remote process is started without agent forwarding.
    /// When set to <see cref="ForwardMode.Require"/>, the operation fails if setup fails or the server refuses agent forwarding.</para>
    /// <para>Can be overridden per command using <see cref="ExecuteOptions.ForwardAgent"/>.</para>
    /// <para>When enabled, remote processes started through <see cref="SshClient.ExecuteAsync(string, CancellationToken)"/> and
    /// related methods can use the keys of the local SSH agent to authenticate with other servers.</para>
    /// <para>The agent channels opened by the server are proxied to the SSH agent identified by <see cref="ForwardAgentAddress"/>.</para>
    /// <para>Enabling this gives users who can access the agent socket on the server (including the administrator) full control
    /// over the local agent for the duration of the connection. Besides using keys to authenticate, this includes operations that
    /// change the agent, like removing keys. Only enable this for servers that are trusted.</para>
    /// <para>The server may refuse to forward the agent (OpenSSH: <c>AllowAgentForwarding no</c>).
    /// With <see cref="ForwardMode.Request"/>, no agent channels are opened.
    /// With <see cref="ForwardMode.Require"/>, the operation fails.</para>
    /// </remarks>
    public ForwardMode ForwardAgent { get; set; } = ForwardMode.Off;

    /// <summary>
    /// Gets or sets the address of the SSH agent that is forwarded when <see cref="ForwardAgent"/> is not <see cref="ForwardMode.Off"/>.
    /// </summary>
    /// <remarks>
    /// <para>Defaults to <see langword="null"/>.</para>
    /// <para><see langword="null"/> and an empty string mean the default SSH agent is forwarded. That is the agent from the
    /// <c>SSH_AUTH_SOCK</c> environment variable, and on Windows the <c>openssh-ssh-agent</c> named pipe when that variable is not set.</para>
    /// <para>This is set to the agent specified by the <c>ForwardAgent</c> ssh config option when that option includes an agent address.</para>
    /// </remarks>
    public string? ForwardAgentAddress { get; set; }

    /// <summary>
    /// Gets or sets whether to automatically connect when the client is used.
    /// </summary>
    /// <remarks>
    /// Defaults to <see langword="true"/>.
    /// </remarks>
    public bool AutoConnect { get; set; } = true;

    /// <summary>
    /// Gets or sets whether to automatically reconnect when the client is used after an unexpected disconnect.
    /// </summary>
    /// <remarks>
    /// Defaults to <see langword="false"/>.
    /// </remarks>
    public bool AutoReconnect { get; set; } = false;

    /// <summary>
    /// Gets or sets whether to hash hostnames in the known hosts file.
    /// </summary>
    /// <remarks>
    /// Defaults to <see langword="false"/>. Hashing hostnames is no longer considered good practice.
    /// </remarks>
    public bool HashKnownHosts { get; set; } = DefaultHashKnownHosts;

    /// <summary>
    /// Gets or sets whether to allow interactive prompts during callbacks. This affects the <see cref="HostAuthenticationContext.IsNonInteractive"/>, <see cref="PasswordPromptContext.IsNonInteractive"/>, and <see cref="KeyboardInteractiveContext.IsNonInteractive"/> properties.
    /// </summary>
    /// <remarks>
    /// <para>Defaults to <see langword="false"/>.</para>
    /// <para>When <see cref="SetNonInteractiveWhenConsoleIsRedirected"/> is <see langword="true"/> (the default), the connection is also non-interactive when the console is redirected.</para>
    /// <para>Authentication callbacks also report non-interactive during implicit connects (including automatic reconnects) and key re-exchanges.</para>
    /// </remarks>
    public bool NonInteractive { get; set; } = false;

    /// <inheritdoc cref="NonInteractive"/>
    [Obsolete($"Use {nameof(NonInteractive)} instead.")]
    public bool BatchMode { get => NonInteractive; set => NonInteractive = value; }

    /// <summary>
    /// Gets or sets whether to disable interactive prompts when console is redirected.
    /// </summary>
    /// <remarks>
    /// Defaults to <see langword="true"/>.
    /// </remarks>
    public bool SetNonInteractiveWhenConsoleIsRedirected { get; set; } = true;

    /// <inheritdoc cref="SetNonInteractiveWhenConsoleIsRedirected"/>
    [Obsolete($"Use {nameof(SetNonInteractiveWhenConsoleIsRedirected)} instead.")]
    public bool EnableBatchModeWhenConsoleIsRedirected { get => SetNonInteractiveWhenConsoleIsRedirected; set => SetNonInteractiveWhenConsoleIsRedirected = value; }

    /// <summary>
    /// Gets or sets environment variables for all remote processes.
    /// </summary>
    public Dictionary<string, string> EnvironmentVariables
    {
        get => _environmentVariables ??= new();
        set
        {
            ArgumentNullException.ThrowIfNull(value);
            _environmentVariables = value;
        }
    }

    /// <summary>
    /// Gets or sets whether to enable TCP keep-alive.
    /// </summary>
    /// <remarks>
    /// Defaults to <see langword="true"/>.
    /// </remarks>
    public bool TcpKeepAlive { get; set; } = DefaultTcpKeepAlive;

    /// <summary>
    /// Gets or sets the default SSH channel window size in bytes. Defaults to 2 MB (2,097,152 bytes).
    /// </summary>
    /// <remarks>
    /// <para>The window size controls the maximum amount of data that can be sent by the remote end before it must wait for acknowledgement.
    /// Larger values can improve throughput on high-latency or high-bandwidth links at the cost of higher memory usage per channel.</para>
    /// </remarks>
    public int DefaultWindowSize
    {
        get => _defaultWindowSize;
        set
        {
            ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(value, 0);
            _defaultWindowSize = value;
        }
    }

    /// <summary>
    /// Gets or sets whether to forward X11 connections.
    /// </summary>
    /// <remarks>
    /// <para>Defaults to <see cref="ForwardMode.Off"/>. This can be overridden per remote process using <see cref="ExecuteOptions.ForwardX11"/>.</para>
    /// <para>When set to <see cref="ForwardMode.Request"/>, X11 setup failures are logged and the remote process is started without X11 forwarding.</para>
    /// <para>When set to <see cref="ForwardMode.Require"/>, X11 setup failures fail the operation.</para>
    /// <para>X11 forwarding should be enabled with caution. Users who can bypass file permissions on the remote host
    /// (for the user's X11 authorization database) can access the local X11 display through the forwarded connection.
    /// When <see cref="ForwardX11Trusted"/> is also enabled, an attacker may be able to perform activities such as keystroke monitoring.</para>
    /// </remarks>
    public ForwardMode ForwardX11 { get; set; } = ForwardMode.Off;

    /// <summary>
    /// Gets or sets whether to give remote X11 clients full access to the local X11 display.
    /// </summary>
    /// <remarks>
    /// <para>Defaults to <see langword="false"/>.</para>
    /// <para>When <see langword="true"/>, the authentication data for the display is read from the Xauthority file (<c>XAUTHORITY</c>, or <c>~/.Xauthority</c>).
    /// When there is no authentication data, fake authentication data is used, which may be accepted by X servers that don't require authentication.</para>
    /// <para>When <see langword="false"/>, <see cref="XAuthLocation"/> is used to generate untrusted authentication data that is subject to X11 SECURITY extension restrictions.</para>
    /// </remarks>
    public bool ForwardX11Trusted { get; set; } = false;

    /// <summary>
    /// Gets or sets the timeout for untrusted X11 forwarding.
    /// </summary>
    /// <remarks>
    /// <para>Defaults to 20 minutes. X11 connections received after this time are refused. <see cref="TimeSpan.Zero"/> disables the timeout.</para>
    /// <para>This only applies when <see cref="ForwardX11Trusted"/> is <see langword="false"/>.</para>
    /// </remarks>
    public TimeSpan ForwardX11Timeout
    {
        get => _forwardX11Timeout;
        set
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(value, TimeSpan.Zero);
            _forwardX11Timeout = value;
        }
    }

    /// <summary>
    /// Gets or sets the local X11 display that X11 connections are forwarded to.
    /// </summary>
    /// <remarks>
    /// Defaults to <see langword="null"/> which means the <c>DISPLAY</c> environment variable is used.
    /// </remarks>
    public string? X11Display { get; set; }

    /// <summary>
    /// Gets or sets the path of the xauth program.
    /// </summary>
    /// <remarks>
    /// <para>Defaults to <c>xauth</c> which is looked up using <c>PATH</c>.</para>
    /// <para>xauth is used to generate authentication data when <see cref="ForwardX11Trusted"/> is <see langword="false"/>.</para>
    /// </remarks>
    public string XAuthLocation
    {
        get => _xauthLocation;
        set
        {
            ArgumentException.ThrowIfNullOrEmpty(value);
            _xauthLocation = value;
        }
    }

    // For testing.
    internal string? XAuthorityFilePath { get; set; }

    /// <summary>
    /// Gets or sets the minimum RSA key size accepted for authentication.
    /// </summary>
    /// <remarks>
    /// Defaults to 2048.
    /// </remarks>
    public int MinimumRSAKeySize { get; set; } = DefaultMinimumRSAKeySize; // TODO throw if <0.

    /// <summary>
    /// Gets or sets the <see cref="Proxy"/> configuration for the connection.
    /// </summary>
    public Proxy? Proxy { get; set; } = null;

    /// <summary>
    /// Gets or sets the permitted key exchange algorithms in order of preference.
    /// </summary>
    public AlgorithmList KeyExchangeAlgorithms
    {
        get => _keyExchangeAlgorithms ??= new AlgorithmList(DefaultKeyExchangeAlgorithms);
        set => _keyExchangeAlgorithms = value;
    }

    /// <summary>
    /// Gets or sets the host key signature algorithms in order of preference.
    /// </summary>
    public AlgorithmList ServerHostKeyAlgorithms
    {
        get => _serverHostKeyAlgorithms ??= new AlgorithmList(DefaultServerHostKeyAlgorithms);
        set => _serverHostKeyAlgorithms = value;
    }

    /// <summary>
    /// Gets or sets the signature algorithms allowed for client key authentication.
    /// </summary>
    /// <remarks>
    /// This limits how <see cref="Credentials"/> can be used for authentication based on the key signature algorithms.
    /// When <see langword="null"/>, all supported algorithms are allowed.
    /// </remarks>
    public AlgorithmList? ClientKeyAlgorithms
    {
        get => _publicKeyAcceptedAlgorithms;
        set => _publicKeyAcceptedAlgorithms = value;
    }

    /// <summary>
    /// Gets or sets the permitted ciphers for client to server communication in order of preference.
    /// </summary>
    public AlgorithmList EncryptionAlgorithmsClientToServer
    {
        get => _encryptionAlgorithmsClientToServer ??= new AlgorithmList(DefaultEncryptionAlgorithms);
        set => _encryptionAlgorithmsClientToServer = value;
    }

    /// <summary>
    /// Gets or sets the permitted ciphers for server to client communication in order of preference.
    /// </summary>
    public AlgorithmList EncryptionAlgorithmsServerToClient
    {
        get => _encryptionAlgorithmsServerToClient ??= new AlgorithmList(DefaultEncryptionAlgorithms);
        set => _encryptionAlgorithmsServerToClient = value;
    }

    /// <summary>
    /// Gets or sets the permitted integrity algorithms for client to server communication in order of preference.
    /// </summary>
    public AlgorithmList MacAlgorithmsClientToServer
    {
        get => _macAlgorithmsClientToServer ??= new AlgorithmList(DefaultMacAlgorithms);
        set => _macAlgorithmsClientToServer = value;
    }

    /// <summary>
    /// Gets or sets the permitted integrity algorithms for server to client communication in order of preference.
    /// </summary>
    public AlgorithmList MacAlgorithmsServerToClient
    {
        get => _macAlgorithmsServerToClient ??= new AlgorithmList(DefaultMacAlgorithms);
        set => _macAlgorithmsServerToClient = value;
    }

    /// <summary>
    /// Gets or sets whether to use compression.
    /// </summary>
    /// <remarks>
    /// Compression is only used when <see cref="AllowCompressionSideChannel"/> is also set to <see langword="true"/>.
    /// </remarks>
    public bool EnableCompression { get; set; } = false;

    /// <summary>
    /// Gets or sets whether the compression side channel is acceptable.
    /// </summary>
    /// <remarks>
    /// <para>
    /// When this property is <see langword="false"/>, compression algorithms that are vulnerable to the compression side channel are not used.
    /// </para>
    /// <para>
    /// When compression is used, the length of the compressed packets can reveal information about the data
    /// that is exchanged over the connection to an observer of the connection. An attacker that can influence
    /// some of the data that is exchanged can use this to determine other, secret, data. For example, when the
    /// connection is used for port forwarding, the forwarded data may include attacker-controlled data (such as
    /// a web page that is retrieved over the forwarded connection) as well as secret data (such as cookies that
    /// are sent over the forwarded connection).
    /// </para>
    /// <para>
    /// Only set this property to <see langword="true"/> when all the data that is exchanged over the connection
    /// is trusted, or when the data is not sensitive.
    /// </para>
    /// </remarks>
    public bool AllowCompressionSideChannel { get; set; } = false;

    /// <summary>
    /// Gets or sets the permitted compression algorithms for client to server communication in order of preference.
    /// </summary>
    /// <remarks>
    /// These algorithms are only used when <see cref="EnableCompression"/> and
    /// <see cref="AllowCompressionSideChannel"/> are <see langword="true"/>.
    /// </remarks>
    public AlgorithmList CompressionAlgorithmsClientToServer
    {
        get => _compressionAlgorithmsClientToServer ??= new AlgorithmList(DefaultCompressionAlgorithms);
        set => _compressionAlgorithmsClientToServer = value;
    }

    /// <summary>
    /// Gets or sets the permitted compression algorithms for server to client communication in order of preference.
    /// </summary>
    /// <remarks>
    /// These algorithms are only used when <see cref="EnableCompression"/> and <see cref="AllowCompressionSideChannel"/> are <see langword="true"/>.
    /// </remarks>
    public AlgorithmList CompressionAlgorithmsServerToClient
    {
        get => _compressionAlgorithmsServerToClient ??= new AlgorithmList(DefaultCompressionAlgorithms);
        set => _compressionAlgorithmsServerToClient = value;
    }

    /// <summary>
    /// Gets or sets the permitted algorithms allowed for signing of certificates by certificate authorities (CAs).
    /// </summary>
    /// <remarks>
    /// The client will not accept host certificates signed using algorithms other than those specified.
    /// </remarks>
    public AlgorithmList ServerHostKeyCertificateAlgorithms
    {
        get => _caSignatureAlgorithms ??= new AlgorithmList(DefaultServerHostKeyCertificateAlgorithms);
        set => _caSignatureAlgorithms = value;
    }

    internal List<Name> LanguagesClientToServer { get; set; } = EmptyList;
    internal List<Name> LanguagesServerToClient { get; set; } = EmptyList;
}
