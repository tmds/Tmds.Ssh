using Xunit;
using System.Net;
using System.Net.Sockets;

namespace Tmds.Ssh.Tests;

[Collection(nameof(SshServerCollection))]
public class ConnectTests
{
    private readonly SshServer _sshServer;

    public ConnectTests(SshServer sshServer)
    {
        _sshServer = sshServer;
    }

    [Fact]
    public async Task ConnectSuccess()
    {
        using var client = await _sshServer.CreateClientAsync();

        Assert.True(client.ConnectionInfo.UseStrictKex);
    }

    [Fact]
    public async Task UnknownHostConnectThrows()
    {
        await Assert.ThrowsAnyAsync<SshConnectionException>(() =>
            _sshServer.CreateClientAsync(settings =>
                settings.UserKnownHostsFilePaths = [ "/no_such_file" ]
            ));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task KeyVerificationHasConnectionInfo(bool isCertificate)
    {
        string hostKeyAlgorithm = isCertificate ? _sshServer.KnownHostAlgorithmThatUsesCertificate : _sshServer.KnownHostAlgorithmThatDoesntUseCertificate;
        using var _ = await _sshServer.CreateClientAsync(settings =>
            {
                settings.UserKnownHostsFilePaths = [ "/no_such_file" ];
                settings.ServerHostKeyAlgorithms = [ hostKeyAlgorithm ];
                settings.HostAuthentication =
                (HostAuthenticationContext context, CancellationToken cancellationToken) =>
                {
                    Assert.Equal(KnownHostResult.Unknown, context.KnownHostResult);
                    Assert.Equal(_sshServer.TestUser, context.ConnectionInfo.UserName);
                    Assert.Equal(_sshServer.ServerHost, context.ConnectionInfo.HostName);
                    Assert.Equal(_sshServer.ServerPort, context.ConnectionInfo.Port);
                    Assert.Contains(_sshServer.ServerKeySHA256FingerPrints, key => key == context.ConnectionInfo.ServerKey.Key.SHA256FingerPrint);
                    Assert.Equal(isCertificate ? _sshServer.CaSHA256FingerPrint : null, context.ConnectionInfo.ServerKey.CertificateInfo?.IssuerKey?.SHA256FingerPrint);
                    return ValueTask.FromResult(true);
                };
            }
        );
    }

    [Fact]
    public async Task NoKnownHosts()
    {
        using var _ = await _sshServer.CreateClientAsync(settings =>
            {
                settings.UserKnownHostsFilePaths = [];
                settings.GlobalKnownHostsFilePaths = [];
                settings.HostAuthentication =
                (HostAuthenticationContext context, CancellationToken cancellationToken) =>
                {
                    return ValueTask.FromResult(true);
                };
            }
        );
    }

    [Fact]
    public async Task SshConnectinInfoHostNameIsLowercase()
    {
        string? sshConnectionInfoHostName = null;
        const string localhost = "localhost";
        using var _ = await _sshServer.CreateClientAsync(settings =>
            {
                settings.HostName = localhost.ToUpperInvariant();
                settings.UserKnownHostsFilePaths = [];
                settings.GlobalKnownHostsFilePaths = [];
                settings.HostAuthentication =
                (HostAuthenticationContext context, CancellationToken cancellationToken) =>
                {
                    sshConnectionInfoHostName = context.ConnectionInfo.HostName;
                    return ValueTask.FromResult(true);
                };
            }
        );
        Assert.Equal(localhost.ToLowerInvariant(), sshConnectionInfoHostName);
    }

    [Fact]
    public async Task UntrustedKeyVerificationThrows()
    {
        await Assert.ThrowsAnyAsync<SshConnectionException>(() =>
            _sshServer.CreateClientAsync(settings =>
            {
                settings.UserKnownHostsFilePaths = [ "/no_such_file" ];
                settings.HostAuthentication =
                (HostAuthenticationContext context, CancellationToken cancellationToken) =>
                {
                    return ValueTask.FromResult(false);
                };
            }
        ));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AddKnownHost(bool hashKnownHosts)
    {
        string knownHostsFileName = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        try
        {
            Assert.False(File.Exists(knownHostsFileName));

            bool keyVerified = false;
            SshClient client = await _sshServer.CreateClientAsync(settings =>
                {
                    settings.UserKnownHostsFilePaths = [ knownHostsFileName ];
                    settings.HashKnownHosts = hashKnownHosts;
                    settings.HostAuthentication =
                    (HostAuthenticationContext context, CancellationToken cancellationToken) =>
                    {
                        keyVerified = true;
                        Assert.Equal(KnownHostResult.Unknown, context.KnownHostResult);
                        return ValueTask.FromResult(true);
                    };
                    settings.ServerHostKeyAlgorithms = [ AlgorithmNames.RsaSshSha2_256 ];
                    settings.UpdateKnownHostsFileAfterAuthentication = true;
                });
            client.Dispose();
            Assert.True(keyVerified);
            Assert.True(File.Exists(knownHostsFileName));

            client = await _sshServer.CreateClientAsync(settings =>
            {
                settings.UserKnownHostsFilePaths = [ knownHostsFileName ];
                settings.HostAuthentication =
                (HostAuthenticationContext context, CancellationToken cancellationToken) =>
                {
                    Assert.True(false);
                    return ValueTask.FromResult(context.KnownHostResult == KnownHostResult.Trusted);
                };
            });
            client.Dispose();
        }
        finally
        {
            try
            {
                File.Delete(knownHostsFileName);
            }
            catch
            { }
        }
    }

    [Fact]
    public async Task NoCredentialsConnectThrows()
    {
        await Assert.ThrowsAnyAsync<SshConnectionException>(() =>
            _sshServer.CreateClientAsync(settings =>
                settings.Credentials = []
            ));
    }

    [InlineData(true)]
    [InlineData(false)]
    [Theory]
    public async Task PasswordCredential(bool correctPassword)
    {
        var settings = new SshClientSettings(_sshServer.Destination)
        {
            UserKnownHostsFilePaths = [ _sshServer.KnownHostsFilePath ],
            Credentials = [ new PasswordCredential(correctPassword ? _sshServer.TestUserPassword : "invalid") ],
        };
        using var client = new SshClient(settings);

        if (correctPassword)
        {
            await client.ConnectAsync();
        }
        else
        {
            await Assert.ThrowsAnyAsync<SshConnectionException>(() => client.ConnectAsync());
        }
    }

    [Fact]
    public async Task LibraryCapsFailedAttempts()
    {
        // A prompt handler that never gives up cannot be kept in an authentication loop
        // forever: the library stops retrying after 16 failed attempts (Constants.MaxAuthAttempts).
        int attempts = 0;
        var settings = new SshClientSettings(_sshServer.Destination)
        {
            UserKnownHostsFilePaths = [ _sshServer.KnownHostsFilePath ],
            Credentials = [ new PasswordCredential((ctx, ct) =>
            {
                attempts = ctx.Attempt;
                return ValueTask.FromResult<string?>("wrong");
            }) ],
        };
        using var client = new SshClient(settings);

        // The test completing shows the client did not retry indefinitely.
        await Assert.ThrowsAsync<SshConnectFailedException>(() => client.ConnectAsync());

        Assert.Equal(16, attempts);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(1000)]
    public async Task Timeout(int msTimeout)
    {
        IPAddress address = IPAddress.Loopback;
        using var s = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        s.Bind(new IPEndPoint(address, 0));
        s.Listen();
        int port = (s.LocalEndPoint as IPEndPoint)!.Port;

        using var client = new SshClient(
            new SshClientSettings($"user@{address}:{port}")
            {
                ConnectTimeout = TimeSpan.FromMilliseconds(msTimeout)
            });
        SshConnectionException exception = await Assert.ThrowsAnyAsync<SshConnectionException>(() => client.ConnectAsync());
        Assert.IsType<TimeoutException>(exception.InnerException);
    }

    [Fact]
    public async Task ConnectRefused()
    {
        // Connect to a port where no one is listening.
        IPAddress address = IPAddress.Loopback;
        int port;
        using (var s = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp))
        {
            s.Bind(new IPEndPoint(address, 0));
            port = (s.LocalEndPoint as IPEndPoint)!.Port;
        }

        using var client = new SshClient(
            new SshClientSettings($"user@{address}:{port}"));
        var exception = await Assert.ThrowsAsync<SshConnectFailedException>(() => client.ConnectAsync());
        Assert.Equal(ConnectFailedReason.NetworkFailed, exception.Reason);
        Assert.IsType<SocketException>(exception.InnerException);
    }

    [Fact]
    public async Task ProtocolError()
    {
        // Connect to a server that sends an unsupported protocol version string.
        IPAddress address = IPAddress.Loopback;
        using var listener = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(new IPEndPoint(address, 0));
        listener.Listen();
        int port = (listener.LocalEndPoint as IPEndPoint)!.Port;
        _ = Task.Run(async () =>
        {
            using Socket server = await listener.AcceptAsync();
            await server.SendAsync("SSH-1.5-Garbage\r\n"u8.ToArray());
            server.Shutdown(SocketShutdown.Both);
        });

        using var client = new SshClient(
            new SshClientSettings($"user@{address}:{port}"));
        var exception = await Assert.ThrowsAsync<SshConnectFailedException>(() => client.ConnectAsync());
        Assert.Equal(ConnectFailedReason.ProtocolError, exception.Reason);
        Assert.IsType<ProtocolException>(exception.InnerException);
    }

    [Fact]
    public async Task NetworkFailedWhenServerClosesConnection()
    {
        // Connect to a server that closes the TCP connection without sending its identification string.
        IPAddress address = IPAddress.Loopback;
        using var listener = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(new IPEndPoint(address, 0));
        listener.Listen();
        int port = (listener.LocalEndPoint as IPEndPoint)!.Port;
        _ = Task.Run(async () =>
        {
            using Socket server = await listener.AcceptAsync();
            var buffer = new byte[256];
            await server.ReceiveAsync(buffer); // the client's identification string
            server.Shutdown(SocketShutdown.Both);
        });

        using var client = new SshClient(
            new SshClientSettings($"user@{address}:{port}"));
        var exception = await Assert.ThrowsAsync<SshConnectFailedException>(() => client.ConnectAsync());
        Assert.Equal(ConnectFailedReason.NetworkFailed, exception.Reason);
        Assert.IsType<ConnectionClosedException>(exception.InnerException);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1000)]
    public async Task CancelConnect(int msTimeout)
    {
        IPAddress address = IPAddress.Loopback;
        using var s = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        s.Bind(new IPEndPoint(address, 0));
        s.Listen();
        int port = (s.LocalEndPoint as IPEndPoint)!.Port;

        using var client = new SshClient($"user@{address}:{port}", SshConfigSettings.NoConfig);

        CancellationTokenSource cts = new();
        cts.CancelAfter(msTimeout);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.ConnectAsync(cts.Token));
    }

    [Fact]
    public async Task CancelVerification()
    {
        CancellationTokenSource cts = new();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            _sshServer.CreateClientAsync(settings =>
            {
                settings.UserKnownHostsFilePaths = [ "/no_such_file" ];
                settings.HostAuthentication =
                (HostAuthenticationContext context, CancellationToken cancellationToken) =>
                {
                    cts.Cancel();
                    Assert.True(cancellationToken.IsCancellationRequested);
                    cancellationToken.ThrowIfCancellationRequested();
                    return ValueTask.FromResult(true);
                };
            }, cts.Token
        ));
    }

    [Fact]
    public async Task CancelAuthentication()
    {
        CancellationTokenSource cts = new();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            _sshServer.CreateClientAsync(settings =>
            {
                settings.UserKnownHostsFilePaths = [ "/no_such_file" ];
                settings.HostAuthentication =
                (HostAuthenticationContext context, CancellationToken cancellationToken) =>
                {
                    cts.Cancel();
                    return ValueTask.FromResult(true);
                };
            }, cts.Token
        ));
    }

    [Fact]
    public async Task VerificationExceptionWrapped()
    {
        var exceptionThrown = new Exception("Any exception");

        CancellationTokenSource cts = new();
        var ex = await Assert.ThrowsAnyAsync<SshConnectionException>(() =>
            _sshServer.CreateClientAsync(settings =>
            {
                settings.UserKnownHostsFilePaths = [ "/no_such_file" ];
                settings.HostAuthentication =
                (HostAuthenticationContext context, CancellationToken cancellationToken) =>
                {
                    throw exceptionThrown;
                };
            }, cts.Token
        ));
        Assert.IsNotType<SshConnectionClosedException>(ex);

        Assert.Equal(exceptionThrown, ex.InnerException);
    }

    [InlineData(true)]
    [InlineData(false)]
    [Theory]
    public async Task AutoConnect(bool autoConnect)
    {
        using var client = await _sshServer.CreateClientAsync(
            configure: settings => settings.AutoConnect = autoConnect,
            connect: false
        );

        if (autoConnect)
        {
            using var sftpClient = await client.OpenSftpClientAsync();
        }
        else
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() => client.OpenSftpClientAsync());
        }
    }

    [Fact]
    public async Task AutoConnectAllowsExplicitConnectBeforeImplicitConnect()
    {
        using var client = await _sshServer.CreateClientAsync(
            configure: settings => settings.AutoConnect = true,
            connect: false
        );

        await client.ConnectAsync();

        using var sftpClient = await client.OpenSftpClientAsync();
    }

    [Fact]
    public async Task AutoConnectDisallowsExplicitConnectAfterImplicitConnect()
    {
        // If a user calls ConnectAsync, we require it to happen before performing operations.
        // If there is an issue connecting, this ConnectAsync will throw the connect exception.
        // And, its cancellation token enables cancelling the connect.
        using var client = await _sshServer.CreateClientAsync(
            configure: settings => settings.AutoConnect = true,
            connect: false
        );

        var pending = client.OpenSftpClientAsync();

        await Assert.ThrowsAsync<InvalidOperationException>(() => client.ConnectAsync());
    }

    [InlineData(true)]
    [InlineData(false)]
    [Theory]
    public async Task AutoReconnect(bool autoReconnect)
    {
        using var client = await _sshServer.CreateClientAsync(
            configure: settings => settings.AutoReconnect = autoReconnect
        );

        using var sftpClient = await client.OpenSftpClientAsync();

        client.ForceConnectionClose();

        if (autoReconnect)
        {
            using var sftpClient2 = await client.OpenSftpClientAsync();
        }
        else
        {
            await Assert.ThrowsAsync<SshConnectionClosedException>(() => client.OpenSftpClientAsync());
        }
    }

    [InlineData(true)]
    [InlineData(false)]
    [Theory]
    public async Task SshConfig_AutoConnect(bool autoConnect)
    {
        using var client = await _sshServer.CreateClientAsync(
            new SshConfigSettings()
            {
                AutoConnect = autoConnect,
                ConfigFilePaths = [ _sshServer.SshConfigFilePath ]
            },
            connect: false
        );

        if (autoConnect)
        {
            using var sftpClient = await client.OpenSftpClientAsync();
        }
        else
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() => client.OpenSftpClientAsync());
        }
    }

    [InlineData(true)]
    [InlineData(false)]
    [Theory]
    public async Task SshConfig_AutoReconnect(bool autoReconnect)
    {
        using var client = await _sshServer.CreateClientAsync(
            new SshConfigSettings()
            {
                AutoReconnect = autoReconnect,
                ConfigFilePaths = [ _sshServer.SshConfigFilePath ]
            }
        );

        using var sftpClient = await client.OpenSftpClientAsync();

        client.ForceConnectionClose();

        if (autoReconnect)
        {
            using var sftpClient2 = await client.OpenSftpClientAsync();
        }
        else
        {
            await Assert.ThrowsAsync<SshConnectionClosedException>(() => client.OpenSftpClientAsync());
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(1000)]
    public async Task SshConfig_Timeout(int msTimeout)
    {
        IPAddress address = IPAddress.Loopback;
        using var s = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        s.Bind(new IPEndPoint(address, 0));
        s.Listen();
        int port = (s.LocalEndPoint as IPEndPoint)!.Port;

        using var client = new SshClient($"user@{address}:{port}",
            new SshConfigSettings()
            {
                ConnectTimeout = TimeSpan.FromMilliseconds(msTimeout),
                ConfigFilePaths = [ _sshServer.SshConfigFilePath ]
            });

        SshConnectionException exception = await Assert.ThrowsAnyAsync<SshConnectionException>(() => client.ConnectAsync());
        Assert.IsType<TimeoutException>(exception.InnerException);
    }

    [Fact]
    public async Task SshConfig_ConnectFailure()
    {
        await Assert.ThrowsAnyAsync<SshConnectionException>(() =>
            _sshServer.CreateClientAsync(SshConfigSettings.NoConfig));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SshConfig_PostConfigure(bool mutate)
    {
        bool postConfigureCalled = false;
        var configSettings = new SshConfigSettings()
        {
            ConfigFilePaths = [ _sshServer.SshConfigFilePath ],
            PostConfigure = context =>
            {
                postConfigureCalled = true;
                Assert.False(context.IsProxy);
                Assert.NotNull(context.Settings);
                if (mutate)
                {
                    context.Settings.Port = 1;
                }
            }
        };

        if (mutate)
        {
            await Assert.ThrowsAnyAsync<SshConnectionException>(() =>
                _sshServer.CreateClientAsync(configSettings));
        }
        else
        {
            using var client = await _sshServer.CreateClientAsync(configSettings);
        }
        Assert.True(postConfigureCalled);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SshConfig_HostAuthentication(bool isCertificate)
    {
        using TempFile configFile = new TempFile(Path.GetTempFileName());
        string hostKeyAlgorithm = isCertificate ? _sshServer.KnownHostAlgorithmThatUsesCertificate : _sshServer.KnownHostAlgorithmThatDoesntUseCertificate;
        File.WriteAllText(configFile.Path,
            $"""
            IdentityFile "{_sshServer.TestUserIdentityFile}"
            UserKnownHostsFile {Path.Combine(Path.GetTempPath(), Path.GetRandomFileName())}
            HostKeyAlgorithms {hostKeyAlgorithm}
            """);
        using var _ = await _sshServer.CreateClientAsync(
            new SshConfigSettings()
            {
                HostAuthentication =
                (HostAuthenticationContext context, CancellationToken cancellationToken) =>
                {
                    Assert.Equal(KnownHostResult.Unknown, context.KnownHostResult);
                    Assert.Equal(_sshServer.ServerHost, context.ConnectionInfo.HostName);
                    Assert.Equal(_sshServer.ServerPort, context.ConnectionInfo.Port);
                    Assert.Contains(_sshServer.ServerKeySHA256FingerPrints, key => key == context.ConnectionInfo.ServerKey.Key.SHA256FingerPrint);
                    Assert.Equal(isCertificate ? _sshServer.CaSHA256FingerPrint : null, context.ConnectionInfo.ServerKey.CertificateInfo?.IssuerKey?.SHA256FingerPrint);
                    return ValueTask.FromResult(true);
                },
                ConfigFilePaths = [ configFile.Path ]
            }
        );
    }

    [Fact]
    public async Task SshConfig_Options()
    {
        var options = new SshConfigSettings()
        {
            ConfigFilePaths = [],
            Options = new Dictionary<SshConfigOption, SshConfigOptionValue>()
            {
                { SshConfigOption.Hostname, "localhost" },
                { SshConfigOption.User, _sshServer.TestUser },
                { SshConfigOption.Port, _sshServer.ServerPort.ToString() },
                { SshConfigOption.IdentityFile, _sshServer.TestUserIdentityFile },
                { SshConfigOption.StrictHostKeyChecking, "no" },
                { SshConfigOption.UserKnownHostsFile, Path.Combine(Path.GetTempPath(), Path.GetTempFileName()) },
            }
        };
        using var client = new SshClient("dummy", options);
        await client.ConnectAsync();
    }

    [Fact]
    public async Task Disconnected()
    {
        using var client = await _sshServer.CreateClientAsync();

        CancellationToken disconnected = client.Disconnected;

        client.Dispose();

        Assert.True(disconnected.IsCancellationRequested);
    }

    [Fact]
    public async Task Disconnected_WithError()
    {
        using var client = await _sshServer.CreateClientAsync();

        CancellationToken disconnected = client.Disconnected;

        client.ForceConnectionClose();

        Assert.True(disconnected.IsCancellationRequested);
        Assert.True(client.Disconnected.IsCancellationRequested);
    }

    [Fact]
    public async Task Disconnected_RequiresConnect()
    {
        using var client = await _sshServer.CreateClientAsync(connect: false);

        Assert.Throws<InvalidOperationException>(() => client.Disconnected);
    }

    [Fact]
    public async Task Disconnected_NotWhenAutoReconnect()
    {
        using var client = await _sshServer.CreateClientAsync(configure: settings => settings.AutoReconnect = true);

        Assert.Throws<InvalidOperationException>(() => client.Disconnected);
    }

    [Fact]
    public async Task Disconnected_NotAfterDispose()
    {
        using var client = await _sshServer.CreateClientAsync();

        client.Dispose();

        Assert.Throws<ObjectDisposedException>(() => client.Disconnected);
    }
}
