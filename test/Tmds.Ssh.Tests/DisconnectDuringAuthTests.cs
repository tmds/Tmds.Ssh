using Xunit;
using Xunit.Sdk;

namespace Tmds.Ssh.Tests;

// A server with sshd's default MaxAuthTries (6). The container image raises MaxAuthTries
// to 32 so tests can exercise the library's own retry cap (see LibraryCapsFailedAttempts).
// This server lowers it back to 6 so the server disconnects during authentication.
// sshd uses the first obtained value for MaxAuthTries, and the drop-in directory is
// processed in lexical order, so this config (10-custom.conf) takes precedence over
// the image's 99-max-auth-tries.conf.
public class MaxAuthTriesSshServer : SshServer
{
    public const string Config =
        """
        UsePAM yes
        PasswordAuthentication yes
        KbdInteractiveAuthentication yes
        MaxAuthTries 6
        """;

    public MaxAuthTriesSshServer(IMessageSink messageSink) : base(Config, messageSink)
    { }
}

[CollectionDefinition(nameof(MaxAuthTriesSshServerCollection))]
public class MaxAuthTriesSshServerCollection : ICollectionFixture<MaxAuthTriesSshServer>
{
    // This class has no code, and is never created. Its purpose is simply
    // to be the place to apply [CollectionDefinition] and all the
    // ICollectionFixture<> interfaces.
}

[Collection(nameof(MaxAuthTriesSshServerCollection))]
public class DisconnectDuringAuthTests
{
    private readonly MaxAuthTriesSshServer _sshServer;

    public DisconnectDuringAuthTests(MaxAuthTriesSshServer sshServer)
    {
        _sshServer = sshServer;
    }

    [Fact]
    public async Task PasswordAuthServerDisconnect()
    {
        // After MaxAuthTries failed attempts, sshd sends SSH_MSG_DISCONNECT
        // ("Too many authentication failures") instead of another
        // SSH_MSG_USERAUTH_FAILURE. The client must surface the disconnect's
        // reason code and description instead of a protocol error (issue #554).
        var settings = _sshServer.CreateSshClientSettings(settings =>
        {
            settings.Credentials = [ new PasswordCredential((ctx, ct) => ValueTask.FromResult<string?>("wrong")) ];
        });
        using var client = new SshClient(settings);

        var exception = await Assert.ThrowsAsync<SshConnectFailedException>(() => client.ConnectAsync());

        Assert.Equal(ConnectFailedReason.AuthenticationFailed, exception.Reason);
        Assert.Contains("Too many authentication failures", exception.Message);
        var disconnectException = Assert.IsType<DisconnectException>(exception.InnerException);
        // OpenSSH's sshpkt_disconnect uses SSH2_DISCONNECT_PROTOCOL_ERROR as the reason code.
        Assert.Equal(DisconnectReason.ProtocolError, disconnectException.Reason);
        Assert.Contains("Too many authentication failures", disconnectException.Message);
    }

    [Fact]
    public async Task KeyboardInteractiveAuthServerDisconnect()
    {
        _sshServer.ConfigurePamHandler("prompt:0:Password:secret");

        var settings = _sshServer.CreateSshClientSettings(settings =>
        {
            settings.Credentials = [ new KeyboardInteractiveCredential((ctx, ct) =>
                ValueTask.FromResult<IReadOnlyList<string>?>(["wrong"])) ];
        });
        using var client = new SshClient(settings);

        var exception = await Assert.ThrowsAsync<SshConnectFailedException>(() => client.ConnectAsync());

        Assert.Equal(ConnectFailedReason.AuthenticationFailed, exception.Reason);
        Assert.Contains("Too many authentication failures", exception.Message);
        var disconnectException = Assert.IsType<DisconnectException>(exception.InnerException);
        // OpenSSH's sshpkt_disconnect uses SSH2_DISCONNECT_PROTOCOL_ERROR as the reason code.
        Assert.Equal(DisconnectReason.ProtocolError, disconnectException.Reason);
        Assert.Contains("Too many authentication failures", disconnectException.Message);
    }
}
