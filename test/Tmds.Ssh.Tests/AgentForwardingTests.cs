using Xunit;

namespace Tmds.Ssh.Tests;

[Collection(nameof(SshServerCollection))]
public class AgentForwardingTests
{
    private readonly SshServer _sshServer;

    public AgentForwardingTests(SshServer sshServer)
    {
        _sshServer = sshServer;
    }

    [Fact]
    public async Task NotForwardedByDefault()
    {
        using var client = await _sshServer.CreateClientAsync();

        using var process = await client.ExecuteAsync("echo \"SSH_AUTH_SOCK=[$SSH_AUTH_SOCK]\"");
        (string stdout, _) = await process.ReadToEndAsStringAsync();

        Assert.Contains("SSH_AUTH_SOCK=[]", stdout);
    }

    [Fact]
    public async Task ForwardsToLocalAgent()
    {
        using var agent = new LocalSshAgent();
        agent.Start();
        agent.Add(_sshServer.TestUserIdentityFile);

        using var client = await _sshServer.CreateClientAsync(settings =>
        {
            settings.ForwardAgent = ForwardMode.Request;
            settings.ForwardAgentAddress = agent.Address;
        });

        // The server sets SSH_AUTH_SOCK when it accepts the forwarding request.
        {
            using var process = await client.ExecuteAsync("echo \"SSH_AUTH_SOCK=[$SSH_AUTH_SOCK]\"");
            (string stdout, _) = await process.ReadToEndAsStringAsync();

            Assert.DoesNotContain("SSH_AUTH_SOCK=[]", stdout);
        }

        // The remote process can list the keys of the local agent.
        {
            using var process = await client.ExecuteAsync("ssh-add -l");
            (string stdout, string stderr) = await process.ReadToEndAsStringAsync();
            int exitCode = await process.GetExitCodeAsync();

            Assert.True(exitCode == 0, $"ssh-add -l failed: {stdout}{stderr}");
            Assert.Contains("SHA256:", stdout);
        }
    }

    [Fact]
    public async Task NotForwardedWhenAgentIsNotAvailable()
    {
        // There is no agent at this address.
        string address = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());

        using var client = await _sshServer.CreateClientAsync(settings =>
        {
            settings.ForwardAgent = ForwardMode.Request;
            settings.ForwardAgentAddress = address;
        });

        // We don't announce forwarding to the server, so it doesn't set SSH_AUTH_SOCK.
        using var process = await client.ExecuteAsync("echo \"SSH_AUTH_SOCK=[$SSH_AUTH_SOCK]\"");
        (string stdout, _) = await process.ReadToEndAsStringAsync();

        Assert.Contains("SSH_AUTH_SOCK=[]", stdout);
    }

    [Fact]
    public async Task SessionBindIsAcceptedByAgent()
    {
        // Verifies the 'session-bind@openssh.com' request we send on forwarded agent
        // connections is accepted, which means its signature verifies against the host key.
        // Use the container's ssh-agent to support key types that may not be supported by the host ssh-agent yet.
        using var agent = new LocalSshAgent(_sshServer.ContainerImageName);
        agent.Start();
        agent.Add(_sshServer.TestUserIdentityFile);

        using var client = await _sshServer.CreateClientAsync();

        using var sshAgent = new SshAgent(new SequencePool());
        await sshAgent.ConnectAsync(agent.Address, default);
        bool bound = await sshAgent.TryBindSessionAsync(client.ConnectionInfo, isForwarding: true, default);

        Assert.True(bound);
    }
}
