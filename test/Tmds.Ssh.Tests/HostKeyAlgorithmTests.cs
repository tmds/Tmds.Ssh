using Xunit;

namespace Tmds.Ssh.Tests;

[Collection(nameof(SshServerCollection))]
public class HostKeyAlgorithmTests
{
    private readonly SshServer _sshServer;

    public HostKeyAlgorithmTests(SshServer sshServer)
    {
        _sshServer = sshServer;
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public async Task ConnectWithHostKeyAlgorithm(string algorithm)
    {
        using var _ = await _sshServer.CreateClientAsync(
            settings => settings.ServerHostKeyAlgorithms = [ algorithm ]
        );
    }

    [Theory]
    [MemberData(nameof(CertificateAlgorithms))]
    public async Task ConnectWithHostKeyAlgorithmCertificateAuth(string algorithm)
    {
        string hostPattern = $"[{_sshServer.ServerHost}]:{_sshServer.ServerPort}";
        using TempFile knownHostsFile = new TempFile(Path.Combine(Path.GetTempPath(), Path.GetRandomFileName()));
        string caKeys = string.Join("\n",
            $"@cert-authority {hostPattern} {File.ReadAllText(_sshServer.CAPubFile).Trim()}",
            $"@cert-authority {hostPattern} {File.ReadAllText(_sshServer.CAEd25519PubFile).Trim()}",
            $"@cert-authority {hostPattern} {File.ReadAllText(_sshServer.CAEcdsaPubFile).Trim()}",
            $"@cert-authority {hostPattern} {File.ReadAllText(_sshServer.CAMlDsa44Ed25519PubFile).Trim()}");
        File.WriteAllText(knownHostsFile.Path, caKeys);
        using var _ = await _sshServer.CreateClientAsync(
            settings =>
            {
                settings.ServerHostKeyAlgorithms = [ algorithm ];
                settings.UserKnownHostsFilePaths = [ knownHostsFile.Path ];
            }
        );
    }

    [Theory]
    [MemberData(nameof(CertificateAlgorithms))]
    public async Task ConnectWithCertificateAuthority(string certAlgorithm)
    {
        string caFile = CaFileForCertAlgorithm(certAlgorithm);
        string hostPattern = $"[{_sshServer.ServerHost}]:{_sshServer.ServerPort}";
        using TempFile knownHostsFile = new TempFile(Path.Combine(Path.GetTempPath(), Path.GetRandomFileName()));
        File.WriteAllText(knownHostsFile.Path, $"@cert-authority {hostPattern} {File.ReadAllText(caFile).Trim()}");
        using var _ = await _sshServer.CreateClientAsync(
            settings =>
            {
                settings.ServerHostKeyAlgorithms = [ certAlgorithm ];
                settings.UserKnownHostsFilePaths = [ knownHostsFile.Path ];
            }
        );
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public async Task ConnectWithHostKeyAlgorithmSkipsUnknown(string algorithm)
    {
        using var _ = await _sshServer.CreateClientAsync(
            settings => settings.ServerHostKeyAlgorithms = [ "dummy-algorithm", algorithm ]
        );
    }

    [Fact]
    public async Task ConnectWithHostKeyAlgorithmFailsWhenNoSupported()
    {
        await Assert.ThrowsAnyAsync<SshConnectionException>(() =>
            _sshServer.CreateClientAsync(
                settings => settings.ServerHostKeyAlgorithms = [ "dummy-algorithm" ]
            ));
    }

    public static IEnumerable<object[]> Algorithms =>
        SshClientSettings.SupportedServerHostKeyAlgorithms.Select(algorithm => new object[] { algorithm.ToString() });

    public static IEnumerable<object[]> CertificateAlgorithms =>
        SshClientSettings.SupportedServerHostKeyAlgorithms.Where(name => AlgorithmNames.IsCertAlgorithm(name)).Select(algorithm => new object[] { algorithm.ToString() });

    // Maps a host certificate algorithm to the public key file of the single CA that
    // signed the server's host certificate for that algorithm. Throws for unmapped
    // algorithms so that a newly added certificate algorithm must be given a CA here.
    private static string CaFileForCertAlgorithm(string certAlgorithm)
        => certAlgorithm switch
        {
            "ecdsa-sha2-nistp256-cert-v01@openssh.com" => "sshd_container/ca.pub",
            "ssh-mldsa44-ed25519-cert" => "sshd_container/ca.pub",
            "rsa-sha2-512-cert-v01@openssh.com" => "sshd_container/ca.pub",
            "rsa-sha2-256-cert-v01@openssh.com" => "sshd_container/ca.pub",
            "ecdsa-sha2-nistp384-cert-v01@openssh.com" => "sshd_container/ca_ed25519.pub",
            "ecdsa-sha2-nistp521-cert-v01@openssh.com" => "sshd_container/ca_ecdsa.pub",
            "ssh-ed25519-cert-v01@openssh.com" => "sshd_container/ca_mldsa44_ed25519.pub",
            _ => throw new ArgumentException($"No CA mapping for certificate algorithm '{certAlgorithm}'.", nameof(certAlgorithm)),
        };
}
