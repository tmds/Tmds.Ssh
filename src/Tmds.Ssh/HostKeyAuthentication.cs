// This file is part of Tmds.Ssh which is released under MIT.
// See file LICENSE for full license details.

using System.Diagnostics;
using Microsoft.Extensions.Logging;

namespace Tmds.Ssh;

sealed class HostKeyAuthentication : IHostKeyAuthentication
{
    private readonly HostAuthentication? _hostAuthentication;
    private readonly string? _updateKnownHostsFile;
    private readonly TrustedHostKeys _knownHostKeys;
    private readonly bool _hashKnownHosts;
    private readonly ILogger<SshClient> _logger;
    private readonly ConnectCancellation? _connectCancellation;
    private readonly bool _isRekey;

    public HostKeyAuthentication(TrustedHostKeys knownHostKeys, HostAuthentication? hostAuthentication, string? updateKnownHostsFile, bool hashKnownHost, ILogger<SshClient> logger, bool isRekey, ConnectCancellation? connectCancellation)
    {
        _knownHostKeys = knownHostKeys;
        _hostAuthentication = hostAuthentication;
        _updateKnownHostsFile = updateKnownHostsFile;
        _hashKnownHosts = hashKnownHost;
        _logger = logger;
        _connectCancellation = connectCancellation;
        _isRekey = isRekey;
    }

    public async ValueTask AuthenticateAsync(SshConnectionInfo connectionInfo, CancellationToken ct)
    {
        HostKey serverKey = connectionInfo.ServerKey!;
        bool hasCertificate = serverKey.CertificateInfo is not null;
#if DEBUG
        // The certificate (if present) has already been validated (expiration, matching host, ...).
        Debug.Assert(serverKey.CertificateInfo?.IsVerified != false);
#endif

        KnownHostResult result = _knownHostKeys.IsTrusted(serverKey.Key, serverKey.CertificateInfo?.IssuerKey);
        bool isTrusted = result == KnownHostResult.Trusted;

        if (isTrusted)
        {
            _logger.ServerKeyIsKnownHost(connectionInfo.HostName, serverKey.Key.Type, serverKey.Key.SHA256FingerPrint);
            return;
        }
        else if (result == KnownHostResult.Revoked)
        { }
        else
        {
            if (_hostAuthentication is not null)
            {
                var ctx = new HostAuthenticationContext(result, connectionInfo, _isRekey, _connectCancellation);
                try
                {
                    isTrusted = await _hostAuthentication(ctx, ct);
                }
                catch (Exception e) when (_isRekey is false && e is not OperationCanceledException)
                {
                    throw SshConnectFailedException.FromUserCallback("host key authentication callback", e, connectionInfo);
                }
                _connectCancellation?.ResumeTimeout();
                if (isTrusted)
                {
                    _logger.ServerKeyIsApproved(serverKey.Key.Type, serverKey.Key.SHA256FingerPrint);

                    // Don't update for certificates.
                    if (!hasCertificate)
                    {
                        if (!string.IsNullOrEmpty(_updateKnownHostsFile))
                        {
                            PublicKey publicKey = serverKey.Key;
                            try
                            {
                                KnownHostsFile.AddKnownHost(_updateKnownHostsFile, connectionInfo.HostName, connectionInfo.Port, publicKey, _hashKnownHosts);
                                _logger.ServerKeyAddKnownHost(connectionInfo.HostName, publicKey.Type, publicKey.SHA256FingerPrint, _updateKnownHostsFile);
                            }
                            catch (Exception ex)
                            {
                                // Persisting the key is best-effort: the server key is already
                                // trusted, so a failure to write it must not fail the connection.
                                _logger.CanNotUpdateKnownHostsFile(_updateKnownHostsFile, ex.Message);
                            }
                        }
                    }

                    return;
                }
            }
        }

        Debug.Assert(!isTrusted);
        HostCertificateInfo? certInfo = serverKey.CertificateInfo;
        PublicKey? issuerKey = certInfo?.IssuerKey;
        string signedByCA = issuerKey is null ? "" : $" (signed by CA {issuerKey.Type} SHA256:{issuerKey.SHA256FingerPrint} with id '{certInfo!.Identifier}' and serial '{certInfo.SerialNumber}')";
        bool isRevoked = result == KnownHostResult.Revoked;
        string keyDescription = $"The host key of '{connectionInfo.HostName}:{connectionInfo.Port}' ({serverKey.Key.Type} SHA256:{serverKey.Key.SHA256FingerPrint}{signedByCA})";
        string message = isRevoked
            ? $"{keyDescription} is revoked."
            : $"{keyDescription} is not trusted. Trust the key, for example by adding it to the known hosts, to connect to this server.";
        throw new SshConnectFailedException(ConnectFailedReason.UntrustedPeer, message, connectionInfo);
    }
}
