// This file is part of Tmds.Ssh which is released under MIT.
// See file LICENSE for full license details.

namespace Tmds.Ssh;

/// <summary>
/// The reason the connection could not be established.
/// </summary>
/// <remarks>
/// <para>
/// The documentation of each value describes whether establishing a new connection may succeed:
/// some values describe a (potentially transient) failure that may no longer occur when the
/// connect operation is retried without making any changes, while others describe a failure
/// that keeps occurring until its cause is addressed, for example by updating the settings
/// of the client or the server.
/// </para>
/// </remarks>
public enum ConnectFailedReason
{
    /// <summary>
    /// An unexpected exception occurred.
    /// Retrying is unlikely to help.
    /// Inspect <see cref="System.Exception.InnerException" /> for details.
    /// </summary>
    Unexpected,

    /// <summary>
    /// Unable to negotiate keys with the peer, for example because the client and the server
    /// have no algorithm in common, or the server's host key failed the client's validation.
    /// Retrying does not help: the settings of the client or the server must be updated first,
    /// for example to enable an algorithm both support.
    /// </summary>
    KeyExchangeFailed,

    /// <summary>
    /// Key exchange failed because the peer is not trusted.
    /// Retrying does not help: the peer's host key must be trusted first, for example by
    /// adding it to the known hosts.
    /// </summary>
    UntrustedPeer,

    /// <summary>
    /// The authentication failed, or the server closed the connection during authentication,
    /// for example because the maximum number of authentication attempts was exceeded.
    /// Retrying does not help: credentials the server accepts are required.
    /// </summary>
    AuthenticationFailed,

    /// <summary>
    /// The <see cref="SshClientSettings.ConnectTimeout"/> elapsed.
    /// Retrying may help when the failure is transient, for example when the server was unavailable.
    /// If the server is consistently slow to respond, the connect timeout must be increased.
    /// </summary>
    Timeout,

    /// <summary>
    /// The underlying network connection failed, for example because the host name could not
    /// be resolved, the connection was refused, or the connection was lost or closed while
    /// establishing the connection.
    /// Retrying may help when the failure is transient. Otherwise, the failure must be addressed,
    /// for example by correcting the host name or the port, or the network path to the server.
    /// </summary>
    NetworkFailed,

    /// <summary>
    /// The server sent an SSH message the client cannot process, for example an
    /// unsupported protocol version string.
    /// Retrying is unlikely to help. This can indicate the endpoint is not an SSH server,
    /// or the server does not implement the SSH protocol as the client expects.
    /// </summary>
    ProtocolError,

    /// <summary>
    /// The connect operation was aborted because the connection was closed by the user,
    /// for example by disposing the <see cref="SshClient"/> while it was connecting.
    /// The connection can be established by starting a new connect operation.
    /// </summary>
    ConnectionAborted,
}
