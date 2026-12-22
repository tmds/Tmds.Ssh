// This file is part of Tmds.Ssh which is released under MIT.
// See file LICENSE for full license details.

namespace Tmds.Ssh;

/// <summary>
/// The reason the connection could not be established.
/// </summary>
public enum ConnectFailedReason
{
    /// <summary>
    /// An unexpected exception occurred.
    /// </summary>
    Unexpected,

    /// <summary>
    /// Unable to negotiate keys with the peer.
    /// </summary>
    KeyExchangeFailed,

    /// <summary>
    /// Key exchange failed because the peer is not trusted.
    /// </summary>
    UntrustedPeer,

    /// <summary>
    /// The authentication failed, or the server closed the connection during authentication,
    /// for example because the maximum number of authentication attempts was exceeded.
    /// </summary>
    AuthenticationFailed,

    /// <summary>
    /// The <see cref="SshClientSettings.ConnectTimeout"/> elapsed.
    /// </summary>
    Timeout,

    /// <summary>
    /// The underlying network connection failed, for example because the host name could not
    /// be resolved, the connection was refused, or the connection was lost or closed while
    /// establishing the connection.
    /// </summary>
    NetworkFailed,

    /// <summary>
    /// The server sent an SSH message the client cannot process, for example an
    /// unsupported protocol version string.
    /// </summary>
    ProtocolError,

    /// <summary>
    /// The connect operation was aborted because the connection was closed by the user,
    /// for example by disposing the <see cref="SshClient"/> while it was connecting.
    /// </summary>
    ConnectionAborted,
}
