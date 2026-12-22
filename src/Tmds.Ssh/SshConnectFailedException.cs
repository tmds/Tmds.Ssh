// This file is part of Tmds.Ssh which is released under MIT.
// See file LICENSE for full license details.

namespace Tmds.Ssh;

/// <summary>
/// Exception thrown when the connection could not be established.
/// </summary>
public class SshConnectFailedException : SshConnectionException
{
    /// <summary>
    /// Gets information about the connection.
    /// </summary>
    public SshConnectionInfo ConnectionInfo { get; }

    /// <summary>
    /// Gets the reason the connection could not be established.
    /// </summary>
    public ConnectFailedReason Reason { get; }

    internal SshConnectFailedException(ConnectFailedReason reason, string description, SshConnectionInfo connectionInfo, Exception inner)
        : base(description, inner)
    {
        ConnectionInfo = connectionInfo;
        Reason = reason;
    }

    internal SshConnectFailedException(ConnectFailedReason reason, string description, SshConnectionInfo connectionInfo)
        : base(description)
    {
        ConnectionInfo = connectionInfo;
        Reason = reason;
    }

    internal static SshConnectFailedException FromUserCallback(string callbackName, Exception exception, SshConnectionInfo connectionInfo)
        => new(ConnectFailedReason.Unexpected, $"The {callbackName} threw an exception: {exception.Message}", connectionInfo, exception);
}
