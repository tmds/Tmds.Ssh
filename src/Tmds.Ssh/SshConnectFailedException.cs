// This file is part of Tmds.Ssh which is released under MIT.
// See file LICENSE for full license details.

namespace Tmds.Ssh;

/// <summary>
/// Exception thrown when the connection could not be established.
/// </summary>
/// <remarks>
/// <para>
/// The <see cref="Reason"/> property describes why the connection could not be established.
/// Its documentation explains whether retrying the connect operation may succeed, or whether
/// the cause must be addressed first, for example by updating the settings.
/// </para>
/// <para>
/// The <see cref="System.Exception.InnerException" /> property may contain more details
/// about the failure.
/// </para>
/// </remarks>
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
