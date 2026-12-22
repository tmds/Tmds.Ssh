// This file is part of Tmds.Ssh which is released under MIT.
// See file LICENSE for full license details.

namespace Tmds.Ssh;

// Thrown when the peer closes the TCP connection without sending an SSH_MSG_DISCONNECT,
// for example the SSH server or an intermediate proxy.
class ConnectionClosedException : SshConnectionException
{
    public ConnectionClosedException(string message) : base(message) { }
}
