// This file is part of Tmds.Ssh which is released under MIT.
// See file LICENSE for full license details.

using Microsoft.Extensions.Logging;

namespace Tmds.Ssh;

partial class UserAuthentication
{
    // https://datatracker.ietf.org/doc/html/rfc4252 - Password Authentication Method: "password"
    public sealed class PasswordAuth
    {
        public static async Task<AuthResult> TryAuthenticate(PasswordCredential passwordCredential, UserAuthContext context, SshConnectionInfo connectionInfo, ILogger<SshClient> logger, ConnectCancellation connectCancellation)
        {
            CancellationToken ct = connectCancellation.Token;
            int attempt = 0;
            while (true)
            {
                var ctx = new PasswordPromptContext(connectionInfo, ++attempt, connectCancellation);
                string? password;
                try
                {
                    password = await passwordCredential.GetPasswordAsync(ctx, ct).ConfigureAwait(false);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    throw SshConnectFailedException.FromUserCallback("password prompt handler", e, connectionInfo);
                }
                connectCancellation.ResumeTimeout();

                if (password is null)
                {
                    return attempt == 1 ? AuthResult.Skipped : AuthResult.Failure;
                }

                context.StartAuth(AlgorithmNames.Password);

                logger.PasswordAuth();

                {
                    using var userAuthMsg = CreatePasswordRequestMessage(context.SequencePool, context.UserName, password);
                    await context.SendPacketAsync(userAuthMsg.Move(), ct).ConfigureAwait(false);
                }

                AuthResult result = await context.ReceiveAuthResultAsync(ct).ConfigureAwait(false);
                // Stop after a bounded number of attempts so a server that keeps rejecting
                // cannot keep the client in an authentication loop forever.
                if (result == AuthResult.Failure && attempt < Constants.MaxAuthAttempts)
                {
                    continue;
                }
                return result;
            }
        }

        private static Packet CreatePasswordRequestMessage(SequencePool sequencePool, string userName, string password)
        {
            using var packet = sequencePool.RentPacket();
            var writer = packet.GetWriter();
            writer.WriteMessageId(MessageId.SSH_MSG_USERAUTH_REQUEST);
            writer.WriteString(userName);
            writer.WriteString("ssh-connection");
            writer.WriteString("password");
            writer.WriteBoolean(false);
            writer.WriteString(password);
            return packet.Move();
        }
   }
}