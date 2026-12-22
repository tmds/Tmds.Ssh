// This file is part of Tmds.Ssh which is released under MIT.
// See file LICENSE for full license details.

using Microsoft.Extensions.Logging;

namespace Tmds.Ssh;

partial class UserAuthentication
{
    // https://datatracker.ietf.org/doc/html/rfc4256 - Generic Message Exchange Authentication for the SSH Connection Protocol: "keyboard-interactive"
    public sealed class KeyboardInteractiveAuth
    {
        public static async Task<AuthResult> TryAuthenticate(KeyboardInteractiveCredential credential, UserAuthContext context, SshConnectionInfo connectionInfo, ILogger<SshClient> logger, ConnectCancellation connectCancellation)
        {
            CancellationToken ct = connectCancellation.Token;
            int attempt = 0;
            while (true)
            {
                attempt++;

                context.StartAuth(AlgorithmNames.KeyboardInteractive);

                logger.KeyboardInteractiveAuth();

                {
                    using var userAuthMsg = CreateUserAuthRequestMessage(context.SequencePool, context.UserName);
                    await context.SendPacketAsync(userAuthMsg.Move(), ct).ConfigureAwait(false);
                }

                // The server answers with one or more INFO_REQUEST rounds followed by SUCCESS or FAILURE.
                bool infoRequestSeen = false;
                int round = 0;
                AuthResult failureResult = AuthResult.Failure;
                bool retry = false;
                while (true)
                {
                    using Packet response = await context.ReceivePacketAsync(ct).ConfigureAwait(false);
                    MessageId messageId = response.MessageId!.Value;

                    if (messageId == MessageId.SSH_MSG_USERAUTH_INFO_REQUEST)
                    {
                        infoRequestSeen = true;
                        round++;

                        AuthResult abandonResult = await HandleInfoRequestAsync(credential, context, connectionInfo, connectCancellation, response, round, attempt, ct).ConfigureAwait(false);
                        if (abandonResult != AuthResult.None)
                        {
                            // Ensure the context is failed also when we stopped due to the handler
                            // abandoning the method or the server violating a limit instead of
                            // receiving SSH_MSG_USERAUTH_FAILURE from the server.
                            context.SetFailed();
                            return abandonResult;
                        }
                    }
                    else if (messageId == MessageId.SSH_MSG_USERAUTH_FAILURE)
                    {
                        failureResult = context.AuthResult;
                        if (failureResult == AuthResult.Partial)
                        {
                            return failureResult;
                        }
                        retry = infoRequestSeen && failureResult == AuthResult.Failure && attempt < Constants.MaxAuthAttempts;
                        break;
                    }
                    else if (messageId == MessageId.SSH_MSG_USERAUTH_SUCCESS)
                    {
                        return AuthResult.Success;
                    }
                    else
                    {
                        ThrowHelper.ThrowProtocolUnexpectedMessageId(messageId);
                        return AuthResult.Failure;
                    }
                }

                if (!retry)
                {
                    return failureResult;
                }
            }
        }

        // Returns AuthResult.None when the round was answered.
        private static async ValueTask<AuthResult> HandleInfoRequestAsync(KeyboardInteractiveCredential credential, UserAuthContext context, SshConnectionInfo connectionInfo, ConnectCancellation connectCancellation, ReadOnlyPacket packet, int round, int attempt, CancellationToken ct)
        {
            if (round > Constants.MaxKbdIntRoundsPerAttempt)
            {
                return AuthResult.Failure;
            }

            /*
                byte      SSH_MSG_USERAUTH_INFO_REQUEST
                string    name
                string    instruction
                string    language tag
                uint32    num-prompts
                string    prompt[1]
                boolean   echo[1]
            */
            var reader = packet.GetReader();
            reader.ReadMessageId(MessageId.SSH_MSG_USERAUTH_INFO_REQUEST);
            string title = UserAuthContext.EscapeControlCharacters(reader.ReadUtf8String());
            string instruction = UserAuthContext.EscapeControlCharacters(reader.ReadUtf8String());
            reader.SkipString(); // language tag
            uint numPrompts = reader.ReadUInt32();
            if (numPrompts > Constants.MaxKbdIntPromptsPerRound)
            {
                return AuthResult.Failure;
            }

            var prompts = new KeyboardInteractiveContext.PromptItem[numPrompts];
            for (int i = 0; i < prompts.Length; i++)
            {
                string text = reader.ReadUtf8String();
                bool echo = reader.ReadBoolean();
                if (text.Length == 0)
                {
                    // RFC 4256 section 3.2: prompt must not be empty.
                    return AuthResult.Failure;
                }
                prompts[i] = new() { Text = UserAuthContext.EscapeControlCharacters(text), IsSecret = !echo };
            }
            reader.ReadEnd();

            var promptContext = new KeyboardInteractiveContext(connectionInfo, title, instruction, prompts, round, attempt, connectCancellation);
            IReadOnlyList<string>? responses;
            try
            {
                responses = await credential.GetResponsesAsync(promptContext, ct).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                throw SshConnectFailedException.FromUserCallback("keyboard-interactive prompt handler", e, connectionInfo);
            }
            connectCancellation.ResumeTimeout();

            if (responses is null)
            {
                // The handler stops the method; whether it counts as skipped or failed
                // depends on whether it already answered a round.
                return attempt == 1 && round == 1 ? AuthResult.Skipped : AuthResult.Failure;
            }

            if (responses.Count != prompts.Length)
            {
                ThrowHelper.ThrowKeyboardInteractiveResponseCountMismatch(responses.Count, prompts.Length);
            }

            {
                using var responseMsg = CreateInfoResponseMessage(context.SequencePool, responses);
                await context.SendPacketAsync(responseMsg.Move(), ct).ConfigureAwait(false);
            }

            return AuthResult.None;
        }

        private static Packet CreateUserAuthRequestMessage(SequencePool sequencePool, string userName)
        {
            /*
                byte      SSH_MSG_USERAUTH_REQUEST
                string    user name
                string    service name
                string    "keyboard-interactive"
                string    language tag
                string    submethods
            */
            using var packet = sequencePool.RentPacket();
            var writer = packet.GetWriter();
            writer.WriteMessageId(MessageId.SSH_MSG_USERAUTH_REQUEST);
            writer.WriteString(userName);
            writer.WriteString("ssh-connection");
            writer.WriteString("keyboard-interactive");
            writer.WriteString("");  // language tag
            writer.WriteString("");  // submethods
            return packet.Move();
        }

        private static Packet CreateInfoResponseMessage(SequencePool sequencePool, IReadOnlyList<string> responses)
        {
            /*
                byte      SSH_MSG_USERAUTH_INFO_RESPONSE
                uint32    num-responses
                string    response[1]
            */
            using var packet = sequencePool.RentPacket();
            var writer = packet.GetWriter();
            writer.WriteMessageId(MessageId.SSH_MSG_USERAUTH_INFO_RESPONSE);
            writer.WriteUInt32((uint)responses.Count);
            for (int i = 0; i < responses.Count; i++)
            {
                writer.WriteString(responses[i]);
            }
            return packet.Move();
        }
    }
}
