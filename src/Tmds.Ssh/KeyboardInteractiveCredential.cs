// This file is part of Tmds.Ssh which is released under MIT.
// See file LICENSE for full license details.

namespace Tmds.Ssh;

/// <summary>
/// Delegate for answering the prompts of a keyboard-interactive authentication round.
/// </summary>
/// <param name="context">The keyboard-interactive prompt context.</param>
/// <param name="cancellationToken">Token to cancel the operation.</param>
/// <returns>
/// The answers to <see cref="KeyboardInteractiveContext.Prompts"/>, in the same order,
/// or <see langword="null"/> to stop keyboard-interactive authentication.
/// </returns>
public delegate ValueTask<IReadOnlyList<string>?> KeyboardInteractivePromptHandler(KeyboardInteractiveContext context, CancellationToken cancellationToken);

/// <summary>
/// Credential for keyboard-interactive authentication.
/// </summary>
public sealed class KeyboardInteractiveCredential : Credential
{
    private readonly KeyboardInteractivePromptHandler _promptHandler;

    internal ValueTask<IReadOnlyList<string>?> GetResponsesAsync(KeyboardInteractiveContext ctx, CancellationToken ct) => _promptHandler(ctx, ct);

    /// <summary>
    /// Creates a keyboard-interactive credential with a prompt handler.
    /// </summary>
    /// <param name="promptHandler">The <see cref="KeyboardInteractivePromptHandler"/> callback.</param>
    public KeyboardInteractiveCredential(KeyboardInteractivePromptHandler promptHandler)
    {
        ArgumentNullException.ThrowIfNull(promptHandler);
        _promptHandler = promptHandler;
    }
}

/// <summary>
/// Context for keyboard-interactive prompts.
/// </summary>
public struct KeyboardInteractiveContext
{
    private readonly ConnectCancellation? _connectCancellation;

    /// <summary>
    /// Gets the SSH connection information.
    /// </summary>
    public SshConnectionInfo ConnectionInfo { get; }

    /// <summary>
    /// Gets the title of the prompt round.
    /// </summary>
    /// <remarks>
    /// The title is server-controlled text, often empty. Control characters are escaped; carriage returns are removed.
    /// </remarks>
    public string Title { get; }

    /// <summary>
    /// Gets the instruction of the prompt round.
    /// </summary>
    /// <remarks>
    /// The instruction is server-controlled text that may explain the prompts, often empty. Control characters are escaped; carriage returns are removed.
    /// </remarks>
    public string Instruction { get; }

    /// <summary>
    /// Gets the prompts the server requests answers to. May be empty.
    /// </summary>
    /// <remarks>
    /// An empty list carries information for the user in <see cref="Title"/> and <see cref="Instruction"/>;
    /// the handler returns an empty list of answers for such rounds.
    /// </remarks>
    public IReadOnlyList<PromptItem> Prompts { get; }

    /// <summary>
    /// Gets the round number (1-based) within the current authentication attempt.
    /// </summary>
    /// <remarks>
    /// A server may ask for input in multiple rounds. The round number resets to 1 when a new
    /// <see cref="Attempt"/> starts.
    /// </remarks>
    public int Round { get; }

    /// <summary>
    /// Gets the attempt number (1-based).
    /// </summary>
    /// <remarks>
    /// The library starts a new attempt when the server rejects a previous one, for example when an
    /// answer was incorrect. Each attempt restarts the server-side conversation and <see cref="Round"/>
    /// starts at 1 again. The handler stops retrying by returning <see langword="null"/>; the library
    /// limits the number of failed attempts to a maximum of 16.
    /// </remarks>
    public int Attempt { get; }

    /// <summary>
    /// Returns whether this prompt is non-interactive.
    /// </summary>
    /// <remarks>
    /// Returns <see langword="true"/> when the connection is non-interactive or when the connection is an implicit connect (including automatic reconnects).
    /// When <see langword="true"/>, the <see cref="KeyboardInteractivePromptHandler"/> delegate mustn't make interactive prompts.
    /// </remarks>
    public bool IsNonInteractive => ConnectionInfo.IsNonInteractive;

    /// <summary>
    /// Suspends the connect timeout so it does not expire while waiting for user interaction.
    /// </summary>
    public void SuspendConnectTimeout() => _connectCancellation?.SuspendTimeout();

    /// <summary>
    /// Resumes the connect timeout after it was suspended.
    /// </summary>
    public void ResumeConnectTimeout() => _connectCancellation?.ResumeTimeout();

    internal KeyboardInteractiveContext(SshConnectionInfo connectionInfo, string title, string instruction, IReadOnlyList<PromptItem> prompts, int round, int attempt, ConnectCancellation connectCancellation)
    {
        ConnectionInfo = connectionInfo;
        Title = title;
        Instruction = instruction;
        Prompts = prompts;
        Round = round;
        Attempt = attempt;
        _connectCancellation = connectCancellation;
    }

    /// <summary>
    /// A prompt from the server.
    /// </summary>
    public readonly struct PromptItem
    {
        /// <summary>
        /// Gets the prompt text. Server-controlled, control characters are escaped; carriage returns are removed.
        /// </summary>
        public string Text { get; init; }

        /// <summary>
        /// Gets whether the answer should be treated as a secret (for example, masked when entered by a user).
        /// </summary>
        public bool IsSecret { get; init; }
    }
}
