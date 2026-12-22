using Xunit;
using Xunit.Sdk;

namespace Tmds.Ssh.Tests;

public class KeyboardInteractiveSshServer : SshServer
{
    public const string Config =
        """
        UsePAM yes
        PasswordAuthentication no
        KbdInteractiveAuthentication yes
        """;

    public KeyboardInteractiveSshServer(IMessageSink messageSink) : base(Config, messageSink)
    { }
}

[CollectionDefinition(nameof(KeyboardInteractiveSshServerCollection))]
public class KeyboardInteractiveSshServerCollection : ICollectionFixture<KeyboardInteractiveSshServer>
{
    // This class has no code, and is never created. Its purpose is simply
    // to be the place to apply [CollectionDefinition] and all the
    // ICollectionFixture<> interfaces.
}

public class MultiFactorAuthSshServer : SshServer
{
    public const string Config =
        """
        UsePAM yes
        PasswordAuthentication no
        KbdInteractiveAuthentication yes
        AuthenticationMethods publickey,keyboard-interactive
        """;

    public MultiFactorAuthSshServer(IMessageSink messageSink) : base(Config, messageSink)
    { }
}

[CollectionDefinition(nameof(MultiFactorAuthSshServerCollection))]
public class MultiFactorAuthSshServerCollection : ICollectionFixture<MultiFactorAuthSshServer>
{
    // This class has no code, and is never created. Its purpose is simply
    // to be the place to apply [CollectionDefinition] and all the
    // ICollectionFixture<> interfaces.
}

[Collection(nameof(KeyboardInteractiveSshServerCollection))]
public class KeyboardInteractiveTests
{
    private readonly KeyboardInteractiveSshServer _sshServer;

    public KeyboardInteractiveTests(KeyboardInteractiveSshServer sshServer)
    {
        _sshServer = sshServer;
    }

    private SshClientSettings CreateSettings(KeyboardInteractivePromptHandler handler, params Credential[] extraCredentials)
        => _sshServer.CreateSshClientSettings(settings =>
        {
            settings.Credentials = [ new KeyboardInteractiveCredential(handler), .. extraCredentials ];
        });

    // sshd ends a successful PAM conversation with a final INFO_REQUEST that has zero prompts
    // (the 'ack' round that completes the exchange). Handlers answer it with an empty list.

    [Fact]
    public async Task SingleRound()
    {
        _sshServer.ConfigurePamHandler("prompt:0:Password:secret");
        List<(int Round, int Count)> rounds = [];
        var settings = CreateSettings((ctx, ct) =>
        {
            Assert.Equal(1, ctx.Attempt);
            rounds.Add((ctx.Round, ctx.Prompts.Count));
            if (ctx.Prompts.Count == 0)
            {
                return ValueTask.FromResult<IReadOnlyList<string>?>([]);
            }
            Assert.Single(ctx.Prompts);
            Assert.Contains("Password", ctx.Prompts[0].Text);
            Assert.True(ctx.Prompts[0].IsSecret);
            return ValueTask.FromResult<IReadOnlyList<string>?>([ "secret" ]);
        });
        using var client = new SshClient(settings);

        await client.ConnectAsync();

        Assert.Equal([(1, 1), (2, 0)], rounds);
    }

    [Fact]
    public async Task MultipleRounds()
    {
        _sshServer.ConfigurePamHandler(
            """
            prompt:1:Enter OTP:123456
            prompt:0:Password:secret
            """);
        List<(int Round, bool IsSecret)> rounds = [];
        var settings = CreateSettings((ctx, ct) =>
        {
            if (ctx.Prompts.Count == 0)
            {
                return ValueTask.FromResult<IReadOnlyList<string>?>([]);
            }
            Assert.Single(ctx.Prompts);
            rounds.Add((ctx.Round, ctx.Prompts[0].IsSecret));
            return ValueTask.FromResult<IReadOnlyList<string>?>([ ctx.Round == 1 ? "123456" : "secret" ]);
        });
        using var client = new SshClient(settings);

        await client.ConnectAsync();

        Assert.Equal([(1, false), (2, true)], rounds);
    }

    [Fact]
    public async Task ZeroPromptRound()
    {
        _sshServer.ConfigurePamHandler(
            """
            info:Your password expires soon.
            prompt:0:Password:secret
            """);
        List<(int Round, int Count)> rounds = [];
        string? instruction = null;
        var settings = CreateSettings((ctx, ct) =>
        {
            rounds.Add((ctx.Round, ctx.Prompts.Count));
            if (ctx.Round == 1)
            {
                Assert.Empty(ctx.Prompts);
                instruction = ctx.Instruction;
                return ValueTask.FromResult<IReadOnlyList<string>?>([]);
            }
            if (ctx.Prompts.Count == 0)
            {
                return ValueTask.FromResult<IReadOnlyList<string>?>([]);
            }
            return ValueTask.FromResult<IReadOnlyList<string>?>([ "secret" ]);
        });
        using var client = new SshClient(settings);

        await client.ConnectAsync();

        // The first round carries the message for the user; the last is the 'ack' round.
        Assert.Equal([(1, 0), (2, 1), (3, 0)], rounds);
        Assert.Contains("expires soon", instruction);
    }

    [Fact]
    public async Task WrongAnswerRetries()
    {
        _sshServer.ConfigurePamHandler("prompt:0:Password:secret");
        int attempts = 0;
        var settings = CreateSettings((ctx, ct) =>
        {
            attempts = ctx.Attempt;
            if (ctx.Prompts.Count == 0)
            {
                return ValueTask.FromResult<IReadOnlyList<string>?>([]);
            }
            return ValueTask.FromResult<IReadOnlyList<string>?>([ ctx.Attempt == 1 ? "wrong" : "secret" ]);
        });
        using var client = new SshClient(settings);

        await client.ConnectAsync();

        Assert.Equal(2, attempts);
    }

    [Fact]
    public async Task NullFallsBackToNextCredential()
    {
        _sshServer.ConfigurePamHandler("prompt:0:Password:secret");
        int invocations = 0;
        var settings = CreateSettings((ctx, ct) =>
        {
            invocations++;
            return ValueTask.FromResult<IReadOnlyList<string>?>(null);
        },
        new PrivateKeyCredential(_sshServer.TestUserIdentityFile));
        using var client = new SshClient(settings);

        await client.ConnectAsync();

        Assert.Equal(1, invocations);
    }

    [Fact]
    public async Task NullWithoutOtherCredentialsFails()
    {
        _sshServer.ConfigurePamHandler("prompt:0:Password:secret");
        var settings = CreateSettings((ctx, ct) => ValueTask.FromResult<IReadOnlyList<string>?>(null));
        using var client = new SshClient(settings);

        await Assert.ThrowsAsync<SshConnectFailedException>(() => client.ConnectAsync());
    }

    [Fact]
    public async Task NullDuringConversationFallsBackToNextCredential()
    {
        // The server is waiting for an INFO_RESPONSE when the handler returns null.
        _sshServer.ConfigurePamHandler(
            """
            prompt:1:Enter OTP:123456
            prompt:0:Password:secret
            """);
        var settings = CreateSettings((ctx, ct) =>
            ValueTask.FromResult<IReadOnlyList<string>?>(ctx.Round == 1 ? [ "123456" ] : null),
        new PrivateKeyCredential(_sshServer.TestUserIdentityFile));
        using var client = new SshClient(settings);

        await client.ConnectAsync();
    }

    [Fact]
    public async Task FailureWithoutPromptDoesNotRetry()
    {
        // The server fails the method without sending an INFO_REQUEST.
        // The client must not retry (the handler has no way to stop a retry
        // since it is only invoked for INFO_REQUESTs).
        _sshServer.ConfigurePamHandler("fail");
        int invocations = 0;
        var settings = CreateSettings((ctx, ct) =>
        {
            invocations++;
            return ValueTask.FromResult<IReadOnlyList<string>?>(null);
        },
        new PrivateKeyCredential(_sshServer.TestUserIdentityFile));
        using var client = new SshClient(settings);

        await client.ConnectAsync();

        Assert.Equal(0, invocations);
    }

    [Fact]
    public async Task FailureWithoutPromptWithoutOtherCredentialsFails()
    {
        _sshServer.ConfigurePamHandler("fail");
        var settings = CreateSettings((ctx, ct) => ValueTask.FromResult<IReadOnlyList<string>?>([ "secret" ]));
        using var client = new SshClient(settings);

        // The test completing shows the client did not retry indefinitely.
        await Assert.ThrowsAsync<SshConnectFailedException>(() => client.ConnectAsync());
    }

    [Fact]
    public async Task CancellationAbortsConnect()
    {
        _sshServer.ConfigurePamHandler("prompt:0:Password:secret");
        using CancellationTokenSource cts = new();
        cts.CancelAfter(TimeSpan.FromSeconds(1));
        var settings = CreateSettings(async (ctx, ct) =>
        {
            await Task.Delay(Timeout.Infinite, ct);
            return null;
        });
        using var client = new SshClient(settings);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.ConnectAsync(cts.Token));
    }

    [Fact]
    public async Task ConnectTimeoutSuspendedDuringPrompt()
    {
        _sshServer.ConfigurePamHandler("prompt:0:Password:secret");
        var settings = CreateSettings(async (ctx, ct) =>
        {
            if (ctx.Prompts.Count == 0)
            {
                return [];
            }
            ctx.SuspendConnectTimeout();
            await Task.Delay(3000, ct);
            return [ "secret" ];
        });
        settings.ConnectTimeout = TimeSpan.FromSeconds(1);
        using var client = new SshClient(settings);

        await client.ConnectAsync();
    }

    [Fact]
    public async Task ConnectTimeoutExpiresDuringPrompt()
    {
        _sshServer.ConfigurePamHandler("prompt:0:Password:secret");
        var settings = CreateSettings(async (ctx, ct) =>
        {
            await Task.Delay(Timeout.Infinite, ct);
            return null;
        });
        settings.ConnectTimeout = TimeSpan.FromSeconds(1);
        using var client = new SshClient(settings);

        SshConnectFailedException exception = await Assert.ThrowsAnyAsync<SshConnectFailedException>(() => client.ConnectAsync());
        Assert.Equal(ConnectFailedReason.Timeout, exception.Reason);
    }

    [Fact]
    public async Task PromptHandlerCancellationFromUnrelatedTokenIsUnexpected()
    {
        // An OperationCanceledException from a token that is unrelated to the connect
        // operation (not the ConnectAsync token, not Dispose, not the connect timeout)
        // must not be reported as a Timeout.
        _sshServer.ConfigurePamHandler("prompt:0:Password:secret");
        using CancellationTokenSource cts = new();
        var settings = CreateSettings((ctx, ct) =>
        {
            if (ctx.Prompts.Count == 0)
            {
                return ValueTask.FromResult<IReadOnlyList<string>?>([]);
            }
            cts.Cancel();
            throw new OperationCanceledException("The application is shutting down.", cts.Token);
        });
        using var client = new SshClient(settings);

        SshConnectFailedException exception = await Assert.ThrowsAnyAsync<SshConnectFailedException>(() => client.ConnectAsync());
        Assert.Equal(ConnectFailedReason.Unexpected, exception.Reason);
        var oce = Assert.IsAssignableFrom<OperationCanceledException>(exception.InnerException);
        Assert.Equal(cts.Token, oce.CancellationToken);
    }

    [Fact]
    public async Task ControlCharactersAreEscaped()
    {
        _sshServer.ConfigurePamHandler("prompt:0:Pass\u0001word:secret");
        string? promptText = null;
        var settings = CreateSettings((ctx, ct) =>
        {
            if (ctx.Prompts.Count == 0)
            {
                return ValueTask.FromResult<IReadOnlyList<string>?>([]);
            }
            promptText = ctx.Prompts[0].Text;
            return ValueTask.FromResult<IReadOnlyList<string>?>([ "secret" ]);
        });
        using var client = new SshClient(settings);

        await client.ConnectAsync();

        Assert.Contains("Pass\\u0001word", promptText);
    }

    [Fact]
    public async Task TooManyRoundsAbandonsMethod()
    {
        // 17 rounds exceed MaxKbdIntRoundsPerAttempt (16); the client abandons the method.
        string scenario = string.Join("\n", Enumerable.Repeat("info:round", 17)) + "\nprompt:0:Password:secret";
        _sshServer.ConfigurePamHandler(scenario);
        int rounds = 0;
        var settings = CreateSettings((ctx, ct) =>
        {
            rounds++;
            Assert.Empty(ctx.Prompts);
            return ValueTask.FromResult<IReadOnlyList<string>?>([]);
        },
        new PrivateKeyCredential(_sshServer.TestUserIdentityFile));
        using var client = new SshClient(settings);

        await client.ConnectAsync();

        Assert.Equal(16, rounds);
    }

    [Fact]
    public async Task HandlerStopsRetriesAfterMaxAttempts()
    {
        // The prompt handler bounds the retries: it stops the method by returning null
        // once the server rejected three attempts (the bundled ssh and ssh-cp tools do
        // the same, like OpenSSH's default NumberOfPasswordPrompts).
        _sshServer.ConfigurePamHandler("prompt:0:Password:secret");
        int attempts = 0;
        var settings = CreateSettings((ctx, ct) =>
        {
            attempts = ctx.Attempt;
            if (ctx.Attempt > 3)
            {
                return ValueTask.FromResult<IReadOnlyList<string>?>(null);
            }
            if (ctx.Prompts.Count == 0)
            {
                return ValueTask.FromResult<IReadOnlyList<string>?>([]);
            }
            return ValueTask.FromResult<IReadOnlyList<string>?>([ "wrong" ]);
        });
        using var client = new SshClient(settings);

        // The test completing shows the client did not retry indefinitely.
        await Assert.ThrowsAsync<SshConnectFailedException>(() => client.ConnectAsync());

        Assert.Equal(4, attempts);
    }

    [Fact]
    public async Task LibraryCapsFailedAttempts()
    {
        // A handler that never gives up cannot be kept in an authentication loop forever:
        // the library stops retrying after 16 failed attempts (Constants.MaxAuthAttempts).
        _sshServer.ConfigurePamHandler("prompt:0:Password:secret");
        int attempts = 0;
        var settings = CreateSettings((ctx, ct) =>
        {
            attempts = ctx.Attempt;
            if (ctx.Prompts.Count == 0)
            {
                return ValueTask.FromResult<IReadOnlyList<string>?>([]);
            }
            return ValueTask.FromResult<IReadOnlyList<string>?>([ "wrong" ]);
        });
        using var client = new SshClient(settings);

        // The test completing shows the client did not retry indefinitely.
        await Assert.ThrowsAsync<SshConnectFailedException>(() => client.ConnectAsync());

        Assert.Equal(16, attempts);
    }

    [Fact]
    public async Task ResponseCountMismatchThrows()
    {
        _sshServer.ConfigurePamHandler("prompt:0:Password:secret");
        var settings = CreateSettings((ctx, ct) =>
            ValueTask.FromResult<IReadOnlyList<string>?>([ "secret", "extra" ]));
        using var client = new SshClient(settings);

        SshConnectFailedException exception = await Assert.ThrowsAnyAsync<SshConnectFailedException>(() => client.ConnectAsync());
        Assert.IsType<InvalidOperationException>(exception.InnerException);
    }
}

[Collection(nameof(MultiFactorAuthSshServerCollection))]
public class MultiFactorAuthTests
{
    private readonly MultiFactorAuthSshServer _sshServer;

    public MultiFactorAuthTests(MultiFactorAuthSshServer sshServer)
    {
        _sshServer = sshServer;
    }

    [Fact]
    public async Task PartialSuccess()
    {
        _sshServer.ConfigurePamHandler("prompt:0:Password:secret");
        var settings = _sshServer.CreateSshClientSettings(settings =>
        {
            settings.Credentials =
            [
                new PrivateKeyCredential(_sshServer.TestUserIdentityFile),
                new KeyboardInteractiveCredential((ctx, ct) =>
                    ValueTask.FromResult<IReadOnlyList<string>?>(ctx.Prompts.Count == 0 ? [] : [ "secret" ])),
            ];
        });
        using var client = new SshClient(settings);

        await client.ConnectAsync();
    }

    [Fact]
    public async Task MissingFirstFactorFails()
    {
        _sshServer.ConfigurePamHandler("prompt:0:Password:secret");
        var settings = _sshServer.CreateSshClientSettings(settings =>
        {
            settings.Credentials =
            [
                new KeyboardInteractiveCredential((ctx, ct) =>
                    ValueTask.FromResult<IReadOnlyList<string>?>(ctx.Prompts.Count == 0 ? [] : [ "secret" ])),
            ];
        });
        using var client = new SshClient(settings);

        await Assert.ThrowsAsync<SshConnectFailedException>(() => client.ConnectAsync());
    }
}
