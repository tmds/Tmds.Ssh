// This file is part of Tmds.Ssh which is released under MIT.
// See file LICENSE for full license details.

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Tmds.Ssh;

// Console prompt handlers shared by the 'ssh' and 'ssh-cp' command line programs.
// The 'ssh-cp' project links this file from the 'ssh' project directory.

static class ConsolePrompts
{
    // The number of password/keyboard-interactive attempts before giving up,
    // like OpenSSH's default NumberOfPasswordPrompts.
    private const int MaxAttempts = 3;

    public static ValueTask<string?> PasswordPrompt(PasswordPromptContext ctx, CancellationToken ct)
    {
        if (ctx.IsNonInteractive || ctx.Attempt > MaxAttempts)
        {
            return ValueTask.FromResult((string?)null);
        }

        // Inform the user the previous attempt failed.
        if (ctx.Attempt > 1 && !Console.IsErrorRedirected)
        {
            Console.Error.WriteLine("Permission denied, please try again.");
        }

        // Suspend the connect timeout while we're prompting.
        ctx.SuspendConnectTimeout();

        string prompt = $"{ctx.ConnectionInfo.UserName}@{ctx.ConnectionInfo.HostName}'s password: ";
        return ReadPasswordFromConsole(prompt);
    }

    public static async ValueTask<IReadOnlyList<string>?> KeyboardInteractivePrompt(KeyboardInteractiveContext ctx, CancellationToken ct)
    {
        if (ctx.IsNonInteractive || ctx.Attempt > MaxAttempts)
        {
            return null;
        }

        // Inform the user the previous attempt failed.
        if (ctx.Attempt > 1 && ctx.Round == 1 && !Console.IsErrorRedirected)
        {
            Console.Error.WriteLine("Permission denied, please try again.");
        }

        if (!string.IsNullOrEmpty(ctx.Title))
        {
            Console.Error.WriteLine(ctx.Title);
        }
        if (!string.IsNullOrEmpty(ctx.Instruction))
        {
            Console.Error.WriteLine(ctx.Instruction);
        }

        if (ctx.Prompts.Count == 0)
        {
            return Array.Empty<string>();
        }

        // Suspend the connect timeout while we're prompting.
        ctx.SuspendConnectTimeout();

        List<string> answers = new(ctx.Prompts.Count);
        foreach (var prompt in ctx.Prompts)
        {
            if (prompt.IsSecret)
            {
                string? answer = await ReadPasswordFromConsole(prompt.Text);
                if (answer is null)
                {
                    // We can't read a secret answer (the console is redirected); stop this method.
                    return null;
                }
                answers.Add(answer);
            }
            else
            {
                Console.Write(prompt.Text);
                string? answer = Console.ReadLine();
                if (answer is null)
                {
                    // We can't read an answer (input is redirected); stop this method.
                    return null;
                }
                answers.Add(answer);
            }
        }
        return answers;
    }

    public static ValueTask<string?> ReadPasswordFromConsole(string? prompt = null)
    {
        if (Console.IsInputRedirected || Console.IsOutputRedirected)
        {
            return ValueTask.FromResult((string?)null);
        }

        if (!string.IsNullOrEmpty(prompt))
        {
            Console.Write(prompt);
        }

        var password = string.Empty;
        ConsoleKeyInfo key;
        do
        {
            key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                Console.WriteLine();
                break;
            }
            else if (key.Key == ConsoleKey.Backspace)
            {
                if (password.Length > 0)
                {
                    password = password[..^1];
                }
            }
            else if (key.KeyChar != '\0')
            {
                password += key.KeyChar;
            }
        } while (true);
        return ValueTask.FromResult((string?)password);
    }
}
