using System.Diagnostics;

namespace Tmds.Ssh.Tests;

static class SshClientTestExtensions
{
    private static readonly TimeSpan s_listenerStartTimeout = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan s_retryDelay = TimeSpan.FromMilliseconds(100);

    public static Task WaitForTcpListenerAsync(this SshClient client, string host, int port)
        => WaitForListenerAsync(() => client.OpenTcpConnectionAsync(host, port));

    public static Task WaitForUnixListenerAsync(this SshClient client, string socketPath)
        => WaitForListenerAsync(() => client.OpenUnixConnectionAsync(socketPath));

    private static async Task WaitForListenerAsync(Func<Task<SshDataStream>> openConnection)
    {
        Stopwatch stopwatch = Stopwatch.StartNew();
        while (true)
        {
            try
            {
                using var connection = await openConnection();
                return; // The listener accepted the connection.
            }
            catch (SshChannelException) when (stopwatch.Elapsed < s_listenerStartTimeout)
            {
                await Task.Delay(s_retryDelay);
            }
        }
    }
}
