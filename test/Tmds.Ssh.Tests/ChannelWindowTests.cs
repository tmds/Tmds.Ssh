using Xunit;

namespace Tmds.Ssh.Tests;

[Collection(nameof(SshServerCollection))]
public class ChannelWindowTests
{
    // SshChannel rounds the window size up to at least Constants.PreferredBufferSize (4096).
    private const int WindowSize = 4096;
    // The peer may over-run the window by at most one maximum-size data packet.
    private const int MaxExcess = Constants.MaxWindowExcess;

    private readonly SshServer _sshServer;

    public ChannelWindowTests(SshServer sshServer)
    {
        _sshServer = sshServer;
    }

    [Fact]
    public async Task PeerSendingTooMuchDataThrows()
    {
        using var client = await _sshServer.CreateClientAsync();
        SshChannel channel = await OpenChannelAsync(client);

        var sequencePool = new SequencePool();
        byte[] data = new byte[WindowSize];

        // The window allows WindowSize bytes, and MaxExcess bytes beyond it while they are not consumed.
        // Queueing WindowSize + MaxExcess bytes is tolerated; one more byte is not.
        // QueueReceivedPacket is called by the session's receive loop; throwing from it
        // closes the connection.
        int toleratedPackets = 1 + MaxExcess / WindowSize;
        for (int i = 0; i < toleratedPackets; i++)
        {
            channel.QueueReceivedPacket(sequencePool.CreateChannelDataMessage(0, data));
        }
        Packet packet = sequencePool.CreateChannelDataMessage(0, data);
        Assert.Throws<ProtocolException>(() => channel.QueueReceivedPacket(packet));
        packet.Dispose();
    }

    [Fact]
    public async Task ExcessAccumulatesAcrossPackets()
    {
        using var client = await _sshServer.CreateClientAsync();
        SshChannel channel = await OpenChannelAsync(client);

        var sequencePool = new SequencePool();
        byte[] data = new byte[WindowSize];
        byte[] excess = new byte[MaxExcess];

        // Fill the window and over-run it by MaxExcess bytes (tolerated).
        channel.QueueReceivedPacket(sequencePool.CreateChannelDataMessage(0, data));
        channel.QueueReceivedPacket(sequencePool.CreateChannelDataMessage(0, excess));

        // Consuming a small amount of data does not pay down the excess:
        // the peer is only forgiven once at least half the window size is consumed.
        byte[] buffer = new byte[20];
        (ChannelReadType readType, int bytesRead) = await channel.ReadAsync(buffer);
        Assert.Equal(ChannelReadType.StandardOutput, readType);
        Assert.Equal(20, bytesRead);

        // The excess accumulates: one more byte beyond the excess closes the connection.
        Packet packet = sequencePool.CreateChannelDataMessage(0, new byte[1]);
        Assert.Throws<ProtocolException>(() => channel.QueueReceivedPacket(packet));
        packet.Dispose();
    }

    [Fact]
    public async Task WindowExcessIsForgivenWhenConsumed()
    {
        using var client = await _sshServer.CreateClientAsync();
        SshChannel channel = await OpenChannelAsync(client);

        var sequencePool = new SequencePool();
        byte[] data = new byte[WindowSize];
        byte[] excess = new byte[MaxExcess];

        for (int cycle = 0; cycle < 2; cycle++)
        {
            // Fill the window and over-run it by a maximum-size data packet.
            channel.QueueReceivedPacket(sequencePool.CreateChannelDataMessage(0, data));
            channel.QueueReceivedPacket(sequencePool.CreateChannelDataMessage(0, excess));

            // Read all the data: the excess is forgiven as it is consumed,
            // so the peer may over-run again on the next cycle.
            byte[] buffer = new byte[1024];
            int totalRead = 0;
            while (totalRead < WindowSize + MaxExcess)
            {
                (ChannelReadType readType, int bytesRead) = await channel.ReadAsync(buffer);
                Assert.Equal(ChannelReadType.StandardOutput, readType);
                Assert.True(bytesRead > 0);
                totalRead += bytesRead;
            }
            Assert.Equal(WindowSize + MaxExcess, totalRead);
        }
    }

    [Fact]
    public async Task EmptyDataPacketIsIgnored()
    {
        using var client = await _sshServer.CreateClientAsync();
        SshChannel channel = await OpenChannelAsync(client);

        var sequencePool = new SequencePool();
        byte[] data = new byte[1024];

        // A zero-length data packet does not affect reading from the channel.
        channel.QueueReceivedPacket(sequencePool.CreateChannelDataMessage(0, ReadOnlyMemory<byte>.Empty));
        channel.QueueReceivedPacket(sequencePool.CreateChannelDataMessage(0, data));

        byte[] buffer = new byte[1024];
        (ChannelReadType readType, int bytesRead) = await channel.ReadAsync(buffer);
        Assert.Equal(ChannelReadType.StandardOutput, readType);
        Assert.Equal(1024, bytesRead);
    }

    [Theory]
    [InlineData(100, 0)]    // declared data length beyond the packet length
    [InlineData(1, 2)]      // declared data length shorter than the packet length
    public async Task MalformedDataPacketIsRejected(uint declaredLength, int actualLength)
    {
        using var client = await _sshServer.CreateClientAsync();
        SshChannel channel = await OpenChannelAsync(client);

        var sequencePool = new SequencePool();
        Packet packet = CreateDataPacket(sequencePool, declaredLength, actualLength);
        Assert.Throws<InvalidDataException>(() => channel.QueueReceivedPacket(packet));
        packet.Dispose();

        static Packet CreateDataPacket(SequencePool sequencePool, uint declaredLength, int actualLength)
        {
            var packet = sequencePool.RentPacket();
            var writer = packet.GetWriter();
            writer.WriteMessageId(MessageId.SSH_MSG_CHANNEL_DATA);
            writer.WriteUInt32(0); // recipient channel
            writer.WriteUInt32(declaredLength);
            writer.Write(new byte[actualLength]);
            return packet.Move();
        }
    }

    private static async Task<SshChannel> OpenChannelAsync(SshClient client)
    {
        var options = new ExecuteOptions { WindowSize = WindowSize };
        Tmds.Ssh.RemoteProcess process = await client.ExecuteAsync("sleep 60", options);
        return (SshChannel)process.Channel;
    }
}
