// This file is part of Tmds.Ssh which is released under MIT.
// See file LICENSE for full license details.

using System.Buffers;

namespace Tmds.Ssh;

sealed class NonePacketEncryptor : IPacketEncryptor
{
    public void Dispose()
    { }

    public void Encrypt(uint sequenceNumber, Packet packet, Sequence buffer)
    {
        using var pkt = packet.Move();

        // Binary Packet Protocol: https://tools.ietf.org/html/rfc4253#section-6.
        /*
            uint32    packet_length
            byte      padding_length
            byte[n1]  payload; n1 = packet_length - padding_length - 1
            byte[n2]  random padding; n2 = padding_length
        */

        // Padding.
        // The length of the concatenation of 'packet_length', 'padding_length',
        // 'payload', and 'random padding' MUST be a multiple of 8 (or the cipher
        // block size, whichever is larger).
        // The minimum size of a packet is 16.
        uint payload_length = (uint)pkt.PayloadLength;
        byte padding_length = IPacketEncryptor.DeterminePaddingLength(payload_length + 4 + 1, multipleOf: 8);
        uint packet_length = payload_length + 1 + padding_length;
        while (packet_length < 16)
        {
            padding_length = (byte)(padding_length + 8);
            packet_length += 8;
        }
        pkt.WriteHeaderAndPadding(padding_length);

        // Copy the packet data.
        ReadOnlySequence<byte> packetData = pkt.AsReadOnlySequence();
        var writer = new SequenceWriter(buffer);
        writer.Write(in packetData);
    }
}
