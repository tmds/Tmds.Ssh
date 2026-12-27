// This file is part of Tmds.Ssh which is released under MIT.
// See file LICENSE for full license details.

using System.Buffers.Binary;

namespace Tmds.Ssh;

// Decrypts packets that are not encrypted.
// This is used for the packets exchanged before the first key exchange completes.
sealed class NonePacketDecryptor : IPacketDecryptor
{
    private readonly SequencePool _sequencePool;
    private int _currentPacketLength = -1;

    public NonePacketDecryptor(SequencePool sequencePool)
    {
        _sequencePool = sequencePool;
    }

    public void Dispose()
    { }

    public bool TryDecrypt(ReadOnlySpan<byte> buffer, uint sequenceNumber, int maxLength, out int bytesConsumed, out Packet packet)
    {
        packet = new Packet(null);
        bytesConsumed = 0;

        // Binary Packet Protocol: https://tools.ietf.org/html/rfc4253#section-6.
        /*
            uint32    packet_length
            byte      padding_length
            byte[n1]  payload; n1 = packet_length - padding_length - 1
            byte[n2]  random padding; n2 = padding_length
        */

        // Wait for the packet length.
        int packetLength = _currentPacketLength;
        if (packetLength == -1)
        {
            if (buffer.Length < 4)
            {
                return false;
            }

            uint packet_length = BinaryPrimitives.ReadUInt32BigEndian(buffer);
            if (packet_length > maxLength)
            {
                ThrowHelper.ThrowProtocolPacketTooLong();
            }
            // The length of the concatenation of 'packet_length', 'padding_length',
            // 'payload', and 'random padding' must be a multiple of 8 (or the cipher
            // block size, whichever is larger).
            if ((4 + packet_length) % 8 != 0)
            {
                ThrowHelper.ThrowProtocolInvalidPacketLength();
            }
            _currentPacketLength = packetLength = (int)packet_length;
        }

        // Wait for the full packet.
        int totalLength = 4 + packetLength;
        if (buffer.Length < totalLength)
        {
            return false;
        }

        // Copy the packet into the decoded sequence.
        Sequence decoded = _sequencePool.RentSequence();
        Span<byte> dst = decoded.AllocGetSpan(totalLength);
        buffer.Slice(0, totalLength).CopyTo(dst);
        decoded.AppendAlloced(totalLength);

        _currentPacketLength = -1; // start decoding a new packet

        bytesConsumed = totalLength;
        packet = new Packet(decoded);
        return true;
    }
}
