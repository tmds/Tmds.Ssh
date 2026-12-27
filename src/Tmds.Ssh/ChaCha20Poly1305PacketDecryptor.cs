// This file is part of Tmds.Ssh which is released under MIT.
// See file LICENSE for full license details.

using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Tmds.Ssh;

sealed class ChaCha20Poly1305PacketDecryptor : ChaCha20Poly1305PacketEncDecBase, IPacketDecryptor
{
    private readonly SequencePool _sequencePool;
    private int _currentPacketLength = -1;

    public ChaCha20Poly1305PacketDecryptor(SequencePool sequencePool, byte[] key) :
        base(key)
    {
        _sequencePool = sequencePool;
    }

    public void Dispose()
    { }

    public bool TryDecrypt(ReadOnlySpan<byte> buffer, uint sequenceNumber, int maxLength, out int bytesConsumed, out Packet packet)
    {
        packet = new Packet(null);
        bytesConsumed = 0;

        // Wait for the length.
        if (buffer.Length < LengthSize)
        {
            return false;
        }

        int packetLength = _currentPacketLength;
        Span<byte> length_unencrypted = stackalloc byte[LengthSize];
        if (packetLength == -1)
        {
            ConfigureCiphers(sequenceNumber);

            Span<byte> length_encrypted = stackalloc byte[LengthSize];
            buffer.Slice(0, LengthSize).CopyTo(length_encrypted);

            LengthCipher.ProcessBytes(length_encrypted, length_unencrypted);

            // Verify the packet length isn't too long and properly padded.
            uint packet_length = BinaryPrimitives.ReadUInt32BigEndian(length_unencrypted);
            if (packet_length > maxLength || (packet_length % PaddTo) != 0)
            {
                ThrowHelper.ThrowProtocolPacketTooLong();
            }

            _currentPacketLength = packetLength = (int)packet_length;
        }
        else
        {
            BinaryPrimitives.WriteInt32BigEndian(length_unencrypted, _currentPacketLength);
        }

        // Wait for the full encrypted packet.
        int total_length = LengthSize + packetLength + TagSize;
        if (buffer.Length < total_length)
        {
            return false;
        }

        // Check the mac.
        Mac.BlockUpdate(buffer.Slice(0, LengthSize + packetLength));
        Span<byte> packetTag = stackalloc byte[TagSize];
        buffer.Slice(LengthSize + packetLength, TagSize).CopyTo(packetTag);
        Span<byte> tag = stackalloc byte[TagSize];
        Mac.DoFinal(tag);
        if (!CryptographicOperations.FixedTimeEquals(packetTag, tag))
        {
            throw new CryptographicException();
        }

        // Decrypt into the decoded sequence in segments of PreferredBufferSize bytes.
        // The length field is written first, so 'Packet' can read the packet header from the first span.
        Sequence decoded = _sequencePool.RentSequence();
        var writer = new SequenceWriter(decoded);

        // Decrypt length.
        writer.Write(length_unencrypted);

        // Decrypt payload.
        ReadOnlySpan<byte> src = buffer.Slice(LengthSize, packetLength);
        while (!src.IsEmpty)
        {
            Span<byte> plaintext = writer.AllocGetSpan(1);
            int length = Math.Min(src.Length, plaintext.Length);
            PayloadCipher.ProcessBytes(src.Slice(0, length), plaintext);
            writer.AppendAlloced(length);
            src = src.Slice(length);
        }

        bytesConsumed = total_length;
        packet = new Packet(decoded);

        _currentPacketLength = -1; // start decoding a new packet

        return true;
    }
}
