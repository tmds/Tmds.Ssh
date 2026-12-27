// This file is part of Tmds.Ssh which is released under MIT.
// See file LICENSE for full license details.

using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Tmds.Ssh;

sealed class AesGcmPacketDecryptor : IPacketDecryptor
{
    private const int AesBlockSize = 16;

    private readonly AesGcm _aesGcm;
    private readonly byte[] _iv;
    private readonly SequencePool _sequencePool;
    private readonly int _tagLength;

    public AesGcmPacketDecryptor(SequencePool sequencePool, byte[] key, byte[] iv, int tagLength)
    {
        _iv = iv;
        _tagLength = tagLength;
        _aesGcm = new AesGcm(key, tagLength);
        _sequencePool = sequencePool;
    }

    public void Dispose()
    {
        _aesGcm.Dispose();
    }

    public bool TryDecrypt(ReadOnlySpan<byte> buffer, uint sequenceNumber, int maxLength, out int bytesConsumed, out Packet packet)
    {
        packet = new Packet(null);
        bytesConsumed = 0;

        // Wait for the unencrypted length.
        if (buffer.Length < 4)
        {
            return false;
        }

        // Verify the packet length isn't too long and
        // the ciphertext is a multiple of the cipher block size.
        uint packet_length = BinaryPrimitives.ReadUInt32BigEndian(buffer);
        if (packet_length > maxLength || (packet_length % AesBlockSize) != 0)
        {
            ThrowHelper.ThrowProtocolPacketTooLong();
        }
        int packetLength = (int)packet_length;

        // Wait for the full encrypted packet.
        int tagLength = _tagLength;
        int total_length = packetLength + tagLength + 4;
        if (buffer.Length < total_length)
        {
            return false;
        }

        ReadOnlySpan<byte> received = buffer.Slice(0, total_length);

        // Decrypt into the decoded sequence.
        int decodedLength = total_length - tagLength;
        Sequence decoded = _sequencePool.RentSequence();
        Span<byte> dst = decoded.AllocGetSpan(decodedLength);
        received.Slice(0, 4).CopyTo(dst); // packet length, also used as associated data
        Span<byte> plaintext = dst.Slice(4, packetLength);
        _aesGcm.Decrypt(nonce: _iv, received.Slice(4, packetLength), received.Slice(4 + packetLength, tagLength), plaintext, received.Slice(0, 4));
        decoded.AppendAlloced(decodedLength);

        IncrementIV();

        bytesConsumed = total_length;
        packet = new Packet(decoded);
        return true;
    }

    private void IncrementIV()
    {
        // With AES-GCM, the 12-octet IV is broken into two fields: a 4-octet
        // fixed field and an 8-octet invocation counter field.  The invocation
        // field is treated as a 64-bit integer and is incremented after each
        // invocation of AES-GCM to process a binary packet.
        Span<byte> invocationCounter = _iv.AsSpan(4, 8);
        ulong count = BinaryPrimitives.ReadUInt64BigEndian(invocationCounter);
        BinaryPrimitives.WriteUInt64BigEndian(invocationCounter, count + 1);
    }
}
