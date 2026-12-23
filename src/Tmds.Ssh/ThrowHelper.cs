// This file is part of Tmds.Ssh which is released under MIT.
// See file LICENSE for full license details.

using System.Diagnostics.CodeAnalysis;

namespace Tmds.Ssh;

static class ThrowHelper
{
    [DoesNotReturn]
    public static void ThrowArgumentOutOfRange(string paramName)
    {
        throw new ArgumentOutOfRangeException(paramName);
    }

    [DoesNotReturn]
    public static void ThrowInvalidOperation(string message)
    {
        throw new InvalidOperationException(message);
    }

    [DoesNotReturn]
    public static void ThrowKeyboardInteractiveResponseCountMismatch(int responsesCount, int promptsCount)
    {
        throw new InvalidOperationException($"The prompt handler returned {responsesCount} responses while the round has {promptsCount} prompts.");
    }

    [DoesNotReturn]
    public static void ThrowDataUnexpectedEndOfPacket()
    {
        throw new InvalidDataException("Unexpected end of packet.");
    }

    [DoesNotReturn]
    public static void ThrowProtocolUnexpectedMessageId(MessageId messageId)
    {
        throw new ProtocolException($"Unexpected message id: {messageId}.");
    }

    [DoesNotReturn]
    public static void ThrowProtocolInvalidPacketLength()
    {
        throw new ProtocolException("The packet length is not valid.");
    }

    [DoesNotReturn]
    public static void ThrowArgumentNull(string paramName)
    {
        throw new ArgumentNullException(paramName);
    }

    [DoesNotReturn]
    public static void ThrowDataInvalidUtf8()
    {
        throw new InvalidDataException("Data contains an invalid UTF-8 sequence.");
    }

    [DoesNotReturn]
    public static void ThrowProtocolIncorrectMac()
    {
        throw new ProtocolException("The packet MAC is incorrect.");
    }

    [DoesNotReturn]
    public static void ThrowProtocolDecompressionError(string message, Exception? innerException = null)
    {
        throw new ProtocolException($"Error occurred while decompressing: {message}", innerException);
    }

    public static void ThrowProtocolPacketTooLong()
    {
        throw new ProtocolException("Packet is too long.");
    }

    public static void ThrowBannerTooLong()
    {
        throw new ProtocolException("Too many banner messages.");
    }

    [DoesNotReturn]
    public static void ThrowProtocolUnsupportedVersion(string identificationString)
    {
        throw new ProtocolException($"Unsupported protocol version: {identificationString}.");
    }

    [DoesNotReturn]
    public static void ThrowProtocolNoVersionIdentificationString()
    {
        throw new ProtocolException("No protocol version string received.");
    }

    [DoesNotReturn]
    public static void ThrowConnectionClosedByPeer()
    {
        throw new ConnectionClosedException("The remote side unexpectedly closed the connection.");
    }

    public static (DisconnectReason Reason, string Description) ParseDisconnect(ReadOnlyPacket packet)
    {
        /*
            byte      SSH_MSG_DISCONNECT
            uint32    reason code
            string    description in ISO-10646 UTF-8 encoding [RFC3629]
            string    language tag [RFC3066]
         */
        var reader = packet.GetReader();
        reader.ReadMessageId(MessageId.SSH_MSG_DISCONNECT);
        uint reason_code = reader.ReadUInt32();
        string description = reader.ReadUtf8String();
        reader.SkipString();
        reader.ReadEnd();

        return ((DisconnectReason)reason_code, description);
    }

    [DoesNotReturn]
    public static void ThrowDisconnect(ReadOnlyPacket packet)
    {
        (DisconnectReason reason, string description) = ParseDisconnect(packet);
        throw new DisconnectException(reason, description);
    }

    [DoesNotReturn]
    public static void ThrowDisconnect(ref Packet packet)
    {
        (DisconnectReason reason, string description) = ParseDisconnect(packet);
        packet.Dispose();
        throw new DisconnectException(reason, description);
    }

    public static void ThrowIfConnectionClosedOrDisconnected(ReadOnlyPacket packet)
    {
        if (packet.IsEmpty)
        {
            ThrowConnectionClosedByPeer();
        }
        else if (packet.MessageId == MessageId.SSH_MSG_DISCONNECT)
        {
            ThrowDisconnect(packet);
        }
    }

    public static void ThrowIfConnectionClosedOrDisconnected(ref Packet packet)
    {
        if (packet.IsEmpty)
        {
            ThrowConnectionClosedByPeer();
        }
        else if (packet.MessageId == MessageId.SSH_MSG_DISCONNECT)
        {
            ThrowDisconnect(ref packet);
        }
    }

    [DoesNotReturn]
    public static void ThrowDataPacketLongerThanExpected()
    {
        throw new InvalidDataException("The packet contains more data than expected.");
    }

    [DoesNotReturn]
    public static void ThrowDataValueOutOfRange()
    {
        throw new InvalidDataException("The value is out of the expected range.");
    }

    [DoesNotReturn]
    public static void ThrowDataUnexpectedValue()
    {
        throw new InvalidDataException("The packet contains an unexpected value.");
    }

    [DoesNotReturn]
    public static void ThrowDataStringTooLong()
    {
        throw new InvalidDataException("The string is too long.");
    }

    [DoesNotReturn]
    public static void ThrowDataNameTooLong()
    {
        throw new InvalidDataException("The identifier name is too long.");
    }

    [DoesNotReturn]
    public static void ThrowDataInvalidName()
    {
        throw new InvalidDataException("The identifier name is invalid.");
    }

    [DoesNotReturn]
    public static void ThrowDataECPointInvalidLength()
    {
        throw new InvalidDataException("The elliptic curve point has an invalid length.");
    }

    [DoesNotReturn]
    public static void ThrowDataECPointTooLong()
    {
        throw new InvalidDataException("The elliptic curve point is too long.");
    }

    [DoesNotReturn]
    public static void ThrowDataMPIntTooLong()
    {
        throw new InvalidDataException("The mpint is too long.");
    }

    [DoesNotReturn]
    public static void ThrowNotSupportedException(string message)
    {
        throw new NotSupportedException(message);
    }

    [DoesNotReturn]
    public static void ThrowProtocolDataWindowExceeded()
    {
        throw new ProtocolException("The peer sent more data than the window allowed.");
    }

    [DoesNotReturn]
    public static void ThrowProtocolInvalidMaxPacketSize()
    {
        throw new ProtocolException("The maximum packet size is not valid.");
    }

    [DoesNotReturn]
    public static void ThrowProtocolChannelWindowExceeded()
    {
        throw new ProtocolException("The peer sent a window adjustment that overflows the maximum window size.");
    }
}
