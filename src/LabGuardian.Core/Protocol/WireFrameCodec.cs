using System.Buffers.Binary;
using System.Text;
using System.Text.Json;

namespace LabGuardian.Core.Protocol;

public static class WireFrameCodec
{
    public const int HeaderSize = 5;
    public const int MaxPayloadBytes = 4 * 1024 * 1024; // Gioi han kich thuoc toi da 4 MB moi khung

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    public static byte[] EncodeFrame(PacketType type, ReadOnlySpan<byte> payload)
    {
        if (payload.Length > MaxPayloadBytes)
        {
            throw new ArgumentOutOfRangeException(
                nameof(payload),
                $"Payload length {payload.Length} exceeds max allowed {MaxPayloadBytes} bytes."
            );
        }

        byte[] frame = new byte[HeaderSize + payload.Length];
        Span<byte> span = frame.AsSpan();
        BinaryPrimitives.WriteUInt32BigEndian(span[..4], (uint)payload.Length);
        span[4] = (byte)type;
        payload.CopyTo(span[HeaderSize..]);
        return frame;
    }

    public static byte[] EncodeJsonFrame<T>(PacketType type, T value)
    {
        string json = JsonSerializer.Serialize(value, JsonOptions);
        byte[] utf8 = Encoding.UTF8.GetBytes(json);
        return EncodeFrame(type, utf8);
    }

    public static (uint PayloadLength, PacketType Type) DecodeHeader(ReadOnlySpan<byte> headerBytes)
    {
        if (headerBytes.Length < HeaderSize)
        {
            throw new ArgumentException("Header buffer must be at least 5 bytes.", nameof(headerBytes));
        }

        uint length = BinaryPrimitives.ReadUInt32BigEndian(headerBytes[..4]);
        if (length > MaxPayloadBytes)
        {
            throw new InvalidDataException($"Frame payload length {length} exceeds maximum limit {MaxPayloadBytes}.");
        }

        byte rawType = headerBytes[4];
        if (!Enum.IsDefined(typeof(PacketType), rawType))
        {
            throw new InvalidDataException($"Unknown PacketType byte: 0x{rawType:X2}.");
        }

        return (length, (PacketType)rawType);
    }

    public static async ValueTask<(PacketType Type, byte[] Payload)?> ReadFrameAsync(
        Stream stream,
        CancellationToken cancellationToken = default)
    {
        byte[] header = new byte[HeaderSize];
        int totalHeaderRead = 0;

        while (totalHeaderRead < HeaderSize)
        {
            int read = await stream.ReadAsync(
                header.AsMemory(totalHeaderRead, HeaderSize - totalHeaderRead),
                cancellationToken
            ).ConfigureAwait(false);

            if (read == 0)
            {
                if (totalHeaderRead == 0)
                {
                    return null; // Client da dong ket noi mot cach binh thuong
                }
                throw new EndOfStreamException("Stream closed mid-header.");
            }
            totalHeaderRead += read;
        }

        (uint payloadLength, PacketType packetType) = DecodeHeader(header);
        byte[] payload = new byte[payloadLength];
        if (payloadLength > 0)
        {
            await stream.ReadExactlyAsync(payload, cancellationToken).ConfigureAwait(false);
        }

        return (packetType, payload);
    }

    public static T DeserializeJson<T>(ReadOnlySpan<byte> utf8Payload)
    {
        return JsonSerializer.Deserialize<T>(utf8Payload, JsonOptions)
            ?? throw new InvalidDataException($"Failed to deserialize JSON into {typeof(T).Name}.");
    }
}
