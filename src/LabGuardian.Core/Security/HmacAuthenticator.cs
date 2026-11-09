using System.Security.Cryptography;
using System.Text;

namespace LabGuardian.Core.Security;

public static class HmacAuthenticator
{
    public static string ComputeHmacHex(string agentId, long timestampUnix, string sharedSecret)
    {
        byte[] keyBytes = Encoding.UTF8.GetBytes(sharedSecret);
        byte[] messageBytes = Encoding.UTF8.GetBytes($"{agentId}|{timestampUnix}");
        byte[] mac = HMACSHA256.HashData(keyBytes, messageBytes);
        return Convert.ToHexStringLower(mac);
    }

    public static bool VerifyHmac(
        string agentId,
        long timestampUnix,
        string providedHmacHex,
        string sharedSecret,
        int maxSkewSeconds = 300)
    {
        if (string.IsNullOrWhiteSpace(agentId) || string.IsNullOrWhiteSpace(providedHmacHex))
        {
            return false;
        }

        long nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (Math.Abs(nowUnix - timestampUnix) > maxSkewSeconds)
        {
            return false;
        }

        string expectedHex = ComputeHmacHex(agentId, timestampUnix, sharedSecret);
        byte[] expectedBytes = Encoding.ASCII.GetBytes(expectedHex);
        byte[] providedBytes = Encoding.ASCII.GetBytes(providedHmacHex.Trim().ToLowerInvariant());

        return CryptographicOperations.FixedTimeEquals(expectedBytes, providedBytes);
    }

    public static string ComputeSha256Hex(ReadOnlySpan<byte> data)
    {
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(data, hash);
        return Convert.ToHexStringLower(hash);
    }
}
