using System.Security.Cryptography;

namespace CryptoDemo;

/// <summary>Intentional SHA-2 / HMAC usage for detector fixtures.</summary>
public static class HashHmac
{
    public static byte[] Digest(byte[] data)
    {
        return SHA256.HashData(data);
    }

    public static byte[] Mac(byte[] key, byte[] data)
    {
        using var hmac = new HMACSHA256(key);
        return hmac.ComputeHash(data);
    }
}
