using System.Security.Cryptography;

namespace CryptoDemo;

/// <summary>Intentional AES / AES-GCM usage for detector fixtures.</summary>
public static class AesEncrypt
{
    public static Aes CreateCipher()
    {
        return Aes.Create();
    }

    public static void Seal(byte[] key, byte[] nonce, byte[] plaintext, byte[] ciphertext, byte[] tag)
    {
        using var gcm = new AesGcm(key, tag.Length);
        gcm.Encrypt(nonce, plaintext, ciphertext, tag);
    }
}
