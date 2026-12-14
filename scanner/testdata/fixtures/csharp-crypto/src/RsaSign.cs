using System.Security.Cryptography;
using System.Text;

namespace CryptoDemo;

/// <summary>Intentional classical RSA usage for detector fixtures.</summary>
public static class RsaSign
{
    public static byte[] Sign(byte[] data)
    {
        using RSA rsa = RSA.Create(2048);
        return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }

    public static RSA LegacyProvider()
    {
        return new RSACryptoServiceProvider(2048);
    }
}
