using System.Security.Cryptography;

namespace CryptoDemo;

/// <summary>Intentional classical ECDSA usage for detector fixtures.</summary>
public static class EcdsaSign
{
    public static byte[] Sign(byte[] data)
    {
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return ecdsa.SignData(data, HashAlgorithmName.SHA256);
    }
}
