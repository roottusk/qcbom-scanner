using System.Security.Cryptography;

namespace CryptoDemo;

/// <summary>Intentional ECDH key agreement for detector fixtures.</summary>
public static class EcdhKey
{
    public static ECDiffieHellman CreateParty()
    {
        return ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    }
}
