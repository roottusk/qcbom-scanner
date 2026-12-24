using System.Security.Cryptography;

public static class UnknownHash
{
    public static HashAlgorithm Open(string name)
    {
        return HashAlgorithm.Create(name);
    }
}
