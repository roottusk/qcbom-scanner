using System.Security.Cryptography;

public static class SplitRsa
{
    public static RSA CreateKey()
    {
        return RSA.Create(
            3072
        );
    }
}
