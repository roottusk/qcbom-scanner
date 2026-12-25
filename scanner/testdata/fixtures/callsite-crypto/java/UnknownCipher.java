import javax.crypto.Cipher;

public class UnknownCipher {
    public Cipher open(String transformation) throws Exception {
        return Cipher.getInstance(transformation);
    }
}
