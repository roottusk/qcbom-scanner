import javax.crypto.Cipher;

public class SplitCipher {
    public Cipher open() throws Exception {
        return Cipher.getInstance(
            "AES/CBC/PKCS5Padding"
        );
    }
}
