package com.example;

import javax.crypto.Cipher;
import java.security.KeyPairGenerator;

/**
 * Intentional JCA crypto usage for detector fixtures.
 */
public class TlsHelper {
    public void encrypt() throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.getAlgorithm();

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        kpg.generateKeyPair();
    }

    public void ecdsa() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(256);
    }
}
