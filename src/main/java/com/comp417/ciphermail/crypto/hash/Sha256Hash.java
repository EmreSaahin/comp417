package com.comp417.ciphermail.crypto.hash;

import com.comp417.ciphermail.exception.CryptoException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import org.springframework.stereotype.Component;

/**
 * Built-in SHA-256 cryptographic hash function (256-bit digest).
 * Chosen over MD5 and SHA-1 because both MD5 and SHA-1 suffer from practical collision attacks.
 */
@Component
public class Sha256Hash implements HashAlgorithm {

    @Override
    public String algorithmName() {
        return "SHA-256";
    }

    @Override
    public String hash(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] bytes = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            return toHex(bytes);
        } catch (GeneralSecurityException ex) {
            throw new CryptoException("SHA-256 hashing failed", ex);
        }
    }

    @Override
    public boolean matches(String input, String expectedHexHash) {
        String computed = hash(input);
        return MessageDigest.isEqual(
                computed.getBytes(StandardCharsets.UTF_8),
                expectedHexHash.getBytes(StandardCharsets.UTF_8)
        );
    }

    private String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
