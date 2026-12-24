package com.comp417.ciphermail.crypto.hash;

import com.comp417.ciphermail.exception.CryptoException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import org.springframework.stereotype.Component;

/**
 * Built-in SHA-512 cryptographic hash function (512-bit digest).
 * Provides an even larger security margin against collision attacks and strong 64-bit CPU performance.
 */
@Component
public class Sha512Hash implements HashAlgorithm {

    @Override
    public String algorithmName() {
        return "SHA-512";
    }

    @Override
    public String hash(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-512");
            byte[] bytes = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            return toHex(bytes);
        } catch (GeneralSecurityException ex) {
            throw new CryptoException("SHA-512 hashing failed", ex);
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
