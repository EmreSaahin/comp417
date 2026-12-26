package com.comp417.ciphermail.crypto.symmetric;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Component;

/**
 * Historical Caesar Cipher (ROT-K) from COMP417 Week 2 slides ("ROT-K" & "Attacking ROT-K").
 * Educational WEAK cipher: key space is only 25 shifts (1..25),
 * so an attacker can trivially break it via brute-force in milliseconds.
 */
@Component
public class CaesarRotKCipher implements SymmetricCipher {

    private final SecureRandom random = new SecureRandom();

    @Override
    public String algorithmName() {
        return "Caesar-ROT-K";
    }

    @Override
    public SecretKey generateKey() {
        byte shift = (byte) (1 + random.nextInt(25)); // 1..25
        return new SecretKeySpec(new byte[]{shift}, "CAESAR");
    }

    @Override
    public EncryptedPayload encrypt(String plaintext, SecretKey key) {
        int shift = key.getEncoded()[0] & 0xFF;
        String shifted = shiftText(plaintext, shift);
        String base64 = Base64.getEncoder().encodeToString(shifted.getBytes(StandardCharsets.UTF_8));
        return new EncryptedPayload(base64, "NO-IV");
    }

    @Override
    public String decrypt(String ciphertextBase64, String ivBase64, SecretKey key) {
        int shift = key.getEncoded()[0] & 0xFF;
        String shifted = new String(Base64.getDecoder().decode(ciphertextBase64), StandardCharsets.UTF_8);
        return shiftText(shifted, 26 - (shift % 26));
    }

    public static String shiftText(String text, int shift) {
        int k = ((shift % 26) + 26) % 26;
        StringBuilder out = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= 'A' && c <= 'Z') {
                out.append((char) ('A' + (c - 'A' + k) % 26));
            } else if (c >= 'a' && c <= 'z') {
                out.append((char) ('a' + (c - 'a' + k) % 26));
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }
}
