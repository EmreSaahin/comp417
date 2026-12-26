package com.comp417.ciphermail.crypto.symmetric;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Component;

/**
 * Weak repeating-key XOR Stream Cipher from COMP417 Week 2 slides (OTP / Stream Cipher weakness).
 * Educational WEAK cipher: uses a tiny 1-byte repeating key (only 255 possibilities),
 * demonstrating why short/reused stream keys fail immediately against brute-force attacks.
 */
@Component
public class WeakXorStreamCipher implements SymmetricCipher {

    private final SecureRandom random = new SecureRandom();

    @Override
    public String algorithmName() {
        return "Weak-XOR-Stream";
    }

    @Override
    public SecretKey generateKey() {
        byte keyByte = (byte) (0x81 + random.nextInt(126)); // 0x81..0xFE (high-bit byte so raw ciphertext is binary)
        return new SecretKeySpec(new byte[]{keyByte}, "XOR");
    }

    @Override
    public EncryptedPayload encrypt(String plaintext, SecretKey key) {
        byte keyByte = key.getEncoded()[0];
        byte[] raw = plaintext.getBytes(StandardCharsets.UTF_8);
        byte[] out = xorBytes(raw, keyByte);
        return new EncryptedPayload(Base64.getEncoder().encodeToString(out), "NO-IV");
    }

    @Override
    public String decrypt(String ciphertextBase64, String ivBase64, SecretKey key) {
        byte keyByte = key.getEncoded()[0];
        byte[] raw = Base64.getDecoder().decode(ciphertextBase64);
        return new String(xorBytes(raw, keyByte), StandardCharsets.UTF_8);
    }

    public static byte[] xorBytes(byte[] data, byte keyByte) {
        byte[] result = new byte[data.length];
        for (int i = 0; i < data.length; i++) {
            result[i] = (byte) (data[i] ^ keyByte);
        }
        return result;
    }
}
