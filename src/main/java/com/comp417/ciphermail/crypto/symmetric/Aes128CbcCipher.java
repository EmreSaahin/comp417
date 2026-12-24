package com.comp417.ciphermail.crypto.symmetric;

import com.comp417.ciphermail.exception.CryptoException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import org.springframework.stereotype.Component;

/**
 * Built-in AES-128-CBC symmetric encryption (128-bit key, random 128-bit IV, PKCS5Padding).
 * Unlike GCM, CBC does not include a built-in authentication tag, so integrity
 * relies on the separate SHA-256 hash and RSA digital signature verification steps.
 */
@Component
public class Aes128CbcCipher implements SymmetricCipher {

    private static final String TRANSFORMATION = "AES/CBC/PKCS5Padding";
    private static final int KEY_BITS = 128;
    private static final int IV_BYTES = 16;

    private final SecureRandom random = new SecureRandom();

    @Override
    public String algorithmName() {
        return "AES-128-CBC";
    }

    @Override
    public SecretKey generateKey() {
        try {
            KeyGenerator generator = KeyGenerator.getInstance("AES");
            generator.init(KEY_BITS, random);
            return generator.generateKey();
        } catch (GeneralSecurityException ex) {
            throw new CryptoException("Failed to generate AES-128 key", ex);
        }
    }

    @Override
    public EncryptedPayload encrypt(String plaintext, SecretKey key) {
        try {
            byte[] iv = new byte[IV_BYTES];
            random.nextBytes(iv);

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
            byte[] encrypted = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

            return new EncryptedPayload(
                    Base64.getEncoder().encodeToString(encrypted),
                    Base64.getEncoder().encodeToString(iv)
            );
        } catch (GeneralSecurityException ex) {
            throw new CryptoException("AES-128-CBC encryption failed", ex);
        }
    }

    @Override
    public String decrypt(String ciphertextBase64, String ivBase64, SecretKey key) {
        try {
            byte[] ciphertext = Base64.getDecoder().decode(ciphertextBase64);
            byte[] iv = Base64.getDecoder().decode(ivBase64);

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(iv));
            byte[] plaintext = cipher.doFinal(ciphertext);

            return new String(plaintext, StandardCharsets.UTF_8);
        } catch (GeneralSecurityException | IllegalArgumentException ex) {
            throw new CryptoException("AES-128-CBC decryption failed (padding or ciphertext corrupted)", ex);
        }
    }
}
