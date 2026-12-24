package com.comp417.ciphermail.crypto.symmetric;

import com.comp417.ciphermail.exception.CryptoException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import org.springframework.stereotype.Component;

/**
 * Built-in AES-256-GCM symmetric encryption (256-bit key, random 96-bit IV, 128-bit auth tag).
 * Chosen over DES/3DES (insecure) and AES-ECB (leaks patterns) because GCM provides
 * authenticated encryption (AEAD) and immediately detects ciphertext tampering.
 */
@Component
public class Aes256GcmCipher implements SymmetricCipher {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int KEY_BITS = 256;
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;

    private final SecureRandom random = new SecureRandom();

    @Override
    public String algorithmName() {
        return "AES-256-GCM";
    }

    @Override
    public SecretKey generateKey() {
        try {
            KeyGenerator generator = KeyGenerator.getInstance("AES");
            generator.init(KEY_BITS, random);
            return generator.generateKey();
        } catch (GeneralSecurityException ex) {
            throw new CryptoException("Failed to generate AES-256 key", ex);
        }
    }

    @Override
    public EncryptedPayload encrypt(String plaintext, SecretKey key) {
        try {
            byte[] iv = new byte[IV_BYTES];
            random.nextBytes(iv);

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            byte[] encrypted = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

            return new EncryptedPayload(
                    Base64.getEncoder().encodeToString(encrypted),
                    Base64.getEncoder().encodeToString(iv)
            );
        } catch (GeneralSecurityException ex) {
            throw new CryptoException("AES-256-GCM encryption failed", ex);
        }
    }

    @Override
    public String decrypt(String ciphertextBase64, String ivBase64, SecretKey key) {
        try {
            byte[] ciphertext = Base64.getDecoder().decode(ciphertextBase64);
            byte[] iv = Base64.getDecoder().decode(ivBase64);

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            byte[] plaintext = cipher.doFinal(ciphertext);

            return new String(plaintext, StandardCharsets.UTF_8);
        } catch (GeneralSecurityException | IllegalArgumentException ex) {
            throw new CryptoException("AES-256-GCM decryption failed (ciphertext tampered or wrong key)", ex);
        }
    }
}
