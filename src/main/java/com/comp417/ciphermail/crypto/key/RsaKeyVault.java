package com.comp417.ciphermail.crypto.key;

import com.comp417.ciphermail.exception.CryptoException;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Component;

/**
 * Generates RSA-2048 key pairs and protects each user's private key before database storage
 * using PBKDF2WithHmacSHA256 (100,000 iterations) + AES-256-GCM.
 * Private keys are NEVER stored in plaintext in the database.
 */
@Component
public class RsaKeyVault {

    private static final int RSA_KEY_BITS = 2048;
    private static final int PBKDF2_ITERATIONS = 100_000;
    private static final int AES_KEY_BITS = 256;
    private static final int SALT_BYTES = 16;
    private static final int IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;

    private final SecureRandom random = new SecureRandom();

    public record ProtectedKeyPair(
            String publicKeyBase64,
            String encryptedPrivateKeyBase64,
            String saltBase64,
            String ivBase64
    ) {
    }

    public ProtectedKeyPair generateProtectedKeyPair(String userPassword) {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(RSA_KEY_BITS, random);
            KeyPair pair = kpg.generateKeyPair();

            byte[] salt = randomBytes(SALT_BYTES);
            byte[] iv = randomBytes(IV_BYTES);
            SecretKey vaultKey = deriveVaultKey(userPassword, salt);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, vaultKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] encryptedPrivate = cipher.doFinal(pair.getPrivate().getEncoded());

            return new ProtectedKeyPair(
                    Base64.getEncoder().encodeToString(pair.getPublic().getEncoded()),
                    Base64.getEncoder().encodeToString(encryptedPrivate),
                    Base64.getEncoder().encodeToString(salt),
                    Base64.getEncoder().encodeToString(iv)
            );
        } catch (GeneralSecurityException ex) {
            throw new CryptoException("Failed to generate RSA-2048 key pair", ex);
        }
    }

    public PrivateKey unlockPrivateKey(String encryptedPrivateKeyBase64, String saltBase64,
                                       String ivBase64, String userPassword) {
        try {
            byte[] encrypted = Base64.getDecoder().decode(encryptedPrivateKeyBase64);
            byte[] salt = Base64.getDecoder().decode(saltBase64);
            byte[] iv = Base64.getDecoder().decode(ivBase64);

            SecretKey vaultKey = deriveVaultKey(userPassword, salt);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, vaultKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] privateKeyBytes = cipher.doFinal(encrypted);

            return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(privateKeyBytes));
        } catch (GeneralSecurityException | IllegalArgumentException ex) {
            throw new CryptoException("Failed to unlock private key", ex);
        }
    }

    public PublicKey decodePublicKey(String publicKeyBase64) {
        try {
            byte[] bytes = Base64.getDecoder().decode(publicKeyBase64);
            return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(bytes));
        } catch (GeneralSecurityException | IllegalArgumentException ex) {
            throw new CryptoException("Invalid RSA public key", ex);
        }
    }

    private SecretKey deriveVaultKey(String password, byte[] salt) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITERATIONS, AES_KEY_BITS);
        try {
            byte[] keyBytes = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            return new SecretKeySpec(keyBytes, "AES");
        } finally {
            spec.clearPassword();
        }
    }

    private byte[] randomBytes(int len) {
        byte[] bytes = new byte[len];
        random.nextBytes(bytes);
        return bytes;
    }
}
