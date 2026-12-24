package com.comp417.ciphermail.crypto.asymmetric;

import com.comp417.ciphermail.exception.CryptoException;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Component;

/**
 * Built-in RSA-2048 with OAEP (SHA-256) padding for hybrid key wrapping.
 * Chosen over legacy RSA PKCS#1 v1.5 encryption because OAEP prevents
 * chosen-ciphertext / Bleichenbacher padding oracle attacks.
 */
@Component
public class RsaOaepCipher implements AsymmetricCipher {

    private static final String TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final OAEPParameterSpec OAEP_SPEC = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT
    );

    @Override
    public String encryptKey(SecretKey symmetricKey, PublicKey recipientPublicKey) {
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, recipientPublicKey, OAEP_SPEC);
            byte[] encryptedKey = cipher.doFinal(symmetricKey.getEncoded());
            return Base64.getEncoder().encodeToString(encryptedKey);
        } catch (GeneralSecurityException ex) {
            throw new CryptoException("RSA-OAEP key encryption failed", ex);
        }
    }

    @Override
    public SecretKey decryptKey(String encryptedKeyBase64, PrivateKey recipientPrivateKey) {
        try {
            byte[] encryptedKey = Base64.getDecoder().decode(encryptedKeyBase64);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, recipientPrivateKey, OAEP_SPEC);
            byte[] rawKeyBytes = cipher.doFinal(encryptedKey);
            return new SecretKeySpec(rawKeyBytes, "AES");
        } catch (GeneralSecurityException | IllegalArgumentException ex) {
            throw new CryptoException("RSA-OAEP key decryption failed (wrong private key or corrupted key)", ex);
        }
    }
}
