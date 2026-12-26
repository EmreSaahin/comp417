package com.comp417.ciphermail.crypto.asymmetric;

import com.comp417.ciphermail.exception.CryptoException;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import org.springframework.stereotype.Component;

/**
 * COMP417 Weeks 5-6 — Direct RSA-2048 OAEP asymmetric message encryption.
 * Encrypts message bytes directly with the recipient's RSA Public Key in 180-byte
 * OAEP blocks (256-byte ciphertext blocks) so arbitrary-length UTF-8 emails work
 * cleanly without a separate symmetric key.
 */
@Component
public class RsaDirectMessageCipher {

    private static final String TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final OAEPParameterSpec OAEP_SPEC = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT
    );
    // RSA-2048 (256 bytes) with OAEP-SHA-256 allows max 190 plaintext bytes per block; 180 is safely within bounds.
    private static final int MAX_ENCRYPT_BLOCK = 180;
    private static final int CIPHER_BLOCK_SIZE = 256;

    public String encryptMessage(String plaintext, PublicKey recipientPublicKey) {
        try {
            byte[] input = plaintext.getBytes(StandardCharsets.UTF_8);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, recipientPublicKey, OAEP_SPEC);

            ByteArrayOutputStream out = new ByteArrayOutputStream();
            for (int offset = 0; offset < input.length; offset += MAX_ENCRYPT_BLOCK) {
                int len = Math.min(MAX_ENCRYPT_BLOCK, input.length - offset);
                out.write(cipher.doFinal(input, offset, len));
            }
            return Base64.getEncoder().encodeToString(out.toByteArray());
        } catch (GeneralSecurityException | java.io.IOException ex) {
            throw new CryptoException("Direct RSA-2048 message encryption failed", ex);
        }
    }

    public String decryptMessage(String ciphertextBase64, PrivateKey recipientPrivateKey) {
        try {
            byte[] input = Base64.getDecoder().decode(ciphertextBase64);
            if (input.length == 0 || input.length % CIPHER_BLOCK_SIZE != 0) {
                throw new CryptoException("Invalid RSA-2048 ciphertext block size");
            }
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, recipientPrivateKey, OAEP_SPEC);

            ByteArrayOutputStream out = new ByteArrayOutputStream();
            for (int offset = 0; offset < input.length; offset += CIPHER_BLOCK_SIZE) {
                out.write(cipher.doFinal(input, offset, CIPHER_BLOCK_SIZE));
            }
            return out.toString(StandardCharsets.UTF_8);
        } catch (GeneralSecurityException | IllegalArgumentException | java.io.IOException ex) {
            throw new CryptoException("Direct RSA-2048 decryption failed (wrong private key or tampered ciphertext)", ex);
        }
    }
}
