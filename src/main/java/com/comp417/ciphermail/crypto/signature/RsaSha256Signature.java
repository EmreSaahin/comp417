package com.comp417.ciphermail.crypto.signature;

import com.comp417.ciphermail.exception.CryptoException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;
import org.springframework.stereotype.Component;

/**
 * Built-in SHA256withRSA digital signature.
 * Signs the email hash with the sender's private key and verifies with the sender's public key.
 */
@Component
public class RsaSha256Signature implements DigitalSignature {

    private static final String ALGORITHM = "SHA256withRSA";

    @Override
    public String algorithmName() {
        return ALGORITHM;
    }

    @Override
    public String sign(String messageHash, PrivateKey senderPrivateKey) {
        try {
            Signature signature = Signature.getInstance(ALGORITHM);
            signature.initSign(senderPrivateKey);
            signature.update(messageHash.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(signature.sign());
        } catch (GeneralSecurityException ex) {
            throw new CryptoException("SHA256withRSA signing failed", ex);
        }
    }

    @Override
    public boolean verify(String messageHash, String signatureBase64, PublicKey senderPublicKey) {
        try {
            byte[] signatureBytes = Base64.getDecoder().decode(signatureBase64);
            Signature signature = Signature.getInstance(ALGORITHM);
            signature.initVerify(senderPublicKey);
            signature.update(messageHash.getBytes(StandardCharsets.UTF_8));
            return signature.verify(signatureBytes);
        } catch (GeneralSecurityException | IllegalArgumentException ex) {
            return false;
        }
    }
}
