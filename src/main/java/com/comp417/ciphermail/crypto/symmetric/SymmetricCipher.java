package com.comp417.ciphermail.crypto.symmetric;

import javax.crypto.SecretKey;

/**
 * Interface for symmetric email content encryption (COMP417 Requirement 2).
 */
public interface SymmetricCipher {

    record EncryptedPayload(String ciphertextBase64, String ivBase64) {
    }

    String algorithmName();

    SecretKey generateKey();

    EncryptedPayload encrypt(String plaintext, SecretKey key);

    String decrypt(String ciphertextBase64, String ivBase64, SecretKey key);
}
