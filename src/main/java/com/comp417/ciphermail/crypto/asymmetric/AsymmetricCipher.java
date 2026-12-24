package com.comp417.ciphermail.crypto.asymmetric;

import java.security.PrivateKey;
import java.security.PublicKey;
import javax.crypto.SecretKey;

/**
 * Interface for encrypting and decrypting the symmetric session key
 * using the recipient's RSA key pair (COMP417 Requirements 2 & 4).
 */
public interface AsymmetricCipher {

    String encryptKey(SecretKey symmetricKey, PublicKey recipientPublicKey);

    SecretKey decryptKey(String encryptedKeyBase64, PrivateKey recipientPrivateKey);
}
