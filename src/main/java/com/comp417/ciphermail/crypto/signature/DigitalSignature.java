package com.comp417.ciphermail.crypto.signature;

import java.security.PrivateKey;
import java.security.PublicKey;

/**
 * Interface for digital signatures ensuring sender authenticity and non-repudiation
 * (COMP417 Requirements 3 & 4).
 */
public interface DigitalSignature {

    String algorithmName();

    String sign(String messageHash, PrivateKey senderPrivateKey);

    boolean verify(String messageHash, String signatureBase64, PublicKey senderPublicKey);
}
