package com.comp417.ciphermail.model;

/**
 * Cryptographic suites selectable by users when sending an email.
 * Every suite uses built-in, currently secure algorithms (COMP417 Rules 6 & 7).
 */
public enum CryptoSuite {

    AES256_RSA_SHA256("AES-256 + RSA + SHA-256", "AES-256-GCM", "RSA-2048-OAEP", "SHA-256", "SHA256withRSA"),
    AES128_RSA_SHA256("AES-128 + RSA + SHA-256", "AES-128-CBC", "RSA-2048-OAEP", "SHA-256", "SHA256withRSA"),
    AES256_RSA_SHA512("AES-256 + RSA + SHA-512", "AES-256-GCM", "RSA-2048-OAEP", "SHA-512", "SHA512withRSA");

    private final String label;
    private final String symmetricAlgorithm;
    private final String asymmetricAlgorithm;
    private final String hashAlgorithm;
    private final String signatureAlgorithm;

    CryptoSuite(String label, String symmetricAlgorithm, String asymmetricAlgorithm,
                String hashAlgorithm, String signatureAlgorithm) {
        this.label = label;
        this.symmetricAlgorithm = symmetricAlgorithm;
        this.asymmetricAlgorithm = asymmetricAlgorithm;
        this.hashAlgorithm = hashAlgorithm;
        this.signatureAlgorithm = signatureAlgorithm;
    }

    public String getLabel() {
        return label;
    }

    public String getSymmetricAlgorithm() {
        return symmetricAlgorithm;
    }

    public String getAsymmetricAlgorithm() {
        return asymmetricAlgorithm;
    }

    public String getHashAlgorithm() {
        return hashAlgorithm;
    }

    public String getSignatureAlgorithm() {
        return signatureAlgorithm;
    }
}
