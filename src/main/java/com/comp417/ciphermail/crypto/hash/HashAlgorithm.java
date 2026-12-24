package com.comp417.ciphermail.crypto.hash;

/**
 * Interface for cryptographic message hashing and integrity verification (COMP417 Requirements 3 & 4).
 */
public interface HashAlgorithm {

    String algorithmName();

    String hash(String input);

    boolean matches(String input, String expectedHexHash);
}
