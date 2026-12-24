package com.comp417.ciphermail.crypto.password;

/**
 * Interface for secure password hashing (COMP417 Requirement 1).
 */
public interface PasswordHasher {

    String hash(String rawPassword);

    boolean matches(String rawPassword, String storedHash);
}
