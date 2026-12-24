package com.comp417.ciphermail.crypto.password;

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * Built-in BCrypt password hashing (cost factor 12, automatic random salt).
 * Chosen over plain SHA-256/MD5 because BCrypt is intentionally slow (resists GPU brute-force)
 * and automatically adds a unique salt per password (prevents rainbow table attacks).
 */
@Component
public class BCryptPasswordHasher implements PasswordHasher {

    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(12);

    @Override
    public String hash(String rawPassword) {
        return encoder.encode(rawPassword);
    }

    @Override
    public boolean matches(String rawPassword, String storedHash) {
        if (rawPassword == null || storedHash == null) {
            return false;
        }
        return encoder.matches(rawPassword, storedHash);
    }
}
