package com.comp417.ciphermail.dto;

import com.comp417.ciphermail.model.UserRole;
import java.security.PrivateKey;

/**
 * Stored in server-side HttpSession after successful login.
 * Holds the user's unlocked RSA private key in memory only for the active session.
 */
public record SessionUser(
        Long id,
        String fullName,
        String email,
        UserRole role,
        PrivateKey privateKey
) {
    public boolean isHacker() {
        return role == UserRole.HACKER_ADMIN;
    }
}
