package com.comp417.ciphermail.service;

import com.comp417.ciphermail.dto.SessionUser;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Component;

/**
 * In-memory per-tab session token store.
 * Allows multiple browser tabs (Alice, Bob, and Hacker) to stay signed in simultaneously
 * without sharing a single browser cookie, while keeping unlocked RSA private keys strictly in server RAM.
 */
@Component
public class TabSessionStore {

    private final Map<String, SessionUser> sessions = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();

    public String create(SessionUser user) {
        byte[] bytes = new byte[24];
        random.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        sessions.put(token, user);
        return token;
    }

    public SessionUser get(String token) {
        if (token == null || token.isBlank()) {
            return null;
        }
        return sessions.get(token);
    }

    public void remove(String token) {
        if (token != null) {
            sessions.remove(token);
        }
    }
}
