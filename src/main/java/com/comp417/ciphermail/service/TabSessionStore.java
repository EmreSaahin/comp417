package com.comp417.ciphermail.service;

import com.comp417.ciphermail.dto.SessionUser;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;
import org.springframework.stereotype.Component;

/**
 * In-memory per-tab session token store with live online/offline presence tracking.
 * Allows multiple browser tabs (Alice, Bob, Hacker, and any newly registered users)
 * to stay signed in simultaneously while keeping unlocked RSA private keys strictly in server RAM.
 */
@Component
public class TabSessionStore {

    private static final long ONLINE_TIMEOUT_SECONDS = 1800; // 30 min idle timeout (background tabs stay Online until Sign Out)

    private record ActiveSession(SessionUser user, Instant lastSeenAt) {
    }

    private final Map<String, ActiveSession> sessions = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();

    public String create(SessionUser user) {
        byte[] bytes = new byte[24];
        random.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        sessions.put(token, new ActiveSession(user, Instant.now()));
        return token;
    }

    public SessionUser get(String token) {
        if (token == null || token.isBlank()) {
            return null;
        }
        ActiveSession active = sessions.get(token);
        if (active == null) {
            return null;
        }
        sessions.put(token, new ActiveSession(active.user(), Instant.now()));
        return active.user();
    }

    public void remove(String token) {
        if (token != null) {
            sessions.remove(token);
        }
    }

    public Set<String> getOnlineEmails() {
        Instant cutoff = Instant.now().minusSeconds(ONLINE_TIMEOUT_SECONDS);
        return sessions.values().stream()
                .filter(s -> s.lastSeenAt().isAfter(cutoff))
                .map(s -> s.user().email())
                .collect(Collectors.toSet());
    }

    public boolean isOnline(String email) {
        if (email == null) {
            return false;
        }
        return getOnlineEmails().contains(email.toLowerCase(java.util.Locale.ROOT));
    }
}
