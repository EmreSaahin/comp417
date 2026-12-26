package com.comp417.ciphermail.config;

import com.comp417.ciphermail.model.UserRole;
import com.comp417.ciphermail.repository.UserRepository;
import com.comp417.ciphermail.service.AuthService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

/**
 * Seeds the 3 default demo agents on first startup (Alice, Bob, and Hacker Eve)
 * using the exact same BCrypt + RSA-2048 registration pipeline as normal users.
 */
@Component
public class DemoUserInitializer implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(DemoUserInitializer.class);

    private final UserRepository userRepository;
    private final AuthService authService;

    public DemoUserInitializer(UserRepository userRepository, AuthService authService) {
        this.userRepository = userRepository;
        this.authService = authService;
    }

    @Override
    public void run(ApplicationArguments args) {
        seedIfMissing("Agent Alice", "alice@ciphermail.com", "Alice1234!", UserRole.USER);
        seedIfMissing("Agent Bob", "bob@ciphermail.com", "Bob1234!", UserRole.USER);
        seedIfMissing("Agent Charlie", "charlie@ciphermail.com", "Charlie1234!", UserRole.USER);
        seedIfMissing("Agent Diana", "diana@ciphermail.com", "Diana1234!", UserRole.USER);
        seedIfMissing("Agent Eve", "hacker@ciphermail.com", "Hacker1234!", UserRole.HACKER_ADMIN);
    }

    private void seedIfMissing(String fullName, String email, String password, UserRole role) {
        if (!userRepository.existsByEmail(email)) {
            authService.register(fullName, email, password, password, role);
            log.info("Initialized demo account: {} ({})", email, role);
        }
    }
}
