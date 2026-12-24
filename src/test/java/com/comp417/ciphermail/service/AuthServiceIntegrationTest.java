package com.comp417.ciphermail.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.comp417.ciphermail.dto.SessionUser;
import com.comp417.ciphermail.exception.AuthException;
import com.comp417.ciphermail.model.User;
import com.comp417.ciphermail.model.UserRole;
import com.comp417.ciphermail.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;

@SpringBootTest
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:auth_service_test;DB_CLOSE_DELAY=-1"
})
class AuthServiceIntegrationTest {

    @Autowired
    private AuthService authService;

    @Autowired
    private UserRepository userRepository;

    @Test
    void demoUsersSeededAndLoginUnlocksPrivateKey() {
        assertThat(userRepository.existsByEmail("alice@ciphermail.com")).isTrue();
        assertThat(userRepository.existsByEmail("bob@ciphermail.com")).isTrue();
        assertThat(userRepository.existsByEmail("hacker@ciphermail.com")).isTrue();

        SessionUser alice = authService.login("alice@ciphermail.com", "Alice1234!");
        assertThat(alice.role()).isEqualTo(UserRole.USER);
        assertThat(alice.privateKey()).isNotNull();

        SessionUser hacker = authService.login("hacker@ciphermail.com", "Hacker1234!");
        assertThat(hacker.isHacker()).isTrue();
    }

    @Test
    void registerHashesPasswordAndBruteForceLocksAfterFiveFailedAttempts() {
        User created = authService.register("Emre Sahin", "emre@ciphermail.com", "StrongPass!9", "StrongPass!9", UserRole.USER);
        assertThat(created.getPasswordHash()).startsWith("$2a$12$").doesNotContain("StrongPass");
        assertThat(created.getPublicKey()).isNotBlank();

        // Duplicate email rejected
        assertThatThrownBy(() -> authService.register("Emre", "emre@ciphermail.com", "StrongPass!9", "StrongPass!9", UserRole.USER))
                .isInstanceOf(AuthException.class);

        // 5 consecutive wrong passwords trigger temporary lockout
        for (int i = 0; i < 5; i++) {
            assertThatThrownBy(() -> authService.login("emre@ciphermail.com", "WrongPassword"))
                    .isInstanceOf(AuthException.class);
        }

        // Even correct password is blocked while locked
        assertThatThrownBy(() -> authService.login("emre@ciphermail.com", "StrongPass!9"))
                .isInstanceOf(AuthException.class)
                .hasMessageContaining("locked");
    }
}
