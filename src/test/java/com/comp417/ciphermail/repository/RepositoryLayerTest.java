package com.comp417.ciphermail.repository;

import static org.assertj.core.api.Assertions.assertThat;

import com.comp417.ciphermail.model.CryptoSuite;
import com.comp417.ciphermail.model.EmailMessage;
import com.comp417.ciphermail.model.SecurityAuditLog;
import com.comp417.ciphermail.model.SecurityEventType;
import com.comp417.ciphermail.model.User;
import com.comp417.ciphermail.model.UserRole;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;

@DataJpaTest
class RepositoryLayerTest {

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private EmailMessageRepository emailMessageRepository;

    @Autowired
    private SecurityAuditLogRepository auditLogRepository;

    @Test
    void persistsUsersInTransitEmailsDeliveredEmailsAndAuditLogs() {
        User alice = sampleUser("Alice Smith", "Alice@ciphermail.com", UserRole.USER);
        User bob = sampleUser("Bob Jones", "bob@ciphermail.com", UserRole.USER);
        User eve = sampleUser("Agent Eve", "hacker@ciphermail.com", UserRole.HACKER_ADMIN);
        userRepository.saveAll(List.of(alice, bob, eve));

        assertThat(userRepository.existsByEmail("alice@ciphermail.com")).isTrue();
        assertThat(userRepository.findByRoleOrderByFullNameAsc(UserRole.USER)).hasSize(2);

        Instant now = Instant.now();

        EmailMessage inTransit = new EmailMessage();
        inTransit.setSender(alice);
        inTransit.setRecipient(bob);
        inTransit.setSubject("Secret Plan");
        inTransit.setCryptoSuite(CryptoSuite.AES256_RSA_SHA256);
        inTransit.setEncryptedBody("CIPHERTEXT");
        inTransit.setBodyIv("IV123");
        inTransit.setEncryptedSymmetricKey("RSA_WRAPPED_KEY");
        inTransit.setMessageHash("SHA256_HEX");
        inTransit.setDigitalSignature("RSA_SIG");
        inTransit.setSentAt(now);
        inTransit.setDeliverAt(now.plusSeconds(60));
        emailMessageRepository.save(inTransit);

        // Currently in transit -> visible on wire, not yet delivered to Bob's inbox
        assertThat(emailMessageRepository.findFirstByDeliverAtAfterOrderBySentAtDesc(now)).isPresent();
        assertThat(emailMessageRepository.findByRecipientIdAndDeliverAtLessThanEqualOrderBySentAtDesc(bob.getId(), now))
                .isEmpty();

        // After 61 seconds -> delivered to Bob's inbox
        Instant afterOneMinute = now.plusSeconds(61);
        assertThat(emailMessageRepository.findByRecipientIdAndDeliverAtLessThanEqualOrderBySentAtDesc(bob.getId(), afterOneMinute))
                .hasSize(1);
        assertThat(emailMessageRepository.countByRecipientIdAndIsReadFalseAndDeliverAtLessThanEqual(bob.getId(), afterOneMinute))
                .isEqualTo(1L);

        auditLogRepository.save(new SecurityAuditLog("alice@ciphermail.com", SecurityEventType.EMAIL_SENT, "Sent encrypted email"));
        assertThat(auditLogRepository.findTop50ByOrderByEventTimeDesc()).hasSize(1);
    }

    private User sampleUser(String fullName, String email, UserRole role) {
        User user = new User();
        user.setFullName(fullName);
        user.setEmail(email);
        user.setRole(role);
        user.setPasswordHash("$2a$12$samplehash");
        user.setPublicKey("PUBLIC_KEY");
        user.setEncryptedPrivateKey("ENCRYPTED_PRIVATE_KEY");
        user.setPrivateKeySalt("SALT");
        user.setPrivateKeyIv("IV");
        return user;
    }
}
