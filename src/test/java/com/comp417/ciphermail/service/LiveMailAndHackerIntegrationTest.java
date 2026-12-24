package com.comp417.ciphermail.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.comp417.ciphermail.dto.AttackResultResponse;
import com.comp417.ciphermail.dto.DecryptedEmailResponse;
import com.comp417.ciphermail.dto.LiveChannelResponse;
import com.comp417.ciphermail.dto.SendEmailRequest;
import com.comp417.ciphermail.dto.SessionUser;
import com.comp417.ciphermail.model.EmailMessage;
import com.comp417.ciphermail.repository.EmailMessageRepository;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;

@SpringBootTest
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:live_mail_test;DB_CLOSE_DELAY=-1"
})
class LiveMailAndHackerIntegrationTest {

    @Autowired
    private AuthService authService;

    @Autowired
    private EmailService emailService;

    @Autowired
    private HackerAttackService hackerAttackService;

    @Autowired
    private EmailMessageRepository emailRepository;

    @Test
    void fullLiveTransitHackerAttacksAndVerificationAcrossSuites() {
        SessionUser alice = authService.login("alice@ciphermail.com", "Alice1234!");
        SessionUser bob = authService.login("bob@ciphermail.com", "Bob1234!");
        SessionUser hacker = authService.login("hacker@ciphermail.com", "Hacker1234!");

        // 1. Alice sends AES-256 + RSA + SHA-256 email to Bob
        LiveChannelResponse live = emailService.sendEmail(alice, new SendEmailRequest(
                "bob@ciphermail.com",
                "Operation Cipher",
                "Meet at Lab 204 at 14:00 sharp. Secret code: 417-CRYPTO.",
                "AES256_RSA_SHA256"
        ));
        assertThat(live.active()).isTrue();
        Long emailId = live.emailId();

        // Hacker sees the live packet on the wire immediately (no plaintext!)
        LiveChannelResponse hackerView = emailService.getLiveChannel(hacker);
        assertThat(hackerView.active()).isTrue();
        assertThat(hackerView.emailId()).isEqualTo(emailId);
        assertThat(hackerView.ciphertextPreview()).doesNotContain("Lab 204");

        // 2. Hacker Attack #1: Wrong-Key Decrypt -> BLOCKED by RSA-OAEP
        AttackResultResponse wrongKey = hackerAttackService.attemptWrongKeyDecrypt(hacker, emailId);
        assertThat(wrongKey.blocked()).isTrue();

        // Simulate 60s elapsed so Bob can open from Inbox
        markDeliveredNow(emailId);

        // Clean delivery -> all 4 steps pass!
        DecryptedEmailResponse clean = emailService.openAndVerifyEmail(bob, emailId);
        assertThat(clean.fullyVerified()).isTrue();
        assertThat(clean.decryptedBody()).contains("417-CRYPTO");

        // 3. Hacker Attack #2: Tamper Ciphertext on AES-256-GCM -> Step 2 AEAD rejects!
        hackerAttackService.tamperCiphertext(hacker, emailId);
        DecryptedEmailResponse tamperedGcm = emailService.openAndVerifyEmail(bob, emailId);
        assertThat(tamperedGcm.keyDecrypted()).isTrue();
        assertThat(tamperedGcm.messageDecrypted()).isFalse();
        assertThat(tamperedGcm.fullyVerified()).isFalse();

        // 4. Hacker Attack #3: Forge Signature with Hacker's Private Key -> Steps 1-3 pass, Step 4 fails!
        hackerAttackService.forgeSignature(hacker, emailId);
        DecryptedEmailResponse forged = emailService.openAndVerifyEmail(bob, emailId);
        assertThat(forged.keyDecrypted()).isTrue();
        assertThat(forged.messageDecrypted()).isTrue();
        assertThat(forged.hashMatches()).isTrue();
        assertThat(forged.signatureValid()).isFalse();
        assertThat(forged.fullyVerified()).isFalse();

        // 5. Restore -> all 4 checks pass again!
        hackerAttackService.restorePacket(hacker, emailId);
        DecryptedEmailResponse restored = emailService.openAndVerifyEmail(bob, emailId);
        assertThat(restored.fullyVerified()).isTrue();

        // 6. Test AES-128-CBC + SHA-256 suite with tampering -> caught by CBC/Hash/Signature!
        LiveChannelResponse cbcMail = emailService.sendEmail(bob, new SendEmailRequest(
                "alice@ciphermail.com",
                "CBC Reply",
                "This is a longer confidential CBC message spanning multiple AES blocks for testing!",
                "AES128_RSA_SHA256"
        ));
        markDeliveredNow(cbcMail.emailId());
        assertThat(emailService.openAndVerifyEmail(alice, cbcMail.emailId()).fullyVerified()).isTrue();

        hackerAttackService.tamperCiphertext(hacker, cbcMail.emailId());
        DecryptedEmailResponse tamperedCbc = emailService.openAndVerifyEmail(alice, cbcMail.emailId());
        assertThat(tamperedCbc.fullyVerified()).isFalse();
        assertThat(tamperedCbc.hashMatches()).isFalse();
        assertThat(tamperedCbc.signatureValid()).isFalse();

        // 7. Test AES-256 + RSA + SHA-512 suite
        LiveChannelResponse sha512Mail = emailService.sendEmail(alice, new SendEmailRequest(
                "bob@ciphermail.com",
                "SHA-512 High Security",
                "Protected with AES-256-GCM and SHA-512 digest.",
                "AES256_RSA_SHA512"
        ));
        markDeliveredNow(sha512Mail.emailId());
        DecryptedEmailResponse sha512Result = emailService.openAndVerifyEmail(bob, sha512Mail.emailId());
        assertThat(sha512Result.fullyVerified()).isTrue();
        assertThat(sha512Result.storedHash()).hasSize(128); // 512 bits = 128 hex chars
    }

    private void markDeliveredNow(Long emailId) {
        EmailMessage msg = emailRepository.findById(emailId).orElseThrow();
        msg.setDeliverAt(Instant.now().minusSeconds(1));
        emailRepository.save(msg);
    }
}
