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
    void fullLiveTransitHackerAttacksAndVerificationAcrossAllFiveAlgorithms() {
        SessionUser alice = authService.login("alice@ciphermail.com", "Alice1234!");
        SessionUser bob = authService.login("bob@ciphermail.com", "Bob1234!");
        SessionUser hacker = authService.login("hacker@ciphermail.com", "Hacker1234!");

        // 1. AES-256 (Strong)
        LiveChannelResponse aes256Mail = emailService.sendEmail(alice, new SendEmailRequest(
                "bob@ciphermail.com",
                "AES-256 Test",
                "Meet at Lab 204 at 14:00 sharp. Secret code: 417-CRYPTO.",
                "AES_256"
        ));
        assertThat(aes256Mail.active()).isTrue();
        assertThat(hackerAttackService.attemptCrackOrWrongKey(hacker, aes256Mail.emailId()).blocked()).isTrue();
        markDeliveredNow(aes256Mail.emailId());
        DecryptedEmailResponse clean256 = emailService.openAndVerifyEmail(bob, aes256Mail.emailId());
        assertThat(clean256.fullyVerified()).isTrue();
        assertThat(clean256.decryptedBody()).contains("417-CRYPTO");

        // Tamper -> Step 2 AEAD rejects
        hackerAttackService.tamperCiphertext(hacker, aes256Mail.emailId());
        assertThat(emailService.openAndVerifyEmail(bob, aes256Mail.emailId()).messageDecrypted()).isFalse();

        // Forge signature -> Steps 1-3 pass, Step 4 fails
        hackerAttackService.forgeSignature(hacker, aes256Mail.emailId());
        DecryptedEmailResponse forged256 = emailService.openAndVerifyEmail(bob, aes256Mail.emailId());
        assertThat(forged256.signatureValid()).isFalse();
        assertThat(forged256.fullyVerified()).isFalse();

        // Restore -> passes again
        hackerAttackService.restorePacket(hacker, aes256Mail.emailId());
        assertThat(emailService.openAndVerifyEmail(bob, aes256Mail.emailId()).fullyVerified()).isTrue();

        // 2. AES-128 (Strong)
        LiveChannelResponse aes128Mail = emailService.sendEmail(bob, new SendEmailRequest(
                "alice@ciphermail.com",
                "AES-128 Test",
                "Confidential AES-128-CBC message spanning multiple blocks for verification!",
                "AES_128"
        ));
        assertThat(hackerAttackService.attemptCrackOrWrongKey(hacker, aes128Mail.emailId()).blocked()).isTrue();
        markDeliveredNow(aes128Mail.emailId());
        assertThat(emailService.openAndVerifyEmail(alice, aes128Mail.emailId()).fullyVerified()).isTrue();
        hackerAttackService.tamperCiphertext(hacker, aes128Mail.emailId());
        assertThat(emailService.openAndVerifyEmail(alice, aes128Mail.emailId()).fullyVerified()).isFalse();

        // 3. RSA-2048 (Strong — Direct Asymmetric)
        LiveChannelResponse rsaMail = emailService.sendEmail(alice, new SendEmailRequest(
                "bob@ciphermail.com",
                "RSA-2048 Direct Test",
                "Direct RSA-2048 OAEP encrypted message with Turkish chars: merhaba şifre 417!",
                "RSA_2048"
        ));
        assertThat(hackerAttackService.attemptCrackOrWrongKey(hacker, rsaMail.emailId()).blocked()).isTrue();
        markDeliveredNow(rsaMail.emailId());
        DecryptedEmailResponse cleanRsa = emailService.openAndVerifyEmail(bob, rsaMail.emailId());
        assertThat(cleanRsa.fullyVerified()).isTrue();
        assertThat(cleanRsa.decryptedBody()).contains("merhaba şifre 417!");

        hackerAttackService.tamperCiphertext(hacker, rsaMail.emailId());
        assertThat(emailService.openAndVerifyEmail(bob, rsaMail.emailId()).messageDecrypted()).isFalse();
        hackerAttackService.restorePacket(hacker, rsaMail.emailId());
        assertThat(emailService.openAndVerifyEmail(bob, rsaMail.emailId()).fullyVerified()).isTrue();

        // 4. Caesar (ROT-K) — Weak -> Hacker CRACKS and reads plaintext!
        LiveChannelResponse caesarMail = emailService.sendEmail(alice, new SendEmailRequest(
                "bob@ciphermail.com",
                "Weak Caesar Test",
                "Hello Bob meet at the secret lab with this code",
                "CAESAR"
        ));
        AttackResultResponse crackedCaesar = hackerAttackService.attemptCrackOrWrongKey(hacker, caesarMail.emailId());
        assertThat(crackedCaesar.blocked()).isFalse();
        assertThat(crackedCaesar.recoveredPlaintext()).isEqualTo("Hello Bob meet at the secret lab with this code");
        assertThat(crackedCaesar.steps()).hasSize(2);
        markDeliveredNow(caesarMail.emailId());
        assertThat(emailService.openAndVerifyEmail(bob, caesarMail.emailId()).fullyVerified()).isTrue();

        // 5. XOR Stream — Weak -> Blind MITM tries Caesar (fails), then XOR CRACKS and reads plaintext!
        LiveChannelResponse xorMail = emailService.sendEmail(alice, new SendEmailRequest(
                "bob@ciphermail.com",
                "Weak XOR Test",
                "Hello Bob meet at the secret lab with this code",
                "XOR_STREAM"
        ));
        // Confirm Hacker's live wire view hides the algorithm (blind MITM)
        assertThat(emailService.getLiveChannel(hacker).cryptoSuiteLabel()).contains("UNKNOWN");

        AttackResultResponse crackedXor = hackerAttackService.attemptCrackOrWrongKey(hacker, xorMail.emailId());
        assertThat(crackedXor.blocked()).isFalse();
        assertThat(crackedXor.recoveredPlaintext()).isEqualTo("Hello Bob meet at the secret lab with this code");
        assertThat(crackedXor.steps()).hasSize(3);
        markDeliveredNow(xorMail.emailId());
        assertThat(emailService.openAndVerifyEmail(bob, xorMail.emailId()).fullyVerified()).isTrue();
    }

    private void markDeliveredNow(Long emailId) {
        EmailMessage msg = emailRepository.findById(emailId).orElseThrow();
        msg.setDeliverAt(Instant.now().minusSeconds(1));
        emailRepository.save(msg);
    }
}
