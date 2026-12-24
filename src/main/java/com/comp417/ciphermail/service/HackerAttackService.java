package com.comp417.ciphermail.service;

import com.comp417.ciphermail.crypto.asymmetric.AsymmetricCipher;
import com.comp417.ciphermail.crypto.signature.DigitalSignature;
import com.comp417.ciphermail.dto.AttackResultResponse;
import com.comp417.ciphermail.dto.SessionUser;
import com.comp417.ciphermail.exception.AuthException;
import com.comp417.ciphermail.exception.CryptoException;
import com.comp417.ciphermail.model.EmailMessage;
import com.comp417.ciphermail.model.SecurityEventType;
import com.comp417.ciphermail.repository.EmailMessageRepository;
import java.util.Base64;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Live MITM Hacker attack service accessible only to the HACKER_ADMIN account.
 * Demonstrates confidentiality (wrong-key rejection), integrity (ciphertext tampering),
 * and sender authentication (forged signature with hacker's private key).
 */
@Service
public class HackerAttackService {

    private final EmailMessageRepository emailRepository;
    private final AsymmetricCipher rsaOaep;
    private final EmailService emailService;
    private final AuditLogService auditLogService;

    public HackerAttackService(EmailMessageRepository emailRepository,
                               AsymmetricCipher rsaOaep,
                               EmailService emailService,
                               AuditLogService auditLogService) {
        this.emailRepository = emailRepository;
        this.rsaOaep = rsaOaep;
        this.emailService = emailService;
        this.auditLogService = auditLogService;
    }

    @Transactional
    public AttackResultResponse attemptWrongKeyDecrypt(SessionUser hacker, Long emailId) {
        requireHacker(hacker);
        EmailMessage msg = findEmail(emailId);

        try {
            rsaOaep.decryptKey(msg.getEncryptedSymmetricKey(), hacker.privateKey());
            return new AttackResultResponse(emailId, "WRONG_KEY", false,
                    "Unexpectedly decrypted key.", msg.isTampered(), msg.getEncryptedBody());
        } catch (CryptoException ex) {
            auditLogService.record(hacker.email(), SecurityEventType.ATTACK_EXECUTED,
                    "Wrong-key RSA decryption attempt on email #" + emailId + " was blocked.");
            return new AttackResultResponse(emailId, "WRONG_KEY", true,
                    "BLOCKED: RSA-2048 OAEP rejected Hacker's private key. Confidentiality holds — 0 plaintext bytes exposed.",
                    msg.isTampered(), msg.getEncryptedBody());
        }
    }

    @Transactional
    public AttackResultResponse tamperCiphertext(SessionUser hacker, Long emailId) {
        requireHacker(hacker);
        EmailMessage msg = findEmail(emailId);
        backupIfMissing(msg);

        // Restore clean signature so ciphertext tampering is isolated
        msg.setDigitalSignature(msg.getOriginalDigitalSignature());
        byte[] bytes = Base64.getDecoder().decode(msg.getOriginalEncryptedBody());
        if (bytes.length > 0) {
            bytes[0] ^= (byte) 0xFF;
        }
        msg.setEncryptedBody(Base64.getEncoder().encodeToString(bytes));
        msg.setTampered(true);
        emailRepository.save(msg);

        auditLogService.record(hacker.email(), SecurityEventType.ATTACK_EXECUTED,
                "MITM flipped byte 0 of ciphertext on email #" + emailId + " (" + msg.getCryptoSuite().getLabel() + ").");

        return new AttackResultResponse(emailId, "TAMPER_CIPHERTEXT", false,
                "MITM ATTACK INJECTED: Flipped byte 0 of stored ciphertext. Recipient will detect this upon opening!",
                true, msg.getEncryptedBody());
    }

    @Transactional
    public AttackResultResponse forgeSignature(SessionUser hacker, Long emailId) {
        requireHacker(hacker);
        EmailMessage msg = findEmail(emailId);
        backupIfMissing(msg);

        // Keep clean ciphertext so decrypt & hash pass, but sign hash with HACKER's private key!
        msg.setEncryptedBody(msg.getOriginalEncryptedBody());
        DigitalSignature signer = emailService.signatureFor(msg.getCryptoSuite());
        String forgedSignature = signer.sign(msg.getMessageHash(), hacker.privateKey());
        msg.setDigitalSignature(forgedSignature);
        msg.setTampered(true);
        emailRepository.save(msg);

        auditLogService.record(hacker.email(), SecurityEventType.ATTACK_EXECUTED,
                "MITM replaced sender's digital signature on email #" + emailId + " with Hacker's forged signature.");

        return new AttackResultResponse(emailId, "FORGE_SIGNATURE", false,
                "FORGED SIGNATURE INJECTED: Signed email hash with Hacker's private key. Recipient's Step 4 (Sender Auth) will reject it!",
                true, msg.getEncryptedBody());
    }

    @Transactional
    public AttackResultResponse restorePacket(SessionUser hacker, Long emailId) {
        requireHacker(hacker);
        EmailMessage msg = findEmail(emailId);

        if (msg.getOriginalEncryptedBody() != null) {
            msg.setEncryptedBody(msg.getOriginalEncryptedBody());
        }
        if (msg.getOriginalDigitalSignature() != null) {
            msg.setDigitalSignature(msg.getOriginalDigitalSignature());
        }
        msg.setTampered(false);
        emailRepository.save(msg);

        auditLogService.record(hacker.email(), SecurityEventType.ATTACK_EXECUTED,
                "Restored original encrypted payload and signature on email #" + emailId + ".");

        return new AttackResultResponse(emailId, "RESTORE", true,
                "RESTORED: Clean ciphertext and authentic sender signature restored.",
                false, msg.getEncryptedBody());
    }

    private void requireHacker(SessionUser user) {
        if (user == null || !user.isHacker()) {
            throw new AuthException("Only the Hacker/Admin account can run MITM attacks.");
        }
    }

    private EmailMessage findEmail(Long emailId) {
        return emailRepository.findById(emailId)
                .orElseThrow(() -> new IllegalArgumentException("Packet #" + emailId + " not found."));
    }

    private void backupIfMissing(EmailMessage msg) {
        if (msg.getOriginalEncryptedBody() == null) {
            msg.setOriginalEncryptedBody(msg.getEncryptedBody());
        }
        if (msg.getOriginalDigitalSignature() == null) {
            msg.setOriginalDigitalSignature(msg.getDigitalSignature());
        }
    }
}
