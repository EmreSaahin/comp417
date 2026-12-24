package com.comp417.ciphermail.service;

import com.comp417.ciphermail.crypto.asymmetric.AsymmetricCipher;
import com.comp417.ciphermail.crypto.hash.HashAlgorithm;
import com.comp417.ciphermail.crypto.hash.Sha256Hash;
import com.comp417.ciphermail.crypto.hash.Sha512Hash;
import com.comp417.ciphermail.crypto.key.RsaKeyVault;
import com.comp417.ciphermail.crypto.signature.DigitalSignature;
import com.comp417.ciphermail.crypto.signature.RsaSha256Signature;
import com.comp417.ciphermail.crypto.signature.RsaSha512Signature;
import com.comp417.ciphermail.crypto.symmetric.Aes128CbcCipher;
import com.comp417.ciphermail.crypto.symmetric.Aes256GcmCipher;
import com.comp417.ciphermail.crypto.symmetric.SymmetricCipher;
import com.comp417.ciphermail.crypto.symmetric.SymmetricCipher.EncryptedPayload;
import com.comp417.ciphermail.dto.DecryptedEmailResponse;
import com.comp417.ciphermail.dto.InboxItemResponse;
import com.comp417.ciphermail.dto.LiveChannelResponse;
import com.comp417.ciphermail.dto.SendEmailRequest;
import com.comp417.ciphermail.dto.SessionUser;
import com.comp417.ciphermail.exception.AuthException;
import com.comp417.ciphermail.exception.CryptoException;
import com.comp417.ciphermail.model.CryptoSuite;
import com.comp417.ciphermail.model.EmailMessage;
import com.comp417.ciphermail.model.SecurityEventType;
import com.comp417.ciphermail.model.User;
import com.comp417.ciphermail.repository.EmailMessageRepository;
import com.comp417.ciphermail.repository.UserRepository;
import java.security.PublicKey;
import java.time.Instant;
import java.util.List;
import javax.crypto.SecretKey;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Core hybrid email workflow directly implementing COMP417 Requirements 2, 3, and 4.
 * Delegates every cryptographic step to its dedicated single-responsibility algorithm class.
 */
@Service
public class EmailService {

    public static final long TRANSIT_DURATION_SECONDS = 60;

    private final EmailMessageRepository emailRepository;
    private final UserRepository userRepository;
    private final RsaKeyVault keyVault;
    private final Aes256GcmCipher aes256Gcm;
    private final Aes128CbcCipher aes128Cbc;
    private final AsymmetricCipher rsaOaep;
    private final Sha256Hash sha256;
    private final Sha512Hash sha512;
    private final RsaSha256Signature rsaSha256Sig;
    private final RsaSha512Signature rsaSha512Sig;
    private final AuditLogService auditLogService;

    public EmailService(EmailMessageRepository emailRepository,
                        UserRepository userRepository,
                        RsaKeyVault keyVault,
                        Aes256GcmCipher aes256Gcm,
                        Aes128CbcCipher aes128Cbc,
                        AsymmetricCipher rsaOaep,
                        Sha256Hash sha256,
                        Sha512Hash sha512,
                        RsaSha256Signature rsaSha256Sig,
                        RsaSha512Signature rsaSha512Sig,
                        AuditLogService auditLogService) {
        this.emailRepository = emailRepository;
        this.userRepository = userRepository;
        this.keyVault = keyVault;
        this.aes256Gcm = aes256Gcm;
        this.aes128Cbc = aes128Cbc;
        this.rsaOaep = rsaOaep;
        this.sha256 = sha256;
        this.sha512 = sha512;
        this.rsaSha256Sig = rsaSha256Sig;
        this.rsaSha512Sig = rsaSha512Sig;
        this.auditLogService = auditLogService;
    }

    @Transactional
    public LiveChannelResponse sendEmail(SessionUser senderSession, SendEmailRequest request) {
        if (senderSession.isHacker()) {
            throw new AuthException("Hacker account cannot send normal user emails.");
        }
        if (request.subject() == null || request.subject().isBlank()
                || request.body() == null || request.body().isBlank()) {
            throw new IllegalArgumentException("Subject and message body are required.");
        }

        User sender = userRepository.findById(senderSession.id())
                .orElseThrow(() -> new IllegalArgumentException("Sender account not found."));
        String recipientEmail = AuthService.normalizeEmail(request.recipientEmail());
        User recipient = userRepository.findByEmail(recipientEmail)
                .orElseThrow(() -> new IllegalArgumentException("Recipient not found: " + recipientEmail));

        CryptoSuite suite = parseSuite(request.cryptoSuite());
        SymmetricCipher symmetricCipher = symmetricFor(suite);
        HashAlgorithm hashAlgorithm = hashFor(suite);
        DigitalSignature digitalSignature = signatureFor(suite);

        // Requirement 2.1: Encrypt email content using a fresh random symmetric key
        SecretKey sessionKey = symmetricCipher.generateKey();
        EncryptedPayload encryptedBody = symmetricCipher.encrypt(request.body(), sessionKey);

        // Requirement 2.2: Encrypt the symmetric key using the recipient's RSA public key
        PublicKey recipientPublicKey = keyVault.decodePublicKey(recipient.getPublicKey());
        String encryptedSymmetricKey = rsaOaep.encryptKey(sessionKey, recipientPublicKey);

        // Requirement 3.1: Generate a secure hash of the email
        String canonical = buildCanonicalText(sender.getEmail(), recipient.getEmail(), request.subject().trim(), request.body());
        String messageHash = hashAlgorithm.hash(canonical);

        // Requirement 3.2: Digitally sign the hash using the sender's private key
        String signature = digitalSignature.sign(messageHash, senderSession.privateKey());

        Instant now = Instant.now();
        EmailMessage message = new EmailMessage();
        message.setSender(sender);
        message.setRecipient(recipient);
        message.setSubject(request.subject().trim());
        message.setCryptoSuite(suite);
        message.setEncryptedBody(encryptedBody.ciphertextBase64());
        message.setBodyIv(encryptedBody.ivBase64());
        message.setEncryptedSymmetricKey(encryptedSymmetricKey);
        message.setMessageHash(messageHash);
        message.setDigitalSignature(signature);
        message.setOriginalEncryptedBody(encryptedBody.ciphertextBase64());
        message.setOriginalDigitalSignature(signature);
        message.setSentAt(now);
        message.setDeliverAt(now.plusSeconds(TRANSIT_DURATION_SECONDS));

        EmailMessage saved = emailRepository.save(message);

        auditLogService.record(sender.getEmail(), SecurityEventType.EMAIL_SENT,
                "Sent encrypted email #" + saved.getId() + " to " + recipient.getEmail()
                        + " using " + suite.getLabel());

        long unread = emailRepository.countByRecipientIdAndIsReadFalseAndDeliverAtLessThanEqual(sender.getId(), now);
        return toLiveResponse(saved, now, unread);
    }

    @Transactional(readOnly = true)
    public LiveChannelResponse getLiveChannel(SessionUser viewer) {
        Instant now = Instant.now();
        long unread = viewer.isHacker()
                ? 0
                : emailRepository.countByRecipientIdAndIsReadFalseAndDeliverAtLessThanEqual(viewer.id(), now);

        return emailRepository.findFirstByDeliverAtAfterOrderBySentAtDesc(now)
                .map(msg -> toLiveResponse(msg, now, unread))
                .orElseGet(() -> LiveChannelResponse.idle(now.toEpochMilli(), unread));
    }

    @Transactional(readOnly = true)
    public List<InboxItemResponse> listInbox(SessionUser recipient) {
        Instant now = Instant.now();
        return emailRepository
                .findByRecipientIdAndDeliverAtLessThanEqualOrderBySentAtDesc(recipient.id(), now)
                .stream()
                .map(msg -> new InboxItemResponse(
                        msg.getId(),
                        msg.getSender().getFullName(),
                        msg.getSender().getEmail(),
                        msg.getSubject(),
                        msg.getCryptoSuite().getLabel(),
                        msg.getSentAt(),
                        msg.isRead(),
                        msg.isTampered()
                ))
                .toList();
    }

    @Transactional
    public DecryptedEmailResponse openAndVerifyEmail(SessionUser recipient, Long emailId) {
        EmailMessage msg = emailRepository.findById(emailId)
                .orElseThrow(() -> new IllegalArgumentException("Email not found."));

        if (!msg.getRecipient().getId().equals(recipient.id())) {
            throw new AuthException("You can only open emails addressed to you.");
        }
        if (msg.getDeliverAt().isAfter(Instant.now())) {
            throw new IllegalArgumentException("This email is still in transit.");
        }

        CryptoSuite suite = msg.getCryptoSuite();
        SymmetricCipher symmetricCipher = symmetricFor(suite);
        HashAlgorithm hashAlgorithm = hashFor(suite);
        DigitalSignature digitalSignature = signatureFor(suite);
        PublicKey senderPublicKey = keyVault.decodePublicKey(msg.getSender().getPublicKey());

        if (!msg.isRead()) {
            msg.setRead(true);
            emailRepository.save(msg);
        }

        // Requirement 4.1: Recipient decrypts the symmetric key using their private key
        SecretKey sessionKey;
        try {
            sessionKey = rsaOaep.decryptKey(msg.getEncryptedSymmetricKey(), recipient.privateKey());
        } catch (CryptoException ex) {
            auditLogService.record(recipient.email(), SecurityEventType.VERIFICATION_FAILED,
                    "Email #" + msg.getId() + " failed RSA key decryption.");
            return buildVerificationResponse(msg, false, false, false, false, null, null,
                    "Step 1 Failed: Could not decrypt symmetric key with your RSA private key.");
        }

        // Requirement 4.2: Recipient decrypts the email content using the symmetric key
        String decryptedBody;
        try {
            decryptedBody = symmetricCipher.decrypt(msg.getEncryptedBody(), msg.getBodyIv(), sessionKey);
        } catch (CryptoException ex) {
            auditLogService.record(recipient.email(), SecurityEventType.VERIFICATION_FAILED,
                    "Email #" + msg.getId() + " failed " + symmetricCipher.algorithmName() + " decryption (tampering detected).");
            return buildVerificationResponse(msg, true, false, false, false, null, null,
                    "Step 2 Failed: " + symmetricCipher.algorithmName() + " rejected tampered ciphertext!");
        }

        // Requirement 4.3: Recipient recomputes and verifies the hash for message integrity
        String canonical = buildCanonicalText(msg.getSender().getEmail(), msg.getRecipient().getEmail(), msg.getSubject(), decryptedBody);
        String computedHash = hashAlgorithm.hash(canonical);
        boolean hashMatches = hashAlgorithm.matches(canonical, msg.getMessageHash());

        // Requirement 4.4: Recipient verifies sender's digital signature using sender's public key
        boolean signatureValid = digitalSignature.verify(computedHash, msg.getDigitalSignature(), senderPublicKey);

        String error = null;
        if (!hashMatches && !signatureValid) {
            error = "Steps 3 & 4 Failed: Integrity hash mismatch and digital signature invalid (ciphertext was modified)!";
        } else if (!hashMatches) {
            error = "Step 3 Failed: Message integrity hash does not match!";
        } else if (!signatureValid) {
            error = "Step 4 Failed: Digital signature is invalid — message was NOT signed by " + msg.getSender().getEmail() + "!";
        }

        if (error == null) {
            auditLogService.record(recipient.email(), SecurityEventType.EMAIL_VERIFIED,
                    "Verified email #" + msg.getId() + " from " + msg.getSender().getEmail() + " (" + suite.getLabel() + ").");
        } else {
            auditLogService.record(recipient.email(), SecurityEventType.VERIFICATION_FAILED,
                    "Email #" + msg.getId() + " verification alert: " + error);
        }

        return buildVerificationResponse(msg, true, true, hashMatches, signatureValid,
                decryptedBody, computedHash, error);
    }

    public SymmetricCipher symmetricFor(CryptoSuite suite) {
        return switch (suite) {
            case AES256_RSA_SHA256, AES256_RSA_SHA512 -> aes256Gcm;
            case AES128_RSA_SHA256 -> aes128Cbc;
        };
    }

    public HashAlgorithm hashFor(CryptoSuite suite) {
        return switch (suite) {
            case AES256_RSA_SHA256, AES128_RSA_SHA256 -> sha256;
            case AES256_RSA_SHA512 -> sha512;
        };
    }

    public DigitalSignature signatureFor(CryptoSuite suite) {
        return switch (suite) {
            case AES256_RSA_SHA256, AES128_RSA_SHA256 -> rsaSha256Sig;
            case AES256_RSA_SHA512 -> rsaSha512Sig;
        };
    }

    private CryptoSuite parseSuite(String raw) {
        if (raw == null || raw.isBlank()) {
            return CryptoSuite.AES256_RSA_SHA256;
        }
        try {
            return CryptoSuite.valueOf(raw.trim());
        } catch (IllegalArgumentException ex) {
            return CryptoSuite.AES256_RSA_SHA256;
        }
    }

    private String buildCanonicalText(String senderEmail, String recipientEmail, String subject, String body) {
        return senderEmail + "\n" + recipientEmail + "\n" + subject + "\n" + body;
    }

    private LiveChannelResponse toLiveResponse(EmailMessage msg, Instant now, long unread) {
        return new LiveChannelResponse(
                true,
                msg.getId(),
                msg.getSender().getFullName(),
                msg.getSender().getEmail(),
                msg.getRecipient().getFullName(),
                msg.getRecipient().getEmail(),
                msg.getCryptoSuite().getLabel(),
                msg.getSentAt().toEpochMilli(),
                msg.getDeliverAt().toEpochMilli(),
                now.toEpochMilli(),
                msg.isTampered(),
                msg.getEncryptedBody(),
                unread
        );
    }

    private DecryptedEmailResponse buildVerificationResponse(EmailMessage msg,
                                                             boolean keyOk,
                                                             boolean decryptOk,
                                                             boolean hashOk,
                                                             boolean sigOk,
                                                             String decryptedBody,
                                                             String computedHash,
                                                             String errorMessage) {
        return new DecryptedEmailResponse(
                msg.getId(),
                msg.getSender().getFullName(),
                msg.getSender().getEmail(),
                msg.getSubject(),
                msg.getCryptoSuite().getLabel(),
                msg.getSentAt(),
                keyOk,
                decryptOk,
                hashOk,
                sigOk,
                keyOk && decryptOk && hashOk && sigOk,
                decryptedBody,
                errorMessage,
                msg.getEncryptedBody(),
                msg.getEncryptedSymmetricKey(),
                msg.getMessageHash(),
                computedHash,
                msg.getDigitalSignature()
        );
    }
}
