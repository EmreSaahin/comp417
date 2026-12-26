package com.comp417.ciphermail.service;

import com.comp417.ciphermail.crypto.asymmetric.AsymmetricCipher;
import com.comp417.ciphermail.crypto.asymmetric.RsaDirectMessageCipher;
import com.comp417.ciphermail.crypto.hash.HashAlgorithm;
import com.comp417.ciphermail.crypto.key.RsaKeyVault;
import com.comp417.ciphermail.crypto.signature.DigitalSignature;
import com.comp417.ciphermail.crypto.symmetric.Aes128CbcCipher;
import com.comp417.ciphermail.crypto.symmetric.Aes256GcmCipher;
import com.comp417.ciphermail.crypto.symmetric.CaesarRotKCipher;
import com.comp417.ciphermail.crypto.symmetric.SymmetricCipher;
import com.comp417.ciphermail.crypto.symmetric.SymmetricCipher.EncryptedPayload;
import com.comp417.ciphermail.crypto.symmetric.WeakXorStreamCipher;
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
 * Core email encryption & verification workflow implementing COMP417 Requirements 2, 3, and 4.
 * Supports 5 standalone algorithms (each in its own file):
 * - Strong: AES-256, AES-128, RSA-2048
 * - Weak (Week 2 demo): Caesar (ROT-K), XOR Stream
 */
@Service
public class EmailService {

    public static final long TRANSIT_DURATION_SECONDS = 60;

    private final EmailMessageRepository emailRepository;
    private final UserRepository userRepository;
    private final RsaKeyVault keyVault;
    private final Aes256GcmCipher aes256Gcm;
    private final Aes128CbcCipher aes128Cbc;
    private final CaesarRotKCipher caesarCipher;
    private final WeakXorStreamCipher weakXorCipher;
    private final AsymmetricCipher rsaOaep;
    private final RsaDirectMessageCipher rsaDirectCipher;
    private final HashAlgorithm sha256;
    private final DigitalSignature rsaSha256Sig;
    private final AuditLogService auditLogService;
    private final TabSessionStore sessionStore;

    public EmailService(EmailMessageRepository emailRepository,
                        UserRepository userRepository,
                        RsaKeyVault keyVault,
                        Aes256GcmCipher aes256Gcm,
                        Aes128CbcCipher aes128Cbc,
                        CaesarRotKCipher caesarCipher,
                        WeakXorStreamCipher weakXorCipher,
                        AsymmetricCipher rsaOaep,
                        RsaDirectMessageCipher rsaDirectCipher,
                        HashAlgorithm sha256,
                        DigitalSignature rsaSha256Sig,
                        AuditLogService auditLogService,
                        TabSessionStore sessionStore) {
        this.emailRepository = emailRepository;
        this.userRepository = userRepository;
        this.keyVault = keyVault;
        this.aes256Gcm = aes256Gcm;
        this.aes128Cbc = aes128Cbc;
        this.caesarCipher = caesarCipher;
        this.weakXorCipher = weakXorCipher;
        this.rsaOaep = rsaOaep;
        this.rsaDirectCipher = rsaDirectCipher;
        this.sha256 = sha256;
        this.rsaSha256Sig = rsaSha256Sig;
        this.auditLogService = auditLogService;
        this.sessionStore = sessionStore;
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
        PublicKey recipientPublicKey = keyVault.decodePublicKey(recipient.getPublicKey());

        String encryptedBodyText;
        String bodyIv;
        String encryptedSymmetricKey;

        if (suite == CryptoSuite.RSA_2048) {
            // Standalone Asymmetric Mode: encrypt email directly with recipient's RSA-2048 Public Key
            encryptedBodyText = rsaDirectCipher.encryptMessage(request.body(), recipientPublicKey);
            bodyIv = "NONE (Direct RSA-2048)";
            encryptedSymmetricKey = "DIRECT_RSA_2048";
        } else {
            // Symmetric / Hybrid Mode: encrypt body with selected cipher + wrap key with recipient's RSA Public Key
            SymmetricCipher symmetricCipher = symmetricFor(suite);
            SecretKey sessionKey = symmetricCipher.generateKey();
            EncryptedPayload encryptedBody = symmetricCipher.encrypt(request.body(), sessionKey);
            encryptedBodyText = encryptedBody.ciphertextBase64();
            bodyIv = encryptedBody.ivBase64();
            encryptedSymmetricKey = rsaOaep.encryptKey(sessionKey, recipientPublicKey);
        }

        // Integrity & Authentication: SHA-256 hash + sender's RSA digital signature
        String canonical = buildCanonicalText(sender.getEmail(), recipient.getEmail(), request.subject().trim(), request.body());
        String messageHash = sha256.hash(canonical);
        String signature = rsaSha256Sig.sign(messageHash, senderSession.privateKey());

        Instant now = Instant.now();
        EmailMessage message = new EmailMessage();
        message.setSender(sender);
        message.setRecipient(recipient);
        message.setSubject(request.subject().trim());
        message.setCryptoSuite(suite);
        message.setEncryptedBody(encryptedBodyText);
        message.setBodyIv(bodyIv);
        message.setEncryptedSymmetricKey(encryptedSymmetricKey);
        message.setMessageHash(messageHash);
        message.setDigitalSignature(signature);
        message.setOriginalEncryptedBody(encryptedBodyText);
        message.setOriginalDigitalSignature(signature);
        message.setSentAt(now);
        message.setDeliverAt(now.plusSeconds(TRANSIT_DURATION_SECONDS));

        EmailMessage saved = emailRepository.save(message);

        auditLogService.record(sender.getEmail(), SecurityEventType.EMAIL_SENT,
                "Sent encrypted email #" + saved.getId() + " to " + recipient.getEmail()
                        + " using " + suite.getLabel());

        long unread = emailRepository.countByRecipientIdAndIsReadFalseAndDeliverAtLessThanEqual(sender.getId(), now);
        return toLiveResponse(saved, now, unread, false);
    }

    @Transactional(readOnly = true)
    public LiveChannelResponse getLiveChannel(SessionUser viewer) {
        Instant now = Instant.now();
        long unread = viewer.isHacker()
                ? 0
                : emailRepository.countByRecipientIdAndIsReadFalseAndDeliverAtLessThanEqual(viewer.id(), now);

        return emailRepository.findFirstByDeliverAtAfterOrderBySentAtDesc(now)
                .map(msg -> toLiveResponse(msg, now, unread, viewer.isHacker()))
                .orElseGet(() -> LiveChannelResponse.idle(now.toEpochMilli(), unread, sessionStore.getOnlineEmails()));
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
        PublicKey senderPublicKey = keyVault.decodePublicKey(msg.getSender().getPublicKey());

        if (!msg.isRead()) {
            msg.setRead(true);
            emailRepository.save(msg);
        }

        String decryptedBody;
        if (suite == CryptoSuite.RSA_2048) {
            try {
                decryptedBody = rsaDirectCipher.decryptMessage(msg.getEncryptedBody(), recipient.privateKey());
            } catch (CryptoException ex) {
                auditLogService.record(recipient.email(), SecurityEventType.VERIFICATION_FAILED,
                        "Email #" + msg.getId() + " failed RSA-2048 decryption (tampering detected).");
                return buildVerificationResponse(msg, true, false, false, false, null, null,
                        "Step 2 Failed: RSA-2048 OAEP rejected tampered ciphertext!");
            }
        } else {
            SymmetricCipher symmetricCipher = symmetricFor(suite);

            // Step 1: Decrypt symmetric key using recipient's RSA private key
            SecretKey sessionKey;
            try {
                sessionKey = rsaOaep.decryptKey(msg.getEncryptedSymmetricKey(), recipient.privateKey());
            } catch (CryptoException ex) {
                auditLogService.record(recipient.email(), SecurityEventType.VERIFICATION_FAILED,
                        "Email #" + msg.getId() + " failed RSA key decryption.");
                return buildVerificationResponse(msg, false, false, false, false, null, null,
                        "Step 1 Failed: Could not decrypt symmetric key with your RSA private key.");
            }

            // Step 2: Decrypt email content using the symmetric cipher
            try {
                decryptedBody = symmetricCipher.decrypt(msg.getEncryptedBody(), msg.getBodyIv(), sessionKey);
            } catch (CryptoException ex) {
                auditLogService.record(recipient.email(), SecurityEventType.VERIFICATION_FAILED,
                        "Email #" + msg.getId() + " failed " + symmetricCipher.algorithmName() + " decryption (tampering detected).");
                return buildVerificationResponse(msg, true, false, false, false, null, null,
                        "Step 2 Failed: " + symmetricCipher.algorithmName() + " rejected tampered ciphertext!");
            }
        }

        // Step 3: Recompute SHA-256 hash and verify integrity
        String canonical = buildCanonicalText(msg.getSender().getEmail(), msg.getRecipient().getEmail(), msg.getSubject(), decryptedBody);
        String computedHash = sha256.hash(canonical);
        boolean hashMatches = sha256.matches(canonical, msg.getMessageHash());

        // Step 4: Verify sender's RSA digital signature
        boolean signatureValid = rsaSha256Sig.verify(computedHash, msg.getDigitalSignature(), senderPublicKey);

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
            case AES_256 -> aes256Gcm;
            case AES_128 -> aes128Cbc;
            case CAESAR -> caesarCipher;
            case XOR_STREAM -> weakXorCipher;
            case RSA_2048 -> throw new IllegalArgumentException("RSA-2048 uses direct asymmetric encryption, not a symmetric cipher.");
        };
    }

    public DigitalSignature signatureAlgorithm() {
        return rsaSha256Sig;
    }

    private CryptoSuite parseSuite(String raw) {
        if (raw == null || raw.isBlank()) {
            return CryptoSuite.AES_256;
        }
        try {
            return CryptoSuite.valueOf(raw.trim());
        } catch (IllegalArgumentException ex) {
            return CryptoSuite.AES_256;
        }
    }

    private String buildCanonicalText(String senderEmail, String recipientEmail, String subject, String body) {
        return senderEmail + "\n" + recipientEmail + "\n" + subject + "\n" + body;
    }

    private LiveChannelResponse toLiveResponse(EmailMessage msg, Instant now, long unread, boolean blindViewer) {
        return new LiveChannelResponse(
                true,
                msg.getId(),
                msg.getSender().getFullName(),
                msg.getSender().getEmail(),
                msg.getRecipient().getFullName(),
                msg.getRecipient().getEmail(),
                blindViewer ? "UNKNOWN (Blind MITM)" : msg.getCryptoSuite().getLabel(),
                msg.getSentAt().toEpochMilli(),
                msg.getDeliverAt().toEpochMilli(),
                now.toEpochMilli(),
                msg.isTampered(),
                msg.getEncryptedBody(),
                unread,
                sessionStore.getOnlineEmails()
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
