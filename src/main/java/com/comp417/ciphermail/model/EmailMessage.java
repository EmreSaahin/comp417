package com.comp417.ciphermail.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;

@Entity
@Table(name = "email_messages")
public class EmailMessage {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "sender_id", nullable = false)
    private User sender;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "recipient_id", nullable = false)
    private User recipient;

    @Column(nullable = false, length = 200)
    private String subject;

    @Enumerated(EnumType.STRING)
    @Column(name = "crypto_suite", nullable = false, columnDefinition = "VARCHAR(32)")
    private CryptoSuite cryptoSuite = CryptoSuite.AES_256;

    @Column(name = "encrypted_body", nullable = false, columnDefinition = "CLOB")
    private String encryptedBody;

    @Column(name = "body_iv", nullable = false, length = 64)
    private String bodyIv;

    @Column(name = "encrypted_symmetric_key", nullable = false, columnDefinition = "CLOB")
    private String encryptedSymmetricKey;

    @Column(name = "message_hash", nullable = false, length = 128)
    private String messageHash;

    @Column(name = "digital_signature", nullable = false, columnDefinition = "CLOB")
    private String digitalSignature;

    @Column(name = "sent_at", nullable = false, updatable = false)
    private Instant sentAt;

    @Column(name = "deliver_at", nullable = false)
    private Instant deliverAt;

    @Column(name = "is_read", nullable = false)
    private boolean isRead = false;

    @Column(name = "is_tampered", nullable = false)
    private boolean tampered = false;

    @Column(name = "original_encrypted_body", columnDefinition = "CLOB")
    private String originalEncryptedBody;

    @Column(name = "original_digital_signature", columnDefinition = "CLOB")
    private String originalDigitalSignature;

    public EmailMessage() {
    }

    @PrePersist
    protected void onCreate() {
        if (this.sentAt == null) {
            this.sentAt = Instant.now();
        }
        if (this.deliverAt == null) {
            this.deliverAt = this.sentAt.plusSeconds(60);
        }
    }

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }

    public User getSender() { return sender; }
    public void setSender(User sender) { this.sender = sender; }

    public User getRecipient() { return recipient; }
    public void setRecipient(User recipient) { this.recipient = recipient; }

    public String getSubject() { return subject; }
    public void setSubject(String subject) { this.subject = subject; }

    public CryptoSuite getCryptoSuite() { return cryptoSuite; }
    public void setCryptoSuite(CryptoSuite cryptoSuite) { this.cryptoSuite = cryptoSuite; }

    public String getEncryptedBody() { return encryptedBody; }
    public void setEncryptedBody(String encryptedBody) { this.encryptedBody = encryptedBody; }

    public String getBodyIv() { return bodyIv; }
    public void setBodyIv(String bodyIv) { this.bodyIv = bodyIv; }

    public String getEncryptedSymmetricKey() { return encryptedSymmetricKey; }
    public void setEncryptedSymmetricKey(String encryptedSymmetricKey) { this.encryptedSymmetricKey = encryptedSymmetricKey; }

    public String getMessageHash() { return messageHash; }
    public void setMessageHash(String messageHash) { this.messageHash = messageHash; }

    public String getDigitalSignature() { return digitalSignature; }
    public void setDigitalSignature(String digitalSignature) { this.digitalSignature = digitalSignature; }

    public Instant getSentAt() { return sentAt; }
    public void setSentAt(Instant sentAt) { this.sentAt = sentAt; }

    public Instant getDeliverAt() { return deliverAt; }
    public void setDeliverAt(Instant deliverAt) { this.deliverAt = deliverAt; }

    public boolean isRead() { return isRead; }
    public void setRead(boolean read) { isRead = read; }

    public boolean isTampered() { return tampered; }
    public void setTampered(boolean tampered) { this.tampered = tampered; }

    public String getOriginalEncryptedBody() { return originalEncryptedBody; }
    public void setOriginalEncryptedBody(String originalEncryptedBody) { this.originalEncryptedBody = originalEncryptedBody; }

    public String getOriginalDigitalSignature() { return originalDigitalSignature; }
    public void setOriginalDigitalSignature(String originalDigitalSignature) { this.originalDigitalSignature = originalDigitalSignature; }
}
