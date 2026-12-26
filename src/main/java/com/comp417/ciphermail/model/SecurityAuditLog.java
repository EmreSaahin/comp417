package com.comp417.ciphermail.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.Locale;

@Entity
@Table(name = "security_audit_logs")
public class SecurityAuditLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "user_email", nullable = false, length = 120)
    private String userEmail;

    @Enumerated(EnumType.STRING)
    @Column(name = "event_type", nullable = false, columnDefinition = "VARCHAR(32)")
    private SecurityEventType eventType;

    @Column(nullable = false, length = 400)
    private String details;

    @Column(name = "event_time", nullable = false, updatable = false)
    private Instant eventTime;

    public SecurityAuditLog() {
    }

    public SecurityAuditLog(String userEmail, SecurityEventType eventType, String details) {
        this.userEmail = userEmail;
        this.eventType = eventType;
        this.details = details;
    }

    @PrePersist
    protected void onCreate() {
        if (this.userEmail != null) {
            this.userEmail = this.userEmail.trim().toLowerCase(Locale.ROOT);
        }
        if (this.eventTime == null) {
            this.eventTime = Instant.now();
        }
    }

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }

    public String getUserEmail() { return userEmail; }
    public void setUserEmail(String userEmail) { this.userEmail = userEmail; }

    public SecurityEventType getEventType() { return eventType; }
    public void setEventType(SecurityEventType eventType) { this.eventType = eventType; }

    public String getDetails() { return details; }
    public void setDetails(String details) { this.details = details; }

    public Instant getEventTime() { return eventTime; }
    public void setEventTime(Instant eventTime) { this.eventTime = eventTime; }
}
