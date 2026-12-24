package com.comp417.ciphermail.dto;

import java.time.Instant;

public record InboxItemResponse(
        Long id,
        String senderName,
        String senderEmail,
        String subject,
        String cryptoSuiteLabel,
        Instant sentAt,
        boolean read,
        boolean tampered
) {
}
