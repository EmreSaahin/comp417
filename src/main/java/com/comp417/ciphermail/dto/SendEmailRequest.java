package com.comp417.ciphermail.dto;

public record SendEmailRequest(
        String recipientEmail,
        String subject,
        String body,
        String cryptoSuite
) {
}
