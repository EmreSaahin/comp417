package com.comp417.ciphermail.dto;

import java.time.Instant;

public record DecryptedEmailResponse(
        Long id,
        String senderName,
        String senderEmail,
        String subject,
        String cryptoSuiteLabel,
        Instant sentAt,
        boolean keyDecrypted,
        boolean messageDecrypted,
        boolean hashMatches,
        boolean signatureValid,
        boolean fullyVerified,
        String decryptedBody,
        String errorMessage,
        String encryptedBody,
        String encryptedSymmetricKey,
        String storedHash,
        String computedHash,
        String digitalSignature
) {
}
