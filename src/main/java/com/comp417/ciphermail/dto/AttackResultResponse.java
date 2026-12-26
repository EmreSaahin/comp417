package com.comp417.ciphermail.dto;

import java.util.List;

public record AttackResultResponse(
        Long emailId,
        String attackType,
        boolean blocked,
        String message,
        boolean tampered,
        String currentCiphertext,
        String detectedCipher,
        String recoveredPlaintext,
        long totalDurationMs,
        List<AttackStep> steps
) {
    public record AttackStep(
            String phase,
            String detail,
            String status,
            long durationMs
    ) {
    }

    public static AttackResultResponse simple(Long emailId, String attackType, boolean blocked,
                                              String message, boolean tampered, String currentCiphertext) {
        return new AttackResultResponse(
                emailId, attackType, blocked, message, tampered, currentCiphertext,
                null, null, 0L, List.of()
        );
    }
}
