package com.comp417.ciphermail.dto;

public record AttackResultResponse(
        Long emailId,
        String attackType,
        boolean blocked,
        String message,
        boolean tampered,
        String currentCiphertext
) {
}
