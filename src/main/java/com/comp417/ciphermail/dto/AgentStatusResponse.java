package com.comp417.ciphermail.dto;

public record AgentStatusResponse(
        Long id,
        String fullName,
        String email,
        boolean online
) {
}
