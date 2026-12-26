package com.comp417.ciphermail.dto;

import java.util.Set;

public record LiveChannelResponse(
        boolean active,
        Long emailId,
        String senderName,
        String senderEmail,
        String recipientName,
        String recipientEmail,
        String cryptoSuiteLabel,
        long sentAtEpochMs,
        long deliverAtEpochMs,
        long serverNowEpochMs,
        boolean tampered,
        String ciphertextPreview,
        long unreadInboxCount,
        Set<String> onlineEmails
) {
    public static LiveChannelResponse idle(long serverNowEpochMs, long unreadInboxCount, Set<String> onlineEmails) {
        return new LiveChannelResponse(
                false, null, null, null, null, null, null,
                0, 0, serverNowEpochMs, false, null, unreadInboxCount, onlineEmails
        );
    }
}
