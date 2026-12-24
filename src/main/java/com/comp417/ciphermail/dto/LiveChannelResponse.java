package com.comp417.ciphermail.dto;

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
        long unreadInboxCount
) {
    public static LiveChannelResponse idle(long serverNowEpochMs, long unreadInboxCount) {
        return new LiveChannelResponse(
                false, null, null, null, null, null, null,
                0, 0, serverNowEpochMs, false, null, unreadInboxCount
        );
    }
}
