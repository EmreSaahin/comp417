package com.comp417.ciphermail.model;

/**
 * Standalone encryption methods taught in COMP417 lecture slides (Weeks 2-12):
 * - 3 Strong algorithms (AES-256, AES-128, RSA-2048) — unbreakable by Hacker
 * - 2 Weak historical algorithms (Caesar ROT-K, XOR Stream) — crackable live by Hacker
 */
public enum CryptoSuite {

    AES_256("AES-256", false),
    AES_128("AES-128", false),
    RSA_2048("RSA-2048", false),
    CAESAR("Caesar (ROT-K) — Weak", true),
    XOR_STREAM("XOR Stream — Weak", true);

    private final String label;
    private final boolean weak;

    CryptoSuite(String label, boolean weak) {
        this.label = label;
        this.weak = weak;
    }

    public String getLabel() { return label; }
    public boolean isWeak() { return weak; }
}
