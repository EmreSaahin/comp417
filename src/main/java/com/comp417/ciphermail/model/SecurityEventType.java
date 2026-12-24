package com.comp417.ciphermail.model;

public enum SecurityEventType {
    REGISTER,
    LOGIN_SUCCESS,
    LOGIN_FAILED,
    ACCOUNT_LOCKED,
    EMAIL_SENT,
    EMAIL_VERIFIED,
    VERIFICATION_FAILED,
    ATTACK_EXECUTED
}
