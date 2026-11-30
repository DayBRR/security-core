package com.davidrr.security.auth.transaction;

public enum AccountInvalidationCause {
    LOGOUT_ALL, ACCOUNT_DISABLED, CREDENTIALS_CHANGED, PERMISSIONS_CHANGED, REPLAY_CONFIRMED
}
