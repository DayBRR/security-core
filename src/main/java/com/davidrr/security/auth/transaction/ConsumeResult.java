package com.davidrr.security.auth.transaction;

/** NOT_CURRENT writes nothing and requires subsequent inspection/classification; it is not REUSED. */
public enum ConsumeResult { ROTATED, NOT_CURRENT }
