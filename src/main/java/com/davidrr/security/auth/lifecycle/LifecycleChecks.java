package com.davidrr.security.auth.lifecycle;

import java.time.Duration;

final class LifecycleChecks {
    private LifecycleChecks() {}
    static String text(String value, int max) {
        if (value == null || value.isBlank() || value.length() > max
                || !value.equals(value.strip())) throw invalid();
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (Character.isISOControl(c) || Character.isLowSurrogate(c)) throw invalid();
            if (Character.isHighSurrogate(c)
                    && (++i == value.length() || !Character.isLowSurrogate(value.charAt(i)))) throw invalid();
        }
        return value;
    }
    static void timeout(Duration value) {
        try {
            if (value == null || value.isNegative() || value.isZero()
                    || value.toNanos() > Long.MAX_VALUE / 4) throw invalid();
        } catch (ArithmeticException e) { throw invalid(); }
    }
    static IllegalArgumentException invalid() { return new IllegalArgumentException("Invalid session lifecycle value"); }
}
