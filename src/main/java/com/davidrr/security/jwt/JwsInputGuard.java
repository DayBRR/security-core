package com.davidrr.security.jwt;

import io.jsonwebtoken.MalformedJwtException;
import java.util.Base64;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/** Input restriction only: no payload decoding, authentication or claim validation. */
final class JwsInputGuard {
    private static final int MAX_COMPACT_CHARS = 8192;
    private static final int MAX_ENCODED_HEADER_CHARS = 1024;
    private static final int MAX_FIELDS = 32;

    private JwsInputGuard() {}

    static void check(String compact) {
        if (compact == null || compact.isEmpty() || compact.length() > MAX_COMPACT_CHARS) throw invalid();
        int first = -1, second = -1, segment = 0;
        for (int i = 0; i < compact.length(); i++) {
            char c = compact.charAt(i);
            if (c == '.') {
                if (segment == 0) throw invalid();
                if (first < 0) first = i;
                else if (second < 0) second = i;
                else throw invalid();
                segment = 0;
            } else {
                if (!(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
                        || c >= '0' && c <= '9' || c == '-' || c == '_')) throw invalid();
                segment++;
            }
        }
        if (first < 1 || first > MAX_ENCODED_HEADER_CHARS || second < 0 || segment == 0) throw invalid();
        String encoded = compact.substring(0, first);
        final byte[] bytes;
        try { bytes = Base64.getUrlDecoder().decode(encoded); }
        catch (IllegalArgumentException malformed) { throw invalid(); }
        if (!Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(encoded)) throw invalid();
        // A deliberately restricted JSON subset, not a general JSON reader. Core emits ASCII
        // string headers. Reject escapes, non-ASCII, nested values and alternate encodings.
        for (byte b : bytes) if (b < 0 || b == 0) throw invalid();
        new Header(new String(bytes, java.nio.charset.StandardCharsets.US_ASCII)).check();
    }

    private static final class Header {
        private final String text;
        private int at;
        private Header(String text) { this.text = text; }

        private void check() {
            expect('{');
            Set<String> names = new HashSet<>();
            if (take('}')) throw invalid();
            do {
                String name = string();
                if (name.isEmpty() || !names.add(name.toLowerCase(Locale.ROOT))
                        || names.size() > MAX_FIELDS || "zip".equalsIgnoreCase(name)
                        || "calg".equalsIgnoreCase(name)) throw invalid();
                expect(':');
                string();
            } while (take(','));
            expect('}');
            whitespace();
            if (at != text.length() || !names.contains("alg")) throw invalid();
        }

        private String string() {
            expect('"');
            int start = at;
            while (at < text.length()) {
                char c = text.charAt(at++);
                if (c == '"') return text.substring(start, at - 1);
                if (c < 0x20 || c == '\\' || c >= 0x7f) throw invalid();
            }
            throw invalid();
        }

        private boolean take(char expected) {
            whitespace();
            if (at < text.length() && text.charAt(at) == expected) { at++; return true; }
            return false;
        }
        private void expect(char expected) { if (!take(expected)) throw invalid(); }
        private void whitespace() {
            while (at < text.length()) {
                char c = text.charAt(at);
                if (c != ' ' && c != '\t' && c != '\r' && c != '\n') return;
                at++;
            }
        }
    }

    private static MalformedJwtException invalid() {
        return new MalformedJwtException("Invalid access token claims");
    }
}
