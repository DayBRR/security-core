package com.davidrr.security.auth.coordination;

import com.davidrr.security.auth.transaction.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;

/** Local refresh-v1 only. No clear-refresh String is constructed. Buffers are cleared best-effort,
 * not a guarantee of physical heap erasure. The injected provider must be trusted and bounded;
 * the shared budget cannot interrupt an uncooperative SecureRandom implementation.
 */
public final class SecureRandomRefreshSecrets implements RefreshSecrets {
    private static final byte[] DOMAIN = "security-core:refresh:v1".getBytes(StandardCharsets.US_ASCII);
    private final byte[] context;
    private final SecureRandom random;

    public SecureRandomRefreshSecrets(String securityContextId, SecureRandom random) {
        if (!AuthenticationPolicy.validContext(securityContextId) || random == null)
            throw new IllegalArgumentException("Invalid refresh configuration");
        this.context = securityContextId.getBytes(StandardCharsets.UTF_8);
        this.random = random;
    }

    @Override public Secret generate(AuthOperationBudget budget) {
        requireBudget(budget);
        byte[] raw = new byte[32];
        byte[] encoded = null;
        char[] chars = null;
        try {
            try { random.nextBytes(raw); }
            catch (RuntimeException failure) { throw unavailable(); }
            budget.requireRemaining();
            encoded = Base64.getUrlEncoder().withoutPadding().encode(raw);
            chars = new char[43];
            for (int i = 0; i < chars.length; i++) chars[i] = (char) encoded[i];
            budget.requireRemaining();
            Secret result = new OwnedSecret(chars);
            chars = null; // ownership transfers only after every fallible operation
            return result;
        } finally {
            Arrays.fill(raw, (byte) 0);
            if (encoded != null) Arrays.fill(encoded, (byte) 0);
            if (chars != null) Arrays.fill(chars, '\0');
        }
    }

    @Override public RefreshDigest digest(char[] canonicalSecret, AuthOperationBudget budget) {
        requireBudget(budget);
        if (canonicalSecret == null || canonicalSecret.length != 43) throw invalid();
        byte[] ascii = new byte[43];
        byte[] decoded = null, recoded = null, hash = null;
        MessageDigest sha = null;
        try {
            for (int i = 0; i < ascii.length; i++) {
                char ch = canonicalSecret[i];
                if (!(ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z'
                        || ch >= '0' && ch <= '9' || ch == '-' || ch == '_')) throw invalid();
                ascii[i] = (byte) ch;
            }
            decoded = Base64.getUrlDecoder().decode(ascii);
            recoded = Base64.getUrlEncoder().withoutPadding().encode(decoded);
            if (decoded.length != 32 || !MessageDigest.isEqual(ascii, recoded)) throw invalid();
            budget.requireRemaining();
            try { sha = MessageDigest.getInstance("SHA-256"); }
            catch (NoSuchAlgorithmException failure) { throw unavailable(); }
            sha.update(DOMAIN); sha.update((byte) 0); sha.update(context); sha.update((byte) 0);
            hash = sha.digest(ascii);
            budget.requireRemaining();
            return new RefreshDigest(HexFormat.of().formatHex(hash));
        } catch (ProviderException failure) {
            throw unavailable();
        } finally {
            Arrays.fill(ascii, (byte) 0);
            if (decoded != null) Arrays.fill(decoded, (byte) 0);
            if (recoded != null) Arrays.fill(recoded, (byte) 0);
            if (hash != null) Arrays.fill(hash, (byte) 0);
            if (sha != null) sha.reset();
        }
    }

    private static void requireBudget(AuthOperationBudget budget) {
        if (budget == null) throw new IllegalArgumentException("Invalid refresh budget");
        budget.requireRemaining();
    }
    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("Invalid refresh secret");
    }
    private static AuthTransitionException unavailable() {
        return new AuthTransitionException(AuthTransitionFailure.DEPENDENCY_UNAVAILABLE);
    }

    private static final class OwnedSecret implements Secret {
        private char[] value;
        private OwnedSecret(char[] value) { this.value = value; }
        @Override public synchronized char[] copy() {
            if (value == null) throw new IllegalStateException("Refresh secret closed");
            return value.clone();
        }
        @Override public synchronized void close() {
            if (value != null) { Arrays.fill(value, '\0'); value = null; }
        }
        @Override public String toString() { return "RefreshSecret[REDACTED]"; }
    }
}
