package com.davidrr.security.auth.coordination;

import com.davidrr.security.auth.transaction.*;
import org.junit.jupiter.api.Test;
import java.io.Serializable;
import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;

/** Public synthetic vectors only. Durable V08/V11, full V09 cleanup on rollback/UNKNOWN and
 * V10 repository/authority isolation require the later coordinator and backend suites.
 */
class RefreshSecretsTest {
    private static final String WIRE = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    private static final String A = "659ff06dd83add02a2f431af37b265f2d955a2f158f56513aac369eaeab3ac33";
    private static final String B = "659f2403e169da74a5412cc4d241cb2b2fa7257623e6d0cee43f6531cee18fed";
    private static final Instant EXP = Instant.parse("2030-01-01T00:00:00Z");

    private static AuthOperationBudget budget() {
        return new MonotonicAuthBudget(Duration.ofSeconds(1), () -> 0L);
    }
    private static SecureRandomRefreshSecrets provider(String context) {
        return new SecureRandomRefreshSecrets(context, new SampleRandom());
    }
    private static final class SampleRandom extends SecureRandom {
        private int calls;
        private byte[] captured;
        private boolean fail;
        @Override public void nextBytes(byte[] bytes) {
            calls++;
            assertEquals(32, bytes.length);
            captured = bytes;
            for (int i = 0; i < bytes.length; i++) bytes[i] = (byte) i;
            if (fail) throw new ProviderException("synthetic provider diagnostic");
        }
    }

    @Test void v01ToV03ExactEncodingAndContextDigests() {
        SampleRandom random = new SampleRandom();
        SecureRandomRefreshSecrets a = new SecureRandomRefreshSecrets("fixture-A", random);
        try (RefreshSecrets.Secret secret = a.generate(budget())) {
            char[] chars = secret.copy();
            try {
                assertArrayEquals(WIRE.toCharArray(), chars);
                assertEquals(A, a.digest(chars, budget()).value());
                assertEquals(B, provider("fixture-B").digest(chars, budget()).value());
                assertEquals(1, random.calls);
                assertArrayEquals(new byte[32], random.captured);
            } finally { Arrays.fill(chars, '\0'); }
        }
    }

    @Test void v04RejectsAllNoncanonicalResidualBits() {
        char[] chars = WIRE.toCharArray();
        // A permissive decoder accepts all three aliases with identical raw bytes.
        byte[] expected = Base64.getUrlDecoder().decode(WIRE);
        for (char last : new char[] {'9', '-', '_'}) {
            chars[42] = last;
            assertArrayEquals(expected, Base64.getUrlDecoder().decode(new String(chars)));
            var failure = assertThrows(IllegalArgumentException.class,
                    () -> provider("fixture-A").digest(chars, budget()));
            assertEquals("Invalid refresh secret", failure.getMessage());
            assertNull(failure.getCause());
        }
        Arrays.fill(chars, '\0'); Arrays.fill(expected, (byte) 0);
    }

    @Test void v05RejectsShapeWithoutNormalizationOrUnboundedCopy() {
        List<char[]> bad = new ArrayList<>();
        for (String value : List.of(WIRE + "=", " " + WIRE, WIRE + "\n", WIRE.substring(1),
                "+" + WIRE.substring(1), "/" + WIRE.substring(1),
                WIRE.substring(0, 20) + "\n" + WIRE.substring(21),
                WIRE.substring(0, 20) + "\u0100" + WIRE.substring(21))) bad.add(value.toCharArray());
        bad.add(new char[1_000_000]);
        bad.add(null);
        SecureRandomRefreshSecrets secrets = provider("fixture-A");
        for (char[] value : bad) {
            var failure = assertThrows(IllegalArgumentException.class, () -> secrets.digest(value, budget()));
            assertEquals("Invalid refresh secret", failure.getMessage());
        }
    }

    @Test void v06RejectsInvalidContextsAndPreservesUnicodeExactly() throws Exception {
        for (String context : Arrays.asList(null, "", " ", "x".repeat(129), "a\0b", "a\nb",
                "a\u007fb", "\ud800", "\udc00", "\ud800x")) {
            var failure = assertThrows(IllegalArgumentException.class,
                    () -> new SecureRandomRefreshSecrets(context, new SampleRandom()));
            assertEquals("Invalid refresh configuration", failure.getMessage());
        }
        assertThrows(IllegalArgumentException.class, () -> new SecureRandomRefreshSecrets("fixture-A", null));
        for (String context : List.of("caf\u00e9", "cafe\u0301", "fixture-\ud83d\udd12"))
            assertEquals(independentDigest(context), provider(context).digest(WIRE.toCharArray(), budget()).value());
        assertNotEquals(provider("caf\u00e9").digest(WIRE.toCharArray(), budget()),
                provider("cafe\u0301").digest(WIRE.toCharArray(), budget()));
    }

    private static String independentDigest(String context) throws Exception {
        // Independent complete preimage construction, not a call to implementation helpers.
        byte[] preimage = ("security-core:refresh:v1\0" + context + "\0" + WIRE)
                .getBytes(StandardCharsets.UTF_8);
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(preimage));
    }

    @Test void v07ExactPreimageAndNoLegacyDigest() throws Exception {
        byte[] preimage = ("security-core:refresh:v1\0fixture-A\0" + WIRE).getBytes(StandardCharsets.US_ASCII);
        assertEquals(78, preimage.length);
        assertEquals(0, preimage[24]); assertEquals(0, preimage[34]);
        assertEquals(A, independentDigest("fixture-A"));
        assertEquals(B, independentDigest("fixture-B"));
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        for (byte[] wrong : List.of(WIRE.getBytes(StandardCharsets.US_ASCII),
                Base64.getUrlDecoder().decode(WIRE),
                ("security-core:refresh:v1\\0fixture-A\\0" + WIRE).getBytes(StandardCharsets.US_ASCII),
                ("security-core:refresh:v1\0fixture-A\0" + WIRE + "\n").getBytes(StandardCharsets.US_ASCII)))
            assertNotEquals(A, HexFormat.of().formatHex(sha.digest(wrong)));
    }

    @Test void v08RandomFailureIsSanitizedAndBuffersAreClearedWithoutRetry() {
        SampleRandom random = new SampleRandom(); random.fail = true;
        SecureRandomRefreshSecrets secrets = new SecureRandomRefreshSecrets("fixture-A", random);
        AuthTransitionException failure = assertThrows(AuthTransitionException.class, () -> secrets.generate(budget()));
        assertEquals(AuthTransitionFailure.DEPENDENCY_UNAVAILABLE, failure.failure());
        assertNull(failure.getCause());
        assertFalse(failure.toString().contains("synthetic provider diagnostic"));
        assertEquals(1, random.calls); assertArrayEquals(new byte[32], random.captured);
    }

    @Test void v08BudgetIsCheckedBeforeAndAfterRandomWithoutRetry() {
        SampleRandom random = new SampleRandom();
        SecureRandomRefreshSecrets secrets = new SecureRandomRefreshSecrets("fixture-A", random);
        for (int failAt : List.of(1, 2, 3)) {
            AtomicInteger checks = new AtomicInteger();
            AuthOperationBudget limited = new AuthOperationBudget() {
                @Override public Duration remaining() { requireRemaining(); return Duration.ofNanos(1); }
                @Override public void requireRemaining() {
                    if (checks.incrementAndGet() == failAt)
                        throw new AuthTransitionException(AuthTransitionFailure.BUDGET_EXHAUSTED);
                }
            };
            int before = random.calls;
            assertEquals(AuthTransitionFailure.BUDGET_EXHAUSTED,
                    assertThrows(AuthTransitionException.class, () -> secrets.generate(limited)).failure());
            assertEquals(before + (failAt == 1 ? 0 : 1), random.calls);
            if (random.captured != null) assertArrayEquals(new byte[32], random.captured);
        }
        assertThrows(IllegalArgumentException.class, () -> secrets.generate(null));
        assertThrows(IllegalArgumentException.class, () -> secrets.digest(WIRE.toCharArray(), null));
    }

    @Test void v09SecretCopiesCloseAndRepresentation() throws Exception {
        RefreshSecrets.Secret secret = provider("fixture-A").generate(budget());
        Field field = secret.getClass().getDeclaredField("value"); field.setAccessible(true);
        char[] owned = (char[]) field.get(secret);
        char[] one = secret.copy(), two = secret.copy();
        assertNotSame(owned, one); assertNotSame(one, two);
        one[0] = '!'; assertArrayEquals(WIRE.toCharArray(), secret.copy());
        assertEquals("RefreshSecret[REDACTED]", secret.toString());
        assertFalse(secret instanceof Serializable);
        assertTrue(Modifier.isPrivate(secret.getClass().getModifiers()));
        secret.close(); secret.close();
        assertArrayEquals(new char[43], owned);
        assertArrayEquals(WIRE.toCharArray(), two); // caller copy remains caller-owned
        assertEquals("Refresh secret closed", assertThrows(IllegalStateException.class, secret::copy).getMessage());
        Arrays.fill(one, '\0'); Arrays.fill(two, '\0');
    }

    @Test void v09DigestDoesNotModifyCallerBufferAndBudgetFailureLeaksNothing() {
        char[] input = WIRE.toCharArray();
        AtomicInteger checks = new AtomicInteger();
        AuthOperationBudget limited = new AuthOperationBudget() {
            @Override public Duration remaining() { return Duration.ofNanos(1); }
            @Override public void requireRemaining() {
                if (checks.incrementAndGet() == 3)
                    throw new AuthTransitionException(AuthTransitionFailure.BUDGET_EXHAUSTED);
            }
        };
        assertThrows(AuthTransitionException.class, () -> provider("fixture-A").digest(input, limited));
        assertArrayEquals(WIRE.toCharArray(), input);
        assertEquals("RefreshDigest[REDACTED]", provider("fixture-A").digest(input, budget()).toString());
        Arrays.fill(input, '\0');
    }

    @Test void v10LocalContextIsolationAndRepeatSamplesDoNotClaimDurableUniqueness() {
        SecureRandomRefreshSecrets a = provider("fixture-A"), b = provider("fixture-B");
        for (int i = 0; i < 3; i++) {
            try (var one = a.generate(budget()); var two = b.generate(budget())) {
                char[] x = one.copy(), y = two.copy();
                try {
                    assertArrayEquals(x, y); // synthetic identical samples are not regenerated here
                    assertEquals(A, a.digest(x, budget()).value());
                    assertEquals(B, b.digest(y, budget()).value());
                } finally { Arrays.fill(x, '\0'); Arrays.fill(y, '\0'); }
            }
        }
    }

    @Test void authorizedCredentialsCopyClearAndRejectEveryAccessorAfterClose() throws Exception {
        char[] input = WIRE.toCharArray();
        AuthorizedCredentials credentials = new AuthorizedCredentials("synthetic-access", input, EXP, EXP);
        input[0] = '!';
        char[] first = credentials.refreshToken(); first[0] = '!';
        assertArrayEquals(WIRE.toCharArray(), credentials.refreshToken());
        assertEquals("synthetic-access", credentials.accessToken());
        assertEquals(EXP, credentials.accessExpiresAt()); assertEquals(EXP, credentials.refreshExpiresAt());
        Field field = AuthorizedCredentials.class.getDeclaredField("refresh"); field.setAccessible(true);
        char[] owned = (char[]) field.get(credentials);
        assertEquals("AuthorizedCredentials[REDACTED]", credentials.toString());
        credentials.close(); credentials.close();
        assertArrayEquals(new char[43], owned);
        assertThrows(IllegalStateException.class, credentials::refreshToken);
        assertThrows(IllegalStateException.class, credentials::accessToken);
        assertThrows(IllegalStateException.class, credentials::accessExpiresAt);
        assertThrows(IllegalStateException.class, credentials::refreshExpiresAt);
        Arrays.fill(input, '\0'); Arrays.fill(first, '\0');
    }

    @Test void outcomeCoherenceAndNoSecretRepresentations() {
        try (var pair = new AuthorizedCredentials("synthetic-access", WIRE.toCharArray(), EXP, EXP)) {
            var outcome = new AuthenticationOutcome(AuthenticationOutcome.Status.AUTHORIZED,
                    AuthenticationOutcome.Reason.NONE, pair);
            assertSame(pair, outcome.credentials().orElseThrow());
            assertEquals("AuthenticationOutcome[REDACTED]", outcome.toString());
            for (var status : AuthenticationOutcome.Status.values()) {
                if (status != AuthenticationOutcome.Status.AUTHORIZED)
                    assertThrows(IllegalArgumentException.class,
                            () -> new AuthenticationOutcome(status, AuthenticationOutcome.Reason.UNEXPECTED, pair));
                assertThrows(IllegalArgumentException.class,
                        () -> new AuthenticationOutcome(status, AuthenticationOutcome.Reason.NONE, null));
            }
            assertThrows(IllegalArgumentException.class, () -> new AuthenticationOutcome(
                    AuthenticationOutcome.Status.AUTHORIZED, AuthenticationOutcome.Reason.UNEXPECTED, pair));
        }
        assertThrows(IllegalArgumentException.class, () -> new AuthenticationOutcome(null, AuthenticationOutcome.Reason.NONE, null));
        assertThrows(IllegalArgumentException.class, () -> new AuthenticationOutcome(AuthenticationOutcome.Status.DENIED_NO_WRITES, null, null));
        var denied = new AuthenticationOutcome(AuthenticationOutcome.Status.DENIED_NO_WRITES,
                AuthenticationOutcome.Reason.REFRESH_EXPIRED, null);
        assertTrue(denied.credentials().isEmpty());
        assertEquals(AuthenticationOutcome.Status.DENIED_NO_WRITES, denied.status());
        assertEquals(AuthenticationOutcome.Reason.REFRESH_EXPIRED, denied.reason());
        assertThrows(IllegalArgumentException.class, () -> new AuthenticationOutcome(
                AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED, AuthenticationOutcome.Reason.UNEXPECTED, null));
        assertThrows(IllegalArgumentException.class, () -> new AuthenticationOutcome(
                AuthenticationOutcome.Status.PREPARED_EXPIRED_AFTER_COMMIT, AuthenticationOutcome.Reason.UNEXPECTED, null));
        for (var status : List.of(AuthenticationOutcome.Status.ROLLBACK_CONFIRMED,
                AuthenticationOutcome.Status.COMMIT_UNKNOWN, AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT,
                AuthenticationOutcome.Status.FAILED_AFTER_COMMIT)) {
            assertTrue(new AuthenticationOutcome(status, AuthenticationOutcome.Reason.INTEGRITY_FAILURE, null).credentials().isEmpty());
            assertThrows(IllegalArgumentException.class, () -> new AuthenticationOutcome(status, AuthenticationOutcome.Reason.REFRESH_REUSED, null));
        }
        assertTrue(new AuthenticationOutcome(AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED,
                AuthenticationOutcome.Reason.REFRESH_REUSED, null).credentials().isEmpty());
        for (var reason : List.of(AuthenticationOutcome.Reason.TOKEN_EXPIRED, AuthenticationOutcome.Reason.REFRESH_EXPIRED))
            assertTrue(new AuthenticationOutcome(AuthenticationOutcome.Status.PREPARED_EXPIRED_AFTER_COMMIT, reason, null).credentials().isEmpty());
    }

    @Test void resultConstructionAndSerializationSurfaceAreRestricted() throws Exception {
        for (Class<?> type : List.of(AuthenticationOutcome.class, AuthorizedCredentials.class)) {
            assertEquals(0, type.getConstructors().length);
            assertTrue(Modifier.isFinal(type.getModifiers())); assertFalse(type.isRecord());
            assertFalse(Serializable.class.isAssignableFrom(type));
            assertEquals(Object.class, type.getMethod("equals", Object.class).getDeclaringClass());
            assertEquals(Object.class, type.getMethod("hashCode").getDeclaringClass());
            for (Method method : type.getDeclaredMethods()) {
                assertFalse(method.getName().startsWith("get"));
                assertFalse(Modifier.isProtected(method.getModifiers()));
                assertEquals(0, method.getAnnotations().length);
            }
        }
        for (char[] invalid : Arrays.asList(null, new char[0], new char[43], (WIRE.substring(0, 42) + "9").toCharArray()))
            assertThrows(IllegalArgumentException.class, () -> new AuthorizedCredentials("synthetic", invalid, EXP, EXP));
        assertThrows(IllegalArgumentException.class, () -> new AuthorizedCredentials(null, WIRE.toCharArray(), EXP, EXP));
        assertThrows(IllegalArgumentException.class, () -> new AuthorizedCredentials(" ", WIRE.toCharArray(), EXP, EXP));
        assertThrows(IllegalArgumentException.class, () -> new AuthorizedCredentials("synthetic", WIRE.toCharArray(), null, EXP));
        assertThrows(IllegalArgumentException.class, () -> new AuthorizedCredentials("synthetic", WIRE.toCharArray(), EXP, null));
    }
}
