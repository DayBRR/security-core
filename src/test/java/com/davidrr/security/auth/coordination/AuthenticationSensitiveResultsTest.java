package com.davidrr.security.auth.coordination;

import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.contract.coordination.*;
import com.davidrr.security.jwt.issuance.PreparedAccessToken;
import com.fasterxml.jackson.databind.*;
import org.junit.jupiter.api.Test;
import java.lang.reflect.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.atomic.*;
import java.util.function.Function;
import static com.davidrr.security.auth.coordination.TransactionalLoginTest.*;
import static com.davidrr.security.contract.coordination.CoordinatorFixture.*;
import static org.junit.jupiter.api.Assertions.*;

class AuthenticationSensitiveResultsTest {
    @Test void refreshPendingIsDestroyedForAllDestinationsAndCallerRemainsIntact() {
        for(CommitMode mode:CommitMode.values()) try(var f=fixtureA()) {
            AtomicReference<char[]> pendingBuffer=new AtomicReference<>();
            AtomicReference<Object> pending=new AtomicReference<>(); AtomicBoolean capture=new AtomicBoolean();
            var raw=f.units();
            wire(f,new AuthUnitOfWork() {
                public <T> T committed(AuthOperationBudget budget,Function<AuthTransaction,T> callback) {
                    return raw.committed(budget,tx->{ T result=callback.apply(tx); if(capture.get()) { pending.set(result); pendingBuffer.set((char[])field(result,"refresh")); } return result; });
                }
            });
            char[] original=CoordinatorReplayContract.login(f), backup=original.clone();
            try {
                capture.set(true); f.commitMode(mode); var result=f.refresh(original);
                assertArrayEquals(backup,original); assertNotNull(pendingBuffer.get());
                assertArrayEquals(new char[43],pendingBuffer.get(),"[C25] refresh pending buffer survived");
                assertNull(field(pending.get(),"access")); result.credentials().ifPresent(AuthorizedCredentials::close);
            } finally { Arrays.fill(original,'\0'); Arrays.fill(backup,'\0'); }
        }
    }
    private static Object field(Object owner, String name) {
        try { var field = owner.getClass().getDeclaredField(name); field.setAccessible(true); return field.get(owner); }
        catch (ReflectiveOperationException failure) { throw new AssertionError("Missing private ownership field"); }
    }
    @Test void pendingOwnedBufferIsClearedForSuccessRollbackAndBothUnknownDestinations() {
        for (CommitMode mode : CommitMode.values()) try (var f = fixtureA()) {
            AtomicReference<char[]> buffer = new AtomicReference<>(); AtomicReference<Object> pending = new AtomicReference<>();
            AuthUnitOfWork raw = f.units();
            wire(f, new AuthUnitOfWork() {
                @Override public <T> T committed(AuthOperationBudget budget, Function<AuthTransaction,T> callback) {
                    return raw.committed(budget, tx -> {
                        T result = callback.apply(tx); pending.set(result); buffer.set((char[]) field(result, "refresh")); return result;
                    });
                }
            });
            f.commitMode(mode); var result = f.login(f.good());
            assertNotNull(buffer.get()); assertArrayEquals(new char[43], buffer.get(), "[C25] pending retained refresh");
            assertNull(field(pending.get(), "access"), "[C25] pending retained prepared JWT");
            if (mode == CommitMode.CONFIRMED) {
                try (var pair = result.credentials().orElseThrow()) {
                    char[] returned = pair.refreshToken();
                    try { assertFalse(Arrays.equals(new char[43], returned)); assertNotNull(f.reader().verify(pair.accessToken())); }
                    finally { Arrays.fill(returned, '\0'); }
                }
            } else assertTrue(result.credentials().isEmpty());
            assertTrue(f.randomBuffersCleared());
        }
    }
    @Test void providerOwnedAndReturnedCopiesAreClearedWithoutClearingAuthorizedCopy() {
        try (var f = fixtureA()) {
            RefreshSecrets original = f.secrets;
            AtomicReference<char[]> own = new AtomicReference<>(), copy = new AtomicReference<>();
            f.secrets = new RefreshSecrets() {
                @Override public Secret generate(AuthOperationBudget budget) {
                    Secret secret = original.generate(budget); own.set((char[]) field(secret, "value"));
                    return new Secret() {
                        @Override public char[] copy() { char[] result = secret.copy(); copy.set(result); return result; }
                        @Override public void close() { secret.close(); }
                    };
                }
                @Override public RefreshDigest digest(char[] input, AuthOperationBudget budget) { return original.digest(input, budget); }
            }; wire(f);
            var result = f.login(f.good());
            assertArrayEquals(new char[43], own.get()); assertArrayEquals(new char[43], copy.get());
            try (var pair = result.credentials().orElseThrow()) {
                char[] x = pair.refreshToken(), y = pair.refreshToken();
                try { assertNotSame(x, y); x[0] = '!'; assertNotEquals(x[0], y[0]); }
                finally { Arrays.fill(x, '\0'); Arrays.fill(y, '\0'); }
            }
        }
    }
    @Test void cleanupFailureCannotHideUnknownRollbackOrKnownCommit() {
        for (CommitMode mode : CommitMode.values()) try (var f = fixtureA()) {
            LoginCredentialVerifier<LocalCredential> original = f.verifier;
            f.verifier = (input, budget) -> {
                var attempt = original.verify(input, budget);
                return new LoginCredentialVerifier.Attempt() {
                    @Override public CredentialIssueProof proof() { return attempt.proof(); }
                    @Override public void close() { attempt.close(); throw new IllegalStateException("synthetic cleanup diagnostic"); }
                };
            }; f.commitMode(mode); wire(f);
            var result = f.login(f.good());
            assertEquals(switch (mode) {
                case CONFIRMED -> AuthenticationOutcome.Status.FAILED_AFTER_COMMIT;
                case ROLLBACK -> AuthenticationOutcome.Status.ROLLBACK_CONFIRMED;
                default -> AuthenticationOutcome.Status.COMMIT_UNKNOWN;
            }, result.status());
            assertTrue(result.credentials().isEmpty()); assertEquals(0, f.counts().publications());
            assertFalse(result.toString().contains("synthetic cleanup diagnostic"));
        }
    }
    @Test void secretCloseFailureHappensBeforeBusinessWritesAndIsContained() {
        try (var f = fixtureA()) {
            var original = f.secrets;
            f.secrets = new RefreshSecrets() {
                @Override public Secret generate(AuthOperationBudget budget) {
                    var actual = original.generate(budget);
                    return new Secret() {
                        @Override public char[] copy() { return actual.copy(); }
                        @Override public void close() { actual.close(); throw new IllegalStateException("synthetic secret diagnostic"); }
                    };
                }
                @Override public RefreshDigest digest(char[] input, AuthOperationBudget budget) { return original.digest(input, budget); }
            }; wire(f);
            denied(f.login(f.good()), AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT, AuthenticationOutcome.Reason.INTEGRITY_FAILURE);
            assertTrue(f.observe().tokens().isEmpty()); assertEquals(0, f.counts().signatures());
        }
    }
    @Test void observerIsOutsideTransitionRunsOnceAndCannotChangeAuthorization() {
        try (var f = fixtureA()) {
            AtomicInteger observed = new AtomicInteger();
            f.observer = (status, elapsed) -> {
                assertEquals(AuthenticationOutcome.Status.AUTHORIZED, status); assertFalse(elapsed.isNegative());
                assertEquals(1, f.counts().returned());
                CredentialProofRetirementContract.invalid("[C13] observer saw active proof", () -> f.binding().identity(f.capturedProof()));
                observed.incrementAndGet(); throw new IllegalStateException("synthetic observer diagnostic");
            }; wire(f);
            var result = f.login(f.good()); assertEquals(AuthenticationOutcome.Status.AUTHORIZED, result.status());
            result.credentials().orElseThrow().close(); assertEquals(1, observed.get()); assertEquals(1, f.counts().callbacks());
        }
    }
    @Test void outcomesCannotAccidentallySerializeAndErrorsContainNoCredentialObjects() throws Exception {
        try (var f = wire(fixtureA())) {
            var good = f.login(f.good()); ObjectMapper mapper = new ObjectMapper();
            try (var pair = good.credentials().orElseThrow()) {
                assertEquals("AuthenticationOutcome[REDACTED]", good.toString());
                assertEquals("AuthorizedCredentials[REDACTED]", pair.toString());
                assertThrows(JsonMappingException.class, () -> mapper.writeValueAsString(good));
                assertThrows(JsonMappingException.class, () -> mapper.writeValueAsString(pair));
            }
            var denied = f.login(f.bad()); assertTrue(denied.credentials().isEmpty());
            for (Field field : AuthenticationOutcome.class.getDeclaredFields()) {
                assertFalse(Throwable.class.isAssignableFrom(field.getType())); assertNotEquals(PreparedAccessToken.class, field.getType());
                assertNotEquals(char[].class, field.getType()); assertNotEquals(CredentialIssueProof.class, field.getType());
            }
            assertEquals(0, AuthorizedCredentials.class.getConstructors().length); assertEquals(0, AuthenticationOutcome.class.getConstructors().length);
        }
    }
    @Test void resultConstructionFailureAfterAckDoesNotPretendRollbackOrUnknown() {
        try (var f = fixtureA()) {
            var real = f.issuer;
            // Deliberately corrupt a trusted SPI result in test memory. No public factory is added.
            f.issuer = issuer((tx, lease, proof) -> {
                var token = real.prepareLogin(tx, lease, proof);
                try { var field = PreparedAccessToken.class.getDeclaredField("compactToken"); field.setAccessible(true); field.set(token, null); }
                catch (ReflectiveOperationException failure) { throw new AssertionError("Synthetic corruption failed"); }
                return token;
            }); wire(f);
            denied(f.login(f.good()), AuthenticationOutcome.Status.FAILED_AFTER_COMMIT, AuthenticationOutcome.Reason.UNEXPECTED);
            assertEquals(1, f.observe().tokens().size()); assertEquals(1, f.observe().evidence().size());
            assertEquals(0, f.counts().publications());
        }
    }
    @Test void customDigestCannotMutateTheCoordinatorsOwnedRefresh() {
        try (var f = fixtureA()) {
            var original = f.secrets;
            f.secrets = new RefreshSecrets() {
                @Override public Secret generate(AuthOperationBudget budget) { return original.generate(budget); }
                @Override public RefreshDigest digest(char[] input, AuthOperationBudget budget) {
                    RefreshDigest result = original.digest(input, budget); Arrays.fill(input, '\0'); return result;
                }
            }; wire(f);
            var result = f.login(f.good()); assertEquals(AuthenticationOutcome.Status.AUTHORIZED, result.status());
            try (var pair = result.credentials().orElseThrow()) {
                char[] clear = pair.refreshToken();
                try { assertTrue(f.observe().tokens().containsKey(original.digest(clear, f.directBudget()))); }
                finally { Arrays.fill(clear, '\0'); }
            }
        }
    }
}
