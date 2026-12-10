package com.davidrr.security.contract.coordination;

import com.davidrr.security.account.SecurityIdentity;
import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.auth.transaction.extension.*;
import java.time.Instant;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

/** Source bounded-store contracts executed by ReferenceCoordinatorContractsTest.
 * One coherent synthetic authority does not certify real storage, restore or legacy-writer exclusion.
 * Each entry requires a fresh fixture with an admitted account and a live budget.
 */
public final class SessionLifetimeContract {
    private SessionLifetimeContract() {}
    public static <C> void refreshChain(CoordinatorFixture<C> f) {
        char[] current = CoordinatorReplayContract.login(f);
        var limits = f.observe().lifetimes();
        try {
            for (int i=0;i<3;i++) {
                f.advance(java.time.Duration.ofSeconds(1));
                var outcome = f.refresh(current);
                assertEquals(com.davidrr.security.auth.coordination.AuthenticationOutcome.Status.AUTHORIZED, outcome.status(), "[L02] rotation");
                try(var pair=outcome.credentials().orElseThrow()) {
                    java.util.Arrays.fill(current,'\0'); current=pair.refreshToken();
                    assertEquals(limits,f.observe().lifetimes(),"[L02] immutable absolute maximum");
                }
            }
            assertEquals(4, f.observe().tokens().size());
            assertEquals(1, f.observe().tokens().values().stream().filter(t -> t.state()==RefreshTokenState.ACTIVE).count());
        } finally { java.util.Arrays.fill(current,'\0'); }
    }

    /** II entry point: only initial login, no invocation of the rotation scenarios below. */
    public static <C> void initialLogin(CoordinatorFixture<C> f) {
        var outcome = f.login(f.good());
        assertEquals(com.davidrr.security.auth.coordination.AuthenticationOutcome.Status.AUTHORIZED, outcome.status());
        try (var pair = outcome.credentials().orElseThrow()) {
            var observed = f.observe();
            assertEquals(1, observed.tokens().size()); assertEquals(1, observed.lifetimes().size());
            var token = observed.tokens().values().iterator().next();
            var lifetime = observed.lifetimes().get(token.owner().sessionId());
            assertEquals(f.identity(), token.owner().identity()); assertEquals(token.owner(), lifetime.owner());
            assertEquals(observed.accounts().get(f.identity()).revision(), token.revision());
            assertEquals(lifetime.startedAt().plus(f.policy().sessionMaxLifetime()), lifetime.absoluteExpiresAt());
            Instant ttl = lifetime.startedAt().plus(f.policy().refreshTtl());
            Instant expected = ttl.isBefore(lifetime.absoluteExpiresAt()) ? ttl : lifetime.absoluteExpiresAt();
            assertEquals(expected, token.expiresAt()); assertEquals(expected, pair.refreshExpiresAt());
            assertEquals(RefreshTokenState.ACTIVE, token.state());
            assertEquals(java.util.List.of(com.davidrr.security.auth.coordination.AuthenticationEvidence.Event.LOGIN_PREPARED), observed.evidence(), "[L01] mandatory evidence absent");
        }
    }

    /** Initial bounded input cannot create a token/lifetime with a caller-expanded cap. */
    public static <C> void invalidInitialExpiry(CoordinatorFixture<C> f) {
        var before = f.observe(); Instant now = f.clock().instant();
        var failure = assertThrows(AuthTransitionException.class, () -> f.units().committed(f.directBudget(), tx -> {
            var lease = f.accounts().acquire(tx, f.identity());
            return f.bounded().createBounded(tx, lease, new NewRefreshSession(digest(77), now, now.plusSeconds(11)), now.plusSeconds(10));
        }));
        assertEquals(AuthTransitionFailure.INTEGRITY_FAILURE, failure.failure());
        assertEquals(before, f.observe(), "[L01] invalid initial expiry wrote an orphan aggregate");
    }

    /** Independent committed observer, not the transaction's pending in-memory values. */
    public interface Fixture {
        AuthUnitOfWork units();
        AccountIssueStatePort accounts();
        AtomicRefreshSessionStore store();
        BoundedRefreshSessionStore bounded();
        AuthOperationBudget budget();
        SecurityIdentity identity();
        Observation observe();
    }
    public record Observation(Map<RefreshDigest, RefreshTokenView> tokens,
                              Map<SessionId, SessionLifetimeView> lifetimes) {
        public Observation { tokens = Map.copyOf(tokens); lifetimes = Map.copyOf(lifetimes); }
    }

    public static void creationAndRotationPreserveLifetime(Fixture f) {
        Instant start = Instant.parse("2030-01-01T00:00:00Z"), absolute = start.plusSeconds(100);
        SessionId id = f.units().committed(f.budget(), tx -> f.bounded().createBounded(tx,
                f.accounts().acquire(tx, f.identity()), new NewRefreshSession(digest(1), start, start.plusSeconds(60)), absolute));
        Observation initial = f.observe();
        var expected = new SessionLifetimeView(new RefreshOwner(f.identity(), id), start, absolute);
        assertEquals(expected, initial.lifetimes().get(id), "[L01] lifetime committed with token");
        assertEquals(expected.owner(), initial.tokens().get(digest(1)).owner());
        for (int n = 1; n <= 3; n++) {
            final int current = n;
            f.units().committed(f.budget(), tx -> {
                var lease = f.accounts().acquire(tx, f.identity());
                var token = f.store().inspect(tx, lease, digest(current)).orElseThrow();
                var lifetime = f.bounded().inspectLifetime(tx, lease, digest(current)).orElseThrow();
                assertEquals(expected, lifetime, "[L02/L05] same session/start/absolute");
                assertEquals(token.owner(), lifetime.owner());
                Instant now = start.plusSeconds(current * 10L);
                assertEquals(ConsumeResult.ROTATED, f.bounded().consumeAndCreateBounded(tx, lease,
                        new RotationCommand(digest(current), digest(current + 1), now, absolute)));
                return null;
            });
            Observation committed = f.observe();
            assertEquals(expected, committed.lifetimes().get(id));
            assertEquals(expected.owner(), committed.tokens().get(digest(n + 1)).owner());
            assertEquals(absolute, committed.tokens().get(digest(n + 1)).expiresAt());
        }
    }

    public static void extensionFailsAndEqualityDoesNotConsume(Fixture f) {
        Instant start = Instant.parse("2030-01-01T00:00:00Z"), absolute = start.plusSeconds(60);
        f.units().committed(f.budget(), tx -> f.bounded().createBounded(tx,
                f.accounts().acquire(tx, f.identity()), new NewRefreshSession(digest(1), start, absolute), absolute));
        Observation before = f.observe();
        var failure = assertThrows(AuthTransitionException.class, () -> f.units().committed(f.budget(), tx ->
                f.bounded().consumeAndCreateBounded(tx, f.accounts().acquire(tx, f.identity()),
                        new RotationCommand(digest(1), digest(2), start.plusSeconds(1), absolute.plusNanos(1)))));
        assertEquals(AuthTransitionFailure.INTEGRITY_FAILURE, failure.failure());
        assertEquals(before, f.observe(), "[L05] no clipping or partial write");
        f.units().committed(f.budget(), tx -> {
            var lease = f.accounts().acquire(tx, f.identity());
            // RotationCommand requires now < successorExpiry. At/after maximum every well-formed
            // command necessarily exceeds the cap: the expired-session NOT_CURRENT takes priority.
            for (Instant now : new Instant[] {absolute, absolute.plusNanos(1)})
                assertEquals(ConsumeResult.NOT_CURRENT, f.bounded().consumeAndCreateBounded(tx, lease,
                        new RotationCommand(digest(1), digest(2), now, now.plusSeconds(1))), "[L03] no consume at/after cap");
            assertEquals(before.lifetimes().values().iterator().next(),
                    f.bounded().inspectLifetime(tx, lease, digest(1)).orElseThrow());
            assertTrue(f.bounded().inspectLifetime(tx, lease, digest(99)).isEmpty());
            return null;
        });
        assertEquals(before, f.observe());
    }

    public static void rollbackIncludesLifetimeAndToken(Fixture f) {
        Observation before = f.observe();
        Instant start = Instant.parse("2030-01-01T00:00:00Z");
        assertThrows(Abort.class, () -> f.units().committed(f.budget(), tx -> {
            f.bounded().createBounded(tx, f.accounts().acquire(tx, f.identity()),
                    new NewRefreshSession(digest(1), start, start.plusSeconds(10)), start.plusSeconds(100));
            throw new Abort();
        }));
        assertEquals(before, f.observe(), "[L04] no orphan lifetime/token after rollback");
    }

    private static RefreshDigest digest(int n) { return new RefreshDigest(String.format("%064x", n)); }
    private static final class Abort extends RuntimeException {}

    /** Independent durable edges, not merely a successful response, prove bounded lineage. */
    public static <C> void uniqueSuccessor(CoordinatorFixture<C> f) {
        char[] original=CoordinatorReplayContract.login(f);var before=f.observe().lifetimes();
        try {
            f.advance(java.time.Duration.ofSeconds(1));var result=f.refresh(original);
            assertEquals(com.davidrr.security.auth.coordination.AuthenticationOutcome.Status.AUTHORIZED,result.status(),"[L02] rotation rejected");
            try(var pair=result.credentials().orElseThrow()) {
                assertEquals(before,f.observe().lifetimes(),"[L02] absolute reset");
                assertEquals(1,f.observe().successors().size(),"[L02] parent missing");
                assertTrue(f.observe().successors().values().stream().allMatch(v->v.size()==1),"[L02] second successor");
                assertEquals(2,f.observe().tokens().size(),"[L02] hidden token");
            }
        }finally{java.util.Arrays.fill(original,'\0');}
    }

}
