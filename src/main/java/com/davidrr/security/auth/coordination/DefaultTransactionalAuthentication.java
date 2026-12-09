package com.davidrr.security.auth.coordination;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.auth.transaction.extension.*;
import com.davidrr.security.jwt.issuance.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.*;
import java.util.*;
import java.util.function.LongSupplier;
import static com.davidrr.security.auth.coordination.AuthenticationOutcome.Reason;
import static com.davidrr.security.auth.coordination.AuthenticationOutcome.Status;

/** Synchronous login and refresh engine. Only a confirmed commit return permits publication.
 *
 * All injected ports are trusted, locally bounded and coherently composed. Equal context strings
 * or Java object identity cannot certify a common commit authority; adapters must prove it. Every
 * writer in the bounded domain must respect the same ordering and immutable lifetime. This class
 * adds neither independent transactions, retry, transport nor automatic framework registration.
 */
public final class DefaultTransactionalAuthentication<C> implements TransactionalAuthentication<C> {
    private final AuthenticationPolicy policy;
    private final LoginCredentialVerifier<C> verifier;
    private final AuthUnitOfWork units;
    private final AccountIssueStatePort accounts;
    private final CredentialIssueBinding binding;
    private final AtomicRefreshSessionStore sessions;
    private final BoundedRefreshSessionStore bounded;
    private final AccountRevisionWriter revisions;
    private final AccessTokenIssuer issuer;
    private final RefreshSecrets secrets;
    private final AuthenticationEvidence evidence;
    private final AuthenticationObserver observer;
    private final Clock clock;
    private final LongSupplier nanos;

    public DefaultTransactionalAuthentication(AuthenticationPolicy policy, LoginCredentialVerifier<C> verifier,
            AuthUnitOfWork units, AccountIssueStatePort accounts, CredentialIssueBinding binding,
            AtomicRefreshSessionStore sessions, BoundedRefreshSessionStore bounded,
            AccountRevisionWriter revisions, AccessTokenIssuer issuer, RefreshSecrets secrets,
            AuthenticationEvidence evidence, AuthenticationObserver observer, Clock clock, LongSupplier nanos) {
        if (policy == null || verifier == null || units == null || accounts == null || binding == null
                || sessions == null || bounded == null || revisions == null || issuer == null || secrets == null
                || evidence == null || observer == null || clock == null || nanos == null)
            throw new IllegalArgumentException("Invalid authentication composition");
        this.policy = policy; this.verifier = verifier; this.units = units; this.accounts = accounts;
        this.binding = binding; this.sessions = sessions; this.bounded = bounded; this.issuer = issuer;
        this.secrets = secrets; this.evidence = evidence; this.observer = observer; this.clock = clock; this.nanos = nanos;
        this.revisions = revisions;
    }

    @Override public AuthenticationOutcome login(C credentials) { return execute(credentials, null, false); }

    @Override public AuthenticationOutcome refresh(char[] presentedRefresh) { return execute(null, presentedRefresh, true); }

    private AuthenticationOutcome execute(C credentials, char[] presented, boolean refresh) {
        Operation op = new Operation(new Timing(nanos));
        AuthenticationOutcome result;
        AuthorizedCredentials pair = null;
        boolean transferred = false;
        try {
            op.budget = new MonotonicAuthBudget(policy.operationTimeout(), op.timing);
            time(op);
            CredentialIssueProof proof;
            SecurityIdentity hint;
            RefreshDigest digest;
            if (refresh) {
                op.rejection = Reason.ACCOUNT_STATE_REJECTED;
                if (!RefreshClassifier.canonical(presented)) return observedDenial(op, Reason.REFRESH_INVALID);
                char[] owned = presented.clone();
                try { digest = checkedDigest(op, owned); }
                finally { Arrays.fill(owned, '\0'); }
                Optional<RefreshOwner> owner = sessions.locateOwner(digest, op.budget);
                if (owner == null) throw integrity();
                if (owner.isEmpty()) return observedDenial(op, Reason.REFRESH_INVALID);
                op.ownerHint = owner.get(); hint = owner.get().identity(); proof = null;
            } else {
                if (credentials == null) throw new AuthStateRejectedException();
                op.attempt = verifier.verify(credentials, op.budget);
                if (op.attempt == null) throw integrity();
                proof = op.attempt.proof();
                if (proof == null) throw integrity();
                hint = binding.identity(proof);
                if (hint == null) throw integrity();
                digest = null;
            }
            time(op); op.budget.requireRemaining();
            Transition transition;
            final Transition[] callbackResult = new Transition[1];
            try {
                transition = units.committed(op.budget, tx -> {
                    if (op.callbackEntered) throw integrity();
                    op.callbackEntered = true;
                    try { return callbackResult[0] = refresh ? prepareRefresh(op, tx, digest) : prepare(op, tx, hint, proof); }
                    catch (AuthTransitionException failure) {
                        // Only the UoW can report commit destination. A subordinate port cannot
                        // manufacture it by throwing a commit code inside the callback.
                        if (failure.failure() == AuthTransitionFailure.COMMIT_UNKNOWN
                                || failure.failure() == AuthTransitionFailure.ROLLBACK_CONFIRMED) throw integrity();
                        op.technicalReason = reason(failure); throw failure;
                    } catch (RuntimeException failure) {
                        op.technicalReason = failure instanceof AuthStateRejectedException ? Reason.UNEXPECTED : reason(failure);
                        throw failure;
                    }
                });
                op.confirmed = true; // capture confirmed return BEFORE any fallible local action
            } catch (AuthTransitionException failure) {
                op.unitFailure = failure.failure(); throw failure;
            }
            if (!op.callbackEntered || transition == null || transition != callbackResult[0]) throw integrity();
            if (transition instanceof Denial denial) {
                result = new AuthenticationOutcome(denial.effects ? Status.DENIED_EFFECTS_CONFIRMED : Status.DENIED_NO_WRITES,
                        denial.reason, null);
            } else {
                PendingTransition prepared = (PendingTransition) transition;
                if (prepared != op.pending) throw integrity();
                if (!op.closeCapabilities()) throw integrity();
                op.budget.requireRemaining(); checkExpiry(op, time(op));
                op.budget.requireRemaining(); // Clock/check work must not hide an exhausted deadline.
                pair = new AuthorizedCredentials(prepared.access.compactToken(), prepared.refresh,
                        prepared.access.expiresAt(), prepared.refreshExpiry);
                op.budget.requireRemaining(); // Failed construction never leaves a partial pair.
                result = new AuthenticationOutcome(Status.AUTHORIZED, Reason.NONE, pair);
                transferred = true;
            }
        } catch (RuntimeException failure) {
            result = failed(op, failure);
        } finally {
            // Explicit cleanup does not attach secret-bearing suppressed exceptions or overwrite
            // a known transaction result. Errors fatal to the JVM are not converted to successes.
            op.closeCapabilities();
            if (op.pending != null) op.pending.destroy();
            if (!transferred && pair != null) pair.close();
        }
        // Metrics use already collected monotonic samples; an unreliable clock cannot rewrite
        // the transaction result. No background workers or potentially unbounded remote sink.
        if (op.timing.valid) {
            try { observer.completed(result.status(), Duration.ofNanos(op.timing.elapsed)); }
            catch (RuntimeException ignored) { /* best effort; never retry login */ }
        }
        return result;
    }

    /** Input/unknown denials have no transaction and no candidate to publish. */
    private AuthenticationOutcome observedDenial(Operation op, Reason reason) {
        op.budget.requireRemaining();
        AuthenticationOutcome result = new AuthenticationOutcome(Status.DENIED_NO_WRITES, reason, null);
        if (op.timing.valid) try { observer.completed(result.status(), Duration.ofNanos(op.timing.elapsed)); }
        catch (RuntimeException ignored) { /* local best effort */ }
        return result;
    }
    private RefreshDigest checkedDigest(Operation op, char[] value) {
        RefreshDigest expected = profileDigest(value);
        char[] isolated = value.clone();
        try {
            RefreshDigest actual = secrets.digest(isolated, op.budget);
            if (actual == null || !equalDigest(expected, actual)) throw integrity();
        } finally { Arrays.fill(isolated, '\0'); }
        op.budget.requireRemaining(); return expected;
    }
    private record Views(RefreshTokenView token, SessionLifetimeView lifetime) {}
    private Views views(Operation op, AuthTransaction tx, AccountIssueLease lease, RefreshDigest digest) {
        Optional<RefreshTokenView> token = sessions.inspect(tx, lease, digest);
        Optional<SessionLifetimeView> lifetime = bounded.inspectLifetime(tx, lease, digest);
        if (token == null || lifetime == null) throw integrity();
        if (token.isEmpty()) {
            if (lifetime.isPresent()) throw integrity();
            return null;
        }
        if (lifetime.isEmpty() || !op.ownerHint.equals(token.get().owner())
                || !op.ownerHint.equals(lifetime.get().owner())) throw integrity();
        context(op, tx); return new Views(token.get(), lifetime.get());
    }
    private Transition classify(Operation op, AuthTransaction tx, AccountIssueLease lease,
            RefreshDigest digest, Views views, Instant now) {
        if (views == null) return new Denial(Reason.REFRESH_INVALID, false);
        RefreshClassifier.Kind kind;
        try { kind = RefreshClassifier.classify(views.token, views.lifetime, now, policy.replayWindow()); }
        catch (DateTimeException | ArithmeticException invalidTime) { throw new LocalFailure(Reason.INVALID_TIME); }
        return switch (kind) {
            case ACTIVE -> null;
            case EXPIRED -> new Denial(Reason.REFRESH_EXPIRED, false);
            case REVOKED -> new Denial(Reason.REFRESH_REVOKED, false);
            case REUSED -> new Denial(Reason.REFRESH_REUSED, false);
            case REPLAY -> {
                boolean first = sessions.recordReplayOnce(tx, lease, digest, now);
                if (first) {
                    sessions.revokeAll(tx, lease, SessionCloseReason.REPLAY, now);
                    if (revisions.advance(tx, lease, AccountInvalidationCause.REPLAY_CONFIRMED) == null) throw integrity();
                    evidence.append(tx, lease, AuthenticationEvidence.Event.REPLAY_ACCOUNT);
                }
                yield new Denial(Reason.REFRESH_REUSED, first);
            }
        };
    }
    private Transition prepareRefresh(Operation op, AuthTransaction tx, RefreshDigest digest) {
        AccountIssueLease lease = accounts.acquire(tx, op.ownerHint.identity());
        if (lease == null) throw integrity();
        accounts.requireActive(tx, lease); context(op, tx);
        Views initial = views(op, tx, lease, digest);
        Transition denial = classify(op, tx, lease, digest, initial, time(op));
        if (denial != null) return denial;
        op.rejection = Reason.ACCOUNT_STATE_REJECTED;
        AccountSecuritySnapshot snapshot = accounts.requireCurrent(tx, lease);
        if (snapshot == null || !op.ownerHint.identity().equals(snapshot.identity())
                || snapshot.admission() != AdmissionState.ADMITTED) throw integrity();
        if (!snapshot.revision().equals(initial.token.revision())) return new Denial(Reason.ACCOUNT_STATE_REJECTED, false);
        PreparedAccessToken access = issuer.prepareRefresh(tx, lease, digest);
        if (access == null) throw integrity();
        op.secret = secrets.generate(op.budget);
        if (op.secret == null) throw integrity();
        char[] copy = op.secret.copy();
        try {
            if (!RefreshClassifier.canonical(copy)) throw integrity();
            op.pending = new PendingTransition(copy.clone());
        } finally { if (copy != null) Arrays.fill(copy, '\0'); }
        op.pending.access = access;
        RefreshDigest next = checkedDigest(op, op.pending.refresh);
        if (next.equals(digest)) throw integrity();
        if (!op.closeSecret()) throw integrity();
        Instant now = time(op);
        Views current = views(op, tx, lease, digest);
        if (!initial.equals(current)) throw integrity();
        // Destroy prepared credentials before any alternate denial can persist ACCOUNT effects.
        RefreshClassifier.Kind kind;
        try { kind = RefreshClassifier.classify(current.token, current.lifetime, now, policy.replayWindow()); }
        catch (DateTimeException | ArithmeticException invalidTime) { throw new LocalFailure(Reason.INVALID_TIME); }
        if (kind != RefreshClassifier.Kind.ACTIVE) {
            op.pending.destroy(); op.pending = null;
            return classify(op, tx, lease, digest, current, now);
        }
        op.pending.absolute = initial.lifetime.absoluteExpiresAt();
        Instant ttl = add(now, policy.refreshTtl());
        op.pending.refreshExpiry = ttl.isBefore(op.pending.absolute) ? ttl : op.pending.absolute;
        checkExpiry(op, now); op.budget.requireRemaining();
        ConsumeResult consumed = bounded.consumeAndCreateBounded(tx, lease,
                new RotationCommand(digest, next, now, op.pending.refreshExpiry));
        if (consumed == ConsumeResult.NOT_CURRENT) {
            op.pending.destroy(); op.pending = null;
            denial = classify(op, tx, lease, digest, views(op, tx, lease, digest), time(op));
            if (denial == null) throw integrity();
            return denial;
        }
        if (consumed != ConsumeResult.ROTATED) throw integrity();
        verifyRotation(op, tx, lease, digest, next, initial, now, snapshot);
        evidence.append(tx, lease, AuthenticationEvidence.Event.REFRESH_PREPARED);
        verifyRotation(op, tx, lease, digest, next, initial, now, snapshot);
        if (!snapshot.equals(accounts.requireCurrent(tx, lease))) throw integrity();
        op.budget.requireRemaining(); checkExpiry(op, time(op)); op.budget.requireRemaining();
        return op.pending;
    }
    private void verifyRotation(Operation op, AuthTransaction tx, AccountIssueLease lease,
            RefreshDigest previous, RefreshDigest next, Views initial, Instant consumedAt, AccountSecuritySnapshot snapshot) {
        Views old = views(op, tx, lease, previous), successor = views(op, tx, lease, next);
        if (old == null || successor == null || !old.lifetime.equals(initial.lifetime)
                || !successor.lifetime.equals(initial.lifetime) || old.token.state() != RefreshTokenState.ROTATED
                || !old.token.expiresAt().equals(initial.token.expiresAt())
                || !old.token.rotatedAt().equals(Optional.of(consumedAt)) || old.token.sessionClosed() || old.token.replayRecorded()
                || !old.token.revision().equals(snapshot.revision())) throw integrity();
        coherent(op, tx, lease, next, snapshot, initial.token.owner().sessionId(), initial.lifetime.startedAt());
    }

    private PendingTransition prepare(Operation op, AuthTransaction tx, SecurityIdentity hint, CredentialIssueProof proof) {
        AccountIssueLease lease = accounts.acquire(tx, hint);
        if (lease == null) throw integrity();
        // acquire has established provenance before any transaction getter is used.
        context(op, tx);
        AccountSecuritySnapshot snapshot = authority(op, tx, lease, proof, hint);
        time(op); op.budget.requireRemaining();
        op.secret = secrets.generate(op.budget);
        if (op.secret == null) throw integrity();
        char[] copy = op.secret.copy();
        try {
            if (copy == null || copy.length != 43) throw integrity();
            // Keep a private buffer even if a defective provider aliases its own storage.
            op.pending = new PendingTransition(copy.clone());
        } finally { if (copy != null) Arrays.fill(copy, '\0'); }
        RefreshDigest expected = profileDigest(op.pending.refresh);
        char[] forProvider = op.pending.refresh.clone();
        try {
            RefreshDigest supplied = secrets.digest(forProvider, op.budget);
            if (supplied == null || !equalDigest(expected, supplied)) throw integrity();
        } finally { Arrays.fill(forProvider, '\0'); }
        op.budget.requireRemaining();
        // Minimize live copies and move provider cleanup failures before business writes.
        if (!op.closeSecret()) throw integrity();
        op.rejection = Reason.CREDENTIALS_REJECTED;
        op.pending.access = issuer.prepareLogin(tx, lease, proof);
        if (op.pending.access == null) throw integrity();
        Instant start = time(op);
        op.pending.absolute = add(start, policy.sessionMaxLifetime());
        Instant ttlExpiry = add(start, policy.refreshTtl());
        op.pending.refreshExpiry = ttlExpiry.isBefore(op.pending.absolute) ? ttlExpiry : op.pending.absolute;
        if (!start.isBefore(op.pending.refreshExpiry)) throw new LocalFailure(Reason.INVALID_TIME);
        checkExpiry(op, start); op.budget.requireRemaining();
        SessionId id = bounded.createBounded(tx, lease, new NewRefreshSession(expected, start, op.pending.refreshExpiry), op.pending.absolute);
        if (id == null) throw integrity();
        coherent(op, tx, lease, expected, snapshot, id, start);
        evidence.append(tx, lease, AuthenticationEvidence.Event.LOGIN_PREPARED);
        if (!snapshot.equals(authority(op, tx, lease, proof, hint))) throw integrity();
        coherent(op, tx, lease, expected, snapshot, id, start);
        op.budget.requireRemaining(); checkExpiry(op, time(op));
        return op.pending;
    }

    private AccountSecuritySnapshot authority(Operation op, AuthTransaction tx, AccountIssueLease lease,
            CredentialIssueProof proof, SecurityIdentity hint) {
        op.rejection = Reason.CREDENTIALS_REJECTED;
        binding.requireCurrent(tx, lease, proof);
        op.rejection = Reason.ACCOUNT_STATE_REJECTED;
        AccountSecuritySnapshot snapshot = accounts.requireCurrent(tx, lease);
        if (snapshot == null || snapshot.admission() != AdmissionState.ADMITTED || !hint.equals(snapshot.identity())
                || !hint.equals(binding.identity(proof))) throw integrity();
        context(op, tx); return snapshot;
    }
    private void context(Operation op, AuthTransaction tx) {
        if (tx == null || !policy.securityContextId().equals(tx.securityContextId()) || tx.budget() != op.budget) throw integrity();
    }
    private void coherent(Operation op, AuthTransaction tx, AccountIssueLease lease, RefreshDigest digest,
            AccountSecuritySnapshot snapshot, SessionId id, Instant start) {
        Optional<RefreshTokenView> normal = sessions.inspect(tx, lease, digest);
        Optional<SessionLifetimeView> limit = bounded.inspectLifetime(tx, lease, digest);
        if (normal == null || normal.isEmpty() || limit == null || limit.isEmpty()) throw integrity();
        RefreshTokenView token = normal.get(); SessionLifetimeView lifetime = limit.get();
        RefreshOwner owner = new RefreshOwner(snapshot.identity(), id);
        if (!owner.equals(token.owner()) || !owner.equals(lifetime.owner()) || !snapshot.revision().equals(token.revision())
                || token.state() != RefreshTokenState.ACTIVE || token.sessionClosed() || token.replayRecorded()
                || token.rotatedAt().isPresent() || token.closeReason().isPresent()
                || !token.expiresAt().equals(op.pending.refreshExpiry) || !start.equals(lifetime.startedAt())
                || !op.pending.absolute.equals(lifetime.absoluteExpiresAt())) throw integrity();
        context(op, tx);
    }
    private Instant time(Operation op) {
        Instant now;
        try { now = clock.instant(); }
        catch (RuntimeException failure) { throw new LocalFailure(Reason.INVALID_TIME); }
        if (now == null || (op.lastTime != null && now.isBefore(op.lastTime))) throw new LocalFailure(Reason.INVALID_TIME);
        op.lastTime = now; return now;
    }
    private static Instant add(Instant instant, Duration duration) {
        try { return instant.plus(duration); }
        catch (DateTimeException | ArithmeticException overflow) { throw new LocalFailure(Reason.INVALID_TIME); }
    }
    private void checkExpiry(Operation op, Instant now) {
        Instant threshold = add(now, policy.publicationMargin());
        PendingTransition pending = op.pending;
        if (pending.access.issuedAt().isAfter(now)) throw new LocalFailure(Reason.INVALID_TIME);
        if (!pending.access.expiresAt().isAfter(threshold) || !pending.refreshExpiry.isAfter(threshold)
                || !pending.absolute.isAfter(threshold)) throw new LocalFailure(Reason.TOKEN_EXPIRED);
    }

    /** Independent profile enforcement for a custom SPI; no refresh String or configurable hash. */
    private RefreshDigest profileDigest(char[] value) {
        byte[] ascii = new byte[43], decoded = null, recoded = null, hash = null;
        try {
            for (int i = 0; i < value.length; i++) {
                char ch = value[i];
                if (!(ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_')) throw integrity();
                ascii[i] = (byte) ch;
            }
            decoded = Base64.getUrlDecoder().decode(ascii);
            recoded = Base64.getUrlEncoder().withoutPadding().encode(decoded);
            if (decoded.length != 32 || !MessageDigest.isEqual(ascii, recoded)) throw integrity();
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            sha.update("security-core:refresh:v1".getBytes(StandardCharsets.US_ASCII)); sha.update((byte) 0);
            sha.update(policy.securityContextId().getBytes(StandardCharsets.UTF_8)); sha.update((byte) 0);
            hash = sha.digest(ascii);
            return new RefreshDigest(HexFormat.of().formatHex(hash));
        } catch (NoSuchAlgorithmException | ProviderException failure) {
            throw new LocalFailure(Reason.DEPENDENCY_UNAVAILABLE);
        } finally {
            Arrays.fill(ascii, (byte) 0);
            if (decoded != null) Arrays.fill(decoded, (byte) 0);
            if (recoded != null) Arrays.fill(recoded, (byte) 0);
            if (hash != null) Arrays.fill(hash, (byte) 0);
        }
    }
    private static boolean equalDigest(RefreshDigest one, RefreshDigest two) {
        byte[] a = HexFormat.of().parseHex(one.value()), b = HexFormat.of().parseHex(two.value());
        try { return MessageDigest.isEqual(a, b); }
        finally { Arrays.fill(a, (byte) 0); Arrays.fill(b, (byte) 0); }
    }
    private static AuthenticationOutcome failed(Operation op, RuntimeException failure) {
        Reason reason = reason(failure);
        Status status;
        if (op.unitFailure == AuthTransitionFailure.COMMIT_UNKNOWN) {
            status = Status.COMMIT_UNKNOWN; reason = op.technicalReason;
        } else if (op.unitFailure == AuthTransitionFailure.ROLLBACK_CONFIRMED) {
            status = Status.ROLLBACK_CONFIRMED; reason = op.technicalReason;
        } else if (op.confirmed) {
            status = reason == Reason.TOKEN_EXPIRED ? Status.PREPARED_EXPIRED_AFTER_COMMIT : Status.FAILED_AFTER_COMMIT;
            if (failure instanceof AuthStateRejectedException) reason = Reason.INTEGRITY_FAILURE;
        } else if (failure instanceof AuthStateRejectedException) {
            status = Status.DENIED_NO_WRITES; reason = op.rejection;
        } else status = Status.FAILED_BEFORE_COMMIT;
        return new AuthenticationOutcome(status, reason, null);
    }
    private static Reason reason(RuntimeException failure) {
        if (failure instanceof LocalFailure local) return local.reason;
        if (failure instanceof AuthTransitionException transition) return switch (transition.failure()) {
            case INVALID_CAPABILITY -> Reason.INVALID_CAPABILITY;
            case INCOMPATIBLE_TRANSACTION -> Reason.INCOMPATIBLE_TRANSACTION;
            case BUDGET_EXHAUSTED -> Reason.BUDGET_EXHAUSTED;
            case DEPENDENCY_UNAVAILABLE -> Reason.DEPENDENCY_UNAVAILABLE;
            case INTEGRITY_FAILURE, COMMIT_UNKNOWN, ROLLBACK_CONFIRMED -> Reason.INTEGRITY_FAILURE;
        };
        if (failure instanceof AccessTokenIssueException issue) return switch (issue.failure()) {
            case KEY_UNAVAILABLE -> Reason.KEY_UNAVAILABLE;
            case INVALID_SIGNING_MATERIAL, PROFILE_VIOLATION -> Reason.INTEGRITY_FAILURE;
            case SIGNING_FAILED -> Reason.SIGNING_FAILURE;
            case INVALID_TIME -> Reason.INVALID_TIME;
            case TOKEN_EXPIRED -> Reason.TOKEN_EXPIRED;
        };
        return Reason.UNEXPECTED;
    }
    private static AuthTransitionException integrity() { return new AuthTransitionException(AuthTransitionFailure.INTEGRITY_FAILURE); }
    private static final class LocalFailure extends RuntimeException {
        final Reason reason;
        LocalFailure(Reason reason) { super("Authentication local check failed", null, false, false); this.reason = reason; }
    }
    private sealed interface Transition permits PendingTransition, Denial {}
    private record Denial(Reason reason, boolean effects) implements Transition {}
    private static final class PendingTransition implements Transition {
        private final char[] refresh;
        private PreparedAccessToken access;
        private Instant refreshExpiry, absolute;
        PendingTransition(char[] refresh) { this.refresh = refresh; }
        void destroy() { Arrays.fill(refresh, '\0'); access = null; }
    }
    private static final class Operation {
        final Timing timing;
        AuthOperationBudget budget;
        LoginCredentialVerifier.Attempt attempt;
        RefreshSecrets.Secret secret;
        PendingTransition pending;
        RefreshOwner ownerHint;
        Instant lastTime;
        boolean callbackEntered, confirmed, cleanupFailed;
        AuthTransitionFailure unitFailure;
        Reason rejection = Reason.CREDENTIALS_REJECTED, technicalReason = Reason.UNEXPECTED;
        Operation(Timing timing) { this.timing = timing; }
        boolean closeSecret() {
            RefreshSecrets.Secret owned = secret; secret = null;
            if (owned != null) try { owned.close(); } catch (RuntimeException failure) { cleanupFailed = true; }
            return !cleanupFailed;
        }
        boolean closeCapabilities() {
            closeSecret(); LoginCredentialVerifier.Attempt owned = attempt; attempt = null;
            if (owned != null) try { owned.close(); } catch (RuntimeException failure) { cleanupFailed = true; }
            return !cleanupFailed;
        }
    }
    private static final class Timing implements LongSupplier {
        final LongSupplier source;
        boolean first = true, valid = true;
        long last, elapsed;
        Timing(LongSupplier source) { this.source = source; }
        @Override public long getAsLong() {
            long now;
            try { now = source.getAsLong(); }
            catch (RuntimeException failure) { valid = false; throw failure; }
            if (!first && valid) {
                long delta = now - last;
                if (delta < 0) valid = false;
                else try { elapsed = Math.addExact(elapsed, delta); } catch (ArithmeticException overflow) { valid = false; }
            }
            first = false; last = now; return now;
        }
    }
}
