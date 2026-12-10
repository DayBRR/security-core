package com.davidrr.security.auth.lifecycle;

import com.davidrr.security.account.SecurityIdentity;
import com.davidrr.security.auth.transaction.SessionId;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;

/** Immutable facts returned by a trusted binding, not a transferable capability or proof of lease.
 * Own-session operations require actor == owner. A target in OWNED_SESSION remains untrusted:
 * AtomicRefreshSessionStore.revokeOwnedSession must enforce actual stored ownership under lease.
 */
public record SessionAuthorization(String securityContextId, SecurityIdentity actor,
        SecurityIdentity owner, Set<Capability> capabilities, Optional<SessionId> currentSession,
        Instant validFrom, Instant validUntil) {
    public enum Capability { LOGOUT_CURRENT, LOGOUT_OWNED, LOGOUT_ALL, QUERY_OWNED }
    public SessionAuthorization {
        LifecycleChecks.text(securityContextId, 128);
        if (actor == null || owner == null || capabilities == null || currentSession == null
                || validFrom == null || validUntil == null || !validFrom.isBefore(validUntil))
            throw LifecycleChecks.invalid();
        capabilities = Set.copyOf(capabilities);
    }
    public void requirePermits(SessionLifecycleCommand command, Instant now) {
        if (command == null || now == null) throw LifecycleChecks.invalid();
        requireOwner(command.securityContextId(), command.owner(), now);
        Capability needed = switch (command.operation()) {
            case CURRENT_SESSION -> Capability.LOGOUT_CURRENT;
            case OWNED_SESSION -> Capability.LOGOUT_OWNED;
            case ALL_SESSIONS -> Capability.LOGOUT_ALL;
        };
        if (!capabilities.contains(needed)
                || (command.operation() == SessionLifecycleCommand.Operation.CURRENT_SESSION
                    && !currentSession.equals(command.target()))) throw rejected();
    }
    public void requireQuery(SessionCatalogQuery query, Instant now) {
        if (query == null || now == null) throw LifecycleChecks.invalid();
        requireOwner(query.securityContextId(), query.owner(), now);
        if (!capabilities.contains(Capability.QUERY_OWNED)) throw rejected();
    }
    private void requireOwner(String context, SecurityIdentity target, Instant now) {
        if (!securityContextId.equals(context) || !owner.equals(target) || !actor.equals(owner)
                || now.isBefore(validFrom) || !now.isBefore(validUntil)) throw rejected();
    }
    private static SessionLifecycleRejectedException rejected() {
        return new SessionLifecycleRejectedException(SessionLifecycleRejectedException.Reason.AUTHORITY_REJECTED);
    }
    @Override public String toString() { return "SessionAuthorization[REDACTED]"; }
}
