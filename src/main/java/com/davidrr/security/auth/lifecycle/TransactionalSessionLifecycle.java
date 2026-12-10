package com.davidrr.security.auth.lifecycle;

/** Contract only; no implementation in 04D-I.
 * Owns and retires the supplied attempt on EVERY exit, including failure before binding.
 * Establish one monotonic budget before owner hint. Authenticate independently of request data;
 * acquire account order from the trusted hint, bind/revalidate authority, check command and policy
 * context, actor==owner and required capability. An access JWT or lease alone is insufficient.
 * Under that lease, find an exact journal receipt first: repeat does not change timestamps, reasons,
 * revision or evidence. Otherwise close full lineage or all sessions; ALL_SESSIONS additionally
 * advances revision once even with no active sessions. Append receipt/evidence atomically.
 * Revalidate authority before effects and final callback return. Preserve first terminal reasons.
 * UoW callback is synchronous, at most once, no ambient/nested transaction and no retry.
 * CONFIRMED requires THIS invocation's resolving unit to return after ACK. Durable receipt/state
 * without ACK is not confirmation. UNKNOWN must not be compensated or automatically retried;
 * fresh authority can explicitly resolve the same command in a new unit. If absent, closure may
 * execute only under serializable receipt uniqueness and account ordering that prevent an in-flight
 * earlier unit from committing later independently. Otherwise adapter must fail closed as UNKNOWN.
 * Post-ACK local failures remain FAILED_AFTER_COMMIT, never rollback or UNKNOWN.
 * This interface adds no Spring registration, HTTP endpoint or delegated administrative authority.
 */
public interface TransactionalSessionLifecycle {
    SessionLifecycleOutcome execute(SessionLifecycleAuthority authority, SessionLifecycleCommand command);
}
