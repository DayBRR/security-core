package com.davidrr.security.auth.coordination;

import com.davidrr.security.auth.transaction.AccountIssueLease;
import com.davidrr.security.auth.transaction.AuthTransaction;

/** Mandatory evidence participates in the SAME commit authority as account/session/incidents.
 * Validate capability provenance before budget/fence/effects. No no-op or independently committed
 * remote audit sink satisfies this contract. PREPARED records persistence, not client receipt.
 */
public interface AuthenticationEvidence {
    void append(AuthTransaction tx, AccountIssueLease lease, Event event);
    enum Event { LOGIN_PREPARED, REFRESH_PREPARED, REPLAY_ACCOUNT }
}
