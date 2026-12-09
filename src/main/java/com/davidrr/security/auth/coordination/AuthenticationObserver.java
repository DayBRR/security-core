package com.davidrr.security.auth.coordination;

import java.time.Duration;

/** Local bounded best-effort observation after completion. No credentials, identity, exception or
 * free text. Observer failure must not change the result or cause retry; not durable evidence.
 */
public interface AuthenticationObserver {
    void completed(AuthenticationOutcome.Status status, Duration elapsed);
}
