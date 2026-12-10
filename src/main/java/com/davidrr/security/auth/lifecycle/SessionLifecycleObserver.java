package com.davidrr.security.auth.lifecycle;

import java.time.Duration;

/** Local bounded best effort, at most once after completion when monotonic timing is valid.
 * No identifiers, receipt, credential, exception or free text. Failure never changes destination,
 * creates evidence, retries the operation or repeats callback/commit. Not durable evidence.
 */
public interface SessionLifecycleObserver {
    void completed(SessionLifecycleOutcome.Status status, Duration elapsed);
}
