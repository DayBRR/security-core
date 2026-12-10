package com.davidrr.security.contract.lifecycle;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.lifecycle.*;
import com.davidrr.security.auth.transaction.*;
import java.time.Instant;
import java.util.*;

/** Source-level contracts for authority binding and journal ONLY. No logout coordinator or
 * production certification. Implementations supply independent durable observation and restart.
 */
public interface SessionLifecycleFixture extends AutoCloseable {
    Instant NOW = Instant.parse("2026-12-10T12:00:00Z");
    SecurityIdentity ALICE = new SecurityIdentity("fixture","alice");
    SecurityIdentity BOB = new SecurityIdentity("fixture","bob");
    String CONTEXT = "lifecycle-fixture";
    enum Destination { ACK, ROLLBACK, UNKNOWN_DURABLE, UNKNOWN_NOT_DURABLE }
    AuthUnitOfWork units();
    AccountIssueStatePort accounts();
    SessionLifecycleAuthorityBinding binding();
    SessionLifecycleJournal journal();
    AuthOperationBudget budget();
    SessionLifecycleAuthority issue(SecurityIdentity owner);
    void cancel(SessionLifecycleAuthority authority);
    void destination(Destination destination);
    Map<OperationId,SessionLifecycleReceipt> observe();
    void restart();
    @Override void close();
    static SessionLifecycleCommand command(OperationId id, SecurityIdentity owner) {
        return new SessionLifecycleCommand(id,CONTEXT,owner,SessionLifecycleCommand.Operation.ALL_SESSIONS,Optional.empty());
    }
    static SessionLifecycleReceipt receipt(SessionLifecycleCommand command) {
        return new SessionLifecycleReceipt(command,SessionLifecycleReceipt.Result.CLOSURE_RECORDED,NOW,
                Optional.of(new SecurityRevision("fixture","1")));
    }
}
