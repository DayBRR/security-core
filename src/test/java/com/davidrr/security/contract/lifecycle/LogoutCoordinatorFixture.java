package com.davidrr.security.contract.lifecycle;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.lifecycle.*;
import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.auth.transaction.extension.*;
import java.time.*;
import java.util.*;

/** Source TCK SPI. A real adapter needs independent physical evidence in addition to this model. */
public interface LogoutCoordinatorFixture extends AutoCloseable {
    enum Mode { ACK, ROLLBACK, UNKNOWN_DURABLE, UNKNOWN_NOT_DURABLE }
    enum Point { HINT, ACQUIRE, AUTHORIZED, ORDER, FIND, BEFORE_CLOSE, AFTER_CLOSE,
        BEFORE_REVISION, AFTER_REVISION, BEFORE_APPEND, AFTER_APPEND, BEFORE_COMMIT, DURABLE, ACK, RETIRED }
    enum Defect { NONE, IDOR, CURRENT_ONLY, ADVANCE_LOCAL, OMIT_GLOBAL_REVISION,
        AUTONOMOUS_JOURNAL, REPEAT_GLOBAL, CLEAR_MARKER }
    record Account(SecurityRevision revision, boolean admitted) {}
    record Closure(SessionCloseReason reason,Instant at) {}
    record State(Map<SecurityIdentity,Account> accounts,Map<RefreshDigest,RefreshTokenView> tokens,
            Map<SessionId,SessionLifetimeView> lifetimes,Map<SessionId,Closure> closures,
            Map<OperationId,SessionLifecycleReceipt> receipts,List<String> evidence,
            Map<RefreshDigest,List<RefreshDigest>> successors) {
        public State {
            accounts=Map.copyOf(accounts);tokens=Map.copyOf(tokens);lifetimes=Map.copyOf(lifetimes);
            closures=Map.copyOf(closures);receipts=Map.copyOf(receipts);evidence=List.copyOf(evidence);
            var copy=new HashMap<RefreshDigest,List<RefreshDigest>>();
            successors.forEach((k,v)->copy.put(k,List.copyOf(v)));successors=Map.copyOf(copy);
        }
    }
    record Counts(int callbacks,int commits,int units,int hints,int observations,int closes,int hits) {}
    com.davidrr.security.auth.coordination.AuthenticationOutcome login(SecurityIdentity owner);
    com.davidrr.security.auth.coordination.AuthenticationOutcome refresh(char[] token);
    SessionLifecycleAuthority issue(SecurityIdentity owner,Optional<SessionId> session);
    SessionLifecycleCommand command(SecurityIdentity owner,SessionLifecycleCommand.Operation operation,Optional<SessionId> target);
    SessionLifecycleCommand all();
    SessionId session(char[] token);
    RefreshDigest digest(char[] token);
    boolean acknowledged();
    void failAt(Point point);
    SessionLifecycleOutcome logout(SessionLifecycleAuthority authority,SessionLifecycleCommand command);
    State observe();
    Counts counts();
    @Override void close();
}
