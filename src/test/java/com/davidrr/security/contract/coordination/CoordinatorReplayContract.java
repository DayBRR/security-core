package com.davidrr.security.contract.coordination;

import com.davidrr.security.auth.coordination.*;
import com.davidrr.security.auth.transaction.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

/** Source TCK: durable observations are independent of the delivery ledger. */
public final class CoordinatorReplayContract {
    private CoordinatorReplayContract() {}
    public static <C> char[] login(CoordinatorFixture<C> f) {
        AuthenticationOutcome outcome = f.login(f.good());
        assertEquals(AuthenticationOutcome.Status.AUTHORIZED, outcome.status(), "[C01] initial login");
        try (var pair = outcome.credentials().orElseThrow()) { return pair.refreshToken(); }
    }
    public static void denied(AuthenticationOutcome outcome, AuthenticationOutcome.Status status) {
        assertEquals(status, outcome.status());
        assertEquals(AuthenticationOutcome.Reason.REFRESH_REUSED, outcome.reason());
        assertTrue(outcome.credentials().isEmpty());
    }
    public static <C> void accountAndDedup(CoordinatorFixture<C> f) {
        char[] original = login(f), later = null;
        try {
            var rotation = f.refresh(original);
            assertEquals(AuthenticationOutcome.Status.AUTHORIZED, rotation.status(), "[C02] rotation");
            rotation.credentials().orElseThrow().close();
            var before = f.observe().accounts().get(f.identity()).revision();
            denied(f.refresh(original), AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED);
            var after = f.observe();
            assertNotEquals(before, after.accounts().get(f.identity()).revision(), "[C10] revision must advance");
            assertTrue(after.tokens().values().stream().allMatch(RefreshTokenView::sessionClosed), "[C10] all sessions closed");
            assertEquals(1, after.tokens().values().stream().filter(RefreshTokenView::replayRecorded).count(), "[C11] durable incident marker");
            assertEquals(1, after.evidence().stream().filter(e -> e == AuthenticationEvidence.Event.REPLAY_ACCOUNT).count(), "[C10] mandatory replay evidence");
            assertEquals(1L, after.advances().getOrDefault(f.identity(),0L), "[C10] exactly one durable revision advance");
            var incident=after.attributedEvidence().stream().filter(e->e.event()==AuthenticationEvidence.Event.REPLAY_ACCOUNT).toList();
            assertEquals(1,incident.size(),"[C10] attributed incident");
            assertEquals(f.identity(),incident.get(0).account(),"[C10] evidence account");
            assertNotNull(incident.get(0).incident(),"[C10] evidence consumed digest");
            assertEquals(f.operationId(),incident.get(0).operation(),"[C10] evidence operation");
            later = login(f); var fresh = f.observe();
            var repeated=f.refresh(original);
            assertEquals(AuthenticationOutcome.Status.DENIED_NO_WRITES,repeated.status(),"[C11] repeated incident must not revoke new login");
            denied(repeated, AuthenticationOutcome.Status.DENIED_NO_WRITES);
            assertEquals(fresh, f.observe(), "[C11] duplicate must preserve new session and revision");
        } finally { Arrays.fill(original, '\0'); if (later != null) Arrays.fill(later, '\0'); }
    }
    public static <C> void replayFailure(CoordinatorFixture<C> f, CoordinatorFixture.Boundary boundary,
            CoordinatorFixture.CommitMode mode) {
        char[] original = login(f);
        try {
            f.refresh(original).credentials().orElseThrow().close();
            var before = f.observe(); f.failAt(boundary); f.commitMode(mode);
            var denied = f.refresh(original);
            assertTrue(denied.credentials().isEmpty(), "[C12] replay failure published");
            if (mode == CoordinatorFixture.CommitMode.UNKNOWN_DURABLE || mode == CoordinatorFixture.CommitMode.UNKNOWN_NOT_DURABLE)
                assertEquals(AuthenticationOutcome.Status.COMMIT_UNKNOWN, denied.status());
            else assertNotEquals(AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED, denied.status());
            if (mode != CoordinatorFixture.CommitMode.UNKNOWN_DURABLE) assertEquals(before, f.observe(), "[C12] partial replay effects");
            else {
                assertNotEquals(before.accounts(), f.observe().accounts());
                assertTrue(f.observe().tokens().values().stream().allMatch(RefreshTokenView::sessionClosed));
                assertEquals(1L,f.observe().advances().getOrDefault(f.identity(),0L),"[C12] durable revision");
                assertEquals(1,f.observe().attributedEvidence().stream().filter(e->e.event()==AuthenticationEvidence.Event.REPLAY_ACCOUNT).count(),"[C12] durable evidence");
            }
        } finally { Arrays.fill(original, '\0'); }
    }

    public static <C> void window(CoordinatorFixture<C> f,java.time.Duration offset) {
        char[] original=login(f);
        try {
            f.refresh(original).credentials().orElseThrow().close();var before=f.observe();
            f.advance(f.policy().replayWindow().plus(offset));var result=f.refresh(original);
            denied(result,offset.isNegative()?AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED:AuthenticationOutcome.Status.DENIED_NO_WRITES);
            if(!offset.isNegative())assertEquals(before,f.observe(),"[C07] exclusive replay upper boundary");
        }finally{Arrays.fill(original,'\0');}
    }


    /** ROTATED remains incident authority after closure, stale revision, or disabled account. */
    public static <C> void afterInvalidation(CoordinatorFixture<C> f,boolean admitted) {
        char[] original=login(f);
        try {
            f.refresh(original).credentials().orElseThrow().close();
            f.units().committed(f.directBudget(),tx->{var lease=f.accounts().acquire(tx,f.identity());f.store().revokeAll(tx,lease,SessionCloseReason.REPLAY,f.clock().instant());return null;});
            f.invalidate(admitted,true);var revision=f.observe().accounts().get(f.identity()).revision();
            denied(f.refresh(original),AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED);
            assertNotEquals(revision,f.observe().accounts().get(f.identity()).revision(),"[C07] closed stale account must not suppress replay");
            assertEquals(1L,f.observe().advances().get(f.identity()));assertEquals(1,f.observe().attributedEvidence().stream().filter(e->e.event()==AuthenticationEvidence.Event.REPLAY_ACCOUNT).count());
        }finally{Arrays.fill(original,'\0');}
    }
    public static <C> void distinctIncident(CoordinatorFixture<C> f) {
        char[] first=login(f),second=null;
        try {
            try(var pair=f.refresh(first).credentials().orElseThrow()){second=pair.refreshToken();}
            f.refresh(second).credentials().orElseThrow().close();
            denied(f.refresh(first),AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED);
            f.login(f.good()).credentials().orElseThrow().close();
            denied(f.refresh(second),AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED);
            assertEquals(2L,f.observe().advances().get(f.identity()),"[C11] distinct incidents must not share marker");
            var incidents=f.observe().attributedEvidence().stream().filter(e->e.event()==AuthenticationEvidence.Event.REPLAY_ACCOUNT).toList();
            assertEquals(2,incidents.size());assertNotEquals(incidents.get(0).incident(),incidents.get(1).incident());
            var before=f.observe();denied(f.refresh(first),AuthenticationOutcome.Status.DENIED_NO_WRITES);denied(f.refresh(second),AuthenticationOutcome.Status.DENIED_NO_WRITES);assertEquals(before,f.observe());
        }finally{Arrays.fill(first,'\0');if(second!=null)Arrays.fill(second,'\0');}
    }

}
