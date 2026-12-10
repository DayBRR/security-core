package com.davidrr.security.contract.lifecycle;

import com.davidrr.security.auth.lifecycle.*;
import com.davidrr.security.auth.transaction.*;
import java.util.*;
import static com.davidrr.security.contract.lifecycle.SessionLifecycleFixture.*;
import static org.junit.jupiter.api.Assertions.*;

/** Reusable synthetic contract assertions; receipt append here represents prepared factual data,
 * not a certified closure. Full closure/revision/evidence atomicity belongs to 04D-II.
 */
public final class SessionLifecycleContract {
    private SessionLifecycleContract() {}
    public static void validAuthority(SessionLifecycleFixture f) {
        try(var a=f.issue(ALICE)) {
            assertEquals(ALICE,f.binding().ownerHint(a,f.budget()));
            f.units().committed(f.budget(),tx -> {
                var lease=f.accounts().acquire(tx,ALICE);
                var facts=f.binding().requireCurrent(tx,lease,a);
                facts.requirePermits(command(OperationId.random(),ALICE),NOW);
                assertEquals(facts,f.binding().requireCurrent(tx,lease,a));
                return null;
            });
            assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,assertThrows(AuthTransitionException.class,
                    () -> f.binding().ownerHint(a,f.budget()),"[AUTH-RETIRED]").failure(),"[AUTH-RETIRED]");
        }
    }
    public static void cancelledAuthority(SessionLifecycleFixture f) {
        try(var a=f.issue(ALICE)) {
            f.cancel(a);
            assertEquals(SessionLifecycleRejectedException.Reason.AUTHORITY_REJECTED,
                    assertThrows(SessionLifecycleRejectedException.class,() -> f.binding().ownerHint(a,f.budget())).reason());
        }
    }
    public static void foreignOwner(SessionLifecycleFixture f) {
        try(var a=f.issue(ALICE)) {
            assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,assertThrows(AuthTransitionException.class,
                () -> f.units().committed(f.budget(),tx -> f.binding().requireCurrent(tx,f.accounts().acquire(tx,BOB),a))).failure());
        }
    }
    public static void exactRepeatSurvivesRestart(SessionLifecycleFixture f) {
        var c=command(OperationId.random(),ALICE); var r=receipt(c);
        f.units().committed(f.budget(),tx -> { var l=f.accounts().acquire(tx,ALICE);
            assertTrue(f.journal().find(tx,l,c).isEmpty()); f.journal().append(tx,l,r);
            assertEquals(r,f.journal().find(tx,l,c).orElseThrow()); return null; });
        var before=f.observe(); f.restart();
        f.units().committed(f.budget(),tx -> { var found=f.journal().find(tx,f.accounts().acquire(tx,ALICE),c); assertTrue(found.isPresent(),"[JOURNAL-REPEAT]"); assertEquals(r,found.orElseThrow()); return null; });
        assertEquals(before,f.observe(),"[JOURNAL-REPEAT]");
    }
    public static void conflictingCommand(SessionLifecycleFixture f) {
        var c=command(OperationId.random(),ALICE);
        f.units().committed(f.budget(),tx -> { f.journal().append(tx,f.accounts().acquire(tx,ALICE),receipt(c)); return null; });
        var before=f.observe();
        var other=command(c.operationId(),BOB);
        assertEquals(SessionLifecycleRejectedException.Reason.OPERATION_CONFLICT,
                assertThrows(SessionLifecycleRejectedException.class,() -> f.units().committed(f.budget(),
                    tx -> f.journal().find(tx,f.accounts().acquire(tx,BOB),other))).reason(),"[JOURNAL-COLLISION]");
        assertEquals(before,f.observe());
    }
    public static void duplicateAppend(SessionLifecycleFixture f) {
        var c=command(OperationId.random(),ALICE);
        assertEquals(AuthTransitionFailure.INTEGRITY_FAILURE,assertThrows(AuthTransitionException.class,
            () -> f.units().committed(f.budget(),tx -> { var l=f.accounts().acquire(tx,ALICE);
                f.journal().append(tx,l,receipt(c)); f.journal().append(tx,l,receipt(c)); return null; })).failure());
        assertTrue(f.observe().isEmpty(),"[JOURNAL-ROLLBACK]");
    }
    public static void destination(SessionLifecycleFixture f, Destination d) {
        var c=command(OperationId.random(),ALICE); f.destination(d);
        if(d==Destination.ACK) f.units().committed(f.budget(),tx -> {
            f.journal().append(tx,f.accounts().acquire(tx,ALICE),receipt(c)); return null; });
        else {
            var e=assertThrows(AuthTransitionException.class,() -> f.units().committed(f.budget(),tx -> {
                f.journal().append(tx,f.accounts().acquire(tx,ALICE),receipt(c)); return null; }));
            assertEquals(d==Destination.ROLLBACK ? AuthTransitionFailure.ROLLBACK_CONFIRMED : AuthTransitionFailure.COMMIT_UNKNOWN,e.failure());
        }
        assertEquals(d==Destination.ACK || d==Destination.UNKNOWN_DURABLE,f.observe().containsKey(c.operationId()),"[JOURNAL-DESTINATION]");
    }
}
