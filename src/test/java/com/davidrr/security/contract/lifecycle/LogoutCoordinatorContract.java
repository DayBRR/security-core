package com.davidrr.security.contract.lifecycle;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.coordination.*;
import com.davidrr.security.auth.lifecycle.*;
import com.davidrr.security.auth.transaction.*;
import java.util.*;
import static com.davidrr.security.contract.lifecycle.ReferenceLogoutCoordinatorFixture.*;
import static org.junit.jupiter.api.Assertions.*;

/** Reusable assertions against a fixture running the real coordinator. Named invariants are also
 * applied to reached mutants; observers never inspect defect switches.
 */
public final class LogoutCoordinatorContract {
    private LogoutCoordinatorContract(){}
    public static char[] login(LogoutCoordinatorFixture f,SecurityIdentity owner) {
        var out=f.login(owner);assertEquals(AuthenticationOutcome.Status.AUTHORIZED,out.status());
        try(var pair=out.credentials().orElseThrow()){return pair.refreshToken();}
    }
    public static char[] refresh(LogoutCoordinatorFixture f,char[] current) {
        var out=f.refresh(current);assertEquals(AuthenticationOutcome.Status.AUTHORIZED,out.status());
        try(var pair=out.credentials().orElseThrow()){return pair.refreshToken();}
    }
    public static void confirmed(LogoutCoordinatorFixture f,SessionLifecycleOutcome out) {
        assertTrue(f.acknowledged(),"[ACK] no public confirmation without own ACK");
        assertEquals(SessionLifecycleOutcome.Status.CONFIRMED,out.status(),"[CONFIRMED]");
    }
    public static void local(LogoutCoordinatorFixture f) {
        char[] original=login(f,ALICE),other=login(f,ALICE),bob=login(f,BOB),next=refresh(f,original);
        try {
            var id=f.session(next);var before=f.observe();
            var out=f.logout(f.issue(ALICE,Optional.of(id)),f.command(ALICE,SessionLifecycleCommand.Operation.CURRENT_SESSION,Optional.of(id)));
            confirmed(f,out);
            assertEquals(before.accounts(),f.observe().accounts(),"[REVISION-LOCAL]");
            for(var e:f.observe().tokens().entrySet()) {
                if(e.getValue().owner().sessionId().equals(id))assertTrue(e.getValue().sessionClosed(),"[LINEAGE]");
                else assertEquals(before.tokens().get(e.getKey()),e.getValue(),"[SESSION-ISOLATION]");
            }
            assertEquals(before.lifetimes(),f.observe().lifetimes(),"[LIFETIME]");
            assertEquals(1,f.observe().receipts().size());
            assertEquals(1,f.observe().evidence().stream().filter("LIFECYCLE"::equals).count());
            assertEquals(AuthenticationOutcome.Reason.REFRESH_REVOKED,f.refresh(next).reason());
        } finally {for(char[] t:List.of(original,other,bob,next))Arrays.fill(t,'\0');}
    }
    public static void global(LogoutCoordinatorFixture f) {
        char[] a=login(f,ALICE),b=login(f,BOB);
        try {
            var before=f.observe();confirmed(f,f.logout(f.issue(ALICE,Optional.empty()),f.all()));
            assertNotEquals(before.accounts().get(ALICE).revision(),f.observe().accounts().get(ALICE).revision(),"[REVISION-GLOBAL]");
            assertEquals(before.accounts().get(BOB),f.observe().accounts().get(BOB),"[OWNER-ISOLATION]");
            f.observe().tokens().forEach((d,v)->{
                if(v.owner().identity().equals(ALICE))assertTrue(v.sessionClosed(),"[LINEAGE]");
                else assertEquals(before.tokens().get(d),v,"[OWNER-ISOLATION]");
            });
        }finally{Arrays.fill(a,'\0');Arrays.fill(b,'\0');}
    }
    public static void foreignTarget(LogoutCoordinatorFixture f) {
        char[] b=login(f,BOB);
        try{
            var before=f.observe();
            confirmed(f,f.logout(f.issue(ALICE,Optional.empty()),f.command(ALICE,SessionLifecycleCommand.Operation.OWNED_SESSION,Optional.of(f.session(b)))));
            assertEquals(before.tokens(),f.observe().tokens(),"[OWNER-ISOLATION]");
        }finally{Arrays.fill(b,'\0');}
    }
    public static void repeat(LogoutCoordinatorFixture f) {
        var c=f.all();confirmed(f,f.logout(f.issue(ALICE,Optional.empty()),c));var before=f.observe();
        confirmed(f,f.logout(f.issue(ALICE,Optional.empty()),c));
        assertEquals(before,f.observe(),"[IDEMPOTENT]");
    }
    public static void rollbackReceipt(LogoutCoordinatorFixture f) {
        var before=f.observe();f.failAt(LogoutCoordinatorFixture.Point.AFTER_APPEND);
        var out=f.logout(f.issue(ALICE,Optional.empty()),f.all());
        assertNotEquals(SessionLifecycleOutcome.Status.CONFIRMED,out.status());
        assertEquals(before,f.observe(),"[RECEIPT-ROLLBACK]");
    }
    public static void marker(LogoutCoordinatorFixture f) {
        char[] a=login(f,ALICE),b=refresh(f,a);
        try{
            assertEquals(AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED,f.refresh(a).status());
            var d=f.digest(a);assertTrue(f.observe().tokens().get(d).replayRecorded());
            confirmed(f,f.logout(f.issue(ALICE,Optional.empty()),f.command(ALICE,SessionLifecycleCommand.Operation.OWNED_SESSION,Optional.of(f.session(a)))));
            assertTrue(f.observe().tokens().get(d).replayRecorded(),"[REPLAY-MARKER]");
        }finally{Arrays.fill(a,'\0');Arrays.fill(b,'\0');}
    }
}
