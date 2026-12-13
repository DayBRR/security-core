package com.davidrr.security.auth.lifecycle;
import com.davidrr.security.contract.lifecycle.*;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.*;
import static com.davidrr.security.contract.lifecycle.ReferenceLogoutCoordinatorFixture.*;
import static com.davidrr.security.contract.lifecycle.ReferenceCatalogFixture.all;
import static com.davidrr.security.auth.lifecycle.TransactionalSessionCatalogTest.*;
import static org.junit.jupiter.api.Assertions.*;

class SessionCatalogCursorTest {
    @ParameterizedTest @ValueSource(strings={"tag","version","position","truncate","padding","trailing","unknown-key","arbitrary","owner","filter","size","expired"})
    void invalidCursorNeverReachesStore(String defect) {
        try(var f=new ReferenceCatalogFixture()){
            seed(f);String token=f.page(ALICE,1,Optional.empty(),all()).nextCursor().orElseThrow();
            var owner=ALICE;var filter=all();int size=1;
            byte[] raw=Base64.getUrlDecoder().decode(token);
            switch(defect){
                case "tag"->raw[raw.length-1]^=1;
                case "version"->raw[0]=2;
                case "position"->raw[raw.length-34]^=1;
                case "truncate"->raw=Arrays.copyOf(raw,raw.length-1);
                case "trailing"->raw=Arrays.copyOf(raw,raw.length+1);
                case "unknown-key"->f.keys.clear();
                case "owner"->owner=BOB;
                case "filter"->filter=new SessionCatalogFilter(Set.of(SessionCatalogState.ACTIVE));
                case "size"->size=2;
                case "expired"->f.real.wall=START.plusSeconds(120);
            }
            token=switch(defect){
                case "padding"->token+"=";
                case "arbitrary"->"not_a_valid_cursor";
                default->Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
            };
            var q=f.query(owner,size,Optional.of(token));var a=f.real.issue(owner,Optional.empty());var selected=filter;
            int reads=f.reads.get();
            rejected(SessionCatalogException.Reason.INVALID_CURSOR,()->f.engine().query(a,q,selected));
            assertEquals(reads,f.reads.get(),"[CURSOR-BEFORE-IO]");assertTrue(a.retired);
        }
    }
    @Test void cursorContextIsAuthenticatedIndependentlyOfAuthorityChecks() {
        try(var f=new ReferenceCatalogFixture()){
            seed(f);var token=f.page(ALICE,1,Optional.empty(),all()).nextCursor().orElseThrow();
            var foreign=new SessionCatalogQuery("foreign-context",ALICE,1,Optional.of(token));
            var codec=new CatalogCursorCodec(f.keySource,Duration.ofMinutes(2));
            rejected(SessionCatalogException.Reason.INVALID_CURSOR,()->codec.read(foreign,all(),START,f.real.budget()));
        }
    }
    @Test void nanosecondExpiryAndClockReversalAreRejected() {
        try(var f=new ReferenceCatalogFixture()){
            f.policy=new SessionCatalogPolicy(f.real.policy,Duration.ofNanos(100));seed(f);
            var cursor=f.page(ALICE,1,Optional.empty(),all()).nextCursor();
            f.real.wall=START.plusNanos(99);assertEquals("B",f.page(ALICE,1,cursor,all()).entries().get(0).id().value());
            f.real.wall=START.plusNanos(100);rejected(SessionCatalogException.Reason.INVALID_CURSOR,()->f.page(ALICE,1,cursor,all()));
            f.real.wall=START.minusNanos(1);rejected(SessionCatalogException.Reason.INVALID_CURSOR,()->f.page(ALICE,1,cursor,all()));
        }
    }
    @Test void keyRotationRetainsThenWithdrawsOldKeyAndDoesNotRenewChainTtl() {
        try(var f=new ReferenceCatalogFixture()){
            seed(f);var old=f.page(ALICE,1,Optional.empty(),all()).nextCursor();
            f.real.wall=START.plusSeconds(30);f.rotate("two",99);
            var next=f.page(ALICE,1,old,all());assertEquals("B",next.entries().get(0).id().value());
            f.keys.remove("one");rejected(SessionCatalogException.Reason.INVALID_CURSOR,()->f.page(ALICE,1,old,all()));
            assertEquals("C",f.page(ALICE,1,next.nextCursor(),all()).entries().get(0).id().value());
            f.real.wall=START.plusSeconds(120);
            rejected(SessionCatalogException.Reason.INVALID_CURSOR,()->f.page(ALICE,1,next.nextCursor(),all()));
        }
    }
    @Test void changedTtlAndMissingIssuingKeyFailClosed() {
        try(var f=new ReferenceCatalogFixture()){
            seed(f);var first=f.page(ALICE,1,Optional.empty(),all());
            f.policy=new SessionCatalogPolicy(f.real.policy,Duration.ofSeconds(1));
            rejected(SessionCatalogException.Reason.INVALID_CURSOR,()->f.page(ALICE,1,first.nextCursor(),all()));
            f.currentKey="missing";rejected(SessionCatalogException.Reason.UNAVAILABLE,()->f.page(ALICE,1,Optional.empty(),all()));
        }
    }
    @Test void longestPermittedIdStillFitsExistingCursorBound() {
        try(var f=new ReferenceCatalogFixture()){
            f.insert("A".repeat(256),ALICE,START,START.plusSeconds(60));f.insert("Z",ALICE,START,START.plusSeconds(60));
            var first=f.page(ALICE,1,Optional.empty(),all());assertTrue(first.nextCursor().orElseThrow().length()<=1024);
            assertEquals("Z",f.page(ALICE,1,first.nextCursor(),all()).entries().get(0).id().value());
        }
    }
    @Test void filterOrderIsCanonicalAndCursorIsNotAuthority() {
        try(var f=new ReferenceCatalogFixture()){
            seed(f);var filter=new SessionCatalogFilter(new LinkedHashSet<>(List.of(SessionCatalogState.CLOSED,SessionCatalogState.EXPIRED,SessionCatalogState.ACTIVE)));
            var first=f.page(ALICE,1,Optional.empty(),filter);
            assertEquals("B",f.page(ALICE,1,first.nextCursor(),all()).entries().get(0).id().value());
            var a=f.real.issue(ALICE,Set.of(SessionAuthorization.Capability.LOGOUT_ALL),Optional.empty());int reads=f.reads.get();
            rejected(SessionCatalogException.Reason.DENIED,()->f.engine().query(a,f.query(ALICE,1,first.nextCursor()),all()));
            assertEquals(reads,f.reads.get());
        }
    }
}
