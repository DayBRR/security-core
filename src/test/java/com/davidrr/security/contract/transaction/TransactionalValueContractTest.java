package com.davidrr.security.contract.transaction;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.transaction.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.function.Executable;
import java.time.*;
import java.util.*;
import java.util.stream.Stream;
import static com.davidrr.security.contract.transaction.AuthTransactionFixture.*;
import static org.junit.jupiter.api.Assertions.*;

/** A18. Exact structural table, separately from the ACCOUNT aggregate commit invariant. */
public class TransactionalValueContractTest {
    private static final RefreshOwner OWNER = new RefreshOwner(ALICE,new SessionId("session-sentinel"));
    private static final SecurityRevision REVISION = new SecurityRevision("generation-v1","revision-sentinel");
    @TestFactory Stream<DynamicTest> all192StructuralCombinations() {
        List<DynamicTest> tests = new ArrayList<>(); int accepted = 0;
        List<Optional<SessionCloseReason>> reasons = new ArrayList<>(); reasons.add(Optional.empty());
        for (var reason : SessionCloseReason.values()) reasons.add(Optional.of(reason));
        for (RefreshTokenState state : RefreshTokenState.values()) for (boolean rotated : List.of(false,true))
            for (var reason : reasons) for (boolean closed : List.of(false,true)) for (boolean replay : List.of(false,true)) {
                // Independent table rows, not calling an implementation validation helper.
                boolean valid = (state == RefreshTokenState.ACTIVE && !rotated && reason.isEmpty() && !closed && !replay)
                        || (state == RefreshTokenState.EXPIRED && !rotated && reason.isEmpty() && !replay)
                        || (state == RefreshTokenState.REVOKED && !rotated && reason.isPresent() && closed && !replay)
                        || (state == RefreshTokenState.ROTATED && rotated && reason.isEmpty());
                if (valid) accepted++;
                String name = state+" rotated="+rotated+" reason="+reason+" closed="+closed+" replay="+replay;
                tests.add(DynamicTest.dynamicTest(name,()-> {
                    Executable construct = ()-> new RefreshTokenView(OWNER,REVISION,state,NOW.plusSeconds(60),
                            rotated ? Optional.of(NOW) : Optional.empty(),reason,closed,replay);
                    if (valid) assertDoesNotThrow(construct); else assertEquals("Invalid refresh view",assertThrows(IllegalArgumentException.class,construct).getMessage());
                }));
            }
        assertEquals(192,tests.size()); assertEquals(12,accepted); assertEquals(180,tests.size()-accepted);
        return tests.stream();
    }
    @Test void nullComponentsAndTimeBoundaries() {
        List<Executable> invalid = new ArrayList<>(List.of(
                ()->new SessionId(null),()->new RefreshDigest(null),()->new RefreshOwner(null,OWNER.sessionId()),()->new RefreshOwner(ALICE,null),
                ()->new NewRefreshSession(null,NOW,NOW.plusSeconds(1)),()->new NewRefreshSession(digest(1),null,NOW),
                ()->new NewRefreshSession(digest(1),NOW,null),()->new NewRefreshSession(digest(1),NOW,NOW),
                ()->new NewRefreshSession(digest(1),NOW,NOW.minusNanos(1)),
                ()->new RotationCommand(null,digest(2),NOW,NOW.plusSeconds(1)),()->new RotationCommand(digest(1),null,NOW,NOW.plusSeconds(1)),
                ()->new RotationCommand(digest(1),digest(2),null,NOW),()->new RotationCommand(digest(1),digest(2),NOW,null),
                ()->new RotationCommand(digest(1),digest(1),NOW,NOW.plusSeconds(1)),()->new RotationCommand(digest(1),digest(2),NOW,NOW),
                ()->new RotationCommand(digest(1),digest(2),NOW,NOW.minusNanos(1)),
                ()->new AuthTransitionException(null)));
        Object[] components = {OWNER,REVISION,RefreshTokenState.ACTIVE,NOW,Optional.empty(),Optional.empty(),false,false};
        for (int i=0;i<6;i++) {
            Object[] args = components.clone(); args[i]=null;
            invalid.add(()->new RefreshTokenView((RefreshOwner)args[0],(SecurityRevision)args[1],(RefreshTokenState)args[2],
                    (Instant)args[3],optionalInstant(args[4]),optionalReason(args[5]),false,false));
        }
        for (Executable operation : invalid) assertThrows(IllegalArgumentException.class,operation);
        for (Instant rotated : List.of(NOW,NOW.plusNanos(1))) assertThrows(IllegalArgumentException.class,
                ()->new RefreshTokenView(OWNER,REVISION,RefreshTokenState.ROTATED,NOW,Optional.of(rotated),Optional.empty(),false,false));
        assertDoesNotThrow(()->new RefreshTokenView(OWNER,REVISION,RefreshTokenState.ROTATED,NOW,Optional.of(NOW.minusNanos(1)),Optional.empty(),false,false));
        // Constructor does not classify against current time; a past ACTIVE view is still factual.
        assertDoesNotThrow(()->new RefreshTokenView(OWNER,REVISION,RefreshTokenState.ACTIVE,Instant.EPOCH,Optional.empty(),Optional.empty(),false,false));
    }
    @SuppressWarnings("unchecked") private static Optional<Instant> optionalInstant(Object v) { return (Optional<Instant>)v; }
    @SuppressWarnings("unchecked") private static Optional<SessionCloseReason> optionalReason(Object v) { return (Optional<SessionCloseReason>)v; }
    @Test void canonicalIdentifiersAndRedaction() {
        for (String id : List.of("a","A0._:-","a".repeat(256))) assertEquals(id,new SessionId(id).value());
        for (String id : List.of("","a".repeat(257)," x","x ","é","x\n","x/y"))
            assertEquals("Invalid session id",assertThrows(IllegalArgumentException.class,()->new SessionId(id)).getMessage());
        for (String value : List.of("","a".repeat(63),"a".repeat(65),"A".repeat(64),"g".repeat(64)," "+"a".repeat(64)))
            assertEquals("Invalid refresh digest",assertThrows(IllegalArgumentException.class,()->new RefreshDigest(value)).getMessage());
        String secret = "abcdef".repeat(10)+"abcd"; RefreshDigest digest = new RefreshDigest(secret);
        assertEquals(secret,digest.value()); assertEquals(digest,new RefreshDigest(secret));
        List<Object> values = List.of(OWNER.sessionId(),digest,OWNER,
                new NewRefreshSession(digest,NOW,NOW.plusSeconds(1)),new RotationCommand(digest,digest(2),NOW,NOW.plusSeconds(1)),
                new RefreshTokenView(OWNER,REVISION,RefreshTokenState.ACTIVE,NOW,Optional.empty(),Optional.empty(),false,false));
        for (Object value : values) {
            assertTrue(value.toString().endsWith("[REDACTED]"));
            for (String sentinel : List.of(secret,"session-sentinel","revision-sentinel","alice-sentinel")) assertFalse(value.toString().contains(sentinel));
            assertEquals(0,value.getClass().getAnnotations().length); // no DTO/serializer registration on these types
        }
        for (AuthTransitionFailure failure : AuthTransitionFailure.values()) {
            AuthTransitionException exception = new AuthTransitionException(failure);
            assertSame(failure,exception.failure()); assertEquals("Authentication transition failed",exception.getMessage()); assertNull(exception.getCause());
        }
        assertEquals("Authentication state rejected",new AuthStateRejectedException().getMessage());
    }
}
