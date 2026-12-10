package com.davidrr.security.auth.lifecycle;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.transaction.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.*;
import java.time.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class SessionLifecycleValuesTest {
    static final Instant NOW = Instant.parse("2026-12-10T12:00:00Z");
    static final SecurityIdentity OWNER = new SecurityIdentity("test", "owner-sentinel");
    static final SessionId SESSION = new SessionId("session-sentinel");
    static OperationId id() { return new OperationId("a".repeat(64)); }
    static SessionLifecycleCommand command(SessionLifecycleCommand.Operation op) {
        return new SessionLifecycleCommand(id(), "context-sentinel", OWNER, op,
                op == SessionLifecycleCommand.Operation.ALL_SESSIONS ? Optional.empty() : Optional.of(SESSION));
    }
    static SessionAuthorization grant(Set<SessionAuthorization.Capability> caps) {
        return new SessionAuthorization("context-sentinel", OWNER, OWNER, caps, Optional.of(SESSION),
                NOW.minusSeconds(1), NOW.plusSeconds(10));
    }
    @ParameterizedTest @NullAndEmptySource @ValueSource(strings={"A", "A000", " token ", "\n", "z"})
    void invalidOperationId(String value) { assertThrows(IllegalArgumentException.class, () -> new OperationId(value)); }
    @Test void randomIdIsCanonicalAndDistinct() {
        var a = OperationId.random(); var b = OperationId.random();
        assertTrue(a.value().matches("[0-9a-f]{64}")); assertNotEquals(a,b);
    }
    @ParameterizedTest @EnumSource(SessionLifecycleCommand.Operation.class)
    void commandShapeAndRequiredFields(SessionLifecycleCommand.Operation op) {
        var c = command(op);
        assertThrows(IllegalArgumentException.class, () -> new SessionLifecycleCommand(c.operationId(),
                c.securityContextId(), c.owner(), op, c.target().isPresent() ? Optional.empty() : Optional.of(SESSION)));
        assertThrows(IllegalArgumentException.class, () -> new SessionLifecycleCommand(null, c.securityContextId(), c.owner(), op, c.target()));
        assertThrows(IllegalArgumentException.class, () -> new SessionLifecycleCommand(c.operationId(), c.securityContextId(), null, op, c.target()));
        assertThrows(IllegalArgumentException.class, () -> new SessionLifecycleCommand(c.operationId(), c.securityContextId(), c.owner(), null, c.target()));
        assertThrows(IllegalArgumentException.class, () -> new SessionLifecycleCommand(c.operationId(), c.securityContextId(), c.owner(), op, null));
    }
    @ParameterizedTest @NullAndEmptySource @ValueSource(strings={" ", " x", "x ", "x\n", "\uD800", "\uDC00"})
    void invalidContext(String context) {
        assertThrows(IllegalArgumentException.class, () -> new SessionLifecyclePolicy(context, Duration.ofSeconds(1), 10));
        assertThrows(IllegalArgumentException.class, () -> new SessionLifecycleCommand(id(), context, OWNER,
                SessionLifecycleCommand.Operation.ALL_SESSIONS, Optional.empty()));
    }
    @Test void contextSizeBoundaryAndUnicode() {
        assertDoesNotThrow(() -> new SessionLifecyclePolicy("x".repeat(128), Duration.ofSeconds(1), 1));
        assertDoesNotThrow(() -> new SessionLifecyclePolicy("context-\uD83D\uDD12", Duration.ofSeconds(1), 1));
        assertThrows(IllegalArgumentException.class, () -> new SessionLifecyclePolicy("x".repeat(129), Duration.ofSeconds(1), 1));
    }
    @ParameterizedTest @EnumSource(SessionLifecycleCommand.Operation.class)
    void authorityRequiresSpecificCapability(SessionLifecycleCommand.Operation op) {
        var c = command(op);
        var needed = switch(op) {
            case CURRENT_SESSION -> SessionAuthorization.Capability.LOGOUT_CURRENT;
            case OWNED_SESSION -> SessionAuthorization.Capability.LOGOUT_OWNED;
            case ALL_SESSIONS -> SessionAuthorization.Capability.LOGOUT_ALL;
        };
        assertDoesNotThrow(() -> grant(Set.of(needed)).requirePermits(c, NOW));
        assertEquals(SessionLifecycleRejectedException.Reason.AUTHORITY_REJECTED,
                assertThrows(SessionLifecycleRejectedException.class, () -> grant(Set.of()).requirePermits(c,NOW)).reason());
        for (var other : SessionAuthorization.Capability.values()) if (other != needed)
            assertThrows(SessionLifecycleRejectedException.class, () -> grant(Set.of(other)).requirePermits(c,NOW));
    }
    @Test void contextOwnerActorAndCurrentSessionCannotBeSubstituted() {
        var c = command(SessionLifecycleCommand.Operation.CURRENT_SESSION);
        var g = grant(EnumSet.allOf(SessionAuthorization.Capability.class));
        for (var bad : List.of(
                new SessionLifecycleCommand(id(),"other",OWNER,c.operation(),c.target()),
                new SessionLifecycleCommand(id(),c.securityContextId(),new SecurityIdentity("test","other"),c.operation(),c.target()),
                new SessionLifecycleCommand(id(),c.securityContextId(),OWNER,c.operation(),Optional.of(new SessionId("other")))))
            assertThrows(SessionLifecycleRejectedException.class, () -> g.requirePermits(bad,NOW));
        var crossed = new SessionAuthorization(g.securityContextId(),new SecurityIdentity("test","other"),OWNER,
                g.capabilities(),g.currentSession(),g.validFrom(),g.validUntil());
        assertThrows(SessionLifecycleRejectedException.class, () -> crossed.requirePermits(c,NOW));
        var noCurrent = new SessionAuthorization(g.securityContextId(),OWNER,OWNER,g.capabilities(),
                Optional.empty(),g.validFrom(),g.validUntil());
        assertThrows(SessionLifecycleRejectedException.class, () -> noCurrent.requirePermits(c,NOW));
    }
    @Test void authorizationTimeIsHalfOpenAndCapabilitiesDefensivelyCopied() {
        var caps = EnumSet.allOf(SessionAuthorization.Capability.class);
        var g = grant(caps); caps.clear();
        var c = command(SessionLifecycleCommand.Operation.ALL_SESSIONS);
        assertDoesNotThrow(() -> g.requirePermits(c,g.validFrom()));
        assertThrows(SessionLifecycleRejectedException.class, () -> g.requirePermits(c,g.validFrom().minusNanos(1)));
        assertThrows(SessionLifecycleRejectedException.class, () -> g.requirePermits(c,g.validUntil()));
        assertThrows(UnsupportedOperationException.class, () -> g.capabilities().clear());
        assertThrows(IllegalArgumentException.class, () -> new SessionAuthorization(g.securityContextId(),OWNER,OWNER,
                Set.of(),Optional.empty(),NOW,NOW));
        assertThrows(IllegalArgumentException.class, () -> new SessionAuthorization(g.securityContextId(),OWNER,OWNER,
                Set.of(),Optional.empty(),NOW,NOW.minusSeconds(1)));
    }
    @ParameterizedTest @EnumSource(SessionLifecycleCommand.Operation.class)
    void receiptBindsWholeCommandAndRevisionShape(SessionLifecycleCommand.Operation op) {
        var c = command(op);
        var rev = op == SessionLifecycleCommand.Operation.ALL_SESSIONS
                ? Optional.of(new SecurityRevision("test","1")) : Optional.<SecurityRevision>empty();
        var r = new SessionLifecycleReceipt(c,SessionLifecycleReceipt.Result.CLOSURE_RECORDED,NOW,rev);
        assertDoesNotThrow(() -> r.requireMatches(command(op)));
        var wrong = new SessionLifecycleCommand(new OperationId("b".repeat(64)),c.securityContextId(),OWNER,op,c.target());
        assertEquals(SessionLifecycleRejectedException.Reason.OPERATION_CONFLICT,
                assertThrows(SessionLifecycleRejectedException.class, () -> r.requireMatches(wrong)).reason());
        assertThrows(IllegalArgumentException.class, () -> new SessionLifecycleReceipt(c,r.result(),NOW,
                rev.isPresent() ? Optional.empty() : Optional.of(new SecurityRevision("test","1"))));
        assertThrows(IllegalArgumentException.class, () -> new SessionLifecycleReceipt(c,null,NOW,rev));
        assertThrows(IllegalArgumentException.class, () -> new SessionLifecycleReceipt(c,r.result(),null,rev));
    }
    @Test void queryLimitAndPermissionAreIndependent() {
        var q = new SessionCatalogQuery("context-sentinel",OWNER,20,Optional.of("cursor-sentinel"));
        var p = new SessionLifecyclePolicy(q.securityContextId(),Duration.ofSeconds(2),20);
        assertDoesNotThrow(() -> p.requireQuery(q));
        assertDoesNotThrow(() -> grant(Set.of(SessionAuthorization.Capability.QUERY_OWNED)).requireQuery(q,NOW));
        assertThrows(SessionLifecycleRejectedException.class, () -> grant(Set.of(SessionAuthorization.Capability.LOGOUT_ALL)).requireQuery(q,NOW));
        assertThrows(IllegalArgumentException.class, () -> new SessionLifecyclePolicy(q.securityContextId(),p.operationTimeout(),19).requireQuery(q));
        assertThrows(IllegalArgumentException.class, () -> p.requireQuery(new SessionCatalogQuery("other",OWNER,1,Optional.empty())));
        assertThrows(SessionLifecycleRejectedException.class, () -> grant(Set.of(SessionAuthorization.Capability.QUERY_OWNED))
                .requireQuery(new SessionCatalogQuery(q.securityContextId(),new SecurityIdentity("test","other"),1,Optional.empty()),NOW));
        assertThrows(IllegalArgumentException.class, () -> new SessionCatalogQuery(q.securityContextId(),OWNER,1,Optional.of("x".repeat(1025))));
    }
    @Test void policiesRejectInvalidBudgetsAndLimits() {
        for (Duration d : List.of(Duration.ZERO,Duration.ofNanos(-1),Duration.ofSeconds(Long.MAX_VALUE),Duration.ofNanos(Long.MAX_VALUE)))
            assertThrows(IllegalArgumentException.class, () -> new SessionLifecyclePolicy("ctx",d,10));
        assertThrows(IllegalArgumentException.class, () -> new SessionLifecyclePolicy("ctx",null,10));
        for (int n : new int[]{-1,0,1001,Integer.MAX_VALUE}) {
            assertThrows(IllegalArgumentException.class, () -> new SessionLifecyclePolicy("ctx",Duration.ofSeconds(1),n));
            assertThrows(IllegalArgumentException.class, () -> new SessionCatalogQuery("ctx",OWNER,n,Optional.empty()));
        }
    }
    @ParameterizedTest @EnumSource(SessionLifecycleOutcome.Status.class)
    void outcomeValidationAndSecretFreeSurface(SessionLifecycleOutcome.Status status) {
        for (var reason : SessionLifecycleOutcome.Reason.values()) {
            boolean denial = reason == SessionLifecycleOutcome.Reason.AUTHORITY_REJECTED || reason == SessionLifecycleOutcome.Reason.OPERATION_CONFLICT;
            boolean valid = (status == SessionLifecycleOutcome.Status.CONFIRMED) == (reason == SessionLifecycleOutcome.Reason.NONE)
                    && (status != SessionLifecycleOutcome.Status.DENIED || denial)
                    && (!denial || status == SessionLifecycleOutcome.Status.DENIED || status == SessionLifecycleOutcome.Status.ROLLBACK_CONFIRMED);
            if(valid) {
                var out = new SessionLifecycleOutcome(status,reason);
                assertEquals(status,out.status()); assertEquals(reason,out.reason());
                assertEquals("SessionLifecycleOutcome[REDACTED]",out.toString());
            } else assertThrows(IllegalArgumentException.class, () -> new SessionLifecycleOutcome(status,reason));
        }
        assertTrue(Arrays.stream(SessionLifecycleOutcome.class.getDeclaredFields())
                .allMatch(f -> f.getType().isEnum()));
    }
    @Test void allSensitiveRepresentationsAndExceptionAreFixed() {
        var c = command(SessionLifecycleCommand.Operation.ALL_SESSIONS);
        var r = new SessionLifecycleReceipt(c,SessionLifecycleReceipt.Result.CLOSURE_RECORDED,NOW,Optional.of(new SecurityRevision("test","1")));
        for(Object value : List.of(id(),c,r,grant(Set.of()),new SessionLifecyclePolicy("context-sentinel",Duration.ofSeconds(1),10),
                new SessionCatalogQuery("context-sentinel",OWNER,1,Optional.of("cursor-sentinel")))) {
            assertTrue(value.toString().endsWith("[REDACTED]"));
            assertFalse(value.toString().contains("sentinel")); assertFalse(value.toString().contains(id().value()));
        }
        for(var reason:SessionLifecycleRejectedException.Reason.values()) {
            var e = new SessionLifecycleRejectedException(reason);
            assertEquals("Session lifecycle request rejected",e.getMessage()); assertNull(e.getCause());
        }
    }
}
