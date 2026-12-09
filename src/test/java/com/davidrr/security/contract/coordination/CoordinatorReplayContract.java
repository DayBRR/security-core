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
            assertEquals(1, after.evidence().stream().filter(e -> e == AuthenticationEvidence.Event.REPLAY_ACCOUNT).count());
            later = login(f); var fresh = f.observe();
            denied(f.refresh(original), AuthenticationOutcome.Status.DENIED_NO_WRITES);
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
            }
        } finally { Arrays.fill(original, '\0'); }
    }
}
