package com.davidrr.security.contract.transaction;

import com.davidrr.security.auth.transaction.*;
import org.junit.jupiter.api.*;
import java.util.*;
import java.util.function.Consumer;
import java.util.stream.Stream;
import static com.davidrr.security.contract.transaction.AuthTransactionFixture.*;
import static com.davidrr.security.contract.transaction.ReferenceTransactionFixture.Defect;
import static org.junit.jupiter.api.Assertions.*;

/** Positive TCK runner and mutation sensitivity. Each invocation owns/cleans one isolated fixture.
 * Only the expected assertion identifier counts as detection. Timeouts, runtime failures and errors
 * from infrastructure propagate; no skips, unconditional assertion mutants or catch-all success.
 */
public class ReferenceTransactionContractsTest {
    private static DynamicTest scenario(String name, Consumer<AuthTransactionFixture> body) {
        return DynamicTest.dynamicTest(name,()-> { try (var f = new ReferenceTransactionFixture()) { body.accept(f); } });
    }
    @TestFactory Stream<DynamicTest> referenceContracts() {
        List<DynamicTest> tests = new ArrayList<>();
        tests.add(scenario("A01 U01 U05 confirmed commit",AuthUnitOfWorkContract::confirmedOnlyAfterAck));
        tests.add(scenario("A04 ambient nesting callback rollback",AuthUnitOfWorkContract::boundaries));
        for (Boundary p : List.of(Boundary.BEFORE_CONSUME,Boundary.AFTER_CONSUME,Boundary.BEFORE_INSERT,Boundary.AFTER_INSERT,
                Boundary.BEFORE_LINK,Boundary.AFTER_LINK,Boundary.SIGN,Boundary.BEFORE_EVIDENCE,Boundary.AFTER_EVIDENCE,Boundary.FLUSH,Boundary.BEFORE_COMMIT))
            tests.add(scenario("A02 U03 rotation rollback "+p,f->AuthUnitOfWorkContract.rollbackRotation(f,p)));
        for (CommitMode mode : List.of(CommitMode.ROLLBACK,CommitMode.UNKNOWN_NOT_DURABLE,CommitMode.UNKNOWN_DURABLE)) {
            tests.add(scenario("A03 U06 "+mode,f->AuthUnitOfWorkContract.unknown(f,mode)));
            tests.add(scenario("A12 ACCOUNT "+mode,f->AccountReplayTransitionContract.unknown(f,mode)));
        }
        tests.add(scenario("A16 pre-exhausted",f->AuthUnitOfWorkContract.budget(f,null)));
        for (Boundary p : List.of(Boundary.POOL,Boundary.LOCK,Boundary.QUERY,Boundary.BEFORE_COMMIT,Boundary.AFTER_DURABLE_BEFORE_ACK))
            tests.add(scenario("A16 budget "+p,f->AuthUnitOfWorkContract.budget(f,p)));
        tests.add(scenario("A05 provenance all protected ports",f->AccountIssueLeaseContract.provenance(f,ReferenceTransactionFixture::new)));
        tests.add(scenario("A05 lease retired after commit",f->AccountIssueLeaseContract.retired(f,false)));
        tests.add(scenario("A05 lease retired after rollback",f->AccountIssueLeaseContract.retired(f,true)));
        tests.add(scenario("A05 active unit cross-thread",AccountIssueLeaseContract::activeOtherUnit));
        tests.add(scenario("A05 exhausted all protected ports",AccountIssueLeaseContract::exhausted));
        tests.add(scenario("A07 fresh nonreused revisions admission",AccountIssueLeaseContract::freshRevision));
        tests.add(scenario("R04A-05 disabled account lease and protected operations",AccountIssueLeaseContract::disabledAccount));
        tests.add(scenario("R04A-05 reactivation requires current credentials and revision",AccountIssueLeaseContract::reactivation));
        tests.add(scenario("R04A-05 absent account cannot acquire lease",AccountIssueLeaseContract::absentAccount));
        for (CommitMode mode : CommitMode.values()) tests.add(scenario("A06 proof lifecycle "+mode,f->CredentialIssueBindingContract.lifecycle(f,mode,false)));
        tests.add(scenario("A06 proof retired on callback rollback",f->CredentialIssueBindingContract.lifecycle(f,CommitMode.CONFIRMED,true)));
        tests.add(scenario("A06 proof provenance expiry",f->CredentialIssueBindingContract.provenance(f,ReferenceTransactionFixture::new)));
        tests.add(scenario("A06 BOUND proof rejected in simultaneous unit",CredentialIssueBindingContract::boundInOtherActiveUnit));
        tests.add(scenario("A18 capabilities and errors redact material",CredentialIssueBindingContract::representations));
        for (AccountInvalidationCause cause : List.of(AccountInvalidationCause.CREDENTIALS_CHANGED,AccountInvalidationCause.PERMISSIONS_CHANGED,AccountInvalidationCause.LOGOUT_ALL))
            tests.add(scenario("A06 stale proof "+cause,f->CredentialIssueBindingContract.obsolete(f,cause)));
        tests.add(scenario("A08 creation collisions owner",AtomicRefreshSessionStoreContract::creation));
        tests.add(scenario("A09 consume preconditions",AtomicRefreshSessionStoreContract::consumePreconditions));
        tests.add(scenario("A10 U07 concurrent refresh",AtomicRefreshSessionStoreContract::doubleRefresh));
        tests.add(scenario("A13 logical closure",AtomicRefreshSessionStoreContract::closure));
        for (boolean refreshFirst : List.of(false,true)) tests.add(scenario("A13 U07 concurrent close refreshFirst="+refreshFirst,
                f->AtomicRefreshSessionStoreContract.concurrentClosure(f,refreshFirst)));
        tests.add(scenario("A15 evidence across closure and time",AtomicRefreshSessionStoreContract::evidence));
        for (Corruption corruption : Corruption.values()) tests.add(scenario("A17 forbidden writer "+corruption,f->AtomicRefreshSessionStoreContract.corruption(f,corruption)));
        tests.add(scenario("A11 U02 aggregate ACCOUNT",AccountReplayTransitionContract::atomicAccount));
        tests.add(scenario("A11 no repeated effects",AccountReplayTransitionContract::deduplicated));
        tests.add(scenario("A11 duplicate marker same unit",AccountReplayTransitionContract::sameUnit));
        tests.add(scenario("A11 deduplication is per consumed credential",AccountReplayTransitionContract::distinctEvidence));
        for (Boundary p : List.of(Boundary.BEFORE_MARKER,Boundary.AFTER_MARKER,Boundary.BEFORE_CLOSE,Boundary.AFTER_CLOSE,
                Boundary.BEFORE_REVISION,Boundary.AFTER_REVISION,Boundary.BEFORE_EVIDENCE,Boundary.AFTER_EVIDENCE,Boundary.FLUSH,Boundary.BEFORE_COMMIT))
            tests.add(scenario("A12 U03 ACCOUNT rollback "+p,f->AccountReplayTransitionContract.rollback(f,p)));
        for (AccountInvalidationCause cause : List.of(AccountInvalidationCause.LOGOUT_ALL,AccountInvalidationCause.ACCOUNT_DISABLED,AccountInvalidationCause.CREDENTIALS_CHANGED))
            for (boolean first : List.of(false,true)) {
                tests.add(scenario("A14 U07 "+cause+" refreshFirst="+first,f->AccountReplayTransitionContract.invalidationOrders(f,cause,first)));
                tests.add(scenario("A14 U07 pending commit "+cause+" refreshFirst="+first,f->AccountReplayTransitionContract.concurrentInvalidation(f,cause,first)));
            }
        return tests.stream();
    }
    private static DynamicTest detects(String name, Defect defect, String invariant, Consumer<AuthTransactionFixture> body) {
        return DynamicTest.dynamicTest(name,()-> {
            // Same source scenario must pass with the correct reference.
            try (var reference = new ReferenceTransactionFixture()) { body.accept(reference); }
            try (var mutant = new ReferenceTransactionFixture(defect)) {
                AssertionError error = assertThrows(AssertionError.class,()->body.accept(mutant));
                assertTrue(error.getMessage().contains("["+invariant+"]"),"Wrong invariant detected: "+error.getMessage());
                assertNull(error.getCause(),"A wrapped implementation or infrastructure failure is not invariant detection");
                assertTrue(mutant.counts().defectHits()>0,"Mutation site was not executed");
                assertTrue(mutant.counts().boundaryHits()>0,"No transition executed");
            }
        });
    }
    @TestFactory Stream<DynamicTest> deliberateViolationsAreDetected() {
        return Stream.of(
                detects("N01 double successor",Defect.N01,"A10",AtomicRefreshSessionStoreContract::doubleRefresh),
                detects("N02 U04 partial rotation",Defect.N02_ROTATION,"A02",f->AuthUnitOfWorkContract.rollbackRotation(f,Boundary.AFTER_CONSUME)),
                detects("N02 U04 partial replay",Defect.N02_REPLAY,"A12",f->AccountReplayTransitionContract.rollback(f,Boundary.AFTER_MARKER)),
                detects("N03 reused lease after commit",Defect.N03,"A05",f->AccountIssueLeaseContract.retired(f,false)),
                detects("N03 reused lease after rollback",Defect.N03,"A05",f->AccountIssueLeaseContract.retired(f,true)),
                detects("N03 lease crossed while both callbacks active",Defect.N03,"A05",AccountIssueLeaseContract::activeOtherUnit),
                detects("N04 resurrection",Defect.N04,"A13",AtomicRefreshSessionStoreContract::closure),
                detects("N05 repeated ACCOUNT effect",Defect.N05,"A11",AccountReplayTransitionContract::deduplicated),
                detects("N06 publication before ack",Defect.N06,"A01",AuthUnitOfWorkContract::confirmedOnlyAfterAck),
                detects("N07 evidence overwritten",Defect.N07,"A15",AtomicRefreshSessionStoreContract::evidence));
    }
}
