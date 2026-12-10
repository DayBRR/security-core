package com.davidrr.security.contract.coordination;

import com.davidrr.security.auth.coordination.*;
import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.contract.jwt.AccessV2Fixture;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.*;
import static com.davidrr.security.contract.coordination.CoordinatorFixture.*;
import static com.davidrr.security.contract.coordination.CredentialProofRetirementContract.*;
import static com.davidrr.security.contract.jwt.AccessV2Fixture.*;
import static org.junit.jupiter.api.Assertions.*;

/** Executes source contracts with fresh real facades. Synthetic authority, never backend certification. */
@Timeout(20)
class ReferenceCoordinatorContractsTest {
    private AccessV2Fixture<String> fresh() { return new AccessV2Fixture<>(configuration("final-tck"),"yes","no",syntheticKey(91)); }
    private ReferenceCoordinatorFixture<String> legacy() {
        var f=new ReferenceCoordinatorFixture<>(configuration("mutant-tck"),"yes","no");
        var engine=new DefaultTransactionalAuthentication<String>(f.policy(),f.verifier(),f.units(),f.accounts(),f.binding(),f.store(),f.bounded(),f.revisions(),f.issuer(),f.secrets(),f.evidence(),f.observer(),f.clock(),f.nanos());
        f.driver(engine::login);f.refreshDriver(engine::refresh);return f;
    }
    @Test void p01CapturedProofCannotReenterBindingOrIssuer() {try(var f=fresh()){available(f.state);}}
    @ParameterizedTest @ValueSource(booleans={false,true})
    void p02BeforeUnitAndWithoutBudget(boolean exhausted) {try(var f=fresh()){beforeUnitAndExhausted(f.state,exhausted);}}
    @Test void p03VerifierFailureCancelsRealRegistry() {try(var f=fresh()){failedVerify(f.state);}}
    @ParameterizedTest @EnumSource(CommitMode.class)
    void p04AllCommitDestinationsRetireBoundProof(CommitMode mode) {try(var f=fresh()){boundRetired(f.state,mode,false);}}
    @Test void p04CallbackRejectionRetiresBoundProof() {try(var f=fresh()){boundRetired(f.state,CommitMode.CONFIRMED,true);}}
    @ParameterizedTest @ValueSource(booleans={false,true})
    void p05CancellationBeforeAndAfterBinding(boolean bound) {try(var f=fresh()){cancellationRace(f.state,bound);}}
    @Test void p06CloseInsideTransitionFailsFinalAuthority() {try(var f=fresh()){closedDuringActiveUnit(f.state);}}
    @Test void p07IndependentAndCrossedAttempts() {try(var a=fresh();var b=new AccessV2Fixture<>(configuration("other-tck"),1,0,syntheticKey(92))){independentAttempts(a.state);foreignProof(a.state,b.state);}}
    @ParameterizedTest @EnumSource(value=CommitMode.class,names={"ROLLBACK","UNKNOWN_NOT_DURABLE","UNKNOWN_DURABLE"})
    void c16c17LoginDestinations(CommitMode mode) {try(var f=fresh()){CoordinatorPublicationContract.destination(f.state,mode);}}
    @ParameterizedTest @EnumSource(CommitMode.class)
    void c16c17RefreshDestinations(CommitMode mode) {try(var f=fresh()){CoordinatorPublicationContract.refreshDestination(f.state,mode);}}
    @Test void c20LoginOwnAckBarrier() {try(var f=fresh()){CoordinatorPublicationContract.ackBarrier(f.state);}}
    @Test void c20RefreshOwnAckBarrier() throws Exception {try(var f=fresh()){CoordinatorPublicationContract.refreshAckBarrier(f.state);}}
    @ParameterizedTest @ValueSource(booleans={false,true})
    void c19AfterAckBudget(boolean refresh) {try(var f=fresh()){CoordinatorPublicationContract.postAckFailure(f.state,refresh,true);}}
    @ParameterizedTest @ValueSource(booleans={false,true})
    void c19AfterAckLocalError(boolean refresh) {try(var f=fresh()){CoordinatorPublicationContract.postAckFailure(f.state,refresh,false);}}
    @ParameterizedTest @EnumSource(value=Boundary.class,names={"BEFORE_CREATE","AFTER_CREATE","BEFORE_EVIDENCE","AFTER_EVIDENCE","BEFORE_COMMIT"})
    void c13c15MandatoryWriteFailures(Boundary boundary) {try(var f=fresh()){CoordinatorPublicationContract.mandatoryFailure(f.state,boundary);}}
    @Test void c10c11AccountReplayDeduplicated() {try(var f=fresh()){CoordinatorReplayContract.accountAndDedup(f.state);}}
    @ParameterizedTest @EnumSource(value=CommitMode.class,names={"UNKNOWN_NOT_DURABLE","UNKNOWN_DURABLE"})
    void c12UnknownReplayJointEffects(CommitMode mode) {try(var f=fresh()){CoordinatorReplayContract.replayFailure(f.state,null,mode);}}
    @ParameterizedTest @EnumSource(value=Boundary.class,names={"AFTER_REPLAY","AFTER_REVOKE","AFTER_REVISION","AFTER_EVIDENCE","BEFORE_COMMIT"})
    void c12ReplayRollbackJointEffects(Boundary boundary) {try(var f=fresh()){CoordinatorReplayContract.replayFailure(f.state,boundary,CommitMode.CONFIRMED);}}
    @ParameterizedTest @ValueSource(longs={-1,0,1})
    void c07ReplayWindowExclusiveNanosecondBoundary(long offset) {try(var f=fresh()){CoordinatorReplayContract.window(f.state,Duration.ofNanos(offset));}}
    @Test void c08ConcurrentSameDigest() throws Exception {try(var f=fresh()){CoordinatorConcurrencyContract.sameDigest(f.state);}}
    @Test void c11ConcurrentDuplicateReplay() throws Exception {try(var f=fresh()){CoordinatorConcurrencyContract.duplicateReplay(f.state);}}
    @Test void l01InitialBoundedLogin() {try(var f=fresh()){SessionLifetimeContract.initialLogin(f.state);}}
    @Test void l01InvalidBoundedCreationRollsBack() {try(var f=fresh()){SessionLifetimeContract.invalidInitialExpiry(f.state);}}
    @Test void l02BoundedChain() {try(var f=fresh()){SessionLifetimeContract.refreshChain(f.state);}}
    @Test void l02DurableUniqueSuccessor() {try(var f=fresh()){SessionLifetimeContract.uniqueSuccessor(f.state);}}
    @ParameterizedTest @ValueSource(longs={30,120,180})
    void l01TtlBelowEqualAboveMaximum(long seconds) {
        var c=configuration("lifetime-ttl");var changed=new ReferenceCoordinatorFixture.Configuration(c.context(),c.namespace(),c.subject(),c.scheme(),c.kid(),c.timeout(),Duration.ofSeconds(seconds),c.maximum(),c.replayWindow(),c.margin(),c.accessTtl(),c.issuer(),c.audience());
        try(var f=new AccessV2Fixture<>(changed,"yes","no",syntheticKey(93))){SessionLifetimeContract.initialLogin(f.state);}
    }
    @Test void l02PolicyReplacementCannotExtendExistingSession() {
        try(var f=fresh()) {
            char[] original=CoordinatorReplayContract.login(f.state);var limits=f.state.observe().lifetimes();var old=f.state.policy();
            f.state.policy=new AuthenticationPolicy(old.securityContextId(),old.operationTimeout(),Duration.ofHours(2),Duration.ofHours(4),old.replayWindow(),old.publicationMargin(),old.replayPolicy());f.wire(f.state.units());
            try{f.state.advance(Duration.ofSeconds(1));try(var pair=f.state.refresh(original).credentials().orElseThrow()){
                assertEquals(limits,f.state.observe().lifetimes(),"[L02] new policy extended existing cap");assertEquals(limits.values().iterator().next().absoluteExpiresAt(),pair.refreshExpiresAt());
            }}finally{Arrays.fill(original,'\0');}
        }
    }
    private SessionLifetimeContract.Fixture bounded(CoordinatorFixture<?> f) {
        return new SessionLifetimeContract.Fixture(){
            public AuthUnitOfWork units(){return f.units();}public AccountIssueStatePort accounts(){return f.accounts();}
            public AtomicRefreshSessionStore store(){return f.store();}public com.davidrr.security.auth.transaction.extension.BoundedRefreshSessionStore bounded(){return f.bounded();}
            public AuthOperationBudget budget(){return f.directBudget();}public com.davidrr.security.account.SecurityIdentity identity(){return f.identity();}
            public SessionLifetimeContract.Observation observe(){var o=f.observe();return new SessionLifetimeContract.Observation(o.tokens(),o.lifetimes());}
        };
    }
    @Test void l01l02StoreLifetimeTck() {try(var f=fresh()){SessionLifetimeContract.creationAndRotationPreserveLifetime(bounded(f.state));}}
    @Test void l03l05StoreEqualityAndExtensionTck() {try(var f=fresh()){SessionLifetimeContract.extensionFailsAndEqualityDoesNotConsume(bounded(f.state));}}
    @Test void l04StoreRollbackTck() {try(var f=fresh()){SessionLifetimeContract.rollbackIncludesLifetimeAndToken(bounded(f.state));}}
    @Test void c25c26SensitivePair() {try(var f=fresh()){CoordinatorPublicationContract.sensitivePair(f.state);}}
    private void scenario(ReferenceCoordinatorFixture<String> f,Defect defect) throws Exception {
        switch(defect) {
            case CLOSE_NO_OP,CLOSE_WRAPPER_ONLY -> available(f);
            case RESURRECT_ROLLBACK -> boundRetired(f,CommitMode.ROLLBACK,false);
            case EARLY_PUBLICATION,EARLY_REFRESH -> {var outcome=f.login(f.good());assertEquals(AuthenticationOutcome.Status.AUTHORIZED,outcome.status());try(var pair=outcome.credentials().orElseThrow()){f.publish(outcome);}}
            case EVIDENCE_NO_OP -> SessionLifetimeContract.initialLogin(f);
            case REPLAY_NO_DEDUP,REPEAT_REPLAY,ADVANCE_NO_EVIDENCE -> CoordinatorReplayContract.accountAndDedup(f);
            case EXTEND_LIFETIME,SECOND_SUCCESSOR,RESET_MAXIMUM -> SessionLifetimeContract.uniqueSuccessor(f);
            case DOUBLE_WINNER -> CoordinatorConcurrencyContract.sameDigest(f);
            case AUTONOMOUS_EVIDENCE -> CoordinatorPublicationContract.mandatoryFailure(f,Boundary.BEFORE_COMMIT);
            case PARTIAL_ROLLBACK -> CoordinatorPublicationContract.destination(f,CommitMode.ROLLBACK);
            case UNKNOWN_AS_ROLLBACK -> CoordinatorPublicationContract.destination(f,CommitMode.UNKNOWN_DURABLE);
            case POST_ACK_UNKNOWN -> CoordinatorPublicationContract.postAckFailure(f,false,false);
            default -> throw new IllegalArgumentException("No mutant scenario");
        }
    }
    @ParameterizedTest @EnumSource(value=Defect.class,mode=EnumSource.Mode.EXCLUDE,names="NONE")
    void p08c28ReachedMutantsFailSpecificInvariant(Defect defect) throws Exception {
        try(var correct=legacy()){scenario(correct,defect);assertEquals(0,correct.counts().defectHits());}
        String tag=switch(defect){case CLOSE_NO_OP,CLOSE_WRAPPER_ONLY->"[P01]";case RESURRECT_ROLLBACK->"[P04]";case EARLY_PUBLICATION,EARLY_REFRESH->"[C20]";case EVIDENCE_NO_OP->"[L01]";case REPLAY_NO_DEDUP,REPEAT_REPLAY->"[C11]";case ADVANCE_NO_EVIDENCE->"[C10]";case EXTEND_LIFETIME,SECOND_SUCCESSOR,RESET_MAXIMUM->"[L02]";case DOUBLE_WINNER->"[C08]";case AUTONOMOUS_EVIDENCE->"[C15]";case PARTIAL_ROLLBACK->"[C16]";case UNKNOWN_AS_ROLLBACK->"[C17]";case POST_ACK_UNKNOWN->"[C19]";default->throw new IllegalArgumentException();};
        try(var broken=legacy()){
            broken.defect(defect);var error=assertThrows(AssertionError.class,()->scenario(broken,defect));
            assertTrue(broken.counts().defectHits()>0,"[C28] mutant not reached: "+defect);
            assertTrue(error.getMessage().contains(tag),"[C28] wrong oracle for "+defect+": "+error.getMessage());
            System.out.println("MUTANT_REACHED_DETECTED "+defect+" "+tag);
        }
    }

    @ParameterizedTest @ValueSource(booleans={false,true})
    void c07ReplayAfterClosureOldRevisionAndAdmission(boolean admitted){try(var f=fresh()){CoordinatorReplayContract.afterInvalidation(f.state,admitted);}}
    @Test void c11DifferentConsumedDigestIsAnotherIncident(){try(var f=fresh()){CoordinatorReplayContract.distinctIncident(f.state);}}
    @ParameterizedTest @ValueSource(booleans={false,true})
    void c22ReplayAndRotationInBothControlledOrders(boolean replayFirst) throws Exception {try(var f=fresh()){CoordinatorConcurrencyContract.replayAndRotation(f.state,replayFirst);}}


    /** Composition mutants wrap a real engine; they do not mutate product bytecode. */
    private void retryAfterNotCurrent(boolean mutant,java.util.concurrent.atomic.AtomicInteger hits) {
        try(var f=fresh()) {
            char[] original=CoordinatorReplayContract.login(f.state);var calls=new java.util.concurrent.atomic.AtomicInteger();
            var delegate=f.state.bounded();
            var bounded=new com.davidrr.security.auth.transaction.extension.BoundedRefreshSessionStore(){
                public SessionId createBounded(AuthTransaction tx,AccountIssueLease lease,NewRefreshSession input,Instant maximum){return delegate.createBounded(tx,lease,input,maximum);}
                public Optional<com.davidrr.security.auth.transaction.extension.SessionLifetimeView> inspectLifetime(AuthTransaction tx,AccountIssueLease lease,RefreshDigest digest){return delegate.inspectLifetime(tx,lease,digest);}
                public ConsumeResult consumeAndCreateBounded(AuthTransaction tx,AccountIssueLease lease,RotationCommand command){calls.incrementAndGet();return ConsumeResult.NOT_CURRENT;}
            };
            var engine=new DefaultTransactionalAuthentication<String>(f.state.policy(),f.state.verifier(),f.state.units(),f.state.accounts(),f.state.binding(),f.state.store(),bounded,f.state.revisions(),f.issuer,f.state.secrets(),f.state.evidence(),f.state.observer(),f.state.clock(),f.state.nanos());
            f.state.refreshDriver(input->{var result=engine.refresh(input);if(mutant){hits.incrementAndGet();result=engine.refresh(input);}return result;});
            try {
                var before=f.state.observe();var result=f.state.refresh(original);
                assertEquals(AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT,result.status());assertEquals(AuthenticationOutcome.Reason.INTEGRITY_FAILURE,result.reason());assertTrue(result.credentials().isEmpty());assertEquals(before,f.state.observe());
                assertEquals(1,calls.get(),"[C21-MUTANT] second consume after NOT_CURRENT");
            }finally{Arrays.fill(original,'\0');}
        }
    }
    @Test void c21c28SecondConsumeCompositionMutant() {
        var hits=new java.util.concurrent.atomic.AtomicInteger();retryAfterNotCurrent(false,hits);assertEquals(0,hits.get());
        var failure=assertThrows(AssertionError.class,()->retryAfterNotCurrent(true,hits));assertEquals(1,hits.get());assertTrue(failure.getMessage().contains("[C21-MUTANT]"));
        System.out.println("MUTANT_REACHED_DETECTED SECOND_CONSUME_COMPOSITION [C21-MUTANT]");
    }
    private void restartedBudget(boolean mutant,java.util.concurrent.atomic.AtomicInteger hits) {
        try(var f=fresh()) {
            var first=new java.util.concurrent.atomic.AtomicBoolean(true);
            f.state.hook(p->{if(p==Boundary.AFTER_BIND && first.compareAndSet(true,false))f.state.exhaust();});
            var engine=new DefaultTransactionalAuthentication<String>(f.state.policy(),f.state.verifier(),f.state.units(),f.state.accounts(),f.state.binding(),f.state.store(),f.state.bounded(),f.state.revisions(),f.issuer,f.state.secrets(),f.state.evidence(),f.state.observer(),f.state.clock(),f.state.nanos());
            f.state.driver(input->{var result=engine.login(input);if(mutant){hits.incrementAndGet();result=engine.login(input);}return result;});
            var outcome=f.login();
            try {
                assertEquals(AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT,outcome.status(),"[C19-MUTANT] restarted outer-operation budget");
                assertEquals(AuthenticationOutcome.Reason.BUDGET_EXHAUSTED,outcome.reason());assertTrue(f.state.observe().tokens().isEmpty());
            }finally{outcome.credentials().ifPresent(AuthorizedCredentials::close);}
        }
    }
    @Test void c19c28RestartedBudgetCompositionMutant() {
        var hits=new java.util.concurrent.atomic.AtomicInteger();restartedBudget(false,hits);assertEquals(0,hits.get());
        var failure=assertThrows(AssertionError.class,()->restartedBudget(true,hits));assertEquals(1,hits.get());assertTrue(failure.getMessage().contains("[C19-MUTANT]"));
        System.out.println("MUTANT_REACHED_DETECTED RESET_BUDGET_COMPOSITION [C19-MUTANT]");
    }


    @ParameterizedTest @EnumSource(value=Boundary.class,names={"IDENTITY","POOL","ACQUIRE"})
    void p02EachFailureBeforeBinding(Boundary boundary){try(var f=fresh()){failureBeforeBinding(f.state,boundary);}}
    @Test void p02AmbientRejectionClosesAttemptWithoutCallback(){try(var f=fresh()){ambientCancellation(f.state);}}


    @Test void c09IndependentAccountContractsRunConcurrently() throws Exception {
        var c=configuration("independent-tck-B");var other=new ReferenceCoordinatorFixture.Configuration(c.context(),"other-namespace","other-subject","generation-v1",Optional.empty(),c.timeout(),c.refreshTtl(),c.maximum(),c.replayWindow(),c.margin(),c.accessTtl(),c.issuer(),c.audience());
        try(var a=fresh();var b=new AccessV2Fixture<>(other,7,8,syntheticKey(97))){CoordinatorConcurrencyContract.independentAccounts(a.state,b.state);}
    }

}
