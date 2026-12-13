package com.davidrr.security.contract.lifecycle;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.coordination.*;
import com.davidrr.security.auth.lifecycle.*;
import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.auth.transaction.extension.*;
import com.davidrr.security.jwt.authoritative.*;
import com.davidrr.security.jwt.issuance.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.*;
import javax.crypto.spec.SecretKeySpec;

/** One immutable copy-on-commit aggregate for receipts AND auth resources. The global synthetic
 * lock is stronger than account ordering. No database, physical recovery or multinode claim.
 * Login/refresh/logout and cryptographic issuer/verifier/gate are production implementations.
 */
public final class ReferenceLogoutCoordinatorFixture implements LogoutCoordinatorFixture {
    public static final String CONTEXT="logout-fixture";
    public static final SecurityIdentity ALICE=new SecurityIdentity("fixture","alice");
    public static final SecurityIdentity BOB=new SecurityIdentity("fixture","bob");
    public static final Instant START=Instant.parse("2030-01-01T00:00:00Z");
    private volatile State durable=new State(Map.of(ALICE,new Account(new SecurityRevision("counter-v1","1"),true),
            BOB,new Account(new SecurityRevision("counter-v1","2"),true)),Map.of(),Map.of(),Map.of(),Map.of(),List.of(),Map.of());
    private final ReentrantLock lock=new ReentrantLock(true);
    private final ThreadLocal<Tx> current=new ThreadLocal<>();
    private final Set<Authority> authorities=ConcurrentHashMap.newKeySet();
    private final Set<Proof> proofs=ConcurrentHashMap.newKeySet();
    public final AtomicInteger advances=new AtomicInteger();
    private final AtomicLong sequence=new AtomicLong(100),ticks=new AtomicLong();
    private final AtomicInteger callbacks=new AtomicInteger(),commits=new AtomicInteger(),unitCalls=new AtomicInteger(),
            hints=new AtomicInteger(),observations=new AtomicInteger(),closeCalls=new AtomicInteger(),hits=new AtomicInteger();
    private final ThreadLocal<Boolean> ack=ThreadLocal.withInitial(()->false),postAckFailure=ThreadLocal.withInitial(()->false);
    private final ThreadLocal<Plan> nextPlan=new ThreadLocal<>(),activePlan=new ThreadLocal<>();
    public volatile Instant wall=START;
    public volatile boolean observerFails,ordered=true,closeFails;
    public volatile Defect defect=Defect.NONE;
    public volatile Consumer<Point> hook=p->{};
    public volatile Mode mode=Mode.ACK;
    public volatile Point failure;
    public record Plan(Mode mode,Point failure,Consumer<Point> hook) {}
    public void next(Mode mode,Point failure,Consumer<Point> hook){nextPlan.set(new Plan(mode,failure,hook));}
    public void failAt(Point point){failure=point;}
    public void point(Point p) {
        Plan plan=activePlan.get();
        (plan==null?hook:plan.hook()).accept(p);
        if(p==(plan==null?failure:plan.failure()))throw new AuthTransitionException(AuthTransitionFailure.DEPENDENCY_UNAVAILABLE);
    }
    private final class Working {
        final Map<SecurityIdentity,Account> accounts;
        final Map<RefreshDigest,RefreshTokenView> tokens;
        final Map<SessionId,SessionLifetimeView> lifetimes;
        final Map<SessionId,Closure> closures;
        final Map<OperationId,SessionLifecycleReceipt> receipts;
        final List<String> evidence;
        final Map<RefreshDigest,List<RefreshDigest>> successors=new HashMap<>();
        boolean appended;
        Working(State s) {
            accounts=new HashMap<>(s.accounts());tokens=new HashMap<>(s.tokens());lifetimes=new HashMap<>(s.lifetimes());
            closures=new HashMap<>(s.closures());receipts=new HashMap<>(s.receipts());evidence=new ArrayList<>(s.evidence());
            s.successors().forEach((k,v)->successors.put(k,new ArrayList<>(v)));
        }
        State snapshot(){return new State(accounts,tokens,lifetimes,closures,receipts,evidence,successors);}
    }
    private final class Tx implements AuthTransaction {
        final AuthOperationBudget budget;final Thread thread=Thread.currentThread();
        boolean active=true,locked,exclusive;Working data;
        final Set<Lease> leases=Collections.newSetFromMap(new IdentityHashMap<>());
        Tx(AuthOperationBudget budget){this.budget=budget;}
        public String securityContextId(){return CONTEXT;}
        public AuthOperationBudget budget(){return budget;}
    }
    private final class Lease implements AccountIssueLease {
        final Tx tx;final SecurityIdentity owner;boolean fence=true;
        Lease(Tx tx,SecurityIdentity owner){this.tx=tx;this.owner=owner;}
    }
    public final class Authority implements SessionLifecycleAuthority {
        public final SecurityIdentity owner;final Thread thread=Thread.currentThread();
        public String context=CONTEXT;public Set<SessionAuthorization.Capability> capabilities;
        public Optional<SessionId> session;
        public Instant from=START.minusSeconds(1),until=START.plusSeconds(600);
        public boolean retired,cancelled;private Tx bound;
        Authority(SecurityIdentity owner,Set<SessionAuthorization.Capability> capabilities,Optional<SessionId> session) {
            this.owner=owner;this.capabilities=Set.copyOf(capabilities);this.session=session;
        }
        public void close(){closeCalls.incrementAndGet();retired=true;point(Point.RETIRED);if(closeFails)throw new IllegalStateException("synthetic-close");}
        @Override public String toString(){return "Authority[REDACTED]";}
    }
    private final class Proof implements CredentialIssueProof {
        final SecurityIdentity owner;final SecurityRevision revision;final Thread thread=Thread.currentThread();
        Tx bound;boolean retired;
        Proof(SecurityIdentity owner,SecurityRevision revision){this.owner=owner;this.revision=revision;}
    }
    private static AuthTransitionException invalid(){return new AuthTransitionException(AuthTransitionFailure.INVALID_CAPABILITY);}
    private static AuthTransitionException integrity(){return new AuthTransitionException(AuthTransitionFailure.INTEGRITY_FAILURE);}
    private Tx tx(AuthTransaction value) {
        if(!(value instanceof ReferenceLogoutCoordinatorFixture.Tx t)||current.get()!=t||!t.active||t.thread!=Thread.currentThread())throw invalid();
        t.budget.requireRemaining();return t;
    }
    private Lease lease(AuthTransaction value,AccountIssueLease handle) {
        Tx t=tx(value);
        if(!(handle instanceof ReferenceLogoutCoordinatorFixture.Lease l)||l.tx!=t||!t.leases.contains(l)||!l.fence)throw invalid();
        return l;
    }
    private Authority origin(SessionLifecycleAuthority value) {
        if(!(value instanceof ReferenceLogoutCoordinatorFixture.Authority a)||!authorities.contains(a)
                ||a.retired||a.thread!=Thread.currentThread()||!CONTEXT.equals(a.context)
                ||(a.bound!=null&&(a.bound!=current.get()||!a.bound.active)))throw invalid();
        if(a.cancelled)throw new SessionLifecycleRejectedException(SessionLifecycleRejectedException.Reason.AUTHORITY_REJECTED);
        return a;
    }
    public Authority issue(SecurityIdentity owner,Optional<SessionId> session) {
        return issue(owner,EnumSet.allOf(SessionAuthorization.Capability.class),session);
    }
    public Authority issue(SecurityIdentity owner,Set<SessionAuthorization.Capability> caps,Optional<SessionId> session) {
        var a=new Authority(owner,caps,session);authorities.add(a);return a;
    }
    public void prebind(Authority a){units.committed(budget(),t->{a.bound=tx(t);return null;});}
    public final SessionLifecyclePolicy policy=new SessionLifecyclePolicy(CONTEXT,Duration.ofSeconds(10),50);
    public final Clock clock=new Clock() {
        public ZoneId getZone(){return ZoneOffset.UTC;}
        public Clock withZone(ZoneId zone){return this;}
        public Instant instant(){if(postAckFailure.get())throw new IllegalStateException("synthetic-post-ack");return wall;}
    };
    public LongSupplier nanos= ticks::get;
    public void elapse(Duration d){ticks.addAndGet(d.toNanos());wall=wall.plus(d);}
    public void exhaust(){ticks.addAndGet(Duration.ofSeconds(11).toNanos());}
    public AuthOperationBudget budget(){return new AuthOperationBudget(){
        public Duration remaining(){return Duration.ofSeconds(10);}
        public void requireRemaining(){}
    };}
    public final AuthUnitOfWork units=new AuthUnitOfWork() {
        public <T>T committed(AuthOperationBudget budget,Function<AuthTransaction,T> callback) {
            unitCalls.incrementAndGet();
            if(current.get()!=null)throw new AuthTransitionException(AuthTransitionFailure.INCOMPATIBLE_TRANSACTION);
            Tx t=new Tx(budget);current.set(t);boolean persisted=false;
            try {
                callbacks.incrementAndGet();T result=callback.apply(t);budget.requireRemaining();
                point(Point.BEFORE_COMMIT);
                Plan plan=activePlan.get();Mode m=plan==null?mode:plan.mode();
                if(m==Mode.ROLLBACK)throw new AuthTransitionException(AuthTransitionFailure.ROLLBACK_CONFIRMED);
                if(m==Mode.UNKNOWN_NOT_DURABLE)throw new AuthTransitionException(AuthTransitionFailure.COMMIT_UNKNOWN);
                if(t.data!=null)durable=t.data.snapshot();
                persisted=true;commits.incrementAndGet();point(Point.DURABLE);budget.requireRemaining();
                if(m==Mode.UNKNOWN_DURABLE)throw new AuthTransitionException(AuthTransitionFailure.COMMIT_UNKNOWN);
                ack.set(true);
                try{point(Point.ACK);}catch(RuntimeException local){postAckFailure.set(true);}
                return result;
            }catch(RuntimeException e) {
                if(persisted)throw new AuthTransitionException(AuthTransitionFailure.COMMIT_UNKNOWN);
                throw e;
            }finally{
                t.active=false;
                proofs.forEach(p->{if(p.bound==t)p.retired=true;});
                current.remove();if(t.locked)lock.unlock();
            }
        }
    };
    public final AccountIssueStatePort accounts=new AccountIssueStatePort() {
        public AccountIssueLease acquire(AuthTransaction value,SecurityIdentity owner) {
            Tx t=tx(value);point(Point.ACQUIRE);
            if(!t.locked) {
                try{if(!lock.tryLock(t.budget.remaining().toNanos(),TimeUnit.NANOSECONDS))
                    throw new AuthTransitionException(AuthTransitionFailure.BUDGET_EXHAUSTED);}
                catch(InterruptedException e){Thread.currentThread().interrupt();throw new CancellationException();}
                t.locked=true;t.data=new Working(durable);
            }
            if(!t.data.accounts.containsKey(owner))throw new AuthStateRejectedException();
            var l=new Lease(t,owner);t.leases.add(l);return l;
        }
        public void requireActive(AuthTransaction value,AccountIssueLease handle){lease(value,handle);}
        public AccountSecuritySnapshot requireCurrent(AuthTransaction value,AccountIssueLease handle) {
            Lease l=lease(value,handle);Account a=l.tx.data.accounts.get(l.owner);
            if(!a.admitted())throw new AuthStateRejectedException();
            return new AccountSecuritySnapshot(l.owner,AdmissionState.ADMITTED,a.revision(),"synthetic",Set.of("test"));
        }
    };
    public SessionLifecycleAuthorityBinding authorityBinding=new SessionLifecycleAuthorityBinding() {
        public SecurityIdentity ownerHint(SessionLifecycleAuthority value,AuthOperationBudget budget) {
            hints.incrementAndGet();Authority a=origin(value);budget.requireRemaining();point(Point.HINT);return a.owner;
        }
        public SessionAuthorization requireCurrent(AuthTransaction value,AccountIssueLease handle,SessionLifecycleAuthority candidate) {
            Authority a=origin(candidate);Lease l=lease(value,handle);
            if(!a.owner.equals(l.owner))throw invalid();a.bound=l.tx;
            if(a.session.isPresent()) {
                var lifetime=l.tx.data.lifetimes.get(a.session.get());
                if(lifetime==null||!lifetime.owner().identity().equals(a.owner))throw invalid();
            }
            point(Point.AUTHORIZED);
            return new SessionAuthorization(a.context,a.owner,a.owner,a.capabilities,a.session,a.from,a.until);
        }
    };
    public SessionLifecycleOrder order=(value,handle,command)->{
        Lease l=lease(value,handle);point(Point.ORDER);
        if(!l.owner.equals(command.owner())||!CONTEXT.equals(command.securityContextId()))throw invalid();
        l.tx.exclusive=ordered;return ordered; // only synthetic global-lock model, not physical proof
    };
    public SessionLifecycleJournal journal=new SessionLifecycleJournal() {
        private Lease check(AuthTransaction value,AccountIssueLease handle,SessionLifecycleCommand command) {
            Lease l=lease(value,handle);
            if(!l.tx.exclusive||!l.owner.equals(command.owner())||!CONTEXT.equals(command.securityContextId()))throw invalid();
            return l;
        }
        public Optional<SessionLifecycleReceipt> find(AuthTransaction value,AccountIssueLease handle,SessionLifecycleCommand command) {
            Lease l=check(value,handle,command);point(Point.FIND);
            var r=l.tx.data.receipts.get(command.operationId());
            if(defect==Defect.REPEAT_GLOBAL&&r!=null&&!l.tx.data.appended){hits.incrementAndGet();return Optional.empty();}
            if(r!=null)r.requireMatches(command);return Optional.ofNullable(r);
        }
        public void append(AuthTransaction value,AccountIssueLease handle,SessionLifecycleReceipt receipt) {
            Lease l=check(value,handle,receipt.command());point(Point.BEFORE_APPEND);
            if(defect==Defect.AUTONOMOUS_JOURNAL) {
                hits.incrementAndGet();Working side=new Working(durable);
                side.receipts.put(receipt.command().operationId(),receipt);side.evidence.add("LIFECYCLE");durable=side.snapshot();
            }
            if(l.tx.data.receipts.containsKey(receipt.command().operationId())&&defect!=Defect.REPEAT_GLOBAL)throw integrity();
            l.tx.data.receipts.put(receipt.command().operationId(),receipt);l.tx.data.evidence.add("LIFECYCLE");
            l.tx.data.appended=true;point(Point.AFTER_APPEND);
        }
    };
    public final AccountRevisionWriter revisions=(value,handle,cause)->{
        Lease l=lease(value,handle);point(Point.BEFORE_REVISION);Account old=l.tx.data.accounts.get(l.owner);
        if(defect==Defect.OMIT_GLOBAL_REVISION){hits.incrementAndGet();return old.revision();}
        SecurityRevision next=new SecurityRevision("counter-v1",Long.toString(sequence.incrementAndGet()));
        advances.incrementAndGet();l.tx.data.accounts.put(l.owner,new Account(next,old.admitted()));point(Point.AFTER_REVISION);return next;
    };
    private void closeLineage(Lease l,Optional<SessionId> target,SessionCloseReason reason,Instant now) {
        point(Point.BEFORE_CLOSE);
        List<Map.Entry<RefreshDigest,RefreshTokenView>> entries=new ArrayList<>(l.tx.data.tokens.entrySet());
        entries.sort(Comparator.comparing(e->e.getKey().value()));
        boolean one=false;
        for(var e:entries) {
            var old=e.getValue();
            if((!old.owner().identity().equals(l.owner)&&defect!=Defect.IDOR)
                    ||(target.isPresent()&&!old.owner().sessionId().equals(target.get())))continue;
            if(defect==Defect.IDOR&&!old.owner().identity().equals(l.owner))hits.incrementAndGet();
            if(defect==Defect.CURRENT_ONLY&&(old.state()!=RefreshTokenState.ACTIVE||one)){hits.incrementAndGet();continue;}
            one=true;
            boolean marker=old.replayRecorded();
            if(defect==Defect.CLEAR_MARKER&&marker&&(reason==SessionCloseReason.LOGOUT||reason==SessionCloseReason.LOGOUT_ALL)){hits.incrementAndGet();marker=false;}
            boolean active=old.state()==RefreshTokenState.ACTIVE;
            l.tx.data.tokens.put(e.getKey(),new RefreshTokenView(old.owner(),old.revision(),
                    active?RefreshTokenState.REVOKED:old.state(),old.expiresAt(),old.rotatedAt(),
                    active?Optional.of(reason):old.closeReason(),true,marker));
            l.tx.data.closures.putIfAbsent(old.owner().sessionId(),new Closure(reason,now));
        }
        point(Point.AFTER_CLOSE);
    }
    public final AtomicRefreshSessionStore store=new AtomicRefreshSessionStore() {
        public Optional<RefreshOwner> locateOwner(RefreshDigest digest,AuthOperationBudget budget) {
            budget.requireRemaining();var v=durable.tokens().get(digest);return v==null?Optional.empty():Optional.of(v.owner());
        }
        public Optional<RefreshTokenView> inspect(AuthTransaction value,AccountIssueLease handle,RefreshDigest digest) {
            Lease l=lease(value,handle);var v=l.tx.data.tokens.get(digest);
            return v==null||!v.owner().identity().equals(l.owner)?Optional.empty():Optional.of(v);
        }
        public SessionId create(AuthTransaction tx,AccountIssueLease lease,NewRefreshSession input){throw integrity();}
        public ConsumeResult consumeAndCreate(AuthTransaction tx,AccountIssueLease lease,RotationCommand command){throw integrity();}
        public boolean recordReplayOnce(AuthTransaction value,AccountIssueLease handle,RefreshDigest digest,Instant now) {
            Lease l=lease(value,handle);var v=l.tx.data.tokens.get(digest);
            if(v==null||!v.owner().identity().equals(l.owner)||v.state()!=RefreshTokenState.ROTATED)throw integrity();
            if(v.replayRecorded())return false;
            l.tx.data.tokens.put(digest,new RefreshTokenView(v.owner(),v.revision(),v.state(),v.expiresAt(),v.rotatedAt(),v.closeReason(),v.sessionClosed(),true));return true;
        }
        public void revokeAll(AuthTransaction value,AccountIssueLease handle,SessionCloseReason reason,Instant now) {
            closeLineage(lease(value,handle),Optional.empty(),reason,now);
        }
        public boolean revokeOwnedSession(AuthTransaction value,AccountIssueLease handle,SessionId target,SessionCloseReason reason,Instant now) {
            Lease l=lease(value,handle);
            var life=l.tx.data.lifetimes.get(target);
            boolean owned=life!=null&&life.owner().identity().equals(l.owner);
            if(owned||defect==Defect.IDOR)closeLineage(l,Optional.of(target),reason,now);
            if(defect==Defect.ADVANCE_LOCAL){hits.incrementAndGet();revisions.advance(value,handle,AccountInvalidationCause.LOGOUT_ALL);}
            return owned;
        }
    };
    public final BoundedRefreshSessionStore bounded=new BoundedRefreshSessionStore() {
        public SessionId createBounded(AuthTransaction value,AccountIssueLease handle,NewRefreshSession input,Instant maximum) {
            Lease l=lease(value,handle);var snapshot=accounts.requireCurrent(value,handle);
            if(input.expiresAt().isAfter(maximum)||l.tx.data.tokens.containsKey(input.digest()))throw integrity();
            var id=new SessionId("session-"+sequence.incrementAndGet());var owner=new RefreshOwner(l.owner,id);
            l.tx.data.lifetimes.put(id,new SessionLifetimeView(owner,input.createdAt(),maximum));
            l.tx.data.tokens.put(input.digest(),new RefreshTokenView(owner,snapshot.revision(),RefreshTokenState.ACTIVE,input.expiresAt(),Optional.empty(),Optional.empty(),false,false));return id;
        }
        public Optional<SessionLifetimeView> inspectLifetime(AuthTransaction value,AccountIssueLease handle,RefreshDigest digest) {
            Lease l=lease(value,handle);var v=l.tx.data.tokens.get(digest);
            return v==null||!v.owner().identity().equals(l.owner)?Optional.empty():Optional.of(l.tx.data.lifetimes.get(v.owner().sessionId()));
        }
        public ConsumeResult consumeAndCreateBounded(AuthTransaction value,AccountIssueLease handle,RotationCommand cmd) {
            Lease l=lease(value,handle);var v=l.tx.data.tokens.get(cmd.current());var a=l.tx.data.accounts.get(l.owner);
            if(v==null||!v.owner().identity().equals(l.owner)||v.state()!=RefreshTokenState.ACTIVE
                    ||v.sessionClosed()||!a.admitted()||!v.revision().equals(a.revision())||!cmd.now().isBefore(v.expiresAt()))return ConsumeResult.NOT_CURRENT;
            var life=l.tx.data.lifetimes.get(v.owner().sessionId());
            if(!cmd.now().isBefore(life.absoluteExpiresAt()))return ConsumeResult.NOT_CURRENT;
            if(cmd.successorExpiresAt().isAfter(life.absoluteExpiresAt())||l.tx.data.tokens.containsKey(cmd.successor()))throw integrity();
            l.tx.data.tokens.put(cmd.current(),new RefreshTokenView(v.owner(),v.revision(),RefreshTokenState.ROTATED,v.expiresAt(),Optional.of(cmd.now()),Optional.empty(),false,false));
            l.tx.data.tokens.put(cmd.successor(),new RefreshTokenView(v.owner(),v.revision(),RefreshTokenState.ACTIVE,cmd.successorExpiresAt(),Optional.empty(),Optional.empty(),false,false));
            l.tx.data.successors.computeIfAbsent(cmd.current(),k->new ArrayList<>()).add(cmd.successor());return ConsumeResult.ROTATED;
        }
    };
    public final CredentialIssueBinding credentialBinding=new CredentialIssueBinding() {
        private Proof origin(CredentialIssueProof value) {
            if(!(value instanceof ReferenceLogoutCoordinatorFixture.Proof p)||!proofs.contains(p)||p.retired||p.thread!=Thread.currentThread())throw invalid();return p;
        }
        public SecurityIdentity identity(CredentialIssueProof value){return origin(value).owner;}
        public void requireCurrent(AuthTransaction value,AccountIssueLease handle,CredentialIssueProof candidate) {
            Proof p=origin(candidate);Lease l=lease(value,handle);
            if(!l.owner.equals(p.owner)||(p.bound!=null&&p.bound!=l.tx))throw invalid();
            p.bound=l.tx;var a=l.tx.data.accounts.get(l.owner);
            if(!a.admitted()||!a.revision().equals(p.revision))throw new AuthStateRejectedException();
        }
    };
    private final SecretKeySpec key=new SecretKeySpec(new byte[48],"HmacSHA256"); // synthetic test-only key
    private final JwtVerificationPolicy v1=new JwtVerificationPolicy(CONTEXT,"fixture-issuer",Set.of("fixture-aud"),Set.of("HS256"),Duration.ZERO,Duration.ofDays(1),new JwtReadLimits(8192,1024,4096,8,256,64,1024,20));
    public AccessTokenIssuer issuer;
    public final RefreshSecrets secrets=new SecureRandomRefreshSecrets(CONTEXT,new java.security.SecureRandom());
    public final SessionLifecycleObserver observer=(status,elapsed)->{observations.incrementAndGet();if(observerFails)throw new IllegalStateException("synthetic-observer");};
    public TransactionalSessionLifecycle coordinator;
    public ReferenceLogoutCoordinatorFixture(){useV1();coordinator=newCoordinator();}
    public DefaultTransactionalSessionLifecycle newCoordinator() {
        return new DefaultTransactionalSessionLifecycle(policy,authorityBinding,units,accounts,store,revisions,journal,order,observer,clock,nanos);
    }
    public void useV1() {
        issuer=new StrictAccessTokenIssuer(new AccessTokenIssuePolicy(v1,"fixture-aud",Set.of("fixture"),Set.of("counter-v1"),Duration.ofSeconds(30)),
                accounts,credentialBinding,store,b->new SigningMaterial(CONTEXT,Optional.empty(),key),clock,new java.security.SecureRandom());
    }
    public void useV2() {
        var p=new AccessV2VerificationPolicy(CONTEXT,"fixture-issuer",Set.of("fixture-aud"),Set.of("HS256"),Duration.ZERO,Duration.ofDays(1),v1.readLimits());
        issuer=new StrictAccessV2TokenIssuer(new AccessV2TokenIssuePolicy(p,"fixture-aud",Set.of("fixture"),Set.of("counter-v1"),Duration.ofSeconds(30)),
                accounts,credentialBinding,store,b->new SigningMaterial(CONTEXT,Optional.empty(),key),clock,new java.security.SecureRandom());
    }
    public VerifiedAccessIdentity verifyAccess(String token,boolean v2) {
        var gate=new AccountSecurityGate((id,timeout)->Optional.ofNullable(durable.accounts().get(id)).map(a->new AccountSecuritySnapshot(id,
                a.admitted()?AdmissionState.ADMITTED:AdmissionState.NOT_ADMITTED,a.revision(),"synthetic",Set.of("test"))),
                new AccountSecurityPolicy(CONTEXT,Set.of("fixture"),Duration.ofSeconds(1)));
        if(!v2)return new AuthoritativeAccessTokenVerifier(new JwtCryptographicVerifier(v1,(kid,alg)->key,clock),
                new StrictIdentityClaimsCodec(CONTEXT,Set.of("counter-v1")),gate,clock).verify(token);
        var p=new AccessV2VerificationPolicy(CONTEXT,"fixture-issuer",Set.of("fixture-aud"),Set.of("HS256"),Duration.ZERO,Duration.ofDays(1),v1.readLimits());
        return new AuthoritativeAccessV2TokenVerifier(new AccessV2CryptographicVerifier(p,(kid,alg)->key,clock),
                new StrictAccessV2IdentityClaimsCodec(CONTEXT,Set.of("counter-v1")),gate,clock).verify(token);
    }
    private DefaultTransactionalAuthentication<SecurityIdentity> authentication() {
        LoginCredentialVerifier<SecurityIdentity> verifier=(owner,budget)->{
            budget.requireRemaining();Account a=durable.accounts().get(owner);if(a==null||!a.admitted())throw new AuthStateRejectedException();
            var p=new Proof(owner,a.revision());proofs.add(p);
            return new LoginCredentialVerifier.Attempt(){public CredentialIssueProof proof(){return p;}public void close(){p.retired=true;}};
        };
        return new DefaultTransactionalAuthentication<>(new AuthenticationPolicy(CONTEXT,Duration.ofSeconds(10),Duration.ofSeconds(60),
                Duration.ofSeconds(120),Duration.ofSeconds(20),Duration.ZERO,AuthenticationPolicy.ReplayPolicy.ACCOUNT),verifier,units,accounts,
                credentialBinding,store,bounded,revisions,issuer,secrets,(tx,lease,event)->{
                    Lease l=lease(tx,lease);l.tx.data.evidence.add(event.name());
                },(status,elapsed)->{},clock,nanos);
    }
    private void begin(){ack.set(false);postAckFailure.set(false);Plan plan=nextPlan.get();nextPlan.remove();activePlan.set(plan==null?new Plan(mode,failure,hook):plan);}
    private void end(){activePlan.remove();}
    public AuthenticationOutcome login(SecurityIdentity owner){begin();try{return authentication().login(owner);}finally{end();}}
    public AuthenticationOutcome refresh(char[] token){begin();try{return authentication().refresh(token);}finally{end();}}
    @Override public SessionLifecycleOutcome logout(SessionLifecycleAuthority authority,SessionLifecycleCommand command) {
        begin();try{return coordinator.execute(authority,command);}finally{end();}
    }
    public boolean acknowledged(){return ack.get();}
    public SessionLifecycleCommand command(SecurityIdentity owner,SessionLifecycleCommand.Operation op,Optional<SessionId> target) {
        return new SessionLifecycleCommand(OperationId.random(),CONTEXT,owner,op,target);
    }
    public SessionLifecycleCommand all(){return command(ALICE,SessionLifecycleCommand.Operation.ALL_SESSIONS,Optional.empty());}
    public RefreshDigest digest(char[] token){return secrets.digest(token,budget());}
    public SessionId session(char[] token){return durable.tokens().get(digest(token)).owner().sessionId();}
    @Override public State observe(){return durable;}
    @Override public Counts counts(){return new Counts(callbacks.get(),commits.get(),unitCalls.get(),hints.get(),observations.get(),closeCalls.get(),hits.get());}
    public void disable(SecurityIdentity owner) {
        units.committed(budget(),tx->{Lease l=(Lease)accounts.acquire(tx,owner);var a=l.tx.data.accounts.get(owner);l.tx.data.accounts.put(owner,new Account(a.revision(),false));return null;});
    }
    @Override public void close(){authorities.forEach(a->{a.retired=true;});proofs.forEach(p->p.retired=true);}
}
