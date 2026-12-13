package com.davidrr.security.contract.lifecycle;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.lifecycle.*;
import com.davidrr.security.auth.transaction.*;
import java.time.*;
import java.util.*;
import java.util.function.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import javax.crypto.spec.SecretKeySpec;
import static com.davidrr.security.contract.lifecycle.ReferenceLogoutCoordinatorFixture.*;

/** Source TCK fixture: real login/refresh/logout/catalog sharing the existing synthetic account
 * lock. Projection cleanup only removes catalog metadata, never credential replay tombstones.
 * No SQL/index/distributed isolation certification. Override rows are synthetic ordering cases.
 */
public final class ReferenceCatalogFixture implements SessionCatalogFixture {
    public final ReferenceLogoutCoordinatorFixture real=new ReferenceLogoutCoordinatorFixture();
    private final Map<AccountIssueLease,SecurityIdentity> owners=Collections.synchronizedMap(new IdentityHashMap<>());
    private final Map<SessionId,SessionCatalogRecord> extra=new ConcurrentHashMap<>();
    private final Set<SessionId> cleaned=ConcurrentHashMap.newKeySet();
    public final Map<String,SessionCatalogCursorKeys.Key> keys=new ConcurrentHashMap<>();
    public String currentKey="one";
    public final AtomicInteger reads=new AtomicInteger();
    public Consumer<String> hook=s->{};
    public UnaryOperator<List<SessionCatalogRecord>> transform=rows->rows;
    public SessionCatalogPolicy policy=new SessionCatalogPolicy(real.policy,Duration.ofMinutes(2));
    public SessionLifecycleAuthorityBinding binding=real.authorityBinding;
    public AuthUnitOfWork units=real.units;
    public final AccountIssueStatePort accounts=new AccountIssueStatePort() {
        public AccountIssueLease acquire(AuthTransaction tx,SecurityIdentity owner) {
            hook.accept("ACQUIRE");
            var l=real.accounts.acquire(tx,owner);owners.put(l,owner);return l;
        }
        public void requireActive(AuthTransaction tx,AccountIssueLease lease) {real.accounts.requireActive(tx,lease);}
        public AccountSecuritySnapshot requireCurrent(AuthTransaction tx,AccountIssueLease lease) {return real.accounts.requireCurrent(tx,lease);}
    };
    public final SessionCatalogCursorKeys keySource=new SessionCatalogCursorKeys() {
        public Key current(AuthOperationBudget budget) {budget.requireRemaining();return keys.get(currentKey);}
        public Optional<Key> find(String id,AuthOperationBudget budget) {budget.requireRemaining();return Optional.ofNullable(keys.get(id));}
    };
    public final SessionCatalogStore store=(tx,lease,filter,after,limit,at)-> {
        accounts.requireActive(tx,lease);
        SecurityIdentity owner=owners.get(lease);
        if(owner==null)throw new AuthTransitionException(AuthTransitionFailure.INVALID_CAPABILITY);
        reads.incrementAndGet();hook.accept("READ");
        var state=real.observe();
        var rows=new ArrayList<SessionCatalogRecord>();
        for(var lifetime:state.lifetimes().values()) {
            if(!owner.equals(lifetime.owner().identity()))continue;
            var id=lifetime.owner().sessionId();
            if(cleaned.contains(id))continue;
            var current=state.tokens().values().stream().filter(t->t.owner().sessionId().equals(id)
                    && t.state()!=RefreshTokenState.ROTATED).toList();
            if(current.size()!=1)throw new AuthTransitionException(AuthTransitionFailure.INTEGRITY_FAILURE);
            Instant effective=current.get(0).expiresAt().isBefore(lifetime.absoluteExpiresAt())
                    ?current.get(0).expiresAt():lifetime.absoluteExpiresAt();
            var closed=Optional.ofNullable(state.closures().get(id)).map(c->new SessionCatalogClosure(c.at(),switch(c.reason()) {
                case LOGOUT -> SessionCatalogClosure.Reason.USER_LOGOUT;
                case LOGOUT_ALL -> SessionCatalogClosure.Reason.ACCOUNT_LOGOUT;
                default -> SessionCatalogClosure.Reason.SECURITY;
            }));
            rows.add(new SessionCatalogRecord(CONTEXT,owner,id,lifetime.startedAt(),lifetime.absoluteExpiresAt(),effective,closed));
        }
        extra.values().stream().filter(r->r.owner().equals(owner)&&!cleaned.contains(r.id())).forEach(rows::add);
        var selected=rows.stream().filter(r->filter.states().contains(r.stateAt(at)))
                .filter(r->after.isEmpty()||r.position().compareTo(after.get())>0)
                .sorted(Comparator.comparing(SessionCatalogRecord::position)).limit(limit).toList();
        return transform.apply(selected);
    };
    public ReferenceCatalogFixture(){rotate("one",17);}
    public void rotate(String id,int marker) {
        byte[] bytes=new byte[32];Arrays.fill(bytes,(byte)marker);
        keys.put(id,new SessionCatalogCursorKeys.Key(id,new SecretKeySpec(bytes,"HmacSHA256")));Arrays.fill(bytes,(byte)0);currentKey=id;
    }
    public DefaultTransactionalSessionCatalog engine() {
        return new DefaultTransactionalSessionCatalog(policy,binding,units,accounts,store,keySource,real.clock,real.nanos);
    }
    public SessionCatalogPage page(SecurityIdentity owner,int size,Optional<String> cursor,SessionCatalogFilter filter) {
        return engine().query(real.issue(owner,Optional.empty()),query(owner,size,cursor),filter);
    }
    public SessionCatalogQuery query(SecurityIdentity owner,int size,Optional<String> cursor) {
        return new SessionCatalogQuery(CONTEXT,owner,size,cursor);
    }
    public static SessionCatalogFilter all(){return new SessionCatalogFilter(EnumSet.allOf(SessionCatalogState.class));}
    public void insert(String id,SecurityIdentity owner,Instant started,Instant expires) {
        extra.put(new SessionId(id),new SessionCatalogRecord(CONTEXT,owner,new SessionId(id),started,
                started.plusSeconds(120),expires,Optional.empty()));
    }
    public void cleanup(SessionId id){cleaned.add(id);}
    public void ordered(SecurityIdentity owner,Runnable change) {
        real.units.committed(real.budget(),tx->{real.accounts.acquire(tx,owner);change.run();return null;});
    }
    public char[] login(SecurityIdentity owner){return LogoutCoordinatorContract.login(real,owner);}
    public void logout(SessionId id,boolean global) {
        var command=global?real.all():real.command(ALICE,SessionLifecycleCommand.Operation.OWNED_SESSION,Optional.of(id));
        LogoutCoordinatorContract.confirmed(real,real.logout(real.issue(ALICE,Optional.empty()),command));
    }
    @Override public void close(){real.close();owners.clear();extra.clear();keys.clear();}
}
