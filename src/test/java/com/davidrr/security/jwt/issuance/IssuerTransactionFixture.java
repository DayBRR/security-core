package com.davidrr.security.jwt.issuance;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.contract.transaction.*;
import com.davidrr.security.jwt.authoritative.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.lang.reflect.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.function.Consumer;
import java.util.stream.Collectors;

/** Test-only projection. Raw proofs/leases stay owned and checked by the unchanged 04A fixture.
 * Every outward revision (account, refresh, writer, observer) uses the same injective projection.
 */
final class IssuerTransactionFixture implements AutoCloseable {
    final ReferenceTransactionFixture raw = new ReferenceTransactionFixture();
    final String context, namespace, scheme;
    String subjectAlice=AuthTransactionFixture.ALICE.subjectId();
    final MutableClock clock = new MutableClock();
    final SecureRandom random = new SecureRandom();
    final Map<AuthTransaction,AuthTransaction> transactions = Collections.synchronizedMap(new IdentityHashMap<>());
    final Map<Optional<String>,SecretKeySpec> ring = new HashMap<>();
    final AtomicInteger selections = new AtomicInteger(), effects = new AtomicInteger();
    Optional<String> kid;
    SigningMaterial material;
    AccessSigningKeySource keys;
    AccessTokenIssuePolicy policy;
    AccountIssueStatePort accounts;
    CredentialIssueBinding credentials;
    AtomicRefreshSessionStore store;
    AccountRevisionWriter revisions;
    Runnable selectionHook = () -> {};
    Consumer<String> portHook = stage -> {};
    Function<AccountSecuritySnapshot,AccountSecuritySnapshot> snapshotTransform = s -> s;
    Function<Optional<RefreshTokenView>,Optional<RefreshTokenView>> viewTransform = v -> v;
    IssuerTransactionFixture() { this("fixture-context","fixture","generation-v1",Optional.empty(),37); }
    IssuerTransactionFixture(String context, String namespace, String scheme, Optional<String> kid, long ttl) {
        this.context=context; this.namespace=namespace; this.scheme=scheme; this.kid=kid;
        byte[] bytes = new byte[48]; random.nextBytes(bytes);
        SecretKeySpec key = new SecretKeySpec(bytes,"HmacSHA256"); Arrays.fill(bytes,(byte)0);
        ring.put(kid,key); material = new SigningMaterial(context,kid,key);
        policy = new AccessTokenIssuePolicy(new JwtVerificationPolicy(context,"issuer:"+context,Set.of("aud:"+context),
                Set.of("HS256"),Duration.ZERO,Duration.ofSeconds(ttl),limits()),"aud:"+context,
                Set.of(namespace),Set.of(scheme),Duration.ofSeconds(ttl));
        accounts = port(AccountIssueStatePort.class,raw.accounts());
        credentials = port(CredentialIssueBinding.class,raw.credentials());
        store = port(AtomicRefreshSessionStore.class,raw.store());
        revisions = port(AccountRevisionWriter.class,raw.revisions());
        keys = budget -> { selections.incrementAndGet(); selectionHook.run(); return material; };
    }
    static JwtReadLimits limits() { return new JwtReadLimits(8192,1024,4096,8,256,64,1024,20); }
    SecurityIdentity alice() { return project(AuthTransactionFixture.ALICE); }
    SecurityIdentity bob() { return project(AuthTransactionFixture.BOB); }
    SecurityIdentity project(SecurityIdentity id) { return new SecurityIdentity(namespace,id.equals(AuthTransactionFixture.ALICE)?subjectAlice:id.subjectId()); }
    SecurityRevision project(SecurityRevision r) {
        UUID value=UUID.fromString(r.value());
        if (scheme.equals("counter-v1")) return new SecurityRevision(scheme,Long.toString(value.getLeastSignificantBits()));
        byte[] bytes=ByteBuffer.allocate(32).putLong(value.getMostSignificantBits()).putLong(value.getLeastSignificantBits()).array();
        return new SecurityRevision(scheme,Base64.getUrlEncoder().withoutPadding().encodeToString(bytes));
    }
    Object project(Object result) {
        if (result instanceof SecurityIdentity id) return project(id);
        if (result instanceof SecurityRevision r) return project(r);
        if (result instanceof AccountSecuritySnapshot s) return new AccountSecuritySnapshot(project(s.identity()),s.admission(),project(s.revision()),s.principalName(),s.authorities());
        if (result instanceof RefreshOwner o) return new RefreshOwner(project(o.identity()),o.sessionId());
        if (result instanceof RefreshTokenView v) return new RefreshTokenView((RefreshOwner)project(v.owner()),project(v.revision()),v.state(),v.expiresAt(),v.rotatedAt(),v.closeReason(),v.sessionClosed(),v.replayRecorded());
        if (result instanceof Optional<?> o) return o.map(this::project);
        return result;
    }
    @SuppressWarnings("unchecked")
    <T> T port(Class<T> type, T delegate) {
        return (T)Proxy.newProxyInstance(type.getClassLoader(),new Class<?>[]{type},(proxy,method,args) -> {
            Object[] inputs=args == null ? null : args.clone();
            if (inputs != null) for (int i=0;i<inputs.length;i++) {
                if (inputs[i] instanceof AuthTransaction t) inputs[i]=transactions.getOrDefault(t,t);
                else if (inputs[i] instanceof SecurityIdentity id) inputs[i]=new SecurityIdentity("fixture",id.subjectId().equals(subjectAlice)?AuthTransactionFixture.ALICE.subjectId():id.subjectId());
            }
            if (Set.of("recordReplayOnce","revokeAll","revokeOwnedSession","advance","consumeAndCreate","create").contains(method.getName())) effects.incrementAndGet();
            try {
                portHook.accept("before:"+method.getName());
                Object result=project(method.invoke(delegate,inputs));
                if(method.getName().equals("requireCurrent") && result instanceof AccountSecuritySnapshot s) result=snapshotTransform.apply(s);
                if(method.getName().equals("inspect")) {
                    @SuppressWarnings("unchecked") Optional<RefreshTokenView> view=(Optional<RefreshTokenView>)result;
                    result=viewTransform.apply(view);
                }
                portHook.accept("after:"+method.getName());
                return result;
            }
            catch (InvocationTargetException e) { throw e.getCause(); }
        });
    }
    <T> T committed(AuthOperationBudget budget, Function<AuthTransaction,T> callback) {
        return raw.units().committed(budget,original -> {
            AuthTransaction tx = new AuthTransaction() {
                public String securityContextId() { return context; }
                public AuthOperationBudget budget() { return original.budget(); }
            };
            transactions.put(tx,original);
            return callback.apply(tx);
        });
    }
    <T> T committed(Function<AuthTransaction,T> callback) { return committed(raw.budget(),callback); }
    CredentialIssueProof authenticate() { return raw.authenticate(AuthTransactionFixture.ALICE); }
    StrictAccessTokenIssuer issuer() { return new StrictAccessTokenIssuer(policy,accounts,credentials,store,keys,clock,random); }
    PreparedAccessToken login() {
        CredentialIssueProof p=authenticate();
        return committed(tx -> issuer().prepareLogin(tx,accounts.acquire(tx,alice()),p));
    }
    RefreshDigest seed(int n) { RefreshDigest d=AuthTransactionFixture.digest(n); raw.login(AuthTransactionFixture.ALICE,d); return d; }
    PreparedAccessToken refresh(RefreshDigest d) { return committed(tx -> issuer().prepareRefresh(tx,accounts.acquire(tx,alice()),d)); }
    AuthTransactionFixture.Observation observe() {
        var o=raw.observe();
        var a=o.accounts().entrySet().stream().collect(Collectors.toMap(e -> project(e.getKey()),e -> new AuthTransactionFixture.Account(project(e.getValue().revision()),e.getValue().admitted(),e.getValue().material())));
        var s=o.sessions().entrySet().stream().collect(Collectors.toMap(Map.Entry::getKey,e -> new AuthTransactionFixture.Session(project(e.getValue().owner()),e.getValue().closed(),e.getValue().reason())));
        var t=o.tokens().entrySet().stream().collect(Collectors.toMap(Map.Entry::getKey,e -> (RefreshTokenView)project(e.getValue())));
        return new AuthTransactionFixture.Observation(a,s,t,o.successors(),o.evidence(),o.advances());
    }
    JwtCryptographicVerifier crypto() { return new JwtCryptographicVerifier(policy.verification(),(id,alg) -> ring.get(id),clock); }
    AuthoritativeAccessTokenVerifier verifier() {
        return new AuthoritativeAccessTokenVerifier(crypto(),new StrictIdentityClaimsCodec(context,Set.of(scheme)),
                new AccountSecurityGate((id,timeout) -> Optional.ofNullable(observe().accounts().get(id)).map(a ->
                        new AccountSecuritySnapshot(id,a.admitted()?AdmissionState.ADMITTED:AdmissionState.NOT_ADMITTED,a.revision(),"fixture-principal",Set.of("scope:fixture"))),
                        new AccountSecurityPolicy(context,Set.of(namespace),Duration.ofSeconds(1))),clock);
    }
    String sign(String header,String payload) { return sign(header.getBytes(StandardCharsets.UTF_8),payload.getBytes(StandardCharsets.UTF_8)); }
    String sign(byte[] header,byte[] payload) {
        try {
            String input=b64(header)+"."+b64(payload);
            Mac m=Mac.getInstance("HmacSHA256"); m.init(material.key());
            return input+"."+b64(m.doFinal(input.getBytes(StandardCharsets.US_ASCII)));
        } catch (Exception e) { throw new AssertionError("Synthetic signing failed"); }
    }
    static String b64(byte[] b) { return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }
    static String segment(PreparedAccessToken t,int n) { return new String(Base64.getUrlDecoder().decode(t.compactToken().split("\\.")[n]),StandardCharsets.UTF_8); }
    @Override public void close() { raw.close(); }
    static final class MutableClock extends Clock {
        volatile Instant now=AuthTransactionFixture.NOW;
        public ZoneId getZone() { return ZoneOffset.UTC; }
        public Clock withZone(ZoneId zone) { return this; }
        public Instant instant() { return now; }
    }
}
