package com.davidrr.security.jwt.issuance;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.transaction.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.*;
import java.util.*;
import java.util.function.Supplier;
import static com.davidrr.security.jwt.issuance.AccessTokenIssueFailure.*;

/** Strict access-v2 preparation under adapter-owned authority. No writes, retries or publication. */
public final class StrictAccessV2TokenIssuer implements AccessTokenIssuer {
    private final AccessV2TokenIssuePolicy policy;
    private final AccountIssueStatePort accounts;
    private final CredentialIssueBinding credentials;
    private final AtomicRefreshSessionStore refresh;
    private final AccessSigningKeySource keys;
    private final Clock clock;
    private final SecureRandom random;
    private final AccessV2JsonWriter json;
    public StrictAccessV2TokenIssuer(AccessV2TokenIssuePolicy policy, AccountIssueStatePort accounts,
            CredentialIssueBinding credentials, AtomicRefreshSessionStore refresh,
            AccessSigningKeySource keys, Clock clock, SecureRandom random) {
        if (policy == null || accounts == null || credentials == null || refresh == null
                || keys == null || clock == null || random == null) throw new IllegalArgumentException("Invalid issuer configuration");
        this.policy = policy; this.accounts = accounts; this.credentials = credentials; this.refresh = refresh;
        this.keys = keys; this.clock = clock; this.random = random; json = new AccessV2JsonWriter(policy.verification().readLimits());
    }
    @Override public PreparedAccessToken prepareLogin(AuthTransaction tx, AccountIssueLease lease, CredentialIssueProof proof) {
        if (tx == null || lease == null || proof == null) throw new IllegalArgumentException("Invalid issue input");
        Supplier<AccountSecuritySnapshot> authority = () -> {
            // Binding validates ALL capabilities before budget/state or tx getters.
            credentials.requireCurrent(tx,lease,proof);
            AccountSecuritySnapshot s = snapshot(tx,lease);
            if (!s.identity().equals(credentials.identity(proof))) throw integrity();
            return s;
        };
        return prepare(tx, authority);
    }
    @Override public PreparedAccessToken prepareRefresh(AuthTransaction tx, AccountIssueLease lease, RefreshDigest presented) {
        if (tx == null || lease == null || presented == null) throw new IllegalArgumentException("Invalid issue input");
        // Establish provenance before any tx getter; no consume/classification/effects.
        accounts.requireActive(tx,lease);
        final RefreshTokenView[] initial = new RefreshTokenView[1];
        Supplier<AccountSecuritySnapshot> authority = () -> {
            accounts.requireActive(tx,lease);
            AccountSecuritySnapshot s = snapshot(tx,lease);
            Optional<RefreshTokenView> found = refresh.inspect(tx,lease,presented);
            if (found == null) throw integrity();
            RefreshTokenView v = found.orElseThrow(AuthStateRejectedException::new);
            if (!v.owner().identity().equals(s.identity())) throw integrity();
            if (!v.revision().equals(s.revision()) || v.state() != RefreshTokenState.ACTIVE
                    || v.sessionClosed() || v.replayRecorded() || !v.expiresAt().isAfter(clock.instant()))
                throw new AuthStateRejectedException();
            if (initial[0] != null && !initial[0].equals(v)) throw integrity();
            initial[0] = v;
            return s;
        };
        return prepare(tx, authority);
    }
    private AccountSecuritySnapshot snapshot(AuthTransaction tx, AccountIssueLease lease) {
        AccountSecuritySnapshot s = accounts.requireCurrent(tx,lease);
        if (s == null || s.admission() != AdmissionState.ADMITTED) throw integrity();
        if (!policy.verification().securityContextId().equals(tx.securityContextId()) || tx.budget() == null) throw integrity();
        tx.budget().requireRemaining();
        if (!policy.acceptedNamespaces().contains(s.identity().namespace())
                || !policy.acceptedRevisionSchemes().contains(s.revision().scheme())) throw integrity();
        try {
            String value = s.revision().value();
            if (s.revision().scheme().equals("counter-v1")) {
                if (!value.matches("0|[1-9][0-9]{0,18}")) throw new IllegalArgumentException();
                Long.parseLong(value);
            } else {
                if (!value.matches("[A-Za-z0-9_-]{43}")) throw new IllegalArgumentException();
                byte[] bytes = Base64.getUrlDecoder().decode(value);
                if (bytes.length != 32 || !base64(bytes).equals(value)) throw new IllegalArgumentException();
            }
        } catch (IllegalArgumentException invalid) { throw integrity(); }
        return s;
    }
    private PreparedAccessToken prepare(AuthTransaction tx, Supplier<AccountSecuritySnapshot> authority) {
        AccountSecuritySnapshot before = authority.get();
        AuthOperationBudget budget = tx.budget(); budget.requireRemaining();
        Instant start = clock.instant();
        long iat = start.getEpochSecond(), exp;
        try {
            exp = Math.addExact(iat,policy.accessTtl().getSeconds());
            if (iat < 0 || exp > 253402300799L) throw new ArithmeticException();
        } catch (ArithmeticException invalid) { throw issue(INVALID_TIME); }
        Instant expires = Instant.ofEpochSecond(exp);
        SigningMaterial material;
        try { material = keys.current(budget); }
        catch (AccessTokenIssueException failure) { throw new AccessTokenIssueException(failure.failure()); }
        catch (RuntimeException failure) { throw issue(INVALID_SIGNING_MATERIAL); }
        budget.requireRemaining();
        if (material == null) throw issue(KEY_UNAVAILABLE);
        byte[] keyBytes = null;
        try {
            try {
                if (!policy.verification().securityContextId().equals(material.securityContextId())
                        || !"HmacSHA256".equalsIgnoreCase(material.key().getAlgorithm())
                        || material.keyId().filter(k -> !k.matches("[A-Za-z0-9._:-]{1,128}")).isPresent())
                    throw issue(INVALID_SIGNING_MATERIAL);
                byte[] encoded = material.key().getEncoded();
                if (encoded == null || encoded.length < 32) throw issue(INVALID_SIGNING_MATERIAL);
                keyBytes = encoded.clone();
            } catch (RuntimeException failure) { throw issue(INVALID_SIGNING_MATERIAL); }
            byte[] nonce = new byte[32];
            String jti;
            try { random.nextBytes(nonce); jti = base64(nonce); }
            catch (RuntimeException failure) { throw issue(SIGNING_FAILED); }
            finally { Arrays.fill(nonce,(byte)0); }
            budget.requireRemaining();
            String input = base64(json.header(material.keyId())) + "." + base64(json.payload(policy,before,iat,exp,jti));
            if ((long)input.length() + 44 > policy.verification().readLimits().maxCompactBytes()) throw issue(PROFILE_VIOLATION);
            if (!before.equals(authority.get())) throw integrity();
            checkTime(start,expires); budget.requireRemaining();
            String compact;
            try {
                Mac mac = Mac.getInstance("HmacSHA256");
                mac.init(new SecretKeySpec(keyBytes,"HmacSHA256"));
                byte[] signature = mac.doFinal(input.getBytes(StandardCharsets.US_ASCII));
                try {
                    if (signature.length != 32) throw issue(SIGNING_FAILED);
                    compact = input + "." + base64(signature);
                } finally { Arrays.fill(signature,(byte)0); }
            } catch (GeneralSecurityException | ProviderException failure) { throw issue(SIGNING_FAILED); }
            if (!before.equals(authority.get())) throw integrity();
            budget.requireRemaining(); checkTime(start,expires);
            return new PreparedAccessToken(compact,Instant.ofEpochSecond(iat),expires);
        } finally { if (keyBytes != null) Arrays.fill(keyBytes,(byte)0); }
    }
    private void checkTime(Instant start, Instant exp) {
        Instant now = clock.instant();
        if (now.isBefore(start)) throw issue(INVALID_TIME);
        if (!exp.isAfter(now)) throw issue(TOKEN_EXPIRED);
    }
    private static String base64(byte[] bytes) { return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes); }
    private static AccessTokenIssueException issue(AccessTokenIssueFailure failure) { return new AccessTokenIssueException(failure); }
    private static AuthTransitionException integrity() { return new AuthTransitionException(AuthTransitionFailure.INTEGRITY_FAILURE); }
}
