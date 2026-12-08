package com.davidrr.security.jwt.issuance;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.transaction.*;
import org.junit.jupiter.api.Test;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class StrictAccessTokenIssuerTest {
    @Test void B11_reactivationNeverRevivesOldTokenAndSharedPrincipalNameIsNotIdentity() {
        try(var f=new IssuerTransactionFixture()) {
            var old=f.login();
            f.committed(tx -> { var l=f.accounts.acquire(tx,f.alice()); f.raw.changeAccount(f.transactions.get(tx),l,false,true); return null; });
            assertEquals(SecurityValidationFailure.ACCOUNT_NOT_ADMITTED,assertThrows(SecurityValidationException.class,() -> f.verifier().verify(old.compactToken())).failure());
            f.committed(tx -> { var l=f.accounts.acquire(tx,f.alice()); f.raw.changeAccount(f.transactions.get(tx),l,true,false); return null; });
            assertEquals(SecurityValidationFailure.REVISION_MISMATCH,assertThrows(SecurityValidationException.class,() -> f.verifier().verify(old.compactToken())).failure());
            var newer=f.login(); assertNotNull(f.verifier().verify(newer.compactToken()));
            var bobProof=f.raw.authenticate(com.davidrr.security.contract.transaction.AuthTransactionFixture.BOB);
            var bob=f.committed(tx -> f.issuer().prepareLogin(tx,f.accounts.acquire(tx,f.bob()),bobProof));
            var a=f.verifier().verify(newer.compactToken()).snapshot(); var b=f.verifier().verify(bob.compactToken()).snapshot();
            assertEquals(a.principalName(),b.principalName()); assertNotEquals(a.identity(),b.identity());
        }
    }
    @Test void B14_allRefreshStatesAndCorruptAdapterResponsesHavePreciseOutcomes() {
        for(int mode=0;mode<9;mode++) try(var f=new IssuerTransactionFixture()) {
            int selected=mode; var digest=f.seed(1); var before=f.observe(); int writes=f.effects.get();
            f.viewTransform=view -> {
                var v=view.orElseThrow();
                return switch(selected) {
                    case 0 -> null;
                    case 1 -> Optional.of(new RefreshTokenView(new RefreshOwner(f.bob(),v.owner().sessionId()),v.revision(),v.state(),v.expiresAt(),v.rotatedAt(),v.closeReason(),false,false));
                    case 2 -> Optional.of(new RefreshTokenView(v.owner(),new SecurityRevision("counter-v1","1"),v.state(),v.expiresAt(),v.rotatedAt(),v.closeReason(),false,false));
                    case 3 -> Optional.of(new RefreshTokenView(v.owner(),v.revision(),RefreshTokenState.EXPIRED,v.expiresAt(),Optional.empty(),Optional.empty(),false,false));
                    case 4 -> Optional.of(new RefreshTokenView(v.owner(),v.revision(),RefreshTokenState.REVOKED,v.expiresAt(),Optional.empty(),Optional.of(SessionCloseReason.LOGOUT),true,false));
                    case 5,6,7 -> Optional.of(new RefreshTokenView(v.owner(),v.revision(),RefreshTokenState.ROTATED,v.expiresAt(),Optional.of(f.clock.now),Optional.empty(),selected==6,selected==7));
                    default -> Optional.of(new RefreshTokenView(v.owner(),v.revision(),RefreshTokenState.ACTIVE,f.clock.now,Optional.empty(),Optional.empty(),false,false));
                };
            };
            if(mode<2) assertEquals(AuthTransitionFailure.INTEGRITY_FAILURE,assertThrows(AuthTransitionException.class,() -> f.refresh(digest)).failure());
            else assertThrows(AuthStateRejectedException.class,() -> f.refresh(digest));
            assertEquals(0,f.selections.get()); assertEquals(before,f.observe()); assertEquals(writes,f.effects.get());
        }
    }
    @Test void B09_nonCanonicalHistoricalGenerationIsRejectedInProduction() {
        try(var f=new IssuerTransactionFixture()) {
            f.snapshotTransform=s -> new AccountSecuritySnapshot(s.identity(),s.admission(),f.raw.observe().accounts().get(com.davidrr.security.contract.transaction.AuthTransactionFixture.ALICE).revision(),s.principalName(),s.authorities());
            assertEquals(AuthTransitionFailure.INTEGRITY_FAILURE,assertThrows(AuthTransitionException.class,f::login).failure()); assertEquals(0,f.selections.get());
        }
    }
    @Test void B16_K02_runtimeContextNamespacesSchemesAndForeignTransactionFailClosed() {
        try(var f=new IssuerTransactionFixture(); var other=new IssuerTransactionFixture()) {
            var p=f.authenticate();
            other.committed(tx -> {
                var lease=other.accounts.acquire(tx,other.alice());
                assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,assertThrows(AuthTransitionException.class,() -> f.issuer().prepareLogin(tx,lease,p)).failure()); return null;
            });
            var v=f.policy.verification();
            for(int mode=0;mode<3;mode++) {
                var pv=mode==0?new com.davidrr.security.jwt.authoritative.JwtVerificationPolicy("different",v.issuer(),v.audiences(),v.algorithms(),v.clockSkew(),v.maxTokenLifetime(),v.readLimits()):v;
                f.policy=new AccessTokenIssuePolicy(pv,f.policy.audience(),Set.of(mode==1?"other":"fixture"),Set.of(mode==2?"counter-v1":"generation-v1"),f.policy.accessTtl());
                assertEquals(AuthTransitionFailure.INTEGRITY_FAILURE,assertThrows(AuthTransitionException.class,f::login).failure());
            }
            assertEquals(0,f.selections.get());
        }
    }
    @Test void B15_afterMacAuthorityAndRefreshAreRevalidated() {
        try(var f=new IssuerTransactionFixture()) {
            var p=f.authenticate();
            AccessSigningKeySourceContractTest.withMac(() -> {},() -> f.raw.expire(p),() -> {
                assertThrows(AuthStateRejectedException.class,() -> f.committed(tx -> f.issuer().prepareLogin(tx,f.accounts.acquire(tx,f.alice()),p)));
                assertEquals(0,f.raw.counts().returned());
            });
        }
        try(var f=new IssuerTransactionFixture()) {
            var d=f.seed(1);
            AccessSigningKeySourceContractTest.withMac(() -> {},() -> f.clock.now=f.clock.now.plusSeconds(60),() -> {
                assertThrows(AuthStateRejectedException.class,() -> f.refresh(d)); assertEquals(1,f.raw.counts().returned());
            });
        }
    }
    @Test void B01_loginAndRefreshUseCurrentAuthorityAndNeverWrite() {
        try(var f=new IssuerTransactionFixture()) {
            var d=f.seed(1); var before=f.observe(); int writes=f.effects.get();
            var a=f.login(); var b=f.refresh(d);
            assertEquals(f.alice(),f.verifier().verify(a.compactToken()).snapshot().identity());
            assertEquals(f.observe().accounts().get(f.alice()).revision(),f.verifier().verify(b.compactToken()).snapshot().revision());
            assertEquals(before,f.observe()); assertEquals(writes,f.effects.get());
            assertEquals(2,f.selections.get()); assertEquals(0,f.raw.counts().publications());
        }
    }
    @Test void B10_B11_oldProofNeverRelabeledAndDisabledRejected() {
        try(var f=new IssuerTransactionFixture()) {
            var p=f.authenticate();
            f.committed(tx -> { var l=f.accounts.acquire(tx,f.alice()); f.revisions.advance(tx,l,AccountInvalidationCause.PERMISSIONS_CHANGED); return null; });
            assertThrows(AuthStateRejectedException.class,() -> f.committed(tx -> f.issuer().prepareLogin(tx,f.accounts.acquire(tx,f.alice()),p)));
            assertEquals(0,f.selections.get()); assertNotNull(f.login());
            f.committed(tx -> { var l=f.accounts.acquire(tx,f.alice()); f.raw.changeAccount(f.transactions.get(tx),l,false,true); return null; });
            assertThrows(AuthStateRejectedException.class,f::login);
        }
    }
    @Test void B12_B13_fakeForeignRetiredAndWrongAccountCapabilitiesRejectedBeforeSigning() {
        try(var f=new IssuerTransactionFixture(); var other=new IssuerTransactionFixture()) {
            var p=f.authenticate(); var foreign=other.authenticate();
            for(var bad:List.of(new CredentialIssueProof(){},foreign)) {
                var ex=assertThrows(AuthTransitionException.class,() -> f.committed(tx -> f.issuer().prepareLogin(tx,f.accounts.acquire(tx,f.alice()),bad)));
                assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,ex.failure());
            }
            f.committed(tx -> { var l=f.accounts.acquire(tx,f.bob());
                assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,assertThrows(AuthTransitionException.class,() -> f.issuer().prepareLogin(tx,l,p)).failure()); return null; });
            f.committed(tx -> { var l=f.accounts.acquire(tx,f.alice()); f.issuer().prepareLogin(tx,l,p); f.issuer().prepareLogin(tx,l,p); return null; });
            int calls=f.selections.get();
            assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,assertThrows(AuthTransitionException.class,() -> f.committed(tx -> f.issuer().prepareLogin(tx,f.accounts.acquire(tx,f.alice()),p))).failure());
            assertEquals(calls,f.selections.get());
        }
    }
    @Test void B14_K04_refreshInvalidStatesHaveNoReplayOrOtherEffects() {
        for(String externalPolicy:List.of("explicit-account","explicit-denial-only")) {
            try(var f=new IssuerTransactionFixture()) {
                assertFalse(externalPolicy.isEmpty()); var d=f.seed(1); f.raw.rotate(d,com.davidrr.security.contract.transaction.AuthTransactionFixture.digest(2));
                var before=f.observe(); int writes=f.effects.get();
                assertThrows(AuthStateRejectedException.class,() -> f.refresh(d));
                assertThrows(AuthStateRejectedException.class,() -> f.refresh(com.davidrr.security.contract.transaction.AuthTransactionFixture.digest(999)));
                assertEquals(before,f.observe()); assertEquals(writes,f.effects.get()); assertEquals(0,f.selections.get());
            }
        }
    }
    @Test void B15_authorityChangedDuringSelectionCannotProduceToken() {
        try(var f=new IssuerTransactionFixture()) {
            var p=f.authenticate();
            f.committed(tx -> { var l=f.accounts.acquire(tx,f.alice());
                f.selectionHook=() -> f.revisions.advance(tx,l,AccountInvalidationCause.CREDENTIALS_CHANGED);
                assertThrows(AuthStateRejectedException.class,() -> f.issuer().prepareLogin(tx,l,p)); return null; });
            assertEquals(1,f.selections.get()); assertEquals(0,f.raw.counts().publications());
        }
    }
    @Test void K05_onlyTwoAuthorityEntrypointsAndNoConsumerInfrastructure() throws Exception {
        assertEquals(Set.of("prepareLogin","prepareRefresh"),Arrays.stream(AccessTokenIssuer.class.getDeclaredMethods()).map(java.lang.reflect.Method::getName).collect(java.util.stream.Collectors.toSet()));
        try(var files=java.nio.file.Files.list(java.nio.file.Path.of("src/main/java/com/davidrr/security/jwt/issuance"))) {
            for(var file:files.toList()) {
                String s=java.nio.file.Files.readString(file);
                for(String forbidden:List.of("Grind","jakarta.persistence","org.postgresql","jakarta.servlet","org.springframework","Cookie","Controller")) assertFalse(s.contains(forbidden),file.getFileName().toString());
            }
        }
    }
}
