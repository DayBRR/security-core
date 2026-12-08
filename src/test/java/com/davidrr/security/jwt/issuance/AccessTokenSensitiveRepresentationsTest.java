package com.davidrr.security.jwt.issuance;

import org.junit.jupiter.api.Test;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class AccessTokenSensitiveRepresentationsTest {
    @Test void B29_secretsNeverAppearInRepresentationsOrCauses() {
        try(var f=new IssuerTransactionFixture()) {
            var token=f.login();
            assertEquals("PreparedAccessToken[REDACTED]",token.toString());
            assertEquals("SigningMaterial[REDACTED]",f.material.toString());
            assertEquals("AccessTokenIssuePolicy[REDACTED]",f.policy.toString());
            for(var failure:AccessTokenIssueFailure.values()) {
                var e=new AccessTokenIssueException(failure); assertEquals("Access token preparation failed",e.getMessage());
                assertNull(e.getCause()); assertEquals(0,e.getSuppressed().length);
                e.addSuppressed(new RuntimeException("secret-sentinel")); assertEquals(0,e.getSuppressed().length);
                assertThrows(IllegalStateException.class,() -> e.initCause(new RuntimeException("secret-sentinel")));
                assertFalse(e.toString().contains(token.compactToken()));
            }
        }
    }
}
