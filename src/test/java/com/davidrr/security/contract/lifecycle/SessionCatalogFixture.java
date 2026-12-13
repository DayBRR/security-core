package com.davidrr.security.contract.lifecycle;
import com.davidrr.security.account.SecurityIdentity;
import com.davidrr.security.auth.lifecycle.*;
import java.time.Instant;
import java.util.Optional;
/** Source-only adapter TCK. Seed logical metadata independently, then query the real facade.
 * Passing these bounded scenarios does not certify physical storage or distributed isolation.
 */
public interface SessionCatalogFixture extends AutoCloseable {
    void insert(String id, SecurityIdentity owner, Instant startedAt, Instant effectiveExpiresAt);
    SessionCatalogPage page(SecurityIdentity owner, int size, Optional<String> cursor, SessionCatalogFilter filter);
    @Override void close();
}