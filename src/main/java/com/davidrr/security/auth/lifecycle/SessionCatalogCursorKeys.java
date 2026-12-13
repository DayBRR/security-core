package com.davidrr.security.auth.lifecycle;
import com.davidrr.security.auth.transaction.AuthOperationBudget;
import javax.crypto.SecretKey;
import java.util.Optional;
/** Trusted local/bounded key source, dedicated to this cursor protocol.
 * Current key issues cursors; lookup explicitly controls which prior ids remain accepted.
 * Retain old keys through outstanding TTL if continuity is desired. Withdrawal fails closed.
 * Never reuse an id for different material; use high-entropy >=256-bit HmacSHA256 keys.
 * No default/fallback key or permissive lookup. Storage/rotation is consumer responsibility.
 */
public interface SessionCatalogCursorKeys {
    record Key(String id, SecretKey secret) {
        public Key {
            if (id == null || !id.matches("[A-Za-z0-9_-]{1,32}") || secret == null)
                throw LifecycleChecks.invalid();
        }
        @Override public String toString() { return "CatalogCursorKey[REDACTED]"; }
    }
    Key current(AuthOperationBudget budget);
    Optional<Key> find(String id, AuthOperationBudget budget);
}
