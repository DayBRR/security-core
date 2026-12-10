package com.davidrr.security.auth.lifecycle;

import com.davidrr.security.account.SecurityIdentity;
import java.util.Optional;

/** Base query data only, not a catalog implementation or permission. Future adapter must validate
 * opaque cursor integrity and bind it to owner/context/order/filter; never trust transport claims.
 * Token states (especially ROTATED) are not aggregate session states. No refresh/digest metadata.
 */
public record SessionCatalogQuery(String securityContextId, SecurityIdentity owner,
                                  int pageSize, Optional<String> cursor) {
    public SessionCatalogQuery {
        LifecycleChecks.text(securityContextId, 128);
        if (owner == null || pageSize < 1 || pageSize > 1000 || cursor == null) throw LifecycleChecks.invalid();
        cursor.ifPresent(value -> LifecycleChecks.text(value, 1024));
    }
    @Override public String toString() { return "SessionCatalogQuery[REDACTED]"; }
}
