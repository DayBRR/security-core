package com.davidrr.security.auth.lifecycle;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
/** Coherent single-page read, eventual between pages. No total count or cross-page snapshot promise. */
public record SessionCatalogPage(List<SessionCatalogEntry> entries, Optional<String> nextCursor,
        Instant observedAt) {
    public SessionCatalogPage {
        if (entries == null || nextCursor == null || observedAt == null || entries.size() > 1000)
            throw LifecycleChecks.invalid();
        entries = List.copyOf(entries);
        nextCursor.ifPresent(c -> LifecycleChecks.text(c,1024));
    }
    @Override public String toString() { return "SessionCatalogPage[REDACTED]"; }
}
