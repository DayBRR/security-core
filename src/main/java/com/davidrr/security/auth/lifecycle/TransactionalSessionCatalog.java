package com.davidrr.security.auth.lifecycle;
/** Takes ownership of authority on every invocation, including rejected or failed calls.
 * Cursor is continuation data, never permission. Fresh authority required for each page.
 * Returns only after its single resolving UoW returns normally and authority is retired.
 * No page/partial results on failure; no retries, writes or cross-page snapshot promise.
 */
public interface TransactionalSessionCatalog {
    SessionCatalogPage query(SessionLifecycleAuthority authority, SessionCatalogQuery query,
            SessionCatalogFilter filter);
}
