/**
 * Own-session lifecycle contracts and synchronous coordination, without HTTP or Spring wiring.
 *
 * Individual closure preserves other sessions and does not advance account revision; existing
 * access JWTs may remain valid. Account closure composes revokeAll, revision advance, journal
 * evidence and receipt under one AuthUnitOfWork commit authority. Never emit a refresh successor
 * after confirmed closure, extend an absolute lifetime, rewrite first terminal reasons, or erase
 * ROTATED evidence, replay markers or timestamps. Existing refresh-v1 ACCOUNT classification applies
 * even after closure. Every writer, including cleanup and legacy nodes, must respect account order
 * and fencing. Java interface composition does not certify backend atomicity.
 *
 * A receipt is internal factual evidence, not an ACK. Return public confirmation only after the
 * resolving unit's committed call returns normally. UNKNOWN takes precedence unless rollback is
 * demonstrated. No automatic retry or compensation is authorized. A repeat requires fresh valid
 * authority; a closed refresh credential is not revived as authority. Retain the operation binding
 * and result durably without expiry/reuse, including across restart/restore, until a separately
 * approved archival protocol preserves equivalent deduplication. No physical cleanup policy here.
 */
package com.davidrr.security.auth.lifecycle;
