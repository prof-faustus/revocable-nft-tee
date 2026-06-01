//! Per-tenant tamper-evident audit log (REQ-TEN-V2-002). Each tenant has its own
//! hash-chained append-only log: entry `i`'s hash binds the previous hash, the
//! sequence, and the event, so altering any past entry breaks the chain and is
//! detected by `verify`. Logs are isolated per tenant — one tenant's entries are
//! never returned to, or verifiable as, another's.

use crate::tenant::TenantId;
use bsv::sha256;
use std::collections::HashMap;

/// One audit entry in a tenant's hash-chained log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    /// The per-tenant sequence number (0-based).
    pub seq: u64,
    /// The (public) event description. No secret material is logged (REQ-SEC-V2-031).
    pub event: String,
    /// `SHA-256(prev_hash || seq || event)` — the tamper-evident chain link.
    pub hash: [u8; 32],
}

fn link(prev: &[u8; 32], seq: u64, event: &str) -> [u8; 32] {
    let mut pre = Vec::with_capacity(32 + 8 + event.len());
    pre.extend_from_slice(prev);
    pre.extend_from_slice(&seq.to_be_bytes());
    pre.extend_from_slice(event.as_bytes());
    sha256(&pre)
}

/// Per-tenant tamper-evident audit logs.
#[derive(Default)]
pub struct TenantAudit {
    logs: HashMap<TenantId, Vec<AuditEntry>>,
}

impl TenantAudit {
    /// An empty audit store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Append an event to a tenant's log, returning the new entry.
    pub fn append(&mut self, tenant: TenantId, event: &str) -> AuditEntry {
        let log = self.logs.entry(tenant).or_default();
        let seq = u64::try_from(log.len()).unwrap_or(u64::MAX);
        let prev = log.last().map_or([0u8; 32], |e| e.hash);
        let entry = AuditEntry {
            seq,
            event: event.to_owned(),
            hash: link(&prev, seq, event),
        };
        log.push(entry.clone());
        entry
    }

    /// A tenant's entries (only this tenant's — isolated).
    #[must_use]
    pub fn entries(&self, tenant: TenantId) -> &[AuditEntry] {
        self.logs.get(&tenant).map_or(&[], Vec::as_slice)
    }

    /// Verify a tenant's chain is intact (tamper-evident). Returns true iff every
    /// entry's hash matches the recomputed chain link.
    #[must_use]
    pub fn verify(&self, tenant: TenantId) -> bool {
        let Some(log) = self.logs.get(&tenant) else {
            return true;
        };
        let mut prev = [0u8; 32];
        for (i, entry) in log.iter().enumerate() {
            let expected_seq = u64::try_from(i).unwrap_or(u64::MAX);
            if entry.seq != expected_seq || entry.hash != link(&prev, entry.seq, &entry.event) {
                return false;
            }
            prev = entry.hash;
        }
        true
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    // TST-TEN-V2-002: altering a stored entry (its event or hash) breaks the chain and
    // is detected by verify(). Exercised here because it mutates the private log.
    #[test]
    fn tampering_breaks_the_chain() {
        let mut audit = TenantAudit::new();
        audit.append(7, "mint");
        audit.append(7, "transfer");
        audit.append(7, "revoke");
        assert!(audit.verify(7));

        // tamper with the middle entry's event without re-deriving its hash.
        let log = audit.logs.get_mut(&7).unwrap();
        log[1].event = "transfer-to-attacker".to_owned();
        assert!(!audit.verify(7), "an altered event breaks the chain");

        // tamper with a hash directly.
        let mut audit2 = TenantAudit::new();
        audit2.append(7, "a");
        audit2.append(7, "b");
        audit2.logs.get_mut(&7).unwrap()[0].hash[0] ^= 0xff;
        assert!(!audit2.verify(7), "an altered hash breaks the chain");
    }
}
