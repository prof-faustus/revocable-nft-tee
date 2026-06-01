#![forbid(unsafe_code)]
//! `cloud`: the multi-party BSV overlay cloud (revision 3, REQ-CLD / THX / TEN / COL).
//!
//! The system runs as a federated service across N independent operator parties with
//! no single point of trust. Every authority-bearing operation — mint, transfer,
//! revoke, provision, release — requires a **k-of-N threshold** across operator
//! parties, realised with the v1 `custody` FROST true-threshold signatures: the
//! signing key is NEVER reconstructed at any node (REQ-THX-V2-001/004). The BSV chain
//! is the shared source of truth (v1 HeaderChain), so no party's local view can
//! override on-chain state (REQ-CLD-V2-003).
//!
//! ## Honest collusion bound (REQ-COL-V2-001/002)
//!
//! Security holds only against up to **k − 1** colluding/compromised parties. **k**
//! colluding parties (or k parties whose tee-hsm/cloud providers are jointly
//! compromised) can defeat the system. This is a BOUND, not an elimination; the docs
//! state it and never claim security at or beyond k. Below quorum the federation
//! fails cleanly — no unilateral action, never fail-open (REQ-CLD-V2-012).

mod audit;
mod service;
mod tenant;
mod threshold;

pub use audit::{AuditEntry, TenantAudit};
pub use service::{readiness, NotReadyReason, QuotaEnforcer, Readiness, ReadyState};
pub use tenant::{TenantId, TenantRegistry};
pub use threshold::{authorize, setup_federation, try_sign, Federation, OperatorParty};

/// The cloud error taxonomy. No variant carries secret material (REQ-SEC-V2-031).
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CloudError {
    /// Fewer than k operator parties participated — fail cleanly, never fail-open.
    #[error("below threshold quorum: failing cleanly")]
    BelowQuorum,
    /// A nonce commitment did not match its reveal (a misbehaving party).
    #[error("nonce commitment mismatch")]
    BadCommitment,
    /// The aggregated signature did not verify against the group key — not authorised.
    #[error("operation not authorised by the quorum")]
    NotAuthorised,
    /// A v1 custody threshold operation failed.
    #[error("threshold custody operation failed")]
    Custody,
    /// A cross-tenant access was attempted and denied.
    #[error("cross-tenant access denied")]
    CrossTenant,
    /// The configured (k, n) is invalid.
    #[error("invalid threshold configuration")]
    BadConfig,
    /// A tenant exceeded its resource quota (does not affect other tenants).
    #[error("tenant quota exceeded")]
    QuotaExceeded,
}
