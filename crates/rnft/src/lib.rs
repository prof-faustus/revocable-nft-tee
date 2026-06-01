#![forbid(unsafe_code)]
//! `rnft`: the revocable-NFT integration crate. It composes `token` (ownership /
//! provenance), the v1 `broadcast` GB key-graph (content access + forward
//! revocation), and `tee` (sealed decryption + fail-closed freshness).
//!
//! This Step-4 layer wires two things over v1 and feeds the [`tee`] eligibility gate:
//!
//! - **Forward-revocation binding (REQ-REV-V2-001/002)** — revoking a holder rekeys
//!   the v1 GB graph (rebuild for the reduced member set) so the next session's
//!   content key is unreachable to them; v2 adds NO parallel revocation path. The
//!   revocation is publicly provable on-chain: the rekey transaction is SPV-verified
//!   terminating in the v1 `HeaderChain` trust root, and the revoked holder provably
//!   holds no leaf in the new session.
//! - **Fail-closed SPV freshness (REQ-FRC-V2-001/002/003)** — eligibility evidence is
//!   produced by v1 SPV against the `HeaderChain` trust root, NOT from any
//!   holder-supplied assertion; an unreachable chain yields a fail-closed
//!   (deny) evidence, and a failed/forged proof is not SPV-verified.
//!
//! The five end-to-end flows (mint/transfer/access/revoke/burn) are composed in
//! Step 6.

mod flows;
mod freshness;
mod revocation;

pub use flows::{
    access, burn, mint, transfer_with_rekey, AccessParams, AccessResult, DenialReason, MintOutcome,
    MintParams,
};
pub use freshness::{spv_eligibility, spv_verify};
pub use revocation::{
    forward_revoke, verify_revocation, RevocationOutcome, RevocationProof, Session,
};

/// The rnft error taxonomy. No variant carries secret material (REQ-SEC-V2-031).
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RnftError {
    /// A v1 broadcast (GB key-graph) operation failed.
    #[error("broadcast key-graph operation failed")]
    Broadcast,
    /// The user is not a member of the session.
    #[error("not a session member")]
    NotAMember,
    /// Revoking would empty the session (no members would remain).
    #[error("revocation would empty the session")]
    WouldEmpty,
    /// The "revoked" holder can still reach the new session's content key — the
    /// forward-revocation is not effective (REQ-REV-V2-001).
    #[error("revoked holder still reaches the content key")]
    StillReachable,
    /// The chain could not be reached to verify freshness — fail closed.
    #[error("chain unreachable: failing closed")]
    ChainUnreachable,
    /// An SPV proof did not verify against the HeaderChain trust root.
    #[error("SPV proof invalid against the header trust root")]
    SpvInvalid,
    /// A revocation proof was internally inconsistent.
    #[error("inconsistent revocation proof")]
    InconsistentProof,
    /// A TEE operation failed.
    #[error("tee operation failed: {0}")]
    Tee(#[from] tee::TeeError),
    /// A token operation failed.
    #[error("token operation failed: {0}")]
    Token(#[from] token::TokenError),
}
