//! Forward-revocation binding to v1 (REQ-REV-V2-001/002). A session is the v1 GB
//! broadcast key-graph over a member set; revoking a holder rekeys the graph by
//! rebuilding it for the reduced member set, so the revoked holder holds no leaf in
//! the next session and cannot reach its content key. The revocation is publicly
//! provable: the rekey transaction is SPV-verified to the HeaderChain trust root and
//! the revoked holder provably has no leaf in the new session.

use crate::freshness::spv_verify;
use crate::RnftError;
use broadcast::{BroadcastGraph, UserId};
use bsv::{HeaderChain, NodeClient, Txid};
use secmem::SecretBytes;

/// Real holder ids MUST be below this; ids at/above it are reserved padding leaves.
const PADDING_BASE: UserId = 1 << 63;

/// A content-access session: the v1 GB key-graph over a member set at a sequence. The
/// GB graph requires a power-of-two leaf count, so the real member set is padded to
/// the next power of two with reserved, non-holder padding leaves (standard LKH
/// padding). Only real members can reach the content key.
#[derive(Debug)]
pub struct Session {
    /// The monotone session index (increments on each rekey).
    pub index: u64,
    real_members: Vec<UserId>,
    graph: BroadcastGraph,
}

fn pad_to_power_of_two(real: &[UserId]) -> Vec<UserId> {
    let target = real.len().max(2).next_power_of_two();
    let mut full = real.to_vec();
    let mut pad = PADDING_BASE;
    while full.len() < target {
        full.push(pad);
        pad = pad.saturating_add(1);
    }
    full
}

impl Session {
    /// Open a session over the real `members` (REQ-DEP-V2-002: access control is v1's).
    ///
    /// # Errors
    /// [`RnftError::WouldEmpty`] if no real members remain; [`RnftError::InconsistentProof`]
    /// if a member id is in the reserved padding range; [`RnftError::Broadcast`] on a
    /// v1 graph build failure.
    pub fn open(index: u64, mut members: Vec<UserId>) -> Result<Self, RnftError> {
        members.sort_unstable();
        members.dedup();
        if members.is_empty() {
            return Err(RnftError::WouldEmpty);
        }
        if members.iter().any(|u| *u >= PADDING_BASE) {
            return Err(RnftError::InconsistentProof);
        }
        let full = pad_to_power_of_two(&members);
        let graph = BroadcastGraph::build(&full).map_err(|_| RnftError::Broadcast)?;
        Ok(Self {
            index,
            real_members: members,
            graph,
        })
    }

    /// The current real member set (padding leaves excluded).
    #[must_use]
    pub fn members(&self) -> &[UserId] {
        &self.real_members
    }

    /// Whether `user` is a real holder who can reach this session's content key.
    /// Reserved padding leaves are never holders.
    #[must_use]
    pub fn message_key_reachable_by(&self, user: UserId) -> bool {
        user < PADDING_BASE && self.graph.user_leaf_key(user).is_some()
    }

    /// The v1 GB leaf key for a real `user` — the decryption capability provisioned
    /// INTO the TEE (never to the holder). `None` if `user` is not a real member.
    #[must_use]
    pub fn leaf_key(&self, user: UserId) -> Option<SecretBytes> {
        if user >= PADDING_BASE {
            return None;
        }
        self.graph.user_leaf_key(user)
    }
}

/// The outcome of a forward revocation: the new (rekeyed) session and context.
#[derive(Debug)]
pub struct RevocationOutcome {
    /// The new session (rekeyed for the reduced member set).
    pub session: Session,
    /// The revoked holder.
    pub revoked: UserId,
}

/// Forward-revoke `revoked` from `prior` by rekeying the GB graph (REQ-REV-V2-001).
/// The new session's content key is unreachable to the revoked holder.
///
/// # Errors
/// [`RnftError::NotAMember`] if the holder is not a member; [`RnftError::WouldEmpty`]
/// if no members would remain; [`RnftError::Broadcast`] on a v1 build failure.
pub fn forward_revoke(prior: &Session, revoked: UserId) -> Result<RevocationOutcome, RnftError> {
    if !prior.members().contains(&revoked) {
        return Err(RnftError::NotAMember);
    }
    let new_members: Vec<UserId> = prior
        .members()
        .iter()
        .copied()
        .filter(|u| *u != revoked)
        .collect();
    let session = Session::open(prior.index.saturating_add(1), new_members)?;
    Ok(RevocationOutcome { session, revoked })
}

/// A publicly-verifiable proof that a holder was forward-revoked as of a session
/// (REQ-REV-V2-002). It names the rekey transaction (on-chain) and the revoked holder.
#[derive(Clone, Debug)]
pub struct RevocationProof {
    /// The revoked holder.
    pub revoked: UserId,
    /// The session index the revocation takes effect at.
    pub session_index: u64,
    /// The on-chain rekey transaction id.
    pub rekey_txid: Txid,
}

/// Verify a revocation proof from chain data alone (REQ-REV-V2-002): the new session
/// provably grants the revoked holder no leaf (cryptographic forward-revocation), and
/// the rekey transaction is SPV-confirmed terminating in the HeaderChain trust root.
/// Returns the confirming block height.
///
/// # Errors
/// [`RnftError::StillReachable`] / [`RnftError::InconsistentProof`] /
/// [`RnftError::ChainUnreachable`] / [`RnftError::SpvInvalid`].
pub fn verify_revocation<N: NodeClient>(
    proof: &RevocationProof,
    new_session: &Session,
    node: &N,
    chain: &HeaderChain,
) -> Result<u64, RnftError> {
    if new_session.index != proof.session_index {
        return Err(RnftError::InconsistentProof);
    }
    if new_session.message_key_reachable_by(proof.revoked) {
        return Err(RnftError::StillReachable);
    }
    spv_verify(node, chain, &proof.rekey_txid)
}
