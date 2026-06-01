//! Fail-closed SPV freshness (REQ-FRC-V2-001/002/003). Eligibility evidence for the
//! TEE is produced by v1 SPV against the `HeaderChain` trust root — never from a
//! holder-supplied assertion. An unreachable chain produces deny (fail-closed)
//! evidence; an invalid/forged proof is not marked SPV-verified. The TEE consumes
//! this evidence in [`tee::Tee::check_eligibility`], which denies on anything but a
//! fresh, SPV-verified, eligible state.

use crate::revocation::Session;
use crate::RnftError;
use broadcast::UserId;
use bsv::{verify_against_chain, HeaderChain, MerkleProof, NodeClient, Txid};
use tee::EligibilityEvidence;

/// SPV-verify that `txid` is committed in the chain, terminating in the HeaderChain
/// trust root. Returns the confirming block height.
///
/// # Errors
/// [`RnftError::ChainUnreachable`] if the node cannot supply a proof (fail closed);
/// [`RnftError::SpvInvalid`] if the proof does not verify against the trust root.
pub fn spv_verify<N: NodeClient>(
    node: &N,
    chain: &HeaderChain,
    txid: &Txid,
) -> Result<u64, RnftError> {
    let branch = node
        .merkle_branch_for_txid(txid)
        .map_err(|_| RnftError::ChainUnreachable)?;
    let proof = MerkleProof {
        index: branch.index,
        siblings: branch.branch,
    };
    verify_against_chain(txid.as_hash(), &proof, branch.block_height, chain)
        .map_err(|_| RnftError::SpvInvalid)?;
    Ok(branch.block_height)
}

fn header_age<N: NodeClient>(node: &N, height: u64, now_secs: u64) -> u64 {
    match node.header_by_height(height) {
        Ok(header) => now_secs.saturating_sub(u64::from(header.time)),
        Err(_) => u64::MAX,
    }
}

/// Produce fail-closed eligibility evidence for the TEE (REQ-FRC-V2-001/002/003).
/// The current-session state transaction is SPV-verified against the trust root; the
/// holder's eligibility is whether they still hold a leaf in the current session
/// (i.e. were not forward-revoked). The result feeds [`tee::Tee::check_eligibility`].
#[must_use]
pub fn spv_eligibility<N: NodeClient>(
    node: &N,
    chain: &HeaderChain,
    state_txid: &Txid,
    holder: UserId,
    current_session: &Session,
    now_secs: u64,
) -> EligibilityEvidence {
    match spv_verify(node, chain, state_txid) {
        Ok(height) => EligibilityEvidence {
            chain_reachable: true,
            spv_verified: true,
            age_secs: header_age(node, height, now_secs),
            eligible: current_session.message_key_reachable_by(holder),
        },
        Err(RnftError::ChainUnreachable) => EligibilityEvidence {
            chain_reachable: false,
            spv_verified: false,
            age_secs: u64::MAX,
            eligible: false,
        },
        Err(_) => EligibilityEvidence {
            chain_reachable: true,
            spv_verified: false,
            age_secs: u64::MAX,
            eligible: false,
        },
    }
}
