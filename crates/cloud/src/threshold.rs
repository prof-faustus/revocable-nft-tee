//! k-of-N threshold authority across operator parties (REQ-THX-V2-001/004,
//! REQ-CLD-V2-012, REQ-COL-V2-002). Realised with v1 `custody` FROST true-threshold
//! signing: the group signing key is never reconstructed at any node; each party
//! contributes a partial over the authorising operation, and only a quorum of k
//! produces a signature that verifies against the group key.

use crate::CloudError;
use custody::threshold::{
    aggregate, aggregated_nonce, keygen, verify, verify_commitments, GroupKey, PartialSig,
    ThresholdParty, ThresholdSignature,
};
use k256::Scalar;

/// One operator party holding a single share of the group key.
pub struct OperatorParty {
    party: ThresholdParty,
}

/// The N-party federation: the public group key and the (k, n) policy.
#[derive(Clone)]
pub struct Federation {
    group: GroupKey,
    k: usize,
    n: usize,
}

impl Federation {
    /// The public group key (compressed) — the authority's public identity.
    #[must_use]
    pub fn group_public(&self) -> [u8; 33] {
        self.group.public_compressed()
    }

    /// The threshold k and party count n.
    #[must_use]
    pub fn policy(&self) -> (usize, usize) {
        (self.k, self.n)
    }

    /// Verify that `signature` authorises `message` under this federation's key.
    #[must_use]
    pub fn verifies(&self, message: &[u8], signature: &ThresholdSignature) -> bool {
        verify(&self.group, message, signature)
    }
}

/// Stand up an N-party federation with a k-of-N threshold (REQ-CLD-V2-001,
/// REQ-THX-V2-001). Each party receives exactly one share; no party holds another's.
///
/// # Errors
/// [`CloudError::BadConfig`] if `!(1 <= k <= n)`; [`CloudError::Custody`] on keygen
/// failure.
pub fn setup_federation(
    k: usize,
    n: usize,
) -> Result<(Federation, Vec<OperatorParty>), CloudError> {
    if k == 0 || k > n {
        return Err(CloudError::BadConfig);
    }
    let (group, shares) = keygen(k, n).map_err(|_| CloudError::Custody)?;
    let parties = shares
        .into_iter()
        .map(|s| OperatorParty {
            party: ThresholdParty::new(s),
        })
        .collect();
    Ok((Federation { group, k, n }, parties))
}

/// Run the FROST signing protocol over `quorum` regardless of size, returning the
/// (possibly non-verifying) aggregate. Used to demonstrate the collusion bound: a
/// sub-threshold set runs the full protocol yet cannot produce a verifying signature.
///
/// # Errors
/// [`CloudError::Custody`] on a protocol-round failure; [`CloudError::BadCommitment`]
/// if a revealed nonce does not match its commitment.
pub fn try_sign(
    group: &Federation,
    quorum: &mut [OperatorParty],
    message: &[u8],
) -> Result<ThresholdSignature, CloudError> {
    let mut commitments = Vec::with_capacity(quorum.len());
    for p in quorum.iter_mut() {
        commitments.push(p.party.commit().map_err(|_| CloudError::Custody)?);
    }
    let mut reveals = Vec::with_capacity(quorum.len());
    for p in quorum.iter() {
        reveals.push(p.party.reveal().map_err(|_| CloudError::Custody)?);
    }
    if !verify_commitments(&commitments, &reveals) {
        return Err(CloudError::BadCommitment);
    }
    let r = aggregated_nonce(&reveals);
    let signing_set: Vec<Scalar> = quorum.iter().map(|p| p.party.index()).collect();
    let mut partials: Vec<PartialSig> = Vec::with_capacity(quorum.len());
    for p in quorum.iter() {
        partials.push(
            p.party
                .partial_sign(message, &group.group, r, &signing_set)
                .map_err(|_| CloudError::Custody)?,
        );
    }
    Ok(aggregate(&reveals, &partials))
}

/// Authorise an operation: require a quorum of at least k parties (else fail cleanly,
/// never fail-open) and a signature that verifies against the group key
/// (REQ-THX-V2-001, REQ-CLD-V2-012). No single party — and no set smaller than k — can
/// authorise mint/transfer/revoke/provision/release.
///
/// # Errors
/// [`CloudError::BelowQuorum`] if fewer than k parties; [`CloudError::NotAuthorised`]
/// if the aggregate does not verify; protocol errors otherwise.
pub fn authorize(
    group: &Federation,
    quorum: &mut [OperatorParty],
    message: &[u8],
) -> Result<ThresholdSignature, CloudError> {
    if quorum.len() < group.k {
        return Err(CloudError::BelowQuorum);
    }
    let signature = try_sign(group, quorum, message)?;
    if group.verifies(message, &signature) {
        Ok(signature)
    } else {
        Err(CloudError::NotAuthorised)
    }
}
