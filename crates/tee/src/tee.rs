//! The `Tee` trait and its associated types (REQ-TEE-V2-002). The trait is
//! object-safe so backends are selectable at run time behind `Box<dyn Tee>`.

use crate::attest::{AttestationPolicy, AttestationQuote};
use crate::output::{ConsumableOutput, OutputPolicy};
use crate::Backend;
use secmem::SecretBytes;

/// The tee error taxonomy. No variant carries key material or plaintext
/// (REQ-SEC-V2-031): a variant names a denial condition, never a secret.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TeeError {
    /// Remote attestation failed (bad measurement, stale/replayed nonce, expired,
    /// or bad signature). Provisioning/unsealing is refused (fail closed).
    #[error("attestation failed")]
    AttestationFailed,
    /// No key has been provisioned for this handle.
    #[error("no key provisioned")]
    NoKey,
    /// The on-chain eligibility check did not pass (revoked or not yet final).
    #[error("not eligible")]
    NotEligible,
    /// The chain could not be reached to verify freshness; deny (fail closed).
    #[error("chain unreachable: failing closed")]
    ChainUnreachable,
    /// A holder-supplied eligibility assertion was offered; only SPV is trusted.
    #[error("holder-supplied eligibility rejected")]
    ForgedEligibility,
    /// Decryption inside the boundary failed (tamper/wrong key/wrong aad).
    #[error("sealed decryption failed")]
    Decrypt,
    /// The sealed state could not be unsealed to this measurement.
    #[error("unseal failed")]
    Unseal,
    /// A live hardware backend / SDK is not available in this environment.
    #[error("backend unavailable in this environment")]
    BackendUnavailable,
    /// A field had the wrong length.
    #[error("bad field length")]
    BadLength,
}

/// An opaque handle to a provisioned key inside the TEE. It is NOT the key and
/// cannot be turned into the key — there is deliberately no accessor
/// (REQ-TEE-V2-010).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyHandle(pub(crate) u64);

/// Sealed state persisting a provisioned key across restarts, bound to the TEE
/// measurement (REQ-TEE-V2-002 seal/unseal). The raw key never appears here: it is
/// wrapped under a seal key derived inside the boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedState {
    /// The backend the state was sealed by.
    pub backend: Backend,
    /// The measurement the state is sealed to.
    pub measurement: [u8; 32],
    /// The wrapped key bytes (nonce || ciphertext-with-tag). Never the raw key.
    pub wrapped: Vec<u8>,
}

/// A request to decrypt content inside the TEE and emit only gated output.
pub struct DecryptRequest<'a> {
    /// AEAD nonce of the ciphertext.
    pub nonce: [u8; 12],
    /// The ciphertext-with-tag bytes.
    pub ciphertext: &'a [u8],
    /// The additional authenticated data bound to the ciphertext.
    pub aad: &'a [u8],
    /// The output policy: which gated form to release.
    pub policy: &'a OutputPolicy,
}

/// Evidence supplied to the eligibility check. In Step 4 this is verified by v1 SPV
/// against the HeaderChain trust root inside the TEE; a holder-supplied "eligible"
/// assertion is never trusted (REQ-FRC-V2-003).
#[derive(Clone, Debug)]
pub struct EligibilityEvidence {
    /// Whether the chain was reachable to produce this evidence. If false, the TEE
    /// fails closed (REQ-FRC-V2-002).
    pub chain_reachable: bool,
    /// Whether the evidence was SPV-verified against the header trust root (true) or
    /// is a holder assertion (false → rejected, REQ-FRC-V2-003).
    pub spv_verified: bool,
    /// The age of the evidence in seconds (must be within the staleness bound).
    pub age_secs: u64,
    /// Whether the holder is still an eligible recipient (not revoked).
    pub eligible: bool,
}

/// The eligibility outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Eligibility {
    /// The holder is eligible; decryption may proceed.
    Eligible,
    /// The holder is not eligible (revoked); decryption is denied.
    Denied,
}

/// Sealed decryption abstraction (REQ-TEE-V2-002). All operations return a typed
/// `Result`. There is no operation that returns the provisioned key.
pub trait Tee {
    /// Which backend this instance is.
    fn backend(&self) -> Backend;

    /// Produce a fresh remote-attestation quote bound to `nonce` (REQ-ATT-V2-001/003).
    ///
    /// # Errors
    /// [`TeeError::BackendUnavailable`] if a live backend is required and absent.
    fn attest(&self, nonce: &[u8]) -> Result<AttestationQuote, TeeError>;

    /// Provision the decryption capability INTO the sealed environment after
    /// verifying a fresh attestation quote (REQ-TEE-V2-010, REQ-ATT-V2-001).
    /// Refused on attestation failure.
    ///
    /// # Errors
    /// [`TeeError::AttestationFailed`] on a bad/absent/stale quote.
    fn provision_key(
        &mut self,
        key: SecretBytes,
        quote: &AttestationQuote,
        policy: &AttestationPolicy,
        expected_nonce: &[u8],
        now_secs: u64,
    ) -> Result<KeyHandle, TeeError>;

    /// Check on-chain eligibility (REQ-FRC-V2-001..003). Fails closed on an
    /// unreachable chain and rejects holder-supplied assertions.
    ///
    /// # Errors
    /// [`TeeError::ChainUnreachable`] / [`TeeError::ForgedEligibility`] /
    /// [`TeeError::NotEligible`].
    fn check_eligibility(
        &self,
        handle: KeyHandle,
        evidence: &EligibilityEvidence,
        staleness_bound_secs: u64,
    ) -> Result<Eligibility, TeeError>;

    /// Decrypt inside the boundary and release ONLY the gated output form
    /// (REQ-TEE-V2-011). Never returns the key or the bulk plaintext.
    ///
    /// # Errors
    /// [`TeeError::NoKey`] / [`TeeError::Decrypt`].
    fn decrypt_gated(
        &self,
        handle: KeyHandle,
        request: &DecryptRequest<'_>,
    ) -> Result<ConsumableOutput, TeeError>;

    /// Seal the provisioned key to the TEE measurement for persistence
    /// (REQ-TEE-V2-002). The raw key never appears in the output.
    ///
    /// # Errors
    /// [`TeeError::NoKey`] if nothing is provisioned.
    fn seal(&self, handle: KeyHandle) -> Result<SealedState, TeeError>;

    /// Unseal previously-sealed state after verifying attestation (REQ-TEE-V2-002).
    ///
    /// # Errors
    /// [`TeeError::AttestationFailed`] / [`TeeError::Unseal`].
    fn unseal(
        &mut self,
        sealed: &SealedState,
        quote: &AttestationQuote,
        policy: &AttestationPolicy,
        expected_nonce: &[u8],
        now_secs: u64,
    ) -> Result<KeyHandle, TeeError>;
}
