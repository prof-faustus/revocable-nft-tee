//! Remote attestation (REQ-ATT-V2-001/002/003). A quote proves the genuine, expected
//! enclave/VM measurement is running. Verification is fail-closed and checks: the
//! measurement matches the audited/published one, the quote is fresh (nonce-bound),
//! within its bounded validity, and signed by the attestation root. The quote body
//! and expected measurement are recorded so a third party can independently verify
//! which code was attested. The signature seam is the v1 `ckd` low-S/RFC-6979 verify.

use crate::{Backend, TeeError};
use bsv::double_sha256;

/// The code measurement of an attested enclave/VM (32-byte hash).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Measurement(pub [u8; 32]);

impl Measurement {
    /// A measurement standing for an audited code identity (hash of its identifier).
    #[must_use]
    pub fn of(code_identity: &[u8]) -> Self {
        Self(*double_sha256(code_identity).internal())
    }
    /// The raw bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A remote-attestation quote. In a real backend the signature is the vendor's
/// (DCAP for SGX/TDX, SEV-SNP report, the HSM's attestation); the verification logic
/// here is backend-agnostic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationQuote {
    /// The backend that produced the quote.
    pub backend: Backend,
    /// The measurement of the running code.
    pub measurement: Measurement,
    /// The freshness nonce the verifier supplied.
    pub nonce: Vec<u8>,
    /// Unix seconds the quote was issued.
    pub issued_at: u64,
    /// Signature over the canonical quote body by the attestation root.
    pub signature: Vec<u8>,
}

impl AttestationQuote {
    /// The canonical body that is signed/verified.
    #[must_use]
    pub fn body(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.push(self.backend.to_byte());
        b.extend_from_slice(self.measurement.bytes());
        let nonce_len = u16::try_from(self.nonce.len()).unwrap_or(u16::MAX);
        b.extend_from_slice(&nonce_len.to_be_bytes());
        b.extend_from_slice(
            self.nonce
                .get(..usize::from(nonce_len))
                .unwrap_or(&self.nonce),
        );
        b.extend_from_slice(&self.issued_at.to_be_bytes());
        b
    }
}

/// The policy a verifier checks a quote against (REQ-ATT-V2-001).
#[derive(Clone, Debug)]
pub struct AttestationPolicy {
    /// The audited/published measurement the running code MUST match.
    pub expected_measurement: Measurement,
    /// The attestation root verifying key (compressed secp256k1).
    pub root_pubkey: [u8; 33],
    /// The maximum age (seconds) a quote may have (bounded validity).
    pub max_age_secs: u64,
}

/// Sign a quote body with the attestation root key (the platform's role; used by the
/// software reference backend and by tests). Returns the DER signature.
///
/// # Errors
/// [`TeeError::BadLength`] if the key is not 32 bytes; [`TeeError::AttestationFailed`]
/// on a signing failure.
pub fn sign_quote_body(root_priv: &[u8; 32], body: &[u8]) -> Result<Vec<u8>, TeeError> {
    ckd::sign_prehash_der(root_priv, double_sha256(body).internal())
        .map_err(|_| TeeError::AttestationFailed)
}

/// Verify a quote fail-closed (REQ-ATT-V2-001/003): measurement matches, nonce is the
/// expected fresh one, the quote is within its validity window, and the signature is
/// valid under the attestation root. Any failure returns [`TeeError::AttestationFailed`].
///
/// # Errors
/// [`TeeError::AttestationFailed`] on any check failure.
pub fn verify_quote(
    quote: &AttestationQuote,
    policy: &AttestationPolicy,
    expected_nonce: &[u8],
    now_secs: u64,
) -> Result<(), TeeError> {
    if quote.measurement != policy.expected_measurement {
        return Err(TeeError::AttestationFailed);
    }
    if quote.nonce.as_slice() != expected_nonce {
        return Err(TeeError::AttestationFailed);
    }
    // Reject a future-dated quote and one older than the bound (replay/expiry).
    if quote.issued_at > now_secs {
        return Err(TeeError::AttestationFailed);
    }
    if now_secs.saturating_sub(quote.issued_at) > policy.max_age_secs {
        return Err(TeeError::AttestationFailed);
    }
    let body = quote.body();
    if ckd::verify_der_prehash(
        &policy.root_pubkey,
        double_sha256(&body).internal(),
        &quote.signature,
    ) {
        Ok(())
    } else {
        Err(TeeError::AttestationFailed)
    }
}
