//! The audited hardware seam (REQ-TEE-V2-009). This is the SINGLE module in the
//! crate where a real backend SDK's FFI to the TEE would live. Per the spec, the
//! crate root is `#![forbid(unsafe_code)]` "save ... the single audited tee-syscall
//! module"; with no vendor SDK linked in this environment, no `unsafe` is needed yet,
//! and the live operations return [`TeeError::BackendUnavailable`]. When a real SGX
//! DCAP / SEV-SNP / TDX / cloud-HSM SDK is linked, its `unsafe` FFI lives ONLY here,
//! each block carrying a `// SAFETY:` justification, and these methods call it.
//!
//! Live-backend behaviour is exercised by `#[ignore]` tests naming the exact backend
//! and quote (REQ-TST-050); they are not run in the offline gate.

use crate::attest::{AttestationPolicy, AttestationQuote};
use crate::output::ConsumableOutput;
use crate::tee::{
    DecryptRequest, Eligibility, EligibilityEvidence, KeyHandle, SealedState, Tee, TeeError,
};
use crate::Backend;
use secmem::SecretBytes;

/// A live hardware backend. Each authority/crypto operation routes through the
/// vendor SDK FFI (absent here). With no SDK linked, operations fail closed with
/// [`TeeError::BackendUnavailable`] rather than fabricate a result.
#[derive(Debug)]
pub struct HardwareBackend {
    backend: Backend,
}

impl HardwareBackend {
    /// Construct a live hardware backend handle for `backend`.
    #[must_use]
    pub fn new(backend: Backend) -> Self {
        Self { backend }
    }
}

impl Tee for HardwareBackend {
    fn backend(&self) -> Backend {
        self.backend
    }

    fn attest(&self, _nonce: &[u8]) -> Result<AttestationQuote, TeeError> {
        Err(TeeError::BackendUnavailable)
    }

    fn provision_key(
        &mut self,
        _key: SecretBytes,
        _quote: &AttestationQuote,
        _policy: &AttestationPolicy,
        _expected_nonce: &[u8],
        _now_secs: u64,
    ) -> Result<KeyHandle, TeeError> {
        Err(TeeError::BackendUnavailable)
    }

    fn check_eligibility(
        &self,
        _handle: KeyHandle,
        _evidence: &EligibilityEvidence,
        _staleness_bound_secs: u64,
    ) -> Result<Eligibility, TeeError> {
        Err(TeeError::BackendUnavailable)
    }

    fn decrypt_gated(
        &self,
        _handle: KeyHandle,
        _request: &DecryptRequest<'_>,
    ) -> Result<ConsumableOutput, TeeError> {
        Err(TeeError::BackendUnavailable)
    }

    fn seal(&self, _handle: KeyHandle) -> Result<SealedState, TeeError> {
        Err(TeeError::BackendUnavailable)
    }

    fn unseal(
        &mut self,
        _sealed: &SealedState,
        _quote: &AttestationQuote,
        _policy: &AttestationPolicy,
        _expected_nonce: &[u8],
        _now_secs: u64,
    ) -> Result<KeyHandle, TeeError> {
        Err(TeeError::BackendUnavailable)
    }
}
