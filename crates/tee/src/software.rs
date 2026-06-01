//! Software reference backend (offline tests/dev). It implements the full
//! backend-agnostic logic — attestation verification, key-never-leaves, gated
//! output, fail-closed eligibility, deterministic seal/unseal bound to the
//! measurement — so the security-relevant behaviour is exercised without hardware.
//!
//! IT IS NOT A HARDWARE SECURITY BOUNDARY: a real deployment uses a hardware backend
//! ([`crate::HardwareBackend`]). Here the "platform" attestation key and the
//! measurement-bound seal key are modelled in software; on real hardware these are
//! the vendor's. This distinction is documented in SECURITY.md and the crate docs.

use crate::attest::{
    sign_quote_body, verify_quote, AttestationPolicy, AttestationQuote, Measurement,
};
use crate::output::gate;
use crate::tee::{
    DecryptRequest, Eligibility, EligibilityEvidence, KeyHandle, SealedState, Tee, TeeError,
};
use crate::{Backend, ConsumableOutput};
use bsv::double_sha256;
use secmem::SecretBytes;
use v1_cipher::{open, seal, NONCE_LEN};

/// The software reference TEE. Holds the provisioned decryption capability privately;
/// there is no method that returns it.
#[derive(Debug)]
pub struct SoftwareTee {
    backend: Backend,
    measurement: [u8; 32],
    attest_root_priv: SecretBytes,
    seal_key: SecretBytes,
    key: Option<SecretBytes>,
    next_handle: u64,
    now: u64,
}

fn derive_seal_key(measurement: &[u8; 32]) -> SecretBytes {
    let mut pre = b"RNFT/tee-seal/v1".to_vec();
    pre.extend_from_slice(measurement);
    SecretBytes::from_slice(double_sha256(&pre).internal())
}

fn derive_seal_nonce(measurement: &[u8; 32], key: &[u8]) -> [u8; NONCE_LEN] {
    let mut pre = b"RNFT/seal-nonce/v1".to_vec();
    pre.extend_from_slice(measurement);
    pre.extend_from_slice(key);
    let digest = double_sha256(&pre);
    let mut nonce = [0u8; NONCE_LEN];
    if let Some(src) = digest.internal().get(..NONCE_LEN) {
        nonce.copy_from_slice(src);
    }
    nonce
}

impl SoftwareTee {
    /// Construct a software reference TEE for `backend`, reporting `measurement`, with
    /// `attest_root_priv` as the platform attestation signing key.
    ///
    /// # Errors
    /// [`TeeError::BadLength`] if the attestation key is not 32 bytes.
    pub fn new(
        backend: Backend,
        measurement: [u8; 32],
        attest_root_priv: SecretBytes,
    ) -> Result<Self, TeeError> {
        if attest_root_priv.len() != 32 {
            return Err(TeeError::BadLength);
        }
        Ok(Self {
            backend,
            measurement,
            attest_root_priv,
            seal_key: derive_seal_key(&measurement),
            key: None,
            next_handle: 1,
            now: 0,
        })
    }

    /// Set the platform clock used to stamp attestation quotes (test/dev control).
    pub fn set_clock(&mut self, now_secs: u64) {
        self.now = now_secs;
    }

    fn root_priv(&self) -> Result<[u8; 32], TeeError> {
        self.attest_root_priv
            .expose()
            .try_into()
            .map_err(|_| TeeError::BadLength)
    }

    fn fresh_handle(&mut self) -> KeyHandle {
        let h = KeyHandle(self.next_handle);
        self.next_handle = self.next_handle.saturating_add(1);
        h
    }
}

impl Tee for SoftwareTee {
    fn backend(&self) -> Backend {
        self.backend
    }

    fn attest(&self, nonce: &[u8]) -> Result<AttestationQuote, TeeError> {
        let mut quote = AttestationQuote {
            backend: self.backend,
            measurement: Measurement(self.measurement),
            nonce: nonce.to_vec(),
            issued_at: self.now,
            signature: Vec::new(),
        };
        quote.signature = sign_quote_body(&self.root_priv()?, &quote.body())?;
        Ok(quote)
    }

    fn provision_key(
        &mut self,
        key: SecretBytes,
        quote: &AttestationQuote,
        policy: &AttestationPolicy,
        expected_nonce: &[u8],
        now_secs: u64,
    ) -> Result<KeyHandle, TeeError> {
        verify_quote(quote, policy, expected_nonce, now_secs)?;
        if key.len() != 32 {
            return Err(TeeError::BadLength);
        }
        self.key = Some(key);
        Ok(self.fresh_handle())
    }

    fn check_eligibility(
        &self,
        _handle: KeyHandle,
        evidence: &EligibilityEvidence,
        staleness_bound_secs: u64,
    ) -> Result<Eligibility, TeeError> {
        if self.key.is_none() {
            return Err(TeeError::NoKey);
        }
        if !evidence.chain_reachable {
            return Err(TeeError::ChainUnreachable);
        }
        if !evidence.spv_verified {
            return Err(TeeError::ForgedEligibility);
        }
        if evidence.age_secs > staleness_bound_secs {
            return Err(TeeError::NotEligible);
        }
        if evidence.eligible {
            Ok(Eligibility::Eligible)
        } else {
            Ok(Eligibility::Denied)
        }
    }

    fn decrypt_gated(
        &self,
        _handle: KeyHandle,
        request: &DecryptRequest<'_>,
    ) -> Result<ConsumableOutput, TeeError> {
        let key = self.key.as_ref().ok_or(TeeError::NoKey)?;
        let plaintext = open(
            key.expose(),
            &request.nonce,
            request.ciphertext,
            request.aad,
        )
        .map_err(|_| TeeError::Decrypt)?;
        Ok(gate(request.policy, plaintext.expose()))
    }

    fn seal(&self, _handle: KeyHandle) -> Result<SealedState, TeeError> {
        let key = self.key.as_ref().ok_or(TeeError::NoKey)?;
        let nonce = derive_seal_nonce(&self.measurement, key.expose());
        let ct = seal(
            self.seal_key.expose(),
            &nonce,
            key.expose(),
            &self.measurement,
        )
        .map_err(|_| TeeError::Decrypt)?;
        let mut wrapped = nonce.to_vec();
        wrapped.extend_from_slice(&ct);
        Ok(SealedState {
            backend: self.backend,
            measurement: self.measurement,
            wrapped,
        })
    }

    fn unseal(
        &mut self,
        sealed: &SealedState,
        quote: &AttestationQuote,
        policy: &AttestationPolicy,
        expected_nonce: &[u8],
        now_secs: u64,
    ) -> Result<KeyHandle, TeeError> {
        verify_quote(quote, policy, expected_nonce, now_secs)?;
        if sealed.measurement != self.measurement {
            return Err(TeeError::Unseal);
        }
        let nonce_slice = sealed.wrapped.get(..NONCE_LEN).ok_or(TeeError::Unseal)?;
        let ct = sealed.wrapped.get(NONCE_LEN..).ok_or(TeeError::Unseal)?;
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(nonce_slice);
        let key = open(self.seal_key.expose(), &nonce, ct, &self.measurement)
            .map_err(|_| TeeError::Unseal)?;
        self.key = Some(key);
        Ok(self.fresh_handle())
    }
}
