//! Two-enclave bulk-content split (REQ-TEEH-V2-004). For large (media) content the
//! tee-hsm custody enclave does NOT bulk-decrypt; it unwraps the per-asset content
//! key and releases it ONLY into a co-attested confidential-compute boundary (a
//! SEV-SNP/TDX CVM), encrypted to that enclave's public key after verifying its
//! attestation. The content key passes only enclave-to-enclave under mutual
//! attestation; the holder never receives it and the bulk plaintext never leaves the
//! CVM. This is the honest split: a KMS enclave is for custody/short ops, a
//! confidential-compute boundary is for bulk media — both are in the trust base.

use crate::attest::{verify_quote, AttestationPolicy, AttestationQuote};
use crate::TeeError;
use secmem::SecretBytes;
use v1_cipher::{ecies_decrypt, ecies_encrypt, EciesCiphertext};

const HANDOFF_AAD: &[u8] = b"RNFT/bulk-handoff/v1";

/// Release the content key from the custody enclave INTO the co-attested bulk enclave
/// (REQ-TEEH-V2-004). The bulk enclave's attestation is verified first (mutual
/// attestation); the key is then ECIES-encrypted to the bulk enclave's public key, so
/// only that enclave can recover it. The holder never receives the key.
///
/// # Errors
/// [`TeeError::AttestationFailed`] if the bulk enclave's quote does not verify;
/// [`TeeError::BadLength`] if the key is not 32 bytes; [`TeeError::Decrypt`] on a
/// cipher failure.
pub fn release_to_bulk_enclave(
    content_key: &SecretBytes,
    bulk_enclave_pub: &[u8; 33],
    bulk_quote: &AttestationQuote,
    bulk_policy: &AttestationPolicy,
    expected_nonce: &[u8],
    now_secs: u64,
) -> Result<EciesCiphertext, TeeError> {
    verify_quote(bulk_quote, bulk_policy, expected_nonce, now_secs)?;
    if content_key.len() != 32 {
        return Err(TeeError::BadLength);
    }
    ecies_encrypt(bulk_enclave_pub, content_key.expose(), HANDOFF_AAD)
        .map_err(|_| TeeError::Decrypt)
}

/// Recover the content key inside the bulk enclave (REQ-TEEH-V2-004). Only the holder
/// of the bulk enclave's private key can unwrap; any other party (including the
/// content holder) cannot.
///
/// # Errors
/// [`TeeError::Decrypt`] if the wrap was not sealed to this enclave's key.
pub fn receive_in_bulk_enclave(
    bulk_enclave_priv: &SecretBytes,
    wrapped: &EciesCiphertext,
) -> Result<SecretBytes, TeeError> {
    ecies_decrypt(bulk_enclave_priv.expose(), wrapped, HANDOFF_AAD).map_err(|_| TeeError::Decrypt)
}
