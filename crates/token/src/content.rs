//! Token content (REQ-TOK-V2-010, REQ-SEC-V2-007): the decryptable content exists
//! ONLY as ciphertext, encrypted under the v1 GB message-encryption-key. A content
//! commitment binds the ciphertext (`SHA-256d(nonce || ciphertext)`); the on-chain
//! write path carries only ciphertext or the commitment, never cleartext.

use crate::TokenError;
use bsv::{build_data_carrier, double_sha256, TxOut};
use secmem::SecretBytes;
use v1_cipher::{open, seal, NONCE_LEN};

/// The content-commitment length in bytes.
pub const CONTENT_COMMITMENT_LEN: usize = 32;

/// Encrypted token content with the nonce and the binding commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedContent {
    /// The AEAD nonce.
    pub nonce: [u8; NONCE_LEN],
    /// The ciphertext-with-tag bytes.
    pub ciphertext: Vec<u8>,
    /// `SHA-256d(nonce || ciphertext)` — binds the ciphertext (rehash-verifiable).
    pub commitment: [u8; CONTENT_COMMITMENT_LEN],
}

/// The content commitment over a nonce and ciphertext.
#[must_use]
pub fn commit_content(nonce: &[u8; NONCE_LEN], ciphertext: &[u8]) -> [u8; CONTENT_COMMITMENT_LEN] {
    let mut pre = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    pre.extend_from_slice(nonce);
    pre.extend_from_slice(ciphertext);
    *double_sha256(&pre).internal()
}

/// Encrypt content under the v1 GB message-encryption-key (REQ-TOK-V2-010). The key
/// is the broadcast layer's per-graph message key; the caller guarantees nonce
/// uniqueness for the key. Returns ciphertext + the binding commitment.
///
/// # Errors
/// [`TokenError::KeyLen`] if the key is not 32 bytes; [`TokenError::Cipher`] on AEAD
/// failure.
pub fn encrypt_content(
    message_key: &SecretBytes,
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<EncryptedContent, TokenError> {
    if message_key.len() != 32 {
        return Err(TokenError::KeyLen);
    }
    let ciphertext =
        seal(message_key.expose(), nonce, plaintext, aad).map_err(|_| TokenError::Cipher)?;
    let commitment = commit_content(nonce, &ciphertext);
    Ok(EncryptedContent {
        nonce: *nonce,
        ciphertext,
        commitment,
    })
}

/// Decrypt content, first verifying the commitment binds the ciphertext, then the
/// AEAD tag. Returns the plaintext as a zeroizing secret.
///
/// # Errors
/// [`TokenError::CommitmentMismatch`] if the commitment does not bind the ciphertext;
/// [`TokenError::Cipher`] on AEAD failure.
pub fn decrypt_content(
    message_key: &SecretBytes,
    content: &EncryptedContent,
    aad: &[u8],
) -> Result<SecretBytes, TokenError> {
    if message_key.len() != 32 {
        return Err(TokenError::KeyLen);
    }
    if commit_content(&content.nonce, &content.ciphertext) != content.commitment {
        return Err(TokenError::CommitmentMismatch);
    }
    open(
        message_key.expose(),
        &content.nonce,
        &content.ciphertext,
        aad,
    )
    .map_err(|_| TokenError::Cipher)
}

/// Build the on-chain content data output (OP_FALSE OP_RETURN carrying
/// `nonce || ciphertext`). Refuses to emit if the supplied `plaintext` would appear
/// on-chain — the write path carries only ciphertext (REQ-TOK-V2-010).
///
/// # Errors
/// [`TokenError::CleartextRefused`] if the plaintext is detectable in the payload.
pub fn content_data_output(
    content: &EncryptedContent,
    plaintext: &[u8],
) -> Result<TxOut, TokenError> {
    let mut payload = Vec::with_capacity(NONCE_LEN + content.ciphertext.len());
    payload.extend_from_slice(&content.nonce);
    payload.extend_from_slice(&content.ciphertext);
    if !plaintext.is_empty() && payload.windows(plaintext.len()).any(|w| w == plaintext) {
        return Err(TokenError::CleartextRefused);
    }
    Ok(build_data_carrier(&payload))
}
