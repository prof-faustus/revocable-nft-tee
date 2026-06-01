#![forbid(unsafe_code)]
//! `token`: a non-fungible token over BSV (REQ-TOK-V2). A token has a unique,
//! immutable identifier, an issuance transaction, a current-owner binding to a
//! secp256k1 public key, and a provenance chain of signed transfers back to
//! issuance. Its decryptable content exists **only as ciphertext** (encrypted under
//! the v1 GB message-encryption-key supplied by the broadcast layer); no plaintext
//! or personal data is ever written on-chain. Burn crypto-shreds the content key.
//!
//! This crate consumes v1 unmodified: `bsv` (transactions, data carrier, sighash,
//! P2PKH), `ckd` (low-S + RFC-6979 signing — the same seam v1 uses for every
//! on-chain signature), `cipher` (AEAD), `secmem` (secret containers), and `kst`
//! (crypto-shred). It re-implements none of them.

mod content;
mod id;
mod metadata;
mod state;
mod tx;

pub use content::{
    commit_content, content_data_output, decrypt_content, encrypt_content, EncryptedContent,
    CONTENT_COMMITMENT_LEN,
};
pub use id::{derive_token_id, TokenId, TokenRegistry, TOKEN_ID_LEN};
pub use metadata::{Carriage, RecordKind, TokenRecord};
pub use state::{reconstruct_state, token_record_from_tx, TokenState};
pub use tx::{
    build_burn, build_issuance, build_transfer, crypto_shred, owner_locking_script, validate_spend,
    OwnerOutput, DUST,
};

/// The canonical error taxonomy for the token crate. No variant carries secret
/// material (REQ-SEC-V2-031): errors name a condition, never a key or plaintext.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TokenError {
    /// A fixed-length field had the wrong length.
    #[error("bad field length")]
    BadLength,
    /// A private or public key had the wrong length.
    #[error("bad key length")]
    KeyLen,
    /// Canonical metadata failed to decode (bad magic/version/truncation).
    #[error("malformed token record")]
    MalformedRecord,
    /// AEAD encryption/decryption failed (tamper, wrong key, or wrong aad).
    #[error("content cipher failure")]
    Cipher,
    /// The decrypted content did not open the recorded commitment.
    #[error("content commitment mismatch")]
    CommitmentMismatch,
    /// A write destined for the chain contained cleartext content.
    #[error("cleartext content refused on the on-chain write path")]
    CleartextRefused,
    /// The spend was authorised by a key other than the current owner.
    #[error("spend not authorised by the current owner")]
    WrongSigner,
    /// A transaction was malformed for token purposes (missing/!expected output).
    #[error("malformed token transaction")]
    MalformedTx,
    /// An id was re-issued after retirement (ids cannot be re-issued).
    #[error("token id cannot be re-issued")]
    ReissueRetired,
    /// The lineage did not start at a single issuance or had inconsistent ids.
    #[error("inconsistent token lineage")]
    InconsistentLineage,
    /// A v1 keystore operation failed (e.g. crypto-shred).
    #[error("keystore operation failed")]
    KeyStore,
}
