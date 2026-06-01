//! Token identifier (REQ-TOK-V2-001): unique, immutable, derived by SHA-256 from the
//! issuance pre-image, and the uniqueness/idempotency registry.

use crate::TokenError;
use bsv::{bytes_to_hex, double_sha256};
use std::collections::HashSet;

/// The token-id length in bytes (full 256 bits; never truncated).
pub const TOKEN_ID_LEN: usize = 32;

const ID_DOMAIN: &[u8] = b"RNFT/id/v1";

/// A token's unique, immutable identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TokenId([u8; TOKEN_ID_LEN]);

impl TokenId {
    /// Construct from raw bytes (e.g. when decoding an on-chain record).
    #[must_use]
    pub fn from_bytes(bytes: [u8; TOKEN_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// The raw 32-byte identifier.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; TOKEN_ID_LEN] {
        &self.0
    }

    /// Lower-hex rendering (display order), for the public token id.
    #[must_use]
    pub fn to_hex(&self) -> String {
        bytes_to_hex(&self.0)
    }
}

impl std::fmt::Debug for TokenId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TokenId({})", self.to_hex())
    }
}

/// Derive the token id from the issuance parameters (REQ-TOK-V2-001). Binding the
/// id to the issuer key, a chosen nonce, the key-graph reference, and the content
/// commitment makes it globally unique with overwhelming probability and immutable:
/// any change to these parameters is a different token. Re-deriving the same
/// parameters yields the same id (the basis for idempotent issuance).
#[must_use]
pub fn derive_token_id(
    issuer_pub: &[u8; 33],
    nonce: &[u8; 32],
    keygraph_ref: &[u8; 32],
    content_commitment: &[u8; 32],
) -> TokenId {
    let mut pre = Vec::with_capacity(ID_DOMAIN.len() + 33 + 32 + 32 + 32);
    pre.extend_from_slice(ID_DOMAIN);
    pre.extend_from_slice(issuer_pub);
    pre.extend_from_slice(nonce);
    pre.extend_from_slice(keygraph_ref);
    pre.extend_from_slice(content_commitment);
    TokenId(*double_sha256(&pre).internal())
}

/// Enforces token-id uniqueness and the "an id cannot be re-issued" rule
/// (REQ-TOK-V2-001/002). Tracks every id ever issued and the currently-live set.
#[derive(Debug, Default)]
pub struct TokenRegistry {
    ever: HashSet<[u8; TOKEN_ID_LEN]>,
    live: HashSet<[u8; TOKEN_ID_LEN]>,
}

impl TokenRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an issuance. Returns `Ok(true)` on first issuance, `Ok(false)` if the
    /// same live id is issued again (idempotent, REQ-TOK-V2-002), and
    /// `Err(ReissueRetired)` if a retired id is re-issued (REQ-TOK-V2-001).
    ///
    /// # Errors
    /// [`TokenError::ReissueRetired`] when a previously-retired id is re-issued.
    pub fn issue(&mut self, id: &TokenId) -> Result<bool, TokenError> {
        let bytes = *id.as_bytes();
        if self.live.contains(&bytes) {
            return Ok(false);
        }
        if self.ever.contains(&bytes) {
            return Err(TokenError::ReissueRetired);
        }
        self.ever.insert(bytes);
        self.live.insert(bytes);
        Ok(true)
    }

    /// Whether an id is currently live (issued and not retired).
    #[must_use]
    pub fn is_live(&self, id: &TokenId) -> bool {
        self.live.contains(id.as_bytes())
    }

    /// Retire a live id (burn). A retired id can never be re-issued.
    pub fn retire(&mut self, id: &TokenId) {
        self.live.remove(id.as_bytes());
    }
}
