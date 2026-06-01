//! Chain-reconstructable token state (REQ-TOK-V2-011/012). Token state — id, current
//! owner, retirement — is a pure function of the on-chain lineage: each lineage
//! transaction carries a `TokenRecord` data output, and folding them in order yields
//! the identical current state on any indexer, with no secret material involved.

use crate::content::CONTENT_COMMITMENT_LEN;
use crate::id::TokenId;
use crate::metadata::{RecordKind, TokenRecord};
use crate::TokenError;
use bsv::{parse_data_carrier, Transaction};

/// The reconstructed public state of a token. Every field is public and verifiable
/// by anyone without any key (REQ-TOK-V2-012); only the content is gated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenState {
    /// The immutable token id.
    pub token_id: TokenId,
    /// The current owner public key (compressed); all-zero once retired.
    pub owner: [u8; 33],
    /// Whether the token has been burned/retired.
    pub retired: bool,
    /// The current state sequence.
    pub seq: u32,
    /// The v1 broadcast key-graph reference gating the content.
    pub keygraph_ref: [u8; 32],
    /// The content commitment.
    pub content_commitment: [u8; CONTENT_COMMITMENT_LEN],
    /// The content-encryption scheme id.
    pub content_scheme: u32,
    /// The public title.
    pub title: String,
}

impl TokenState {
    fn from_issue(rec: TokenRecord) -> Self {
        Self {
            token_id: rec.token_id,
            owner: rec.owner,
            retired: false,
            seq: rec.seq,
            keygraph_ref: rec.keygraph_ref,
            content_commitment: rec.content_commitment,
            content_scheme: rec.content_scheme,
            title: rec.title,
        }
    }
}

/// Extract the token record from a transaction's data outputs, if present.
#[must_use]
pub fn token_record_from_tx(tx: &Transaction) -> Option<TokenRecord> {
    for out in &tx.outputs {
        if let Ok(payload) = parse_data_carrier(&out.locking_script) {
            if let Ok(rec) = TokenRecord::decode(&payload) {
                return Some(rec);
            }
        }
    }
    None
}

/// Reconstruct token state from its ordered lineage (REQ-TOK-V2-011). The lineage
/// MUST begin at exactly one issuance, carry a constant token id, and apply only
/// legal transitions; otherwise the lineage is inconsistent.
///
/// # Errors
/// [`TokenError::InconsistentLineage`] if the lineage does not begin at issuance,
/// re-issues, changes id, or transfers a retired token.
pub fn reconstruct_state(lineage: &[Transaction]) -> Result<TokenState, TokenError> {
    let mut state: Option<TokenState> = None;
    for tx in lineage {
        let rec = match token_record_from_tx(tx) {
            Some(r) => r,
            None => continue,
        };
        state = Some(apply(state, rec)?);
    }
    state.ok_or(TokenError::InconsistentLineage)
}

fn apply(state: Option<TokenState>, rec: TokenRecord) -> Result<TokenState, TokenError> {
    match (state, rec.kind) {
        (None, RecordKind::Issue) => Ok(TokenState::from_issue(rec)),
        (None, _) => Err(TokenError::InconsistentLineage),
        (Some(_), RecordKind::Issue) => Err(TokenError::InconsistentLineage),
        (Some(mut s), RecordKind::Transfer) => {
            if rec.token_id != s.token_id || s.retired {
                return Err(TokenError::InconsistentLineage);
            }
            s.owner = rec.owner;
            s.seq = rec.seq;
            Ok(s)
        }
        (Some(mut s), RecordKind::Burn) => {
            if rec.token_id != s.token_id {
                return Err(TokenError::InconsistentLineage);
            }
            s.retired = true;
            s.owner = [0u8; 33];
            s.seq = rec.seq;
            Ok(s)
        }
    }
}
