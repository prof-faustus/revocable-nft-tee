//! Canonical token metadata record (REQ-TOK-V2-002, REQ-TOK-V2-011). One versioned,
//! fixed-order binary structure carried in an OP_FALSE OP_RETURN data output of each
//! lineage transaction, so any indexer reconstructs identical token state from the
//! chain alone. Confidential material never appears here — only public token state.

use crate::content::CONTENT_COMMITMENT_LEN;
use crate::id::TokenId;
use crate::TokenError;

const MAGIC: [u8; 4] = *b"RNFT";
const VERSION: u8 = 1;
const OWNER_LEN: usize = 33;

/// The lineage transaction class a record belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordKind {
    /// Issuance (mint).
    Issue,
    /// Ownership transfer.
    Transfer,
    /// Burn / retire.
    Burn,
}

impl RecordKind {
    fn to_byte(self) -> u8 {
        match self {
            Self::Issue => 0,
            Self::Transfer => 1,
            Self::Burn => 2,
        }
    }
    fn from_byte(b: u8) -> Result<Self, TokenError> {
        match b {
            0 => Ok(Self::Issue),
            1 => Ok(Self::Transfer),
            2 => Ok(Self::Burn),
            _ => Err(TokenError::MalformedRecord),
        }
    }
}

/// Whether the ciphertext is carried on-chain or by external content-addressable
/// reference (REQ-DEP/CTO carriage choice). The commitment binds it either way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carriage {
    /// Ciphertext stored off-chain; only the commitment is on-chain.
    External,
    /// Ciphertext stored on-chain in a data output.
    OnChain,
}

impl Carriage {
    fn to_byte(self) -> u8 {
        match self {
            Self::External => 0,
            Self::OnChain => 1,
        }
    }
    fn from_byte(b: u8) -> Result<Self, TokenError> {
        match b {
            0 => Ok(Self::External),
            1 => Ok(Self::OnChain),
            _ => Err(TokenError::MalformedRecord),
        }
    }
}

/// The public token state carried by one lineage transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenRecord {
    /// Which lineage class this record is.
    pub kind: RecordKind,
    /// The immutable token id.
    pub token_id: TokenId,
    /// The current owner public key (compressed). All-zero on burn (no successor).
    pub owner: [u8; OWNER_LEN],
    /// The content-encryption scheme id.
    pub content_scheme: u32,
    /// The v1 broadcast key-graph reference that gates the content.
    pub keygraph_ref: [u8; 32],
    /// The content commitment binding the ciphertext.
    pub content_commitment: [u8; CONTENT_COMMITMENT_LEN],
    /// Where the ciphertext is carried.
    pub carriage: Carriage,
    /// The state sequence (0 = issuance, increments per transfer).
    pub seq: u32,
    /// A short human title (public).
    pub title: String,
}

impl TokenRecord {
    /// Encode to the canonical on-chain payload.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let title = self.title.as_bytes();
        let title_len = u16::try_from(title.len()).unwrap_or(u16::MAX);
        let mut out = Vec::new();
        out.extend_from_slice(&MAGIC);
        out.push(VERSION);
        out.push(self.kind.to_byte());
        out.extend_from_slice(self.token_id.as_bytes());
        out.extend_from_slice(&self.owner);
        out.extend_from_slice(&self.content_scheme.to_be_bytes());
        out.extend_from_slice(&self.keygraph_ref);
        out.extend_from_slice(&self.content_commitment);
        out.push(self.carriage.to_byte());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&title_len.to_be_bytes());
        out.extend_from_slice(title.get(..usize::from(title_len)).unwrap_or(title));
        out
    }

    /// Decode from a canonical on-chain payload.
    ///
    /// # Errors
    /// [`TokenError::MalformedRecord`] on bad magic/version, truncation, or trailing
    /// bytes.
    pub fn decode(buf: &[u8]) -> Result<Self, TokenError> {
        let mut r = Reader::new(buf);
        if r.take(4)? != MAGIC {
            return Err(TokenError::MalformedRecord);
        }
        if r.byte()? != VERSION {
            return Err(TokenError::MalformedRecord);
        }
        let kind = RecordKind::from_byte(r.byte()?)?;
        let token_id = TokenId::from_bytes(r.array32()?);
        let owner = r.array33()?;
        let content_scheme = u32::from_be_bytes(r.array4()?);
        let keygraph_ref = r.array32()?;
        let content_commitment = r.array32()?;
        let carriage = Carriage::from_byte(r.byte()?)?;
        let seq = u32::from_be_bytes(r.array4()?);
        let title_len = usize::from(u16::from_be_bytes(r.array2()?));
        let title_bytes = r.take(title_len)?;
        let title =
            String::from_utf8(title_bytes.to_vec()).map_err(|_| TokenError::MalformedRecord)?;
        if !r.is_empty() {
            return Err(TokenError::MalformedRecord);
        }
        Ok(Self {
            kind,
            token_id,
            owner,
            content_scheme,
            keygraph_ref,
            content_commitment,
            carriage,
            seq,
            title,
        })
    }
}

/// A bounds-checked forward reader (no indexing panics on untrusted input).
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], TokenError> {
        let end = self.pos.checked_add(n).ok_or(TokenError::MalformedRecord)?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(TokenError::MalformedRecord)?;
        self.pos = end;
        Ok(slice)
    }
    fn byte(&mut self) -> Result<u8, TokenError> {
        self.take(1)?
            .first()
            .copied()
            .ok_or(TokenError::MalformedRecord)
    }
    fn array2(&mut self) -> Result<[u8; 2], TokenError> {
        self.take(2)?
            .try_into()
            .map_err(|_| TokenError::MalformedRecord)
    }
    fn array4(&mut self) -> Result<[u8; 4], TokenError> {
        self.take(4)?
            .try_into()
            .map_err(|_| TokenError::MalformedRecord)
    }
    fn array32(&mut self) -> Result<[u8; 32], TokenError> {
        self.take(32)?
            .try_into()
            .map_err(|_| TokenError::MalformedRecord)
    }
    fn array33(&mut self) -> Result<[u8; 33], TokenError> {
        self.take(33)?
            .try_into()
            .map_err(|_| TokenError::MalformedRecord)
    }
    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }
}
