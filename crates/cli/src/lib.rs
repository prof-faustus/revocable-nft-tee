#![forbid(unsafe_code)]
//! The v2 reference driver: a working end-to-end lifecycle over the rnft flows
//! (mint → access[granted] → revoke → access[denied] → burn). It is a real program,
//! not a stub; the binary in `main.rs` invokes [`run_lifecycle`]. Live BSV-node and
//! live-TEE-hardware paths are out of scope here (covered by `#[ignore]` tests in the
//! library crates); this driver uses the offline reference TEE and the genuine v1
//! block-181 SPV fixture.

use bsv::{HeaderChain, NodeClient, OfflineNodeClient, OutPoint, Txid};
use kst::{EncryptedFileKeyStore, KeyStore};
use rnft::{
    access, burn, forward_revoke, mint, AccessParams, AccessResult, DenialReason, MintOutcome,
    MintParams, Session,
};
use secmem::SecretBytes;
use tee::{AttestationPolicy, Backend, Measurement, OutputForm, OutputPolicy, SoftwareTee};
use token::{Carriage, EncryptedContent, OwnerOutput, RecordKind, TokenRecord};

const BLOCK_181_T0: &str = "8347cee4a1cb5ad1bb0d92e86e6612dbf6cfc7649c9964f210d4069b426e720a";
const HEADER_TIME: u64 = 1_231_740_133;
const MSG_KEY: [u8; 32] = [0x11u8; 32];

/// A structured report of the lifecycle run (testable).
#[derive(Debug, PartialEq, Eq)]
pub struct LifecycleReport {
    /// The minted token id (hex).
    pub token_id: String,
    /// Whether the eligible member's access was granted.
    pub member_access_granted: bool,
    /// Number of bytes in the gated output the member received.
    pub gated_output_len: usize,
    /// The denial reason the revoked holder received.
    pub revoked_denial: DenialReason,
    /// Whether the content key was crypto-shredded by burn.
    pub content_key_shredded: bool,
}

/// The error type for the driver.
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    /// An rnft flow failed.
    #[error("flow error: {0}")]
    Flow(#[from] rnft::RnftError),
    /// A token operation failed.
    #[error("token error: {0}")]
    Token(#[from] token::TokenError),
    /// A keystore/setup error.
    #[error("setup error: {0}")]
    Setup(String),
}

fn keypair(label: &[u8]) -> Result<([u8; 33], SecretBytes), CliError> {
    let xp =
        ckd::XPriv::from_seed(&bsv::sha256(label)).map_err(|_| CliError::Setup("seed".into()))?;
    let pubk = xp
        .public_key_compressed()
        .map_err(|_| CliError::Setup("pub".into()))?;
    Ok((pubk, SecretBytes::from_slice(xp.private_key_bytes())))
}

fn fixture() -> Result<(OfflineNodeClient, HeaderChain, Txid), CliError> {
    let node =
        OfflineNodeClient::with_block_181().map_err(|_| CliError::Setup("fixture".into()))?;
    let header = node
        .header_by_height(181)
        .map_err(|_| CliError::Setup("header".into()))?;
    let mut chain = HeaderChain::new(181);
    chain
        .add(header)
        .map_err(|_| CliError::Setup("chain".into()))?;
    let txid = Txid::from_display_hex(BLOCK_181_T0).map_err(|_| CliError::Setup("txid".into()))?;
    Ok((node, chain, txid))
}

fn make_tee(now: u64) -> Result<(SoftwareTee, AttestationPolicy), CliError> {
    let (root_pub, root_priv) = keypair(b"attestation-root")?;
    let measurement = Measurement::of(b"rnft-reference-enclave").0;
    let mut t = SoftwareTee::new(Backend::TeeHsm, measurement, root_priv)
        .map_err(|_| CliError::Setup("tee".into()))?;
    t.set_clock(now);
    let policy = AttestationPolicy {
        expected_measurement: Measurement(measurement),
        root_pubkey: root_pub,
        max_age_secs: 300,
    };
    Ok((t, policy))
}

fn do_mint(owner: [u8; 33]) -> Result<MintOutcome, CliError> {
    let message_key = SecretBytes::from_slice(&MSG_KEY);
    let plaintext = b"the full confidential asset, larger than the gated output window";
    Ok(mint(MintParams {
        funding: Vec::new(),
        owner_pub: owner,
        message_key: &message_key,
        content_nonce: [3u8; 12],
        plaintext,
        aad: b"aad",
        token_nonce: [5u8; 32],
        keygraph_ref: [9u8; 32],
        title: "Reference Asset".to_owned(),
        members: vec![1, 2],
    })?)
}

struct AccessCtx<'a> {
    node: &'a OfflineNodeClient,
    chain: &'a HeaderChain,
    txid: &'a Txid,
    now: u64,
}

fn run_access(
    ctx: &AccessCtx<'_>,
    holder: u64,
    session: &Session,
    content: &EncryptedContent,
) -> Result<AccessResult, CliError> {
    let (mut t, policy) = make_tee(ctx.now)?;
    let op = OutputPolicy {
        form: OutputForm::Frame,
        max_bytes: 16,
    };
    let res = access(
        &mut t,
        AccessParams {
            capability: SecretBytes::from_slice(&MSG_KEY),
            attest_nonce: b"n",
            attest_policy: &policy,
            now_secs: ctx.now,
            node: ctx.node,
            chain: ctx.chain,
            state_txid: ctx.txid,
            holder,
            session,
            staleness_secs: 60,
            content_nonce: content.nonce,
            ciphertext: &content.ciphertext,
            content_aad: b"aad",
            out_policy: &op,
        },
    )?;
    Ok(res)
}

fn do_burn(
    owner: [u8; 33],
    owner_sk: &SecretBytes,
    minted: &MintOutcome,
) -> Result<bool, CliError> {
    let prior = OwnerOutput {
        outpoint: OutPoint {
            txid: minted
                .tx
                .txid()
                .map_err(|_| CliError::Setup("txid".into()))?,
            vout: 0,
        },
        value: 1,
        owner_pub: owner,
    };
    let burn_rec = TokenRecord {
        kind: RecordKind::Burn,
        token_id: minted.token_id,
        owner: [0u8; 33],
        content_scheme: 1,
        keygraph_ref: [9u8; 32],
        content_commitment: minted.content.commitment,
        carriage: Carriage::External,
        seq: 1,
        title: "Reference Asset".to_owned(),
    };
    let mut store = EncryptedFileKeyStore::new(b"correct horse battery staple")
        .map_err(|_| CliError::Setup("store".into()))?;
    store
        .import("content-key", &SecretBytes::from_slice(&MSG_KEY), false)
        .map_err(|_| CliError::Setup("import".into()))?;
    burn(&prior, &burn_rec, owner_sk, &mut store, "content-key")?;
    Ok(store.public_key("content-key").is_err())
}

/// Emit a real token-issuance transaction for live broadcast: returns
/// `(token_id_hex, raw_tx_hex)`. The transaction has no funding inputs (a live node
/// adds them via `fundrawtransaction`); its outputs are the owner P2PKH control output
/// and the canonical `TokenRecord` OP_FALSE OP_RETURN data carrier — exactly what the
/// `token::build_issuance` builder produces.
///
/// # Errors
/// [`CliError`] on key derivation or serialization failure.
pub fn issuance_hex() -> Result<(String, String), CliError> {
    use token::{
        build_issuance, derive_token_id, encrypt_content, Carriage, RecordKind, TokenRecord,
    };
    let (owner, _) = keypair(b"owner")?;
    let message_key = SecretBytes::from_slice(&MSG_KEY);
    let enc = encrypt_content(&message_key, &[3u8; 12], b"asset", b"aad")?;
    let token_id = derive_token_id(&owner, &[5u8; 32], &[9u8; 32], &enc.commitment);
    let record = TokenRecord {
        kind: RecordKind::Issue,
        token_id,
        owner,
        content_scheme: 1,
        keygraph_ref: [9u8; 32],
        content_commitment: enc.commitment,
        carriage: Carriage::External,
        seq: 0,
        title: "Reference Asset".to_owned(),
    };
    let tx = build_issuance(Vec::new(), &owner, &record, None);
    let raw = tx
        .serialize()
        .map_err(|_| CliError::Setup("serialize".into()))?;
    Ok((token_id.to_hex(), bsv::bytes_to_hex(&raw)))
}

/// Verify a transaction's inclusion by SPV against a block header, using the build's
/// own `rnft::spv_verify` (which calls `bsv::verify_against_chain`). The inputs are
/// extracted from a live BSV node: `height txid index version prev merkleroot time
/// bits nonce nsiblings sib...` (all hashes in display hex). Returns the confirming
/// height on success.
///
/// # Errors
/// [`CliError::Setup`] on malformed input; [`CliError::Flow`] if SPV does not verify.
pub fn verify_spv_from_tokens(t: &[&str]) -> Result<u64, CliError> {
    use bsv::{BlockHeader, Hash256, HeaderChain, MerkleBranch, OfflineNodeClient, Txid};
    let g = |i: usize| {
        t.get(i)
            .copied()
            .ok_or_else(|| CliError::Setup("missing field".into()))
    };
    let pnum = |s: &str| -> Result<u64, CliError> {
        s.parse().map_err(|_| CliError::Setup("bad number".into()))
    };
    let height = pnum(g(0)?)?;
    let txid = Txid::from_display_hex(g(1)?).map_err(|_| CliError::Setup("txid".into()))?;
    let index = pnum(g(2)?)?;
    let version = i32::try_from(pnum(g(3)?)?).map_err(|_| CliError::Setup("version".into()))?;
    let h = |s: &str| Hash256::from_display_hex(s).map_err(|_| CliError::Setup("hash".into()));
    let header = BlockHeader {
        version,
        prev_block_hash: h(g(4)?)?,
        merkle_root: h(g(5)?)?,
        time: u32::try_from(pnum(g(6)?)?).map_err(|_| CliError::Setup("time".into()))?,
        bits: u32::try_from(pnum(g(7)?)?).map_err(|_| CliError::Setup("bits".into()))?,
        nonce: u32::try_from(pnum(g(8)?)?).map_err(|_| CliError::Setup("nonce".into()))?,
    };
    let nsib = usize::try_from(pnum(g(9)?)?).map_err(|_| CliError::Setup("nsib".into()))?;
    let mut branch = Vec::with_capacity(nsib);
    for i in 0..nsib {
        branch.push(h(g(10 + i)?)?);
    }
    let mut node = OfflineNodeClient::new();
    node.insert_header(height, header);
    node.insert_branch(
        txid,
        MerkleBranch {
            branch,
            index,
            block_height: height,
        },
    );
    let mut chain = HeaderChain::new(height);
    chain
        .add(header)
        .map_err(|_| CliError::Setup("chain".into()))?;
    rnft::spv_verify(&node, &chain, &txid).map_err(CliError::Flow)
}

/// Run the full lifecycle and return a structured report.
///
/// # Errors
/// [`CliError`] on any setup or flow failure.
pub fn run_lifecycle() -> Result<LifecycleReport, CliError> {
    let (owner, owner_sk) = keypair(b"owner")?;
    let minted = do_mint(owner)?;
    let (node, chain, txid) = fixture()?;
    let ctx = AccessCtx {
        node: &node,
        chain: &chain,
        txid: &txid,
        now: HEADER_TIME + 30,
    };

    let (member_access_granted, gated_output_len) =
        match run_access(&ctx, 1, &minted.session, &minted.content)? {
            AccessResult::Granted(o) => (true, o.bytes.len()),
            AccessResult::Denied(_) => (false, 0),
        };

    let rekeyed = forward_revoke(&minted.session, 1)?;
    let revoked_denial = match run_access(&ctx, 1, &rekeyed.session, &minted.content)? {
        AccessResult::Denied(r) => r,
        AccessResult::Granted(_) => return Err(CliError::Setup("revoked still granted".into())),
    };

    let content_key_shredded = do_burn(owner, &owner_sk, &minted)?;

    Ok(LifecycleReport {
        token_id: minted.token_id.to_hex(),
        member_access_granted,
        gated_output_len,
        revoked_denial,
        content_key_shredded,
    })
}
