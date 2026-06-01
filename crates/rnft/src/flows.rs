//! The five end-to-end flows (REQ-RNFT-V2-001/002/003): mint, transfer (with rekey),
//! access (attested, gated, fresh), revoke (forward, provable), burn (crypto-shred).
//! They compose `token` (ownership/provenance), the v1 GB session (content access +
//! forward revocation, `revocation.rs`), and `tee` (sealed decryption + fail-closed
//! freshness, `freshness.rs`).

use crate::revocation::{forward_revoke, Session};
use crate::{spv_eligibility, RevocationOutcome, RnftError};
use broadcast::UserId;
use bsv::{HeaderChain, NodeClient, Transaction, TxIn, Txid};
use secmem::SecretBytes;
use tee::{
    AttestationPolicy, ConsumableOutput, DecryptRequest, Eligibility, OutputPolicy, Tee, TeeError,
};
use token::{
    build_burn, build_issuance, build_transfer, crypto_shred, derive_token_id, encrypt_content,
    Carriage, OwnerOutput, RecordKind, TokenId, TokenRecord,
};

/// Parameters for the mint flow.
pub struct MintParams<'a> {
    /// Funding inputs for the issuance transaction.
    pub funding: Vec<TxIn>,
    /// The owner public key (compressed) the token binds to.
    pub owner_pub: [u8; 33],
    /// The session message key the content is encrypted under (provisioned to members).
    pub message_key: &'a SecretBytes,
    /// The content nonce.
    pub content_nonce: [u8; 12],
    /// The content plaintext (never written on-chain).
    pub plaintext: &'a [u8],
    /// The content AAD.
    pub aad: &'a [u8],
    /// The minter-chosen 32-byte nonce binding the token id.
    pub token_nonce: [u8; 32],
    /// The v1 broadcast key-graph reference.
    pub keygraph_ref: [u8; 32],
    /// A short public title.
    pub title: String,
    /// The initial session members (holders).
    pub members: Vec<UserId>,
}

/// The result of the mint flow.
pub struct MintOutcome {
    /// The issuance transaction.
    pub tx: Transaction,
    /// The minted token id.
    pub token_id: TokenId,
    /// The opened content-access session.
    pub session: Session,
    /// The encrypted content (ciphertext-only) for the access flow.
    pub content: token::EncryptedContent,
}

/// Mint flow (REQ-RNFT-V2-001): encrypt content (ciphertext-only), derive the token
/// id, build the issuance transaction, and open the content-access session.
///
/// # Errors
/// [`RnftError::Token`] on content/encoding failure; [`RnftError::Broadcast`] /
/// [`RnftError::WouldEmpty`] on session open.
pub fn mint(params: MintParams<'_>) -> Result<MintOutcome, RnftError> {
    let enc = encrypt_content(
        params.message_key,
        &params.content_nonce,
        params.plaintext,
        params.aad,
    )?;
    let token_id = derive_token_id(
        &params.owner_pub,
        &params.token_nonce,
        &params.keygraph_ref,
        &enc.commitment,
    );
    let record = TokenRecord {
        kind: RecordKind::Issue,
        token_id,
        owner: params.owner_pub,
        content_scheme: 1,
        keygraph_ref: params.keygraph_ref,
        content_commitment: enc.commitment,
        carriage: Carriage::External,
        seq: 0,
        title: params.title,
    };
    let tx = build_issuance(params.funding, &params.owner_pub, &record, None);
    let session = Session::open(0, params.members)?;
    Ok(MintOutcome {
        tx,
        token_id,
        session,
        content: enc,
    })
}

/// Transfer flow with forward-revocation rekey (REQ-RNFT-V2-001, REQ-TOK-V2-003): move
/// ownership (owner-signed), and rekey the session so the prior holder is
/// forward-revoked per policy. Returns the transfer transaction and the rekeyed session.
///
/// # Errors
/// [`RnftError::Token`] on a transfer build failure; [`RnftError`] on revocation.
pub fn transfer_with_rekey(
    prior: &OwnerOutput,
    new_owner_pub: &[u8; 33],
    record: &TokenRecord,
    signer_priv: &SecretBytes,
    session: &Session,
    revoked_holder: UserId,
) -> Result<(Transaction, RevocationOutcome), RnftError> {
    let tx = build_transfer(prior, new_owner_pub, record, signer_priv)?;
    let rekeyed = forward_revoke(session, revoked_holder)?;
    Ok((tx, rekeyed))
}

/// Why an access request was denied (REQ-RNFT-V2-002). Never carries secrets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenialReason {
    /// Attestation failed; no key was provisioned.
    Attestation,
    /// The holder is forward-revoked (not eligible).
    Revoked,
    /// The chain was unreachable; failed closed.
    ChainUnreachable,
    /// A holder-supplied (non-SPV) eligibility was rejected.
    ForgedEligibility,
    /// The eligibility evidence was stale.
    Stale,
}

/// The outcome of the access flow.
pub enum AccessResult {
    /// Access granted: the gated, consumable output.
    Granted(ConsumableOutput),
    /// Access denied, with the reason (no output, no key).
    Denied(DenialReason),
}

/// Parameters for the access flow.
pub struct AccessParams<'a, N: NodeClient> {
    /// The session message key (the decryption capability) — provisioned to members.
    pub capability: SecretBytes,
    /// The attestation nonce, policy, and current time.
    pub attest_nonce: &'a [u8],
    pub attest_policy: &'a AttestationPolicy,
    pub now_secs: u64,
    /// SPV inputs: the node, the header trust root, the current state tx.
    pub node: &'a N,
    pub chain: &'a HeaderChain,
    pub state_txid: &'a Txid,
    /// The holder and the current session.
    pub holder: UserId,
    pub session: &'a Session,
    pub staleness_secs: u64,
    /// The content to decrypt and the output policy.
    pub content_nonce: [u8; 12],
    pub ciphertext: &'a [u8],
    pub content_aad: &'a [u8],
    pub out_policy: &'a OutputPolicy,
}

/// Access flow (REQ-RNFT-V2-002): TEE attests → key provisioned if attestation valid →
/// TEE checks FRESH on-chain eligibility (SPV, fail-closed) → if eligible, emit gated
/// output; if revoked or chain unreachable, deny. No key or bulk plaintext is released.
///
/// # Errors
/// [`RnftError::Tee`] only on an internal decrypt failure after eligibility passed.
pub fn access<T: Tee, N: NodeClient>(
    tee: &mut T,
    params: AccessParams<'_, N>,
) -> Result<AccessResult, RnftError> {
    let AccessParams {
        capability,
        attest_nonce,
        attest_policy,
        now_secs,
        node,
        chain,
        state_txid,
        holder,
        session,
        staleness_secs,
        content_nonce,
        ciphertext,
        content_aad,
        out_policy,
    } = params;

    let quote = match tee.attest(attest_nonce) {
        Ok(q) => q,
        Err(_) => return Ok(AccessResult::Denied(DenialReason::Attestation)),
    };
    let handle = match tee.provision_key(capability, &quote, attest_policy, attest_nonce, now_secs)
    {
        Ok(h) => h,
        Err(_) => return Ok(AccessResult::Denied(DenialReason::Attestation)),
    };
    let evidence = spv_eligibility(node, chain, state_txid, holder, session, now_secs);
    match tee.check_eligibility(handle, &evidence, staleness_secs) {
        Ok(Eligibility::Eligible) => {
            let request = DecryptRequest {
                nonce: content_nonce,
                ciphertext,
                aad: content_aad,
                policy: out_policy,
            };
            Ok(AccessResult::Granted(tee.decrypt_gated(handle, &request)?))
        }
        Ok(Eligibility::Denied) => Ok(AccessResult::Denied(DenialReason::Revoked)),
        Err(TeeError::ChainUnreachable) => Ok(AccessResult::Denied(DenialReason::ChainUnreachable)),
        Err(TeeError::ForgedEligibility) => {
            Ok(AccessResult::Denied(DenialReason::ForgedEligibility))
        }
        Err(_) => Ok(AccessResult::Denied(DenialReason::Stale)),
    }
}

/// Burn flow (REQ-RNFT-V2-001, REQ-TOK-V2-004): build the burn transaction and
/// crypto-shred the content key so the content is permanently undecryptable.
///
/// # Errors
/// [`RnftError::Token`] on a burn build or crypto-shred failure.
pub fn burn<K: kst::KeyStore>(
    prior: &OwnerOutput,
    record: &TokenRecord,
    signer_priv: &SecretBytes,
    store: &mut K,
    content_key_id: &str,
) -> Result<Transaction, RnftError> {
    let tx = build_burn(prior, record, signer_priv)?;
    crypto_shred(store, content_key_id)?;
    Ok(tx)
}
