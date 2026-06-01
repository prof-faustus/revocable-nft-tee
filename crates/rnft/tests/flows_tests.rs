//! Step-6 end-to-end flow tests (TST-RNFT-V2-001/002/003). The five flows compose
//! token + tee + the v1 GB session: mint, transfer (with rekey), access (attested,
//! gated, fresh), revoke (forward, provable), burn (crypto-shred).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use bsv::{HeaderChain, NodeClient, OfflineNodeClient, OutPoint, Txid};
use kst::KeyStore;
use rnft::{
    access, burn, forward_revoke, mint, transfer_with_rekey, AccessParams, AccessResult,
    DenialReason, MintParams,
};
use secmem::SecretBytes;
use tee::{AttestationPolicy, Backend, Measurement, OutputForm, OutputPolicy, SoftwareTee};
use token::{Carriage, OwnerOutput, RecordKind, TokenRecord};

const BLOCK_181_T0: &str = "8347cee4a1cb5ad1bb0d92e86e6612dbf6cfc7649c9964f210d4069b426e720a";
const HEADER_TIME: u64 = 1_231_740_133;
const MSG: [u8; 32] = [0x11u8; 32];
const PLAINTEXT: &[u8] = b"the full secret asset bytes, larger than the gated output window";

fn msg_key() -> SecretBytes {
    SecretBytes::from_slice(&MSG)
}

fn keypair(label: &[u8]) -> ([u8; 33], SecretBytes) {
    let xp = ckd::XPriv::from_seed(&bsv::sha256(label)).unwrap();
    (
        xp.public_key_compressed().unwrap(),
        SecretBytes::from_slice(xp.private_key_bytes()),
    )
}

fn block181() -> (OfflineNodeClient, HeaderChain) {
    let node = OfflineNodeClient::with_block_181().unwrap();
    let header = node.header_by_height(181).unwrap();
    let mut chain = HeaderChain::new(181);
    chain.add(header).unwrap();
    (node, chain)
}

fn fresh_tee(now: u64) -> (SoftwareTee, AttestationPolicy, [u8; 32]) {
    let (root_pub, root_priv) = keypair(b"attestation-root");
    let measurement = Measurement::of(b"enclave").0;
    let mut t = SoftwareTee::new(Backend::TeeHsm, measurement, root_priv).unwrap();
    t.set_clock(now);
    let policy = AttestationPolicy {
        expected_measurement: Measurement(measurement),
        root_pubkey: root_pub,
        max_age_secs: 300,
    };
    (t, policy, measurement)
}

fn do_mint() -> rnft::MintOutcome {
    let (owner, _) = keypair(b"alice");
    mint(MintParams {
        funding: Vec::new(),
        owner_pub: owner,
        message_key: &msg_key(),
        content_nonce: [3u8; 12],
        plaintext: PLAINTEXT,
        aad: b"aad",
        token_nonce: [5u8; 32],
        keygraph_ref: [9u8; 32],
        title: "Asset".to_owned(),
        members: vec![1, 2],
    })
    .unwrap()
}

#[allow(clippy::too_many_arguments)]
fn access_params<'a>(
    node: &'a OfflineNodeClient,
    chain: &'a HeaderChain,
    txid: &'a Txid,
    policy: &'a AttestationPolicy,
    holder: u64,
    session: &'a rnft::Session,
    content: &'a token::EncryptedContent,
    out_policy: &'a OutputPolicy,
    now: u64,
) -> AccessParams<'a, OfflineNodeClient> {
    AccessParams {
        capability: msg_key(),
        attest_nonce: b"n",
        attest_policy: policy,
        now_secs: now,
        node,
        chain,
        state_txid: txid,
        holder,
        session,
        staleness_secs: 60,
        content_nonce: content.nonce,
        ciphertext: &content.ciphertext,
        content_aad: b"aad",
        out_policy,
    }
}

// TST-RNFT-V2-001 / TST-RNFT-V2-002: mint then access — an attested, eligible member
// gets the gated output (never bulk plaintext, never the key).
#[test]
fn tst_rnft_v2_002_access_eligible_member() {
    let out = do_mint();
    let (node, chain) = block181();
    let txid = Txid::from_display_hex(BLOCK_181_T0).unwrap();
    let now = HEADER_TIME + 30;
    let (mut t, policy, _m) = fresh_tee(now);
    let op = OutputPolicy {
        form: OutputForm::Frame,
        max_bytes: 16,
    };

    let p = access_params(
        &node,
        &chain,
        &txid,
        &policy,
        1,
        &out.session,
        &out.content,
        &op,
        now,
    );
    match access(&mut t, p).unwrap() {
        AccessResult::Granted(o) => {
            assert_eq!(o.bytes.len(), 16, "bounded gated output");
            assert_eq!(o.bytes.as_slice(), &PLAINTEXT[..16]);
            assert!(o.bytes.len() < PLAINTEXT.len(), "never bulk plaintext");
        }
        AccessResult::Denied(r) => panic!("expected grant, got {r:?}"),
    }
}

// TST-RNFT-V2-003: revoke flow — after forward revocation the revoked holder's access
// is denied (eligibility fails), provably from chain.
#[test]
fn tst_rnft_v2_003_access_denied_after_revoke() {
    let out = do_mint();
    let rekeyed = forward_revoke(&out.session, 1).unwrap(); // revoke holder 1
    let (node, chain) = block181();
    let txid = Txid::from_display_hex(BLOCK_181_T0).unwrap();
    let now = HEADER_TIME + 30;
    let (mut t, policy, _m) = fresh_tee(now);
    let op = OutputPolicy {
        form: OutputForm::Frame,
        max_bytes: 16,
    };

    let p = access_params(
        &node,
        &chain,
        &txid,
        &policy,
        1,
        &rekeyed.session,
        &out.content,
        &op,
        now,
    );
    assert!(matches!(
        access(&mut t, p).unwrap(),
        AccessResult::Denied(DenialReason::Revoked)
    ));
}

// TST-FRC-V2-002 (flow level): chain unreachable -> access fails closed.
#[test]
fn tst_rnft_access_fail_closed_offline() {
    let out = do_mint();
    let offline = OfflineNodeClient::new();
    let (_n, chain) = block181();
    let txid = Txid::from_display_hex(BLOCK_181_T0).unwrap();
    let now = HEADER_TIME + 30;
    let (mut t, policy, _m) = fresh_tee(now);
    let op = OutputPolicy {
        form: OutputForm::Frame,
        max_bytes: 16,
    };

    let p = access_params(
        &offline,
        &chain,
        &txid,
        &policy,
        1,
        &out.session,
        &out.content,
        &op,
        now,
    );
    assert!(matches!(
        access(&mut t, p).unwrap(),
        AccessResult::Denied(DenialReason::ChainUnreachable)
    ));
}

// Bad attestation -> access denied, no key provisioned.
#[test]
fn tst_rnft_access_denied_bad_attestation() {
    let out = do_mint();
    let (node, chain) = block181();
    let txid = Txid::from_display_hex(BLOCK_181_T0).unwrap();
    let now = HEADER_TIME + 30;
    let (mut t, _good, _m) = fresh_tee(now);
    let (other_pub, _) = keypair(b"other");
    let wrong = AttestationPolicy {
        expected_measurement: Measurement::of(b"different-code"),
        root_pubkey: other_pub,
        max_age_secs: 300,
    };
    let op = OutputPolicy {
        form: OutputForm::Frame,
        max_bytes: 16,
    };
    let p = access_params(
        &node,
        &chain,
        &txid,
        &wrong,
        1,
        &out.session,
        &out.content,
        &op,
        now,
    );
    assert!(matches!(
        access(&mut t, p).unwrap(),
        AccessResult::Denied(DenialReason::Attestation)
    ));
}

// TST-RNFT-V2-001: transfer (with rekey) moves ownership and forward-revokes the prior
// holder; and burn retires the token + crypto-shreds the content key.
#[test]
fn tst_rnft_v2_001_transfer_and_burn() {
    let out = do_mint();
    let (alice, alice_sk) = keypair(b"alice");
    let (bob, _) = keypair(b"bob");
    let prior = OwnerOutput {
        outpoint: OutPoint {
            txid: out.tx.txid().unwrap(),
            vout: 0,
        },
        value: 1,
        owner_pub: alice,
    };
    let rec = TokenRecord {
        kind: RecordKind::Transfer,
        token_id: out.token_id,
        owner: bob,
        content_scheme: 1,
        keygraph_ref: [9u8; 32],
        content_commitment: out.content.commitment,
        carriage: Carriage::External,
        seq: 1,
        title: "Asset".to_owned(),
    };
    let (xfer, rekeyed) =
        transfer_with_rekey(&prior, &bob, &rec, &alice_sk, &out.session, 1).unwrap();
    assert!(token::validate_spend(&xfer, &prior).is_ok());
    assert!(
        !rekeyed.session.message_key_reachable_by(1),
        "prior holder forward-revoked"
    );

    // burn flow: crypto-shred the content key.
    let mut store = kst::EncryptedFileKeyStore::new(b"correct horse battery staple").unwrap();
    store.import("content-key", &msg_key(), false).unwrap();
    let burn_rec = TokenRecord {
        kind: RecordKind::Burn,
        owner: [0u8; 33],
        seq: 2,
        ..rec
    };
    let burn_tx = burn(&prior, &burn_rec, &alice_sk, &mut store, "content-key").unwrap();
    assert!(token::validate_spend(&burn_tx, &prior).is_ok());
    assert!(
        store.public_key("content-key").is_err(),
        "content key shredded"
    );
}
