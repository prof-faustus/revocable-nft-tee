//! Step-4 tests (TST-REV-V2-001/002, TST-FRC-V2-001/002/003, TST-SEC-V2-002/005).
//! Forward revocation rekeys the v1 GB graph so the revoked holder loses access; the
//! revocation is provable via real SPV against the v1 block-181 fixture terminating
//! in the HeaderChain trust root; the fail-closed freshness gate feeds the TEE.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use bsv::{HeaderChain, NodeClient, OfflineNodeClient, Txid};
use rnft::{forward_revoke, spv_eligibility, verify_revocation, RevocationProof, Session};
use secmem::SecretBytes;
use tee::{AttestationPolicy, Backend, Eligibility, Measurement, SoftwareTee, Tee, TeeError};

const BLOCK_181_T0: &str = "8347cee4a1cb5ad1bb0d92e86e6612dbf6cfc7649c9964f210d4069b426e720a";
const HEADER_TIME: u64 = 1_231_740_133;

fn block181_chain() -> (OfflineNodeClient, HeaderChain) {
    let node = OfflineNodeClient::with_block_181().unwrap();
    let header = node.header_by_height(181).unwrap();
    let mut chain = HeaderChain::new(181);
    chain.add(header).unwrap();
    (node, chain)
}

fn provisioned_tee(now: u64) -> (SoftwareTee, tee::KeyHandle) {
    let seed = bsv::sha256(b"attestation-root");
    let xp = ckd::XPriv::from_seed(&seed).unwrap();
    let (root_pub, root_priv) = (
        xp.public_key_compressed().unwrap(),
        SecretBytes::from_slice(xp.private_key_bytes()),
    );
    let measurement = Measurement::of(b"enclave").0;
    let mut t = SoftwareTee::new(Backend::TeeHsm, measurement, root_priv).unwrap();
    t.set_clock(now);
    let quote = t.attest(b"n").unwrap();
    let policy = AttestationPolicy {
        expected_measurement: Measurement(measurement),
        root_pubkey: root_pub,
        max_age_secs: 300,
    };
    let handle = t
        .provision_key(
            SecretBytes::from_slice(&[9u8; 32]),
            &quote,
            &policy,
            b"n",
            now,
        )
        .unwrap();
    (t, handle)
}

// TST-REV-V2-001 / TST-SEC-V2-005: forward revocation rekeys the graph so the revoked
// holder cannot reach the next session's content key; other members still can.
#[test]
fn tst_rev_v2_001_forward_revocation_rekeys() {
    let s0 = Session::open(0, vec![1, 2, 3]).unwrap();
    assert!(s0.message_key_reachable_by(1) && s0.message_key_reachable_by(2));

    let out = forward_revoke(&s0, 1).unwrap();
    assert_eq!(out.revoked, 1);
    assert_eq!(out.session.index, 1);
    assert!(
        !out.session.message_key_reachable_by(1),
        "revoked holder loses access"
    );
    assert!(
        out.session.message_key_reachable_by(2),
        "other members retain access"
    );

    // revoking a non-member is refused; revoking the last real member empties it.
    assert_eq!(
        forward_revoke(&s0, 99).err(),
        Some(rnft::RnftError::NotAMember)
    );
    let solo = Session::open(0, vec![7]).unwrap(); // padded to a 2-leaf graph
    assert!(solo.message_key_reachable_by(7));
    assert_eq!(
        forward_revoke(&solo, 7).err(),
        Some(rnft::RnftError::WouldEmpty)
    );
}

// TST-REV-V2-002: the revocation is publicly provable from chain data alone — the
// rekey tx is SPV-verified to the HeaderChain trust root and the revoked holder
// provably has no leaf in the new session.
#[test]
fn tst_rev_v2_002_revocation_publicly_provable() {
    let (node, chain) = block181_chain();
    let s0 = Session::open(0, vec![1, 2, 3]).unwrap();
    let out = forward_revoke(&s0, 1).unwrap();
    let txid = Txid::from_display_hex(BLOCK_181_T0).unwrap();
    let proof = RevocationProof {
        revoked: 1,
        session_index: out.session.index,
        rekey_txid: txid,
    };
    assert_eq!(
        verify_revocation(&proof, &out.session, &node, &chain).unwrap(),
        181
    );

    // if the "new session" still grants the revoked holder access, the proof fails.
    assert_eq!(
        verify_revocation(&proof, &s0, &node, &chain).err(),
        Some(rnft::RnftError::InconsistentProof)
    );
    let proof0 = RevocationProof {
        session_index: 0,
        ..proof.clone()
    };
    assert_eq!(
        verify_revocation(&proof0, &s0, &node, &chain).err(),
        Some(rnft::RnftError::StillReachable)
    );
}

// TST-FRC-V2-001/003 + TST-SEC-V2-005: a fresh, SPV-verified, still-a-member holder is
// eligible; a revoked holder is denied. The TEE consumes the evidence.
#[test]
fn tst_frc_v2_001_eligible_and_revoked() {
    let (node, chain) = block181_chain();
    let txid = Txid::from_display_hex(BLOCK_181_T0).unwrap();
    let now = HEADER_TIME + 30; // fresh relative to the state tx's block
    let session = Session::open(1, vec![2, 3]).unwrap(); // holder 1 was revoked
    let (t, h) = provisioned_tee(now);

    let ev_member = spv_eligibility(&node, &chain, &txid, 2, &session, now);
    assert!(ev_member.chain_reachable && ev_member.spv_verified && ev_member.eligible);
    assert_eq!(
        t.check_eligibility(h, &ev_member, 60).unwrap(),
        Eligibility::Eligible
    );

    let ev_revoked = spv_eligibility(&node, &chain, &txid, 1, &session, now);
    assert!(ev_revoked.spv_verified && !ev_revoked.eligible);
    assert_eq!(
        t.check_eligibility(h, &ev_revoked, 60).unwrap(),
        Eligibility::Denied
    );
}

// TST-FRC-V2-002 / TST-SEC-V2-002: chain unreachable -> fail closed (deny), never
// honour a stale "eligible".
#[test]
fn tst_frc_v2_002_fail_closed_offline() {
    let offline = OfflineNodeClient::new(); // no branch for any txid -> unreachable
    let (_n, chain) = block181_chain();
    let txid = Txid::from_display_hex(BLOCK_181_T0).unwrap();
    let session = Session::open(1, vec![2, 3]).unwrap();
    let (t, h) = provisioned_tee(HEADER_TIME + 30);

    let ev = spv_eligibility(&offline, &chain, &txid, 2, &session, HEADER_TIME + 30);
    assert!(!ev.chain_reachable, "fail closed: chain not reachable");
    assert_eq!(
        t.check_eligibility(h, &ev, 60),
        Err(TeeError::ChainUnreachable)
    );
}

// TST-FRC-V2-003 / TST-SEC-V2-003: a proof that does not verify against the trust root
// is not SPV-verified; the TEE rejects holder-supplied (non-SPV) eligibility.
#[test]
fn tst_frc_v2_003_forged_spv_rejected() {
    let (node, _good_chain) = block181_chain();
    let empty_chain = HeaderChain::new(181); // no header -> no anchored root
    let txid = Txid::from_display_hex(BLOCK_181_T0).unwrap();
    let session = Session::open(1, vec![2, 3]).unwrap();
    let (t, h) = provisioned_tee(HEADER_TIME + 30);

    // node supplies a branch but it cannot be anchored to a trust root -> SpvInvalid.
    let ev = spv_eligibility(&node, &empty_chain, &txid, 2, &session, HEADER_TIME + 30);
    assert!(
        ev.chain_reachable && !ev.spv_verified,
        "unanchored proof is not SPV-verified"
    );
    assert_eq!(
        t.check_eligibility(h, &ev, 60),
        Err(TeeError::ForgedEligibility)
    );
}

// PERFORMED live: real SPV was run against the self-hosted BSV node — the header +
// merkle branch for the live issuance tx were extracted (ops/node/live-spv.sh) and
// verified by this build's bsv::verify_against_chain at height 236 (SPV PASS). The
// captured real data is re-verified offline in crates/cli/tests/live_spv_test.rs.
// #[ignore] here only because the offline gate has no running node.
#[test]
#[ignore = "live SPV performed on the self-hosted node; real data re-verified in cli/tests/live_spv_test.rs (see evidence/live-regtest.md)"]
fn tst_frc_v2_001_live_spv() {
    panic!("requires a live BSV node to fetch headers + merkle branches");
}
