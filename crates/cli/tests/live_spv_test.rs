//! SPV verification over REAL data captured from the self-hosted BSV node (regtest).
//! These are the genuine block-header + merkle-branch values for the build's
//! issuance transaction confirmed on the live node (see evidence/live-regtest.md);
//! the build's own bsv::verify_against_chain (via rnft::spv_verify) re-verifies them
//! offline, and a tampered branch is rejected. This upgrades SPV coverage from the v1
//! block-181 fixture to genuine on-chain data produced by this build.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

// height txid index version prev merkleroot time bits nonce nsiblings sib...
const LIVE: &str = "236 \
7c25d9c03896001906a72ce21a0e19e4725351acd6435e353d6d21093e1efeba 1 536870912 \
0c765be8d43cd35f421ffeb00039686a46ce62d5844cbcd461196d562e336b1c \
d40df56a3f75b771e8e54c937ed886f79c6733dc39bc2c3f17310ce55de1eff1 \
1780293793 545259519 1 1 \
cae8df2297b63a02d0319dd46b48e12544801305e7daec53497fc46ceb542abd";

#[test]
fn live_node_spv_verifies_and_tamper_is_rejected() {
    let tokens: Vec<&str> = LIVE.split_whitespace().collect();
    // the build's SPV verifies the real on-chain inclusion, anchored at height 236.
    assert_eq!(cli::verify_spv_from_tokens(&tokens).unwrap(), 236);

    // tamper the sibling hash (last token): SPV must reject (wrong merkle root).
    let mut bad = tokens.clone();
    let last = bad.len() - 1;
    bad[last] = "0000000000000000000000000000000000000000000000000000000000000000";
    assert!(
        cli::verify_spv_from_tokens(&bad).is_err(),
        "a tampered branch must fail SPV"
    );
}
