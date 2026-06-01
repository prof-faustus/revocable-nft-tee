//! Revision-3 multi-party cloud tests (TST-THX-V2-001, TST-COL-V2-002,
//! TST-CLD-V2-003/012, TST-TEN-V2-001, TST-SEC-V2-040/041/042/044/050).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use bsv::{HeaderChain, NodeClient, OfflineNodeClient, Txid};
use cloud::{authorize, setup_federation, try_sign, CloudError, TenantRegistry};

const BLOCK_181_T0: &str = "8347cee4a1cb5ad1bb0d92e86e6612dbf6cfc7649c9964f210d4069b426e720a";
const OP: &[u8] = b"mint token #1 to owner B";

// TST-THX-V2-001 / TST-SEC-V2-040: no single party (and no sub-k set) can authorise an
// operation; a k-of-N quorum can; the signing key is never reconstructed (FROST).
#[test]
fn tst_thx_v2_001_k_of_n_required() {
    let (fed, mut parties) = setup_federation(3, 5).unwrap();
    // a single operator party acting alone cannot authorise.
    assert_eq!(
        authorize(&fed, &mut parties[0..1], OP).unwrap_err(),
        CloudError::BelowQuorum
    );
    // two parties (still < k) cannot authorise.
    assert_eq!(
        authorize(&fed, &mut parties[0..2], OP).unwrap_err(),
        CloudError::BelowQuorum
    );
    // a quorum of k=3 authorises, and the signature verifies under the group key.
    let sig = authorize(&fed, &mut parties[0..3], OP).unwrap();
    assert!(fed.verifies(OP, &sig));
}

// TST-COL-V2-002 / TST-SEC-V2-050: the honest collusion bound — k-1 colluding parties
// run the full protocol yet CANNOT produce a verifying signature (security holds);
// k parties CAN (the bound, documented, not a defect).
#[test]
fn tst_col_v2_002_collusion_bound() {
    let (fed, mut parties) = setup_federation(3, 5).unwrap();
    // k-1 = 2 colluding parties: the aggregate does not verify -> they are powerless.
    let forged = try_sign(&fed, &mut parties[0..2], OP).unwrap();
    assert!(!fed.verifies(OP, &forged), "k-1 colluders cannot authorise");
    // k = 3 parties: verifies (the documented bound — at k the system is defeated).
    let valid = try_sign(&fed, &mut parties[0..3], OP).unwrap();
    assert!(fed.verifies(OP, &valid));
}

// TST-CLD-V2-012 / TST-SEC-V2-044: below quorum the federation fails cleanly — it
// returns an error and produces no authorisation; it never fails open.
#[test]
fn tst_cld_v2_012_sub_quorum_fails_clean() {
    let (fed, mut parties) = setup_federation(4, 6).unwrap();
    for size in 0..4 {
        assert_eq!(
            authorize(&fed, &mut parties[0..size], OP).unwrap_err(),
            CloudError::BelowQuorum,
            "size {size} is below quorum and must fail cleanly"
        );
    }
    assert!(authorize(&fed, &mut parties[0..4], OP).is_ok());
}

// TST-TEN-V2-001 / TST-SEC-V2-042: multi-tenant isolation — a signature authorised
// under one tenant's federation does not verify for another tenant (cross-tenant
// denied); the key domains are distinct.
#[test]
fn tst_ten_v2_001_cross_tenant_isolation() {
    let (fed_a, mut parties_a) = setup_federation(2, 3).unwrap();
    let (fed_b, _parties_b) = setup_federation(2, 3).unwrap();
    let mut registry = TenantRegistry::new();
    registry.register(1, fed_a.clone());
    registry.register(2, fed_b);

    let sig_a = authorize(&fed_a, &mut parties_a[0..2], OP).unwrap();
    // authorised for tenant 1, rejected for tenant 2 (different key domain).
    assert!(registry.authorized_for(1, OP, &sig_a).is_ok());
    assert_eq!(
        registry.authorized_for(2, OP, &sig_a),
        Err(CloudError::CrossTenant)
    );
    assert_eq!(
        registry.authorized_for(99, OP, &sig_a),
        Err(CloudError::CrossTenant)
    );
    assert!(
        registry.domains_isolated(1, 2),
        "tenants have distinct key domains"
    );
}

// TST-CLD-V2-003 / TST-SEC-V2-041: the chain is authoritative — a party's state claim
// must SPV-verify against the HeaderChain trust root; a lying party's fabricated state
// (a tx not in the chain) cannot be anchored and is rejected.
#[test]
fn tst_cld_v2_003_chain_authoritative() {
    let node = OfflineNodeClient::with_block_181().unwrap();
    let header = node.header_by_height(181).unwrap();
    let mut chain = HeaderChain::new(181);
    chain.add(header).unwrap();

    // a genuine on-chain state tx anchors to the trust root.
    let real = Txid::from_display_hex(BLOCK_181_T0).unwrap();
    assert_eq!(rnft::spv_verify(&node, &chain, &real).unwrap(), 181);

    // a lying party's fabricated tx cannot be proven against the chain.
    let fake = Txid::from_display_hex(&"de".repeat(32)).unwrap();
    assert!(rnft::spv_verify(&node, &chain, &fake).is_err());
}

// Live multi-provider / federated-deployment tests need real infrastructure.
#[test]
#[ignore = "live N-provider federation + tee-hsm KMS per party unavailable in CI"]
fn tst_cld_v2_010_live_federated_deploy() {
    panic!("requires N live operator parties each with a cloud KMS/HSM and mutual attestation");
}
