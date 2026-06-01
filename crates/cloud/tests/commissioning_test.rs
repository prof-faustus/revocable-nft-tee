//! EP commissioning test (TST-CLD-V2-002, TST-SEC-V2-041 multi-party write). A
//! data-owner party commissions an operator party to write a data-storage payload
//! WITHOUT divulging the second (obfuscation) seed: the operator writes the obfuscated
//! ciphertext on-chain but, lacking the second key, cannot de-obfuscate it. This is
//! the v1 EP patent's native multi-party mechanism (v1 REQ-OVL-050/051/054); v2 adds
//! no parallel mechanism.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use ckd::XPriv;
use overlay::{deobfuscate, obfuscate};

#[test]
fn tst_cld_v2_002_operator_writes_but_cannot_deobfuscate() {
    // the data-owner holds the second (obfuscation) seed; the operator does NOT.
    let owner_second = XPriv::from_seed(&bsv::sha256(b"data-owner-obfuscation-seed")).unwrap();
    let operator_key = XPriv::from_seed(&bsv::sha256(b"operator-writing-key")).unwrap();

    let payload = b"confidential overlay node payload";
    // the owner obfuscates; this ciphertext is what the operator is commissioned to write.
    let written = obfuscate(&owner_second, payload).unwrap();

    // the operator (without the second seed) cannot de-obfuscate what it wrote.
    assert!(
        deobfuscate(&operator_key, &written).is_err(),
        "operator cannot de-obfuscate"
    );

    // the data-owner (with the second seed) can.
    let recovered = deobfuscate(&owner_second, &written).unwrap();
    assert_eq!(recovered.expose(), payload);
}
