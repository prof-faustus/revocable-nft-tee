//! Smoke test for the reference driver (REQ-BLD-V2-001 step 8): the full lifecycle
//! runs end to end with the expected outcomes.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use rnft::DenialReason;

#[test]
fn lifecycle_runs_end_to_end() {
    let report = cli::run_lifecycle().expect("lifecycle runs");
    assert_eq!(report.token_id.len(), 64);
    assert!(
        report.member_access_granted,
        "eligible member is granted access"
    );
    assert_eq!(report.gated_output_len, 16, "bounded gated output");
    assert_eq!(
        report.revoked_denial,
        DenialReason::Revoked,
        "revoked holder denied"
    );
    assert!(
        report.content_key_shredded,
        "burn crypto-shreds the content key"
    );
}
