//! tee crate tests (TST-TEE-V2-001/002/009/010/011, TST-ATT-V2-001/002/003,
//! TST-SEC-V2-010). The software reference backend exercises the backend-agnostic
//! logic; live hardware paths are #[ignore] naming the exact backend/quote.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use secmem::SecretBytes;
use tee::{
    build_tee, AttestationPolicy, Backend, ConsumableOutput, DecryptRequest, Eligibility,
    EligibilityEvidence, Measurement, OutputForm, OutputPolicy, SoftwareParams, SoftwareTee, Tee,
    TeeConfig, TeeError,
};
use v1_cipher::seal;

fn root_keypair(label: &[u8]) -> ([u8; 33], SecretBytes) {
    let seed = bsv::sha256(label);
    let xp = ckd::XPriv::from_seed(&seed).unwrap();
    (
        xp.public_key_compressed().unwrap(),
        SecretBytes::from_slice(xp.private_key_bytes()),
    )
}

const MEASURE: &[u8] = b"audited-cto-enclave-v1";
const KEY: [u8; 32] = [0x42u8; 32];

fn setup(now: u64) -> (SoftwareTee, AttestationPolicy, [u8; 32]) {
    let (root_pub, root_priv) = root_keypair(b"attestation-root");
    let measurement = Measurement::of(MEASURE).0;
    let mut t = SoftwareTee::new(Backend::TeeHsm, measurement, root_priv).unwrap();
    t.set_clock(now);
    let policy = AttestationPolicy {
        expected_measurement: Measurement(measurement),
        root_pubkey: root_pub,
        max_age_secs: 300,
    };
    (t, policy, measurement)
}

// TST-ATT-V2-001/003: valid attestation provisions; tampered / wrong-nonce / stale
// quotes are refused (fail closed).
#[test]
fn tst_att_v2_001_valid_provisions_bad_refused() {
    let (mut t, policy, _m) = setup(1000);
    let nonce = b"fresh-nonce";
    let quote = t.attest(nonce).unwrap();

    assert!(t
        .provision_key(SecretBytes::from_slice(&KEY), &quote, &policy, nonce, 1000)
        .is_ok());

    // wrong expected nonce (replay of a quote bound to a different nonce).
    assert_eq!(
        t.provision_key(
            SecretBytes::from_slice(&KEY),
            &quote,
            &policy,
            b"other-nonce",
            1000
        ),
        Err(TeeError::AttestationFailed)
    );
    // stale: age 1000s > max_age 300s.
    assert_eq!(
        t.provision_key(SecretBytes::from_slice(&KEY), &quote, &policy, nonce, 2000),
        Err(TeeError::AttestationFailed)
    );
    // tampered signature.
    let mut bad = quote.clone();
    bad.signature.clear();
    assert_eq!(
        t.provision_key(SecretBytes::from_slice(&KEY), &bad, &policy, nonce, 1000),
        Err(TeeError::AttestationFailed)
    );
    // wrong expected measurement (attesting different code).
    let (other_pub, _) = root_keypair(b"other");
    let wrong_policy = AttestationPolicy {
        expected_measurement: Measurement::of(b"different-code"),
        root_pubkey: other_pub,
        max_age_secs: 300,
    };
    assert_eq!(
        t.provision_key(
            SecretBytes::from_slice(&KEY),
            &quote,
            &wrong_policy,
            nonce,
            1000
        ),
        Err(TeeError::AttestationFailed)
    );
}

// TST-ATT-V2-002: the quote body + expected measurement are recordable so a third
// party can independently verify which code was attested.
#[test]
fn tst_att_v2_002_quote_records_measurement() {
    let (t, policy, measurement) = setup(1000);
    let quote = t.attest(b"n").unwrap();
    assert_eq!(quote.measurement.bytes(), &measurement);
    assert_eq!(policy.expected_measurement.bytes(), &measurement);
    // an independent verifier can re-check the recorded body.
    assert!(tee::verify_quote(&quote, &policy, b"n", 1000).is_ok());
}

// TST-TEE-V2-010 / TST-SEC-V2-010: the provisioned key NEVER leaves the TEE. There is
// no API that returns it, and the sealed state does not contain the raw key.
#[test]
fn tst_tee_v2_010_key_never_leaves() {
    let (mut t, policy, _m) = setup(1000);
    let nonce = b"n";
    let quote = t.attest(nonce).unwrap();
    let handle = t
        .provision_key(SecretBytes::from_slice(&KEY), &quote, &policy, nonce, 1000)
        .unwrap();

    // seal output wraps the key; the raw key bytes are absent.
    let sealed = t.seal(handle).unwrap();
    assert!(
        !sealed.wrapped.windows(KEY.len()).any(|w| w == KEY),
        "raw key must not appear in sealed state"
    );
    // gated decryption never returns the key either (covered below); there is no
    // method on the Tee trait that returns the key (interface guarantee).
}

// TST-TEE-V2-011: decrypt_gated releases only the bounded gated form, never bulk
// plaintext, when the asset exceeds the policy bound.
#[test]
fn tst_tee_v2_011_gated_output_not_bulk() {
    let (mut t, policy, _m) = setup(1000);
    let nonce = b"n";
    let quote = t.attest(nonce).unwrap();
    let handle = t
        .provision_key(SecretBytes::from_slice(&KEY), &quote, &policy, nonce, 1000)
        .unwrap();

    let plaintext = vec![0xABu8; 1000];
    let content_nonce = [7u8; 12];
    let ciphertext = seal(&KEY, &content_nonce, &plaintext, b"content-aad").unwrap();
    let out_policy = OutputPolicy {
        form: OutputForm::Frame,
        max_bytes: 64,
    };
    let req = DecryptRequest {
        nonce: content_nonce,
        ciphertext: &ciphertext,
        aad: b"content-aad",
        policy: &out_policy,
    };
    let ConsumableOutput { form, bytes } = t.decrypt_gated(handle, &req).unwrap();
    assert_eq!(form, OutputForm::Frame);
    assert_eq!(bytes.len(), 64, "bounded to the policy");
    assert!(
        bytes.len() < plaintext.len(),
        "bulk plaintext never released"
    );
    assert_eq!(
        bytes.as_slice(),
        &plaintext[..64],
        "gated frame is the bounded prefix"
    );
}

// TST-TEE-V2-002: seal/unseal round-trips across a restart bound to the measurement,
// after re-attestation; a wrong measurement cannot unseal.
#[test]
fn tst_tee_v2_002_seal_unseal_roundtrip() {
    let (mut t1, policy, measurement) = setup(1000);
    let (root_pub, root_priv) = root_keypair(b"attestation-root");
    let nonce = b"n";
    let q1 = t1.attest(nonce).unwrap();
    let handle = t1
        .provision_key(SecretBytes::from_slice(&KEY), &q1, &policy, nonce, 1000)
        .unwrap();
    let sealed = t1.seal(handle).unwrap();

    // a fresh instance with the same measurement re-attests and unseals.
    let mut t2 = SoftwareTee::new(Backend::TeeHsm, measurement, root_priv).unwrap();
    t2.set_clock(1000);
    let q2 = t2.attest(nonce).unwrap();
    let h2 = t2.unseal(&sealed, &q2, &policy, nonce, 1000).unwrap();
    // restored key decrypts.
    let ct = seal(&KEY, &[1u8; 12], b"hi", b"a").unwrap();
    let out_policy = OutputPolicy {
        form: OutputForm::OneShotRender,
        max_bytes: 16,
    };
    let req = DecryptRequest {
        nonce: [1u8; 12],
        ciphertext: &ct,
        aad: b"a",
        policy: &out_policy,
    };
    assert_eq!(t2.decrypt_gated(h2, &req).unwrap().bytes, b"hi");

    // a different measurement cannot unseal.
    let (_p, root_priv2) = root_keypair(b"attestation-root");
    let mut t3 = SoftwareTee::new(
        Backend::TeeHsm,
        Measurement::of(b"other-code").0,
        root_priv2,
    )
    .unwrap();
    t3.set_clock(1000);
    let q3 = t3.attest(nonce).unwrap();
    let other_policy = AttestationPolicy {
        expected_measurement: Measurement::of(b"other-code"),
        root_pubkey: root_pub,
        max_age_secs: 300,
    };
    assert_eq!(
        t3.unseal(&sealed, &q3, &other_policy, nonce, 1000),
        Err(TeeError::Unseal)
    );
}

// TST-TEE-V2-001: each backend is selectable behind the trait; the live hardware
// seam is reachable and fails closed (BackendUnavailable) without an SDK.
#[test]
fn tst_tee_v2_001_backends_selectable() {
    for backend in [
        Backend::CvmSevSnp,
        Backend::CvmTdx,
        Backend::EnclaveSgx,
        Backend::TeeHsm,
    ] {
        let (_pub, priv_k) = root_keypair(b"r");
        let cfg = TeeConfig {
            backend,
            software: Some(SoftwareParams {
                measurement: Measurement::of(MEASURE).0,
                attest_root_priv: priv_k,
            }),
        };
        let t = build_tee(cfg).unwrap();
        assert_eq!(t.backend(), backend);
    }
    // live hardware seam (no software params): reachable, fails closed.
    let cfg = TeeConfig {
        backend: Backend::TeeHsm,
        software: None,
    };
    let live = build_tee(cfg).unwrap();
    assert_eq!(live.backend(), Backend::TeeHsm);
    assert_eq!(live.attest(b"n").err(), Some(TeeError::BackendUnavailable));
}

// Eligibility gate logic (full SPV/fail-closed wiring lands in Step 4): fail-closed on
// unreachable chain, reject holder-supplied assertions, deny stale/revoked.
#[test]
fn eligibility_gate_logic() {
    let (mut t, policy, _m) = setup(1000);
    let nonce = b"n";
    let q = t.attest(nonce).unwrap();
    let h = t
        .provision_key(SecretBytes::from_slice(&KEY), &q, &policy, nonce, 1000)
        .unwrap();
    let base = EligibilityEvidence {
        chain_reachable: true,
        spv_verified: true,
        age_secs: 10,
        eligible: true,
    };

    assert_eq!(
        t.check_eligibility(h, &base, 60).unwrap(),
        Eligibility::Eligible
    );
    let offline = EligibilityEvidence {
        chain_reachable: false,
        ..base.clone()
    };
    assert_eq!(
        t.check_eligibility(h, &offline, 60),
        Err(TeeError::ChainUnreachable)
    );
    let forged = EligibilityEvidence {
        spv_verified: false,
        ..base.clone()
    };
    assert_eq!(
        t.check_eligibility(h, &forged, 60),
        Err(TeeError::ForgedEligibility)
    );
    let stale = EligibilityEvidence {
        age_secs: 120,
        ..base.clone()
    };
    assert_eq!(
        t.check_eligibility(h, &stale, 60),
        Err(TeeError::NotEligible)
    );
    let revoked = EligibilityEvidence {
        eligible: false,
        ..base.clone()
    };
    assert_eq!(
        t.check_eligibility(h, &revoked, 60).unwrap(),
        Eligibility::Denied
    );
}

// TST-OUT-V2-002: the optional forensic watermark is present and holder/session-bound
// (traceability only; it does NOT prevent capture).
#[test]
fn tst_out_v2_002_watermark_holder_session_bound() {
    let policy = OutputPolicy {
        form: OutputForm::Frame,
        max_bytes: 8,
    };
    let plaintext = vec![0u8; 100];
    let a = tee::gate_watermarked(&policy, &plaintext, 1, 7);
    let b = tee::gate_watermarked(&policy, &plaintext, 2, 7); // different holder
    let c = tee::gate_watermarked(&policy, &plaintext, 1, 8); // different session

    // gated bytes (8) + watermark (32).
    assert_eq!(a.bytes.len(), 8 + tee::WATERMARK_LEN);
    let wm_a = &a.bytes[8..];
    assert_eq!(wm_a, &tee::watermark_tag(1, 7));
    assert_ne!(wm_a, &b.bytes[8..], "watermark is holder-bound");
    assert_ne!(wm_a, &c.bytes[8..], "watermark is session-bound");
}

// TST-SEC-V2-031: no secret (key or plaintext) leaks via error Display/Debug. A
// decryption that fails inside the TEE yields an error that names a condition, never
// the key or the plaintext (REQ-SEC-V2-031, REQ-ERR-003 discipline).
#[test]
fn tst_sec_v2_031_no_secret_in_errors() {
    let (mut t, policy, _m) = setup(1000);
    let nonce = b"n";
    let quote = t.attest(nonce).unwrap();
    let handle = t
        .provision_key(SecretBytes::from_slice(&KEY), &quote, &policy, nonce, 1000)
        .unwrap();
    // tampered ciphertext -> Decrypt error; the error text must not contain the key.
    let op = OutputPolicy {
        form: OutputForm::Frame,
        max_bytes: 8,
    };
    let req = DecryptRequest {
        nonce: [0u8; 12],
        ciphertext: b"not-a-valid-ct",
        aad: b"x",
        policy: &op,
    };
    let err = t.decrypt_gated(handle, &req).unwrap_err();
    let rendered = format!("{err}{err:?}");
    let key_hex: String = KEY.iter().map(|b| format!("{b:02x}")).collect();
    assert!(!rendered.contains(&key_hex), "key must not appear in error");
    assert!(
        !rendered.contains("4242424242"),
        "raw key bytes must not appear"
    );
    assert_eq!(err, TeeError::Decrypt);
}

// TST-TEEH-V2-004: two-enclave bulk-content split. The content key is released from
// the custody enclave to a co-attested bulk enclave only (encrypted to its key after
// attestation); the bulk enclave recovers it, but the holder cannot, and the raw key
// never appears in the wrap.
#[test]
fn tst_teeh_v2_004_two_enclave_handoff() {
    let now = 1000;
    // the bulk CVM enclave: an ECIES keypair + an attestation it is the right code.
    let (bulk_pub, bulk_priv) = root_keypair(b"bulk-cvm");
    let (att_pub, att_priv) = root_keypair(b"platform-root");
    let measurement = Measurement::of(b"bulk-cvm-code").0;
    let mut bulk_tee = SoftwareTee::new(Backend::CvmSevSnp, measurement, att_priv).unwrap();
    bulk_tee.set_clock(now);
    let bulk_quote = bulk_tee.attest(b"hn").unwrap();
    let policy = AttestationPolicy {
        expected_measurement: Measurement(measurement),
        root_pubkey: att_pub,
        max_age_secs: 300,
    };

    let content_key = SecretBytes::from_slice(&KEY);
    let wrapped =
        tee::release_to_bulk_enclave(&content_key, &bulk_pub, &bulk_quote, &policy, b"hn", now)
            .unwrap();
    // the raw key never appears in the enclave-to-enclave wrap.
    assert!(!wrapped.bytes.windows(KEY.len()).any(|w| w == KEY));

    // only the bulk enclave (its private key) can recover the content key.
    let recovered = tee::receive_in_bulk_enclave(&bulk_priv, &wrapped).unwrap();
    assert_eq!(recovered.expose(), &KEY);

    // a holder (different key) cannot recover it.
    let (_h_pub, holder_priv) = root_keypair(b"holder");
    assert!(tee::receive_in_bulk_enclave(&holder_priv, &wrapped).is_err());

    // release is refused if the bulk enclave's attestation does not verify.
    let bad_policy = AttestationPolicy {
        expected_measurement: Measurement::of(b"wrong-code"),
        root_pubkey: att_pub,
        max_age_secs: 300,
    };
    assert_eq!(
        tee::release_to_bulk_enclave(
            &content_key,
            &bulk_pub,
            &bulk_quote,
            &bad_policy,
            b"hn",
            now
        ),
        Err(TeeError::AttestationFailed)
    );
}

// TST-TEE-V2-001 live backends: real attestation + provisioning need real hardware
// and the vendor SDK; #[ignore] naming the exact backend/quote (REQ-TST-050).
#[test]
#[ignore = "live SEV-SNP CVM + SEV-SNP attestation report unavailable in CI"]
fn tst_tee_v2_001_live_sev_snp() {
    panic!("requires a live AMD SEV-SNP confidential VM and its attestation report");
}

#[test]
#[ignore = "live Intel TDX CVM + DCAP quote unavailable in CI"]
fn tst_tee_v2_001_live_tdx() {
    panic!("requires a live Intel TDX confidential VM and an Intel DCAP quote");
}

#[test]
#[ignore = "live Intel SGX enclave + DCAP quote unavailable in CI"]
fn tst_tee_v2_001_live_sgx() {
    panic!("requires a live Intel SGX enclave and an Intel DCAP quote");
}

#[test]
#[ignore = "live cloud HSM/KMS attested enclave unavailable in CI (set TEE_HSM_ENDPOINT)"]
fn tst_teeh_v2_001_live_tee_hsm() {
    panic!("requires a live cloud KMS/HSM attested enclave and its attestation");
}
