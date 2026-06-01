#![forbid(unsafe_code)]
//! `tee`: attested sealed decryption (REQ-TEE-V2 / REQ-ATT-V2 / REQ-OUT-V2).
//!
//! The crate abstracts sealed decryption behind the [`Tee`] trait with four
//! selectable backends — `cvm-sev-snp`, `cvm-tdx`, `enclave-sgx`, `tee-hsm`
//! (REQ-TEE-V2-001). The decryption capability is provisioned INTO the sealed
//! environment under a verified remote attestation and **never** leaves it: there
//! is no API that returns the key (REQ-TEE-V2-010). Decryption happens inside and
//! releases ONLY the gated, consumable output form declared in the token policy —
//! never the bulk plaintext (REQ-TEE-V2-011).
//!
//! ## Hardware honesty (REQ-TEE-V2-009, REQ-TST-050)
//!
//! Real SGX / SEV-SNP / TDX / cloud-HSM hardware and their attestation SDKs are not
//! present in this build environment. All backend-agnostic, security-relevant logic
//! — attestation-quote verification, the key-never-leaves interface, gated output,
//! seal/unseal — is implemented for real and tested with the deterministic
//! [`software::SoftwareTee`] reference backend, which is explicitly **NOT a hardware
//! security boundary** (it is a logic model for offline tests and development). The
//! actual hardware seam ([`syscall`]) is the single module where a real backend
//! SDK's FFI would live; with no SDK linked it carries no `unsafe` and its live
//! operations return [`TeeError::BackendUnavailable`], with live paths exercised by
//! `#[ignore]` tests naming the exact backend/quote. This crate stays
//! `forbid(unsafe_code)` until a real backend SDK is linked, at which point the
//! `unsafe` lives only in [`syscall`] with `// SAFETY:` justifications.

mod attest;
mod backend;
mod handoff;
mod output;
mod software;
mod syscall;
mod tee;

pub use attest::{sign_quote_body, verify_quote, AttestationPolicy, AttestationQuote, Measurement};
pub use handoff::{receive_in_bulk_enclave, release_to_bulk_enclave};
pub use backend::{build_tee, Backend, SoftwareParams, TeeConfig};
pub use output::{
    gate_watermarked, watermark_tag, ConsumableOutput, OutputForm, OutputPolicy, WATERMARK_LEN,
};
pub use software::SoftwareTee;
pub use syscall::HardwareBackend;
pub use tee::{
    DecryptRequest, Eligibility, EligibilityEvidence, KeyHandle, SealedState, Tee, TeeError,
};
