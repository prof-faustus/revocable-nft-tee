#![forbid(unsafe_code)]
//! `rnft-cli`: the v2 reference command-line driver. `demo` runs the full
//! mint/access/revoke/burn lifecycle over the offline reference TEE and the genuine
//! v1 block-181 SPV fixture; `backends` lists the selectable TEE backends.

use clap::{Parser, Subcommand};
use std::process::ExitCode;
use tee::Backend;

#[derive(Parser)]
#[command(
    name = "rnft-cli",
    about = "Revocable TEE-sealed NFT reference driver (BSV)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the full mint -> access -> revoke -> access(denied) -> burn lifecycle.
    Demo,
    /// List the selectable TEE backends and the pinned defaults.
    Backends,
    /// Emit a real token-issuance transaction (token_id + raw tx hex) so a live BSV
    /// node can fund, sign, and broadcast it. The outputs are the owner P2PKH control
    /// output and the canonical TokenRecord OP_FALSE OP_RETURN data carrier.
    EmitIssuance,
    /// Verify a transaction's SPV inclusion against a block header (data read from
    /// stdin, extracted from a live BSV node), using the build's bsv::verify_against_chain.
    VerifySpv,
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Demo => run_demo(),
        Command::EmitIssuance => emit_issuance(),
        Command::VerifySpv => verify_spv(),
        Command::Backends => {
            print_backends();
            ExitCode::SUCCESS
        }
    }
}

fn print_backends() {
    println!("Selectable TEE backends (REQ-TEE-V2-001):");
    for b in [
        Backend::CvmSevSnp,
        Backend::CvmTdx,
        Backend::EnclaveSgx,
        Backend::TeeHsm,
    ] {
        println!("  - {}", b.as_str());
    }
    println!("Pinned default: tee-hsm (key custody) + cvm-sev-snp (bulk content).");
}

fn verify_spv() -> ExitCode {
    let mut input = String::new();
    if std::io::Read::read_to_string(&mut std::io::stdin(), &mut input).is_err() {
        eprintln!("verify-spv: failed to read stdin");
        return ExitCode::FAILURE;
    }
    let tokens: Vec<&str> = input.split_whitespace().collect();
    match cli::verify_spv_from_tokens(&tokens) {
        Ok(height) => {
            println!("SPV PASS: tx included, anchored to header at height {height}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("SPV FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}

fn emit_issuance() -> ExitCode {
    match cli::issuance_hex() {
        Ok((token_id, tx_hex)) => {
            println!("token_id {token_id}");
            println!("tx {tx_hex}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("emit-issuance failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_demo() -> ExitCode {
    match cli::run_lifecycle() {
        Ok(report) => {
            println!("token_id          : {}", report.token_id);
            println!(
                "member access     : {} ({} gated bytes)",
                report.member_access_granted, report.gated_output_len
            );
            println!("revoked access    : denied ({:?})", report.revoked_denial);
            println!("content key burned: {}", report.content_key_shredded);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("lifecycle failed: {e}");
            ExitCode::FAILURE
        }
    }
}
