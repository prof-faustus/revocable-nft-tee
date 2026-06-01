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
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Demo => run_demo(),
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
