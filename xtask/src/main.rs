#![forbid(unsafe_code)]
//! `xtask`: the v2 project gate runner (REQ-GOV-V2 gates), run as
//! `cargo run -p xtask -- <command>`.
//!
//! Commands:
//! - `banned-tokens` — fail if any banned non-BSV chain/asset identifier or any
//!   build-agent / tooling-provider identity appears in tracked text or filenames
//!   (REQ-GOV-V2-011). Tokens are assembled from fragments at run time, so this
//!   gate's own source contains no banned literal and never echoes one.
//! - `overclaim` — fail if any prohibited *affirmative* overclaim phrase appears in
//!   the docs, and fail if SECURITY.md does not state the three honest caveats
//!   (REQ-DOC-V2-003 honesty rule).
//! - `fn-size` — fail if any function body exceeds the page limit (REQ-GOV-V2-001).
//! - `rtm` — structural validation of `docs/RTM.csv` (no orphan rows).
//! - `sbom` — generate a CycloneDX SBOM from Cargo.lock and fail if empty.
//! - `all` — run all of the above.

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod banned;
mod docs;
mod fnsize;
mod rtm;
mod sbom;
mod walk;

const MAX_FN_LINES: usize = 60;
const SKIP_DIRS: [&str; 5] = ["target", ".git", "node_modules", "legacy", "fuzz"];

#[derive(Debug)]
pub enum XError {
    Io(std::io::Error),
    Gate {
        name: &'static str,
        findings: Vec<String>,
    },
    Usage,
    NoRoot,
}

impl fmt::Display for XError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "io error: {e}"),
            Self::Gate { name, findings } => {
                writeln!(
                    f,
                    "gate '{name}' FAILED with {} finding(s):",
                    findings.len()
                )?;
                for item in findings {
                    writeln!(f, "  - {item}")?;
                }
                Ok(())
            }
            Self::Usage => write!(
                f,
                "usage: xtask <banned-tokens|overclaim|fn-size|rtm|sbom|all>"
            ),
            Self::NoRoot => write!(f, "cannot determine workspace root"),
        }
    }
}
impl std::error::Error for XError {}
impl From<std::io::Error> for XError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

fn main() -> ExitCode {
    let root = match workspace_root() {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    let outcome = match std::env::args().nth(1).as_deref() {
        Some("banned-tokens") => banned::cmd_banned_tokens(&root),
        Some("overclaim") => docs::cmd_overclaim(&root),
        Some("fn-size") => fnsize::cmd_fn_size(&root),
        Some("rtm") => rtm::cmd_rtm(&root),
        Some("sbom") => sbom::cmd_sbom(&root),
        Some("all") => cmd_all(&root),
        _ => Err(XError::Usage),
    };
    match outcome {
        Ok(()) => {
            println!("xtask: OK");
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

fn fail(e: &XError) -> ExitCode {
    eprintln!("xtask: {e}");
    ExitCode::FAILURE
}

fn workspace_root() -> Result<PathBuf, XError> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .ok_or(XError::NoRoot)
}

fn cmd_all(root: &Path) -> Result<(), XError> {
    banned::cmd_banned_tokens(root)?;
    docs::cmd_overclaim(root)?;
    fnsize::cmd_fn_size(root)?;
    rtm::cmd_rtm(root)?;
    sbom::cmd_sbom(root)
}
