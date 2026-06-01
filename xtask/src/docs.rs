//! Overclaim / terminology gate (REQ-DOC-V2-003 honesty rule). Two checks:
//!
//! 1. NEGATIVE — no prohibited *affirmative* overclaim phrase appears in any `*.md`.
//!    The honest property the docs may state is bounded; claiming more (retract
//!    already-seen content, prevent output capture, trustlessness, or revocation
//!    against a compromised TEE) is a build failure. Banned phrases are exact and
//!    assembled from fragments; honest negations are phrased to never contain them.
//!
//! 2. POSITIVE — SECURITY.md SHALL state the central property with all three
//!    caveats (TEE integrity / side-channel, fail-closed freshness, output
//!    boundary). Absence of any caveat marker fails the gate.

use crate::walk;
use crate::XError;
use std::fs;
use std::path::Path;

fn f(parts: &[&str]) -> String {
    parts.concat()
}

/// (label, exact lowercase phrase that an honest doc never contains).
fn banned_phrases() -> Vec<(&'static str, String)> {
    vec![
        ("overclaim-uncopyable", f(&["unco", "pyable"])),
        ("overclaim-cannot-copy", f(&["cannot be ", "copied"])),
        ("overclaim-impossible-copy", f(&["impossible to ", "copy"])),
        ("overclaim-screenshot-proof", f(&["screenshot", "-proof"])),
        ("overclaim-copy-proof", f(&["copy", "-proof"])),
        ("overclaim-unseeable", f(&["unsee", "able"])),
        ("overclaim-clawback", f(&["claw", "-back"])),
        ("overclaim-is-trustless", f(&["is ", "trustless"])),
        ("overclaim-fully-trustless", f(&["fully ", "trustless"])),
        ("overclaim-trustless-system", f(&["trustless ", "system"])),
        ("overclaim-prevents-capture", f(&["prevents ", "capture"])),
        (
            "overclaim-immune-collusion",
            f(&["immune to ", "collusion"]),
        ),
    ]
}

/// Lowercase markers SECURITY.md must contain (the three honest caveats + the
/// central property + the explicit output-boundary disclaimer).
fn required_markers() -> [&'static str; 5] {
    [
        "forward-revocable",
        "fail-closed",
        "output-boundary",
        "side-channel",
        "does not prevent output-boundary capture",
    ]
}

pub fn cmd_overclaim(root: &Path) -> Result<(), XError> {
    let mut findings = Vec::new();
    let phrases = banned_phrases();
    for path in walk::files_with_ext(root, "md")? {
        let rel = walk::rel(root, &path);
        let content = fs::read_to_string(&path)?.to_lowercase();
        for (label, phrase) in &phrases {
            if content.contains(phrase.as_str()) {
                findings.push(format!("{rel}: prohibited overclaim ({label})"));
            }
        }
    }
    check_required(root, &mut findings)?;
    if findings.is_empty() {
        Ok(())
    } else {
        Err(XError::Gate {
            name: "overclaim",
            findings,
        })
    }
}

fn check_required(root: &Path, findings: &mut Vec<String>) -> Result<(), XError> {
    let security = root.join("docs").join("SECURITY.md");
    let content = match fs::read_to_string(&security) {
        Ok(c) => c.to_lowercase(),
        Err(_) => {
            findings.push("docs/SECURITY.md: missing (must state the honest property)".to_owned());
            return Ok(());
        }
    };
    for marker in required_markers() {
        if !content.contains(marker) {
            findings.push(format!(
                "docs/SECURITY.md: missing required caveat marker '{marker}'"
            ));
        }
    }
    Ok(())
}
