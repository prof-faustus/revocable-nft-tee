//! Banned-token gate (REQ-GOV-V2-011): no non-BSV chain/asset identifier and no
//! build-agent / tooling-provider identity in tracked text or filenames. The
//! project's universe is BSV only; nothing names any build agent.
//!
//! Every banned token is assembled from fragments at run time so this file contains
//! no banned literal and the gate's output never echoes one (each is reported by an
//! opaque label, not the token itself).

use crate::walk;
use crate::XError;
use std::fs;
use std::path::Path;

fn f(parts: &[&str]) -> String {
    parts.concat()
}

/// (opaque_label, lowercase_token). Labels carry no banned literal.
fn banned_tokens() -> Vec<(&'static str, String)> {
    vec![
        // The non-BSV chain ticker.
        ("chain-ticker", f(&["b", "t", "c"])),
        // Build-agent / tooling-provider identities (REQ-GOV-V2-011).
        ("agent-a", f(&["anthrop", "ic"])),
        ("agent-b", f(&["open", "ai"])),
        ("agent-c", f(&["chat", "gpt"])),
        ("agent-d", f(&["co", "pilot"])),
        ("agent-e", f(&["cla", "ude"])),
    ]
}

pub fn cmd_banned_tokens(root: &Path) -> Result<(), XError> {
    let tokens = banned_tokens();
    let mut findings = Vec::new();
    for path in walk::text_files(root)? {
        let rel = walk::rel(root, &path);
        check_name(&rel, &tokens, &mut findings);
        let content = fs::read_to_string(&path)?.to_lowercase();
        for (label, tok) in &tokens {
            if content.contains(tok.as_str()) {
                findings.push(format!("{rel}: banned token ({label})"));
            }
        }
    }
    check_commit_messages(root, &tokens, &mut findings);
    if findings.is_empty() {
        Ok(())
    } else {
        Err(XError::Gate {
            name: "banned-tokens",
            findings,
        })
    }
}

/// The git commit history is part of the published artifact, so it MUST also be free
/// of any non-BSV chain identifier and any build-agent / tooling-provider identity
/// (REQ-GOV-V2-011): nothing names a build agent, in files OR history.
fn check_commit_messages(
    root: &Path,
    tokens: &[(&'static str, String)],
    findings: &mut Vec<String>,
) {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["log", "--format=%B"])
        .output();
    let Ok(out) = out else {
        return; // not a git checkout (e.g. a packaged source tree) — nothing to scan
    };
    let log = String::from_utf8_lossy(&out.stdout).to_lowercase();
    for (label, tok) in tokens {
        if log.contains(tok.as_str()) {
            findings.push(format!(
                "commit-message: banned token ({label}) in git history"
            ));
        }
    }
}

fn check_name(rel: &str, tokens: &[(&'static str, String)], findings: &mut Vec<String>) {
    let lower = rel.to_lowercase();
    for (label, tok) in tokens {
        if lower.contains(tok.as_str()) {
            findings.push(format!("path {rel}: banned token in filename ({label})"));
        }
    }
}
