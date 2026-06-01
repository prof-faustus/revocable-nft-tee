//! RTM structural gate (REQ-GOV-V2-010): `docs/RTM.csv` is well-formed, every row
//! has the four required fields, requirement ids are unique and well-prefixed, and
//! the verification method is one of T/A/I/D (possibly combined). It also checks for
//! orphan tests: every `TST-*` id named in the RTM MUST be referenced in a source
//! file (a test or its mapping comment), so no requirement points at a missing test.

use crate::walk;
use crate::XError;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

const HEADER: &str = "req_id,area,verification,test_ids";

pub fn cmd_rtm(root: &Path) -> Result<(), XError> {
    let path = root.join("docs").join("RTM.csv");
    let content = match fs::read_to_string(&path) {
        Ok(c) => c,
        Err(_) => {
            return Err(XError::Gate {
                name: "rtm",
                findings: vec!["docs/RTM.csv: missing".to_owned()],
            })
        }
    };
    let mut findings = Vec::new();
    validate(&content, &mut findings);
    check_no_orphan_tests(root, &content, &mut findings)?;
    if findings.is_empty() {
        Ok(())
    } else {
        Err(XError::Gate {
            name: "rtm",
            findings,
        })
    }
}

/// Every `TST-*` id named in the RTM must appear in a source file, so a requirement
/// never maps to a test that does not exist (REQ-GOV-V2-010, no orphans).
fn check_no_orphan_tests(
    root: &Path,
    content: &str,
    findings: &mut Vec<String>,
) -> Result<(), XError> {
    let mut tst_ids: BTreeSet<String> = BTreeSet::new();
    for line in content.lines().skip(1) {
        if let Some(field) = line.split(',').nth(3) {
            let id = field.trim();
            if id.starts_with("TST-") {
                tst_ids.insert(id.to_owned());
            }
        }
    }
    if tst_ids.is_empty() {
        return Ok(());
    }
    let mut corpus = String::new();
    for file in walk::files_with_ext(root, "rs")? {
        corpus.push_str(&fs::read_to_string(&file)?);
        corpus.push('\n');
    }
    for id in tst_ids {
        if !corpus.contains(&id) {
            findings.push(format!(
                "RTM: orphan test id '{id}' (not referenced in any source)"
            ));
        }
    }
    Ok(())
}

fn validate(content: &str, findings: &mut Vec<String>) {
    let mut lines = content.lines();
    match lines.next() {
        Some(h) if h.trim() == HEADER => {}
        _ => findings.push(format!("RTM header must be '{HEADER}'")),
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut rows = 0usize;
    for (i, raw) in lines.enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        rows = rows.saturating_add(1);
        validate_row(line, i.saturating_add(2), &mut seen, findings);
    }
    if rows == 0 {
        findings.push("RTM has no requirement rows".to_owned());
    }
}

fn validate_row(
    line: &str,
    lineno: usize,
    seen: &mut BTreeSet<String>,
    findings: &mut Vec<String>,
) {
    let fields: Vec<&str> = line.split(',').map(str::trim).collect();
    if fields.len() < 4 {
        findings.push(format!(
            "RTM line {lineno}: expected 4 fields, got {}",
            fields.len()
        ));
        return;
    }
    let req = fields.first().copied().unwrap_or("");
    let verification = fields.get(2).copied().unwrap_or("");
    let tests = fields.get(3).copied().unwrap_or("");
    if !req.starts_with("REQ-") {
        findings.push(format!(
            "RTM line {lineno}: req_id '{req}' must start with REQ-"
        ));
    }
    if !seen.insert(req.to_owned()) {
        findings.push(format!("RTM line {lineno}: duplicate req_id '{req}'"));
    }
    if !valid_verification(verification) {
        findings.push(format!(
            "RTM line {lineno}: bad verification '{verification}' (T/A/I/D)"
        ));
    }
    if tests.is_empty() {
        findings.push(format!("RTM line {lineno}: empty test_ids for '{req}'"));
    }
}

fn valid_verification(v: &str) -> bool {
    !v.is_empty()
        && v.chars()
            .all(|c| matches!(c, 'T' | 'A' | 'I' | 'D' | '+' | ' '))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn verification_method_accepts_tand_combos_rejects_others() {
        assert!(valid_verification("T"));
        assert!(valid_verification("A + I"));
        assert!(valid_verification("A+I"));
        assert!(!valid_verification(""));
        assert!(!valid_verification("X"));
        assert!(!valid_verification("tee"));
    }

    #[test]
    fn well_formed_rtm_passes_malformed_is_caught() {
        let good = "req_id,area,verification,test_ids\nREQ-X-V2-001,X,T,TST-X-V2-001\n";
        let mut findings = Vec::new();
        validate(good, &mut findings);
        assert!(findings.is_empty(), "{findings:?}");

        let bad_header = "wrong\nREQ-X-V2-001,X,T,TST\n";
        let mut f2 = Vec::new();
        validate(bad_header, &mut f2);
        assert!(f2.iter().any(|m| m.contains("header")));

        let dup = "req_id,area,verification,test_ids\nREQ-A-V2-1,A,T,t\nREQ-A-V2-1,A,T,t\n";
        let mut f3 = Vec::new();
        validate(dup, &mut f3);
        assert!(f3.iter().any(|m| m.contains("duplicate")));

        let missing_prefix = "req_id,area,verification,test_ids\nFOO-1,A,T,t\n";
        let mut f4 = Vec::new();
        validate(missing_prefix, &mut f4);
        assert!(f4.iter().any(|m| m.contains("must start with REQ-")));
    }
}
