//! SBOM gate (REQ-GOV-V2-001, inherits v1 REQ-CON-020): generate a minimal
//! CycloneDX SBOM from Cargo.lock (no external tool) and fail if it is empty.

use crate::XError;
use std::fs;
use std::path::Path;

pub fn cmd_sbom(root: &Path) -> Result<(), XError> {
    let lock = match fs::read_to_string(root.join("Cargo.lock")) {
        Ok(c) => c,
        Err(_) => {
            return Err(XError::Gate {
                name: "sbom",
                findings: vec!["Cargo.lock: missing (run a build first)".to_owned()],
            })
        }
    };
    let (json, count) = build_sbom(&lock);
    if count == 0 {
        return Err(XError::Gate {
            name: "sbom",
            findings: vec!["SBOM has no components".to_owned()],
        });
    }
    let out_dir = root.join("docs");
    fs::create_dir_all(&out_dir)?;
    fs::write(out_dir.join("sbom.cyclonedx.json"), json)?;
    Ok(())
}

fn unquote(line: &str, key: &str) -> Option<String> {
    let rest = line.trim().strip_prefix(key)?.trim_start();
    let rest = rest.strip_prefix('=')?.trim();
    let inner = rest.strip_prefix('"')?.strip_suffix('"')?;
    Some(inner.to_owned())
}

fn build_sbom(lock: &str) -> (String, usize) {
    let mut components = Vec::new();
    let mut name: Option<String> = None;
    for line in lock.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            name = None;
        } else if let Some(n) = unquote(trimmed, "name") {
            name = Some(n);
        } else if let Some(v) = unquote(trimmed, "version") {
            if let Some(n) = name.take() {
                components.push((n, v));
            }
        }
    }
    (render(&components), components.len())
}

fn render(components: &[(String, String)]) -> String {
    let mut items = Vec::new();
    for (n, v) in components {
        items.push(format!(
            "    {{\"type\":\"library\",\"name\":\"{n}\",\"version\":\"{v}\"}}"
        ));
    }
    format!(
        "{{\n  \"bomFormat\": \"CycloneDX\",\n  \"specVersion\": \"1.5\",\n  \"components\": [\n{}\n  ]\n}}\n",
        items.join(",\n")
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn build_sbom_extracts_components_from_lockfile() {
        let lock = "[[package]]\nname = \"alpha\"\nversion = \"1.2.3\"\n\n\
                    [[package]]\nname = \"beta\"\nversion = \"0.1.0\"\n";
        let (json, count) = build_sbom(lock);
        assert_eq!(count, 2);
        assert!(json.contains("\"name\":\"alpha\",\"version\":\"1.2.3\""));
        assert!(json.contains("\"name\":\"beta\",\"version\":\"0.1.0\""));
        assert!(json.contains("CycloneDX"));
    }

    #[test]
    fn unquote_reads_only_quoted_key_values() {
        assert_eq!(unquote("name = \"x\"", "name"), Some("x".to_owned()));
        assert_eq!(unquote("version = \"9\"", "version"), Some("9".to_owned()));
        assert_eq!(unquote("source = \"reg\"", "name"), None);
        assert_eq!(unquote("name = bare", "name"), None);
    }
}
