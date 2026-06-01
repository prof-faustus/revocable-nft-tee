//! Function-size gate (REQ-GOV-V2-001, inherits v1 REQ-GOV-015): no function body
//! exceeds one page (`MAX_FN_LINES`). A pragmatic brace-depth scan over `*.rs`,
//! ignoring `//` line comments. Power-of-Ten: keep functions short and reviewable.

use crate::walk;
use crate::{XError, MAX_FN_LINES};
use std::fs;
use std::path::Path;

pub fn cmd_fn_size(root: &Path) -> Result<(), XError> {
    let mut findings = Vec::new();
    for path in walk::files_with_ext(root, "rs")? {
        let rel = walk::rel(root, &path);
        let content = fs::read_to_string(&path)?;
        scan_file(&rel, &content, &mut findings);
    }
    if findings.is_empty() {
        Ok(())
    } else {
        Err(XError::Gate {
            name: "fn-size",
            findings,
        })
    }
}

fn strip_comment(line: &str) -> &str {
    match line.find("//") {
        Some(i) => line.get(..i).unwrap_or(line),
        None => line,
    }
}

fn delta(line: &str) -> i64 {
    let open = line.chars().filter(|c| *c == '{').count();
    let close = line.chars().filter(|c| *c == '}').count();
    i64::try_from(open).unwrap_or(0) - i64::try_from(close).unwrap_or(0)
}

fn is_fn_start(line: &str) -> bool {
    let t = line.trim_start();
    let heads = [
        "fn ",
        "pub fn ",
        "pub(crate) fn ",
        "async fn ",
        "pub async fn ",
        "const fn ",
        "pub const fn ",
        "unsafe fn ",
        "pub unsafe fn ",
    ];
    heads.iter().any(|h| t.starts_with(h))
}

fn scan_file(rel: &str, content: &str, findings: &mut Vec<String>) {
    let mut in_body = false;
    let mut pending = false;
    let mut depth: i64 = 0;
    let mut start = 0usize;
    let mut count = 0usize;
    for (idx, raw) in content.lines().enumerate() {
        let line = strip_comment(raw);
        if !in_body && !pending && is_fn_start(line) {
            pending = true;
        }
        let d = delta(line);
        if pending && line.contains('{') {
            pending = false;
            in_body = true;
            depth = 0;
            start = idx.saturating_add(1);
            count = 0;
        }
        if in_body {
            count = count.saturating_add(1);
            depth = depth.saturating_add(d);
            if depth <= 0 {
                in_body = false;
                if count > MAX_FN_LINES {
                    findings.push(format!(
                        "{rel}:{start}: function body {count} lines > {MAX_FN_LINES}"
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn small_function_passes_oversized_is_flagged() {
        let small = "fn a() {\n    let x = 1;\n}\n";
        let mut f1 = Vec::new();
        scan_file("x.rs", small, &mut f1);
        assert!(f1.is_empty());

        // a body of 80 statement lines exceeds the 60-line page limit.
        let body: String = (0..80).map(|_| "    let _y = 0;\n").collect();
        let big = format!("fn b() {{\n{body}}}\n");
        let mut f2 = Vec::new();
        scan_file("x.rs", &big, &mut f2);
        assert!(f2.iter().any(|m| m.contains("> 60")), "{f2:?}");
    }

    #[test]
    fn detects_fn_headers_and_ignores_line_comments() {
        assert!(is_fn_start("    pub fn foo() {"));
        assert!(is_fn_start("fn bar() {"));
        assert!(!is_fn_start("let fnord = 1;"));
        assert_eq!(strip_comment("code(); // brace { here"), "code(); ");
        assert_eq!(delta("{ {  }"), 1);
    }
}
