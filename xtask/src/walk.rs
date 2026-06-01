//! Recursive file walk shared by the gates, skipping build/VCS directories.

use crate::{XError, SKIP_DIRS};
use std::fs;
use std::path::{Path, PathBuf};

const TEXT_EXTS: [&str; 12] = [
    "rs", "toml", "md", "csv", "yml", "yaml", "json", "lock", "txt", "sh", "ps1", "cfg",
];

/// Collect every tracked text file under `root`, skipping `SKIP_DIRS`.
pub fn text_files(root: &Path) -> Result<Vec<PathBuf>, XError> {
    let mut out = Vec::new();
    collect(root, &mut out)?;
    Ok(out)
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), XError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            if is_skipped(&path) {
                continue;
            }
            collect(&path, out)?;
        } else if file_type.is_file() && has_text_ext(&path) {
            out.push(path);
        }
    }
    Ok(())
}

fn is_skipped(path: &Path) -> bool {
    match path.file_name().and_then(|n| n.to_str()) {
        Some(name) => SKIP_DIRS.contains(&name),
        None => false,
    }
}

fn has_text_ext(path: &Path) -> bool {
    match path.extension().and_then(|e| e.to_str()) {
        Some(ext) => TEXT_EXTS.contains(&ext),
        None => false,
    }
}

/// Files matching a specific extension (e.g. "md", "rs"), skipping build dirs.
pub fn files_with_ext(root: &Path, ext: &str) -> Result<Vec<PathBuf>, XError> {
    let mut out = text_files(root)?;
    out.retain(|p| p.extension().and_then(|e| e.to_str()) == Some(ext));
    Ok(out)
}

/// Path rendered relative to `root` with forward slashes, for stable findings.
pub fn rel(root: &Path, path: &Path) -> String {
    let shown = path.strip_prefix(root).unwrap_or(path);
    shown.to_string_lossy().replace('\\', "/")
}
