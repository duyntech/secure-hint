use crate::config::ScanLimits;
use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum WalkError {
    #[error("project path does not exist or is not a directory: {0}")]
    InvalidDirectory(PathBuf),
    #[error("refusing to scan protected system or root directory: {0}")]
    ProtectedDirectory(PathBuf),
    #[error("project exceeds max file limit ({found} > {limit}); select a subdirectory or increase the limit")]
    FileLimitExceeded { found: usize, limit: usize },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SkippedSummary {
    pub excluded_dirs: usize,
    pub too_large: usize,
    pub binary_files: usize,
    pub minified_files: usize,
    pub symlinks: usize,
    pub unreadable: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalkResult {
    pub canonical_root: PathBuf,
    pub total_target_files: usize,
    #[serde(skip_serializing, default)]
    pub target_files: Vec<PathBuf>,
    pub lockfiles: Vec<PathBuf>,
    pub project_scanner_configs: Vec<String>,
    pub skipped: SkippedSummary,
}

const LOCKFILE_NAMES: &[&str] = &[
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
];

const UNTRUSTED_SCANNER_CONFIGS: &[&str] = &[
    ".gitleaks.toml",
    ".gitleaksignore",
    "osv-scanner.toml",
    ".semgrepignore",
    ".opengrepignore",
];

pub fn validate_project_root(path: &Path) -> Result<PathBuf, WalkError> {
    if !path.is_dir() {
        return Err(WalkError::InvalidDirectory(path.to_path_buf()));
    }
    let canonical = dunce::canonicalize(path)?;

    // Reject filesystem roots (e.g., "/" or "C:\")
    if canonical.parent().is_none() {
        return Err(WalkError::ProtectedDirectory(canonical));
    }

    let lower = canonical.to_string_lossy().to_lowercase();
    let protected = [
        "c:\\windows",
        "c:\\program files",
        "c:\\program files (x86)",
        "/system",
        "/usr",
        "/etc",
        "/bin",
        "/sbin",
    ];
    if protected.iter().any(|p| lower == *p) {
        return Err(WalkError::ProtectedDirectory(canonical));
    }

    Ok(canonical)
}

pub fn walk_project(path: &Path, limits: &ScanLimits) -> Result<WalkResult, WalkError> {
    let canonical_root = validate_project_root(path)?;
    let excluded_set: HashSet<&str> = limits.excluded_dirs.iter().map(String::as_str).collect();

    // Critical: hidden(false) and git_ignore(false) so .env and .env.local are NEVER skipped.
    let walker = WalkBuilder::new(&canonical_root)
        .hidden(false)
        .git_ignore(false)
        .git_exclude(false)
        .git_global(false)
        .ignore(false)
        .parents(false)
        .follow_links(false)
        .build();

    let mut total_target_files = 0usize;
    let mut target_files = Vec::new();
    let mut lockfiles = Vec::new();
    let mut project_scanner_configs = Vec::new();
    let mut skipped = SkippedSummary::default();

    for entry_res in walker {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => {
                skipped.unreadable += 1;
                continue;
            }
        };

        let entry_path = entry.path();
        if entry_path == canonical_root {
            continue;
        }

        // Check symlink without following
        if entry.path_is_symlink() {
            skipped.symlinks += 1;
            continue;
        }

        let rel = match entry_path.strip_prefix(&canonical_root) {
            Ok(r) => r,
            Err(_) => continue,
        };

        // Check if inside an excluded directory
        if rel.components().any(|c| {
            c.as_os_str()
                .to_str()
                .map(|s| excluded_set.contains(s))
                .unwrap_or(false)
        }) {
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                skipped.excluded_dirs += 1;
            }
            continue;
        }

        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }

        let file_name = entry_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");

        // Track untrusted scanner configs inside project
        if UNTRUSTED_SCANNER_CONFIGS.contains(&file_name) {
            project_scanner_configs.push(rel.to_string_lossy().replace('\\', "/"));
        }

        // Track lockfiles (even if >1MB, since lockfiles like package-lock.json often exceed 1MB)
        if LOCKFILE_NAMES.contains(&file_name) {
            lockfiles.push(entry_path.to_path_buf());
        }

        // Minified check
        let lower_name = file_name.to_lowercase();
        if lower_name.ends_with(".min.js")
            || lower_name.ends_with(".min.css")
            || lower_name.ends_with(".bundle.js")
        {
            skipped.minified_files += 1;
            continue;
        }

        // File size check
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => {
                skipped.unreadable += 1;
                continue;
            }
        };
        if meta.len() > limits.max_file_bytes {
            skipped.too_large += 1;
            continue;
        }

        // Binary check (null-byte in first 8 KB)
        if is_binary_file(entry_path) {
            skipped.binary_files += 1;
            continue;
        }

        total_target_files += 1;
        if total_target_files > limits.max_files {
            return Err(WalkError::FileLimitExceeded {
                found: total_target_files,
                limit: limits.max_files,
            });
        }
        target_files.push(entry_path.to_path_buf());
    }

    Ok(WalkResult {
        canonical_root,
        total_target_files,
        target_files,
        lockfiles,
        project_scanner_configs,
        skipped,
    })
}

fn is_binary_file(path: &Path) -> bool {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut buf = [0u8; 8192];
    match file.read(&mut buf) {
        Ok(n) => buf[..n].contains(&0),
        Err(_) => false,
    }
}
