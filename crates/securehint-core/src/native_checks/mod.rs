pub mod dockerfile;
pub mod env;
pub mod firebase;
pub mod privacy;
pub mod supabase;

use crate::models::{RawFinding, Source, SourceRunSummary};
use crate::scanners::ScannerStatus;
use chrono::Utc;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub fn run_native_checks(
    canonical_root: &Path,
    target_files: &[PathBuf],
    enable_pdpl_signals: bool,
) -> (SourceRunSummary, Vec<RawFinding>) {
    let start = Instant::now();
    let mut findings = Vec::new();
    let today = Utc::now().date_naive();

    findings.extend(env::check_env_files(canonical_root, target_files));
    findings.extend(supabase::check_supabase_migrations(canonical_root, target_files));
    findings.extend(firebase::check_firebase_rules(canonical_root, target_files, today));
    findings.extend(dockerfile::check_dockerfiles(canonical_root, target_files));
    if enable_pdpl_signals {
        findings.extend(privacy::check_privacy_signals(canonical_root, target_files));
    }

    let summary = SourceRunSummary {
        source: Source::Native,
        status: ScannerStatus::Completed,
        reason: None,
        duration_ms: start.elapsed().as_millis() as u64,
        raw_finding_count: findings.len(),
    };

    (summary, findings)
}

pub(crate) fn to_rel_path(canonical_root: &Path, path: &Path) -> String {
    path.strip_prefix(canonical_root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}
