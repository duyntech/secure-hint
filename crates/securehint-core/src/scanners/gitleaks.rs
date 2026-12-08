use crate::config::ScanConfig;
use crate::scanners::{run_command_bounded, ScannerKind, ScannerRunSummary, ScannerStatus};
use serde::{Deserialize, Serialize};
use std::path::Path;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct GitleaksFinding {
    #[serde(default, rename = "RuleID")]
    pub rule_id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub start_line: usize,
    #[serde(default)]
    pub end_line: usize,
    #[serde(default)]
    pub start_column: usize,
    #[serde(default)]
    pub end_column: usize,
    #[serde(default)]
    pub secret: String,
    #[serde(default, rename = "Match")]
    pub match_text: String,
    #[serde(default)]
    pub commit: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub date: String,
}

pub async fn run_gitleaks(
    config: &ScanConfig,
    canonical_root: &Path,
    tmp_dir: &Path,
    cancel: CancellationToken,
) -> (ScannerRunSummary, Vec<GitleaksFinding>) {
    if !config.scanner_paths.gitleaks.is_file() {
        return (
            ScannerRunSummary {
                scanner: ScannerKind::Gitleaks,
                status: ScannerStatus::Error,
                reason: Some(format!(
                    "binary not found: {}",
                    config.scanner_paths.gitleaks.display()
                )),
                exit_code: None,
                duration_ms: 0,
                finding_count: 0,
                notes: vec![],
            },
            vec![],
        );
    }

    // Build dynamic gitleaks.toml in tmp_dir with walker excludes
    let template = std::fs::read_to_string(&config.scanner_paths.gitleaks_config_template)
        .unwrap_or_else(|_| "[extend]\nuseDefault = true\n".to_string());
    let mut rendered = template;
    rendered.push_str("\n[allowlist]\npaths = [\n");
    for dir in &config.limits.excluded_dirs {
        let escaped = dir.replace('.', "\\.");
        rendered.push_str(&format!("  '''(^|[\\\\/]){escaped}([\\\\/]|$)''',\n"));
    }
    rendered.push_str("  '''\\.min\\.(js|css)$''',\n");
    rendered.push_str("  '''\\.bundle\\.js$''',\n");
    rendered.push_str("]\n");

    let cfg_path = tmp_dir.join("gitleaks.toml");
    let report_path = tmp_dir.join("gitleaks.json");
    let empty_ignore_dir = tmp_dir.join("empty-ignore");
    let cwd_dir = tmp_dir.join("cwd-gitleaks");
    let _ = std::fs::create_dir_all(&empty_ignore_dir);
    let _ = std::fs::create_dir_all(&cwd_dir);
    if let Err(e) = std::fs::write(&cfg_path, rendered) {
        return (
            ScannerRunSummary {
                scanner: ScannerKind::Gitleaks,
                status: ScannerStatus::Error,
                reason: Some(format!("failed to write temp config: {e}")),
                exit_code: None,
                duration_ms: 0,
                finding_count: 0,
                notes: vec![],
            },
            vec![],
        );
    }

    let max_mb = std::cmp::max(1, config.limits.max_file_bytes / 1_000_000);
    let args = vec![
        "dir".to_string(),
        canonical_root.to_string_lossy().to_string(),
        "--config".to_string(),
        cfg_path.to_string_lossy().to_string(),
        "--redact".to_string(),
        "--report-format".to_string(),
        "json".to_string(),
        "--report-path".to_string(),
        report_path.to_string_lossy().to_string(),
        "--no-banner".to_string(),
        "--max-target-megabytes".to_string(),
        max_mb.to_string(),
        "--ignore-gitleaks-allow".to_string(),
        "--gitleaks-ignore-path".to_string(),
        empty_ignore_dir.to_string_lossy().to_string(),
    ];

    let exec = match run_command_bounded(
        &config.scanner_paths.gitleaks,
        &args,
        &cwd_dir,
        config.limits.per_scanner_timeout_secs,
        2048,
        cancel,
    )
    .await
    {
        Ok(o) => o,
        Err(e) => {
            return (
                ScannerRunSummary {
                    scanner: ScannerKind::Gitleaks,
                    status: ScannerStatus::Error,
                    reason: Some(format!("spawn failed: {e}")),
                    exit_code: None,
                    duration_ms: 0,
                    finding_count: 0,
                    notes: vec![],
                },
                vec![],
            );
        }
    };

    if exec.timed_out {
        return (
            ScannerRunSummary {
                scanner: ScannerKind::Gitleaks,
                status: ScannerStatus::Timeout,
                reason: Some(format!("timeout_{}s", config.limits.per_scanner_timeout_secs)),
                exit_code: exec.exit_code,
                duration_ms: exec.duration_ms,
                finding_count: 0,
                notes: vec![],
            },
            vec![],
        );
    }
    if exec.cancelled {
        return (
            ScannerRunSummary {
                scanner: ScannerKind::Gitleaks,
                status: ScannerStatus::Cancelled,
                reason: Some("cancelled".into()),
                exit_code: exec.exit_code,
                duration_ms: exec.duration_ms,
                finding_count: 0,
                notes: vec![],
            },
            vec![],
        );
    }

    // Gitleaks returns exit code 0 (no leaks) or 1 (leaks found). Other codes are errors.
    if !matches!(exec.exit_code, Some(0) | Some(1)) {
        return (
            ScannerRunSummary {
                scanner: ScannerKind::Gitleaks,
                status: ScannerStatus::Error,
                reason: Some(format!("exit {:?}: {}", exec.exit_code, exec.stderr_truncated.trim())),
                exit_code: exec.exit_code,
                duration_ms: exec.duration_ms,
                finding_count: 0,
                notes: vec![],
            },
            vec![],
        );
    }

    let findings: Vec<GitleaksFinding> = if report_path.is_file() {
        let raw = std::fs::read(&report_path).unwrap_or_default();
        if raw.len() > config.limits.max_scanner_output_bytes {
            return (
                ScannerRunSummary {
                    scanner: ScannerKind::Gitleaks,
                    status: ScannerStatus::Error,
                    reason: Some("output_exceeded_32mb".into()),
                    exit_code: exec.exit_code,
                    duration_ms: exec.duration_ms,
                    finding_count: 0,
                    notes: vec![],
                },
                vec![],
            );
        }
        serde_json::from_slice(&raw).unwrap_or_default()
    } else {
        vec![]
    };

    let has_cols = findings
        .iter()
        .all(|f| f.start_line > 0 && f.end_line >= f.start_line && f.start_column > 0 && f.end_column >= f.start_column);

    let mut notes = Vec::new();
    if !findings.is_empty() {
        notes.push(format!("column_coords_present={has_cols}"));
    }

    (
        ScannerRunSummary {
            scanner: ScannerKind::Gitleaks,
            status: ScannerStatus::Completed,
            reason: None,
            exit_code: exec.exit_code,
            duration_ms: exec.duration_ms,
            finding_count: findings.len(),
            notes,
        },
        findings,
    )
}

/// Optional v0.2 Git history secret scan (`gitleaks git`), disabled by default.
pub async fn run_gitleaks_git(
    config: &ScanConfig,
    canonical_root: &Path,
    tmp_dir: &Path,
    cancel: CancellationToken,
) -> (ScannerRunSummary, Vec<GitleaksFinding>) {
    if !config.scan_git_history {
        return (
            ScannerRunSummary {
                scanner: ScannerKind::Gitleaks,
                status: ScannerStatus::Skipped,
                reason: Some("disabled".into()),
                exit_code: None,
                duration_ms: 0,
                finding_count: 0,
                notes: vec![],
            },
            vec![],
        );
    }

    if !canonical_root.join(".git").exists() {
        return (
            ScannerRunSummary {
                scanner: ScannerKind::Gitleaks,
                status: ScannerStatus::Skipped,
                reason: Some("not_git_repo".into()),
                exit_code: None,
                duration_ms: 0,
                finding_count: 0,
                notes: vec![],
            },
            vec![],
        );
    }

    if !config.scanner_paths.gitleaks.is_file() {
        return (
            ScannerRunSummary {
                scanner: ScannerKind::Gitleaks,
                status: ScannerStatus::Error,
                reason: Some(format!(
                    "binary not found: {}",
                    config.scanner_paths.gitleaks.display()
                )),
                exit_code: None,
                duration_ms: 0,
                finding_count: 0,
                notes: vec![],
            },
            vec![],
        );
    }

    let template = std::fs::read_to_string(&config.scanner_paths.gitleaks_config_template)
        .unwrap_or_else(|_| "[extend]\nuseDefault = true\n".to_string());
    let mut rendered = template;
    rendered.push_str("\n[allowlist]\npaths = [\n");
    for dir in &config.limits.excluded_dirs {
        if dir == ".git" {
            continue;
        }
        let escaped = dir.replace('.', "\\.");
        rendered.push_str(&format!("  '''(^|[\\\\/]){escaped}([\\\\/]|$)''',\n"));
    }
    rendered.push_str("]\n");

    let cfg_path = tmp_dir.join("gitleaks-git.toml");
    let report_path = tmp_dir.join("gitleaks-git.json");
    let empty_ignore_dir = tmp_dir.join("empty-ignore-git");
    let cwd_dir = tmp_dir.join("cwd-gitleaks-git");
    let _ = std::fs::create_dir_all(&empty_ignore_dir);
    let _ = std::fs::create_dir_all(&cwd_dir);
    let _ = std::fs::write(&cfg_path, rendered);

    let args = vec![
        "git".to_string(),
        canonical_root.to_string_lossy().to_string(),
        "--config".to_string(),
        cfg_path.to_string_lossy().to_string(),
        "--redact".to_string(),
        "--report-format".to_string(),
        "json".to_string(),
        "--report-path".to_string(),
        report_path.to_string_lossy().to_string(),
        "--no-banner".to_string(),
        "--ignore-gitleaks-allow".to_string(),
        "--gitleaks-ignore-path".to_string(),
        empty_ignore_dir.to_string_lossy().to_string(),
    ];

    let exec = match run_command_bounded(
        &config.scanner_paths.gitleaks,
        &args,
        &cwd_dir,
        config.limits.per_scanner_timeout_secs,
        2048,
        cancel,
    )
    .await
    {
        Ok(o) => o,
        Err(e) => {
            return (
                ScannerRunSummary {
                    scanner: ScannerKind::Gitleaks,
                    status: ScannerStatus::Error,
                    reason: Some(format!("spawn failed: {e}")),
                    exit_code: None,
                    duration_ms: 0,
                    finding_count: 0,
                    notes: vec![],
                },
                vec![],
            );
        }
    };

    if exec.timed_out {
        return (
            ScannerRunSummary {
                scanner: ScannerKind::Gitleaks,
                status: ScannerStatus::Timeout,
                reason: Some(format!("timeout_{}s", config.limits.per_scanner_timeout_secs)),
                exit_code: exec.exit_code,
                duration_ms: exec.duration_ms,
                finding_count: 0,
                notes: vec![],
            },
            vec![],
        );
    }
    if exec.cancelled {
        return (
            ScannerRunSummary {
                scanner: ScannerKind::Gitleaks,
                status: ScannerStatus::Cancelled,
                reason: Some("cancelled".into()),
                exit_code: exec.exit_code,
                duration_ms: exec.duration_ms,
                finding_count: 0,
                notes: vec![],
            },
            vec![],
        );
    }
    if !matches!(exec.exit_code, Some(0) | Some(1)) {
        return (
            ScannerRunSummary {
                scanner: ScannerKind::Gitleaks,
                status: ScannerStatus::Error,
                reason: Some(format!("exit {:?}: {}", exec.exit_code, exec.stderr_truncated.trim())),
                exit_code: exec.exit_code,
                duration_ms: exec.duration_ms,
                finding_count: 0,
                notes: vec![],
            },
            vec![],
        );
    }

    let findings: Vec<GitleaksFinding> = if report_path.is_file() {
        let raw = std::fs::read(&report_path).unwrap_or_default();
        if raw.len() > config.limits.max_scanner_output_bytes {
            return (
                ScannerRunSummary {
                    scanner: ScannerKind::Gitleaks,
                    status: ScannerStatus::Error,
                    reason: Some("output_exceeded_32mb".into()),
                    exit_code: exec.exit_code,
                    duration_ms: exec.duration_ms,
                    finding_count: 0,
                    notes: vec![],
                },
                vec![],
            );
        }
        serde_json::from_slice(&raw).unwrap_or_default()
    } else {
        vec![]
    };

    (
        ScannerRunSummary {
            scanner: ScannerKind::Gitleaks,
            status: ScannerStatus::Completed,
            reason: None,
            exit_code: exec.exit_code,
            duration_ms: exec.duration_ms,
            finding_count: findings.len(),
            notes: vec!["git_history".into()],
        },
        findings,
    )
}
