use crate::config::ScanConfig;
use crate::scanners::{run_command_bounded, ScannerKind, ScannerRunSummary, ScannerStatus};
use serde::{Deserialize, Serialize};
use std::path::Path;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpengrepFinding {
    pub check_id: String,
    pub path: String,
    pub start_line: usize,
    pub end_line: usize,
    pub message: String,
    /// Hard-coded secret literal captured by rules that bind `$LIT` (e.g.
    /// `sh.config.secret-hardcoded-fallback`). Held in memory only so the redactor can mask
    /// it; never serialized.
    #[serde(skip_serializing, default)]
    pub secret_literal: Option<String>,
}

/// Rules whose `$LIT` metavariable is a secret value that must be redacted.
const SECRET_LITERAL_RULES: &[&str] = &["sh.config.secret-hardcoded-fallback"];

pub async fn run_opengrep(
    config: &ScanConfig,
    canonical_root: &Path,
    tmp_dir: &Path,
    cancel: CancellationToken,
) -> (ScannerRunSummary, Vec<OpengrepFinding>) {
    if !config.scanner_paths.opengrep.is_file() {
        return (
            ScannerRunSummary {
                scanner: ScannerKind::Opengrep,
                status: ScannerStatus::Error,
                reason: Some(format!(
                    "binary not found: {}",
                    config.scanner_paths.opengrep.display()
                )),
                exit_code: None,
                duration_ms: 0,
                finding_count: 0,
                notes: vec![],
            },
            vec![],
        );
    }

    let out_path = tmp_dir.join("opengrep.json");
    let cwd_dir = tmp_dir.join("cwd-opengrep");
    let _ = std::fs::create_dir_all(&cwd_dir);

    let mut args = vec![
        "scan".to_string(),
        "--config".to_string(),
        config.scanner_paths.rules_dir.to_string_lossy().to_string(),
    ];
    if config.enable_pdpl_signals && config.scanner_paths.privacy_rules_dir.is_dir() {
        args.push("--config".to_string());
        args.push(
            config
                .scanner_paths
                .privacy_rules_dir
                .to_string_lossy()
                .to_string(),
        );
    }
    args.extend([
        "--json".to_string(),
        "--output".to_string(),
        out_path.to_string_lossy().to_string(),
        "--no-git-ignore".to_string(),
        "--x-ignore-semgrepignore-files".to_string(),
        "--exclude-minified-files".to_string(),
        "--max-target-bytes".to_string(),
        config.limits.max_file_bytes.to_string(),
        "--timeout".to_string(),
        "10".to_string(),
    ]);

    for dir in &config.limits.excluded_dirs {
        args.push("--exclude".to_string());
        args.push(dir.clone());
    }
    args.push("--exclude".to_string());
    args.push("*.min.js".to_string());
    args.push("--exclude".to_string());
    args.push("*.min.css".to_string());
    args.push("--exclude".to_string());
    args.push("*.bundle.js".to_string());

    args.push(canonical_root.to_string_lossy().to_string());

    let exec = match run_command_bounded(
        &config.scanner_paths.opengrep,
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
                    scanner: ScannerKind::Opengrep,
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
                scanner: ScannerKind::Opengrep,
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
                scanner: ScannerKind::Opengrep,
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
                scanner: ScannerKind::Opengrep,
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

    let mut findings = Vec::new();
    if out_path.is_file() {
        if let Ok(raw) = std::fs::read(&out_path) {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) {
                if let Some(results) = val.get("results").and_then(|v| v.as_array()) {
                    for r in results {
                        let check_id = r
                            .get("check_id")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string();
                        let secret_literal = if SECRET_LITERAL_RULES.iter().any(|id| check_id.contains(id)) {
                            r.pointer("/extra/metavars/$LIT/abstract_content")
                                .and_then(|x| x.as_str())
                                .filter(|s| !s.is_empty())
                                .map(String::from)
                        } else {
                            None
                        };
                        findings.push(OpengrepFinding {
                            secret_literal,
                            check_id,
                            path: r
                                .get("path")
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_string(),
                            start_line: r
                                .pointer("/start/line")
                                .and_then(|x| x.as_u64())
                                .unwrap_or(0) as usize,
                            end_line: r
                                .pointer("/end/line")
                                .and_then(|x| x.as_u64())
                                .unwrap_or(0) as usize,
                            message: r
                                .pointer("/extra/message")
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_string(),
                        });
                    }
                }
            }
        }
    }

    (
        ScannerRunSummary {
            scanner: ScannerKind::Opengrep,
            status: ScannerStatus::Completed,
            reason: None,
            exit_code: exec.exit_code,
            duration_ms: exec.duration_ms,
            finding_count: findings.len(),
            notes: vec![],
        },
        findings,
    )
}
