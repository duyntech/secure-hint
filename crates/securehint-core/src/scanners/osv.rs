use crate::config::{NetworkPolicy, ScanConfig};
use crate::scanners::{run_command_bounded, ScannerKind, ScannerRunSummary, ScannerStatus};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvVulnSummary {
    pub lockfile: String,
    pub package: String,
    pub version: String,
    pub vuln_id: String,
    pub aliases: Vec<String>,
    pub fixed_version: Option<String>,
    pub severity_vectors: Vec<String>,
    pub database_severity: Option<String>,
}

pub async fn run_osv(
    config: &ScanConfig,
    lockfiles: &[PathBuf],
    tmp_dir: &Path,
    cancel: CancellationToken,
) -> (ScannerRunSummary, Vec<OsvVulnSummary>) {
    if config.network_policy == NetworkPolicy::Offline {
        return (
            ScannerRunSummary {
                scanner: ScannerKind::Osv,
                status: ScannerStatus::Skipped,
                reason: Some("offline_mode".into()),
                exit_code: None,
                duration_ms: 0,
                finding_count: 0,
                notes: vec![],
            },
            vec![],
        );
    }

    if lockfiles.is_empty() {
        return (
            ScannerRunSummary {
                scanner: ScannerKind::Osv,
                status: ScannerStatus::Skipped,
                reason: Some("no_lockfile".into()),
                exit_code: None,
                duration_ms: 0,
                finding_count: 0,
                notes: vec![],
            },
            vec![],
        );
    }

    if !config.scanner_paths.osv_scanner.is_file() {
        return (
            ScannerRunSummary {
                scanner: ScannerKind::Osv,
                status: ScannerStatus::Error,
                reason: Some(format!(
                    "binary not found: {}",
                    config.scanner_paths.osv_scanner.display()
                )),
                exit_code: None,
                duration_ms: 0,
                finding_count: 0,
                notes: vec![],
            },
            vec![],
        );
    }

    let cwd_dir = tmp_dir.join("cwd-osv");
    let _ = std::fs::create_dir_all(&cwd_dir);

    let mut all_vulns = Vec::new();
    let mut total_ms = 0u64;
    let mut notes = Vec::new();

    for (idx, lockfile) in lockfiles.iter().enumerate() {
        let out_path = tmp_dir.join(format!("osv-{idx}.json"));
        let args = vec![
            "scan".to_string(),
            "source".to_string(),
            "--config".to_string(),
            config.scanner_paths.osv_config.to_string_lossy().to_string(),
            "--format".to_string(),
            "json".to_string(),
            "--output".to_string(),
            out_path.to_string_lossy().to_string(),
            "-L".to_string(),
            lockfile.to_string_lossy().to_string(),
        ];

        let exec = match run_command_bounded(
            &config.scanner_paths.osv_scanner,
            &args,
            &cwd_dir,
            config.limits.per_scanner_timeout_secs,
            2048,
            cancel.clone(),
        )
        .await
        {
            Ok(o) => o,
            Err(e) => {
                return (
                    ScannerRunSummary {
                        scanner: ScannerKind::Osv,
                        status: ScannerStatus::Error,
                        reason: Some(format!("spawn failed: {e}")),
                        exit_code: None,
                        duration_ms: total_ms,
                        finding_count: all_vulns.len(),
                        notes,
                    },
                    all_vulns,
                );
            }
        };

        total_ms += exec.duration_ms;

        if exec.timed_out {
            return (
                ScannerRunSummary {
                    scanner: ScannerKind::Osv,
                    status: ScannerStatus::Timeout,
                    reason: Some(format!("timeout_{}s", config.limits.per_scanner_timeout_secs)),
                    exit_code: exec.exit_code,
                    duration_ms: total_ms,
                    finding_count: all_vulns.len(),
                    notes,
                },
                all_vulns,
            );
        }
        if exec.cancelled {
            return (
                ScannerRunSummary {
                    scanner: ScannerKind::Osv,
                    status: ScannerStatus::Cancelled,
                    reason: Some("cancelled".into()),
                    exit_code: exec.exit_code,
                    duration_ms: total_ms,
                    finding_count: all_vulns.len(),
                    notes,
                },
                all_vulns,
            );
        }

        // OSV-Scanner exit codes: 0 (no vulns), 1 (vulns found), 128 (no packages found)
        if !matches!(exec.exit_code, Some(0) | Some(1) | Some(128)) {
            return (
                ScannerRunSummary {
                    scanner: ScannerKind::Osv,
                    status: ScannerStatus::Error,
                    reason: Some(format!(
                        "lockfile {} exit {:?}: {}",
                        lockfile.display(),
                        exec.exit_code,
                        exec.stderr_truncated.trim()
                    )),
                    exit_code: exec.exit_code,
                    duration_ms: total_ms,
                    finding_count: all_vulns.len(),
                    notes,
                },
                all_vulns,
            );
        }

        if out_path.is_file() {
            if let Ok(raw) = std::fs::read(&out_path) {
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) {
                    let parsed = extract_osv_vulns(&val, lockfile);
                    notes.push(format!(
                        "{}: {} vulns (exit {:?})",
                        lockfile.file_name().unwrap_or_default().to_string_lossy(),
                        parsed.len(),
                        exec.exit_code
                    ));
                    all_vulns.extend(parsed);
                }
            }
        }
    }

    (
        ScannerRunSummary {
            scanner: ScannerKind::Osv,
            status: ScannerStatus::Completed,
            reason: None,
            exit_code: Some(if all_vulns.is_empty() { 0 } else { 1 }),
            duration_ms: total_ms,
            finding_count: all_vulns.len(),
            notes,
        },
        all_vulns,
    )
}

fn extract_osv_vulns(root: &serde_json::Value, lockfile: &Path) -> Vec<OsvVulnSummary> {
    let mut out = Vec::new();
    let Some(results) = root.get("results").and_then(|v| v.as_array()) else {
        return out;
    };
    for res in results {
        let Some(packages) = res.get("packages").and_then(|v| v.as_array()) else {
            continue;
        };
        for pkg in packages {
            let pkg_name = pkg
                .pointer("/package/name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let pkg_ver = pkg
                .pointer("/package/version")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            let Some(vulns) = pkg.get("vulnerabilities").and_then(|v| v.as_array()) else {
                continue;
            };
            for v in vulns {
                let vuln_id = v.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let aliases = v
                    .get("aliases")
                    .and_then(|a| a.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str())
                            .map(String::from)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let fixed_version = v
                    .get("affected")
                    .and_then(|a| a.as_array())
                    .and_then(|arr| {
                        arr.iter().find_map(|aff| {
                            aff.get("ranges").and_then(|r| r.as_array()).and_then(|ranges| {
                                ranges.iter().find_map(|rng| {
                                    rng.get("events").and_then(|e| e.as_array()).and_then(|evts| {
                                        evts.iter().find_map(|ev| {
                                            ev.get("fixed").and_then(|f| f.as_str()).map(String::from)
                                        })
                                    })
                                })
                            })
                        })
                    });
                let severity_vectors = v
                    .get("severity")
                    .and_then(|s| s.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|item| item.get("score").and_then(|sc| sc.as_str()))
                            .map(String::from)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let database_severity = v
                    .pointer("/database_specific/severity")
                    .and_then(|x| x.as_str())
                    .map(String::from);

                out.push(OsvVulnSummary {
                    lockfile: lockfile.to_string_lossy().to_string(),
                    package: pkg_name.clone(),
                    version: pkg_ver.clone(),
                    vuln_id,
                    aliases,
                    fixed_version,
                    severity_vectors,
                    database_severity,
                });
            }
        }
    }
    out
}
