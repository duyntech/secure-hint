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
                let fixed_version = select_fixed_version(v, &pkg_name, &pkg_ver);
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

/// Parse a version leniently: pads missing components ("1.2" -> "1.2.0", "0" -> "0.0.0")
/// and strips a leading "v". Returns None for non-semver strings (e.g. git hashes).
pub(crate) fn parse_version_lenient(raw: &str) -> Option<semver::Version> {
    let s = raw.trim().trim_start_matches('v');
    if let Ok(v) = semver::Version::parse(s) {
        return Some(v);
    }
    // Split off prerelease/build suffix, pad the numeric core, re-attach.
    let split_at = s.find(|c| c == '-' || c == '+').unwrap_or(s.len());
    let (core, rest) = s.split_at(split_at);
    let parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 3 || parts.iter().any(|p| p.is_empty() || !p.chars().all(|c| c.is_ascii_digit())) {
        return None;
    }
    let mut padded = parts.join(".");
    for _ in parts.len()..3 {
        padded.push_str(".0");
    }
    semver::Version::parse(&format!("{padded}{rest}")).ok()
}

/// Chooses the fix version that applies to the *installed* version.
///
/// OSV advisories often list several release branches (e.g. vite 2.x, 3.x, 4.x, 5.x),
/// each with its own `introduced`/`fixed` events. Taking the first `fixed` event yields
/// nonsense like "vite 5.4.21 -> fixed 2.14.2". Instead:
///   1. Only consider `affected` entries for this package (npm ecosystem when stated).
///   2. Walk each SEMVER/ECOSYSTEM range's events in order to build
///      `[introduced, fixed)` / `[introduced, last_affected]` intervals and return the
///      `fixed` of the interval containing the installed version.
///   3. If the installed version is in an interval with no fix on its branch, or no
///      interval matched, fall back to the smallest `fixed` version greater than the
///      installed one (may be a major upgrade).
///   4. Never return a version <= installed; return None if no such fix exists.
pub(crate) fn select_fixed_version(
    vuln: &serde_json::Value,
    package_name: &str,
    installed: &str,
) -> Option<String> {
    let installed_v = parse_version_lenient(installed);
    let affected = vuln.get("affected").and_then(|a| a.as_array())?;

    let mut all_fixed: Vec<(semver::Version, String)> = Vec::new();

    for aff in affected {
        if let Some(name) = aff.pointer("/package/name").and_then(|n| n.as_str()) {
            if !name.eq_ignore_ascii_case(package_name) {
                continue;
            }
        }
        if let Some(eco) = aff.pointer("/package/ecosystem").and_then(|e| e.as_str()) {
            if !eco.eq_ignore_ascii_case("npm") {
                continue;
            }
        }
        let Some(ranges) = aff.get("ranges").and_then(|r| r.as_array()) else {
            continue;
        };
        for rng in ranges {
            let rtype = rng.get("type").and_then(|t| t.as_str()).unwrap_or("");
            if !(rtype.eq_ignore_ascii_case("SEMVER") || rtype.eq_ignore_ascii_case("ECOSYSTEM")) {
                continue;
            }
            let Some(events) = rng.get("events").and_then(|e| e.as_array()) else {
                continue;
            };

            let mut current_intro: Option<semver::Version> = None;
            for ev in events {
                if let Some(intro) = ev.get("introduced").and_then(|x| x.as_str()) {
                    current_intro = parse_version_lenient(intro);
                } else if let Some(fixed_raw) = ev.get("fixed").and_then(|x| x.as_str()) {
                    if let Some(fixed_v) = parse_version_lenient(fixed_raw) {
                        if let (Some(inst), Some(intro)) = (&installed_v, &current_intro) {
                            if inst >= intro && inst < &fixed_v {
                                return Some(fixed_raw.to_string());
                            }
                        }
                        all_fixed.push((fixed_v, fixed_raw.to_string()));
                    }
                    current_intro = None;
                } else if ev.get("last_affected").is_some() {
                    // Branch has no fix; the fallback below may still find a later fix.
                    current_intro = None;
                }
            }
        }
    }

    // Fallback: smallest fix strictly greater than the installed version.
    let inst = installed_v?;
    all_fixed
        .into_iter()
        .filter(|(v, _)| v > &inst)
        .min_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, raw)| raw)
}

#[cfg(test)]
mod fixed_version_tests {
    use super::*;
    use serde_json::json;

    fn vuln_with_ranges(pkg: &str, ranges: serde_json::Value) -> serde_json::Value {
        json!({ "affected": [ { "package": { "name": pkg, "ecosystem": "npm" }, "ranges": ranges } ] })
    }

    #[test]
    fn picks_fix_of_branch_containing_installed_version() {
        // vite-style advisory with several release branches
        let v = vuln_with_ranges("vite", json!([{ "type": "SEMVER", "events": [
            {"introduced": "0"}, {"fixed": "2.14.2"},
            {"introduced": "3.0.0"}, {"fixed": "3.2.11"},
            {"introduced": "4.0.0"}, {"fixed": "4.5.14"},
            {"introduced": "5.0.0"}, {"fixed": "5.4.22"},
            {"introduced": "6.0.0"}, {"fixed": "6.3.6"}
        ]}]));
        assert_eq!(select_fixed_version(&v, "vite", "5.4.21").as_deref(), Some("5.4.22"));
        assert_eq!(select_fixed_version(&v, "vite", "2.0.0").as_deref(), Some("2.14.2"));
    }

    #[test]
    fn branches_in_separate_ranges_or_affected_entries() {
        let v = json!({ "affected": [
            { "package": {"name": "semver", "ecosystem": "npm"}, "ranges": [{ "type": "SEMVER",
              "events": [{"introduced": "0"}, {"fixed": "5.7.2"}] }] },
            { "package": {"name": "semver", "ecosystem": "npm"}, "ranges": [{ "type": "SEMVER",
              "events": [{"introduced": "7.0.0"}, {"fixed": "7.5.2"}] }] }
        ]});
        assert_eq!(select_fixed_version(&v, "semver", "7.3.0").as_deref(), Some("7.5.2"));
    }

    #[test]
    fn never_returns_fix_lower_than_installed() {
        // Installed version is outside every listed interval (e.g. false match):
        // must not report an older "fix".
        let v = vuln_with_ranges("semver", json!([{ "type": "SEMVER", "events": [
            {"introduced": "0"}, {"fixed": "5.7.3"}
        ]}]));
        assert_eq!(select_fixed_version(&v, "semver", "7.8.5"), None);
    }

    #[test]
    fn falls_back_to_next_fix_when_branch_has_no_fix() {
        // 3.x branch only has last_affected; nearest real fix is in 4.x (major upgrade).
        let v = vuln_with_ranges("zod", json!([{ "type": "SEMVER", "events": [
            {"introduced": "3.0.0"}, {"last_affected": "3.25.76"},
            {"introduced": "4.0.0"}, {"fixed": "4.6.6"}
        ]}]));
        assert_eq!(select_fixed_version(&v, "zod", "3.25.76").as_deref(), Some("4.6.6"));
    }

    #[test]
    fn ignores_other_packages_and_ecosystems() {
        let v = json!({ "affected": [
            { "package": {"name": "other", "ecosystem": "npm"}, "ranges": [{ "type": "SEMVER",
              "events": [{"introduced": "0"}, {"fixed": "9.9.9"}] }] },
            { "package": {"name": "pkg", "ecosystem": "PyPI"}, "ranges": [{ "type": "ECOSYSTEM",
              "events": [{"introduced": "0"}, {"fixed": "8.8.8"}] }] },
            { "package": {"name": "pkg", "ecosystem": "npm"}, "ranges": [{ "type": "SEMVER",
              "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}] }] }
        ]});
        assert_eq!(select_fixed_version(&v, "pkg", "1.1.0").as_deref(), Some("1.2.0"));
    }

    #[test]
    fn handles_prerelease_and_partial_versions() {
        let v = vuln_with_ranges("pkg", json!([{ "type": "SEMVER", "events": [
            {"introduced": "1.0"}, {"fixed": "1.3.0-rc.1"}
        ]}]));
        assert_eq!(select_fixed_version(&v, "pkg", "1.2.9").as_deref(), Some("1.3.0-rc.1"));
        assert_eq!(parse_version_lenient("0"), Some(semver::Version::new(0, 0, 0)));
        assert_eq!(parse_version_lenient("v2.1"), Some(semver::Version::new(2, 1, 0)));
        assert_eq!(parse_version_lenient("abc123def"), None);
    }

    #[test]
    fn ignores_git_ranges() {
        let v = vuln_with_ranges("pkg", json!([{ "type": "GIT", "events": [
            {"introduced": "0"}, {"fixed": "deadbeef"}
        ]}]));
        assert_eq!(select_fixed_version(&v, "pkg", "1.0.0"), None);
    }
}
