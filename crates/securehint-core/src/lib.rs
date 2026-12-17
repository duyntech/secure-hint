pub mod ai;
pub mod config;
pub mod cvss;
pub mod dedup;
pub mod exporter;
pub mod fingerprint;
pub mod git_ctx;
pub mod guidance;
pub mod lockfile;
pub mod models;
pub mod native_checks;
pub mod normalizer;
pub mod report_items;
pub mod redactor;
pub mod scanners;
pub mod secret_heuristics;
pub mod source_reader;
pub mod store;
pub mod walker;

use crate::config::ScanConfig;
use crate::git_ctx::GitRepoContext;
use crate::guidance::GuidanceLibrary;
use crate::lockfile::LockfileGraph;
use crate::models::{
    Category, Confidence, DependencyMeta, RawFinding, ScanReport, ScanStatus, Severity, Source,
    SourceRunSummary,
};
use crate::scanners::ScannerStatus;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Run the full v0.1 scan pipeline: walk -> git_ctx -> parallel runners -> redact -> normalize -> fingerprint -> dedup -> hydrate guidance.
pub async fn run_scan(
    config: &ScanConfig,
    cancel: CancellationToken,
) -> anyhow::Result<ScanReport> {
    let walk = walker::walk_project(&config.project_root, &config.limits)?;
    let git_ctx = GitRepoContext::discover(&walk.canonical_root);

    let tmp_dir = match &config.temp_parent_dir {
        Some(parent) => {
            std::fs::create_dir_all(parent)?;
            tempfile::Builder::new()
                .prefix("scan-")
                .tempdir_in(parent)?
        }
        None => tempfile::Builder::new().prefix("securehint-scan-").tempdir()?,
    };

    let (gl_res, gl_git_res, osv_res, og_res, native_res) = tokio::join!(
        scanners::gitleaks::run_gitleaks(config, &walk.canonical_root, tmp_dir.path(), cancel.clone()),
        scanners::gitleaks::run_gitleaks_git(config, &walk.canonical_root, tmp_dir.path(), cancel.clone()),
        scanners::osv::run_osv(config, &walk.lockfiles, tmp_dir.path(), cancel.clone()),
        scanners::opengrep::run_opengrep(config, &walk.canonical_root, tmp_dir.path(), cancel.clone()),
        async {
            native_checks::run_native_checks(
                &walk.canonical_root,
                &walk.target_files,
                config.enable_pdpl_signals,
            )
        }
    );

    let (gl_sum, gl_findings) = gl_res;
    let (gl_git_sum, gl_git_findings) = gl_git_res;
    let (osv_sum, osv_findings) = osv_res;
    let (og_sum, og_findings) = og_res;
    let (native_sum, native_findings) = native_res;

    let mut scanner_runs = vec![
        SourceRunSummary {
            source: Source::Gitleaks,
            status: gl_sum.status,
            reason: gl_sum.reason.map(|r| redactor::redact_text_global(&r)),
            duration_ms: gl_sum.duration_ms,
            raw_finding_count: gl_findings.len(),
        },
        SourceRunSummary {
            source: Source::Osv,
            status: osv_sum.status,
            reason: osv_sum.reason.map(|r| redactor::redact_text_global(&r)),
            duration_ms: osv_sum.duration_ms,
            raw_finding_count: osv_findings.len(),
        },
        SourceRunSummary {
            source: Source::Opengrep,
            status: og_sum.status,
            reason: og_sum.reason.map(|r| redactor::redact_text_global(&r)),
            duration_ms: og_sum.duration_ms,
            raw_finding_count: og_findings.len(),
        },
        native_sum,
    ];
    if config.scan_git_history {
        scanner_runs.insert(
            1,
            SourceRunSummary {
                source: Source::GitleaksGit,
                status: gl_git_sum.status,
                reason: gl_git_sum.reason.map(|r| redactor::redact_text_global(&r)),
                duration_ms: gl_git_sum.duration_ms,
                raw_finding_count: gl_git_findings.len(),
            },
        );
    }

    let mut raw_findings: Vec<RawFinding> = Vec::new();

    // 1. Gitleaks -> RawFinding
    for g in gl_findings {
        let rel = normalize_rel_path(&walk.canonical_root, Path::new(&g.file));
        let col_span = if g.start_column > 0 && g.end_column >= g.start_column {
            Some((g.start_column, g.end_column))
        } else {
            None
        };
        raw_findings.push(RawFinding {
            source: Source::Gitleaks,
            rule_id: g.rule_id,
            category: Category::Secret,
            default_severity: Severity::High,
            default_confidence: Confidence::Confirmed,
            rel_path: rel,
            line_start: if g.start_line > 0 { Some(g.start_line) } else { None },
            line_end: if g.end_line > 0 { Some(g.end_line) } else { None },
            secret_col_span: col_span,
            raw_secret_value: None,
            redact_env_rhs: false,
            hint: None,
            dependency_meta: None,
            database_severity: None,
        });
    }

    // 1b. Gitleaks Git history -> RawFinding (v0.2)
    for g in gl_git_findings {
        let rel = normalize_rel_path(&walk.canonical_root, Path::new(&g.file));
        let short_commit: String = g.commit.chars().take(7).collect();
        let meta = format!("commit {}, {}", if short_commit.is_empty() { "unknown" } else { &short_commit }, g.date);
        raw_findings.push(RawFinding {
            source: Source::GitleaksGit,
            rule_id: g.rule_id,
            category: Category::Secret,
            default_severity: Severity::High,
            default_confidence: Confidence::Confirmed,
            rel_path: rel,
            line_start: if g.start_line > 0 { Some(g.start_line) } else { None },
            line_end: if g.end_line > 0 { Some(g.end_line) } else { None },
            secret_col_span: None,
            raw_secret_value: None,
            redact_env_rhs: false,
            hint: Some(format!("git_history:{meta}")),
            dependency_meta: None,
            database_severity: None,
        });
    }

    // 2. OSV -> RawFinding (enriched with lockfile graph)
    let mut lock_graphs: HashMap<PathBuf, LockfileGraph> = HashMap::new();
    for o in osv_findings {
        let lf_path = PathBuf::from(&o.lockfile);
        let graph = lock_graphs
            .entry(lf_path.clone())
            .or_insert_with(|| LockfileGraph::from_lockfile(&lf_path));
        let info = graph.lookup(&o.package, &o.version);
        let rel_lf = normalize_rel_path(&walk.canonical_root, &lf_path);

        raw_findings.push(RawFinding {
            source: Source::Osv,
            rule_id: "sh.dependency.vulnerable".to_string(),
            category: Category::Dependency,
            default_severity: Severity::Medium,
            default_confidence: Confidence::Confirmed,
            rel_path: rel_lf.clone(),
            line_start: None,
            line_end: None,
            secret_col_span: None,
            raw_secret_value: None,
            redact_env_rhs: false,
            hint: None,
            dependency_meta: Some(DependencyMeta {
                lockfile_path: rel_lf,
                package_name: o.package,
                installed_version: o.version,
                fixed_version: o.fixed_version,
                vuln_id: o.vuln_id,
                aliases: o.aliases,
                cvss_vector: o.severity_vectors.into_iter().next(),
                is_direct: info.is_direct,
                is_dev: info.is_dev,
                introduced_by: info.introduced_by,
            }),
            database_severity: o.database_severity,
        });
    }

    // 3. Opengrep -> RawFinding
    for og in og_findings {
        let rel = normalize_rel_path(&walk.canonical_root, Path::new(&og.path));
        let (cat, sev, conf) = opengrep_rule_defaults(&og.check_id);
        raw_findings.push(RawFinding {
            source: Source::Opengrep,
            rule_id: og.check_id,
            category: cat,
            default_severity: sev,
            default_confidence: conf,
            rel_path: rel,
            line_start: if og.start_line > 0 { Some(og.start_line) } else { None },
            line_end: if og.end_line > 0 { Some(og.end_line) } else { None },
            secret_col_span: None,
            // Hard-coded fallback secrets: mask the literal in the stored snippet.
            raw_secret_value: og.secret_literal,
            redact_env_rhs: false,
            hint: None,
            dependency_meta: None,
            database_severity: None,
        });
    }

    // 4. Native checks -> RawFinding
    raw_findings.extend(native_findings);

    // 5. Normalize + Mandatory 2-layer Redaction
    let mut normalized = normalizer::normalize_findings(&walk.canonical_root, raw_findings, &git_ctx);

    // 6. Fingerprint per raw finding BEFORE dedup
    fingerprint::assign_fingerprints(&mut normalized);

    // 7. Cross-scanner deduplication
    let mut findings = dedup::deduplicate_findings(normalized);

    // 8. Hydrate EN/VI static guidance
    let guidance_lib = GuidanceLibrary::load(&config.scanner_paths.guidance_dir, &config.lang);
    guidance_lib.hydrate(&mut findings);

    // 9. Compute overall scan status
    let status = compute_scan_status(&scanner_runs);

    Ok(ScanReport {
        scan_id: Uuid::new_v4().to_string(),
        status,
        offline_mode: config.network_policy == config::NetworkPolicy::Offline,
        walk,
        scanner_runs,
        findings,
    })
}

/// Scan multiple folders/repos belonging to one logical project (e.g. FE + BE).
/// Each root is scanned independently with its own git context, framework detection,
/// lockfile graph, and file limits, then merged into one unified ScanReport.
pub async fn run_multi_root_scan(
    roots: &[(String, PathBuf)],
    base_config: &ScanConfig,
    cancel: CancellationToken,
) -> anyhow::Result<ScanReport> {
    if roots.is_empty() {
        anyhow::bail!("project has no folders to scan");
    }
    if roots.len() == 1 {
        let mut cfg = base_config.clone();
        cfg.project_root = roots[0].1.clone();
        return run_scan(&cfg, cancel).await;
    }

    let mut combined_findings = Vec::new();
    let mut combined_lockfiles = Vec::new();
    let mut combined_untrusted = Vec::new();
    let mut total_target_files = 0usize;
    let mut combined_skipped = walker::SkippedSummary::default();
    let mut run_map: HashMap<Source, SourceRunSummary> = HashMap::new();

    for (label, root_path) in roots {
        let mut cfg = base_config.clone();
        cfg.project_root = root_path.clone();
        let mut sub = run_scan(&cfg, cancel.clone()).await?;

        total_target_files += sub.walk.total_target_files;
        combined_lockfiles.extend(sub.walk.lockfiles);
        for uc in sub.walk.project_scanner_configs {
            combined_untrusted.push(format!("[{label}] {uc}"));
        }
        combined_skipped.excluded_dirs += sub.walk.skipped.excluded_dirs;
        combined_skipped.too_large += sub.walk.skipped.too_large;
        combined_skipped.binary_files += sub.walk.skipped.binary_files;
        combined_skipped.minified_files += sub.walk.skipped.minified_files;
        combined_skipped.symlinks += sub.walk.skipped.symlinks;
        combined_skipped.unreadable += sub.walk.skipped.unreadable;

        for r in sub.scanner_runs {
            run_map
                .entry(r.source)
                .and_modify(|acc| {
                    acc.duration_ms += r.duration_ms;
                    acc.raw_finding_count += r.raw_finding_count;
                    if status_severity_rank(r.status) > status_severity_rank(acc.status) {
                        acc.status = r.status;
                        acc.reason = r.reason.clone();
                    }
                })
                .or_insert(r);
        }

        for f in &mut sub.findings {
            f.location.rel_path = format!("[{label}] {}", f.location.rel_path);
            if let Some(ref mut dep) = f.dependency_meta {
                dep.lockfile_path = format!("[{label}] {}", dep.lockfile_path);
            }
        }
        combined_findings.extend(sub.findings);
    }

    // Recompute fingerprints using prefixed rel_path so FE and BE files never collide
    fingerprint::assign_fingerprints(&mut combined_findings);

    combined_findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.confidence.cmp(&a.confidence))
            .then_with(|| a.location.rel_path.cmp(&b.location.rel_path))
            .then_with(|| a.location.line_start.cmp(&b.location.line_start))
    });

    let mut scanner_runs: Vec<SourceRunSummary> = [
        Source::Gitleaks,
        Source::Osv,
        Source::Opengrep,
        Source::Native,
    ]
    .into_iter()
    .filter_map(|s| run_map.remove(&s))
    .collect();
    // Preserve any extra source if added later
    scanner_runs.extend(run_map.into_values());

    let status = compute_scan_status(&scanner_runs);
    let primary_root = dunce::canonicalize(&roots[0].1).unwrap_or_else(|_| roots[0].1.clone());

    Ok(ScanReport {
        scan_id: Uuid::new_v4().to_string(),
        status,
        offline_mode: base_config.network_policy == config::NetworkPolicy::Offline,
        walk: walker::WalkResult {
            canonical_root: primary_root,
            total_target_files,
            target_files: vec![],
            lockfiles: combined_lockfiles,
            project_scanner_configs: combined_untrusted,
            skipped: combined_skipped,
        },
        scanner_runs,
        findings: combined_findings,
    })
}

/// Resolve a finding's display `rel_path` (either `[Label] path/to/file` or `path/to/file`)
/// back to the owning root directory and inner relative path for safe source reading.
pub fn resolve_display_path(
    roots: &[store::ProjectRoot],
    display_rel_path: &str,
) -> Option<(PathBuf, String)> {
    if let Some(rest) = display_rel_path.strip_prefix('[') {
        if let Some((label, inner)) = rest.split_once("] ") {
            if let Some(root) = roots.iter().find(|r| r.label == label) {
                return Some((PathBuf::from(&root.root_path), inner.to_string()));
            }
        }
    }
    roots
        .first()
        .map(|r| (PathBuf::from(&r.root_path), display_rel_path.to_string()))
}

fn status_severity_rank(status: ScannerStatus) -> u8 {
    match status {
        ScannerStatus::Skipped => 1,
        ScannerStatus::Completed => 2,
        ScannerStatus::Cancelled => 3,
        ScannerStatus::Timeout => 4,
        ScannerStatus::Error => 5,
    }
}

fn compute_scan_status(runs: &[SourceRunSummary]) -> ScanStatus {
    let any_completed = runs.iter().any(|r| r.status == ScannerStatus::Completed);
    let any_failed = runs.iter().any(|r| {
        matches!(
            r.status,
            ScannerStatus::Timeout | ScannerStatus::Error | ScannerStatus::Cancelled
        )
    });
    let all_cancelled = runs.iter().all(|r| r.status == ScannerStatus::Cancelled);

    if all_cancelled {
        ScanStatus::Cancelled
    } else if !any_completed {
        ScanStatus::Failed
    } else if any_failed {
        ScanStatus::Partial
    } else {
        ScanStatus::Completed
    }
}

fn opengrep_rule_defaults(check_id: &str) -> (Category, Severity, Confidence) {
    if check_id.contains("sh.supabase.service-role-client") {
        (Category::Secret, Severity::Critical, Confidence::NeedsReview)
    } else if check_id.contains("sh.cors.wildcard-credentials") {
        (Category::Config, Severity::High, Confidence::NeedsReview)
    } else if check_id.contains("sh.config.secret-hardcoded-fallback") {
        (Category::Config, Severity::High, Confidence::NeedsReview)
    } else if check_id.contains("sh.debug.stacktrace-response") {
        (Category::Config, Severity::Medium, Confidence::NeedsReview)
    } else if check_id.contains("sh.privacy.pii-in-error-tracker") {
        (Category::Privacy, Severity::Medium, Confidence::Confirmed)
    } else if check_id.contains("sh.privacy.tracking-pixel") {
        (Category::Privacy, Severity::Low, Confidence::NeedsReview)
    } else if check_id.contains("sh.privacy.") {
        (Category::Privacy, Severity::Medium, Confidence::NeedsReview)
    } else {
        (Category::Sast, Severity::High, Confidence::NeedsReview)
    }
}

fn normalize_rel_path(canonical_root: &Path, path: &Path) -> String {
    let root_str = canonical_root.to_string_lossy().replace('\\', "/");
    let path_str = path.to_string_lossy().replace('\\', "/");
    let stripped = path_str
        .strip_prefix(&root_str)
        .unwrap_or(&path_str)
        .trim_start_matches('/');
    stripped.to_string()
}
