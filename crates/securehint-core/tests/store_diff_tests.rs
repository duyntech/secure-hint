use securehint_core::ai::send_ai_request;
use securehint_core::config::{NetworkPolicy, ScanConfig, ScanLimits, ScannerPaths};
use securehint_core::exporter::{export_html, export_json, export_markdown};
use securehint_core::guidance::GuidanceLibrary;
use securehint_core::models::{
    Category, Confidence, DependencyMeta, DiffStatus, Finding, GitContext, Location, ScanReport,
    ScanStatus, Severity, Source, SourceRunSummary, UserFindingState,
};
use securehint_core::run_scan;
use securehint_core::scanners::ScannerStatus;
use securehint_core::store::{ScanVersionsMeta, Store};
use securehint_core::walker::{SkippedSummary, WalkResult};
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn dummy_walk(root: &Path) -> WalkResult {
    WalkResult {
        canonical_root: root.to_path_buf(),
        total_target_files: 5,
        target_files: vec![],
        lockfiles: vec![root.join("package-lock.json")],
        project_scanner_configs: vec![],
        skipped: SkippedSummary::default(),
    }
}

fn make_osv_finding(fp: &str) -> Finding {
    Finding {
        id: Uuid::new_v4().to_string(),
        fingerprint: fp.into(),
        alias_fingerprints: vec![],
        canonical_kind: "vuln:GHSA-35jh-r3h4-6jhm".into(),
        rule_id: "sh.dependency.vulnerable".into(),
        category: Category::Dependency,
        detected_by: vec![Source::Osv],
        severity: Severity::High,
        confidence: Confidence::Confirmed,
        severity_reason: "CVSS 3.1 base score 7.2.".into(),
        location: Location {
            rel_path: "package-lock.json".into(),
            line_start: None,
            line_end: None,
            redacted_snippet: None,
        },
        git_context: GitContext::Tracked,
        dependency_meta: Some(DependencyMeta {
            lockfile_path: "package-lock.json".into(),
            package_name: "lodash".into(),
            installed_version: "4.17.15".into(),
            fixed_version: Some("4.17.21".into()),
            vuln_id: "GHSA-35jh-r3h4-6jhm".into(),
            aliases: vec!["CVE-2021-23337".into()],
            cvss_vector: None,
            is_direct: Some(true),
            is_dev: Some(false),
            introduced_by: vec![],
        }),
        diff_status: DiffStatus::New,
        user_state: UserFindingState::Open,
        guidance_key: "sh.dependency.vulnerable".into(),
        guidance: None,
    }
}

fn make_opengrep_finding(fp: &str) -> Finding {
    Finding {
        id: Uuid::new_v4().to_string(),
        fingerprint: fp.into(),
        alias_fingerprints: vec![],
        canonical_kind: "rule:sh.cors.wildcard-credentials".into(),
        rule_id: "sh.cors.wildcard-credentials".into(),
        category: Category::Config,
        detected_by: vec![Source::Opengrep],
        severity: Severity::High,
        confidence: Confidence::NeedsReview,
        severity_reason: "Matched curated rule.".into(),
        location: Location {
            rel_path: "server.js".into(),
            line_start: Some(5),
            line_end: Some(8),
            redacted_snippet: Some("cors({ origin: \"*\", credentials: true })".into()),
        },
        git_context: GitContext::Tracked,
        dependency_meta: None,
        diff_status: DiffStatus::New,
        user_state: UserFindingState::Open,
        guidance_key: "sh.cors.wildcard-credentials".into(),
        guidance: None,
    }
}

fn make_gitleaks_finding(fp: &str) -> Finding {
    Finding {
        id: Uuid::new_v4().to_string(),
        fingerprint: fp.into(),
        alias_fingerprints: vec![],
        canonical_kind: "secret:github_token".into(),
        rule_id: "sh.secret.github_token".into(),
        category: Category::Secret,
        detected_by: vec![Source::Gitleaks],
        severity: Severity::High,
        confidence: Confidence::Confirmed,
        severity_reason: "Secret tracked in Git.".into(),
        location: Location {
            rel_path: ".env".into(),
            line_start: Some(1),
            line_end: Some(1),
            redacted_snippet: Some("GITHUB_TOKEN=***REDACTED***".into()),
        },
        git_context: GitContext::Tracked,
        dependency_meta: None,
        diff_status: DiffStatus::New,
        user_state: UserFindingState::Open,
        guidance_key: "sh.secret.github_token".into(),
        guidance: None,
    }
}

#[test]
fn unverified_survives_more_than_20_offline_scans_and_returns_persisting() {
    let mut store = Store::open_in_memory().unwrap();
    let root = PathBuf::from("D:/demo-project");
    let project_id = store.upsert_project(&root).unwrap();
    let meta = ScanVersionsMeta::default();

    // Scan 1 (online): finds OSV vuln
    let mut scan1 = ScanReport {
        scan_id: Uuid::new_v4().to_string(),
        status: ScanStatus::Completed,
        offline_mode: false,
        walk: dummy_walk(&root),
        scanner_runs: vec![SourceRunSummary {
            source: Source::Osv,
            status: ScannerStatus::Completed,
            reason: None,
            duration_ms: 100,
            raw_finding_count: 1,
        }],
        findings: vec![make_osv_finding("fp-osv-1")],
    };
    store.save_scan_with_diff(&project_id, &mut scan1, &meta, 20).unwrap();
    assert_eq!(scan1.findings[0].diff_status, DiffStatus::New);

    // Run 22 offline scans (exceeds history_retention = 20 so scan1 is pruned!)
    for _ in 0..22 {
        let mut offline_scan = ScanReport {
            scan_id: Uuid::new_v4().to_string(),
            status: ScanStatus::Completed,
            offline_mode: true,
            walk: dummy_walk(&root),
            scanner_runs: vec![SourceRunSummary {
                source: Source::Osv,
                status: ScannerStatus::Skipped,
                reason: Some("offline_mode".into()),
                duration_ms: 0,
                raw_finding_count: 0,
            }],
            findings: vec![],
        };
        let missing = store
            .save_scan_with_diff(&project_id, &mut offline_scan, &meta, 20)
            .unwrap();
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].status, DiffStatus::Unverified);
    }

    // Verify history was pruned to 20 scans
    assert_eq!(store.get_scan_history(&project_id).unwrap().len(), 20);

    // Scan 24 (online again): same OSV vuln must be Persisting, NOT New!
    let mut scan_online = ScanReport {
        scan_id: Uuid::new_v4().to_string(),
        status: ScanStatus::Completed,
        offline_mode: false,
        walk: dummy_walk(&root),
        scanner_runs: vec![SourceRunSummary {
            source: Source::Osv,
            status: ScannerStatus::Completed,
            reason: None,
            duration_ms: 100,
            raw_finding_count: 1,
        }],
        findings: vec![make_osv_finding("fp-osv-1")],
    };
    store
        .save_scan_with_diff(&project_id, &mut scan_online, &meta, 20)
        .unwrap();
    assert_eq!(scan_online.findings[0].diff_status, DiffStatus::Persisting);
}

#[test]
fn partial_scan_unverified_false_positive_preserved_and_resolved_auto_reopens() {
    let mut store = Store::open_in_memory().unwrap();
    let root = PathBuf::from("D:/demo-partial");
    let project_id = store.upsert_project(&root).unwrap();
    let meta = ScanVersionsMeta::default();

    // Scan 1: finds Opengrep CORS + Gitleaks secret
    let mut scan1 = ScanReport {
        scan_id: Uuid::new_v4().to_string(),
        status: ScanStatus::Completed,
        offline_mode: true,
        walk: dummy_walk(&root),
        scanner_runs: vec![
            SourceRunSummary {
                source: Source::Opengrep,
                status: ScannerStatus::Completed,
                reason: None,
                duration_ms: 50,
                raw_finding_count: 1,
            },
            SourceRunSummary {
                source: Source::Gitleaks,
                status: ScannerStatus::Completed,
                reason: None,
                duration_ms: 50,
                raw_finding_count: 1,
            },
        ],
        findings: vec![make_opengrep_finding("fp-cors"), make_gitleaks_finding("fp-gl")],
    };
    store.save_scan_with_diff(&project_id, &mut scan1, &meta, 20).unwrap();

    // User marks CORS as false_positive and secret as resolved
    store
        .set_finding_state(&project_id, "fp-cors", UserFindingState::FalsePositive, Some("intended"))
        .unwrap();
    store
        .set_finding_state(&project_id, "fp-gl", UserFindingState::Resolved, None)
        .unwrap();

    // Scan 2 (partial): Opengrep times out, Gitleaks completes & still sees secret
    let mut scan2 = ScanReport {
        scan_id: Uuid::new_v4().to_string(),
        status: ScanStatus::Partial,
        offline_mode: true,
        walk: dummy_walk(&root),
        scanner_runs: vec![
            SourceRunSummary {
                source: Source::Opengrep,
                status: ScannerStatus::Timeout,
                reason: Some("timeout_120s".into()),
                duration_ms: 120_000,
                raw_finding_count: 0,
            },
            SourceRunSummary {
                source: Source::Gitleaks,
                status: ScannerStatus::Completed,
                reason: None,
                duration_ms: 50,
                raw_finding_count: 1,
            },
        ],
        findings: vec![make_gitleaks_finding("fp-gl")],
    };
    let missing2 = store.save_scan_with_diff(&project_id, &mut scan2, &meta, 20).unwrap();
    // CORS must be Unverified (even though Gitleaks completed!)
    assert_eq!(missing2.len(), 1);
    assert_eq!(missing2[0].fingerprint, "fp-cors");
    assert_eq!(missing2[0].status, DiffStatus::Unverified);
    // Secret was marked Resolved, but Gitleaks completed and still found it -> auto-reopen to Open!
    assert_eq!(scan2.findings[0].user_state, UserFindingState::Open);

    // Scan 3: Opengrep recovers and finds CORS again -> Persisting & FalsePositive preserved!
    let mut scan3 = ScanReport {
        scan_id: Uuid::new_v4().to_string(),
        status: ScanStatus::Completed,
        offline_mode: true,
        walk: dummy_walk(&root),
        scanner_runs: vec![
            SourceRunSummary {
                source: Source::Opengrep,
                status: ScannerStatus::Completed,
                reason: None,
                duration_ms: 50,
                raw_finding_count: 1,
            },
            SourceRunSummary {
                source: Source::Gitleaks,
                status: ScannerStatus::Completed,
                reason: None,
                duration_ms: 50,
                raw_finding_count: 0,
            },
        ],
        findings: vec![make_opengrep_finding("fp-cors")],
    };
    let missing3 = store.save_scan_with_diff(&project_id, &mut scan3, &meta, 20).unwrap();
    assert_eq!(scan3.findings[0].diff_status, DiffStatus::Persisting);
    assert_eq!(scan3.findings[0].user_state, UserFindingState::FalsePositive);
    // Secret is now truly Fixed because Gitleaks completed and didn't find it
    assert_eq!(missing3.len(), 1);
    assert_eq!(missing3[0].fingerprint, "fp-gl");
    assert_eq!(missing3[0].status, DiffStatus::Fixed);
}

#[test]
fn rules_version_change_marks_missing_as_unverified() {
    let mut store = Store::open_in_memory().unwrap();
    let root = PathBuf::from("D:/demo-rules-ver");
    let project_id = store.upsert_project(&root).unwrap();

    let mut meta1 = ScanVersionsMeta::default();
    meta1.rules_version = "0.1.0".into();
    let mut scan1 = ScanReport {
        scan_id: Uuid::new_v4().to_string(),
        status: ScanStatus::Completed,
        offline_mode: true,
        walk: dummy_walk(&root),
        scanner_runs: vec![SourceRunSummary {
            source: Source::Opengrep,
            status: ScannerStatus::Completed,
            reason: None,
            duration_ms: 50,
            raw_finding_count: 1,
        }],
        findings: vec![make_opengrep_finding("fp-cors")],
    };
    store.save_scan_with_diff(&project_id, &mut scan1, &meta1, 20).unwrap();

    let mut meta2 = ScanVersionsMeta::default();
    meta2.rules_version = "0.2.0".into();
    let mut scan2 = ScanReport {
        scan_id: Uuid::new_v4().to_string(),
        status: ScanStatus::Completed,
        offline_mode: true,
        walk: dummy_walk(&root),
        scanner_runs: vec![SourceRunSummary {
            source: Source::Opengrep,
            status: ScannerStatus::Completed,
            reason: None,
            duration_ms: 50,
            raw_finding_count: 0,
        }],
        findings: vec![],
    };
    let missing = store.save_scan_with_diff(&project_id, &mut scan2, &meta2, 20).unwrap();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].status, DiffStatus::Unverified);
    assert_eq!(missing[0].reason.as_deref(), Some("rules_version_changed"));
}

#[tokio::test]
async fn zero_raw_secret_in_sqlite_bytes_and_exports_plus_vacuum_on_delete() {
    let tmp = tempfile::tempdir().unwrap();
    let proj_dir = tmp.path().join("proj");
    std::fs::create_dir_all(&proj_dir).unwrap();

    let sentinel = ["sk", "live", "88zYxWvUtSrQpOnMlKjIhGfEd"].join("_");
    std::fs::write(
        proj_dir.join(".env.local"),
        format!("NEXT_PUBLIC_STRIPE_SECRET={sentinel}\n"),
    )
    .unwrap();

    let ws = workspace_root();
    let paths = ScannerPaths::from_workspace_root(&ws);
    let cfg = ScanConfig {
        project_root: proj_dir.clone(),
        network_policy: NetworkPolicy::Offline,
        limits: ScanLimits::default(),
        scanner_paths: paths.clone(),
        temp_parent_dir: Some(ws.join(".securehint-tmp")),
        lang: "vi".into(),
        enable_pdpl_signals: false,
        scan_git_history: false,
    };

    let mut report = run_scan(&cfg, CancellationToken::new()).await.unwrap();
    let db_path = tmp.path().join("securehint.db");
    let mut store = Store::open(&db_path).unwrap();
    let project_id = store.upsert_project(&report.walk.canonical_root).unwrap();
    store
        .save_scan_with_diff(&project_id, &mut report, &ScanVersionsMeta::default(), 20)
        .unwrap();

    let guidance = GuidanceLibrary::load(&paths.guidance_dir, "vi");
    let detail = store
        .get_scan_detail(&report.scan_id, &guidance)
        .unwrap()
        .expect("stored scan should exist");
    let md = export_markdown(&detail, "vi");
    let html = export_html(&detail, "vi");
    let json = export_json(&detail).unwrap();

    // Assert 0 occurrences of raw sentinel in SQLite file bytes, Markdown, HTML, and JSON
    let db_bytes = std::fs::read(&db_path).unwrap();
    assert!(
        !db_bytes.windows(sentinel.len()).any(|w| w == sentinel.as_bytes()),
        "Raw secret found in SQLite database bytes!"
    );
    assert!(!md.contains(&sentinel), "Raw secret found in Markdown export!");
    assert!(!html.contains(&sentinel), "Raw secret found in HTML export!");
    assert!(html.contains("<!doctype html>"), "HTML export should be valid HTML5");
    assert!(!json.contains(&sentinel), "Raw secret found in JSON export!");
    assert!(md.contains("Thu hồi (revoke)"));

    // Verify Check with AI is strictly blocked in Offline mode
    let ai_err = send_ai_request("openai", "gpt-4o-mini", "test", "en", true)
        .await
        .unwrap_err();
    assert!(ai_err.to_string().contains("Offline"));

    // Delete project (triggers VACUUM) and verify clean removal
    store.delete_project(&project_id).unwrap();
    assert!(store.list_projects().unwrap().is_empty());
}
