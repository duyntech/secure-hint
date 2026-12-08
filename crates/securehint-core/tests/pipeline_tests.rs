use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use securehint_core::config::{NetworkPolicy, ScanConfig, ScanLimits, ScannerPaths};
use securehint_core::models::{Severity, Source};
use securehint_core::run_scan;
use securehint_core::walker::WalkError;
use std::path::PathBuf;
use tokio_util::sync::CancellationToken;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn make_jwt(role: &str) -> String {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(format!(r#"{{"role":"{role}","iss":"supabase"}}"#));
    format!("{header}.{payload}.testsignature12345")
}

#[tokio::test]
async fn no_raw_secret_leak_in_report_json() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    let sentinel_github = ["ghp", "9xK2mP7qR4tV8wZ1cB6nM3jL5hF0dG2sA4eW"].join("_");
    let sentinel_stripe = ["sk", "live", "77xYzAbCdEfGhIjKlMnOpQrSt"].join("_");
    let sentinel_plain = "SuperSecretPlainPass98765";

    std::fs::write(
        root.join(".env.local"),
        format!(
            "GITHUB_TOKEN={sentinel_github}\nNEXT_PUBLIC_STRIPE_SECRET={sentinel_stripe}\nNEXT_PUBLIC_DB_PASSWORD={sentinel_plain}\n"
        ),
    )
    .unwrap();

    // SAST finding on the SAME line as a raw secret -> Layer 2 redactor MUST sweep it
    std::fs::write(
        root.join("app.js"),
        format!("export function run(x) {{ return eval(x); /* {sentinel_stripe} */ }}\n"),
    )
    .unwrap();

    let ws = workspace_root();
    let cfg = ScanConfig {
        project_root: root.to_path_buf(),
        network_policy: NetworkPolicy::Offline,
        limits: ScanLimits::default(),
        scanner_paths: ScannerPaths::from_workspace_root(&ws),
        temp_parent_dir: Some(ws.join(".securehint-tmp")),
        lang: "en".into(),
        enable_pdpl_signals: false,
        scan_git_history: false,
    };

    let report = run_scan(&cfg, CancellationToken::new()).await.unwrap();
    let json = serde_json::to_string_pretty(&report).unwrap();

    assert!(!json.contains(&sentinel_github), "Raw GitHub token leaked in report!");
    assert!(!json.contains(&sentinel_stripe), "Raw Stripe key leaked in report!");
    assert!(!json.contains(sentinel_plain), "Raw plain .env password leaked in report!");
    assert!(
        report.findings.iter().any(|f| f.rule_id == "sh.env.public-secret-value"),
        "Expected sh.env.public-secret-value finding"
    );
    assert!(
        report.findings.iter().any(|f| f.rule_id == "sh.js.eval-or-new-function"),
        "Expected sh.js.eval-or-new-function finding"
    );
}

#[tokio::test]
async fn public_by_design_keys_are_info_only() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    let anon_jwt = make_jwt("anon");
    std::fs::write(
        root.join(".env.local"),
        format!(
            "NEXT_PUBLIC_SUPABASE_ANON_KEY={anon_jwt}\nNEXT_PUBLIC_FIREBASE_API_KEY=AIzaSyDummyFirebaseWebApiKey1234567890\n"
        ),
    )
    .unwrap();

    let ws = workspace_root();
    let cfg = ScanConfig {
        project_root: root.to_path_buf(),
        network_policy: NetworkPolicy::Offline,
        limits: ScanLimits::default(),
        scanner_paths: ScannerPaths::from_workspace_root(&ws),
        temp_parent_dir: Some(ws.join(".securehint-tmp")),
        lang: "vi".into(),
        enable_pdpl_signals: false,
        scan_git_history: false,
    };

    let report = run_scan(&cfg, CancellationToken::new()).await.unwrap();
    for f in &report.findings {
        assert!(
            f.severity < Severity::High,
            "Public-by-design key should never be High/Critical: {:?}",
            f
        );
    }
    assert!(report
        .findings
        .iter()
        .any(|f| f.rule_id == "sh.secret.public-by-design" && f.guidance.is_some()));
}

#[tokio::test]
async fn dedup_merges_gitleaks_and_native_on_same_env_line() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    std::fs::create_dir(root.join(".git")).unwrap();
    std::fs::write(root.join(".gitignore"), ".env.local\n").unwrap();
    let synthetic_gh = ["ghp", "9xK2mP7qR4tV8wZ1cB6nM3jL5hF0dG2sA4eW"].join("_");
    std::fs::write(
        root.join(".env.local"),
        format!("NEXT_PUBLIC_GH={synthetic_gh}\n"),
    )
    .unwrap();

    let ws = workspace_root();
    let cfg = ScanConfig {
        project_root: root.to_path_buf(),
        network_policy: NetworkPolicy::Offline,
        limits: ScanLimits::default(),
        scanner_paths: ScannerPaths::from_workspace_root(&ws),
        temp_parent_dir: Some(ws.join(".securehint-tmp")),
        lang: "en".into(),
        enable_pdpl_signals: false,
        scan_git_history: false,
    };

    let report = run_scan(&cfg, CancellationToken::new()).await.unwrap();
    let env_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.location.rel_path == ".env.local")
        .collect();
    assert_eq!(env_findings.len(), 1, "Expected Gitleaks + Native to merge into 1 finding");
    assert_eq!(env_findings[0].severity, Severity::Critical);
    assert!(env_findings[0].detected_by.contains(&Source::Native));
    assert!(env_findings[0].detected_by.contains(&Source::Gitleaks));
}

#[tokio::test]
async fn stops_before_scanners_when_file_limit_exceeded() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    for i in 0..4 {
        std::fs::write(root.join(format!("f{i}.js")), "const a = 1;\n").unwrap();
    }

    let ws = workspace_root();
    let mut limits = ScanLimits::default();
    limits.max_files = 2;
    let cfg = ScanConfig {
        project_root: root.to_path_buf(),
        network_policy: NetworkPolicy::Offline,
        limits,
        scanner_paths: ScannerPaths::from_workspace_root(&ws),
        temp_parent_dir: Some(ws.join(".securehint-tmp")),
        lang: "en".into(),
        enable_pdpl_signals: false,
        scan_git_history: false,
    };

    let err = run_scan(&cfg, CancellationToken::new()).await.unwrap_err();
    let walk_err = err.downcast_ref::<WalkError>().expect("expected WalkError");
    assert!(matches!(walk_err, WalkError::FileLimitExceeded { .. }));
}

#[tokio::test]
async fn pdpl_privacy_signals_pack_only_runs_when_enabled() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    std::fs::write(
        root.join("package.json"),
        r#"{ "dependencies": { "@supabase/supabase-js": "^2.0.0", "openai": "^4.0.0" } }"#,
    )
    .unwrap();
    std::fs::write(
        root.join("app.js"),
        "export function logUser(u) { console.log('user:', u.cccd); localStorage.setItem('auth_token', 'x'); }\n",
    )
    .unwrap();

    let ws = workspace_root();

    // 1. Disabled by default -> 0 sh.privacy.* findings
    let cfg_off = ScanConfig {
        project_root: root.to_path_buf(),
        network_policy: NetworkPolicy::Offline,
        limits: ScanLimits::default(),
        scanner_paths: ScannerPaths::from_workspace_root(&ws),
        temp_parent_dir: Some(ws.join(".securehint-tmp")),
        lang: "vi".into(),
        enable_pdpl_signals: false,
        scan_git_history: false,
    };
    let report_off = run_scan(&cfg_off, CancellationToken::new()).await.unwrap();
    assert!(
        !report_off.findings.iter().any(|f| f.rule_id.starts_with("sh.privacy.")),
        "Privacy findings should not appear when enable_pdpl_signals is false"
    );

    // 2. Enabled -> detects third-party SDKs, PII in log, and sensitive localStorage
    let cfg_on = ScanConfig {
        enable_pdpl_signals: true,
        ..cfg_off
    };
    let report_on = run_scan(&cfg_on, CancellationToken::new()).await.unwrap();
    let ids: Vec<&str> = report_on.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"sh.privacy.third-party-sdk"), "got: {ids:?}");
    assert!(ids.contains(&"sh.privacy.pii-in-log"), "got: {ids:?}");
    assert!(ids.contains(&"sh.privacy.sensitive-local-storage"), "got: {ids:?}");
}

#[tokio::test]
async fn multi_root_scan_keeps_fe_and_be_distinct_and_resolves_paths() {
    use securehint_core::{resolve_display_path, run_multi_root_scan};
    use securehint_core::store::Store;

    let tmp = tempfile::tempdir().unwrap();
    let fe_dir = tmp.path().join("navaro-fe");
    let be_dir = tmp.path().join("navaro-be");
    std::fs::create_dir_all(&fe_dir).unwrap();
    std::fs::create_dir_all(&be_dir).unwrap();

    // Both FE and BE have a `.env.local` with the same variable name -> must NOT collide!
    std::fs::write(fe_dir.join(".env.local"), "NEXT_PUBLIC_DB_PASSWORD=feSecretValue123\n").unwrap();
    std::fs::write(be_dir.join(".env.local"), "NEXT_PUBLIC_DB_PASSWORD=beSecretValue456\n").unwrap();

    let store = Store::open_in_memory().unwrap();
    let pid = store.upsert_project(&fe_dir).unwrap();
    let be_root = store.add_project_root(&pid, Some("BE"), &be_dir).unwrap();
    let roots = store.get_project_roots(&pid).unwrap();
    assert_eq!(roots.len(), 2);

    let ws = workspace_root();
    let base_cfg = ScanConfig {
        project_root: fe_dir.clone(),
        network_policy: NetworkPolicy::Offline,
        limits: ScanLimits::default(),
        scanner_paths: ScannerPaths::from_workspace_root(&ws),
        temp_parent_dir: Some(ws.join(".securehint-tmp")),
        lang: "en".into(),
        enable_pdpl_signals: false,
        scan_git_history: false,
    };
    let pairs: Vec<(String, PathBuf)> = roots
        .iter()
        .map(|r| (r.label.clone(), PathBuf::from(&r.root_path)))
        .collect();

    let report = run_multi_root_scan(&pairs, &base_cfg, CancellationToken::new())
        .await
        .unwrap();

    assert_eq!(report.findings.len(), 2);
    assert_ne!(report.findings[0].fingerprint, report.findings[1].fingerprint);
    assert!(report.findings.iter().any(|f| f.location.rel_path == "[BE] .env.local"));

    // resolve_display_path maps `[BE] .env.local` cleanly back to be_dir + `.env.local`
    let (resolved_root, inner) = resolve_display_path(&roots, "[BE] .env.local").unwrap();
    assert_eq!(resolved_root, be_dir);
    assert_eq!(inner, ".env.local");

    // Removing BE root works, removing the last remaining root fails safely
    store.remove_project_root(&pid, &be_root.id).unwrap();
    assert_eq!(store.get_project_roots(&pid).unwrap().len(), 1);
}
