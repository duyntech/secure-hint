use anyhow::{bail, Result};
use securehint_core::config::{NetworkPolicy, ScanConfig, ScanLimits, ScannerPaths};
use securehint_core::exporter::{export_json, export_markdown};
use securehint_core::guidance::GuidanceLibrary;
use securehint_core::run_scan;
use securehint_core::store::{ScanVersionsMeta, Store};
use std::path::PathBuf;
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        eprintln!(
            "Usage: securehint <project_dir> [--offline] [--json] [--lang en|vi] [--db <sqlite_path>] [--export-md <path>] [--export-json <path>] [--workspace-root <dir>]"
        );
        return Ok(());
    }

    let mut project_dir: Option<PathBuf> = None;
    let mut offline = false;
    let mut enable_pdpl = false;
    let mut scan_git_history = false;
    let mut output_json = false;
    let mut lang = "en".to_string();
    let mut db_path: Option<PathBuf> = None;
    let mut export_md_path: Option<PathBuf> = None;
    let mut export_json_path: Option<PathBuf> = None;
    let mut workspace_root = std::env::current_dir()?;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--offline" => offline = true,
            "--pdpl" => enable_pdpl = true,
            "--git-history" => scan_git_history = true,
            "--json" => output_json = true,
            "--lang" => {
                i += 1;
                if i >= args.len() {
                    bail!("--lang requires 'en' or 'vi'");
                }
                lang = args[i].clone();
            }
            "--db" => {
                i += 1;
                if i >= args.len() {
                    bail!("--db requires a file path");
                }
                db_path = Some(PathBuf::from(&args[i]));
            }
            "--export-md" => {
                i += 1;
                if i >= args.len() {
                    bail!("--export-md requires a file path");
                }
                export_md_path = Some(PathBuf::from(&args[i]));
            }
            "--export-json" => {
                i += 1;
                if i >= args.len() {
                    bail!("--export-json requires a file path");
                }
                export_json_path = Some(PathBuf::from(&args[i]));
            }
            "--workspace-root" => {
                i += 1;
                if i >= args.len() {
                    bail!("--workspace-root requires a path");
                }
                workspace_root = PathBuf::from(&args[i]);
            }
            other if !other.starts_with('-') => {
                project_dir = Some(PathBuf::from(other));
            }
            other => bail!("unknown argument: {other}"),
        }
        i += 1;
    }

    let Some(project_root) = project_dir else {
        bail!("missing <project_dir>");
    };

    let scanner_paths = ScannerPaths::from_workspace_root(&workspace_root);
    let config = ScanConfig {
        project_root,
        network_policy: if offline {
            NetworkPolicy::Offline
        } else {
            NetworkPolicy::Online
        },
        limits: ScanLimits::default(),
        scanner_paths: scanner_paths.clone(),
        temp_parent_dir: Some(workspace_root.join(".securehint-tmp")),
        lang: lang.clone(),
        enable_pdpl_signals: enable_pdpl,
        scan_git_history,
    };

    let cancel = CancellationToken::new();
    let mut report = run_scan(&config, cancel).await?;

    // Persist to SQLite if --db or any export flag is used
    if db_path.is_some() || export_md_path.is_some() || export_json_path.is_some() {
        let mut store = match db_path {
            Some(ref p) => Store::open(p)?,
            None => Store::open_in_memory()?,
        };
        let project_id = store.upsert_project(&report.walk.canonical_root)?;
        let meta = ScanVersionsMeta::default();
        let settings = store.get_settings()?;
        let _missing =
            store.save_scan_with_diff(&project_id, &mut report, &meta, settings.history_retention)?;

        let guidance = GuidanceLibrary::load(&scanner_paths.guidance_dir, &lang);
        if let Some(detail) = store.get_scan_detail(&report.scan_id, &guidance)? {
            if let Some(md_out) = export_md_path {
                std::fs::write(&md_out, export_markdown(&detail, &lang))?;
            }
            if let Some(json_out) = export_json_path {
                std::fs::write(&json_out, export_json(&detail)?)?;
            }
        }
    }

    if output_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("=== SecureHint Scan ({:?}) ===", report.status);
        println!("Project: {}", report.walk.canonical_root.display());
        println!(
            "Files: {} | Lockfiles: {} | Untrusted configs: {:?}",
            report.walk.total_target_files,
            report.walk.lockfiles.len(),
            report.walk.project_scanner_configs
        );
        println!("\nSources:");
        for run in &report.scanner_runs {
            println!(
                "  - {:?}: {:?} | raw={} | {}ms | reason={:?}",
                run.source, run.status, run.raw_finding_count, run.duration_ms, run.reason
            );
        }
        println!("\nFindings ({}):", report.findings.len());
        for f in &report.findings {
            let title = f
                .guidance
                .as_ref()
                .map(|g| g.title.as_str())
                .unwrap_or(&f.rule_id);
            let loc = match f.location.line_start {
                Some(l) => format!("{}:{l}", f.location.rel_path),
                None => f.location.rel_path.clone(),
            };
            println!(
                "  [{:?}/{:?}/{:?}] {} ({}) at {} | git={:?} | by={:?}",
                f.severity, f.confidence, f.diff_status, title, f.rule_id, loc, f.git_context, f.detected_by
            );
            if let Some(ref snip) = f.location.redacted_snippet {
                println!("      snippet: {}", snip.replace('\n', " \\n "));
            }
        }
    }

    Ok(())
}
