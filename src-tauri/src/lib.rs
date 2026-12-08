mod commands;
mod state;

use crate::state::AppState;
use securehint_core::config::ScannerPaths;
use std::path::PathBuf;
use tauri::Manager;

fn resolve_scanner_paths(app: &tauri::App) -> ScannerPaths {
    // In bundled release mode, use Tauri's resource_dir; in dev mode, fall back to workspace root.
    if let Ok(res_dir) = app.path().resource_dir() {
        #[cfg(target_os = "windows")]
        let bin_dir = res_dir.join("bin").join("windows-x64");
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        let bin_dir = res_dir.join("bin").join("macos-arm64");
        #[cfg(not(any(target_os = "windows", all(target_os = "macos", target_arch = "aarch64"))))]
        let bin_dir = res_dir.join("bin").join("macos-x64");

        if bin_dir.is_dir() && res_dir.join("rules").is_dir() {
            #[cfg(target_os = "windows")]
            let (gl, osv, og) = ("gitleaks.exe", "osv-scanner.exe", "opengrep.exe");
            #[cfg(not(target_os = "windows"))]
            let (gl, osv, og) = ("gitleaks", "osv-scanner", "opengrep");

            return ScannerPaths {
                gitleaks: bin_dir.join(gl),
                osv_scanner: bin_dir.join(osv),
                opengrep: bin_dir.join("opengrep").join(og),
                gitleaks_config_template: res_dir.join("scanner-config").join("gitleaks.toml"),
                osv_config: res_dir.join("scanner-config").join("osv-scanner.toml"),
                rules_dir: res_dir.join("rules"),
                privacy_rules_dir: res_dir.join("rules-privacy"),
                guidance_dir: res_dir.join("guidance"),
            };
        }
    }

    let dev_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    ScannerPaths::from_workspace_root(&dev_root)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let data_dir = app
                .path()
                .app_local_data_dir()
                .unwrap_or_else(|_| PathBuf::from(".securehint-data"));
            let _ = std::fs::create_dir_all(&data_dir);
            let db_path = data_dir.join("securehint.db");
            let temp_dir = data_dir.join("tmp");
            let _ = std::fs::create_dir_all(&temp_dir);

            let scanner_paths = resolve_scanner_paths(app);
            let app_state = AppState::new(db_path, temp_dir, scanner_paths);
            app_state.cleanup_stale_temp_dirs();

            app.manage(app_state);

            // Safety fallback: ensure main window becomes visible even if frontend takes longer
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
                if let Some(win) = handle.get_webview_window("main") {
                    if !win.is_visible().unwrap_or(true) {
                        let _ = win.show();
                    }
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::show_main_window,
            commands::pick_project_dir,
            commands::start_scan,
            commands::start_project_scan,
            commands::add_project_root,
            commands::remove_project_root,
            commands::cancel_scan,
            commands::get_projects,
            commands::get_scan_history,
            commands::get_scan_detail,
            commands::read_source_lines,
            commands::set_finding_state,
            commands::export_report,
            commands::delete_project,
            commands::delete_all_data,
            commands::get_settings,
            commands::update_settings,
            commands::save_ai_api_key,
            commands::has_ai_api_key,
            commands::delete_ai_api_key,
            commands::prepare_ai_payload,
            commands::ask_ai_with_payload,
        ])
        .run(tauri::generate_context!())
        .expect("error while running SecureHint");
}
