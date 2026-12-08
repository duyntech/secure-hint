use crate::state::AppState;
use securehint_core::ai::{
    build_ai_preview, delete_api_key, has_api_key, save_api_key, send_ai_request,
    AiAdviceResponse, AiPreviewPayload,
};
use securehint_core::config::{NetworkPolicy, ScanConfig, ScanLimits};
use securehint_core::exporter::{export_html, export_json, export_markdown};
use securehint_core::guidance::GuidanceLibrary;
use securehint_core::models::UserFindingState;
use securehint_core::source_reader::{read_lines_safe, MAX_UI_READ_LINES};
use securehint_core::store::{
    AppSettings, ProjectRoot, ProjectSummary, ScanSummary, ScanVersionsMeta, Store,
    StoredScanDetail,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Debug, Clone, Deserialize)]
pub struct StartScanOptions {
    pub offline_mode: bool,
    pub lang: String,
    #[serde(default)]
    pub enable_pdpl_signals: bool,
    #[serde(default)]
    pub scan_git_history: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ScanProgressPayload {
    scan_id: String,
    stage: String,
    message: String,
}

#[derive(Debug, Clone, Serialize)]
struct ScanCompletedPayload {
    scan_id: String,
    project_id: String,
    status: String,
    error: Option<String>,
}

#[tauri::command]
pub fn show_main_window(app: AppHandle) -> Result<(), String> {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.set_focus();
    }
    Ok(())
}

#[tauri::command]
pub async fn pick_project_dir(app: AppHandle) -> Result<Option<String>, String> {
    let picked = tokio::task::spawn_blocking(move || app.dialog().file().blocking_pick_folder())
        .await
        .map_err(|e| e.to_string())?;
    Ok(picked.and_then(|fp| fp.into_path().ok().map(|p| p.to_string_lossy().to_string())))
}

#[tauri::command]
pub async fn start_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    project_path: String,
    options: StartScanOptions,
) -> Result<String, String> {
    let scan_token_id = Uuid::new_v4().to_string();
    let cancel = CancellationToken::new();
    {
        let mut map = state.active_scans.lock().map_err(|e| e.to_string())?;
        map.insert(scan_token_id.clone(), cancel.clone());
    }

    let db_path = state.db_path.clone();
    let temp_dir = state.temp_dir.clone();
    let scanner_paths = state.scanner_paths.clone();

    let store = Store::open(&db_path).map_err(|e| e.to_string())?;
    let settings = store.get_settings().map_err(|e| e.to_string())?;

    let mut limits = ScanLimits::default();
    limits.max_files = settings.max_files;
    limits.max_file_bytes = settings.max_file_bytes;
    limits.per_scanner_timeout_secs = settings.per_scanner_timeout_secs;

    let config = ScanConfig {
        project_root: PathBuf::from(&project_path),
        network_policy: if options.offline_mode {
            NetworkPolicy::Offline
        } else {
            NetworkPolicy::Online
        },
        limits,
        scanner_paths,
        temp_parent_dir: Some(temp_dir),
        lang: options.lang.clone(),
        enable_pdpl_signals: options.enable_pdpl_signals,
        scan_git_history: options.scan_git_history,
    };

    let _ = app.emit(
        "scan:progress",
        ScanProgressPayload {
            scan_id: scan_token_id.clone(),
            stage: "running".into(),
            message: "Scanning project locally...".into(),
        },
    );

    let result = securehint_core::run_scan(&config, cancel).await;

    // Remove cancellation handle once finished
    if let Ok(mut map) = state.active_scans.lock() {
        map.remove(&scan_token_id);
    }

    match result {
        Ok(mut report) => {
            let mut store = Store::open(&db_path).map_err(|e| e.to_string())?;
            let project_id = store
                .upsert_project(&report.walk.canonical_root)
                .map_err(|e| e.to_string())?;
            let meta = ScanVersionsMeta::default();
            let _missing = store
                .save_scan_with_diff(&project_id, &mut report, &meta, settings.history_retention)
                .map_err(|e| e.to_string())?;

            let _ = app.emit(
                "scan:completed",
                ScanCompletedPayload {
                    scan_id: report.scan_id.clone(),
                    project_id,
                    status: format!("{:?}", report.status).to_lowercase(),
                    error: None,
                },
            );
            Ok(report.scan_id)
        }
        Err(err) => {
            let msg = err.to_string();
            let _ = app.emit(
                "scan:completed",
                ScanCompletedPayload {
                    scan_id: scan_token_id,
                    project_id: String::new(),
                    status: "failed".into(),
                    error: Some(msg.clone()),
                },
            );
            Err(msg)
        }
    }
}

#[tauri::command]
pub fn add_project_root(
    state: State<'_, AppState>,
    project_id: String,
    label: Option<String>,
    path: String,
) -> Result<ProjectRoot, String> {
    let canonical = securehint_core::walker::validate_project_root(&PathBuf::from(&path))
        .map_err(|e| e.to_string())?;
    let store = Store::open(&state.db_path).map_err(|e| e.to_string())?;
    store
        .add_project_root(&project_id, label.as_deref(), &canonical)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn remove_project_root(
    state: State<'_, AppState>,
    project_id: String,
    root_id: String,
) -> Result<(), String> {
    let store = Store::open(&state.db_path).map_err(|e| e.to_string())?;
    store
        .remove_project_root(&project_id, &root_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn start_project_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    project_id: String,
    options: StartScanOptions,
) -> Result<String, String> {
    let scan_token_id = Uuid::new_v4().to_string();
    let cancel = CancellationToken::new();
    {
        let mut map = state.active_scans.lock().map_err(|e| e.to_string())?;
        map.insert(scan_token_id.clone(), cancel.clone());
    }

    let db_path = state.db_path.clone();
    let temp_dir = state.temp_dir.clone();
    let scanner_paths = state.scanner_paths.clone();

    let store = Store::open(&db_path).map_err(|e| e.to_string())?;
    let settings = store.get_settings().map_err(|e| e.to_string())?;
    let roots = store
        .get_project_roots(&project_id)
        .map_err(|e| e.to_string())?;
    if roots.is_empty() {
        return Err("project has no folders configured".into());
    }

    let mut limits = ScanLimits::default();
    limits.max_files = settings.max_files;
    limits.max_file_bytes = settings.max_file_bytes;
    limits.per_scanner_timeout_secs = settings.per_scanner_timeout_secs;

    let base_config = ScanConfig {
        project_root: PathBuf::from(&roots[0].root_path),
        network_policy: if options.offline_mode {
            NetworkPolicy::Offline
        } else {
            NetworkPolicy::Online
        },
        limits,
        scanner_paths,
        temp_parent_dir: Some(temp_dir),
        lang: options.lang.clone(),
        enable_pdpl_signals: options.enable_pdpl_signals,
        scan_git_history: options.scan_git_history,
    };

    let root_pairs: Vec<(String, PathBuf)> = roots
        .iter()
        .map(|r| (r.label.clone(), PathBuf::from(&r.root_path)))
        .collect();

    let _ = app.emit(
        "scan:progress",
        ScanProgressPayload {
            scan_id: scan_token_id.clone(),
            stage: "running".into(),
            message: format!("Scanning {} folder(s) locally...", root_pairs.len()),
        },
    );

    let result = securehint_core::run_multi_root_scan(&root_pairs, &base_config, cancel).await;

    if let Ok(mut map) = state.active_scans.lock() {
        map.remove(&scan_token_id);
    }

    match result {
        Ok(mut report) => {
            let mut store = Store::open(&db_path).map_err(|e| e.to_string())?;
            let meta = ScanVersionsMeta::default();
            let _missing = store
                .save_scan_with_diff(&project_id, &mut report, &meta, settings.history_retention)
                .map_err(|e| e.to_string())?;

            let _ = app.emit(
                "scan:completed",
                ScanCompletedPayload {
                    scan_id: report.scan_id.clone(),
                    project_id,
                    status: format!("{:?}", report.status).to_lowercase(),
                    error: None,
                },
            );
            Ok(report.scan_id)
        }
        Err(err) => {
            let msg = err.to_string();
            let _ = app.emit(
                "scan:completed",
                ScanCompletedPayload {
                    scan_id: scan_token_id,
                    project_id,
                    status: "failed".into(),
                    error: Some(msg.clone()),
                },
            );
            Err(msg)
        }
    }
}

#[tauri::command]
pub fn cancel_scan(state: State<'_, AppState>, scan_id: String) -> Result<(), String> {
    let map = state.active_scans.lock().map_err(|e| e.to_string())?;
    if let Some(token) = map.get(&scan_id) {
        token.cancel();
    } else {
        // Cancel all active scans if caller passed pending token
        for token in map.values() {
            token.cancel();
        }
    }
    Ok(())
}

#[tauri::command]
pub fn get_projects(state: State<'_, AppState>) -> Result<Vec<ProjectSummary>, String> {
    let store = Store::open(&state.db_path).map_err(|e| e.to_string())?;
    store.list_projects().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_scan_history(
    state: State<'_, AppState>,
    project_id: String,
) -> Result<Vec<ScanSummary>, String> {
    let store = Store::open(&state.db_path).map_err(|e| e.to_string())?;
    store.get_scan_history(&project_id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_scan_detail(
    state: State<'_, AppState>,
    scan_id: String,
    lang: String,
) -> Result<Option<StoredScanDetail>, String> {
    let store = Store::open(&state.db_path).map_err(|e| e.to_string())?;
    let guidance = GuidanceLibrary::load(&state.scanner_paths.guidance_dir, &lang);
    store
        .get_scan_detail(&scan_id, &guidance)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn read_source_lines(
    state: State<'_, AppState>,
    project_id: String,
    rel_path: String,
    line_start: usize,
    line_end: usize,
) -> Result<Vec<String>, String> {
    let store = Store::open(&state.db_path).map_err(|e| e.to_string())?;
    let roots = store
        .get_project_roots(&project_id)
        .map_err(|e| e.to_string())?;
    let (root_dir, inner_rel) = securehint_core::resolve_display_path(&roots, &rel_path)
        .ok_or_else(|| "project root not found".to_string())?;
    let canonical_root =
        dunce::canonicalize(root_dir).map_err(|e| format!("invalid project root: {e}"))?;
    read_lines_safe(&canonical_root, &inner_rel, line_start, line_end, MAX_UI_READ_LINES)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn set_finding_state(
    state: State<'_, AppState>,
    project_id: String,
    fingerprint: String,
    user_state: UserFindingState,
    note: Option<String>,
) -> Result<(), String> {
    let store = Store::open(&state.db_path).map_err(|e| e.to_string())?;
    store
        .set_finding_state(&project_id, &fingerprint, user_state, note.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn export_report(
    app: AppHandle,
    state: State<'_, AppState>,
    scan_id: String,
    format: String,
    lang: String,
) -> Result<Option<String>, String> {
    let store = Store::open(&state.db_path).map_err(|e| e.to_string())?;
    let guidance = GuidanceLibrary::load(&state.scanner_paths.guidance_dir, &lang);
    let detail = store
        .get_scan_detail(&scan_id, &guidance)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "scan not found".to_string())?;

    let (ext, content) = if format.eq_ignore_ascii_case("json") {
        ("json", export_json(&detail).map_err(|e| e.to_string())?)
    } else if format.eq_ignore_ascii_case("html") {
        ("html", export_html(&detail, &lang))
    } else {
        ("md", export_markdown(&detail, &lang))
    };

    let default_name = format!("securehint-report-{}.{ext}", detail.project_name);
    let ext_owned = ext.to_string();
    let save_path = tokio::task::spawn_blocking(move || {
        app.dialog()
            .file()
            .set_file_name(&default_name)
            .add_filter(ext_owned.to_uppercase(), &[ext_owned.as_str()])
            .blocking_save_file()
    })
    .await
    .map_err(|e| e.to_string())?;

    let Some(fp) = save_path else {
        return Ok(None);
    };
    let path = fp.into_path().map_err(|e| e.to_string())?;
    std::fs::write(&path, content).map_err(|e| e.to_string())?;
    Ok(Some(path.to_string_lossy().to_string()))
}

#[tauri::command]
pub fn delete_project(state: State<'_, AppState>, project_id: String) -> Result<(), String> {
    let store = Store::open(&state.db_path).map_err(|e| e.to_string())?;
    store.delete_project(&project_id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn delete_all_data(state: State<'_, AppState>) -> Result<(), String> {
    let store = Store::open(&state.db_path).map_err(|e| e.to_string())?;
    store.delete_all_data().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> Result<AppSettings, String> {
    let store = Store::open(&state.db_path).map_err(|e| e.to_string())?;
    store.get_settings().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn update_settings(state: State<'_, AppState>, settings: AppSettings) -> Result<(), String> {
    let store = Store::open(&state.db_path).map_err(|e| e.to_string())?;
    store.update_settings(&settings).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn save_ai_api_key(provider: String, api_key: String) -> Result<(), String> {
    save_api_key(&provider, &api_key).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn has_ai_api_key(provider: String) -> bool {
    has_api_key(&provider)
}

#[tauri::command]
pub fn delete_ai_api_key(provider: String) -> Result<(), String> {
    delete_api_key(&provider).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn prepare_ai_payload(
    state: State<'_, AppState>,
    scan_id: String,
    finding_id: String,
    lang: String,
) -> Result<AiPreviewPayload, String> {
    let store = Store::open(&state.db_path).map_err(|e| e.to_string())?;
    let guidance = GuidanceLibrary::load(&state.scanner_paths.guidance_dir, &lang);
    let detail = store
        .get_scan_detail(&scan_id, &guidance)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "scan not found".to_string())?;
    let finding = detail
        .findings
        .iter()
        .find(|f| f.id == finding_id)
        .ok_or_else(|| "finding not found".to_string())?;
    Ok(build_ai_preview(finding, &lang))
}

#[tauri::command]
pub async fn ask_ai_with_payload(
    state: State<'_, AppState>,
    provider: String,
    model: String,
    approved_payload: String,
    lang: String,
) -> Result<AiAdviceResponse, String> {
    let store = Store::open(&state.db_path).map_err(|e| e.to_string())?;
    let settings = store.get_settings().map_err(|e| e.to_string())?;
    if !settings.enable_ai {
        return Err("Check with AI is disabled in settings.".into());
    }
    send_ai_request(&provider, &model, &approved_payload, &lang, settings.offline_mode)
        .await
        .map_err(|e| e.to_string())
}
