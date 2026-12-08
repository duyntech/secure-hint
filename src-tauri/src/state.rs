use securehint_core::config::ScannerPaths;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use tokio_util::sync::CancellationToken;

pub struct AppState {
    pub db_path: PathBuf,
    pub temp_dir: PathBuf,
    pub scanner_paths: ScannerPaths,
    pub active_scans: Mutex<HashMap<String, CancellationToken>>,
}

impl AppState {
    pub fn new(db_path: PathBuf, temp_dir: PathBuf, scanner_paths: ScannerPaths) -> Self {
        Self {
            db_path,
            temp_dir,
            scanner_paths,
            active_scans: Mutex::new(HashMap::new()),
        }
    }

    /// Clean up any leftover scan temp subdirectories from previous crashed/killed runs.
    pub fn cleanup_stale_temp_dirs(&self) {
        if let Ok(entries) = std::fs::read_dir(&self.temp_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                        if name.starts_with("scan-") {
                            let _ = std::fs::remove_dir_all(&p);
                        }
                    }
                }
            }
        }
    }
}
