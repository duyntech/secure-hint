use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkPolicy {
    Online,
    Offline,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanLimits {
    pub max_file_bytes: u64,
    pub max_files: usize,
    pub per_scanner_timeout_secs: u64,
    pub max_scanner_output_bytes: usize,
    pub excluded_dirs: Vec<String>,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 1_000_000, // 1 MB
            max_files: 20_000,
            per_scanner_timeout_secs: 120,
            max_scanner_output_bytes: 32 * 1024 * 1024, // 32 MB
            excluded_dirs: vec![
                "node_modules".into(),
                ".git".into(),
                "dist".into(),
                "build".into(),
                ".next".into(),
                ".nuxt".into(),
                ".svelte-kit".into(),
                ".turbo".into(),
                "coverage".into(),
                "vendor".into(),
                ".venv".into(),
            ],
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScannerPaths {
    pub gitleaks: PathBuf,
    pub osv_scanner: PathBuf,
    pub opengrep: PathBuf,
    pub gitleaks_config_template: PathBuf,
    pub osv_config: PathBuf,
    pub rules_dir: PathBuf,
    pub privacy_rules_dir: PathBuf,
    pub guidance_dir: PathBuf,
}

impl ScannerPaths {
    /// Resolve default scanner paths relative to a workspace/resource root.
    pub fn from_workspace_root(root: &Path) -> Self {
        #[cfg(target_os = "windows")]
        let bin_dir = root.join("src-tauri").join("resources").join("bin").join("windows-x64");
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        let bin_dir = root.join("src-tauri").join("resources").join("bin").join("macos-arm64");
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        let bin_dir = root.join("src-tauri").join("resources").join("bin").join("macos-x64");
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        let bin_dir = root.join("src-tauri").join("resources").join("bin").join("linux-x64");

        #[cfg(target_os = "windows")]
        let (gl, osv, og) = ("gitleaks.exe", "osv-scanner.exe", "opengrep.exe");
        #[cfg(not(target_os = "windows"))]
        let (gl, osv, og) = ("gitleaks", "osv-scanner", "opengrep");

        Self {
            gitleaks: bin_dir.join(gl),
            osv_scanner: bin_dir.join(osv),
            opengrep: bin_dir.join("opengrep").join(og),
            gitleaks_config_template: root.join("scanner-config").join("gitleaks.toml"),
            osv_config: root.join("scanner-config").join("osv-scanner.toml"),
            rules_dir: root.join("rules"),
            privacy_rules_dir: root.join("rules-privacy"),
            guidance_dir: root.join("guidance"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub project_root: PathBuf,
    pub network_policy: NetworkPolicy,
    pub limits: ScanLimits,
    pub scanner_paths: ScannerPaths,
    pub temp_parent_dir: Option<PathBuf>,
    pub lang: String,
    pub enable_pdpl_signals: bool,
    pub scan_git_history: bool,
}
