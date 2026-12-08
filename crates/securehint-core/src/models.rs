use crate::walker::WalkResult;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn downgrade_one(self, min: Severity) -> Severity {
        let next = match self {
            Severity::Critical => Severity::High,
            Severity::High => Severity::Medium,
            Severity::Medium => Severity::Low,
            Severity::Low => Severity::Low,
            Severity::Info => Severity::Info,
        };
        if next < min {
            min
        } else {
            next
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    NeedsReview,
    Confirmed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitContext {
    Tracked,
    Untracked,
    Ignored,
    NotGit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Gitleaks,
    GitleaksGit,
    Osv,
    Opengrep,
    Native,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Secret,
    Dependency,
    Sast,
    Config,
    Privacy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffStatus {
    New,
    Persisting,
    Fixed,
    Unverified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserFindingState {
    Open,
    Resolved,
    FalsePositive,
    AcceptedRisk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Completed,
    Partial,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Location {
    pub rel_path: String,
    pub line_start: Option<usize>,
    pub line_end: Option<usize>,
    pub redacted_snippet: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyMeta {
    pub lockfile_path: String,
    pub package_name: String,
    pub installed_version: String,
    pub fixed_version: Option<String>,
    pub vuln_id: String,
    pub aliases: Vec<String>,
    pub cvss_vector: Option<String>,
    pub is_direct: Option<bool>,
    pub is_dev: Option<bool>,
    pub introduced_by: Vec<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuidanceEntry {
    pub title: String,
    pub impact: String,
    pub remediation: Vec<String>,
    #[serde(default)]
    pub revoke_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub fingerprint: String,
    pub alias_fingerprints: Vec<String>,
    pub canonical_kind: String,
    pub rule_id: String,
    pub category: Category,
    pub detected_by: Vec<Source>,
    pub severity: Severity,
    pub confidence: Confidence,
    pub severity_reason: String,
    pub location: Location,
    pub git_context: GitContext,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dependency_meta: Option<DependencyMeta>,
    pub diff_status: DiffStatus,
    pub user_state: UserFindingState,
    pub guidance_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guidance: Option<GuidanceEntry>,
}

/// Intermediate finding emitted by any scanner/native check before normalization, redaction, and dedup.
#[derive(Debug, Clone)]
pub struct RawFinding {
    pub source: Source,
    pub rule_id: String,
    pub category: Category,
    pub default_severity: Severity,
    pub default_confidence: Confidence,
    pub rel_path: String,
    pub line_start: Option<usize>,
    pub line_end: Option<usize>,
    /// Optional 1-based column span for exact redaction (e.g. Gitleaks StartColumn..=EndColumn).
    pub secret_col_span: Option<(usize, usize)>,
    /// Optional raw matched secret value (only held transiently before redaction; never persisted).
    pub raw_secret_value: Option<String>,
    /// Whether this finding is on a `.env*` line whose entire RHS after `=` must be redacted.
    pub redact_env_rhs: bool,
    /// Optional metadata hint (e.g. "public_env", "supabase_service_role_hardcoded", "supabase_service_role_ref").
    pub hint: Option<String>,
    pub dependency_meta: Option<DependencyMeta>,
    pub database_severity: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceRunSummary {
    pub source: Source,
    pub status: crate::scanners::ScannerStatus,
    pub reason: Option<String>,
    pub duration_ms: u64,
    pub raw_finding_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub scan_id: String,
    pub status: ScanStatus,
    pub offline_mode: bool,
    pub walk: WalkResult,
    pub scanner_runs: Vec<SourceRunSummary>,
    pub findings: Vec<Finding>,
}
