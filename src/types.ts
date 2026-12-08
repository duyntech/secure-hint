export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "confirmed" | "needs_review";
export type GitContext = "tracked" | "untracked" | "ignored" | "not_git";
export type Source = "gitleaks" | "gitleaks_git" | "osv" | "opengrep" | "native";
export type ScannerStatus = "completed" | "skipped" | "timeout" | "cancelled" | "error";
export type ScanStatus = "completed" | "partial" | "cancelled" | "failed";
export type DiffStatus = "new" | "persisting" | "fixed" | "unverified";
export type UserFindingState = "open" | "resolved" | "false_positive" | "accepted_risk";

export interface GuidanceEntry {
  title: string;
  impact: string;
  remediation: string[];
  revoke_url?: string | null;
}

export interface DependencyMeta {
  lockfile_path: string;
  package_name: string;
  installed_version: string;
  fixed_version?: string | null;
  vuln_id: string;
  aliases: string[];
  cvss_vector?: string | null;
  is_direct: boolean | null;
  is_dev: boolean | null;
  introduced_by: string[][];
}

export interface Finding {
  id: string;
  fingerprint: string;
  alias_fingerprints: string[];
  canonical_kind: string;
  rule_id: string;
  category: "secret" | "dependency" | "sast" | "config" | "privacy";
  detected_by: Source[];
  severity: Severity;
  confidence: Confidence;
  severity_reason: string;
  location: {
    rel_path: string;
    line_start: number | null;
    line_end: number | null;
    redacted_snippet: string | null;
  };
  git_context: GitContext;
  dependency_meta?: DependencyMeta | null;
  diff_status: DiffStatus;
  user_state: UserFindingState;
  guidance_key: string;
  guidance?: GuidanceEntry | null;
}

export interface MissingFinding {
  fingerprint: string;
  first_seen_scan_id?: string | null;
  finding: Finding;
  status: DiffStatus;
  reason?: string | null;
}

export interface SourceRunSummary {
  source: Source;
  status: ScannerStatus;
  reason?: string | null;
  duration_ms: number;
  raw_finding_count: number;
}

export interface WalkResult {
  canonical_root: string;
  total_target_files: number;
  lockfiles: string[];
  project_scanner_configs: string[];
  skipped: {
    excluded_dirs: number;
    too_large: number;
    binary_files: number;
    minified_files: number;
    symlinks: number;
    unreadable: number;
  };
}

export interface ProjectRoot {
  id: string;
  label: string;
  root_path: string;
}

export interface StoredScanDetail {
  scan_id: string;
  project_id: string;
  project_root: string;
  project_name: string;
  project_roots: ProjectRoot[];
  started_at: string;
  finished_at?: string | null;
  status: ScanStatus;
  offline_mode: boolean;
  app_version: string;
  rules_version: string;
  guidance_version: string;
  rules_version_changed: boolean;
  walk: WalkResult;
  scanner_runs: SourceRunSummary[];
  findings: Finding[];
  missing_findings: MissingFinding[];
}

export interface ProjectSummary {
  id: string;
  root_path: string;
  name: string;
  roots: ProjectRoot[];
  created_at: string;
  last_scanned_at?: string | null;
  latest_scan_id?: string | null;
  latest_scan_status?: ScanStatus | null;
}

export interface AppSettings {
  lang: "en" | "vi";
  offline_mode: boolean;
  enable_pdpl_signals: boolean;
  scan_git_history: boolean;
  enable_ai: boolean;
  ai_provider: "openai" | "anthropic" | "gemini";
  ai_model: string;
  history_retention: number;
  max_files: number;
  max_file_bytes: number;
  per_scanner_timeout_secs: number;
}

export interface AiPreviewPayload {
  finding_id: string;
  payload_text: string;
  warnings: string[];
}

export interface AiAdviceResponse {
  provider: string;
  model: string;
  advice_markdown: string;
  disclaimer: string;
}
