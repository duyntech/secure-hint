use crate::guidance::GuidanceLibrary;
use crate::models::{
    Category, Confidence, DependencyMeta, DiffStatus, Finding, GitContext, Location, ScanReport,
    ScanStatus, Severity, Source, SourceRunSummary, UserFindingState,
};
use crate::scanners::ScannerStatus;
use crate::walker::WalkResult;
use anyhow::Result;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use uuid::Uuid;

const MIGRATION_001: &str = include_str!("migrations/001_init.sql");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanVersionsMeta {
    pub app_version: String,
    pub rules_version: String,
    pub guidance_version: String,
    pub scanner_versions: HashMap<String, String>,
}

impl Default for ScanVersionsMeta {
    fn default() -> Self {
        let mut scanners = HashMap::new();
        scanners.insert("gitleaks".into(), "8.30.1".into());
        scanners.insert("osv-scanner".into(), "2.7.1".into());
        scanners.insert("opengrep".into(), "2.1.0".into());
        Self {
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            rules_version: "0.1.0".into(),
            guidance_version: "0.1.0".into(),
            scanner_versions: scanners,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    pub lang: String,
    pub offline_mode: bool,
    #[serde(default)]
    pub enable_pdpl_signals: bool,
    #[serde(default)]
    pub scan_git_history: bool,
    #[serde(default)]
    pub enable_ai: bool,
    #[serde(default = "default_ai_provider")]
    pub ai_provider: String,
    #[serde(default = "default_ai_model")]
    pub ai_model: String,
    pub history_retention: usize,
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub per_scanner_timeout_secs: u64,
}

fn default_ai_provider() -> String {
    "openai".into()
}

fn default_ai_model() -> String {
    "gpt-4o-mini".into()
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            lang: "en".into(),
            offline_mode: false,
            enable_pdpl_signals: false,
            scan_git_history: false,
            enable_ai: false,
            ai_provider: default_ai_provider(),
            ai_model: default_ai_model(),
            history_retention: 20,
            max_files: 20_000,
            max_file_bytes: 1_000_000,
            per_scanner_timeout_secs: 120,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectRoot {
    pub id: String,
    pub label: String,
    pub root_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectSummary {
    pub id: String,
    pub root_path: String,
    pub name: String,
    pub roots: Vec<ProjectRoot>,
    pub created_at: String,
    pub last_scanned_at: Option<String>,
    pub latest_scan_id: Option<String>,
    pub latest_scan_status: Option<ScanStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub id: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub status: ScanStatus,
    pub offline_mode: bool,
    pub rules_version: String,
    pub finding_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingFinding {
    pub fingerprint: String,
    pub first_seen_scan_id: Option<String>,
    pub finding: Finding,
    pub status: DiffStatus, // Fixed | Unverified
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredScanDetail {
    pub scan_id: String,
    pub project_id: String,
    pub project_root: String,
    pub project_name: String,
    pub project_roots: Vec<ProjectRoot>,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub status: ScanStatus,
    pub offline_mode: bool,
    pub app_version: String,
    pub rules_version: String,
    pub guidance_version: String,
    pub rules_version_changed: bool,
    pub walk: WalkResult,
    pub scanner_runs: Vec<SourceRunSummary>,
    pub findings: Vec<Finding>,
    pub missing_findings: Vec<MissingFinding>,
}

pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(MIGRATION_001)?;
        // Backfill project_roots for any legacy single-root projects
        let mut stmt = conn.prepare(
            "SELECT p.id, p.name, p.root_path FROM projects p
             WHERE NOT EXISTS (SELECT 1 FROM project_roots pr WHERE pr.project_id = p.id)",
        )?;
        let legacy: Vec<(String, String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        drop(stmt);
        for (pid, name, rpath) in legacy {
            conn.execute(
                "INSERT OR IGNORE INTO project_roots (id, project_id, label, root_path, sort_order)
                 VALUES (?1, ?2, ?3, ?4, 0)",
                params![Uuid::new_v4().to_string(), &pid, &name, &rpath],
            )?;
        }
        Ok(Self { conn })
    }

    pub fn upsert_project(&self, canonical_root: &Path) -> Result<String> {
        let root_str = canonical_root.to_string_lossy().to_string();
        if let Some(existing_id) = self
            .conn
            .query_row(
                "SELECT id FROM projects WHERE root_path = ?1",
                params![&root_str],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            return Ok(existing_id);
        }

        let id = Uuid::new_v4().to_string();
        let name = canonical_root
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("project")
            .to_string();
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO projects (id, root_path, name, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![&id, &root_str, &name, &now],
        )?;
        self.conn.execute(
            "INSERT INTO project_roots (id, project_id, label, root_path, sort_order)
             VALUES (?1, ?2, ?3, ?4, 0)",
            params![Uuid::new_v4().to_string(), &id, &name, &root_str],
        )?;
        Ok(id)
    }

    pub fn get_project_roots(&self, project_id: &str) -> Result<Vec<ProjectRoot>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, label, root_path FROM project_roots
             WHERE project_id = ?1 ORDER BY sort_order ASC, rowid ASC",
        )?;
        let rows = stmt.query_map(params![project_id], |r| {
            Ok(ProjectRoot {
                id: r.get(0)?,
                label: r.get(1)?,
                root_path: r.get(2)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn add_project_root(
        &self,
        project_id: &str,
        label: Option<&str>,
        canonical_root: &Path,
    ) -> Result<ProjectRoot> {
        let root_str = canonical_root.to_string_lossy().to_string();
        let final_label = label
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| {
                canonical_root
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("repo")
                    .to_string()
            });
        let next_order: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(sort_order) + 1, 0) FROM project_roots WHERE project_id = ?1",
            params![project_id],
            |r| r.get(0),
        )?;
        let id = Uuid::new_v4().to_string();
        self.conn.execute(
            "INSERT OR IGNORE INTO project_roots (id, project_id, label, root_path, sort_order)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![&id, project_id, &final_label, &root_str, next_order],
        )?;
        // Return the actual row (in case root_path already existed)
        let row = self.conn.query_row(
            "SELECT id, label, root_path FROM project_roots WHERE project_id = ?1 AND root_path = ?2",
            params![project_id, &root_str],
            |r| {
                Ok(ProjectRoot {
                    id: r.get(0)?,
                    label: r.get(1)?,
                    root_path: r.get(2)?,
                })
            },
        )?;
        Ok(row)
    }

    pub fn remove_project_root(&self, project_id: &str, root_id: &str) -> Result<()> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM project_roots WHERE project_id = ?1",
            params![project_id],
            |r| r.get(0),
        )?;
        if count <= 1 {
            anyhow::bail!("cannot remove the last remaining folder of a project");
        }
        self.conn.execute(
            "DELETE FROM project_roots WHERE project_id = ?1 AND id = ?2",
            params![project_id, root_id],
        )?;
        Ok(())
    }

    /// Persist a scan report, compute diff against previous completed/partial scan (including carried-forward
    /// `unverified` snapshots), hydrate & enforce `finding_states`, and prune history beyond `history_retention`.
    pub fn save_scan_with_diff(
        &mut self,
        project_id: &str,
        report: &mut ScanReport,
        meta: &ScanVersionsMeta,
        history_retention: usize,
    ) -> Result<Vec<MissingFinding>> {
        let now = Utc::now().to_rfc3339();

        // 1. Find most recent previous scan with status 'completed' or 'partial'
        let prev_scan: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT id, rules_version FROM scans
                 WHERE project_id = ?1 AND status IN ('completed', 'partial')
                 ORDER BY started_at DESC, rowid DESC LIMIT 1",
                params![project_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        let mut prev_items: Vec<(Option<String>, Finding)> = Vec::new();
        let mut rules_version_changed = false;

        if let Some((ref prev_id, ref prev_rules_ver)) = prev_scan {
            rules_version_changed = prev_rules_ver != &meta.rules_version;

            // Load findings from N-1
            let mut stmt = self.conn.prepare(
                "SELECT id, fingerprint, alias_fingerprints, canonical_kind, rule_id, category,
                        detected_by, severity, confidence, severity_reason, rel_path, line_start,
                        line_end, redacted_snippet, git_context, dependency_json, diff_status
                 FROM findings WHERE scan_id = ?1",
            )?;
            let rows = stmt.query_map(params![prev_id], row_to_finding)?;
            for r in rows {
                prev_items.push((Some(prev_id.clone()), r?));
            }

            // Plus carried-forward 'unverified' items from scan_missing_findings of N-1
            let mut mstmt = self.conn.prepare(
                "SELECT first_seen_scan_id, finding_snapshot FROM scan_missing_findings
                 WHERE scan_id = ?1 AND status = 'unverified'",
            )?;
            let mrows = mstmt.query_map(params![prev_id], |row| {
                Ok((row.get::<_, Option<String>>(0)?, row.get::<_, String>(1)?))
            })?;
            for mr in mrows {
                let (first_seen, snap_json) = mr?;
                if let Ok(f) = serde_json::from_str::<Finding>(&snap_json) {
                    prev_items.push((first_seen, f));
                }
            }
        }

        // Map current scan's scanner statuses
        let completed_sources: HashSet<Source> = report
            .scanner_runs
            .iter()
            .filter(|r| r.status == ScannerStatus::Completed)
            .map(|r| r.source)
            .collect();
        let source_reasons: HashMap<Source, String> = report
            .scanner_runs
            .iter()
            .map(|r| {
                let reason = r
                    .reason
                    .clone()
                    .unwrap_or_else(|| format!("{:?}_{:?}", r.source, r.status).to_lowercase());
                (r.source, reason)
            })
            .collect();

        // 2. Load existing finding_states for this project
        let state_map = self.load_finding_states(project_id)?;

        // 3. Diff current findings against prev_items
        let mut matched_prev_indices: HashSet<usize> = HashSet::new();
        let mut auto_reopen_fps: Vec<String> = Vec::new();

        for cur in &mut report.findings {
            let cur_fps = all_fps(cur);
            let mut found_prev = false;
            for (idx, (_, prev_f)) in prev_items.iter().enumerate() {
                if fps_intersect(&cur_fps, &all_fps(prev_f)) {
                    matched_prev_indices.insert(idx);
                    found_prev = true;
                }
            }
            cur.diff_status = if found_prev {
                DiffStatus::Persisting
            } else {
                DiffStatus::New
            };

            // Hydrate user_state (matching primary fingerprint OR any alias)
            if let Some((matched_fp, st)) = lookup_state(&state_map, &cur_fps) {
                if st == UserFindingState::Resolved
                    && cur.detected_by.iter().any(|s| completed_sources.contains(s))
                {
                    // Auto-reopen: marked resolved, but still present on completed scan
                    cur.user_state = UserFindingState::Open;
                    auto_reopen_fps.push(matched_fp);
                } else {
                    cur.user_state = st;
                }
            } else {
                cur.user_state = UserFindingState::Open;
            }
        }

        // 4. Classify missing findings (in N-1 comparison set, absent in N)
        let mut missing_findings: Vec<MissingFinding> = Vec::new();
        let mut seen_missing_fps: HashSet<String> = HashSet::new();

        for (idx, (first_seen, prev_f)) in prev_items.into_iter().enumerate() {
            if matched_prev_indices.contains(&idx) {
                continue;
            }
            if !seen_missing_fps.insert(prev_f.fingerprint.clone()) {
                continue;
            }

            let any_detector_completed = prev_f
                .detected_by
                .iter()
                .any(|s| completed_sources.contains(s));

            let (status, reason) = if rules_version_changed {
                (DiffStatus::Unverified, Some("rules_version_changed".into()))
            } else if any_detector_completed {
                (DiffStatus::Fixed, None)
            } else {
                let reasons: Vec<String> = prev_f
                    .detected_by
                    .iter()
                    .filter_map(|s| source_reasons.get(s).cloned())
                    .collect();
                let r = if reasons.is_empty() {
                    "scanner_not_completed".into()
                } else {
                    reasons.join(",")
                };
                (DiffStatus::Unverified, Some(r))
            };

            let mut snap_finding = prev_f;
            snap_finding.diff_status = status;
            missing_findings.push(MissingFinding {
                fingerprint: snap_finding.fingerprint.clone(),
                first_seen_scan_id: first_seen,
                finding: snap_finding,
                status,
                reason,
            });
        }

        // 5. Persist everything atomically in a SQLite transaction
        let tx = self.conn.transaction()?;

        tx.execute(
            "INSERT INTO scans (id, project_id, started_at, finished_at, status, offline_mode,
                                app_version, rules_version, guidance_version, scanner_versions_json, scope_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                &report.scan_id,
                project_id,
                &now,
                &now,
                enum_to_str(&report.status),
                if report.offline_mode { 1 } else { 0 },
                &meta.app_version,
                &meta.rules_version,
                &meta.guidance_version,
                serde_json::to_string(&meta.scanner_versions)?,
                serde_json::to_string(&report.walk)?,
            ],
        )?;

        tx.execute(
            "UPDATE projects SET last_scanned_at = ?1 WHERE id = ?2",
            params![&now, project_id],
        )?;

        for run in &report.scanner_runs {
            tx.execute(
                "INSERT INTO scanner_runs (id, scan_id, scanner, status, reason, duration_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    Uuid::new_v4().to_string(),
                    &report.scan_id,
                    enum_to_str(&run.source),
                    enum_to_str(&run.status),
                    &run.reason,
                    run.duration_ms as i64,
                ],
            )?;
        }

        for f in &report.findings {
            tx.execute(
                "INSERT INTO findings (
                    id, scan_id, fingerprint, alias_fingerprints, canonical_kind, rule_id, category,
                    detected_by, severity, confidence, severity_reason, rel_path, line_start, line_end,
                    redacted_snippet, git_context, dependency_json, diff_status
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
                params![
                    &f.id,
                    &report.scan_id,
                    &f.fingerprint,
                    serde_json::to_string(&f.alias_fingerprints)?,
                    &f.canonical_kind,
                    &f.rule_id,
                    enum_to_str(&f.category),
                    serde_json::to_string(&f.detected_by)?,
                    enum_to_str(&f.severity),
                    enum_to_str(&f.confidence),
                    &f.severity_reason,
                    &f.location.rel_path,
                    f.location.line_start.map(|v| v as i64),
                    f.location.line_end.map(|v| v as i64),
                    &f.location.redacted_snippet,
                    enum_to_str(&f.git_context),
                    f.dependency_meta.as_ref().map(serde_json::to_string).transpose()?,
                    enum_to_str(&f.diff_status),
                ],
            )?;
        }

        for m in &missing_findings {
            tx.execute(
                "INSERT INTO scan_missing_findings (scan_id, fingerprint, first_seen_scan_id, finding_snapshot, status, reason)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    &report.scan_id,
                    &m.fingerprint,
                    &m.first_seen_scan_id,
                    serde_json::to_string(&m.finding)?,
                    enum_to_str(&m.status),
                    &m.reason,
                ],
            )?;
        }

        for fp in auto_reopen_fps {
            tx.execute(
                "UPDATE finding_states SET state = 'open', note = ?1, updated_at = ?2
                 WHERE project_id = ?3 AND fingerprint = ?4",
                params![
                    "Still present after being marked resolved",
                    &now,
                    project_id,
                    &fp,
                ],
            )?;
        }

        // 6. Prune scans older than history_retention (finding_states untouched; unverified preserved in latest snapshot)
        if history_retention > 0 {
            tx.execute(
                "DELETE FROM scans WHERE project_id = ?1 AND id NOT IN (
                    SELECT id FROM scans WHERE project_id = ?1
                    ORDER BY started_at DESC, rowid DESC LIMIT ?2
                 )",
                params![project_id, history_retention as i64],
            )?;
        }

        tx.commit()?;
        Ok(missing_findings)
    }

    pub fn set_finding_state(
        &self,
        project_id: &str,
        fingerprint: &str,
        state: UserFindingState,
        note: Option<&str>,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO finding_states (project_id, fingerprint, state, note, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(project_id, fingerprint) DO UPDATE SET
               state = excluded.state,
               note = excluded.note,
               updated_at = excluded.updated_at",
            params![project_id, fingerprint, enum_to_str(&state), note, &now],
        )?;
        Ok(())
    }

    pub fn list_projects(&self) -> Result<Vec<ProjectSummary>> {
        let mut stmt = self.conn.prepare(
            "SELECT p.id, p.root_path, p.name, p.created_at, p.last_scanned_at,
                    (SELECT s.id FROM scans s WHERE s.project_id = p.id ORDER BY s.started_at DESC, s.rowid DESC LIMIT 1),
                    (SELECT s.status FROM scans s WHERE s.project_id = p.id ORDER BY s.started_at DESC, s.rowid DESC LIMIT 1)
             FROM projects p
             ORDER BY COALESCE(p.last_scanned_at, p.created_at) DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let status_str: Option<String> = row.get(6)?;
            Ok(ProjectSummary {
                id: row.get(0)?,
                root_path: row.get(1)?,
                name: row.get(2)?,
                roots: vec![],
                created_at: row.get(3)?,
                last_scanned_at: row.get(4)?,
                latest_scan_id: row.get(5)?,
                latest_scan_status: status_str.as_deref().and_then(parse_enum),
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            let mut summary = r?;
            summary.roots = self.get_project_roots(&summary.id)?;
            out.push(summary);
        }
        Ok(out)
    }

    pub fn get_scan_history(&self, project_id: &str) -> Result<Vec<ScanSummary>> {
        let mut stmt = self.conn.prepare(
            "SELECT s.id, s.started_at, s.finished_at, s.status, s.offline_mode, s.rules_version,
                    (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id)
             FROM scans s
             WHERE s.project_id = ?1
             ORDER BY s.started_at DESC, s.rowid DESC",
        )?;
        let rows = stmt.query_map(params![project_id], |row| {
            let st: String = row.get(3)?;
            Ok(ScanSummary {
                id: row.get(0)?,
                started_at: row.get(1)?,
                finished_at: row.get(2)?,
                status: parse_enum(&st).unwrap_or(ScanStatus::Failed),
                offline_mode: row.get::<_, i64>(4)? != 0,
                rules_version: row.get(5)?,
                finding_count: row.get::<_, i64>(6)? as usize,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_scan_detail(
        &self,
        scan_id: &str,
        guidance_lib: &GuidanceLibrary,
    ) -> Result<Option<StoredScanDetail>> {
        let header = self
            .conn
            .query_row(
                "SELECT s.id, s.project_id, p.root_path, p.name, s.started_at, s.finished_at,
                        s.status, s.offline_mode, s.app_version, s.rules_version, s.guidance_version,
                        s.scope_json
                 FROM scans s JOIN projects p ON p.id = s.project_id
                 WHERE s.id = ?1",
                params![scan_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, i64>(7)? != 0,
                        row.get::<_, String>(8)?,
                        row.get::<_, String>(9)?,
                        row.get::<_, String>(10)?,
                        row.get::<_, String>(11)?,
                    ))
                },
            )
            .optional()?;

        let Some((
            id,
            project_id,
            project_root,
            project_name,
            started_at,
            finished_at,
            status_str,
            offline_mode,
            app_version,
            rules_version,
            guidance_version,
            scope_json,
        )) = header
        else {
            return Ok(None);
        };

        let walk: WalkResult = serde_json::from_str(&scope_json)?;
        let state_map = self.load_finding_states(&project_id)?;

        // Load scanner runs
        let mut rstmt = self.conn.prepare(
            "SELECT scanner, status, reason, duration_ms FROM scanner_runs WHERE scan_id = ?1",
        )?;
        let mut scanner_runs = Vec::new();
        for r in rstmt.query_map(params![scan_id], |row| {
            let src_s: String = row.get(0)?;
            let st_s: String = row.get(1)?;
            Ok(SourceRunSummary {
                source: parse_enum(&src_s).unwrap_or(Source::Native),
                status: parse_enum(&st_s).unwrap_or(ScannerStatus::Error),
                reason: row.get(2)?,
                duration_ms: row.get::<_, i64>(3)? as u64,
                raw_finding_count: 0,
            })
        })? {
            scanner_runs.push(r?);
        }

        // Load findings + hydrate user_state & guidance
        let mut fstmt = self.conn.prepare(
            "SELECT id, fingerprint, alias_fingerprints, canonical_kind, rule_id, category,
                    detected_by, severity, confidence, severity_reason, rel_path, line_start,
                    line_end, redacted_snippet, git_context, dependency_json, diff_status
             FROM findings WHERE scan_id = ?1",
        )?;
        let mut findings = Vec::new();
        for r in fstmt.query_map(params![scan_id], row_to_finding)? {
            let mut f = r?;
            let fps = all_fps(&f);
            if let Some((_, st)) = lookup_state(&state_map, &fps) {
                f.user_state = st;
            }
            findings.push(f);
        }
        guidance_lib.hydrate(&mut findings);

        // Load missing findings (fixed / unverified)
        let mut mstmt = self.conn.prepare(
            "SELECT fingerprint, first_seen_scan_id, finding_snapshot, status, reason
             FROM scan_missing_findings WHERE scan_id = ?1",
        )?;
        let mut missing_findings = Vec::new();
        let mut rules_version_changed = false;
        for r in mstmt.query_map(params![scan_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<String>>(4)?,
            ))
        })? {
            let (fp, first_seen, snap_json, st_s, reason) = r?;
            if reason.as_deref() == Some("rules_version_changed") {
                rules_version_changed = true;
            }
            if let Ok(mut f) = serde_json::from_str::<Finding>(&snap_json) {
                f.guidance = guidance_lib.lookup(&f.guidance_key).cloned();
                missing_findings.push(MissingFinding {
                    fingerprint: fp,
                    first_seen_scan_id: first_seen,
                    finding: f,
                    status: parse_enum(&st_s).unwrap_or(DiffStatus::Unverified),
                    reason,
                });
            }
        }

        let project_roots = self.get_project_roots(&project_id)?;
        Ok(Some(StoredScanDetail {
            scan_id: id,
            project_id,
            project_root,
            project_name,
            project_roots,
            started_at,
            finished_at,
            status: parse_enum(&status_str).unwrap_or(ScanStatus::Failed),
            offline_mode,
            app_version,
            rules_version,
            guidance_version,
            rules_version_changed,
            walk,
            scanner_runs,
            findings,
            missing_findings,
        }))
    }

    pub fn delete_project(&self, project_id: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM projects WHERE id = ?1", params![project_id])?;
        self.conn.execute_batch("VACUUM;")?;
        Ok(())
    }

    pub fn delete_all_data(&self) -> Result<()> {
        self.conn.execute("DELETE FROM projects", [])?;
        self.conn.execute_batch("VACUUM;")?;
        Ok(())
    }

    pub fn get_settings(&self) -> Result<AppSettings> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = 'app_settings'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        Ok(raw
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default())
    }

    pub fn update_settings(&self, settings: &AppSettings) -> Result<()> {
        let json = serde_json::to_string(settings)?;
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES ('app_settings', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![&json],
        )?;
        Ok(())
    }

    fn load_finding_states(&self, project_id: &str) -> Result<HashMap<String, UserFindingState>> {
        let mut stmt = self.conn.prepare(
            "SELECT fingerprint, state FROM finding_states WHERE project_id = ?1",
        )?;
        let mut map = HashMap::new();
        for r in stmt.query_map(params![project_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })? {
            let (fp, st_s) = r?;
            if let Some(st) = parse_enum(&st_s) {
                map.insert(fp, st);
            }
        }
        Ok(map)
    }
}

fn all_fps(f: &Finding) -> Vec<String> {
    let mut fps = Vec::with_capacity(1 + f.alias_fingerprints.len());
    fps.push(f.fingerprint.clone());
    fps.extend(f.alias_fingerprints.iter().cloned());
    fps
}

fn fps_intersect(a: &[String], b: &[String]) -> bool {
    a.iter().any(|x| b.contains(x))
}

fn lookup_state(
    map: &HashMap<String, UserFindingState>,
    fps: &[String],
) -> Option<(String, UserFindingState)> {
    for fp in fps {
        if let Some(&st) = map.get(fp) {
            return Some((fp.clone(), st));
        }
    }
    None
}

fn enum_to_str<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|val| val.as_str().map(String::from))
        .unwrap_or_default()
}

fn parse_enum<T: for<'de> Deserialize<'de>>(s: &str) -> Option<T> {
    serde_json::from_value(serde_json::Value::String(s.to_string())).ok()
}

fn row_to_finding(row: &rusqlite::Row<'_>) -> rusqlite::Result<Finding> {
    let alias_json: String = row.get(2)?;
    let cat_s: String = row.get(5)?;
    let det_json: String = row.get(6)?;
    let sev_s: String = row.get(7)?;
    let conf_s: String = row.get(8)?;
    let git_s: String = row.get(14)?;
    let dep_json: Option<String> = row.get(15)?;
    let diff_s: String = row.get(16)?;
    let rule_id: String = row.get(4)?;
    let category = parse_enum(&cat_s).unwrap_or(Category::Config);

    let guidance_key = if category == Category::Dependency {
        "sh.dependency.vulnerable".to_string()
    } else {
        rule_id.clone()
    };

    Ok(Finding {
        id: row.get(0)?,
        fingerprint: row.get(1)?,
        alias_fingerprints: serde_json::from_str(&alias_json).unwrap_or_default(),
        canonical_kind: row.get(3)?,
        rule_id,
        category,
        detected_by: serde_json::from_str(&det_json).unwrap_or_default(),
        severity: parse_enum(&sev_s).unwrap_or(Severity::Info),
        confidence: parse_enum(&conf_s).unwrap_or(Confidence::NeedsReview),
        severity_reason: row.get(9)?,
        location: Location {
            rel_path: row.get(10)?,
            line_start: row.get::<_, Option<i64>>(11)?.map(|v| v as usize),
            line_end: row.get::<_, Option<i64>>(12)?.map(|v| v as usize),
            redacted_snippet: row.get(13)?,
        },
        git_context: parse_enum(&git_s).unwrap_or(GitContext::NotGit),
        dependency_meta: dep_json
            .as_deref()
            .and_then(|s| serde_json::from_str::<DependencyMeta>(s).ok()),
        diff_status: parse_enum(&diff_s).unwrap_or(DiffStatus::New),
        user_state: UserFindingState::Open,
        guidance_key,
        guidance: None,
    })
}
