PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS projects (
    id              TEXT PRIMARY KEY,
    root_path       TEXT NOT NULL UNIQUE,
    name            TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    last_scanned_at TEXT
);

CREATE TABLE IF NOT EXISTS project_roots (
    id          TEXT PRIMARY KEY,
    project_id  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    label       TEXT NOT NULL,
    root_path   TEXT NOT NULL,
    sort_order  INTEGER NOT NULL DEFAULT 0,
    UNIQUE(project_id, root_path)
);
CREATE INDEX IF NOT EXISTS idx_project_roots_project ON project_roots(project_id, sort_order);

CREATE TABLE IF NOT EXISTS scans (
    id                    TEXT PRIMARY KEY,
    project_id            TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    started_at            TEXT NOT NULL,
    finished_at           TEXT,
    status                TEXT NOT NULL,
    offline_mode          INTEGER NOT NULL DEFAULT 0,
    app_version           TEXT NOT NULL,
    rules_version         TEXT NOT NULL,
    guidance_version      TEXT NOT NULL,
    scanner_versions_json TEXT NOT NULL,
    scope_json            TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_project_started ON scans(project_id, started_at DESC);

CREATE TABLE IF NOT EXISTS scanner_runs (
    id              TEXT PRIMARY KEY,
    scan_id         TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    scanner         TEXT NOT NULL,
    status          TEXT NOT NULL,
    reason          TEXT,
    duration_ms     INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id                     TEXT PRIMARY KEY,
    scan_id                TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    fingerprint            TEXT NOT NULL,
    alias_fingerprints     TEXT NOT NULL DEFAULT '[]',
    canonical_kind         TEXT NOT NULL,
    rule_id                TEXT NOT NULL,
    category               TEXT NOT NULL,
    detected_by            TEXT NOT NULL,
    severity               TEXT NOT NULL,
    confidence             TEXT NOT NULL,
    severity_reason        TEXT NOT NULL,
    rel_path               TEXT NOT NULL,
    line_start             INTEGER,
    line_end               INTEGER,
    redacted_snippet       TEXT,
    git_context            TEXT NOT NULL,
    dependency_json        TEXT,
    diff_status            TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_scan_fp ON findings(scan_id, fingerprint);

CREATE TABLE IF NOT EXISTS scan_missing_findings (
    scan_id            TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    fingerprint        TEXT NOT NULL,
    first_seen_scan_id TEXT,
    finding_snapshot   TEXT NOT NULL,
    status             TEXT NOT NULL,
    reason             TEXT,
    PRIMARY KEY (scan_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS finding_states (
    project_id      TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    fingerprint     TEXT NOT NULL,
    state           TEXT NOT NULL,
    note            TEXT,
    updated_at      TEXT NOT NULL,
    PRIMARY KEY (project_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
