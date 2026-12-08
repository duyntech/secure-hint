use crate::models::{Category, Confidence, RawFinding, Severity, Source};
use crate::native_checks::to_rel_path;
use regex::Regex;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static CREATE_TABLE_RE: OnceLock<Regex> = OnceLock::new();
static ENABLE_RLS_RE: OnceLock<Regex> = OnceLock::new();
static DISABLE_RLS_RE: OnceLock<Regex> = OnceLock::new();
static DROP_TABLE_RE: OnceLock<Regex> = OnceLock::new();

fn create_table_re() -> &'static Regex {
    CREATE_TABLE_RE.get_or_init(|| {
        Regex::new(r#"(?i)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:(?:"?public"?\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?)"#).unwrap()
    })
}

fn enable_rls_re() -> &'static Regex {
    ENABLE_RLS_RE.get_or_init(|| {
        Regex::new(r#"(?i)ALTER\s+TABLE\s+(?:ONLY\s+)?(?:IF\s+EXISTS\s+)?(?:(?:"?public"?\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY"#).unwrap()
    })
}

fn disable_rls_re() -> &'static Regex {
    DISABLE_RLS_RE.get_or_init(|| {
        Regex::new(r#"(?i)ALTER\s+TABLE\s+(?:ONLY\s+)?(?:IF\s+EXISTS\s+)?(?:(?:"?public"?\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?)\s+DISABLE\s+ROW\s+LEVEL\s+SECURITY"#).unwrap()
    })
}

fn drop_table_re() -> &'static Regex {
    DROP_TABLE_RE.get_or_init(|| {
        Regex::new(r#"(?i)DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:(?:"?public"?\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?)"#).unwrap()
    })
}

#[derive(Debug, Clone)]
struct TableRlsState {
    rls_enabled: bool,
    last_file: String,
    last_line: usize,
}

fn is_supabase_migration(canonical_root: &Path, path: &Path) -> bool {
    let rel = to_rel_path(canonical_root, path).to_lowercase();
    rel.contains("supabase/migrations/") && rel.ends_with(".sql")
}

pub fn check_supabase_migrations(canonical_root: &Path, target_files: &[PathBuf]) -> Vec<RawFinding> {
    let mut migrations: Vec<(String, PathBuf)> = target_files
        .iter()
        .filter(|p| is_supabase_migration(canonical_root, p))
        .map(|p| (to_rel_path(canonical_root, p), p.clone()))
        .collect();

    migrations.sort_by(|a, b| a.0.cmp(&b.0));
    if migrations.is_empty() {
        return vec![];
    }

    let docs: Vec<(String, String)> = migrations
        .into_iter()
        .filter_map(|(rel, path)| std::fs::read_to_string(path).ok().map(|c| (rel, c)))
        .collect();

    analyze_migrations(&docs)
}

pub fn analyze_migrations(migrations: &[(String, String)]) -> Vec<RawFinding> {
    let mut tables: BTreeMap<String, TableRlsState> = BTreeMap::new();

    for (rel_path, content) in migrations {
        // Simple statement-level scan preserving line numbers
        for (idx, line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim();
            if trimmed.starts_with("--") || trimmed.is_empty() {
                continue;
            }
            if let Some(cap) = create_table_re().captures(trimmed) {
                // Skip non-public schema tables like auth.users or storage.objects
                let matched_full = cap.get(0).map(|m| m.as_str()).unwrap_or("").to_lowercase();
                if matched_full.contains('.') && !matched_full.contains("public.") {
                    continue;
                }
                let table = cap[1].to_lowercase();
                tables.entry(table).or_insert(TableRlsState {
                    rls_enabled: false,
                    last_file: rel_path.clone(),
                    last_line: line_no,
                });
            }
            if let Some(cap) = enable_rls_re().captures(trimmed) {
                let table = cap[1].to_lowercase();
                tables
                    .entry(table)
                    .and_modify(|s| {
                        s.rls_enabled = true;
                        s.last_file = rel_path.clone();
                        s.last_line = line_no;
                    })
                    .or_insert(TableRlsState {
                        rls_enabled: true,
                        last_file: rel_path.clone(),
                        last_line: line_no,
                    });
            }
            if let Some(cap) = disable_rls_re().captures(trimmed) {
                let table = cap[1].to_lowercase();
                tables
                    .entry(table)
                    .and_modify(|s| {
                        s.rls_enabled = false;
                        s.last_file = rel_path.clone();
                        s.last_line = line_no;
                    })
                    .or_insert(TableRlsState {
                        rls_enabled: false,
                        last_file: rel_path.clone(),
                        last_line: line_no,
                    });
            }
            if let Some(cap) = drop_table_re().captures(trimmed) {
                let table = cap[1].to_lowercase();
                tables.remove(&table);
            }
        }
    }

    tables
        .into_iter()
        .filter(|(_, state)| !state.rls_enabled)
        .map(|(table, state)| RawFinding {
            source: Source::Native,
            rule_id: "sh.supabase.rls-disabled".to_string(),
            category: Category::Config,
            default_severity: Severity::High,
            default_confidence: Confidence::NeedsReview,
            rel_path: state.last_file,
            line_start: Some(state.last_line),
            line_end: Some(state.last_line),
            secret_col_span: None,
            raw_secret_value: None,
            redact_env_rhs: false,
            hint: Some(format!("table:{table}")),
            dependency_meta: None,
            database_severity: None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_rls_across_ordered_migrations() {
        let m1 = (
            "supabase/migrations/001_init.sql".into(),
            "CREATE TABLE public.profiles (id uuid);\nCREATE TABLE public.secrets (id uuid);\n".into(),
        );
        let m2 = (
            "supabase/migrations/002_rls.sql".into(),
            "ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;\n".into(),
        );
        let findings = analyze_migrations(&[m1, m2]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].hint.as_deref(), Some("table:secrets"));
    }
}
