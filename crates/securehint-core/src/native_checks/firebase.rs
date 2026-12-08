use crate::models::{Category, Confidence, RawFinding, Severity, Source};
use crate::native_checks::to_rel_path;
use chrono::NaiveDate;
use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static TEST_MODE_DATE_RE: OnceLock<Regex> = OnceLock::new();
static ALLOW_OPEN_WRITE_RE: OnceLock<Regex> = OnceLock::new();
static ALLOW_OPEN_READ_RE: OnceLock<Regex> = OnceLock::new();

fn test_mode_date_re() -> &'static Regex {
    TEST_MODE_DATE_RE.get_or_init(|| {
        Regex::new(r"request\.time\s*<\s*timestamp\.date\(\s*(\d{4})\s*,\s*(\d{1,2})\s*,\s*(\d{1,2})\s*\)").unwrap()
    })
}

fn allow_open_write_re() -> &'static Regex {
    ALLOW_OPEN_WRITE_RE.get_or_init(|| {
        Regex::new(r"(?i)allow\s+(?:read\s*,\s*)?write\s*(?::\s*if\s+true\s*)?;").unwrap()
    })
}

fn allow_open_read_re() -> &'static Regex {
    ALLOW_OPEN_READ_RE.get_or_init(|| {
        Regex::new(r"(?i)allow\s+read\s*(?::\s*if\s+true\s*)?;").unwrap()
    })
}

pub fn check_firebase_rules(
    canonical_root: &Path,
    target_files: &[PathBuf],
    today: NaiveDate,
) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    for path in target_files {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_lowercase();
        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };
        let rel = to_rel_path(canonical_root, path);

        if name == "firestore.rules" || name == "storage.rules" {
            findings.extend(analyze_cel_rules(&rel, &content, today));
        } else if name == "database.rules.json" {
            findings.extend(analyze_rtdb_rules(&rel, &content));
        }
    }
    findings
}

pub fn analyze_cel_rules(rel_path: &str, content: &str, today: NaiveDate) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }

        if let Some(cap) = test_mode_date_re().captures(trimmed) {
            let y: i32 = cap[1].parse().unwrap_or(1970);
            let m: u32 = cap[2].parse().unwrap_or(1);
            let d: u32 = cap[3].parse().unwrap_or(1);
            if let Some(expiry) = NaiveDate::from_ymd_opt(y, m, d) {
                if expiry > today {
                    findings.push(RawFinding {
                        source: Source::Native,
                        rule_id: "sh.firebase.rules-open-write".to_string(),
                        category: Category::Config,
                        default_severity: Severity::Critical,
                        default_confidence: Confidence::Confirmed,
                        rel_path: rel_path.to_string(),
                        line_start: Some(line_no),
                        line_end: Some(line_no),
                        secret_col_span: None,
                        raw_secret_value: None,
                        redact_env_rhs: false,
                        hint: Some(format!("test_mode_active_until:{expiry}")),
                        dependency_meta: None,
                        database_severity: None,
                    });
                } else {
                    findings.push(RawFinding {
                        source: Source::Native,
                        rule_id: "sh.firebase.rules-test-mode-expired".to_string(),
                        category: Category::Config,
                        default_severity: Severity::Info,
                        default_confidence: Confidence::Confirmed,
                        rel_path: rel_path.to_string(),
                        line_start: Some(line_no),
                        line_end: Some(line_no),
                        secret_col_span: None,
                        raw_secret_value: None,
                        redact_env_rhs: false,
                        hint: Some(format!("test_mode_expired_on:{expiry}")),
                        dependency_meta: None,
                        database_severity: None,
                    });
                }
                continue;
            }
        }

        if allow_open_write_re().is_match(trimmed) {
            findings.push(RawFinding {
                source: Source::Native,
                rule_id: "sh.firebase.rules-open-write".to_string(),
                category: Category::Config,
                default_severity: Severity::Critical,
                default_confidence: Confidence::Confirmed,
                rel_path: rel_path.to_string(),
                line_start: Some(line_no),
                line_end: Some(line_no),
                secret_col_span: None,
                raw_secret_value: None,
                redact_env_rhs: false,
                hint: Some("unconditional_write".to_string()),
                dependency_meta: None,
                database_severity: None,
            });
        } else if allow_open_read_re().is_match(trimmed) {
            findings.push(RawFinding {
                source: Source::Native,
                rule_id: "sh.firebase.rules-open-read".to_string(),
                category: Category::Config,
                default_severity: Severity::High,
                default_confidence: Confidence::NeedsReview,
                rel_path: rel_path.to_string(),
                line_start: Some(line_no),
                line_end: Some(line_no),
                secret_col_span: None,
                raw_secret_value: None,
                redact_env_rhs: false,
                hint: Some("unconditional_read".to_string()),
                dependency_meta: None,
                database_severity: None,
            });
        }
    }
    findings
}

pub fn analyze_rtdb_rules(rel_path: &str, content: &str) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    let Ok(json) = serde_json::from_str::<serde_json::Value>(content) else {
        return findings;
    };
    let Some(rules) = json.get("rules").and_then(|v| v.as_object()) else {
        return findings;
    };

    let write_open = rules
        .get(".write")
        .map(|v| v == &serde_json::Value::Bool(true) || v.as_str() == Some("true"))
        .unwrap_or(false);
    let read_open = rules
        .get(".read")
        .map(|v| v == &serde_json::Value::Bool(true) || v.as_str() == Some("true"))
        .unwrap_or(false);

    if write_open {
        let line = find_line_containing(content, "\".write\"").unwrap_or(1);
        findings.push(RawFinding {
            source: Source::Native,
            rule_id: "sh.firebase.rules-open-write".to_string(),
            category: Category::Config,
            default_severity: Severity::Critical,
            default_confidence: Confidence::Confirmed,
            rel_path: rel_path.to_string(),
            line_start: Some(line),
            line_end: Some(line),
            secret_col_span: None,
            raw_secret_value: None,
            redact_env_rhs: false,
            hint: Some("rtdb_root_write".to_string()),
            dependency_meta: None,
            database_severity: None,
        });
    } else if read_open {
        let line = find_line_containing(content, "\".read\"").unwrap_or(1);
        findings.push(RawFinding {
            source: Source::Native,
            rule_id: "sh.firebase.rules-open-read".to_string(),
            category: Category::Config,
            default_severity: Severity::High,
            default_confidence: Confidence::NeedsReview,
            rel_path: rel_path.to_string(),
            line_start: Some(line),
            line_end: Some(line),
            secret_col_span: None,
            raw_secret_value: None,
            redact_env_rhs: false,
            hint: Some("rtdb_root_read".to_string()),
            dependency_meta: None,
            database_severity: None,
        });
    }
    findings
}

fn find_line_containing(content: &str, needle: &str) -> Option<usize> {
    content
        .lines()
        .enumerate()
        .find(|(_, l)| l.contains(needle))
        .map(|(i, _)| i + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_expired_vs_active_firebase_test_mode() {
        let today = NaiveDate::from_ymd_opt(2026, 6, 1).unwrap();
        let active = "allow read, write: if request.time < timestamp.date(2026, 12, 31);";
        let expired = "allow read, write: if request.time < timestamp.date(2025, 1, 1);";

        let r1 = analyze_cel_rules("firestore.rules", active, today);
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].rule_id, "sh.firebase.rules-open-write");
        assert_eq!(r1[0].default_severity, Severity::Critical);

        let r2 = analyze_cel_rules("firestore.rules", expired, today);
        assert_eq!(r2.len(), 1);
        assert_eq!(r2[0].rule_id, "sh.firebase.rules-test-mode-expired");
        assert_eq!(r2[0].default_severity, Severity::Info);
    }
}
