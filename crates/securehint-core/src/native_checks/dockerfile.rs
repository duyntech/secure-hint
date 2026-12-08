use crate::models::{Category, Confidence, RawFinding, Severity, Source};
use crate::native_checks::to_rel_path;
use std::path::{Path, PathBuf};

fn is_dockerfile(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    name == "dockerfile" || name.starts_with("dockerfile.") || name.ends_with(".dockerfile")
}

pub fn check_dockerfiles(canonical_root: &Path, target_files: &[PathBuf]) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    for path in target_files {
        if !is_dockerfile(path) {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };
        let rel = to_rel_path(canonical_root, path);
        if let Some(f) = analyze_dockerfile(&rel, &content) {
            findings.push(f);
        }
    }
    findings
}

pub fn analyze_dockerfile(rel_path: &str, content: &str) -> Option<RawFinding> {
    let mut last_from_line: Option<usize> = None;
    let mut final_stage_user: Option<String> = None;

    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(instr) = parts.next() else {
            continue;
        };
        if instr.eq_ignore_ascii_case("FROM") {
            last_from_line = Some(line_no);
            final_stage_user = None;
        } else if instr.eq_ignore_ascii_case("USER") {
            if let Some(u) = parts.next() {
                final_stage_user = Some(u.to_string());
            }
        }
    }

    let from_line = last_from_line?;
    let runs_as_root = match final_stage_user.as_deref() {
        None => true,
        Some(u) => {
            let base = u.split(':').next().unwrap_or(u).trim().to_lowercase();
            base == "root" || base == "0"
        }
    };

    if runs_as_root {
        Some(RawFinding {
            source: Source::Native,
            rule_id: "sh.docker.run-as-root".to_string(),
            category: Category::Config,
            default_severity: Severity::Low,
            default_confidence: Confidence::NeedsReview,
            rel_path: rel_path.to_string(),
            line_start: Some(from_line),
            line_end: Some(from_line),
            secret_col_span: None,
            raw_secret_value: None,
            redact_env_rhs: false,
            hint: None,
            dependency_meta: None,
            database_severity: None,
        })
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_final_stage_user_only() {
        let safe = "FROM node:20 AS builder\nRUN npm ci\nFROM node:20-alpine\nUSER node\nCMD [\"node\",\"server.js\"]\n";
        assert!(analyze_dockerfile("Dockerfile", safe).is_none());

        let unsafe_df = "FROM node:20 AS builder\nUSER node\nFROM node:20-alpine\nCMD [\"node\",\"server.js\"]\n";
        let f = analyze_dockerfile("Dockerfile", unsafe_df).expect("final stage has no USER");
        assert_eq!(f.line_start, Some(3));
    }
}
