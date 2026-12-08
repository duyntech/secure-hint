use crate::models::{Category, Confidence, RawFinding, Severity, Source};
use crate::native_checks::to_rel_path;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static SENSITIVE_NAME_RE: OnceLock<Regex> = OnceLock::new();
static KNOWN_SECRET_VALUE_RE: OnceLock<Regex> = OnceLock::new();

fn sensitive_name_re() -> &'static Regex {
    SENSITIVE_NAME_RE.get_or_init(|| {
        Regex::new(r"(?i)(SECRET|PRIVATE_KEY|SERVICE_ROLE|DATABASE_URL|DB_PASSWORD|ACCESS_KEY|AUTH_TOKEN|API_SECRET)")
            .unwrap()
    })
}

fn known_secret_value_re() -> &'static Regex {
    KNOWN_SECRET_VALUE_RE.get_or_init(|| {
        Regex::new(r"^(sk_live_[A-Za-z0-9]{16,}|sk-(?:proj-)?[A-Za-z0-9_\-]{20,}|AKIA[0-9A-Z]{16}|sb_secret_[A-Za-z0-9_\-]{16,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})")
            .unwrap()
    })
}

/// Decode a JWT payload (base64url, without signature verification) and return its `role` claim if present.
pub fn extract_jwt_role(value: &str) -> Option<String> {
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() != 3 || !parts[0].starts_with("eyJ") {
        return None;
    }
    let payload_b64 = parts[1].trim_end_matches('=');
    let decoded = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let json: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    json.get("role").and_then(|r| r.as_str()).map(String::from)
}

/// Returns true if a key/value pair is a known public-by-design frontend key.
pub fn is_public_by_design_key(key: &str, value: &str) -> bool {
    if value.starts_with("sb_publishable_")
        || value.starts_with("pk_live_")
        || value.starts_with("pk_test_")
    {
        return true;
    }
    if let Some(role) = extract_jwt_role(value) {
        if role == "anon" {
            return true;
        }
    }
    let upper_key = key.to_uppercase();
    if value.starts_with("AIza") && upper_key.contains("FIREBASE") && upper_key.contains("API_KEY") {
        return true;
    }
    false
}

fn is_placeholder_value(val: &str) -> bool {
    let lower = val.trim().to_lowercase();
    lower.is_empty()
        || lower.starts_with("your_")
        || lower.starts_with("your-")
        || lower.starts_with("<")
        || lower.contains("changeme")
        || lower.contains("replace_me")
        || lower == "xxx"
        || lower == "placeholder"
}

fn is_env_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    name == ".env" || name.starts_with(".env.")
}

pub fn check_env_files(canonical_root: &Path, target_files: &[PathBuf]) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    for path in target_files {
        if !is_env_file(path) {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };
        let rel_path = to_rel_path(canonical_root, path);
        findings.extend(analyze_env_content(&rel_path, &content));
    }
    findings
}

pub fn analyze_env_content(rel_path: &str, content: &str) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let stripped = trimmed.strip_prefix("export ").unwrap_or(trimmed);
        let Some((k, v)) = stripped.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .split(" #")
            .next()
            .unwrap_or("")
            .trim();

        let is_public_var = key.starts_with("NEXT_PUBLIC_") || key.starts_with("VITE_");

        if is_public_by_design_key(key, val) {
            findings.push(RawFinding {
                source: Source::Native,
                rule_id: "sh.secret.public-by-design".to_string(),
                category: Category::Secret,
                default_severity: Severity::Info,
                default_confidence: Confidence::Confirmed,
                rel_path: rel_path.to_string(),
                line_start: Some(line_no),
                line_end: Some(line_no),
                secret_col_span: None,
                raw_secret_value: None,
                redact_env_rhs: false,
                hint: Some("public_by_design".to_string()),
                dependency_meta: None,
                database_severity: None,
            });
            continue;
        }

        if !is_public_var {
            continue;
        }

        // Check confirmed secret value first (known prefix or JWT role = service_role)
        let jwt_is_service_role = extract_jwt_role(val).as_deref() == Some("service_role");
        let matches_secret_prefix = known_secret_value_re().is_match(val);

        if jwt_is_service_role || matches_secret_prefix {
            let secret_hint = if jwt_is_service_role || val.starts_with("sb_secret_") {
                "public_env:supabase_service_role"
            } else if val.starts_with("sk_live_") {
                "public_env:stripe_live"
            } else if val.starts_with("sk-") {
                "public_env:openai"
            } else if val.starts_with("AKIA") {
                "public_env:aws_access_key"
            } else {
                "public_env:generic"
            };

            findings.push(RawFinding {
                source: Source::Native,
                rule_id: "sh.env.public-secret-value".to_string(),
                category: Category::Secret,
                default_severity: Severity::Critical,
                default_confidence: Confidence::Confirmed,
                rel_path: rel_path.to_string(),
                line_start: Some(line_no),
                line_end: Some(line_no),
                secret_col_span: None,
                raw_secret_value: Some(val.to_string()),
                redact_env_rhs: true,
                hint: Some(secret_hint.to_string()),
                dependency_meta: None,
                database_severity: None,
            });
        } else if sensitive_name_re().is_match(key) && !is_placeholder_value(val) {
            findings.push(RawFinding {
                source: Source::Native,
                rule_id: "sh.env.public-secret-name".to_string(),
                category: Category::Config,
                default_severity: Severity::High,
                default_confidence: Confidence::NeedsReview,
                rel_path: rel_path.to_string(),
                line_start: Some(line_no),
                line_end: Some(line_no),
                secret_col_span: None,
                raw_secret_value: Some(val.to_string()),
                redact_env_rhs: true,
                hint: Some("public_env_name".to_string()),
                dependency_meta: None,
                database_severity: None,
            });
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_jwt(role: &str) -> String {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(format!(r#"{{"role":"{role}","iss":"supabase"}}"#));
        format!("{header}.{payload}.fakesig")
    }

    #[test]
    fn distinguishes_supabase_anon_vs_service_role_jwt() {
        let anon_jwt = make_jwt("anon");
        let sr_jwt = make_jwt("service_role");
        let content = format!(
            "NEXT_PUBLIC_SUPABASE_ANON_KEY={anon_jwt}\nNEXT_PUBLIC_SUPABASE_KEY={sr_jwt}\n"
        );
        let res = analyze_env_content(".env.local", &content);
        assert_eq!(res.len(), 2);
        assert_eq!(res[0].rule_id, "sh.secret.public-by-design");
        assert_eq!(res[0].default_severity, Severity::Info);
        assert_eq!(res[1].rule_id, "sh.env.public-secret-value");
        assert_eq!(res[1].default_severity, Severity::Critical);
    }

    #[test]
    fn flags_public_secret_name_and_marks_rhs_redact() {
        let content = "NEXT_PUBLIC_DB_PASSWORD=superSecretPlain123\nNEXT_PUBLIC_APP_NAME=Demo\n";
        let res = analyze_env_content(".env", content);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].rule_id, "sh.env.public-secret-name");
        assert!(res[0].redact_env_rhs);
    }
}
