//! Mandatory 2-layer secret redactor.
//!
//! Global secret regex patterns include rules adapted from Gitleaks default config
//! (MIT License, Copyright (c) Zachary Rice / Gitleaks contributors).

use crate::models::Source;
use regex::Regex;
use std::sync::OnceLock;

pub const REDACTED_MARKER: &str = "***REDACTED***";
pub const SECRET_PLACEHOLDER: &str = "<SECRET>";

static GLOBAL_SECRET_PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
static REDACTED_TOKEN_RE: OnceLock<Regex> = OnceLock::new();

fn global_secret_patterns() -> &'static [Regex] {
    GLOBAL_SECRET_PATTERNS.get_or_init(|| {
        vec![
            // Supabase new secret key
            Regex::new(r"sb_secret_[A-Za-z0-9_\-]{16,}").unwrap(),
            // Stripe live secret key
            Regex::new(r"sk_live_[A-Za-z0-9]{16,}").unwrap(),
            // OpenAI API keys
            Regex::new(r"sk-(?:proj-)?[A-Za-z0-9_\-]{20,}").unwrap(),
            // GitHub PATs
            Regex::new(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}").unwrap(),
            Regex::new(r"github_pat_[A-Za-z0-9_]{30,}").unwrap(),
            // AWS Access Key ID
            Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(),
            // JWTs (3 dot-separated base64url segments)
            Regex::new(r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}").unwrap(),
            // DB connection strings with embedded password: scheme://user:password@host
            Regex::new(r"(?i)(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss)://[^:\s/@]+:([^@\s/]+)@").unwrap(),
            // Private key PEM header
            Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----").unwrap(),
        ]
    })
}

fn redacted_token_re() -> &'static Regex {
    REDACTED_TOKEN_RE.get_or_init(|| {
        Regex::new(r"(?:[A-Za-z0-9_\-]{1,4})?\*\*\*REDACTED\*\*\*|\bREDACTED\b").unwrap()
    })
}

/// Mask a secret value: keep up to 4 leading chars if length >= 12, else full `***REDACTED***`.
pub fn mask_secret_value(val: &str) -> String {
    let trimmed = val.trim();
    if trimmed.len() >= 12 {
        let prefix: String = trimmed.chars().take(4).collect();
        format!("{prefix}{REDACTED_MARKER}")
    } else {
        REDACTED_MARKER.to_string()
    }
}

/// Layer 1 + Layer 2 redaction for a finding's unified snippet lines.
pub fn redact_snippet(
    lines: &[String],
    source: Source,
    secret_col_span: Option<(usize, usize)>,
    raw_secret_value: Option<&str>,
    redact_env_rhs: bool,
) -> String {
    let mut processed: Vec<String> = lines.to_vec();

    // Layer 1a: Gitleaks exact column-span redaction (no 4-char prefix for Gitleaks)
    if source == Source::Gitleaks {
        if let Some((start_col, end_col)) = secret_col_span {
            if processed.len() <= 1 {
                if let Some(first_line) = processed.first_mut() {
                    *first_line = redact_column_span(first_line, start_col, end_col);
                }
            } else {
                // Multi-line match (e.g. `const KEY =\n  '<secret>';` or a PEM block):
                // Gitleaks' EndColumn refers to the *last* match line, and the snippet may be
                // truncated (max 5 lines), so redact from StartColumn to the end of the first
                // line and every following snippet line entirely (keeping indentation).
                processed[0] = redact_column_span(&processed[0], start_col, usize::MAX);
                for line in processed.iter_mut().skip(1) {
                    let indent_len = line.len() - line.trim_start().len();
                    if line.trim().is_empty() {
                        continue;
                    }
                    *line = format!("{}{}", &line[..indent_len], REDACTED_MARKER);
                }
            }
        }
    }

    // Layer 1b: .env* findings ALWAYS redact entire RHS after '='
    if redact_env_rhs {
        for line in &mut processed {
            if let Some((lhs, rhs)) = line.split_once('=') {
                let trimmed_rhs = rhs.trim().trim_matches('"').trim_matches('\'');
                let masked = mask_secret_value(trimmed_rhs);
                *line = format!("{lhs}={masked}");
            }
        }
    }

    // Layer 1c: Known raw secret value from Opengrep / native checks
    if let Some(secret) = raw_secret_value {
        if !secret.is_empty() {
            let masked = mask_secret_value(secret);
            for line in &mut processed {
                if line.contains(secret) {
                    *line = line.replace(secret, &masked);
                }
            }
        }
    }

    let joined = processed.join("\n");

    // Layer 2: Global regex sweep across every snippet
    redact_text_global(&joined)
}

/// Layer 2 global secret sweep for any arbitrary text (snippets, stderr, messages).
pub fn redact_text_global(input: &str) -> String {
    let mut out = input.to_string();
    for re in global_secret_patterns() {
        out = re
            .replace_all(&out, |caps: &regex::Captures| {
                // If capture group 1 exists (e.g., DB password in URL), redact only the password
                if let Some(m) = caps.get(1) {
                    let full = caps.get(0).unwrap().as_str();
                    let pass = m.as_str();
                    return full.replace(pass, REDACTED_MARKER);
                }
                let matched = caps.get(0).unwrap().as_str();
                mask_secret_value(matched)
            })
            .into_owned();
    }
    out
}

/// Replace any redacted marker or secret pattern with `<SECRET>` before SHA-256 fingerprinting.
pub fn replace_secrets_with_placeholder(redacted_snippet: &str) -> String {
    let swept = redact_text_global(redacted_snippet);
    redacted_token_re()
        .replace_all(&swept, SECRET_PLACEHOLDER)
        .into_owned()
}

/// Returns the text inside a 1-based inclusive column span (same column semantics as
/// `redact_column_span`). Used transiently for classification; never persisted.
pub fn extract_column_span(line: &str, start_col_1based: usize, end_col_1based: usize) -> String {
    let chars: Vec<char> = line.chars().collect();
    if chars.is_empty() || start_col_1based == 0 || start_col_1based > chars.len() {
        return String::new();
    }
    let end_idx = std::cmp::min(end_col_1based, chars.len()).max(start_col_1based - 1);
    chars[start_col_1based - 1..end_idx].iter().collect()
}

fn redact_column_span(line: &str, start_col_1based: usize, end_col_1based: usize) -> String {
    let chars: Vec<char> = line.chars().collect();
    if chars.is_empty() || start_col_1based == 0 || start_col_1based > chars.len() {
        return line.to_string();
    }
    let start_idx = start_col_1based - 1;
    let end_idx = std::cmp::min(end_col_1based, chars.len());
    let mut out = String::with_capacity(line.len());
    for ch in &chars[..start_idx] {
        out.push(*ch);
    }
    out.push_str(REDACTED_MARKER);
    if end_idx < chars.len() {
        for ch in &chars[end_idx..] {
            out.push(*ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gitleaks_multi_line_match_redacts_value_on_following_lines() {
        let value = ["0123456789abcdef", "0123456789abcdef"].concat();
        let lines = vec![
            "export const DEV_KEY_HEX =".to_string(),
            format!("  '{value}';"),
        ];
        let out = redact_snippet(&lines, Source::Gitleaks, Some((14, 20)), None, false);
        assert!(!out.contains(&value), "raw value leaked: {out}");
        assert!(out.starts_with("export const "));
        assert!(out.contains("\n  ***REDACTED***"));
    }

    #[test]
    fn gitleaks_single_line_match_keeps_surrounding_code() {
        let lines = vec!["const k = 'abcd1234wxyz';".to_string()];
        let out = redact_snippet(&lines, Source::Gitleaks, Some((11, 24)), None, false);
        assert_eq!(out, "const k = ***REDACTED***;");
    }

    #[test]
    fn redacts_env_rhs_even_for_plain_password() {
        let lines = vec!["NEXT_PUBLIC_DB_PASSWORD=myPlainPassword123".to_string()];
        let out = redact_snippet(&lines, Source::Native, None, None, true);
        assert!(!out.contains("myPlainPassword123"));
        assert_eq!(out, "NEXT_PUBLIC_DB_PASSWORD=myPl***REDACTED***");
    }

    #[test]
    fn layer2_sweeps_secret_on_sast_line() {
        let synthetic = ["sk", "live", "99aBcDeFgHiJkLmNoPqR"].join("_");
        let lines = vec![
            format!("db.query(`SELECT * FROM users WHERE k='${{x}}'`); // {synthetic}"),
        ];
        let out = redact_snippet(&lines, Source::Opengrep, None, None, false);
        assert!(!out.contains("99aBcDeFgHiJkLmNoPqR"));
        assert!(out.contains("sk_l***REDACTED***"));
    }

    #[test]
    fn normalizes_different_redactions_to_same_placeholder() {
        let gl = "API_KEY=***REDACTED***";
        let native = "API_KEY=sk_l***REDACTED***";
        assert_eq!(
            replace_secrets_with_placeholder(gl),
            replace_secrets_with_placeholder(native)
        );
    }
}
