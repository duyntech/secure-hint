use crate::models::{Category, Confidence, RawFinding, Severity, Source};
use crate::native_checks::to_rel_path;
use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

struct SdkSignature {
    prefix: &'static str,
    group: &'static str,
}

const THIRD_PARTY_SDKS: &[SdkSignature] = &[
    SdkSignature { prefix: "openai", group: "AI / LLM" },
    SdkSignature { prefix: "@anthropic-ai/", group: "AI / LLM" },
    SdkSignature { prefix: "@google/genai", group: "AI / LLM" },
    SdkSignature { prefix: "@google/generative-ai", group: "AI / LLM" },
    SdkSignature { prefix: "posthog-js", group: "Analytics" },
    SdkSignature { prefix: "posthog-node", group: "Analytics" },
    SdkSignature { prefix: "mixpanel", group: "Analytics" },
    SdkSignature { prefix: "@amplitude/", group: "Analytics" },
    SdkSignature { prefix: "@sentry/", group: "Error Tracking" },
    SdkSignature { prefix: "@supabase/", group: "Cloud / BaaS" },
    SdkSignature { prefix: "firebase", group: "Cloud / BaaS" },
    SdkSignature { prefix: "@aws-sdk/", group: "Cloud / Infra" },
    SdkSignature { prefix: "stripe", group: "Payments" },
    SdkSignature { prefix: "@clerk/", group: "Auth" },
];

static CROSS_BORDER_RE: OnceLock<Regex> = OnceLock::new();

fn cross_border_re() -> &'static Regex {
    CROSS_BORDER_RE.get_or_init(|| {
        Regex::new(
            r"(?i)(api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|[a-z0-9\-]+\.ingest(?:\.[a-z0-9\-]+)?\.sentry\.io|[a-z0-9\-]+\.supabase\.co|(?:us|eu|ap)-(?:east|west|south|north|central|southeast|northeast)-\d)",
        )
        .unwrap()
    })
}

pub fn check_privacy_signals(canonical_root: &Path, target_files: &[PathBuf]) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    for path in target_files {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_lowercase();
        let rel = to_rel_path(canonical_root, path);

        if name == "package.json" {
            if let Ok(content) = std::fs::read_to_string(path) {
                findings.extend(analyze_package_json(&rel, &content));
            }
        } else if name == ".env" || name.starts_with(".env.") || name.ends_with(".config.js") || name.ends_with(".config.ts") || name.ends_with(".config.mjs") {
            if let Ok(content) = std::fs::read_to_string(path) {
                findings.extend(analyze_cross_border_endpoints(&rel, &content, name.starts_with(".env")));
            }
        }
    }
    findings
}

pub fn analyze_package_json(rel_path: &str, content: &str) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    let Ok(val) = serde_json::from_str::<serde_json::Value>(content) else {
        return findings;
    };

    let mut dep_names = Vec::new();
    for section in ["dependencies", "devDependencies"] {
        if let Some(obj) = val.get(section).and_then(|v| v.as_object()) {
            for k in obj.keys() {
                dep_names.push(k.clone());
            }
        }
    }
    dep_names.sort();
    dep_names.dedup();

    for dep in dep_names {
        if let Some(sig) = THIRD_PARTY_SDKS.iter().find(|s| {
            dep == s.prefix || (s.prefix.ends_with('/') && dep.starts_with(s.prefix)) || dep.starts_with(&format!("{}/", s.prefix))
        }) {
            let line = content
                .lines()
                .enumerate()
                .find(|(_, l)| l.contains(&format!("\"{dep}\"")))
                .map(|(i, _)| i + 1)
                .unwrap_or(1);

            findings.push(RawFinding {
                source: Source::Native,
                rule_id: "sh.privacy.third-party-sdk".to_string(),
                category: Category::Privacy,
                default_severity: Severity::Info,
                default_confidence: Confidence::Confirmed,
                rel_path: rel_path.to_string(),
                line_start: Some(line),
                line_end: Some(line),
                secret_col_span: None,
                raw_secret_value: None,
                redact_env_rhs: false,
                hint: Some(format!("sdk:{dep}|group:{}", sig.group)),
                dependency_meta: None,
                database_severity: None,
            });
        }
    }
    findings
}

pub fn analyze_cross_border_endpoints(
    rel_path: &str,
    content: &str,
    is_env_file: bool,
) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        if let Some(m) = cross_border_re().find(trimmed) {
            findings.push(RawFinding {
                source: Source::Native,
                rule_id: "sh.privacy.cross-border-endpoint".to_string(),
                category: Category::Privacy,
                default_severity: Severity::Info,
                default_confidence: Confidence::NeedsReview,
                rel_path: rel_path.to_string(),
                line_start: Some(idx + 1),
                line_end: Some(idx + 1),
                secret_col_span: None,
                raw_secret_value: None,
                redact_env_rhs: is_env_file && trimmed.to_uppercase().contains("KEY"),
                hint: Some(format!("endpoint:{}", m.as_str())),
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

    #[test]
    fn detects_third_party_sdks_and_cross_border_endpoints() {
        let pkg = r#"{ "dependencies": { "@supabase/supabase-js": "^2.0.0", "openai": "^4.0.0", "react": "^19.0.0" } }"#;
        let sdks = analyze_package_json("package.json", pkg);
        assert_eq!(sdks.len(), 2);
        assert_eq!(sdks[0].rule_id, "sh.privacy.third-party-sdk");

        let env = "SUPABASE_URL=https://abc123.supabase.co\nAWS_REGION=us-east-1\n";
        let eps = analyze_cross_border_endpoints(".env", env, true);
        assert_eq!(eps.len(), 2);
        assert_eq!(eps[0].rule_id, "sh.privacy.cross-border-endpoint");
    }
}
