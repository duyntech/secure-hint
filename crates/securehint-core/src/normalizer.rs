use crate::cvss::{evaluate_cvss_vector, CvssSeverity};
use crate::git_ctx::{is_template_env_file, GitRepoContext};
use crate::models::{
    Category, Confidence, DiffStatus, Finding, GitContext, Location, RawFinding, Severity, Source,
    UserFindingState,
};
use crate::native_checks::env::extract_jwt_role;
use crate::redactor::redact_snippet;
use crate::secret_heuristics::{gitleaks_match_text, is_test_path, looks_like_placeholder_secret};
use crate::source_reader::read_snippet_lines;
use std::path::Path;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectFramework {
    NextJs,
    ViteSpa,
    Generic,
}

pub fn detect_framework(canonical_root: &Path) -> ProjectFramework {
    if canonical_root.join("next.config.js").is_file()
        || canonical_root.join("next.config.mjs").is_file()
        || canonical_root.join("next.config.ts").is_file()
    {
        return ProjectFramework::NextJs;
    }
    if let Ok(raw) = std::fs::read_to_string(canonical_root.join("package.json")) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            let has_dep = |name: &str| {
                val.pointer(&format!("/dependencies/{name}")).is_some()
                    || val.pointer(&format!("/devDependencies/{name}")).is_some()
            };
            if has_dep("next") {
                return ProjectFramework::NextJs;
            }
            if has_dep("vite") && !has_dep("nuxt") && !has_dep("@sveltejs/kit") {
                return ProjectFramework::ViteSpa;
            }
        }
    }
    ProjectFramework::Generic
}

pub fn normalize_findings(
    canonical_root: &Path,
    raw_findings: Vec<RawFinding>,
    git_ctx: &GitRepoContext,
) -> Vec<Finding> {
    let framework = detect_framework(canonical_root);
    let mut normalized = Vec::with_capacity(raw_findings.len());

    for raw in raw_findings {
        if let Some(f) = normalize_one(canonical_root, raw, git_ctx, framework) {
            normalized.push(f);
        }
    }

    normalized
}

fn normalize_one(
    canonical_root: &Path,
    mut raw: RawFinding,
    git_ctx: &GitRepoContext,
    framework: ProjectFramework,
) -> Option<Finding> {
    // Strip Opengrep path prefix from rule_id (e.g. "secure-hint.rules.sh.cors..." -> "sh.cors...")
    if raw.source == Source::Opengrep {
        if let Some(idx) = raw.rule_id.find("sh.") {
            raw.rule_id = raw.rule_id[idx..].to_string();
        }
    }

    let git_state = git_ctx.classify(&raw.rel_path);

    // Read unified snippet from disk (max 5 lines) for non-dependency findings
    let raw_lines = match (raw.line_start, raw.line_end) {
        (Some(s), Some(e)) => read_snippet_lines(canonical_root, &raw.rel_path, s, e),
        (Some(s), None) => read_snippet_lines(canonical_root, &raw.rel_path, s, s),
        _ => None,
    };

    // Check public-by-design allowlist on raw lines BEFORE redaction & severity rules
    if raw.category == Category::Secret && raw.rule_id != "sh.secret.public-by-design" {
        if let Some(ref lines) = raw_lines {
            let joined = lines.join("\n");
            if is_public_by_design_snippet(&raw.rule_id, &joined) {
                let redacted = redact_snippet(lines, raw.source, None, None, false);
                return Some(Finding {
                    id: Uuid::new_v4().to_string(),
                    fingerprint: String::new(),
                    alias_fingerprints: vec![],
                    canonical_kind: "secret:public_by_design".into(),
                    rule_id: "sh.secret.public-by-design".into(),
                    category: Category::Secret,
                    detected_by: vec![raw.source],
                    severity: Severity::Info,
                    confidence: Confidence::Confirmed,
                    severity_reason: "Public-by-design frontend key; security depends on RLS / Security Rules.".into(),
                    location: Location {
                        rel_path: raw.rel_path,
                        line_start: raw.line_start,
                        line_end: raw.line_end,
                        redacted_snippet: Some(redacted),
                    },
                    git_context: git_state,
                    dependency_meta: None,
                    diff_status: DiffStatus::New,
                    user_state: UserFindingState::Open,
                    guidance_key: "sh.secret.public-by-design".into(),
                    guidance: None,
                });
            }
        }
    }

    // Special framework classification for sh.supabase.service-role-client (Opengrep)
    let mut is_supabase_form_b = false;
    if raw.rule_id == "sh.supabase.service-role-client" {
        let file_content = std::fs::read_to_string(canonical_root.join(&raw.rel_path)).unwrap_or_default();
        let is_use_client = file_content
            .lines()
            .take(5)
            .any(|l| {
                let t = l.trim();
                t == "'use client'" || t == "'use client';" || t == "\"use client\"" || t == "\"use client\";"
            });
        let rel_lower = raw.rel_path.to_lowercase();
        let is_pages_non_api =
            (rel_lower.starts_with("pages/") || rel_lower.starts_with("src/pages/"))
                && !rel_lower.contains("pages/api/");

        let client_conf = if is_use_client || framework == ProjectFramework::ViteSpa {
            Some(Confidence::Confirmed)
        } else if framework == ProjectFramework::NextJs && is_pages_non_api {
            Some(Confidence::NeedsReview)
        } else {
            // Server-only code (including Next.js App Router default Server Components) -> filter out
            None
        };

        let Some(conf) = client_conf else {
            return None;
        };

        let joined_raw = raw_lines.as_ref().map(|l| l.join("\n")).unwrap_or_default();
        let is_form_a = joined_raw.contains("sb_secret_")
            || joined_raw.contains("NEXT_PUBLIC_")
            || joined_raw.contains("VITE_")
            || joined_raw.contains("eyJ");

        if is_form_a {
            raw.category = Category::Secret;
            raw.default_severity = Severity::Critical;
            raw.default_confidence = conf;
        } else {
            is_supabase_form_b = true;
            raw.category = Category::Sast;
            raw.default_severity = Severity::Medium;
            raw.default_confidence = Confidence::NeedsReview;
        }
    }

    // Secret likelihood signals, computed on the raw match in memory BEFORE redaction
    // (the matched value itself is never stored).
    let secret_hints = if raw.source == Source::Gitleaks {
        let looks_placeholder = raw_lines.as_ref().is_some_and(|lines| {
            let multi_line = matches!((raw.line_start, raw.line_end), (Some(s), Some(e)) if e > s);
            looks_like_placeholder_secret(&gitleaks_match_text(lines, raw.secret_col_span, multi_line))
        });
        SecretHints {
            in_test_file: is_test_path(&raw.rel_path),
            looks_placeholder,
        }
    } else {
        SecretHints::default()
    };

    // Mandatory 2-layer redaction (for Git history findings, never read current disk file — use safe commit placeholder)
    let redacted_snippet = if raw.source == Source::GitleaksGit {
        let commit_info = raw
            .hint
            .as_deref()
            .and_then(|h| h.strip_prefix("git_history:"))
            .unwrap_or("history");
        Some(format!(
            "[Git history {commit_info}] ***REDACTED***"
        ))
    } else {
        raw_lines.as_ref().map(|lines| {
            redact_snippet(
                lines,
                raw.source,
                raw.secret_col_span,
                raw.raw_secret_value.as_deref(),
                raw.redact_env_rhs,
            )
        })
    };

    // Compute canonical_kind, severity, severity_reason, guidance_key
    let (canonical_kind, severity, confidence, severity_reason, guidance_key) =
        classify_finding(&raw, git_state, is_supabase_form_b, secret_hints);

    let final_rule_id = if raw.source == Source::Gitleaks || raw.source == Source::GitleaksGit {
        format!("sh.secret.{}", map_gitleaks_secret_type(&raw.rule_id))
    } else {
        raw.rule_id.clone()
    };

    Some(Finding {
        id: Uuid::new_v4().to_string(),
        fingerprint: String::new(),
        alias_fingerprints: vec![],
        canonical_kind,
        rule_id: final_rule_id,
        category: raw.category,
        detected_by: vec![raw.source],
        severity,
        confidence,
        severity_reason,
        location: Location {
            rel_path: raw.rel_path,
            line_start: raw.line_start,
            line_end: raw.line_end,
            redacted_snippet,
        },
        git_context: git_state,
        dependency_meta: raw.dependency_meta,
        diff_status: DiffStatus::New,
        user_state: UserFindingState::Open,
        guidance_key,
        guidance: None,
    })
}

/// Appended to a dependency finding's `severity_reason` when it was downgraded for being dev-only.
pub const DEV_DOWNGRADE_NOTE: &str = " Downgraded one level because package is devDependencies only.";

/// Signals that a Gitleaks match is probably not a real credential.
#[derive(Debug, Clone, Copy, Default)]
struct SecretHints {
    in_test_file: bool,
    looks_placeholder: bool,
}

fn classify_finding(
    raw: &RawFinding,
    git_state: GitContext,
    is_supabase_form_b: bool,
    hints: SecretHints,
) -> (String, Severity, Confidence, String, String) {
    // Public-by-design emitted directly by native check
    if raw.rule_id == "sh.secret.public-by-design" {
        return (
            "secret:public_by_design".into(),
            Severity::Info,
            Confidence::Confirmed,
            "Public-by-design frontend key; security depends on RLS / Security Rules.".into(),
            "sh.secret.public-by-design".into(),
        );
    }

    // Dependency (OSV)
    if raw.category == Category::Dependency {
        let dep = raw.dependency_meta.as_ref();
        let vuln_id = dep.map(|d| d.vuln_id.as_str()).unwrap_or("unknown");
        let canonical = format!("vuln:{vuln_id}");
        let mut sev = Severity::Medium;
        let mut reason = "No CVSS score provided; defaulted to Medium.".to_string();

        if let Some(vec_str) = dep.and_then(|d| d.cvss_vector.as_deref()) {
            if let Some(eval) = evaluate_cvss_vector(vec_str) {
                sev = match eval.severity {
                    CvssSeverity::Critical => Severity::Critical,
                    CvssSeverity::High => Severity::High,
                    CvssSeverity::Medium => Severity::Medium,
                    CvssSeverity::Low => Severity::Low,
                };
                reason = format!("CVSS {} base score {:.1}.", eval.version, eval.base_score);
            }
        } else if let Some(ref db_sev) = raw.database_severity {
            sev = match db_sev.to_uppercase().as_str() {
                "CRITICAL" => Severity::Critical,
                "HIGH" => Severity::High,
                "MODERATE" | "MEDIUM" => Severity::Medium,
                "LOW" => Severity::Low,
                _ => Severity::Medium,
            };
            reason = format!("Severity from advisory database ({db_sev}).");
        }

        if dep.and_then(|d| d.is_dev) == Some(true) {
            sev = sev.downgrade_one(Severity::Low);
            reason.push_str(DEV_DOWNGRADE_NOTE);
        }

        return (canonical, sev, Confidence::Confirmed, reason, "sh.dependency.vulnerable".into());
    }

    // Public env secrets (ALWAYS Critical/High regardless of GitContext!)
    if raw.rule_id == "sh.env.public-secret-value" {
        let stype = raw
            .hint
            .as_deref()
            .and_then(|h| h.strip_prefix("public_env:"))
            .unwrap_or("generic");
        return (
            format!("secret:{stype}"),
            Severity::Critical,
            Confidence::Confirmed,
            "Secret value assigned to NEXT_PUBLIC_/VITE_ variable; bundled into client code regardless of .gitignore.".into(),
            "sh.env.public-secret-value".into(),
        );
    }
    if raw.rule_id == "sh.env.public-secret-name" {
        return (
            "rule:sh.env.public-secret-name".into(),
            Severity::High,
            Confidence::NeedsReview,
            "Sensitive variable name prefixed with NEXT_PUBLIC_/VITE_; exposed to browser bundle on build.".into(),
            "sh.env.public-secret-name".into(),
        );
    }

    // Supabase service-role-client
    if raw.rule_id == "sh.supabase.service-role-client" {
        if is_supabase_form_b {
            return (
                "rule:sh.supabase.service-role-client".into(),
                Severity::Medium,
                Confidence::NeedsReview,
                "Non-public service_role env var referenced in client code; resolves to undefined in browser but indicates unsafe client architecture.".into(),
                "sh.supabase.service-role-client".into(),
            );
        }
        return (
            "secret:supabase_service_role".into(),
            Severity::Critical,
            raw.default_confidence,
            "Supabase service_role key exposed in client-side code; bypasses all Row Level Security policies.".into(),
            "sh.supabase.service-role-client".into(),
        );
    }

    // Gitleaks Git history secrets (v0.2)
    if raw.source == Source::GitleaksGit {
        let secret_type = map_gitleaks_secret_type(&raw.rule_id);
        let is_high_impact = matches!(
            secret_type,
            "private_key" | "aws_access_key" | "supabase_service_role" | "stripe_live"
        );
        let sev = if is_high_impact {
            Severity::Critical
        } else {
            Severity::High
        };
        let commit_meta = raw
            .hint
            .as_deref()
            .and_then(|h| h.strip_prefix("git_history:"))
            .unwrap_or("unknown");
        return (
            format!("secret:{secret_type}"),
            sev,
            Confidence::Confirmed,
            format!(
                "Secret ({secret_type}) found in Git commit history ({commit_meta}); deleting from current files does not remove it from Git history — revoke and rotate immediately."
            ),
            format!("sh.secret.{secret_type}"),
        );
    }

    // Gitleaks secrets
    if raw.source == Source::Gitleaks {
        let secret_type = map_gitleaks_secret_type(&raw.rule_id);
        let is_high_impact = matches!(
            secret_type,
            "private_key" | "aws_access_key" | "supabase_service_role" | "stripe_live"
        );
        let is_template = is_template_env_file(&raw.rel_path);

        let (sev, reason) = if is_template {
            (
                Severity::High,
                "Real-looking secret found in template file (.env.example/.sample), which is typically committed.".into(),
            )
        } else {
            match git_state {
                GitContext::Ignored => (
                    Severity::Info,
                    "Secret found in a gitignored file; keep this file local and never share it.".into(),
                ),
                GitContext::Tracked | GitContext::Untracked | GitContext::NotGit => {
                    let s = if is_high_impact {
                        Severity::Critical
                    } else {
                        Severity::High
                    };
                    let ctx_note = match git_state {
                        GitContext::Tracked => "file is tracked by Git",
                        GitContext::Untracked => "file is untracked and not gitignored",
                        GitContext::NotGit => "directory is not a Git repository (commit status unknown)",
                        GitContext::Ignored => unreachable!(),
                    };
                    (s, format!("Secret ({secret_type}) detected and {ctx_note}."))
                }
            }
        };

        // Likelihood adjustments (only ever downgrade; the finding is still reported):
        //   placeholder value  -> Info / NeedsReview
        //   test/fixture file  -> Low (Medium for high-impact types) / NeedsReview
        //   generic rule       -> NeedsReview (pattern+entropy match, format not verified)
        let (sev, conf, reason) = if hints.looks_placeholder {
            (
                Severity::Info,
                Confidence::NeedsReview,
                format!("Value looks like a placeholder/sample (sequential or repeated characters, `.repeat()`, or placeholder words); verify it is not a real secret. Original assessment: {reason}"),
            )
        } else if hints.in_test_file && sev > Severity::Info {
            let test_sev = if is_high_impact { Severity::Medium } else { Severity::Low };
            (
                test_sev.min(sev),
                Confidence::NeedsReview,
                format!("Found in a test/fixture file; likely test data — verify it is not a real credential. Original assessment: {reason}"),
            )
        } else if secret_type == "generic" {
            (sev, Confidence::NeedsReview, reason)
        } else {
            (sev, Confidence::Confirmed, reason)
        };

        return (
            format!("secret:{secret_type}"),
            sev,
            conf,
            reason,
            format!("sh.secret.{secret_type}"),
        );
    }

    // Other Opengrep & Native rules
    let reason = format!(
        "Matched curated SecureHint rule `{}` ({:?}).",
        raw.rule_id, raw.default_confidence
    );
    (
        format!("rule:{}", raw.rule_id),
        raw.default_severity,
        raw.default_confidence,
        reason,
        raw.rule_id.clone(),
    )
}

pub fn map_gitleaks_secret_type(gitleaks_rule_id: &str) -> &'static str {
    let lower = gitleaks_rule_id.to_lowercase();
    if lower.contains("aws") {
        "aws_access_key"
    } else if lower.contains("stripe") {
        "stripe_live"
    } else if lower.contains("openai") {
        "openai"
    } else if lower.contains("github") {
        "github_token"
    } else if lower.contains("private-key") || lower.contains("private_key") {
        "private_key"
    } else if lower.contains("supabase") {
        "supabase_service_role"
    } else if lower.contains("gcp") || lower.contains("google") {
        "gcp_api_key"
    } else {
        "generic"
    }
}

fn is_public_by_design_snippet(rule_id: &str, snippet: &str) -> bool {
    if snippet.contains("sb_publishable_")
        || snippet.contains("pk_live_")
        || snippet.contains("pk_test_")
    {
        return true;
    }
    // Check JWT role == "anon"
    for token in snippet.split(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '_' && c != '-') {
        if token.starts_with("eyJ") {
            if extract_jwt_role(token).as_deref() == Some("anon") {
                return true;
            }
        }
    }
    // Firebase web apiKey (AIza...) in FIREBASE*API_KEY or initializeApp config
    let upper = snippet.to_uppercase();
    if snippet.contains("AIza")
        && (rule_id.to_lowercase().contains("gcp")
            || upper.contains("FIREBASE")
            || snippet.contains("authDomain")
            || snippet.contains("initializeApp"))
    {
        if upper.contains("FIREBASE") || snippet.contains("authDomain") || snippet.contains("initializeApp") {
            return true;
        }
    }
    false
}
