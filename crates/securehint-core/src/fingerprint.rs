use crate::models::{Category, Finding};
use crate::redactor::replace_secrets_with_placeholder;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// Compute stable SHA-256 fingerprints on raw normalized findings BEFORE deduplication.
pub fn assign_fingerprints(findings: &mut [Finding]) {
    // Sort deterministically by (rel_path, line_start, canonical_kind) so occurrence_index is stable
    findings.sort_by(|a, b| {
        a.location
            .rel_path
            .cmp(&b.location.rel_path)
            .then_with(|| a.location.line_start.cmp(&b.location.line_start))
            .then_with(|| a.canonical_kind.cmp(&b.canonical_kind))
    });

    let mut occurrence_counts: HashMap<(String, String, String), usize> = HashMap::new();

    for f in findings.iter_mut() {
        let norm_path = f.location.rel_path.replace('\\', "/");

        if f.category == Category::Dependency {
            if let Some(ref dep) = f.dependency_meta {
                // Installed version is part of the identity: a lockfile can contain several
                // versions of one package hit by the same advisory (e.g. glob 7.2.3 via a prod
                // dependency and glob 13.0.6 via a dev tool). Without the version they collide,
                // dedup merges them and one silently disappears from the report.
                let payload = format!(
                    "vuln:{}\n{}\n{}\n{}",
                    dep.vuln_id, norm_path, dep.package_name, dep.installed_version
                );
                f.fingerprint = sha256_hex(&payload);
                continue;
            }
        }

        let raw_snippet = f.location.redacted_snippet.as_deref().unwrap_or("");
        let placeholder_snippet = normalize_whitespace(&replace_secrets_with_placeholder(raw_snippet));
        let occ_key = (
            norm_path.clone(),
            f.canonical_kind.clone(),
            placeholder_snippet.clone(),
        );
        let occ_idx = {
            let entry = occurrence_counts.entry(occ_key).or_insert(0);
            let cur = *entry;
            *entry += 1;
            cur
        };

        let payload = format!(
            "{}\n{}\n{}\n{}",
            f.canonical_kind, norm_path, placeholder_snippet, occ_idx
        );
        f.fingerprint = sha256_hex(&payload);
    }
}

fn normalize_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Confidence, DiffStatus, GitContext, Location, Severity, Source, UserFindingState};

    fn dummy_finding(line: usize, snippet: &str) -> Finding {
        Finding {
            id: "1".into(),
            fingerprint: String::new(),
            alias_fingerprints: vec![],
            canonical_kind: "secret:stripe_live".into(),
            rule_id: "sh.env.public-secret-value".into(),
            category: Category::Secret,
            detected_by: vec![Source::Native],
            severity: Severity::Critical,
            confidence: Confidence::Confirmed,
            severity_reason: String::new(),
            location: Location {
                rel_path: ".env.local".into(),
                line_start: Some(line),
                line_end: Some(line),
                redacted_snippet: Some(snippet.into()),
            },
            git_context: GitContext::Ignored,
            dependency_meta: None,
            diff_status: DiffStatus::New,
            user_state: UserFindingState::Open,
            guidance_key: "sh.env.public-secret-value".into(),
            guidance: None,
        }
    }

    fn dep_finding(version: &str) -> Finding {
        let mut f = dummy_finding(0, "");
        f.category = Category::Dependency;
        f.canonical_kind = "vuln:GHSA-c6wh-w8c3-cv3g".into();
        f.location = Location {
            rel_path: "pnpm-lock.yaml".into(),
            line_start: None,
            line_end: None,
            redacted_snippet: None,
        };
        f.dependency_meta = Some(crate::models::DependencyMeta {
            lockfile_path: "pnpm-lock.yaml".into(),
            package_name: "glob".into(),
            installed_version: version.into(),
            fixed_version: None,
            vuln_id: "GHSA-c6wh-w8c3-cv3g".into(),
            aliases: vec![],
            cvss_vector: None,
            is_direct: None,
            is_dev: None,
            introduced_by: vec![],
        });
        f
    }

    #[test]
    fn same_advisory_on_two_installed_versions_gets_distinct_fingerprints() {
        let mut fs = vec![dep_finding("13.0.6"), dep_finding("7.2.3")];
        assign_fingerprints(&mut fs);
        assert_ne!(fs[0].fingerprint, fs[1].fingerprint);
        // ...so dedup keeps both
        let merged = crate::dedup::deduplicate_findings(fs);
        assert_eq!(merged.len(), 2);
    }

    #[test]
    fn fingerprint_stable_when_line_shifts_and_across_redaction_formats() {
        let mut a = vec![dummy_finding(2, "NEXT_PUBLIC_KEY=sk_l***REDACTED***")];
        let mut b = vec![dummy_finding(15, "NEXT_PUBLIC_KEY=***REDACTED***")];
        assign_fingerprints(&mut a);
        assign_fingerprints(&mut b);
        assert_eq!(a[0].fingerprint, b[0].fingerprint);
    }
}
