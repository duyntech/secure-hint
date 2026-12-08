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
                let payload = format!("vuln:{}\n{}\n{}", dep.vuln_id, norm_path, dep.package_name);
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

    #[test]
    fn fingerprint_stable_when_line_shifts_and_across_redaction_formats() {
        let mut a = vec![dummy_finding(2, "NEXT_PUBLIC_KEY=sk_l***REDACTED***")];
        let mut b = vec![dummy_finding(15, "NEXT_PUBLIC_KEY=***REDACTED***")];
        assign_fingerprints(&mut a);
        assign_fingerprints(&mut b);
        assert_eq!(a[0].fingerprint, b[0].fingerprint);
    }
}
