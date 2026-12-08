use crate::models::{Category, Finding};

/// Merge duplicate findings across scanners (same fingerprint OR same file + overlapping lines + same category).
pub fn deduplicate_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let mut merged: Vec<Finding> = Vec::with_capacity(findings.len());

    for cand in findings {
        if let Some(existing) = merged.iter_mut().find(|e| should_merge(e, &cand)) {
            merge_into(existing, cand);
        } else {
            merged.push(cand);
        }
    }

    // Sort final report by severity descending, then rel_path, then line_start
    merged.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.confidence.cmp(&a.confidence))
            .then_with(|| a.location.rel_path.cmp(&b.location.rel_path))
            .then_with(|| a.location.line_start.cmp(&b.location.line_start))
    });

    merged
}

fn should_merge(a: &Finding, b: &Finding) -> bool {
    if !a.fingerprint.is_empty() && a.fingerprint == b.fingerprint {
        return true;
    }
    // Cross-scanner line-overlap dedup applies only to secrets (e.g. Gitleaks + Native/Opengrep on the same line).
    if a.category != Category::Secret || b.category != Category::Secret {
        return false;
    }
    if a.location.rel_path != b.location.rel_path {
        return false;
    }
    match (
        a.location.line_start,
        a.location.line_end,
        b.location.line_start,
        b.location.line_end,
    ) {
        (Some(as_), Some(ae), Some(bs), Some(be)) => as_ <= be && bs <= ae,
        _ => false,
    }
}

fn merge_into(target: &mut Finding, other: Finding) {
    for src in other.detected_by {
        if !target.detected_by.contains(&src) {
            target.detected_by.push(src);
        }
    }

    // Choose primary fingerprint by most specific canonical_kind (`generic` ranks lowest)
    let target_spec = canonical_specificity(&target.canonical_kind);
    let other_spec = canonical_specificity(&other.canonical_kind);

    if other_spec > target_spec {
        let old_fp = std::mem::replace(&mut target.fingerprint, other.fingerprint);
        if !old_fp.is_empty() && old_fp != target.fingerprint && !target.alias_fingerprints.contains(&old_fp) {
            target.alias_fingerprints.push(old_fp);
        }
        target.canonical_kind = other.canonical_kind;
    } else if !other.fingerprint.is_empty()
        && other.fingerprint != target.fingerprint
        && !target.alias_fingerprints.contains(&other.fingerprint)
    {
        target.alias_fingerprints.push(other.fingerprint);
    }

    for alias in other.alias_fingerprints {
        if alias != target.fingerprint && !target.alias_fingerprints.contains(&alias) {
            target.alias_fingerprints.push(alias);
        }
    }

    if other.severity > target.severity {
        target.severity = other.severity;
        target.severity_reason = other.severity_reason;
    }
    if other.confidence > target.confidence {
        target.confidence = other.confidence;
    }

    // Prefer curated SecureHint rule_id over generic gitleaks mapping
    let target_is_generic_secret = target.rule_id.starts_with("sh.secret.");
    let other_is_curated = other.rule_id.starts_with("sh.") && !other.rule_id.starts_with("sh.secret.");
    if target_is_generic_secret && other_is_curated {
        target.rule_id = other.rule_id;
        target.guidance_key = other.guidance_key;
    }
}

fn canonical_specificity(kind: &str) -> u8 {
    if kind.ends_with(":generic") {
        1
    } else if kind.starts_with("secret:") || kind.starts_with("vuln:") {
        3
    } else {
        2
    }
}
