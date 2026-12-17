//! Report view model: groups dependency findings per package and orders all items by severity.
//!
//! The stored/JSON model stays one finding per vulnerability (needed for fingerprints and
//! per-vuln user state). For human-readable reports, ten vite advisories should read as one
//! actionable item: "upgrade vite 5.4.21 -> 6.4.6 (major), dev-only, pulled in by ...".

use crate::models::{Finding, Severity};
use crate::scanners::osv::parse_version_lenient;
use std::collections::HashMap;

/// One vulnerable package version in one lockfile, with all its advisories.
#[derive(Debug)]
pub struct DependencyGroup<'a> {
    pub package: &'a str,
    pub version: &'a str,
    pub lockfile: &'a str,
    /// Advisories for this package version, most severe first.
    pub findings: Vec<&'a Finding>,
    pub max_severity: Severity,
    pub is_dev: Option<bool>,
    pub is_direct: Option<bool>,
    pub introduced_by: &'a [Vec<String>],
    /// Lowest version that fixes every advisory that has a fix (= highest per-advisory fix).
    pub recommended_fix: Option<String>,
    /// Advisories with no known fix version.
    pub unfixed_count: usize,
    /// Some(true) when `recommended_fix` leaves the installed semver-compatible line
    /// (major bump, or minor bump on 0.x); None when unknown.
    pub breaking_upgrade: Option<bool>,
}

#[derive(Debug)]
pub enum ReportItem<'a> {
    Finding(&'a Finding),
    Dependency(DependencyGroup<'a>),
}

impl ReportItem<'_> {
    pub fn severity(&self) -> Severity {
        match self {
            ReportItem::Finding(f) => f.severity,
            ReportItem::Dependency(g) => g.max_severity,
        }
    }
}

/// Builds report items: non-dependency findings as-is, dependency findings grouped by
/// `(lockfile, package, installed_version)`. Sorted by severity (desc), keeping input order
/// for ties.
pub fn build_report_items(findings: &[Finding]) -> Vec<ReportItem<'_>> {
    let mut items: Vec<ReportItem> = Vec::new();
    let mut group_index: HashMap<(&str, &str, &str), usize> = HashMap::new();

    for f in findings {
        let Some(dep) = f.dependency_meta.as_ref() else {
            items.push(ReportItem::Finding(f));
            continue;
        };
        let key = (
            dep.lockfile_path.as_str(),
            dep.package_name.as_str(),
            dep.installed_version.as_str(),
        );
        if let Some(&idx) = group_index.get(&key) {
            if let ReportItem::Dependency(g) = &mut items[idx] {
                g.findings.push(f);
            }
        } else {
            group_index.insert(key, items.len());
            items.push(ReportItem::Dependency(DependencyGroup {
                package: &dep.package_name,
                version: &dep.installed_version,
                lockfile: &dep.lockfile_path,
                findings: vec![f],
                max_severity: f.severity,
                is_dev: dep.is_dev,
                is_direct: dep.is_direct,
                introduced_by: &dep.introduced_by,
                recommended_fix: None,
                unfixed_count: 0,
                breaking_upgrade: None,
            }));
        }
    }

    for item in &mut items {
        if let ReportItem::Dependency(g) = item {
            finalize_group(g);
        }
    }

    // Stable sort keeps original order for equal severities.
    items.sort_by(|a, b| b.severity().cmp(&a.severity()));
    items
}

fn finalize_group(g: &mut DependencyGroup) {
    g.findings.sort_by(|a, b| b.severity.cmp(&a.severity));
    g.max_severity = g.findings.iter().map(|f| f.severity).max().unwrap_or(Severity::Info);

    let mut best: Option<(semver::Version, String)> = None;
    let mut unparsable_fix: Option<String> = None;
    for f in &g.findings {
        match f.dependency_meta.as_ref().and_then(|d| d.fixed_version.as_deref()) {
            None => g.unfixed_count += 1,
            Some(raw) => match parse_version_lenient(raw) {
                Some(v) => {
                    if best.as_ref().is_none_or(|(b, _)| &v > b) {
                        best = Some((v, raw.to_string()));
                    }
                }
                None => unparsable_fix = Some(raw.to_string()),
            },
        }
    }

    g.recommended_fix = best.as_ref().map(|(_, raw)| raw.clone()).or(unparsable_fix);
    g.breaking_upgrade = match (best.as_ref(), parse_version_lenient(g.version)) {
        (Some((fix, _)), Some(installed)) => Some(if installed.major == 0 {
            fix.major != 0 || fix.minor != installed.minor
        } else {
            fix.major != installed.major
        }),
        _ => None,
    };
}

/// How to force a transitive dependency version for the given lockfile.
pub fn override_hint(lockfile: &str) -> &'static str {
    let name = lockfile.rsplit(['/', '\\']).next().unwrap_or(lockfile);
    match name {
        "pnpm-lock.yaml" => "pnpm.overrides",
        "yarn.lock" => "resolutions",
        _ => "overrides",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::*;

    fn dep_finding(pkg: &str, ver: &str, vuln: &str, sev: Severity, fixed: Option<&str>) -> Finding {
        Finding {
            id: vuln.into(),
            fingerprint: vuln.into(),
            alias_fingerprints: vec![],
            canonical_kind: format!("vuln:{vuln}"),
            rule_id: "sh.dependency.vulnerable".into(),
            category: Category::Dependency,
            detected_by: vec![Source::Osv],
            severity: sev,
            confidence: Confidence::Confirmed,
            severity_reason: "CVSS".into(),
            location: Location {
                rel_path: "pnpm-lock.yaml".into(),
                line_start: None,
                line_end: None,
                redacted_snippet: None,
            },
            git_context: GitContext::Tracked,
            dependency_meta: Some(DependencyMeta {
                lockfile_path: "pnpm-lock.yaml".into(),
                package_name: pkg.into(),
                installed_version: ver.into(),
                fixed_version: fixed.map(String::from),
                vuln_id: vuln.into(),
                aliases: vec![],
                cvss_vector: None,
                is_direct: Some(false),
                is_dev: Some(true),
                introduced_by: vec![],
            }),
            diff_status: DiffStatus::New,
            user_state: UserFindingState::Open,
            guidance_key: "sh.dependency.vulnerable".into(),
            guidance: None,
        }
    }

    fn secret_finding(sev: Severity) -> Finding {
        let mut f = dep_finding("x", "1.0.0", "S1", sev, None);
        f.dependency_meta = None;
        f.category = Category::Secret;
        f.rule_id = "sh.secret.generic".into();
        f
    }

    #[test]
    fn groups_by_package_version_and_picks_highest_fix() {
        let fs = vec![
            dep_finding("vite", "5.4.21", "A", Severity::Medium, Some("6.4.2")),
            dep_finding("vite", "5.4.21", "B", Severity::High, Some("6.4.6")),
            dep_finding("vite", "5.4.21", "C", Severity::Low, Some("6.4.4")),
            dep_finding("semver", "7.8.5", "D", Severity::Medium, Some("7.8.6")),
        ];
        let items = build_report_items(&fs);
        assert_eq!(items.len(), 2);
        let ReportItem::Dependency(vite) = &items[0] else { panic!("expected group") };
        assert_eq!(vite.package, "vite");
        assert_eq!(vite.findings.len(), 3);
        assert_eq!(vite.max_severity, Severity::High);
        assert_eq!(vite.findings[0].id, "B");
        assert_eq!(vite.recommended_fix.as_deref(), Some("6.4.6"));
        assert_eq!(vite.breaking_upgrade, Some(true));
        let ReportItem::Dependency(semver) = &items[1] else { panic!("expected group") };
        assert_eq!(semver.breaking_upgrade, Some(false));
    }

    #[test]
    fn zero_major_minor_bump_is_breaking_and_unfixed_counted() {
        let fs = vec![
            dep_finding("unzipper", "0.10.14", "A", Severity::High, Some("0.12.5")),
            dep_finding("unzipper", "0.10.14", "B", Severity::Low, None),
        ];
        let items = build_report_items(&fs);
        let ReportItem::Dependency(g) = &items[0] else { panic!() };
        assert_eq!(g.breaking_upgrade, Some(true));
        assert_eq!(g.unfixed_count, 1);
        let fs = vec![dep_finding("esbuild", "0.21.5", "A", Severity::Low, Some("0.21.9"))];
        let items = build_report_items(&fs);
        let ReportItem::Dependency(g) = &items[0] else { panic!() };
        assert_eq!(g.breaking_upgrade, Some(false));
    }

    #[test]
    fn different_versions_are_separate_groups_and_items_sorted_by_severity() {
        let fs = vec![
            dep_finding("postcss", "8.4.31", "A", Severity::Medium, Some("8.5.10")),
            secret_finding(Severity::Critical),
            dep_finding("postcss", "8.5.0", "B", Severity::Low, Some("8.5.10")),
            secret_finding(Severity::Info),
        ];
        let items = build_report_items(&fs);
        let sevs: Vec<Severity> = items.iter().map(|i| i.severity()).collect();
        assert_eq!(sevs, vec![Severity::Critical, Severity::Medium, Severity::Low, Severity::Info]);
        assert_eq!(items.len(), 4);
    }

    #[test]
    fn no_fix_at_all_gives_unknown_upgrade() {
        let fs = vec![dep_finding("zod", "3.25.76", "A", Severity::High, None)];
        let items = build_report_items(&fs);
        let ReportItem::Dependency(g) = &items[0] else { panic!() };
        assert_eq!(g.recommended_fix, None);
        assert_eq!(g.breaking_upgrade, None);
        assert_eq!(g.unfixed_count, 1);
    }

    #[test]
    fn override_hint_by_lockfile() {
        assert_eq!(override_hint("apps/x/pnpm-lock.yaml"), "pnpm.overrides");
        assert_eq!(override_hint("yarn.lock"), "resolutions");
        assert_eq!(override_hint("package-lock.json"), "overrides");
    }
}
