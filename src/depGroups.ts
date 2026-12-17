// Groups dependency findings per package version for the findings list.
// Mirrors crates/securehint-core/src/report_items.rs so the UI and exported reports agree:
// one item per (lockfile, package, installed version), all items ordered by severity.

import type { Finding, Severity } from "./types";

export interface DependencyGroup {
  key: string; // "dep:<lockfile>|<package>|<version>"
  packageName: string;
  version: string;
  lockfile: string;
  /** Advisories in this group, most severe first. */
  findings: Finding[];
  maxSeverity: Severity;
  isDev: boolean | null;
  isDirect: boolean | null;
  introducedBy: string[][];
  /** Lowest version that fixes every advisory that has a fix (= highest per-advisory fix). */
  recommendedFix: string | null;
  unfixedCount: number;
  /** true: fix leaves the installed semver-compatible line (major, or minor on 0.x). */
  breakingUpgrade: boolean | null;
}

export type ListItem =
  | { kind: "finding"; finding: Finding }
  | { kind: "dependency"; group: DependencyGroup };

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export const groupKeyOf = (f: Finding): string | null => {
  const d = f.dependency_meta;
  return d ? `dep:${d.lockfile_path}|${d.package_name}|${d.installed_version}` : null;
};

export const itemSeverity = (item: ListItem): Severity =>
  item.kind === "finding" ? item.finding.severity : item.group.maxSeverity;

/** Parses "1.2.3", "v1.2", "1.3.0-rc.1" into numeric [major, minor, patch] + prerelease. */
const parseVersion = (raw: string): { nums: [number, number, number]; pre: string } | null => {
  const m = /^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$/.exec(raw.trim());
  if (!m) return null;
  return { nums: [Number(m[1]), Number(m[2] ?? 0), Number(m[3] ?? 0)], pre: m[4] ?? "" };
};

const compareVersions = (a: string, b: string): number => {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  if (!pa || !pb) return a.localeCompare(b);
  for (let i = 0; i < 3; i++) {
    if (pa.nums[i] !== pb.nums[i]) return pa.nums[i] - pb.nums[i];
  }
  // A release is newer than its prereleases (1.0.0 > 1.0.0-rc.1)
  if (pa.pre === pb.pre) return 0;
  if (!pa.pre) return 1;
  if (!pb.pre) return -1;
  return pa.pre.localeCompare(pb.pre, undefined, { numeric: true });
};

/** "5.x" for 5.4.21, "0.10.x" for 0.10.14 (the semver-compatible line). */
export const majorLine = (version: string): string => {
  const p = parseVersion(version);
  if (!p) return version;
  return p.nums[0] === 0 ? `0.${p.nums[1]}.x` : `${p.nums[0]}.x`;
};

const finalize = (g: DependencyGroup): DependencyGroup => {
  g.findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
  g.maxSeverity = g.findings[0]?.severity ?? "info";

  let best: string | null = null;
  g.unfixedCount = 0;
  for (const f of g.findings) {
    const fix = f.dependency_meta?.fixed_version;
    if (!fix) {
      g.unfixedCount += 1;
    } else if (best === null || compareVersions(fix, best) > 0) {
      best = fix;
    }
  }
  g.recommendedFix = best;

  const installed = parseVersion(g.version);
  const fix = best ? parseVersion(best) : null;
  g.breakingUpgrade =
    installed && fix
      ? installed.nums[0] === 0
        ? fix.nums[0] !== 0 || fix.nums[1] !== installed.nums[1]
        : fix.nums[0] !== installed.nums[0]
      : null;
  return g;
};

/**
 * Builds list items from (already filtered) findings: non-dependency findings as-is,
 * dependency findings grouped per package version. Sorted by severity (stable).
 */
export const buildListItems = (findings: Finding[]): ListItem[] => {
  const items: ListItem[] = [];
  const groups = new Map<string, DependencyGroup>();

  for (const f of findings) {
    const key = groupKeyOf(f);
    const d = f.dependency_meta;
    if (!key || !d) {
      items.push({ kind: "finding", finding: f });
      continue;
    }
    const existing = groups.get(key);
    if (existing) {
      existing.findings.push(f);
      continue;
    }
    const group: DependencyGroup = {
      key,
      packageName: d.package_name,
      version: d.installed_version,
      lockfile: d.lockfile_path,
      findings: [f],
      maxSeverity: f.severity,
      isDev: d.is_dev,
      isDirect: d.is_direct,
      introducedBy: d.introduced_by,
      recommendedFix: null,
      unfixedCount: 0,
      breakingUpgrade: null,
    };
    groups.set(key, group);
    items.push({ kind: "dependency", group });
  }

  for (const item of items) {
    if (item.kind === "dependency") finalize(item.group);
  }

  return items
    .map((item, idx) => ({ item, idx }))
    .sort(
      (a, b) =>
        SEVERITY_RANK[itemSeverity(b.item)] - SEVERITY_RANK[itemSeverity(a.item)] || a.idx - b.idx
    )
    .map(({ item }) => item);
};

/** "GHSA-xxxx (CVE-yyyy)" label for an advisory finding. */
export const advisoryLabel = (f: Finding): string => {
  const d = f.dependency_meta;
  if (!d) return f.rule_id;
  const cve = d.aliases.find((a) => a.startsWith("CVE-"));
  return cve ? `${d.vuln_id} (${cve})` : d.vuln_id;
};
