//! pnpm-lock.yaml dependency graph (lockfile v9, with fallback for v5/v6).
//!
//! Why a real graph: pnpm lockfile v9 no longer stores `dev: true` per package. Whether a
//! package is dev-only can only be derived from the workspace `importers` (each workspace's
//! `dependencies` / `devDependencies`) plus the package graph in `snapshots`.
//!
//! Rules:
//! - Nodes are keyed by `name@version` (peer suffixes like `(react@19.0.0)` are stripped),
//!   so two versions of the same package (e.g. postcss 8.4.31 via next vs 8.5.x via vite)
//!   are classified independently.
//! - Prod roots = `dependencies` + `optionalDependencies` of **every** importer; dev roots =
//!   `devDependencies` of every importer. Treating every workspace's prod deps as prod is
//!   deliberately conservative: we never downgrade something that might ship.
//! - `is_dev = true` only if the package is reachable from a dev root and NOT from any
//!   prod root. Unknown package → `None` (never guessed).
//! - Workspace links (`link:` / `file:`) are not followed: the linked workspace is itself an
//!   importer whose deps are already roots.

use super::PackageLockInfo;
use serde_yaml::Value;
use std::collections::{HashMap, HashSet, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DepKind {
    Prod,
    Dev,
}

#[derive(Debug, Default)]
pub struct PnpmGraph {
    /// package node -> child package nodes
    children: HashMap<String, HashSet<String>>,
    /// child package node -> parent package nodes
    parents: HashMap<String, HashSet<String>>,
    /// direct package node -> importers (workspace path + kind) that depend on it directly
    direct_importers: HashMap<String, Vec<(String, DepKind)>>,
    prod_reachable: HashSet<String>,
    dev_reachable: HashSet<String>,
    /// package name -> node ids (`name@version`)
    by_name: HashMap<String, HashSet<String>>,
}

impl PnpmGraph {
    pub fn parse(raw: &str) -> Option<Self> {
        let root: Value = serde_yaml::from_str(raw).ok()?;
        let mut g = PnpmGraph::default();

        // 1. Importers (workspaces). Old single-project lockfiles keep deps at top level.
        let mut importers: Vec<(String, &Value)> = Vec::new();
        if let Some(map) = root.get("importers").and_then(|v| v.as_mapping()) {
            for (k, v) in map {
                if let Some(path) = k.as_str() {
                    importers.push((path.to_string(), v));
                }
            }
        } else {
            importers.push((".".to_string(), &root));
        }

        let mut prod_roots = Vec::new();
        let mut dev_roots = Vec::new();
        for (path, imp) in &importers {
            for (section, kind) in [
                ("dependencies", DepKind::Prod),
                ("optionalDependencies", DepKind::Prod),
                ("devDependencies", DepKind::Dev),
            ] {
                let Some(deps) = imp.get(section).and_then(|v| v.as_mapping()) else {
                    continue;
                };
                for (name, spec) in deps {
                    let Some(name) = name.as_str() else { continue };
                    // v6/v9: { specifier, version }; v5: plain version string
                    let version_ref = spec
                        .get("version")
                        .and_then(|v| v.as_str())
                        .or_else(|| spec.as_str());
                    let Some(node) = version_ref.and_then(|v| parse_dep_ref(name, v)) else {
                        continue;
                    };
                    g.register(&node);
                    g.direct_importers
                        .entry(node.clone())
                        .or_default()
                        .push((path.clone(), kind));
                    match kind {
                        DepKind::Prod => prod_roots.push(node),
                        DepKind::Dev => dev_roots.push(node),
                    }
                }
            }
        }

        // 2. Package graph: v9 keeps edges in `snapshots`; v5/v6 keep them in `packages`.
        for section in ["snapshots", "packages"] {
            let Some(pkgs) = root.get(section).and_then(|v| v.as_mapping()) else {
                continue;
            };
            for (key, entry) in pkgs {
                let Some((name, version)) = key.as_str().and_then(parse_pkg_key) else {
                    continue;
                };
                let parent = format!("{name}@{version}");
                g.register(&parent);
                for dep_section in ["dependencies", "optionalDependencies"] {
                    let Some(deps) = entry.get(dep_section).and_then(|v| v.as_mapping()) else {
                        continue;
                    };
                    for (child_name, child_ref) in deps {
                        let (Some(child_name), Some(child_ref)) = (child_name.as_str(), child_ref.as_str()) else {
                            continue;
                        };
                        let Some(child) = parse_dep_ref(child_name, child_ref) else {
                            continue;
                        };
                        g.register(&child);
                        g.children.entry(parent.clone()).or_default().insert(child.clone());
                        g.parents.entry(child).or_default().insert(parent.clone());
                    }
                }
            }
        }

        g.prod_reachable = g.reachable_from(&prod_roots);
        g.dev_reachable = g.reachable_from(&dev_roots);
        Some(g)
    }

    fn register(&mut self, node: &str) {
        if let Some((name, _)) = split_node(node) {
            self.by_name
                .entry(name.to_string())
                .or_default()
                .insert(node.to_string());
        }
    }

    fn reachable_from(&self, roots: &[String]) -> HashSet<String> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<&str> = VecDeque::new();
        for r in roots {
            if seen.insert(r.clone()) {
                queue.push_back(r);
            }
        }
        while let Some(cur) = queue.pop_front() {
            if let Some(kids) = self.children.get(cur) {
                for k in kids {
                    if seen.insert(k.clone()) {
                        queue.push_back(k);
                    }
                }
            }
        }
        seen
    }

    /// Looks up a package by name and installed version (falls back to all versions of the
    /// name when the exact version is not in the graph).
    pub fn lookup(&self, package_name: &str, version: &str) -> PackageLockInfo {
        let Some(all) = self.by_name.get(package_name) else {
            return PackageLockInfo::default();
        };
        let exact = format!("{package_name}@{version}");
        let candidates: Vec<&String> = if all.contains(&exact) {
            all.iter().filter(|n| **n == exact).collect()
        } else {
            all.iter().collect()
        };

        let in_prod = candidates.iter().any(|n| self.prod_reachable.contains(*n));
        let in_dev = candidates.iter().any(|n| self.dev_reachable.contains(*n));
        let is_dev = if in_prod {
            Some(false)
        } else if in_dev {
            Some(true)
        } else {
            None
        };

        let is_direct = candidates.iter().any(|n| self.direct_importers.contains_key(*n));
        let introduced_by = if is_direct {
            vec![]
        } else {
            let mut chains = Vec::new();
            for c in &candidates {
                for chain in self.shortest_chains(c, 3) {
                    if chains.len() < 3 && !chains.contains(&chain) {
                        chains.push(chain);
                    }
                }
            }
            chains
        };

        PackageLockInfo {
            is_direct: Some(is_direct),
            is_dev,
            introduced_by,
        }
    }

    /// Shortest chains `[importer label, direct dep, ..., target]` (package names only),
    /// found by walking parents breadth-first from the target.
    fn shortest_chains<'a>(&'a self, target: &'a str, max: usize) -> Vec<Vec<String>> {
        let mut out = Vec::new();
        let mut queue: VecDeque<Vec<&str>> = VecDeque::new();
        let mut visited: HashSet<&str> = HashSet::new();
        queue.push_back(vec![target]);
        visited.insert(target);

        while let Some(path) = queue.pop_front() {
            if out.len() >= max || path.len() > 8 {
                break;
            }
            let cur = *path.last().unwrap();
            if path.len() > 1 {
                if let Some(importers) = self.direct_importers.get(cur) {
                    // Prefer a prod importer edge when labelling the chain.
                    let (imp, kind) = importers
                        .iter()
                        .find(|(_, k)| *k == DepKind::Prod)
                        .unwrap_or(&importers[0]);
                    let label = match (imp.as_str(), kind) {
                        (".", DepKind::Dev) => "(root) [dev]".to_string(),
                        (".", DepKind::Prod) => "(root)".to_string(),
                        (p, DepKind::Dev) => format!("{p} [dev]"),
                        (p, DepKind::Prod) => p.to_string(),
                    };
                    let mut chain = vec![label];
                    chain.extend(
                        path.iter()
                            .rev()
                            .map(|n| split_node(n).map(|(name, _)| name).unwrap_or(n).to_string()),
                    );
                    out.push(chain);
                    continue;
                }
            }
            if let Some(pars) = self.parents.get(cur) {
                let mut sorted: Vec<&String> = pars.iter().collect();
                sorted.sort();
                for p in sorted {
                    if visited.len() < 2000 && visited.insert(p.as_str()) {
                        let mut next = path.clone();
                        next.push(p.as_str());
                        queue.push_back(next);
                    }
                }
            }
        }
        out
    }
}

/// Splits `name@version` (handles scoped names like `@nestjs/cli@11.0.24`).
fn split_node(node: &str) -> Option<(&str, &str)> {
    let idx = node.get(1..)?.find('@')? + 1;
    Some((&node[..idx], &node[idx + 1..]))
}

/// Parses a package key from `snapshots` / `packages`:
/// v9 `name@1.2.3(peer@x)`, v6 `/name@1.2.3(peer@x)`, v5 `/name/1.2.3_peerhash`.
fn parse_pkg_key(key: &str) -> Option<(String, String)> {
    let k = key.trim_start_matches('/');
    let k = k.split('(').next().unwrap_or(k);
    if let Some((name, version)) = split_node(k) {
        if is_valid_pkg_name(name) && !version.is_empty() {
            return Some((name.to_string(), version.to_string()));
        }
    }
    // v5: /name/1.2.3 or /@scope/name/1.2.3, peers after '_'
    let (name, version) = k.rsplit_once('/')?;
    let version = version.split('_').next().unwrap_or(version);
    if !is_valid_pkg_name(name) || version.is_empty() {
        return None;
    }
    Some((name.to_string(), version.to_string()))
}

/// npm names: unscoped contain no '/', scoped (`@scope/name`) contain exactly one.
fn is_valid_pkg_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let slashes = name.matches('/').count();
    if name.starts_with('@') {
        slashes == 1 && !name.ends_with('/')
    } else {
        slashes == 0
    }
}

/// Resolves a dependency reference to a node id. Returns None for workspace/local links.
///   `1.2.3(peer@x)`                 -> name@1.2.3
///   `string-width@4.2.3` (alias)    -> string-width@4.2.3
///   `/name@1.2.3` (v6 alias style)  -> name@1.2.3
///   `link:../pkg`, `file:...`       -> None
fn parse_dep_ref(name: &str, reference: &str) -> Option<String> {
    let r = reference.split('(').next().unwrap_or(reference).trim();
    if r.is_empty() || r.starts_with("link:") || r.starts_with("file:") {
        return None;
    }
    if r.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        let version = r.split('_').next().unwrap_or(r); // v5 peer suffix
        return Some(format!("{name}@{version}"));
    }
    parse_pkg_key(r).map(|(n, v)| format!("{n}@{v}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const V9_MONOREPO: &str = r#"
lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      turbo:
        specifier: ^2.5.4
        version: 2.11.14
  apps/admin:
    dependencies:
      '@bnj/shared-types':
        specifier: workspace:*
        version: link:../../packages/shared-types
      next:
        specifier: ^15.3.0
        version: 15.5.29(react@19.3.1)
  apps/api:
    devDependencies:
      '@nestjs/cli':
        specifier: ^11.0.0
        version: 11.0.24(@types/node@22.20.8)
  apps/zalo-mini-app:
    devDependencies:
      vite:
        specifier: ^5.4.0
        version: 5.4.21(@types/node@22.20.8)(terser@5.51.4)
  packages/shared-types:
    dependencies:
      zod:
        specifier: ^3.24.0
        version: 3.25.76
packages:
  next@15.5.29:
    resolution: {integrity: sha512-x}
  vite@5.4.21:
    resolution: {integrity: sha512-y}
snapshots:
  next@15.5.29(react@19.3.1):
    dependencies:
      postcss: 8.4.31
      styled-jsx: 5.1.6(react@19.3.1)
  postcss@8.4.31:
    dependencies:
      nanoid: 3.3.11
  postcss@8.5.35:
    dependencies:
      nanoid: 3.3.11
  styled-jsx@5.1.6(react@19.3.1): {}
  nanoid@3.3.11: {}
  vite@5.4.21(@types/node@22.20.8)(terser@5.51.4):
    dependencies:
      esbuild: 0.21.5
      postcss: 8.5.35
    optionalDependencies:
      fsevents: 2.3.3
  esbuild@0.21.5: {}
  fsevents@2.3.3: {}
  '@nestjs/cli@11.0.24(@types/node@22.20.8)':
    dependencies:
      glob: 13.0.6
      string-width-cjs: string-width@4.2.3
  glob@13.0.6:
    dependencies:
      minimatch: 10.2.6
  minimatch@10.2.6: {}
  string-width@4.2.3: {}
  zod@3.25.76: {}
  turbo@2.11.14: {}
"#;

    fn graph() -> PnpmGraph {
        PnpmGraph::parse(V9_MONOREPO).expect("parse")
    }

    #[test]
    fn dev_only_workspace_dependency_is_dev() {
        let g = graph();
        let vite = g.lookup("vite", "5.4.21");
        assert_eq!(vite.is_dev, Some(true));
        assert_eq!(vite.is_direct, Some(true));
        let esbuild = g.lookup("esbuild", "0.21.5");
        assert_eq!(esbuild.is_dev, Some(true));
        assert_eq!(esbuild.is_direct, Some(false));
        assert_eq!(
            esbuild.introduced_by,
            vec![vec!["apps/zalo-mini-app [dev]".to_string(), "vite".into(), "esbuild".into()]]
        );
    }

    #[test]
    fn versions_are_classified_independently() {
        let g = graph();
        // 8.4.31 ships via next (prod); 8.5.35 only via vite (dev)
        assert_eq!(g.lookup("postcss", "8.4.31").is_dev, Some(false));
        assert_eq!(g.lookup("postcss", "8.5.35").is_dev, Some(true));
        assert_eq!(
            g.lookup("postcss", "8.4.31").introduced_by,
            vec![vec!["apps/admin".to_string(), "next".into(), "postcss".into()]]
        );
    }

    #[test]
    fn shared_package_reachable_from_prod_and_dev_is_prod() {
        let g = graph();
        // nanoid is under both postcss@8.4.31 (prod) and postcss@8.5.35 (dev)
        assert_eq!(g.lookup("nanoid", "3.3.11").is_dev, Some(false));
    }

    #[test]
    fn scoped_packages_and_aliases_are_parsed() {
        let g = graph();
        assert_eq!(g.lookup("@nestjs/cli", "11.0.24").is_dev, Some(true));
        let glob = g.lookup("glob", "13.0.6");
        assert_eq!(glob.is_dev, Some(true));
        assert_eq!(
            glob.introduced_by,
            vec![vec!["apps/api [dev]".to_string(), "@nestjs/cli".into(), "glob".into()]]
        );
        assert_eq!(g.lookup("string-width", "4.2.3").is_dev, Some(true));
    }

    #[test]
    fn workspace_library_deps_are_prod_and_links_are_not_nodes() {
        let g = graph();
        assert_eq!(g.lookup("zod", "3.25.76").is_dev, Some(false));
        assert_eq!(g.lookup("zod", "3.25.76").is_direct, Some(true));
        assert!(g.by_name.get("@bnj/shared-types").is_none());
    }

    #[test]
    fn root_dev_and_unknown_packages() {
        let g = graph();
        assert_eq!(g.lookup("turbo", "2.11.14").is_dev, Some(true));
        let unknown = g.lookup("left-pad", "1.0.0");
        assert_eq!(unknown.is_dev, None);
        assert_eq!(unknown.is_direct, None);
    }

    #[test]
    fn falls_back_to_name_when_version_missing() {
        let g = graph();
        assert_eq!(g.lookup("vite", "9.9.9").is_dev, Some(true));
    }

    #[test]
    fn parses_v6_single_project_lockfile() {
        let v6 = r#"
lockfileVersion: '6.0'
dependencies:
  express:
    specifier: ^4.18.0
    version: 4.18.2
devDependencies:
  jest:
    specifier: ^29.0.0
    version: 29.7.0
packages:
  /express@4.18.2:
    dependencies:
      qs: 6.11.0
    dev: false
  /jest@29.7.0:
    dependencies:
      '@jest/core': 29.7.0
    dev: true
  /qs@6.11.0:
    dev: false
  /@jest/core@29.7.0:
    dev: true
"#;
        let g = PnpmGraph::parse(v6).expect("parse v6");
        assert_eq!(g.lookup("qs", "6.11.0").is_dev, Some(false));
        assert_eq!(g.lookup("@jest/core", "29.7.0").is_dev, Some(true));
        assert_eq!(
            g.lookup("@jest/core", "29.7.0").introduced_by,
            vec![vec!["(root) [dev]".to_string(), "jest".into(), "@jest/core".into()]]
        );
    }

    #[test]
    fn key_and_ref_parsing() {
        assert_eq!(parse_pkg_key("/@scope/pkg/1.2.3_react@18.0.0"), Some(("@scope/pkg".into(), "1.2.3".into())));
        assert_eq!(parse_pkg_key("'@a/b@1.0.0(x@1)'".trim_matches('\'')), Some(("@a/b".into(), "1.0.0".into())));
        assert_eq!(parse_dep_ref("x", "link:../x"), None);
        assert_eq!(parse_dep_ref("x", "1.0.0(y@2)"), Some("x@1.0.0".into()));
        assert_eq!(parse_dep_ref("alias", "real-pkg@2.0.0"), Some("real-pkg@2.0.0".into()));
    }

    #[test]
    fn invalid_yaml_returns_none() {
        assert!(PnpmGraph::parse("importers: [unclosed").is_none());
    }
}
