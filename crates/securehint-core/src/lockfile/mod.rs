use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct PackageLockInfo {
    pub is_direct: Option<bool>,
    pub is_dev: Option<bool>,
    pub introduced_by: Vec<Vec<String>>,
}

#[derive(Debug, Default)]
pub struct LockfileGraph {
    direct_deps: HashSet<String>,
    direct_dev_deps: HashSet<String>,
    dev_flags: HashMap<String, bool>,
    /// reverse adjacency: child_pkg -> set of parent_pkgs that depend on it
    parents: HashMap<String, HashSet<String>>,
    parsed: bool,
}

impl LockfileGraph {
    pub fn from_lockfile(lockfile_path: &Path) -> Self {
        let name = lockfile_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_lowercase();

        let mut graph = Self::default();

        // Read sibling package.json for direct deps / devDeps
        if let Some(dir) = lockfile_path.parent() {
            let pkg_json = dir.join("package.json");
            if let Ok(raw) = std::fs::read_to_string(pkg_json) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if let Some(deps) = val.get("dependencies").and_then(|v| v.as_object()) {
                        for k in deps.keys() {
                            graph.direct_deps.insert(k.clone());
                        }
                    }
                    if let Some(dev) = val.get("devDependencies").and_then(|v| v.as_object()) {
                        for k in dev.keys() {
                            graph.direct_dev_deps.insert(k.clone());
                        }
                    }
                }
            }
        }

        if name == "package-lock.json" {
            if let Ok(raw) = std::fs::read_to_string(lockfile_path) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                    parse_npm_lock(&val, &mut graph);
                }
            }
        } else if name == "pnpm-lock.yaml" {
            if let Ok(raw) = std::fs::read_to_string(lockfile_path) {
                parse_pnpm_lock_light(&raw, &mut graph);
            }
        }

        graph
    }

    pub fn lookup(&self, package_name: &str) -> PackageLockInfo {
        let is_in_prod = self.direct_deps.contains(package_name);
        let is_in_dev = self.direct_dev_deps.contains(package_name);
        let is_direct = if !self.direct_deps.is_empty() || !self.direct_dev_deps.is_empty() {
            Some(is_in_prod || is_in_dev)
        } else {
            None
        };

        let is_dev = if let Some(&flag) = self.dev_flags.get(package_name) {
            Some(flag)
        } else if is_direct == Some(true) {
            Some(is_in_dev && !is_in_prod)
        } else {
            None
        };

        let introduced_by = if self.parsed && is_direct == Some(false) {
            self.find_shortest_chains(package_name, 3)
        } else {
            vec![]
        };

        PackageLockInfo {
            is_direct,
            is_dev,
            introduced_by,
        }
    }

    fn find_shortest_chains(&self, target: &str, max_chains: usize) -> Vec<Vec<String>> {
        let mut results = Vec::new();
        let mut queue: VecDeque<Vec<String>> = VecDeque::new();
        queue.push_back(vec![target.to_string()]);
        let mut visited: HashSet<String> = HashSet::new();
        visited.insert(target.to_string());

        while let Some(path) = queue.pop_front() {
            if results.len() >= max_chains || path.len() > 6 {
                break;
            }
            let cur = path.last().unwrap();
            if path.len() > 1 && (self.direct_deps.contains(cur) || self.direct_dev_deps.contains(cur)) {
                let mut chain = path.clone();
                chain.reverse();
                results.push(chain);
                continue;
            }
            if let Some(pars) = self.parents.get(cur) {
                for p in pars {
                    if !path.contains(p) && visited.len() < 500 {
                        visited.insert(p.clone());
                        let mut next = path.clone();
                        next.push(p.clone());
                        queue.push_back(next);
                    }
                }
            }
        }
        results
    }
}

fn parse_npm_lock(val: &serde_json::Value, graph: &mut LockfileGraph) {
    let Some(packages) = val.get("packages").and_then(|v| v.as_object()) else {
        return;
    };
    graph.parsed = true;

    // Root package entry ""
    if let Some(root) = packages.get("") {
        if let Some(deps) = root.get("dependencies").and_then(|v| v.as_object()) {
            for k in deps.keys() {
                graph.direct_deps.insert(k.clone());
            }
        }
        if let Some(dev) = root.get("devDependencies").and_then(|v| v.as_object()) {
            for k in dev.keys() {
                graph.direct_dev_deps.insert(k.clone());
            }
        }
    }

    for (key, entry) in packages {
        if key.is_empty() {
            continue;
        }
        let pkg_name = key
            .rsplit_once("node_modules/")
            .map(|(_, name)| name.to_string())
            .unwrap_or_else(|| key.clone());

        let is_dev = entry.get("dev").and_then(|v| v.as_bool()).unwrap_or(false);
        // If any occurrence is non-dev, treat as non-dev (production)
        graph
            .dev_flags
            .entry(pkg_name.clone())
            .and_modify(|existing| *existing = *existing && is_dev)
            .or_insert(is_dev);

        if let Some(deps) = entry.get("dependencies").and_then(|v| v.as_object()) {
            for child in deps.keys() {
                graph
                    .parents
                    .entry(child.clone())
                    .or_default()
                    .insert(pkg_name.clone());
            }
        }
    }
}

fn parse_pnpm_lock_light(raw: &str, graph: &mut LockfileGraph) {
    // Lightweight extraction of `dev: true` blocks in pnpm-lock.yaml
    let mut cur_pkg: Option<String> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if line.starts_with("  ") && !line.starts_with("    ") && trimmed.ends_with(':') {
            let key = trimmed.trim_end_matches(':').trim_matches('\'').trim_matches('"');
            let pkg = key
                .trim_start_matches('/')
                .split('@')
                .next()
                .unwrap_or(key)
                .to_string();
            if !pkg.is_empty() {
                cur_pkg = Some(pkg);
            }
        } else if trimmed == "dev: true" {
            if let Some(ref pkg) = cur_pkg {
                graph.dev_flags.entry(pkg.clone()).or_insert(true);
            }
        }
    }
}
