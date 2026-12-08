use crate::models::GitContext;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub struct GitRepoContext {
    repo_root: Option<PathBuf>,
    project_rel_prefix: String,
    tracked_paths: HashSet<String>,
    gitignore: Option<Gitignore>,
    pub note: Option<String>,
}

impl GitRepoContext {
    /// Discover `.git` (directory or worktree `gitdir:` file) by walking up from `canonical_root`,
    /// then read `.git/index` and `.gitignore` / `.git/info/exclude` in pure Rust without calling `git`.
    pub fn discover(canonical_root: &Path) -> Self {
        let Some((repo_root, git_dir)) = find_git_repo(canonical_root) else {
            return Self::not_git(None);
        };

        let project_rel_prefix = canonical_root
            .strip_prefix(&repo_root)
            .ok()
            .map(|p| normalize_slashes(&p.to_string_lossy()))
            .unwrap_or_default();

        // Read .git/index via gix-index (pure Rust, zero hooks/config)
        let index_path = git_dir.join("index");
        let mut tracked_paths = HashSet::new();
        if index_path.is_file() {
            match gix_index::File::at(&index_path, gix_index::hash::Kind::Sha1, false, Default::default()) {
                Ok(index) => {
                    for entry in index.entries() {
                        let path_bytes = entry.path(&index);
                        let p = String::from_utf8_lossy(path_bytes.as_ref());
                        tracked_paths.insert(normalize_slashes(&p));
                    }
                }
                Err(e) => {
                    return Self::not_git(Some(format!("failed to read .git/index: {e}")));
                }
            }
        }

        // Build gitignore matcher from .gitignore files + .git/info/exclude (no global excludes)
        let mut builder = GitignoreBuilder::new(&repo_root);
        let info_exclude = git_dir.join("info").join("exclude");
        if info_exclude.is_file() {
            let _ = builder.add(&info_exclude);
        }

        // Add .gitignore files from repo_root down to canonical_root and inside canonical_root
        let mut cur = repo_root.clone();
        let gi = cur.join(".gitignore");
        if gi.is_file() {
            let _ = builder.add(&gi);
        }
        if !project_rel_prefix.is_empty() {
            for part in project_rel_prefix.split('/') {
                cur.push(part);
                let gi = cur.join(".gitignore");
                if gi.is_file() {
                    let _ = builder.add(&gi);
                }
            }
        }
        // Also pick up nested .gitignore files inside canonical_root (skipping node_modules/.git)
        let walker = ignore::WalkBuilder::new(canonical_root)
            .hidden(false)
            .git_ignore(false)
            .git_exclude(false)
            .git_global(false)
            .ignore(false)
            .parents(false)
            .follow_links(false)
            .build();
        for entry in walker.flatten() {
            let p = entry.path();
            if p.file_name().and_then(|n| n.to_str()) == Some(".gitignore") {
                if !p.components().any(|c| {
                    matches!(c.as_os_str().to_str(), Some("node_modules" | ".git" | "dist" | ".next"))
                }) {
                    let _ = builder.add(p);
                }
            }
        }

        let gitignore = builder.build().ok();

        Self {
            repo_root: Some(repo_root),
            project_rel_prefix,
            tracked_paths,
            gitignore,
            note: None,
        }
    }

    fn not_git(note: Option<String>) -> Self {
        Self {
            repo_root: None,
            project_rel_prefix: String::new(),
            tracked_paths: HashSet::new(),
            gitignore: None,
            note,
        }
    }

    pub fn classify(&self, rel_path_from_project: &str) -> GitContext {
        let Some(ref repo_root) = self.repo_root else {
            return GitContext::NotGit;
        };

        let norm_rel = normalize_slashes(rel_path_from_project);
        let repo_rel = if self.project_rel_prefix.is_empty() {
            norm_rel
        } else {
            format!("{}/{}", self.project_rel_prefix, norm_rel)
        };

        if self.tracked_paths.contains(&repo_rel) {
            return GitContext::Tracked;
        }

        if let Some(ref gi) = self.gitignore {
            let full_path = repo_root.join(&repo_rel);
            if gi.matched_path_or_any_parents(&full_path, false).is_ignore() {
                return GitContext::Ignored;
            }
        }

        GitContext::Untracked
    }
}

pub fn is_template_env_file(rel_path: &str) -> bool {
    let file_name = Path::new(rel_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    matches!(
        file_name.as_str(),
        ".env.example" | ".env.sample" | ".env.template" | "env.example" | "env.sample"
    )
}

fn find_git_repo(start: &Path) -> Option<(PathBuf, PathBuf)> {
    let mut cur = Some(start);
    while let Some(dir) = cur {
        let dot_git = dir.join(".git");
        if dot_git.is_dir() {
            return Some((dir.to_path_buf(), dot_git));
        }
        if dot_git.is_file() {
            if let Ok(content) = std::fs::read_to_string(&dot_git) {
                if let Some(rest) = content.trim().strip_prefix("gitdir:") {
                    let target = rest.trim();
                    let resolved = if Path::new(target).is_absolute() {
                        PathBuf::from(target)
                    } else {
                        dir.join(target)
                    };
                    if let Ok(canon) = dunce::canonicalize(&resolved) {
                        if canon.is_dir() {
                            return Some((dir.to_path_buf(), canon));
                        }
                    }
                }
            }
            return None;
        }
        cur = dir.parent();
    }
    None
}

fn normalize_slashes(s: &str) -> String {
    s.replace('\\', "/").trim_start_matches("./").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_not_git_and_template_files() {
        let tmp = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(tmp.path()).unwrap();
        let ctx = GitRepoContext::discover(&root);
        assert_eq!(ctx.classify(".env.local"), GitContext::NotGit);
        assert!(is_template_env_file(".env.example"));
        assert!(is_template_env_file("config/.env.sample"));
        assert!(!is_template_env_file(".env.local"));
    }

    #[test]
    fn classifies_ignored_and_untracked_in_git_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir(root.join(".git")).unwrap();
        std::fs::write(root.join(".gitignore"), ".env.local\n").unwrap();
        let ctx = GitRepoContext::discover(&root);
        assert_eq!(ctx.classify(".env.local"), GitContext::Ignored);
        assert_eq!(ctx.classify(".env"), GitContext::Untracked);
    }
}
