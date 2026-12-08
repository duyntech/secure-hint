use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Component, Path};
use thiserror::Error;

pub const MAX_UI_READ_LINES: usize = 200;
pub const MAX_SNIPPET_LINES: usize = 5;

#[derive(Debug, Error)]
pub enum SourceReadError {
    #[error("path must be relative to project root")]
    AbsolutePathRejected,
    #[error("path traversal component ('..') is not allowed")]
    TraversalRejected,
    #[error("resolved path escapes project root")]
    EscapesRoot,
    #[error("invalid line range: {start}..={end}")]
    InvalidLineRange { start: usize, end: usize },
    #[error("requested line count ({count}) exceeds maximum ({max})")]
    TooManyLines { count: usize, max: usize },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Safely read 1-based inclusive line range `[line_start..=line_end]` from a file inside `canonical_root`.
pub fn read_lines_safe(
    canonical_root: &Path,
    rel_path: &str,
    line_start: usize,
    line_end: usize,
    max_lines: usize,
) -> Result<Vec<String>, SourceReadError> {
    if line_start == 0 || line_end < line_start {
        return Err(SourceReadError::InvalidLineRange {
            start: line_start,
            end: line_end,
        });
    }
    let count = line_end - line_start + 1;
    if count > max_lines {
        return Err(SourceReadError::TooManyLines {
            count,
            max: max_lines,
        });
    }

    let rel = Path::new(rel_path);
    if rel.is_absolute() {
        return Err(SourceReadError::AbsolutePathRejected);
    }
    for comp in rel.components() {
        if matches!(comp, Component::ParentDir | Component::RootDir | Component::Prefix(_)) {
            return Err(SourceReadError::TraversalRejected);
        }
    }

    let joined = canonical_root.join(rel);
    let canonical_target = dunce::canonicalize(&joined)?;
    if !canonical_target.starts_with(canonical_root) {
        return Err(SourceReadError::EscapesRoot);
    }

    let file = File::open(&canonical_target)?;
    let reader = BufReader::new(file);
    let mut lines = Vec::with_capacity(count);
    for (idx, line_res) in reader.lines().enumerate() {
        let line_no = idx + 1;
        if line_no > line_end {
            break;
        }
        let line = line_res?;
        if line_no >= line_start {
            lines.push(line);
        }
    }
    Ok(lines)
}

/// Read up to 5 lines for unified finding snippet (clamps line_end to line_start + 4).
pub fn read_snippet_lines(
    canonical_root: &Path,
    rel_path: &str,
    line_start: usize,
    line_end: usize,
) -> Option<Vec<String>> {
    let clamped_end = std::cmp::min(line_end.max(line_start), line_start + MAX_SNIPPET_LINES - 1);
    read_lines_safe(canonical_root, rel_path, line_start, clamped_end, MAX_SNIPPET_LINES).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_and_absolute_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(tmp.path()).unwrap();
        std::fs::write(root.join("ok.txt"), "line1\nline2\n").unwrap();

        assert!(matches!(
            read_lines_safe(&root, "../secret.txt", 1, 1, 10),
            Err(SourceReadError::TraversalRejected)
        ));
        assert!(matches!(
            read_lines_safe(&root, "C:\\Windows\\win.ini", 1, 1, 10),
            Err(SourceReadError::AbsolutePathRejected) | Err(SourceReadError::TraversalRejected)
        ));
        let ok = read_lines_safe(&root, "ok.txt", 1, 2, 10).unwrap();
        assert_eq!(ok, vec!["line1", "line2"]);
    }
}
