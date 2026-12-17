//! Heuristics that lower confidence/severity for secret findings that are very likely not
//! real credentials: values in test/fixture files and obvious placeholder values.
//!
//! These only ever *downgrade* (never hide) a finding, and they operate on the matched text
//! in memory before redaction — the matched value is never stored.

use crate::redactor::extract_column_span;

/// True for files that are test code or test data by common conventions.
pub fn is_test_path(rel_path: &str) -> bool {
    let p = rel_path.replace('\\', "/").to_lowercase();
    let segments: Vec<&str> = p.split('/').collect();
    let (dirs, file) = segments.split_at(segments.len().saturating_sub(1));
    let file = file.first().copied().unwrap_or("");

    const TEST_DIRS: &[&str] = &[
        "test", "tests", "__tests__", "__mocks__", "__fixtures__", "spec", "specs", "fixture",
        "fixtures", "e2e", "testdata", "test-data", "mocks", "cypress", "playwright",
    ];
    if dirs.iter().any(|d| TEST_DIRS.contains(d)) {
        return true;
    }
    file.contains(".test.")
        || file.contains(".spec.")
        || file.contains(".e2e.")
        || file.ends_with("_test.go")
        || file.ends_with("_test.py")
        || (file.starts_with("test_") && file.ends_with(".py"))
}

/// Text matched by Gitleaks: from the start column on the first line to the end column
/// (single-line match), or to the end of the snippet for multi-line matches (e.g.
/// `const KEY =\n  '...';`). Falls back to the whole snippet when no span is known.
pub fn gitleaks_match_text(lines: &[String], col_span: Option<(usize, usize)>, multi_line: bool) -> String {
    let Some(first) = lines.first() else {
        return String::new();
    };
    match col_span {
        Some((start, end)) if !multi_line => extract_column_span(first, start, end),
        Some((start, _)) => {
            let mut s = extract_column_span(first, start, usize::MAX);
            for l in &lines[1..] {
                s.push('\n');
                s.push_str(l);
            }
            s
        }
        None => lines.join("\n"),
    }
}

/// True when the matched text looks like a sample/placeholder rather than a real secret:
/// sequential characters (`0123456789abcdef`), long runs of a few repeated characters
/// (`aaaaaaaa`, `xxxx-xxxx`), values generated with `.repeat(n)`, or placeholder words.
pub fn looks_like_placeholder_secret(matched: &str) -> bool {
    let lower = matched.to_lowercase();

    const SEQUENCES: &[&str] = &[
        "0123456789abcdef",
        "abcdef0123456789",
        "123456789",
        "987654321",
        "abcdefghij",
        "qwertyuiop",
    ];
    if SEQUENCES.iter().any(|s| lower.contains(s)) {
        return true;
    }

    if lower.contains(".repeat(") {
        return true;
    }

    const WORDS: &[&str] = &[
        "example", "sample", "dummy", "placeholder", "changeme", "change_me", "change-me",
        "replace_me", "replace-me", "replaceme", "your_", "your-", "<your", "fake", "not-a-secret",
        "not_a_secret", "notasecret", "redacted", "dev-secret", "dev_secret",
    ];
    if WORDS.iter().any(|w| lower.contains(w)) {
        return true;
    }

    // Human-readable dev values like `dev-blind-index-secret` / `local_jwt_secret`: only
    // lowercase letters joined by '-'/'_' (no digits, no uppercase — unlike real random
    // tokens such as `sk_test_4eC39...`) and containing a dev/test marker word.
    const DEV_WORDS: &[&str] = &["dev", "local", "demo", "test", "testing", "sample", "example", "dummy", "fake"];
    let human_dev_value = matched
        .split(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | '`' | '=' | ':' | ',' | ';' | '(' | ')' | '?' | '|'))
        .filter(|t| t.len() >= 6)
        .any(|t| {
            t.chars().all(|c| c.is_ascii_lowercase() || c == '-' || c == '_')
                && t.split(['-', '_']).filter(|w| !w.is_empty()).count() >= 2
                && t.split(['-', '_']).any(|w| DEV_WORDS.contains(&w))
        });
    if human_dev_value {
        return true;
    }

    // Any token of >= 8 alphanumerics made of <= 2 distinct characters (aaaaaaaa, 00000000, xxxx).
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| t.len() >= 8)
        .any(|t| {
            let mut distinct: Vec<char> = t.chars().collect();
            distinct.sort_unstable();
            distinct.dedup();
            distinct.len() <= 2
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_paths() {
        assert!(is_test_path("apps/api/test/bootstrap-helpers.test.mjs"));
        assert!(is_test_path("apps/api/test/zalo-zns.test.mjs"));
        assert!(is_test_path("src/__tests__/auth.ts"));
        assert!(is_test_path("src/auth.spec.ts"));
        assert!(is_test_path("e2e/login.ts"));
        assert!(is_test_path("pkg/handler_test.go"));
        assert!(is_test_path("tests\\fixtures\\keys.json"));
        assert!(!is_test_path("apps/api/scripts/lib/bootstrap-helpers.mjs"));
        assert!(!is_test_path("src/testimonials/index.ts"));
        assert!(!is_test_path("src/latest.ts"));
        assert!(!is_test_path(".env.example"));
    }

    #[test]
    fn placeholder_values() {
        assert!(looks_like_placeholder_secret(
            "PII_ENCRYPTION_KEY_HEX=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ));
        assert!(looks_like_placeholder_secret("PII_ENCRYPTION_KEY_HEX: 'a'.repeat(4)"));
        assert!(looks_like_placeholder_secret("API_KEY=your_api_key_here"));
        assert!(looks_like_placeholder_secret("token = \"xxxxxxxxxxxxxxxx\""));
        assert!(looks_like_placeholder_secret("secret: 'dev-blind-index-secret'"));
        assert!(looks_like_placeholder_secret("refresh = 'fresh_abc987654321'"));
    }

    #[test]
    fn realistic_secrets_are_not_placeholders() {
        assert!(!looks_like_placeholder_secret(concat!("sk_", "live_", "51HqJt2KfR8vXy3mN0pQzL4aB")));
        assert!(!looks_like_placeholder_secret(
            concat!("gh", "p_", "9fK2LmQ7xR4tY8wZ1vB6nC3dE5aH0jS2uP7o")
        ));
        assert!(!looks_like_placeholder_secret(concat!("AK", "IA", "Q3EGUK5ZRFV7JHNB")));
        // Stripe test keys are real (test-mode) secrets — not placeholders.
        assert!(!looks_like_placeholder_secret(concat!("sk_", "test_", "4eC39HqLyjWDarjtT1zdp7dc")));
    }

    #[test]
    fn match_text_extraction() {
        let lines = vec![
            "export const DEV_KEY_HEX =".to_string(),
            "  '0123456789abcdef';".to_string(),
        ];
        let t = gitleaks_match_text(&lines, Some((14, 26)), true);
        assert!(t.starts_with("DEV_KEY_HEX"));
        assert!(t.contains("0123456789abcdef"));
        let single = vec!["const k = 'abcd1234';".to_string()];
        assert_eq!(gitleaks_match_text(&single, Some((11, 20)), false), "'abcd1234'");
        assert_eq!(gitleaks_match_text(&single, None, false), "const k = 'abcd1234';");
    }
}

#[cfg(test)]
mod human_value_tests {
    use super::*;

    #[test]
    fn human_readable_dev_values() {
        assert!(looks_like_placeholder_secret("process.env.PII_BLIND_INDEX_SECRET ?? 'dev-blind-index-secret'"));
        assert!(looks_like_placeholder_secret("JWT_SECRET=local_jwt_secret"));
        // Uppercase variable names alone must not trigger it
        assert!(!looks_like_placeholder_secret("DEV_TOKEN=Zx81kLmQp2Rt7VwYb4"));
        // Real-looking random value with a 'test' segment
        assert!(!looks_like_placeholder_secret(concat!("STRIPE_KEY=sk_", "test_", "4eC39HqLyjWDarjtT1zdp7dc")));
    }
}
