use crate::models::{Finding, GuidanceEntry};
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Default)]
pub struct GuidanceLibrary {
    entries: HashMap<String, GuidanceEntry>,
}

impl GuidanceLibrary {
    pub fn load(guidance_dir: &Path, lang: &str) -> Self {
        let lang_code = if lang.eq_ignore_ascii_case("vi") {
            "vi"
        } else {
            "en"
        };
        let path = guidance_dir.join(lang_code).join("rules.json");
        let entries = std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<HashMap<String, GuidanceEntry>>(&raw).ok())
            .unwrap_or_default();
        Self { entries }
    }

    pub fn lookup(&self, key: &str) -> Option<&GuidanceEntry> {
        self.entries.get(key).or_else(|| {
            if key.starts_with("sh.secret.") {
                self.entries.get("sh.secret.generic")
            } else {
                None
            }
        })
    }

    pub fn hydrate(&self, findings: &mut [Finding]) {
        for f in findings.iter_mut() {
            f.guidance = self.lookup(&f.guidance_key).cloned();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn en_and_vi_guidance_have_matching_keys() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("guidance");
        let en = GuidanceLibrary::load(&root, "en");
        let vi = GuidanceLibrary::load(&root, "vi");

        assert!(!en.entries.is_empty(), "EN guidance should not be empty");
        assert_eq!(en.entries.len(), vi.entries.len(), "EN and VI must have identical rule coverage");
        for k in en.entries.keys() {
            assert!(vi.entries.contains_key(k), "Missing VI guidance for {k}");
        }
    }
}
