use crate::models::Finding;
use crate::redactor::redact_text_global;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::time::Duration;

const KEYRING_SERVICE: &str = "dev.securehint.desktop";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiPreviewPayload {
    pub finding_id: String,
    pub payload_text: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiAdviceResponse {
    pub provider: String,
    pub model: String,
    pub advice_markdown: String,
    pub disclaimer: String,
}

fn keyring_entry(provider: &str) -> Result<keyring::Entry> {
    let p = normalize_provider(provider)?;
    Ok(keyring::Entry::new(KEYRING_SERVICE, &format!("ai_key_{p}"))?)
}

fn normalize_provider(provider: &str) -> Result<&'static str> {
    match provider.trim().to_lowercase().as_str() {
        "openai" => Ok("openai"),
        "anthropic" => Ok("anthropic"),
        "gemini" => Ok("gemini"),
        other => bail!("unsupported AI provider: {other} (supported: openai, anthropic, gemini)"),
    }
}

/// Store user's BYOK API key securely in Windows Credential Manager / macOS Keychain.
/// Never written to SQLite, logs, or plaintext config files.
pub fn save_api_key(provider: &str, api_key: &str) -> Result<()> {
    let trimmed = api_key.trim();
    if trimmed.is_empty() {
        bail!("API key cannot be empty");
    }
    let entry = keyring_entry(provider)?;
    entry.set_password(trimmed)?;
    Ok(())
}

/// Check whether an API key exists in the OS credential store without exposing its value.
pub fn has_api_key(provider: &str) -> bool {
    keyring_entry(provider)
        .ok()
        .and_then(|e| e.get_password().ok())
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
}

/// Delete stored API key from the OS credential store.
pub fn delete_api_key(provider: &str) -> Result<()> {
    let entry = keyring_entry(provider)?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Build the minimal, double-redacted payload shown to the user for mandatory review before sending.
pub fn build_ai_preview(finding: &Finding, lang: &str) -> AiPreviewPayload {
    let vi = lang.eq_ignore_ascii_case("vi");
    let snippet = finding
        .location
        .redacted_snippet
        .as_deref()
        .map(redact_text_global)
        .unwrap_or_else(|| "(no snippet)".to_string());

    let mut payload = format!(
        "Rule ID: {}\nCategory: {:?}\nSeverity: {:?} ({:?})\nFile: {}\nLine: {}\nReason: {}\n",
        finding.rule_id,
        finding.category,
        finding.severity,
        finding.confidence,
        finding.location.rel_path,
        finding
            .location
            .line_start
            .map(|l| l.to_string())
            .unwrap_or_else(|| "N/A".into()),
        redact_text_global(&finding.severity_reason),
    );
    if let Some(ref dep) = finding.dependency_meta {
        payload.push_str(&format!(
            "Dependency: {}@{} | Vuln: {} | Fixed: {}\n",
            dep.package_name,
            dep.installed_version,
            dep.vuln_id,
            dep.fixed_version.as_deref().unwrap_or("none")
        ));
    }
    payload.push_str(&format!("\nRedacted Snippet:\n```text\n{snippet}\n```\n"));

    let warnings = if vi {
        vec![
            "Chỉ gửi metadata và đoạn mã liên quan đã che secret (không gửi toàn bộ dự án).".into(),
            "Redaction chỉ giảm rủi ro, không đảm bảo phát hiện 100% mọi secret — hãy kiểm tra kỹ nội dung trước khi bấm Gửi.".into(),
            "Gọi API trực tiếp bằng key của bạn; chi phí và chính sách lưu trữ dữ liệu tuân theo nhà cung cấp AI đã chọn.".into(),
            "Kết quả AI chỉ mang tính tham khảo và không tự động sửa mã nguồn.".into(),
        ]
    } else {
        vec![
            "Only finding metadata and the redacted snippet are sent (never the full repository).".into(),
            "Redaction reduces risk but does not guarantee 100% secret removal — review the payload carefully before sending.".into(),
            "API calls use your own key directly; billing and data retention follow your selected AI provider's policy.".into(),
            "AI output is advisory only and never modifies your source code automatically.".into(),
        ]
    };

    AiPreviewPayload {
        finding_id: finding.id.clone(),
        payload_text: payload,
        warnings,
    }
}

/// Send a user-approved payload to the selected AI provider using the key stored in OS Credential Manager.
pub async fn send_ai_request(
    provider: &str,
    model: &str,
    approved_payload: &str,
    lang: &str,
    offline_mode: bool,
) -> Result<AiAdviceResponse> {
    if offline_mode {
        bail!("Offline mode is enabled; Check with AI is blocked.");
    }
    let provider_norm = normalize_provider(provider)?;
    let api_key = keyring_entry(provider_norm)?
        .get_password()
        .map_err(|_| anyhow::anyhow!("No API key configured for provider '{provider_norm}'"))?;

    // Final safety sweep before transmitting
    let safe_payload = redact_text_global(approved_payload);
    let system_prompt = if lang.eq_ignore_ascii_case("vi") {
        "Bạn là trợ lý bảo mật ứng dụng web. Giải thích ngắn gọn, dễ hiểu vì sao phát hiện sau quan trọng và đề xuất các bước khắc phục cụ thể bằng tiếng Việt. Không giả định thông tin ngoài đoạn ngữ cảnh được cung cấp."
    } else {
        "You are an application security assistant. Briefly explain in clear terms why this finding matters and provide concrete step-by-step remediation in English. Do not assume code outside the provided context."
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(45))
        .build()?;

    let advice = match provider_norm {
        "openai" => {
            let model_name = if model.trim().is_empty() { "gpt-4o-mini" } else { model.trim() };
            let body = serde_json::json!({
                "model": model_name,
                "messages": [
                    { "role": "system", "content": system_prompt },
                    { "role": "user", "content": safe_payload }
                ],
                "temperature": 0.2
            });
            let resp = client
                .post("https://api.openai.com/v1/chat/completions")
                .bearer_auth(&api_key)
                .json(&body)
                .send()
                .await?;
            if !resp.status().is_success() {
                bail!("OpenAI API returned status {}", resp.status());
            }
            let val: serde_json::Value = resp.json().await?;
            val.pointer("/choices/0/message/content")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        }
        "anthropic" => {
            let model_name = if model.trim().is_empty() { "claude-3-5-sonnet-latest" } else { model.trim() };
            let body = serde_json::json!({
                "model": model_name,
                "max_tokens": 1024,
                "system": system_prompt,
                "messages": [
                    { "role": "user", "content": safe_payload }
                ]
            });
            let resp = client
                .post("https://api.anthropic.com/v1/messages")
                .header("x-api-key", &api_key)
                .header("anthropic-version", "2023-06-01")
                .json(&body)
                .send()
                .await?;
            if !resp.status().is_success() {
                bail!("Anthropic API returned status {}", resp.status());
            }
            let val: serde_json::Value = resp.json().await?;
            val.pointer("/content/0/text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        }
        "gemini" => {
            let model_name = if model.trim().is_empty() { "gemini-2.5-flash" } else { model.trim() };
            let url = format!(
                "https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent"
            );
            let body = serde_json::json!({
                "systemInstruction": { "parts": [{ "text": system_prompt }] },
                "contents": [{ "role": "user", "parts": [{ "text": safe_payload }] }]
            });
            let resp = client
                .post(&url)
                .header("x-goog-api-key", &api_key)
                .json(&body)
                .send()
                .await?;
            if !resp.status().is_success() {
                bail!("Gemini API returned status {}", resp.status());
            }
            let val: serde_json::Value = resp.json().await?;
            val.pointer("/candidates/0/content/parts/0/text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        }
        _ => unreachable!(),
    };

    let disclaimer = if lang.eq_ignore_ascii_case("vi") {
        "Gợi ý từ AI chỉ mang tính tham khảo — hãy tự kiểm tra trước khi áp dụng vào mã nguồn."
            .to_string()
    } else {
        "AI output is advisory only — verify changes carefully before applying them to your code."
            .to_string()
    };

    Ok(AiAdviceResponse {
        provider: provider_norm.to_string(),
        model: model.to_string(),
        advice_markdown: advice,
        disclaimer,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Category, Confidence, DiffStatus, GitContext, Location, Severity, Source, UserFindingState};

    #[test]
    fn ai_preview_redacts_secrets_and_includes_warnings() {
        let f = Finding {
            id: "1".into(),
            fingerprint: "fp".into(),
            alias_fingerprints: vec![],
            canonical_kind: "secret:stripe_live".into(),
            rule_id: "sh.env.public-secret-value".into(),
            category: Category::Secret,
            detected_by: vec![Source::Native],
            severity: Severity::Critical,
            confidence: Confidence::Confirmed,
            severity_reason: "Exposed key".into(),
            location: Location {
                rel_path: ".env.local".into(),
                line_start: Some(1),
                line_end: Some(1),
                redacted_snippet: Some(format!("NEXT_PUBLIC_KEY={}", ["sk", "live", "99aBcDeFgHiJkLmNoPqR"].join("_"))),
            },
            git_context: GitContext::Ignored,
            dependency_meta: None,
            diff_status: DiffStatus::New,
            user_state: UserFindingState::Open,
            guidance_key: "sh.env.public-secret-value".into(),
            guidance: None,
        };
        let preview = build_ai_preview(&f, "en");
        assert!(!preview.payload_text.contains("99aBcDeFgHiJkLmNoPqR"));
        assert!(preview.warnings.len() >= 3);
    }
}
