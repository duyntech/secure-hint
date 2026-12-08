use crate::models::{DiffStatus, ScanStatus};
use crate::scanners::ScannerStatus;
use crate::store::StoredScanDetail;
use anyhow::Result;
use std::fmt::Write;

/// Export a stored scan detail to pretty JSON (all snippets are already redacted).
pub fn export_json(detail: &StoredScanDetail) -> Result<String> {
    Ok(serde_json::to_string_pretty(detail)?)
}

/// Export a stored scan detail to bilingual Markdown (EN or VI). All secrets remain redacted.
pub fn export_markdown(detail: &StoredScanDetail, lang: &str) -> String {
    let vi = lang.eq_ignore_ascii_case("vi");
    let mut out = String::new();

    let _ = writeln!(out, "# SecureHint Security Report — {}\n", detail.project_name);
    if vi {
        let _ = writeln!(out, "- **Thư mục dự án:** `{}`", detail.project_root);
        let _ = writeln!(out, "- **Mã lượt quét:** `{}`", detail.scan_id);
        let _ = writeln!(out, "- **Thời điểm:** {}", detail.started_at);
        let _ = writeln!(out, "- **Trạng thái:** `{:?}` (Offline: {})", detail.status, detail.offline_mode);
        let _ = writeln!(
            out,
            "- **Phạm vi đã quét:** {} tệp, {} lockfile",
            detail.walk.total_target_files,
            detail.walk.lockfiles.len()
        );
    } else {
        let _ = writeln!(out, "- **Project:** `{}`", detail.project_root);
        let _ = writeln!(out, "- **Scan ID:** `{}`", detail.scan_id);
        let _ = writeln!(out, "- **Timestamp:** {}", detail.started_at);
        let _ = writeln!(out, "- **Status:** `{:?}` (Offline: {})", detail.status, detail.offline_mode);
        let _ = writeln!(
            out,
            "- **Scanned Scope:** {} files, {} lockfiles",
            detail.walk.total_target_files,
            detail.walk.lockfiles.len()
        );
    }

    if detail.status == ScanStatus::Partial {
        let _ = writeln!(out);
        if vi {
            let _ = writeln!(
                out,
                "> **Cảnh báo:** Kết quả quét **Chưa đầy đủ** do ít nhất một scanner không hoàn tất."
            );
        } else {
            let _ = writeln!(
                out,
                "> **Warning:** This scan is **Incomplete** because one or more scanners did not finish."
            );
        }
    }

    if !detail.walk.project_scanner_configs.is_empty() {
        let _ = writeln!(out);
        if vi {
            let _ = writeln!(
                out,
                "> **Lưu ý:** Phát hiện cấu hình scanner trong dự án (`{}`) — SecureHint không áp dụng để đảm bảo kết quả nhất quán.",
                detail.walk.project_scanner_configs.join(", ")
            );
        } else {
            let _ = writeln!(
                out,
                "> **Note:** Project scanner configs detected (`{}`) — ignored by SecureHint to ensure consistent results.",
                detail.walk.project_scanner_configs.join(", ")
            );
        }
    }

    // Scanner status table
    let _ = writeln!(
        out,
        "\n## {}\n",
        if vi { "Trạng thái các nguồn quét" } else { "Scanner Status" }
    );
    let _ = writeln!(out, "| Source | Status | Duration (ms) | Reason |");
    let _ = writeln!(out, "|---|---|---|---|");
    for run in &detail.scanner_runs {
        let status_label = if run.status == ScannerStatus::Skipped {
            if vi { "Đã bỏ qua / Chưa kiểm tra" } else { "Skipped / Not checked" }
        } else {
            match run.status {
                ScannerStatus::Completed => "Completed",
                ScannerStatus::Timeout => "Timeout",
                ScannerStatus::Cancelled => "Cancelled",
                ScannerStatus::Error => "Error",
                ScannerStatus::Skipped => "Skipped",
            }
        };
        let _ = writeln!(
            out,
            "| `{:?}` | {} | {} | {} |",
            run.source,
            status_label,
            run.duration_ms,
            run.reason.as_deref().unwrap_or("-")
        );
    }

    // Findings
    let _ = writeln!(
        out,
        "\n## {} ({})\n",
        if vi { "Phát hiện" } else { "Findings" },
        detail.findings.len()
    );

    if detail.findings.is_empty() {
        let _ = writeln!(
            out,
            "{}\n",
            if vi {
                "Không có phát hiện nào trong phạm vi đã quét. Lưu ý: kết quả sạch không đồng nghĩa ứng dụng an toàn tuyệt đối."
            } else {
                "No findings in the scanned scope. Note: a clean scan does not guarantee complete security."
            }
        );
    } else {
        for (i, f) in detail.findings.iter().enumerate() {
            let title = f
                .guidance
                .as_ref()
                .map(|g| g.title.as_str())
                .unwrap_or(&f.rule_id);
            let loc = match f.location.line_start {
                Some(l) => format!("{}:{l}", f.location.rel_path),
                None => f.location.rel_path.clone(),
            };
            let _ = writeln!(
                out,
                "### {}. [{:?} / {:?}] {}",
                i + 1,
                f.severity,
                f.confidence,
                title
            );
            let _ = writeln!(out, "- **Rule:** `{}` | **Diff:** `{:?}` | **State:** `{:?}`", f.rule_id, f.diff_status, f.user_state);
            let _ = writeln!(out, "- **Location:** `{}` (Git: `{:?}`)", loc, f.git_context);
            let _ = writeln!(out, "- **Severity reason:** {}", f.severity_reason);

            if let Some(ref dep) = f.dependency_meta {
                let _ = writeln!(
                    out,
                    "- **Package:** `{}@{}` | **Vuln:** `{}` | **Fixed:** `{}`",
                    dep.package_name,
                    dep.installed_version,
                    dep.vuln_id,
                    dep.fixed_version.as_deref().unwrap_or("none")
                );
            }

            if let Some(ref snip) = f.location.redacted_snippet {
                let _ = writeln!(out, "\n```text\n{}\n```", snip);
            }

            if let Some(ref g) = f.guidance {
                let _ = writeln!(
                    out,
                    "\n**{}:** {}\n",
                    if vi { "Tác động" } else { "Impact" },
                    g.impact
                );
                let _ = writeln!(
                    out,
                    "**{}:**",
                    if vi { "Hướng dẫn khắc phục" } else { "Remediation" }
                );
                for step in &g.remediation {
                    let _ = writeln!(out, "- {step}");
                }
                if let Some(ref url) = g.revoke_url {
                    let _ = writeln!(
                        out,
                        "- {}: {}",
                        if vi { "Trang thu hồi key" } else { "Revoke key URL" },
                        url
                    );
                }
            }
            let _ = writeln!(out);
        }
    }

    // Missing findings (Fixed / Unverified)
    if !detail.missing_findings.is_empty() {
        let _ = writeln!(
            out,
            "## {}\n",
            if vi {
                "Thay đổi so với lần quét trước (Đã khắc phục / Chưa xác minh)"
            } else {
                "Changes Since Previous Scan (Fixed / Unverified)"
            }
        );
        for m in &detail.missing_findings {
            let label = match m.status {
                DiffStatus::Fixed => if vi { "Đã khắc phục" } else { "Fixed" },
                _ => if vi { "Chưa xác minh được" } else { "Unverified" },
            };
            let _ = writeln!(
                out,
                "- **[{}]** `{}` tại `{}` ({})",
                label,
                m.finding.rule_id,
                m.finding.location.rel_path,
                m.reason.as_deref().unwrap_or("verified")
            );
        }
        let _ = writeln!(out);
    }

    // PDPL / Privacy Signals Handover Appendix (included whenever any privacy findings are present)
    let privacy_findings: Vec<_> = detail
        .findings
        .iter()
        .filter(|f| f.rule_id.starts_with("sh.privacy."))
        .collect();
    if !privacy_findings.is_empty() {
        let _ = writeln!(
            out,
            "## {}\n",
            if vi {
                "Phụ lục bàn giao — Dấu hiệu Dữ liệu cá nhân (PDPL / Luật 91/2025/QH15)"
            } else {
                "Handover Appendix — Personal Data Signals (Vietnam PDPL 91/2025/QH15)"
            }
        );
        if vi {
            let _ = writeln!(
                out,
                "> **Lưu ý:** Các mục dưới đây là dấu hiệu kỹ thuật quét từ mã nguồn, **không phải chứng nhận tuân thủ pháp luật**.\n"
            );
        } else {
            let _ = writeln!(
                out,
                "> **Disclaimer:** These items are technical signals detected from source code and **do not constitute legal compliance certification**.\n"
            );
        }

        let third_party: Vec<_> = privacy_findings
            .iter()
            .filter(|f| {
                f.rule_id == "sh.privacy.third-party-sdk"
                    || f.rule_id == "sh.privacy.cross-border-endpoint"
            })
            .collect();
        if !third_party.is_empty() {
            if vi {
                let _ = writeln!(out, "### Dịch vụ bên thứ ba / Endpoint phát hiện trong mã nguồn\n");
                let _ = writeln!(out, "| Quy tắc | Tệp tham chiếu | Đoạn cấu hình (đã che) | Có gửi PII? | Lưu ở nước ngoài? |");
                let _ = writeln!(out, "|---|---|---|---|---|");
            } else {
                let _ = writeln!(out, "### Detected Third-Party Services / External Endpoints\n");
                let _ = writeln!(out, "| Rule | File | Snippet (redacted) | Sends PII? | Cross-border? |");
                let _ = writeln!(out, "|---|---|---|---|---|");
            }
            for f in third_party {
                let snip = f
                    .location
                    .redacted_snippet
                    .as_deref()
                    .unwrap_or("-")
                    .replace('|', "\\|")
                    .replace('\n', " ");
                let _ = writeln!(
                    out,
                    "| `{}` | `{}` | `{}` | [ ] Yes / [ ] No | [ ] Yes / [ ] No |",
                    f.rule_id, f.location.rel_path, snip
                );
            }
            let _ = writeln!(out);
        }

        if vi {
            let _ = writeln!(out, "### Checklist pháp lý & vận hành khi bàn giao (tự rà soát)\n");
            let _ = writeln!(out, "- [ ] Đã xác định rõ vai trò **Bên kiểm soát** / **Bên xử lý** và ký thỏa thuận xử lý dữ liệu trước khi tiếp nhận dữ liệu (Điều 37).");
            let _ = writeln!(out, "- [ ] Đã rà soát nghĩa vụ lập **Hồ sơ đánh giá tác động xử lý dữ liệu** (60 ngày — Điều 21) và **Chuyển dữ liệu xuyên biên giới** (Điều 20, Nghị định 356).");
            let _ = writeln!(out, "- [ ] Đã có quy trình kỹ thuật hỗ trợ quyền của chủ thể dữ liệu (xem, sửa, cung cấp/xuất, xóa, hạn chế xử lý).");
            let _ = writeln!(out, "- [ ] Đã có quy trình phát hiện và thông báo sự cố vi phạm dữ liệu cá nhân (mốc 72 giờ theo Điều 23).");
            let _ = writeln!(out, "- [ ] Đã làm rõ phạm vi truy cập từ xa, nhận nhật ký (log) và xóa/trả bản sao dữ liệu sau bàn giao.");
        } else {
            let _ = writeln!(out, "### Legal & Operational Handover Checklist (Self-Review)\n");
            let _ = writeln!(out, "- [ ] Confirmed **Data Controller** vs **Data Processor** roles and signed a Data Processing Agreement (Article 37).");
            let _ = writeln!(out, "- [ ] Reviewed Data Processing Impact Assessment (60-day deadline — Article 21) and Cross-Border Transfer obligations (Article 20, Decree 356).");
            let _ = writeln!(out, "- [ ] Technical workflow ready for data subject rights (access, correction, export, deletion, restriction).");
            let _ = writeln!(out, "- [ ] Incident detection & breach notification workflow ready (72-hour window — Article 23).");
            let _ = writeln!(out, "- [ ] Clarified remote support access, log sharing, and deletion/return of data copies after handover.");
        }
    }

    out
}

/// Export a self-contained HTML report styled in SecureHint's Oceanic Blue palette (all secrets redacted).
pub fn export_html(detail: &StoredScanDetail, lang: &str) -> String {
    let vi = lang.eq_ignore_ascii_case("vi");
    let mut out = String::new();
    let _ = writeln!(out, "<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\"/>", if vi { "vi" } else { "en" });
    let _ = writeln!(out, "<title>SecureHint Report — {}</title>", html_escape(&detail.project_name));
    let _ = writeln!(
        out,
        "<style>
        body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f4f9fd;color:#0b253a;margin:0;padding:28px;line-height:1.55}}
        .wrap{{max-width:1040px;margin:0 auto;background:#fff;border:1px solid #c5e1f5;border-radius:10px;padding:28px;box-shadow:0 2px 8px rgba(1,92,146,.06)}}
        h1{{color:#015C92;margin-top:0}} h2{{color:#2D82B5;border-bottom:1px solid #c5e1f5;padding-bottom:6px;margin-top:28px}}
        .meta{{display:flex;flex-wrap:wrap;gap:14px;font-size:13px;color:#4b6b84;margin-bottom:16px}}
        .banner{{padding:10px 14px;border-radius:7px;margin:12px 0;font-size:13px}}
        .warn{{background:#fff7ed;border:1px solid #fdba74;color:#9a3412}}
        .info{{background:#e8f5fe;border:1px solid #88cdf6;color:#015C92}}
        table{{width:100%;border-collapse:collapse;font-size:13px;margin:12px 0}}
        th,td{{border:1px solid #c5e1f5;padding:8px 10px;text-align:left}}
        th{{background:#edf6fc;color:#015C92}}
        .finding{{border:1px solid #c5e1f5;border-radius:8px;padding:14px;margin-bottom:14px;background:#fafdff}}
        .badge{{display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700;text-transform:uppercase;margin-right:6px}}
        .sev-critical{{background:#fee2e2;color:#b91c1c}} .sev-high{{background:#ffedd5;color:#c2410c}}
        .sev-medium{{background:#fef9c3;color:#a16207}} .sev-low{{background:#bce6ff;color:#015C92}} .sev-info{{background:#e8f3fa;color:#2D82B5}}
        pre{{background:#0c1f2e;color:#e6f4ff;padding:10px 12px;border-radius:6px;overflow-x:auto;font-size:12px}}
        </style></head><body><div class=\"wrap\">"
    );

    let _ = writeln!(out, "<h1>SecureHint Security Report — {}</h1>", html_escape(&detail.project_name));
    let _ = writeln!(
        out,
        "<div class=\"meta\"><span><strong>{}</strong> {}</span><span><strong>Status:</strong> {:?}</span><span><strong>Offline:</strong> {}</span><span><strong>Files:</strong> {}</span><span><strong>Lockfiles:</strong> {}</span></div>",
        if vi { "Thời điểm:" } else { "Timestamp:" },
        html_escape(&detail.started_at),
        detail.status,
        detail.offline_mode,
        detail.walk.total_target_files,
        detail.walk.lockfiles.len()
    );

    if detail.status == ScanStatus::Partial {
        let _ = writeln!(
            out,
            "<div class=\"banner warn\">{}</div>",
            if vi {
                "Kết quả quét <strong>Chưa đầy đủ</strong> do ít nhất một scanner không hoàn tất."
            } else {
                "This scan is <strong>Incomplete</strong> because one or more scanners did not finish."
            }
        );
    }

    let _ = writeln!(out, "<h2>{}</h2><table><thead><tr><th>Source</th><th>Status</th><th>Duration (ms)</th><th>Reason</th></tr></thead><tbody>", if vi { "Trạng thái các nguồn quét" } else { "Scanner Status" });
    for run in &detail.scanner_runs {
        let _ = writeln!(
            out,
            "<tr><td><code>{:?}</code></td><td>{:?}</td><td>{}</td><td>{}</td></tr>",
            run.source,
            run.status,
            run.duration_ms,
            html_escape(run.reason.as_deref().unwrap_or("-"))
        );
    }
    let _ = writeln!(out, "</tbody></table>");

    let _ = writeln!(out, "<h2>{} ({})</h2>", if vi { "Phát hiện" } else { "Findings" }, detail.findings.len());
    if detail.findings.is_empty() {
        let _ = writeln!(
            out,
            "<div class=\"banner info\">{}</div>",
            if vi {
                "Không có phát hiện nào trong phạm vi đã quét. Lưu ý: kết quả sạch không đồng nghĩa ứng dụng an toàn tuyệt đối."
            } else {
                "No findings in the scanned scope. Note: a clean scan does not guarantee complete security."
            }
        );
    } else {
        for f in &detail.findings {
            let sev_cls = format!("sev-{}", format!("{:?}", f.severity).to_lowercase());
            let title = f.guidance.as_ref().map(|g| g.title.as_str()).unwrap_or(&f.rule_id);
            let loc = match f.location.line_start {
                Some(l) => format!("{}:{l}", f.location.rel_path),
                None => f.location.rel_path.clone(),
            };
            let _ = writeln!(out, "<div class=\"finding\">");
            let _ = writeln!(
                out,
                "<div><span class=\"badge {sev_cls}\">{:?}</span><span class=\"badge sev-info\">{:?}</span><code>{}</code></div>",
                f.severity,
                f.confidence,
                html_escape(&f.rule_id)
            );
            let _ = writeln!(out, "<h3 style=\"margin:8px 0 4px\">{}</h3>", html_escape(title));
            let _ = writeln!(out, "<div style=\"font-size:12px;color:#4b6b84\">{} (Git: {:?})</div>", html_escape(&loc), f.git_context);
            let _ = writeln!(out, "<p style=\"font-size:13px\"><strong>{}:</strong> {}</p>", if vi { "Lý do" } else { "Reason" }, html_escape(&f.severity_reason));
            if let Some(ref snip) = f.location.redacted_snippet {
                let _ = writeln!(out, "<pre>{}</pre>", html_escape(snip));
            }
            if let Some(ref g) = f.guidance {
                let _ = writeln!(out, "<p><strong>{}:</strong> {}</p>", if vi { "Tác động" } else { "Impact" }, html_escape(&g.impact));
                let _ = writeln!(out, "<ol>");
                for step in &g.remediation {
                    let _ = writeln!(out, "<li>{}</li>", html_escape(step));
                }
                let _ = writeln!(out, "</ol>");
            }
            let _ = writeln!(out, "</div>");
        }
    }

    let _ = writeln!(out, "</div></body></html>");
    out
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
