import { useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  AlertTriangle,
  Download,
  Eye,
  EyeOff,
  FolderOpen,
  GitBranch,
  Globe,
  RefreshCw,
  Shield,
  Sparkles,
  Trash2,
  WifiOff,
  XCircle,
} from "lucide-react";
import logoSvg from "./assets/securehint-logo.svg";
import { Lang, strings } from "./i18n";
import {
  advisoryLabel,
  buildListItems,
  groupKeyOf,
  majorLine,
  type DependencyGroup,
} from "./depGroups";
import type {
  AiAdviceResponse,
  AiPreviewPayload,
  AppSettings,
  Confidence,
  Finding,
  ProjectSummary,
  Severity,
  StoredScanDetail,
  UserFindingState,
} from "./types";

export default function App() {
  const [settings, setSettings] = useState<AppSettings>({
    lang: "en",
    offline_mode: false,
    enable_pdpl_signals: false,
    scan_git_history: false,
    enable_ai: false,
    ai_provider: "openai",
    ai_model: "gpt-4o-mini",
    history_retention: 20,
    max_files: 20000,
    max_file_bytes: 1000000,
    per_scanner_timeout_secs: 120,
  });
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [detail, setDetail] = useState<StoredScanDetail | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const [scanning, setScanning] = useState(false);
  const [activeScanToken, setActiveScanToken] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [toastMsg, setToastMsg] = useState<string | null>(null);

  // Filters
  const [sevFilter, setSevFilter] = useState<Severity | "all">("all");
  const [confFilter, setConfFilter] = useState<Confidence | "all">("all");
  const [repoFilter, setRepoFilter] = useState<string>("all");
  const [showHidden, setShowHidden] = useState(false);

  // On-demand raw source preview (never persisted)
  const [rawLines, setRawLines] = useState<string[] | null>(null);

  // Check with AI (v0.2 BYOK)
  const [showAiSettings, setShowAiSettings] = useState(false);
  const [showAbout, setShowAbout] = useState(false);
  const [aiKeyInput, setAiKeyInput] = useState("");
  const [aiKeySaved, setAiKeySaved] = useState(false);
  const [aiPreview, setAiPreview] = useState<AiPreviewPayload | null>(null);
  const [aiEditedPayload, setAiEditedPayload] = useState("");
  const [aiLoading, setAiLoading] = useState(false);
  const [aiAdvice, setAiAdvice] = useState<AiAdviceResponse | null>(null);

  const lang: Lang = settings.lang === "vi" ? "vi" : "en";
  const t = strings[lang];

  async function loadInitial() {
    try {
      // Show window immediately once the branded splash screen is painted (eliminates white/black flash)
      void invoke("show_main_window").catch(() => {});
      const [s, p] = await Promise.all([
        invoke<AppSettings>("get_settings"),
        invoke<ProjectSummary[]>("get_projects"),
      ]);
      setSettings(s);
      setProjects(p);
      if (p.length > 0 && p[0].latest_scan_id) {
        const d = await invoke<StoredScanDetail | null>("get_scan_detail", {
          scanId: p[0].latest_scan_id,
          lang: s.lang,
        });
        setDetail(d);
      }
    } catch (e) {
      setErrorMsg(String(e));
    } finally {
      const splash = document.getElementById("boot-splash");
      if (splash) {
        splash.classList.add("hidden");
        window.setTimeout(() => splash.remove(), 320);
      }
    }
  }

  useEffect(() => {
    void loadInitial();
    const unlistenProgress = listen<{ scan_id: string }>("scan:progress", (ev) => {
      setActiveScanToken(ev.payload.scan_id);
    });
    return () => {
      void unlistenProgress.then((fn) => fn());
    };
  }, []);

  async function saveSettings(next: AppSettings) {
    setSettings(next);
    try {
      await invoke("update_settings", { settings: next });
      if (detail) {
        const refreshed = await invoke<StoredScanDetail | null>("get_scan_detail", {
          scanId: detail.scan_id,
          lang: next.lang,
        });
        setDetail(refreshed);
      }
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  async function runScanOnPath(projectPath: string) {
    setErrorMsg(null);
    setToastMsg(null);
    setRawLines(null);
    setScanning(true);
    try {
      const scanId = await invoke<string>("start_scan", {
        projectPath,
        options: {
          offline_mode: settings.offline_mode,
          lang: settings.lang,
          enable_pdpl_signals: settings.enable_pdpl_signals,
          scan_git_history: settings.scan_git_history,
        },
      });
      const [p, d] = await Promise.all([
        invoke<ProjectSummary[]>("get_projects"),
        invoke<StoredScanDetail | null>("get_scan_detail", {
          scanId,
          lang: settings.lang,
        }),
      ]);
      setProjects(p);
      setDetail(d);
      setSelectedId(null);
    } catch (e) {
      setErrorMsg(String(e));
    } finally {
      setScanning(false);
      setActiveScanToken(null);
    }
  }

  async function runScanOnProject(projectId: string) {
    setErrorMsg(null);
    setToastMsg(null);
    setRawLines(null);
    setScanning(true);
    try {
      const scanId = await invoke<string>("start_project_scan", {
        projectId,
        options: {
          offline_mode: settings.offline_mode,
          lang: settings.lang,
          enable_pdpl_signals: settings.enable_pdpl_signals,
          scan_git_history: settings.scan_git_history,
        },
      });
      const [p, d] = await Promise.all([
        invoke<ProjectSummary[]>("get_projects"),
        invoke<StoredScanDetail | null>("get_scan_detail", {
          scanId,
          lang: settings.lang,
        }),
      ]);
      setProjects(p);
      setDetail(d);
      setRepoFilter("all");
      setSelectedId(null);
    } catch (e) {
      setErrorMsg(String(e));
    } finally {
      setScanning(false);
      setActiveScanToken(null);
    }
  }

  async function handleAddFolderToProject() {
    if (!detail) return;
    try {
      const dir = await invoke<string | null>("pick_project_dir");
      if (!dir) return;
      await invoke("add_project_root", {
        projectId: detail.project_id,
        label: null,
        path: dir,
      });
      await runScanOnProject(detail.project_id);
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  async function handleRemoveFolderFromProject(rootId: string) {
    if (!detail) return;
    try {
      await invoke("remove_project_root", {
        projectId: detail.project_id,
        rootId,
      });
      await runScanOnProject(detail.project_id);
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  async function handlePickAndScan() {
    try {
      const dir = await invoke<string | null>("pick_project_dir");
      if (dir) {
        await runScanOnPath(dir);
      }
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  async function handleCancelScan() {
    try {
      await invoke("cancel_scan", { scanId: activeScanToken ?? "" });
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  async function handleSelectProject(p: ProjectSummary) {
    setRawLines(null);
    setErrorMsg(null);
    if (!p.latest_scan_id) return;
    try {
      const d = await invoke<StoredScanDetail | null>("get_scan_detail", {
        scanId: p.latest_scan_id,
        lang: settings.lang,
      });
      setDetail(d);
      setSelectedId(null);
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  async function handleDeleteProject(projectId: string) {
    try {
      await invoke("delete_project", { projectId });
      const p = await invoke<ProjectSummary[]>("get_projects");
      setProjects(p);
      if (detail?.project_id === projectId) {
        setDetail(null);
        setSelectedId(null);
      }
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  async function handleClearAll() {
    if (!window.confirm(t.confirmClearAll)) return;
    try {
      await invoke("delete_all_data");
      setProjects([]);
      setDetail(null);
      setSelectedId(null);
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  async function handleUpdateState(f: Finding, nextState: UserFindingState) {
    if (!detail) return;
    try {
      await invoke("set_finding_state", {
        projectId: detail.project_id,
        fingerprint: f.fingerprint,
        userState: nextState,
        note: null,
      });
      const refreshed = await invoke<StoredScanDetail | null>("get_scan_detail", {
        scanId: detail.scan_id,
        lang: settings.lang,
      });
      setDetail(refreshed);
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  /** Applies one user state to every advisory of a dependency group, then refreshes once. */
  async function handleUpdateGroupState(findings: Finding[], nextState: UserFindingState) {
    if (!detail) return;
    try {
      for (const f of findings) {
        if (f.user_state === nextState) continue;
        await invoke("set_finding_state", {
          projectId: detail.project_id,
          fingerprint: f.fingerprint,
          userState: nextState,
          note: null,
        });
      }
      const refreshed = await invoke<StoredScanDetail | null>("get_scan_detail", {
        scanId: detail.scan_id,
        lang: settings.lang,
      });
      setDetail(refreshed);
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  async function handleExport(format: "markdown" | "json" | "html") {
    if (!detail) return;
    try {
      const saved = await invoke<string | null>("export_report", {
        scanId: detail.scan_id,
        format,
        lang: settings.lang,
      });
      if (saved) {
        setToastMsg(`${t.exportedTo}: ${saved}`);
      }
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  async function openAiSettingsModal() {
    setShowAiSettings(true);
    setAiKeyInput("");
    try {
      const has = await invoke<boolean>("has_ai_api_key", { provider: settings.ai_provider });
      setAiKeySaved(has);
    } catch {
      setAiKeySaved(false);
    }
  }

  async function handleSaveAiKey() {
    if (!aiKeyInput.trim()) return;
    try {
      await invoke("save_ai_api_key", {
        provider: settings.ai_provider,
        apiKey: aiKeyInput.trim(),
      });
      setAiKeyInput("");
      setAiKeySaved(true);
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  async function handleDeleteAiKey() {
    try {
      await invoke("delete_ai_api_key", { provider: settings.ai_provider });
      setAiKeySaved(false);
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  async function handleOpenAiPreview(f: Finding) {
    if (!detail) return;
    setErrorMsg(null);
    setAiAdvice(null);
    try {
      const preview = await invoke<AiPreviewPayload>("prepare_ai_payload", {
        scanId: detail.scan_id,
        findingId: f.id,
        lang: settings.lang,
      });
      setAiPreview(preview);
      setAiEditedPayload(preview.payload_text);
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  async function handleConfirmSendAi() {
    if (!aiPreview) return;
    setAiLoading(true);
    setErrorMsg(null);
    try {
      const res = await invoke<AiAdviceResponse>("ask_ai_with_payload", {
        provider: settings.ai_provider,
        model: settings.ai_model,
        approvedPayload: aiEditedPayload,
        lang: settings.lang,
      });
      setAiAdvice(res);
      setAiPreview(null);
    } catch (e) {
      setErrorMsg(String(e));
    } finally {
      setAiLoading(false);
    }
  }

  async function handleToggleRawSource(f: Finding) {
    if (rawLines !== null) {
      setRawLines(null);
      return;
    }
    if (!detail || !f.location.line_start) return;
    const start = Math.max(1, f.location.line_start - 2);
    const end = (f.location.line_end ?? f.location.line_start) + 2;
    try {
      const lines = await invoke<string[]>("read_source_lines", {
        projectId: detail.project_id,
        relPath: f.location.rel_path,
        lineStart: start,
        lineEnd: end,
      });
      setRawLines(lines);
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  const severityCounts = useMemo(() => {
    const counts: Record<Severity, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };
    if (!detail) return counts;
    for (const f of detail.findings) {
      if (!showHidden && (f.user_state === "false_positive" || f.user_state === "accepted_risk")) {
        continue;
      }
      counts[f.severity] += 1;
    }
    return counts;
  }, [detail, showHidden]);

  const filteredFindings = useMemo(() => {
    if (!detail) return [];
    return detail.findings.filter((f) => {
      if (sevFilter !== "all" && f.severity !== sevFilter) return false;
      if (confFilter !== "all" && f.confidence !== confFilter) return false;
      if (repoFilter !== "all" && !f.location.rel_path.startsWith(`[${repoFilter}] `)) {
        return false;
      }
      if (!showHidden && (f.user_state === "false_positive" || f.user_state === "accepted_risk")) {
        return false;
      }
      return true;
    });
  }, [detail, sevFilter, confFilter, repoFilter, showHidden]);

  // List items: dependency advisories grouped per package version, sorted by severity.
  const listItems = useMemo(() => buildListItems(filteredFindings), [filteredFindings]);
  const groupsByKey = useMemo(() => {
    const m = new Map<string, DependencyGroup>();
    for (const item of listItems) {
      if (item.kind === "dependency") m.set(item.group.key, item.group);
    }
    return m;
  }, [listItems]);

  // `selectedId` holds either a finding id or a dependency group key ("dep:...").
  // Default: the first list item.
  const { selectedFinding, selectedGroup } = useMemo(() => {
    const group = selectedId ? groupsByKey.get(selectedId) : undefined;
    if (group) return { selectedFinding: null, selectedGroup: group };
    const finding = filteredFindings.find((f) => f.id === selectedId);
    if (finding) return { selectedFinding: finding, selectedGroup: null };
    const first = listItems[0];
    if (!first) return { selectedFinding: null, selectedGroup: null };
    return first.kind === "dependency"
      ? { selectedFinding: null, selectedGroup: first.group }
      : { selectedFinding: first.finding, selectedGroup: null };
  }, [selectedId, groupsByKey, filteredFindings, listItems]);

  // Group of the advisory currently opened from a package (for the "back" link).
  const selectedFindingGroup = useMemo(() => {
    const key = selectedFinding ? groupKeyOf(selectedFinding) : null;
    return key ? groupsByKey.get(key) ?? null : null;
  }, [selectedFinding, groupsByKey]);

  const overrideHint = (lockfile: string) => {
    const name = lockfile.split(/[\\/]/).pop() ?? lockfile;
    return name === "pnpm-lock.yaml" ? "pnpm.overrides" : name === "yarn.lock" ? "resolutions" : "overrides";
  };

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <img src={logoSvg} alt="SecureHint" className="brand-logo" />
          <button
            type="button"
            className="brand-version"
            title={`SecureHint v${__APP_VERSION__} · © 2026 duyntech — ${t.aboutTitle}`}
            onClick={() => setShowAbout(true)}
          >
            v{__APP_VERSION__}
          </button>
          <span className="sub">{t.subtitle}</span>
        </div>

        <div className="topbar-actions">
          <button
            className={`btn ${settings.scan_git_history ? "btn-active-pill" : ""}`}
            onClick={() =>
              void saveSettings({
                ...settings,
                scan_git_history: !settings.scan_git_history,
              })
            }
          >
            <GitBranch size={14} />
            {settings.scan_git_history ? t.gitHistOn : t.gitHistOff}
          </button>

          <button
            className={`btn ${settings.enable_pdpl_signals ? "btn-active-pill" : ""}`}
            title={t.pdplDisclaimer}
            onClick={() =>
              void saveSettings({
                ...settings,
                enable_pdpl_signals: !settings.enable_pdpl_signals,
              })
            }
          >
            <Shield size={14} />
            {settings.enable_pdpl_signals ? t.pdplOn : t.pdplOff}
          </button>

          <button
            className={`btn ${settings.offline_mode ? "btn-active-pill" : ""}`}
            onClick={() => void saveSettings({ ...settings, offline_mode: !settings.offline_mode })}
          >
            <WifiOff size={14} />
            {settings.offline_mode ? t.offlineOn : t.offlineOff}
          </button>

          <button
            className={`btn ${settings.enable_ai ? "btn-active-pill" : ""}`}
            onClick={() => void openAiSettingsModal()}
          >
            <Sparkles size={14} />
            {t.aiSettings}
          </button>

          <button
            className="btn"
            onClick={() =>
              void saveSettings({ ...settings, lang: settings.lang === "en" ? "vi" : "en" })
            }
          >
            <Globe size={14} />
            {settings.lang.toUpperCase()}
          </button>

          <button className="btn btn-primary" disabled={scanning} onClick={() => void handlePickAndScan()}>
            <FolderOpen size={15} />
            {t.selectFolder}
          </button>
        </div>
      </header>

      <div className="workspace">
        <aside className="sidebar">
          <div className="sidebar-title">{t.recentProjects}</div>
          <div className="project-list">
            {projects.length === 0 ? (
              <div style={{ color: "var(--muted)", fontSize: 12 }}>{t.noProjects}</div>
            ) : (
              projects.map((p) => (
                <div
                  key={p.id}
                  className={`project-item ${detail?.project_id === p.id ? "active" : ""}`}
                  onClick={() => void handleSelectProject(p)}
                >
                  <div className="project-meta">
                    <div className="project-name">
                      {p.name}
                      {p.roots.length > 1 && (
                        <span
                          className="badge badge-neutral"
                          style={{ marginLeft: 6, fontSize: 10 }}
                        >
                          {p.roots.length} {t.foldersCount}
                        </span>
                      )}
                    </div>
                    <div className="project-path" title={p.root_path}>
                      {p.root_path}
                    </div>
                  </div>
                  <button
                    className="btn btn-danger"
                    style={{ padding: "4px 6px" }}
                    title="Delete"
                    onClick={(ev) => {
                      ev.stopPropagation();
                      void handleDeleteProject(p.id);
                    }}
                  >
                    <Trash2 size={13} />
                  </button>
                </div>
              ))
            )}
          </div>

          {projects.length > 0 && (
            <button className="btn btn-danger" onClick={() => void handleClearAll()}>
              <Trash2 size={14} />
              {t.clearAll}
            </button>
          )}

          <div className="sidebar-footer">
            <div>
              <strong>SecureHint</strong> v{__APP_VERSION__} · © 2026 duyntech
            </div>
            <div>
              MIT License ·{" "}
              <button className="sidebar-footer-link" onClick={() => setShowAbout(true)}>
                {t.aboutLicenses}
              </button>
            </div>
          </div>
        </aside>

        <main className="main">
          {scanning && (
            <div className="banner banner-info">
              <span>{t.scanning}</span>
              <button className="btn btn-danger" onClick={() => void handleCancelScan()}>
                <XCircle size={14} />
                {t.cancelScan}
              </button>
            </div>
          )}

          {errorMsg && <div className="banner banner-error">{errorMsg}</div>}
          {toastMsg && <div className="banner banner-info">{toastMsg}</div>}

          {!detail ? (
            <div className="empty-state">
              <img src={logoSvg} alt="SecureHint" style={{ height: 54, opacity: 0.92 }} />
              <div style={{ maxWidth: 420 }}>{t.noProjects}</div>
              <button
                className="btn btn-primary"
                disabled={scanning}
                onClick={() => void handlePickAndScan()}
              >
                <FolderOpen size={15} />
                {t.selectFolder}
              </button>
            </div>
          ) : (
            <>
              {detail.status === "partial" && (
                <div className="banner banner-warn">
                  <span>
                    <AlertTriangle size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
                    {t.incompleteBanner}
                  </span>
                </div>
              )}

              {detail.rules_version_changed && (
                <div className="banner banner-info">{t.rulesChangedBanner}</div>
              )}

              {detail.walk.project_scanner_configs.length > 0 && (
                <div className="banner banner-info">
                  <span>
                    {t.untrustedConfigBanner}{" "}
                    <code>{detail.walk.project_scanner_configs.join(", ")}</code>
                  </span>
                </div>
              )}

              <div className="toolbar">
                <div>
                  <strong>{detail.project_name}</strong>
                  <div className="scanner-strip" style={{ marginTop: 6 }}>
                    {detail.project_roots.map((r) => (
                      <span key={r.id} className="scanner-pill" title={r.root_path}>
                        <strong>{r.label}</strong>
                        <span style={{ color: "var(--muted)", maxWidth: 220, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          {r.root_path}
                        </span>
                        {detail.project_roots.length > 1 && (
                          <button
                            style={{
                              border: "none",
                              background: "transparent",
                              color: "var(--muted)",
                              cursor: "pointer",
                              padding: "0 2px",
                            }}
                            disabled={scanning}
                            title="Remove folder"
                            onClick={() => void handleRemoveFolderFromProject(r.id)}
                          >
                            ×
                          </button>
                        )}
                      </span>
                    ))}
                  </div>
                </div>
                <div className="topbar-actions">
                  <button
                    className="btn"
                    disabled={scanning}
                    onClick={() => void handleAddFolderToProject()}
                  >
                    {t.addFolder}
                  </button>
                  <button
                    className="btn"
                    disabled={scanning}
                    onClick={() => void runScanOnProject(detail.project_id)}
                  >
                    <RefreshCw size={14} />
                    {t.rescan}
                  </button>
                  <button className="btn" onClick={() => void handleExport("markdown")}>
                    <Download size={14} />
                    {t.exportMd}
                  </button>
                  <button className="btn" onClick={() => void handleExport("html")}>
                    <Download size={14} />
                    {t.exportHtml}
                  </button>
                  <button className="btn" onClick={() => void handleExport("json")}>
                    <Download size={14} />
                    {t.exportJson}
                  </button>
                </div>
              </div>

              <div className="kpi-strip">
                {(["critical", "high", "medium", "low", "info"] as Severity[]).map((sev) => (
                  <div
                    key={sev}
                    className={`kpi-card ${sevFilter === sev ? "active" : ""}`}
                    onClick={() => setSevFilter(sevFilter === sev ? "all" : sev)}
                  >
                    <span className="kpi-label">{sev}</span>
                    <span className="kpi-count" style={{ color: `var(--${sev})` }}>
                      {severityCounts[sev]}
                    </span>
                  </div>
                ))}
              </div>

              <div className="scanner-strip">
                {detail.scanner_runs.map((r) => (
                  <div
                    key={r.source}
                    className={`scanner-pill ${
                      r.status === "skipped"
                        ? "skipped"
                        : r.status === "error" || r.status === "timeout"
                          ? "error"
                          : ""
                    }`}
                  >
                    <strong>{r.source}</strong>
                    <span>
                      {r.status === "skipped"
                        ? `${t.skippedNotChecked}${r.reason ? ` (${r.reason})` : ""}`
                        : `${r.status} (${r.duration_ms}ms)`}
                    </span>
                  </div>
                ))}
              </div>

              <div className="toolbar">
                <div className="filters">
                  <select
                    value={sevFilter}
                    onChange={(e) => setSevFilter(e.target.value as Severity | "all")}
                  >
                    <option value="all">{t.allSeverities}</option>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                    <option value="info">Info</option>
                  </select>

                  <select
                    value={confFilter}
                    onChange={(e) => setConfFilter(e.target.value as Confidence | "all")}
                  >
                    <option value="all">{t.allConfidence}</option>
                    <option value="confirmed">{t.confirmed}</option>
                    <option value="needs_review">{t.needsReview}</option>
                  </select>

                  {detail.project_roots.length > 1 && (
                    <select
                      value={repoFilter}
                      onChange={(e) => setRepoFilter(e.target.value)}
                    >
                      <option value="all">{t.allRepos}</option>
                      {detail.project_roots.map((r) => (
                        <option key={r.id} value={r.label}>
                          [{r.label}]
                        </option>
                      ))}
                    </select>
                  )}

                  <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 13 }}>
                    <input
                      type="checkbox"
                      checked={showHidden}
                      onChange={(e) => setShowHidden(e.target.checked)}
                    />
                    {t.showHidden}
                  </label>
                </div>
                <span style={{ color: "var(--muted)", fontSize: 12 }}>
                  {t.findings}: {filteredFindings.length} / {detail.findings.length}
                  {listItems.length !== filteredFindings.length &&
                    ` · ${listItems.length} ${t.items}`}
                </span>
              </div>

              <div className="split-view">
                <div className="card">
                  {listItems.length === 0 ? (
                    <div className="empty-state">{t.noFindings}</div>
                  ) : (
                    listItems.map((item) => {
                      if (item.kind === "dependency") {
                        const g = item.group;
                        const isSelected =
                          selectedGroup?.key === g.key || selectedFindingGroup?.key === g.key;
                        const newCount = g.findings.filter((f) => f.diff_status === "new").length;
                        return (
                          <div
                            key={g.key}
                            className={`finding-row ${isSelected ? "selected" : ""}`}
                            onClick={() => {
                              setSelectedId(g.key);
                              setRawLines(null);
                            }}
                          >
                            <div className="badges">
                              <span className={`badge sev-${g.maxSeverity}`}>{g.maxSeverity}</span>
                              <span className="badge badge-neutral">
                                {g.findings.length} {t.advisories}
                              </span>
                              {g.isDev === true && (
                                <span className="badge badge-neutral">{t.devBadge}</span>
                              )}
                              {newCount > 0 && (
                                <span className="badge badge-neutral">
                                  new{newCount < g.findings.length ? ` ×${newCount}` : ""}
                                </span>
                              )}
                            </div>
                            <div style={{ fontWeight: 600 }}>
                              {g.packageName}@{g.version}
                            </div>
                            <div style={{ fontSize: 12, color: "var(--muted)" }}>
                              {g.lockfile}
                              {g.isDirect === true
                                ? ` · ${t.directDep}`
                                : g.isDirect === false
                                  ? ` · ${t.transitiveDep}`
                                  : ""}
                            </div>
                          </div>
                        );
                      }
                      const f = item.finding;
                      return (
                      <div
                        key={f.id}
                        className={`finding-row ${selectedFinding?.id === f.id ? "selected" : ""}`}
                        onClick={() => {
                          setSelectedId(f.id);
                          setRawLines(null);
                        }}
                      >
                        <div className="badges">
                          <span className={`badge sev-${f.severity}`}>{f.severity}</span>
                          <span className="badge badge-neutral">
                            {f.confidence === "confirmed" ? t.confirmed : t.needsReview}
                          </span>
                          <span className="badge badge-neutral">{f.diff_status}</span>
                          <span className="badge badge-neutral">git: {f.git_context}</span>
                          {f.user_state !== "open" && (
                            <span className="badge badge-neutral">{f.user_state}</span>
                          )}
                        </div>
                        <div style={{ fontWeight: 600 }}>
                          {f.guidance?.title ?? f.rule_id}
                        </div>
                        <div style={{ fontSize: 12, color: "var(--muted)" }}>
                          {f.location.rel_path}
                          {f.location.line_start ? `:${f.location.line_start}` : ""}
                        </div>
                      </div>
                      );
                    })
                  )}
                </div>

                <div className="card">
                  {selectedGroup ? (
                    <DependencyGroupDetail
                      group={selectedGroup}
                      t={t}
                      overrideHint={overrideHint(selectedGroup.lockfile)}
                      onOpenAdvisory={(id) => {
                        setSelectedId(id);
                        setRawLines(null);
                      }}
                      onApplyState={(state) =>
                        void handleUpdateGroupState(
                          selectedGroup.findings.filter((f) =>
                            state === "open" ? f.user_state !== "open" : f.user_state === "open"
                          ),
                          state
                        )
                      }
                    />
                  ) : !selectedFinding ? (
                    <div className="empty-state">{t.selectFindingHint}</div>
                  ) : (
                    <>
                      {selectedFindingGroup && (
                        <button
                          type="button"
                          className="link-button"
                          onClick={() => {
                            setSelectedId(selectedFindingGroup.key);
                            setRawLines(null);
                          }}
                        >
                          ← {t.backToPackage}: {selectedFindingGroup.packageName}@
                          {selectedFindingGroup.version} ({selectedFindingGroup.findings.length}{" "}
                          {t.advisories})
                        </button>
                      )}
                      <div className="badges">
                        <span className={`badge sev-${selectedFinding.severity}`}>
                          {selectedFinding.severity}
                        </span>
                        <span className="badge badge-neutral">{selectedFinding.rule_id}</span>
                        <span className="badge badge-neutral">
                          {selectedFinding.detected_by.join(" + ")}
                        </span>
                      </div>

                      <h3 style={{ margin: "6px 0" }}>
                        {selectedFinding.guidance?.title ?? selectedFinding.rule_id}
                      </h3>
                      <div style={{ fontSize: 12, color: "var(--muted)" }}>
                        {selectedFinding.location.rel_path}
                        {selectedFinding.location.line_start
                          ? `:${selectedFinding.location.line_start}`
                          : ""}
                      </div>

                      <div className="section-label">{t.severityReason}</div>
                      <div>{selectedFinding.severity_reason}</div>

                      {selectedFinding.dependency_meta && (
                        <div style={{ marginTop: 10, fontSize: 13 }}>
                          <div>
                            <strong>
                              {selectedFinding.dependency_meta.package_name}@
                              {selectedFinding.dependency_meta.installed_version}
                            </strong>{" "}
                            ({selectedFinding.dependency_meta.vuln_id})
                          </div>
                          <div>
                            {t.fixedVersion}:{" "}
                            <code>
                              {selectedFinding.dependency_meta.fixed_version ?? t.noFixedVersion}
                            </code>
                          </div>
                          <div style={{ color: "var(--muted)", fontSize: 12 }}>
                            {selectedFinding.dependency_meta.is_direct === true
                              ? t.directDep
                              : selectedFinding.dependency_meta.is_direct === false
                                ? t.transitiveDep
                                : ""}
                            {selectedFinding.dependency_meta.is_dev ? ` · ${t.devDep}` : ""}
                          </div>
                          {selectedFinding.dependency_meta.introduced_by.length > 0 && (
                            <div style={{ fontSize: 12, marginTop: 4 }}>
                              {t.introducedBy}:{" "}
                              <code>
                                {selectedFinding.dependency_meta.introduced_by
                                  .map((c) => c.join(" → "))
                                  .join(" | ")}
                              </code>
                            </div>
                          )}
                        </div>
                      )}

                      {selectedFinding.location.redacted_snippet && (
                        <>
                          <div className="section-label">Snippet</div>
                          <div className="code-block">
                            {selectedFinding.location.redacted_snippet}
                          </div>
                          {selectedFinding.location.line_start && (
                            <div style={{ marginTop: 6 }}>
                              <button
                                className="btn"
                                onClick={() => void handleToggleRawSource(selectedFinding)}
                              >
                                {rawLines ? <EyeOff size={14} /> : <Eye size={14} />}
                                {rawLines ? t.hideRawSource : t.viewRawSource}
                              </button>
                            </div>
                          )}
                          {rawLines && (
                            <div style={{ marginTop: 8 }}>
                              <div style={{ fontSize: 11, color: "#9a3412", marginBottom: 4 }}>
                                {t.rawSourceWarning}
                              </div>
                              <div className="code-block">{rawLines.join("\n")}</div>
                            </div>
                          )}
                        </>
                      )}

                      {selectedFinding.guidance && (
                        <>
                          <div className="section-label">{t.impact}</div>
                          <div>{selectedFinding.guidance.impact}</div>

                          <div className="section-label">{t.remediation}</div>
                          <ol className="remediation-list">
                            {selectedFinding.guidance.remediation.map((step, idx) => (
                              <li key={idx}>{step}</li>
                            ))}
                          </ol>
                          {selectedFinding.guidance.revoke_url && (
                            <div style={{ marginTop: 8, fontSize: 12 }}>
                              {t.revokeKey}: <code>{selectedFinding.guidance.revoke_url}</code>
                            </div>
                          )}
                        </>
                      )}

                      <div className="topbar-actions" style={{ marginTop: 14, flexWrap: "wrap" }}>
                        {settings.enable_ai && !settings.offline_mode && (
                          <button
                            className="btn btn-primary"
                            onClick={() => void handleOpenAiPreview(selectedFinding)}
                          >
                            <Sparkles size={14} />
                            {t.checkWithAi}
                          </button>
                        )}
                        {selectedFinding.user_state === "open" ? (
                          <>
                            <button
                              className="btn"
                              onClick={() => void handleUpdateState(selectedFinding, "resolved")}
                            >
                              {t.markResolved}
                            </button>
                            <button
                              className="btn"
                              onClick={() =>
                                void handleUpdateState(selectedFinding, "false_positive")
                              }
                            >
                              {t.markFalsePositive}
                            </button>
                            <button
                              className="btn"
                              onClick={() =>
                                void handleUpdateState(selectedFinding, "accepted_risk")
                              }
                            >
                              {t.markAcceptedRisk}
                            </button>
                          </>
                        ) : (
                          <button
                            className="btn"
                            onClick={() => void handleUpdateState(selectedFinding, "open")}
                          >
                            {t.reopen}
                          </button>
                        )}
                      </div>

                      {aiAdvice && (
                        <div className="banner banner-info" style={{ flexDirection: "column", alignItems: "flex-start", marginTop: 12 }}>
                          <strong>
                            {t.aiAdviceHeader} ({aiAdvice.provider} / {aiAdvice.model})
                          </strong>
                          <div style={{ whiteSpace: "pre-wrap", fontSize: 13 }}>
                            {aiAdvice.advice_markdown}
                          </div>
                          <div style={{ fontSize: 11, color: "var(--muted)" }}>
                            {aiAdvice.disclaimer}
                          </div>
                        </div>
                      )}
                    </>
                  )}
                </div>
              </div>

              <div className="footer-panels">
                <div className="card">
                  <div className="sidebar-title">{t.scannedScope}</div>
                  <div style={{ fontSize: 12, marginTop: 6 }}>
                    {t.filesScanned}: <strong>{detail.walk.total_target_files}</strong> ·{" "}
                    {t.lockfilesFound}: <strong>{detail.walk.lockfiles.length}</strong>
                  </div>
                  <div style={{ fontSize: 12, color: "var(--muted)", marginTop: 4 }}>
                    {t.skippedSummary}: &gt;1MB={detail.walk.skipped.too_large}, binary=
                    {detail.walk.skipped.binary_files}, minified={detail.walk.skipped.minified_files}
                    , symlinks={detail.walk.skipped.symlinks}
                  </div>
                </div>

                <div className="card">
                  <div className="sidebar-title">
                    {t.changesSincePrev} ({detail.missing_findings.length})
                  </div>
                  <div style={{ fontSize: 12, marginTop: 6 }}>
                    {detail.missing_findings.length === 0 ? (
                      <span style={{ color: "var(--muted)" }}>—</span>
                    ) : (
                      detail.missing_findings.slice(0, 6).map((m) => (
                        <div key={m.fingerprint}>
                          <strong>
                            [{m.status === "fixed" ? t.fixed : t.unverified}]
                          </strong>{" "}
                          {m.finding.rule_id} ({m.finding.location.rel_path})
                          {m.reason ? ` — ${m.reason}` : ""}
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>
            </>
          )}
        </main>
      </div>

      {showAiSettings && (
        <div className="modal-backdrop" onClick={() => setShowAiSettings(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3 style={{ margin: 0, color: "var(--brand-900)" }}>{t.aiModalTitle}</h3>
              <button className="modal-close" onClick={() => setShowAiSettings(false)}>
                ×
              </button>
            </div>

            <label className="modal-toggle-card">
              <input
                type="checkbox"
                checked={settings.enable_ai}
                onChange={(e) => void saveSettings({ ...settings, enable_ai: e.target.checked })}
              />
              <span>{t.aiEnableLabel}</span>
            </label>

            <div className="modal-grid-2">
              <div className="modal-field">
                <div className="section-label">{t.aiProvider}</div>
                <select
                  value={settings.ai_provider}
                  onChange={async (e) => {
                    const p = e.target.value as "openai" | "anthropic" | "gemini";
                    const defaultModel =
                      p === "openai"
                        ? "gpt-4o-mini"
                        : p === "anthropic"
                          ? "claude-3-5-sonnet-latest"
                          : "gemini-2.5-flash";
                    await saveSettings({ ...settings, ai_provider: p, ai_model: defaultModel });
                    const has = await invoke<boolean>("has_ai_api_key", { provider: p });
                    setAiKeySaved(has);
                  }}
                >
                  <option value="openai">OpenAI</option>
                  <option value="anthropic">Anthropic</option>
                  <option value="gemini">Google Gemini</option>
                </select>
              </div>

              <div className="modal-field">
                <div className="section-label">{t.aiModel}</div>
                <input
                  type="text"
                  value={settings.ai_model}
                  onChange={(e) => void saveSettings({ ...settings, ai_model: e.target.value })}
                />
              </div>
            </div>

            <div className="modal-field">
              <div className="section-label">{t.aiApiKey}</div>
              <div>
                <span
                  className={`badge ${aiKeySaved ? "sev-low" : "badge-neutral"}`}
                  style={{ textTransform: "none" }}
                >
                  {aiKeySaved ? t.aiKeyStored : t.aiKeyNotStored}
                </span>
              </div>
              <div className="modal-key-row">
                <input
                  type="password"
                  placeholder="sk-..."
                  value={aiKeyInput}
                  onChange={(e) => setAiKeyInput(e.target.value)}
                />
                <button
                  className="btn btn-primary"
                  disabled={!aiKeyInput.trim()}
                  onClick={() => void handleSaveAiKey()}
                >
                  {t.saveKey}
                </button>
                {aiKeySaved && (
                  <button className="btn btn-danger" onClick={() => void handleDeleteAiKey()}>
                    {t.deleteKey}
                  </button>
                )}
              </div>
            </div>

            <div className="modal-footer">
              <button className="btn" onClick={() => setShowAiSettings(false)}>
                {t.close}
              </button>
            </div>
          </div>
        </div>
      )}

      {aiPreview && (
        <div className="modal-backdrop" onClick={() => !aiLoading && setAiPreview(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3 style={{ margin: 0, color: "var(--brand-900)" }}>{t.aiPreviewTitle}</h3>
              <button
                className="modal-close"
                disabled={aiLoading}
                onClick={() => setAiPreview(null)}
              >
                ×
              </button>
            </div>
            <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12, color: "#9a3412" }}>
              {aiPreview.warnings.map((w, idx) => (
                <li key={idx}>{w}</li>
              ))}
            </ul>
            <textarea
              value={aiEditedPayload}
              onChange={(e) => setAiEditedPayload(e.target.value)}
            />
            <div className="modal-footer">
              <button className="btn" disabled={aiLoading} onClick={() => setAiPreview(null)}>
                {t.close}
              </button>
              <button
                className="btn btn-primary"
                disabled={aiLoading}
                onClick={() => void handleConfirmSendAi()}
              >
                {aiLoading ? t.sendingAi : t.confirmSendAi}
              </button>
            </div>
          </div>
        </div>
      )}

      {showAbout && (
        <div className="modal-backdrop" onClick={() => setShowAbout(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3 style={{ margin: 0, color: "var(--brand-900)" }}>{t.aboutTitle}</h3>
              <button className="modal-close" onClick={() => setShowAbout(false)}>
                ×
              </button>
            </div>

            <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
              <img src={logoSvg} alt="SecureHint" style={{ height: 42 }} />
              <div>
                <div style={{ fontWeight: 700, color: "var(--brand-900)" }}>SecureHint v{__APP_VERSION__}</div>
                <div style={{ fontSize: 12, color: "var(--muted)" }}>{t.subtitle}</div>
              </div>
            </div>

            <div className="modal-field">
              <div className="section-label">{t.aboutAuthor}</div>
              <div>
                <strong>Copyright © 2026 duyntech</strong> — {t.aboutLicenseText}
              </div>
            </div>

            <div className="modal-field">
              <div className="section-label">{t.aboutRepo}</div>
              <div>
                <code>https://github.com/duyntech/secure-hint</code>
              </div>
            </div>

            <div className="modal-field">
              <div className="section-label">{t.aboutThirdParty}</div>
              <ul className="remediation-list" style={{ fontSize: 13 }}>
                <li>
                  <strong>Gitleaks v8.30.1</strong> — MIT License
                </li>
                <li>
                  <strong>OSV-Scanner v2.7.1</strong> — Apache-2.0 License
                </li>
                <li>
                  <strong>Opengrep v2.1.0</strong> — LGPL-2.1 License
                </li>
              </ul>
            </div>

            <div className="modal-footer">
              <button className="btn btn-primary" onClick={() => setShowAbout(false)}>
                {t.close}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

type UiStrings = (typeof strings)[Lang];

/** Detail panel for one vulnerable package version (all its advisories). */
function DependencyGroupDetail({
  group,
  t,
  overrideHint,
  onOpenAdvisory,
  onApplyState,
}: {
  group: DependencyGroup;
  t: UiStrings;
  overrideHint: string;
  onOpenAdvisory: (findingId: string) => void;
  onApplyState: (state: UserFindingState) => void;
}) {
  const guidance = group.findings[0]?.guidance;
  const usage =
    group.isDev === true ? t.devOnly : group.isDev === false ? t.shipsToProd : t.devProdUnknown;
  const directness =
    group.isDirect === true ? t.directDep : group.isDirect === false ? t.transitiveDep : "";
  const allOpen = group.findings.every((f) => f.user_state === "open");

  return (
    <>
      <div className="badges">
        <span className={`badge sev-${group.maxSeverity}`}>{group.maxSeverity}</span>
        <span className="badge badge-neutral">sh.dependency.vulnerable</span>
        <span className="badge badge-neutral">osv</span>
      </div>

      <h3 style={{ margin: "6px 0" }}>
        {group.packageName}@{group.version} — {group.findings.length} {t.advisories}
      </h3>
      <div style={{ fontSize: 12, color: "var(--muted)" }}>
        {group.lockfile}
        {directness && ` · ${directness}`} · {usage}
      </div>

      {group.introducedBy.length > 0 && (
        <div style={{ fontSize: 12, marginTop: 8 }}>
          {t.introducedBy}:{" "}
          <code>{group.introducedBy.map((c) => c.join(" → ")).join(" | ")}</code>
        </div>
      )}

      <div className="section-label">{t.upgradeTo}</div>
      {group.recommendedFix ? (
        <div>
          <code>{group.recommendedFix}</code>{" "}
          {group.breakingUpgrade === true ? (
            <span className="upgrade-warning">
              ⚠️ {t.majorUpgradeWarn.replace("{line}", majorLine(group.version))}
            </span>
          ) : group.breakingUpgrade === false ? (
            <span style={{ color: "var(--muted)" }}>— {t.sameLine}</span>
          ) : null}
        </div>
      ) : (
        <div className="upgrade-warning">{t.noFixAny}</div>
      )}
      {group.recommendedFix && group.unfixedCount > 0 && (
        <div style={{ fontSize: 12, marginTop: 4 }}>
          {t.unfixedNote.replace("{n}", String(group.unfixedCount))}
        </div>
      )}
      {group.recommendedFix && group.isDirect === false && (
        <div style={{ fontSize: 12, marginTop: 4, color: "var(--muted)" }}>
          {t.transitiveHint.replace("{hint}", overrideHint)}
        </div>
      )}

      <div className="section-label">{t.advisoryList}</div>
      <table className="advisory-table">
        <thead>
          <tr>
            <th>{t.colSeverity}</th>
            <th>{t.colAdvisory}</th>
            <th>{t.colFixed}</th>
            <th>{t.colState}</th>
          </tr>
        </thead>
        <tbody>
          {group.findings.map((f) => (
            <tr key={f.id} onClick={() => onOpenAdvisory(f.id)} title={f.severity_reason}>
              <td>
                <span className={`badge sev-${f.severity}`}>{f.severity}</span>
              </td>
              <td>
                <code>{advisoryLabel(f)}</code>
              </td>
              <td>
                <code>{f.dependency_meta?.fixed_version ?? "—"}</code>
              </td>
              <td style={{ color: "var(--muted)" }}>
                {f.diff_status}
                {f.user_state !== "open" ? ` · ${f.user_state}` : ""}
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      {guidance && (
        <>
          <div className="section-label">{t.impact}</div>
          <div>{guidance.impact}</div>
          <div className="section-label">{t.remediation}</div>
          <ol className="remediation-list">
            {guidance.remediation.map((step, idx) => (
              <li key={idx}>{step}</li>
            ))}
          </ol>
        </>
      )}

      <div className="section-label">{t.applyToPackage}</div>
      <div className="topbar-actions" style={{ flexWrap: "wrap" }}>
        <button className="btn" onClick={() => onApplyState("resolved")}>
          {t.markResolved}
        </button>
        <button className="btn" onClick={() => onApplyState("false_positive")}>
          {t.markFalsePositive}
        </button>
        <button className="btn" onClick={() => onApplyState("accepted_risk")}>
          {t.markAcceptedRisk}
        </button>
        {!allOpen && (
          <button className="btn" onClick={() => onApplyState("open")}>
            {t.reopen}
          </button>
        )}
      </div>
    </>
  );
}
