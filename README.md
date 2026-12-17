# SecureHint

**SecureHint** is a local-first desktop security scanner built with **Tauri 2**, **Rust**, and **React/TypeScript**. It helps developers and small teams find, understand, and fix security issues in web applications—especially fast-moving or AI-assisted (*vibe-coded*) JavaScript/TypeScript projects—without uploading source code to any cloud service.

## Key Features (v0.2)

- **100% Local-First & Offline Mode:** Source code never leaves your machine. Toggle **Offline Mode** to block all outbound network calls (including OSV dependency lookups and Check with AI); skipped scanners are explicitly shown as *Skipped / Not checked* rather than *0 issues*.
- **Multi-Root Projects (FE + BE):** Group multiple repositories or folders (e.g., frontend + backend) into a single project. Each folder is scanned independently with its own Git context, framework detection, and lockfile graph, then merged into one unified report.
- **Multi-Engine Scanning:**
  - **Secrets ([Gitleaks](https://github.com/gitleaks/gitleaks)):** Scans working directories (no Git required) with `--redact` and pure-Rust Git context classification (`tracked`, `untracked`, `ignored`, `not_git`), plus an opt-in **Git History** scan (`--git-history` / topbar toggle) to uncover previously committed secrets.
  - **Dependencies ([OSV-Scanner](https://github.com/google/osv-scanner)):** Scans `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, and `bun.lock` with CVSS v3.1/v4.0 scoring and fix versions matched to the installed release line. For `package-lock.json` and `pnpm-lock.yaml` (including pnpm workspaces/monorepos), SecureHint also resolves direct vs. transitive dependencies, dev-only packages (downgraded one level), and `introduced_by` chains labelled with the workspace; `yarn.lock` / `bun.lock` are scanned for advisories without dev/transitive classification yet.
  - **Curated Web SAST ([Opengrep](https://github.com/opengrep/opengrep)):** Independently authored rules for Supabase `service_role` client exposure (App Router & Pages Router aware), permissive CORS with credentials, stack-trace leaks, `dangerouslySetInnerHTML`, `eval`/`new Function`, raw SQL template interpolation, and secret environment variables with a hard-coded fallback (`process.env.JWT_SECRET ?? '...'`).
  - **Native Rust Checks:** `.env*` public variable inspection (`NEXT_PUBLIC_*`/`VITE_*` with JWT `anon` vs. `service_role` decoding), ordered Supabase migration RLS tracking, Firebase Security Rules (`open-write`, `open-read`, expired test-mode detection), and Dockerfile non-root checks.
  - **Public-by-Design Allowlist:** Recognizes intentionally public frontend keys (Supabase `anon` JWT, `sb_publishable_`, Firebase web `apiKey`, Stripe/Clerk `pk_*`) as `Info` instead of false-positive Critical alerts. Obvious placeholder values and secrets in test/fixture files are downgraded (never hidden) and marked *Needs review*.
- **Zero Raw Secret Persistence:** Two-layer mandatory redaction ensures raw secrets are never written to SQLite, logs, fingerprints, or exported reports. Raw lines are only read on demand from disk via a traversal-guarded reader when you click *View raw source*.
- **Stable Fingerprinting & Scan Diff:** Tracks findings across scans (`New`, `Persisting`, `Fixed`, `Unverified`) with SQLite persistence, auto-reopens `Resolved` items if still present, and preserves `Unverified` snapshots across offline history pruning.
- **Bilingual UI & Guidance (EN / VI):** Built-in impact explanations and step-by-step remediation (always prioritizing **Revoke & Rotate** for secrets) in both English and Vietnamese.
- **Report Exports (Markdown, HTML, JSON):** Export redacted reports as Markdown, self-contained HTML, or common-schema JSON via native save dialogs. Markdown/HTML reports and the findings list group advisories per package version with the minimal upgrade target and a warning when a major upgrade is required.
- **Check with AI (Optional BYOK, off by default):** Bring your own API key (OpenAI, Anthropic, or Google Gemini) stored securely in **Windows Credential Manager / macOS Keychain** (never in SQLite, logs, or plaintext config). Requires reviewing and approving the minimal redacted payload before every request, is strictly blocked in Offline Mode, and never auto-modifies source code.
- **Optional `PDPL / Privacy Signals` Pack:** Opt-in rule pack (off by default) highlighting third-party SDKs, cross-border endpoints, PII in logs/error trackers, tracking pixels, insecure HTTP, cookie flags, and sensitive `localStorage`, plus a handover appendix for Markdown/JSON exports.

## Project Structure

```text
secure-hint/
├── crates/
│   ├── securehint-core/   # Shared Rust engine (walker, git_ctx, scanners, native_checks, redactor, normalizer, fingerprint, dedup, SQLite store, exporter)
│   └── securehint-cli/    # Headless CLI wrapper for local scans and automated tests
├── src-tauri/             # Tauri 2 desktop shell (minimal capabilities, strict CSP, IPC commands)
├── src/                   # React + TypeScript + Vite frontend (EN/VI)
├── rules/                 # Bundled Opengrep YAML rules (core v0.1)
├── rules-privacy/         # Optional PDPL / Privacy Signals Opengrep YAML rules
├── guidance/              # Static bilingual remediation guides (en/rules.json, vi/rules.json)
├── scanner-config/        # Bundled scanner configs overriding untrusted project configs
├── scripts/               # Scanner binary download & SHA-256 verification script
├── THIRD_PARTY_LICENSES/  # Bundled open-source scanner license texts & notices
└── VERSIONS.json          # Pinned scanner versions & SHA-256 checksums
```

## Getting Started

### Prerequisites

- **Rust** (stable toolchain) & **Cargo**
- **Node.js** 20+ & **npm**
- **Windows x64** (or macOS with corresponding scanner binaries)

### 1. Fetch Pinned Scanner Binaries (Windows x64)

Scanner binaries are not committed to Git. Download and verify them against `VERSIONS.json`:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/fetch-scanners.ps1
```

### 2. Install Frontend Dependencies & Run in Dev Mode

```powershell
npm install
npm run tauri dev
```

### 3. Run Automated Tests

```powershell
cargo test -p securehint-core -p securehint-cli
```

### 4. Run via CLI

```powershell
cargo run -p securehint-cli -- path/to/project --lang en
# Optional flags: --offline, --pdpl, --git-history, --json, --db ./scan.db, --export-md ./report.md, --export-json ./report.json
```

### 5. Build Desktop Installers

```powershell
npm run tauri build
```

Installers are generated under `target/release/bundle/`.

## Security & Trust Model

- Scanned projects, their config files (`.gitleaks.toml`, `.gitleaksignore`, `osv-scanner.toml`, `.semgrepignore`), and scanner outputs are all treated as **untrusted input**.
- SecureHint never executes code from the scanned repository and runs scanners inside isolated temporary working directories with strict timeouts, file limits, and bounded output reads.
- Tauri frontend capabilities grant `core:default` only (no `fs` or `shell` plugin exposure).

## Third-Party Licenses

SecureHint is licensed under the **MIT License**. Bundled standalone scanner binaries retain their respective open-source licenses (full texts in `THIRD_PARTY_LICENSES/`):

- **Gitleaks** (`v8.30.1`) — MIT License
- **OSV-Scanner** (`v2.7.1`) — Apache-2.0 License
- **Opengrep** (`v2.1.0`) — LGPL-2.1 License
