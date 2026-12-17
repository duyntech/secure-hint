import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { readFileSync } from "node:fs";

// Single source of truth for the app version shown in the UI (kept in sync with
// Cargo.toml / tauri.conf.json when bumping releases).
const pkg = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")) as {
  version: string;
};

// On Windows, a lower-case drive letter in the working directory (e.g. "d:\secure-hint")
// makes Vite's HTML inline-proxy cache miss ("No matching HTML proxy module found"), which
// breaks `npm run build` / `tauri build`. Normalize the drive letter for the project root.
const root = process.cwd().replace(/^[a-z]:/, (drive) => drive.toUpperCase());

export default defineConfig({
  root,
  plugins: [react()],
  clearScreen: false,
  define: {
    __APP_VERSION__: JSON.stringify(pkg.version),
  },
  server: {
    port: 1420,
    strictPort: true,
  },
});
