# Third-Party Licenses & Notices

SecureHint bundles the following open-source scanner binaries as standalone executables invoked via child processes (unmodified, not linked into the SecureHint application binary):

1. **Gitleaks** — Version `v8.30.1`
   - License: MIT (`GITLEAKS-LICENSE-MIT.txt`)
   - Source: https://github.com/gitleaks/gitleaks/tree/v8.30.1
   - Note: Global secret redaction regex patterns in `securehint-core` (`redactor.rs`) include patterns adapted from Gitleaks' MIT-licensed default configuration.

2. **OSV-Scanner** — Version `v2.7.1`
   - License: Apache-2.0 (`OSV-SCANNER-LICENSE-APACHE-2.0.txt`)
   - Source: https://github.com/google/osv-scanner/tree/v2.7.1

3. **Opengrep** — Version `v2.1.0`
   - License: LGPL-2.1 (`OPENGREP-LICENSE-LGPL-2.1.txt`)
   - Source: https://github.com/opengrep/opengrep/tree/v2.1.0
   - Note: Distributed unmodified as a standalone binary with its required Windows runtime DLLs. All SAST/config rules shipped by SecureHint (`rules/` and `rules-privacy/`) are authored independently by SecureHint and do not copy rules from the Semgrep Rules Registry.
