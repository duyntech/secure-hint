param(
    [switch]$UpdateChecksums
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$root = Split-Path -Parent $PSScriptRoot
$versionsPath = Join-Path $root "VERSIONS.json"
$versions = Get-Content $versionsPath -Raw | ConvertFrom-Json

$binRoot = Join-Path $root "src-tauri\resources\bin\windows-x64"
$dlDir = Join-Path $root ".securehint-tmp\downloads"
New-Item -ItemType Directory -Force -Path $binRoot | Out-Null
New-Item -ItemType Directory -Force -Path $dlDir | Out-Null

function Verify-Or-UpdateHash($filePath, $entry) {
    $hash = (Get-FileHash -Path $filePath -Algorithm SHA256).Hash.ToLower()
    if ($UpdateChecksums -or [string]::IsNullOrWhiteSpace($entry.sha256)) {
        $entry.sha256 = $hash
        Write-Host "  Pinned SHA-256: $hash"
    } elseif ($entry.sha256.ToLower() -ne $hash) {
        throw "SHA-256 mismatch for $filePath! Expected $($entry.sha256), got $hash"
    } else {
        Write-Host "  SHA-256 verified: $hash"
    }
}

# 1. Gitleaks
Write-Host "Downloading Gitleaks $($versions.scanners.gitleaks.version)..."
$glZip = Join-Path $dlDir "gitleaks.zip"
Invoke-WebRequest -Uri $versions.scanners.gitleaks.'windows-x64'.url -OutFile $glZip
Verify-Or-UpdateHash $glZip $versions.scanners.gitleaks.'windows-x64'
$glExtract = Join-Path $dlDir "gitleaks-extract"
if (Test-Path $glExtract) { Remove-Item -Recurse -Force $glExtract }
Expand-Archive -Path $glZip -DestinationPath $glExtract -Force
Copy-Item (Join-Path $glExtract "gitleaks.exe") (Join-Path $binRoot "gitleaks.exe") -Force

# 2. OSV-Scanner
Write-Host "Downloading OSV-Scanner $($versions.scanners.'osv-scanner'.version)..."
$osvExe = Join-Path $binRoot "osv-scanner.exe"
Invoke-WebRequest -Uri $versions.scanners.'osv-scanner'.'windows-x64'.url -OutFile $osvExe
Verify-Or-UpdateHash $osvExe $versions.scanners.'osv-scanner'.'windows-x64'

# 3. Opengrep (+ Windows DLLs)
Write-Host "Downloading Opengrep $($versions.scanners.opengrep.version)..."
$ogZip = Join-Path $dlDir "opengrep.zip"
Invoke-WebRequest -Uri $versions.scanners.opengrep.'windows-x64'.url -OutFile $ogZip
Verify-Or-UpdateHash $ogZip $versions.scanners.opengrep.'windows-x64'
$ogDir = Join-Path $binRoot "opengrep"
if (Test-Path $ogDir) { Remove-Item -Recurse -Force $ogDir }
New-Item -ItemType Directory -Force -Path $ogDir | Out-Null
Expand-Archive -Path $ogZip -DestinationPath $ogDir -Force
# Ensure opengrep.exe exists at opengrep/opengrep.exe (rename if named opengrep_windows_x86.exe)
$ogExe = Get-ChildItem -Path $ogDir -Filter "opengrep*.exe" -Recurse | Select-Object -First 1
if ($ogExe -and $ogExe.Name -ne "opengrep.exe") {
    Copy-Item $ogExe.FullName (Join-Path $ogDir "opengrep.exe") -Force
}

if ($UpdateChecksums) {
    $versions | ConvertTo-Json -Depth 10 | Set-Content -Path $versionsPath -Encoding UTF8
    Write-Host "Updated VERSIONS.json with pinned SHA-256 checksums."
}

Write-Host "`n=== Extracted Scanner Sizes (windows-x64) ==="
Get-ChildItem -Path $binRoot -Recurse -File | ForEach-Object {
    $rel = $_.FullName.Substring($binRoot.Length + 1)
    $mb = [math]::Round($_.Length / 1MB, 2)
    Write-Host ("  {0,-45} {1,8} MB" -f $rel, $mb)
}
$totalMb = [math]::Round(((Get-ChildItem -Path $binRoot -Recurse -File | Measure-Object -Property Length -Sum).Sum / 1MB), 2)
Write-Host ("  TOTAL: {0} MB" -f $totalMb)
