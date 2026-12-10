# ShieldKey_Quick - One-line PowerShell Installer (GitHub channel)
# Usage:
#   irm https://raw.githubusercontent.com/AndrewHonor/utils/main/ShieldKey_Quick/install.ps1 | iex

$ErrorActionPreference = "Stop"

$Repo = "AndrewHonor/utils"
$VersionUrl = "https://raw.githubusercontent.com/$Repo/main/ShieldKey_Quick/version.json"

Write-Host ""
Write-Host "  ShieldKey_Quick :: GitHub Installer" -ForegroundColor Cyan
Write-Host "  Checking latest version..." -ForegroundColor Gray

$meta = Invoke-RestMethod -Uri $VersionUrl -UseBasicParsing
$ver = $meta.version
$setupUrl = $meta.setup_url
$expectedSha = $meta.setup_sha256

if (-not $setupUrl) {
    throw "version.json does not contain setup_url. Release may not be published yet."
}

$workDir = Join-Path $env:TEMP "ShieldKey_Quick_Install_$ver"
if (Test-Path $workDir) {
    Remove-Item -Recurse -Force $workDir
}
New-Item -ItemType Directory -Force -Path $workDir | Out-Null

$zipPath = Join-Path $workDir "ShieldKey_Quick_Setup.zip"
Write-Host "  Downloading ShieldKey_Quick v$ver..." -ForegroundColor Cyan
Invoke-WebRequest -Uri $setupUrl -OutFile $zipPath -UseBasicParsing

if ($expectedSha) {
    $actualSha = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLower()
    if ($actualSha -ne $expectedSha.ToLower()) {
        throw "SHA-256 mismatch! Expected $expectedSha, got $actualSha"
    }
    Write-Host "  SHA-256 verified." -ForegroundColor Green
}

$extractDir = Join-Path $workDir "pkg"
Write-Host "  Extracting package..." -ForegroundColor Gray
Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

# Pre-configure GitHub update channel for fresh installs
$appDataDir = Join-Path $env:APPDATA "ShieldKey_Quick"
$settingsPath = Join-Path $appDataDir "settings.json"
if (-not (Test-Path $settingsPath)) {
    New-Item -ItemType Directory -Force -Path $appDataDir | Out-Null
    @{ update_url = $VersionUrl } | ConvertTo-Json | Set-Content -Path $settingsPath -Encoding UTF8
}

$pkgRoot = $extractDir
if (Test-Path (Join-Path $extractDir "ShieldKey_Quick_Setup\src\installer_gui.py")) {
    $pkgRoot = Join-Path $extractDir "ShieldKey_Quick_Setup"
}

$pythonw = Join-Path $pkgRoot "runtime\pythonw.exe"
$installerPy = Join-Path $pkgRoot "src\installer_gui.py"

if (-not (Test-Path $pythonw) -or -not (Test-Path $installerPy)) {
    throw "Invalid setup archive structure."
}

Write-Host "  Launching graphical installer (UAC may prompt)..." -ForegroundColor Green
Start-Process -FilePath $pythonw -ArgumentList "`"$installerPy`"" -WorkingDirectory $pkgRoot
