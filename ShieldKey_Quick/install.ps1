# ShieldKey_Quick - One-line PowerShell Installer (GitHub Releases API)
# Usage:
#   irm https://raw.githubusercontent.com/AndrewHonor/utils/main/ShieldKey_Quick/install.ps1 | iex

$ErrorActionPreference = "Stop"

$Repo = "AndrewHonor/utils"
$TagPrefix = "shieldkey-quick-v"
$ApiUrl = "https://api.github.com/repos/$Repo/releases"

Write-Host ""
Write-Host "  ShieldKey_Quick :: GitHub Installer" -ForegroundColor Cyan
Write-Host "  Checking latest release..." -ForegroundColor Gray

$headers = @{ "User-Agent" = "ShieldKey_Quick-Installer"; "Accept" = "application/vnd.github+json" }
$releases = Invoke-RestMethod -Uri $ApiUrl -Headers $headers -UseBasicParsing

$latest = $releases | Where-Object {
    -not $_.draft -and -not $_.prerelease -and $_.tag_name -like "$TagPrefix*"
} | Select-Object -First 1

if (-not $latest) {
    throw "No ShieldKey_Quick release found in $Repo."
}

$asset = $latest.assets | Where-Object { $_.name -eq "ShieldKey_Quick_Setup.zip" } | Select-Object -First 1
if (-not $asset) {
    throw "ShieldKey_Quick_Setup.zip not found in release $($latest.tag_name)."
}

$ver = $latest.tag_name.Substring($TagPrefix.Length)
$setupUrl = $asset.browser_download_url

$workDir = Join-Path $env:TEMP "ShieldKey_Quick_Install_$ver"
if (Test-Path $workDir) {
    Remove-Item -Recurse -Force $workDir
}
New-Item -ItemType Directory -Force -Path $workDir | Out-Null

$zipPath = Join-Path $workDir "ShieldKey_Quick_Setup.zip"
Write-Host "  Downloading ShieldKey_Quick v$ver..." -ForegroundColor Cyan
Invoke-WebRequest -Uri $setupUrl -OutFile $zipPath -UseBasicParsing

if ($asset.digest -and $asset.digest.StartsWith("sha256:")) {
    $expectedSha = $asset.digest.Substring(7).ToLower()
    $actualSha = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLower()
    if ($actualSha -ne $expectedSha) {
        throw "SHA-256 mismatch! Expected $expectedSha, got $actualSha"
    }
    Write-Host "  SHA-256 verified." -ForegroundColor Green
}

$extractDir = Join-Path $workDir "pkg"
Write-Host "  Extracting package..." -ForegroundColor Gray
Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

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
