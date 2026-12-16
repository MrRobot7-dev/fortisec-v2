# Build the endpoint deployment zip from fortisec-stage/.
#
# Run from the repo root:
#   powershell.exe -ExecutionPolicy Bypass -File .\scripts\package-fortisec-stage.ps1
#
# Output:
#   dist\fortisec-stage.zip
#   dist\fortisec-stage.zip.sha256

[CmdletBinding()]
param(
    [string]$StageDir = "",
    [string]$OutDir = "",
    [string]$ZipName = "fortisec-stage.zip"
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
if (-not $StageDir) {
    $StageDir = Join-Path $RepoRoot "fortisec-stage"
}
if (-not $OutDir) {
    $OutDir = Join-Path $RepoRoot "dist"
}

$requiredFiles = @(
    "install-fortisec.ps1",
    "fortisec-agent.exe",
    "nssm.exe",
    "Sysmon64.exe",
    "sysmon-fortisec.xml"
)

if (-not (Test-Path $StageDir)) {
    throw "Stage directory not found: $StageDir"
}

foreach ($file in $requiredFiles) {
    $path = Join-Path $StageDir $file
    if (-not (Test-Path $path)) {
        throw "Required staged file missing: $path"
    }
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$zipPath = Join-Path $OutDir $ZipName
$hashPath = "$zipPath.sha256"

if (Test-Path $zipPath) {
    Remove-Item -Force -Path $zipPath
}
if (Test-Path $hashPath) {
    Remove-Item -Force -Path $hashPath
}

Compress-Archive -Path (Join-Path $StageDir "*") -DestinationPath $zipPath -CompressionLevel Optimal

$hash = (Get-FileHash -Algorithm SHA256 -Path $zipPath).Hash.ToLowerInvariant()
$hash | Out-File -Encoding ASCII -FilePath $hashPath

Write-Host "Created: $zipPath"
Write-Host "SHA256:  $hash"
Write-Host "Publish both files to: https://<backend>/downloads/"
