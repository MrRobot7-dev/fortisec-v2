# Build a clean server-source zip for uploading FortiSec without GitHub.
#
# This package intentionally excludes local secrets and generated/runtime data:
# .env, venvs, Docker volumes, logs, dist/, fortisec-stage/, and caches.
#
# Run from the repo root:
#   powershell.exe -ExecutionPolicy Bypass -File .\scripts\package-server-source.ps1
#
# Output:
#   dist\fortisec-v2-server-source.zip

[CmdletBinding()]
param(
    [string]$OutDir = "",
    [string]$ZipName = "fortisec-v2-server-source.zip"
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) {
    $OutDir = Join-Path $RepoRoot "dist"
}

$StageRoot = Join-Path $OutDir "_server_source_stage"
$StageProject = Join-Path $StageRoot "fortisec-v2"
$ZipPath = Join-Path $OutDir $ZipName

if (Test-Path $StageRoot) {
    Remove-Item -Recurse -Force -Path $StageRoot
}
if (Test-Path $ZipPath) {
    Remove-Item -Force -Path $ZipPath
}

New-Item -ItemType Directory -Force -Path $StageProject | Out-Null

$topLevelItems = @(
    "agent",
    "backend",
    "demo",
    "docs",
    "installer",
    "scripts",
    ".gitignore",
    "docker-compose.yml",
    "README.md"
)

foreach ($item in $topLevelItems) {
    $src = Join-Path $RepoRoot $item
    if (Test-Path $src) {
        Copy-Item -Path $src -Destination $StageProject -Recurse -Force
    }
}

$removePatterns = @(
    ".env",
    ".env.*",
    "__pycache__",
    "*.pyc",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "venv",
    ".venv",
    "env",
    "*.log",
    "*.zip",
    "*.key",
    "*.crt",
    "*.pfx",
    "*.p12",
    "corp-ca.pem"
)

foreach ($pattern in $removePatterns) {
    Get-ChildItem -Path $StageProject -Recurse -Force -Filter $pattern -ErrorAction SilentlyContinue |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
}

Compress-Archive -Path $StageProject -DestinationPath $ZipPath -CompressionLevel Optimal
Remove-Item -Recurse -Force -Path $StageRoot

Write-Host "Created: $ZipPath"
Write-Host "Upload this to the server, then unzip under /opt/fortisec"
