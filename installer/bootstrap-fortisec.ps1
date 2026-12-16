# FortiSec endpoint bootstrapper.
#
# Downloads the staged FortiSec installer package from the backend, expands it,
# then runs install-fortisec.ps1 locally. This is meant for lab deployment when
# there is no Group Policy: an operator can run one command per endpoint from an
# elevated PowerShell window.
#
# Example:
#   powershell.exe -ExecutionPolicy Bypass -File .\bootstrap-fortisec.ps1 `
#       -BackendUrl https://edr.lab.local `
#       -StageZipUrl https://edr.lab.local/downloads/fortisec-stage.zip

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [string]$BackendUrl,

    [string]$StageZipUrl = "",
    [string]$WorkDir = "C:\ProgramData\FortiSecDeploy",
    [string]$ExpectedSha256 = "",
    [string]$CorporateCAPath = "",
    [switch]$SkipSysmon,
    [switch]$SkipHardening
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Log {
    param([string]$Msg, [string]$Level = "INFO")
    $ts = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssZ")
    $line = "[$ts] [$Level] $Msg"
    Write-Host $line
    try { Add-Content -Path $BootstrapLog -Value $line -ErrorAction SilentlyContinue } catch {}
}

if (-not (Test-Admin)) {
    throw "Must run from an elevated PowerShell window."
}

$BackendUrl = $BackendUrl.TrimEnd("/")
if (-not $StageZipUrl) {
    $StageZipUrl = "$BackendUrl/downloads/fortisec-stage.zip"
}

New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$BootstrapLog = Join-Path $WorkDir "bootstrap.log"
$ZipPath = Join-Path $WorkDir "fortisec-stage.zip"
$StageDir = Join-Path $WorkDir "stage"

Log "FortiSec bootstrap starting"
Log "BackendUrl=$BackendUrl"
Log "StageZipUrl=$StageZipUrl"

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
} catch {}

Log "Downloading stage package"
Invoke-WebRequest -Uri $StageZipUrl -OutFile $ZipPath -UseBasicParsing

if ($ExpectedSha256) {
    $actualHash = (Get-FileHash -Algorithm SHA256 -Path $ZipPath).Hash.ToLowerInvariant()
    $expectedHash = $ExpectedSha256.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "SHA256 mismatch for $ZipPath. Expected $expectedHash, got $actualHash"
    }
    Log "Stage package SHA256 verified: $actualHash"
}

if (Test-Path $StageDir) {
    Log "Removing previous extracted stage"
    Remove-Item -Recurse -Force -Path $StageDir
}
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

Log "Expanding stage package"
Expand-Archive -Path $ZipPath -DestinationPath $StageDir -Force

$installer = Join-Path $StageDir "install-fortisec.ps1"
if (-not (Test-Path $installer)) {
    $installer = Get-ChildItem -Path $StageDir -Recurse -Filter "install-fortisec.ps1" |
        Select-Object -First 1 -ExpandProperty FullName
}
if (-not $installer) {
    throw "install-fortisec.ps1 was not found after extracting $ZipPath"
}

$installerDir = Split-Path -Parent $installer
$agentBinary = Join-Path $installerDir "fortisec-agent.exe"
$sysmonExe = Join-Path $installerDir "Sysmon64.exe"
$sysmonConfig = Join-Path $installerDir "sysmon-fortisec.xml"

foreach ($required in @($agentBinary, $sysmonExe, $sysmonConfig)) {
    if (-not (Test-Path $required)) {
        throw "Required staged file missing: $required"
    }
}

$installArgs = @(
    "-NoProfile",
    "-ExecutionPolicy", "Bypass",
    "-File", $installer,
    "-BackendUrl", $BackendUrl,
    "-AgentBinary", $agentBinary,
    "-SysmonExe", $sysmonExe,
    "-SysmonConfig", $sysmonConfig
)

if ($CorporateCAPath) {
    $installArgs += @("-CorporateCAPath", $CorporateCAPath)
}
if ($SkipSysmon) {
    $installArgs += "-SkipSysmon"
}
if ($SkipHardening) {
    $installArgs += "-SkipHardening"
}

Log "Running FortiSec installer"
& powershell.exe @installArgs
if ($LASTEXITCODE -ne 0) {
    throw "FortiSec installer failed with exit code $LASTEXITCODE"
}

Log "FortiSec bootstrap complete"
