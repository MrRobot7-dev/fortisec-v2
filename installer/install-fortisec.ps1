# FortiSec EDR Agent — Windows endpoint installer (Phase 7)
#
# Run from an elevated PowerShell window (Administrator):
#
#     powershell.exe -ExecutionPolicy Bypass -File install-fortisec.ps1 `
#         -BackendUrl https://edr.example.edu `
#         -SysmonConfig .\sysmon-fortisec.xml
#
# What this does, in order:
#   1. Pre-flight: Windows version, admin rights, outbound HTTPS
#   2. Install Sysmon + load config (idempotent — re-run safe)
#   3. Enable Process Creation auditing + command-line inclusion
#   4. Deploy fortisec-agent.exe to C:\Program Files\FortiSec\
#   5. Write agent.yaml to C:\ProgramData\FortiSec\
#   6. Install Windows service (LocalSystem, auto-start)
#   7. Apply Phase 6 tamper-resistance: failure actions, SDDL,
#      binary ACL, watchdog scheduled task
#   8. Verify registration via heartbeat appearance in dashboard
#
# Every action is logged to C:\ProgramData\FortiSec\install.log so
# the operator can post-mortem failed installs.

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [string]$BackendUrl,

    [string]$AgentBinary = ".\fortisec-agent.exe",
    [string]$SysmonExe   = ".\Sysmon64.exe",
    [string]$SysmonConfig = ".\sysmon-fortisec.xml",
    [string]$CorporateCAPath = "",
    [switch]$SkipSysmon,
    [switch]$SkipHardening
)

$ErrorActionPreference = "Stop"
$ProgressPreference    = "SilentlyContinue"

$InstallDir = "C:\Program Files\FortiSec"
$DataDir    = "C:\ProgramData\FortiSec"
$LogFile    = Join-Path $DataDir "install.log"
$ServiceName = "FortiSecAgent"

# ─── helpers ──────────────────────────────────────────────────
function Log {
    param([string]$Msg, [string]$Level = "INFO")
    $ts = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssZ")
    $line = "[$ts] [$Level] $Msg"
    Write-Host $line
    try { Add-Content -Path $LogFile -Value $line -ErrorAction SilentlyContinue } catch {}
}

function Fail { param([string]$Msg) Log $Msg "ERROR"; throw $Msg }

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ─── 0. pre-flight ────────────────────────────────────────────
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
Log "FortiSec installer starting — BackendUrl=$BackendUrl"

if (-not (Test-Admin)) { Fail "Must run as Administrator." }

$os = Get-CimInstance Win32_OperatingSystem
$build = [int]$os.BuildNumber
if ($build -lt 19041) {
    Fail "Windows 10 build 19041+ or Windows 11 required (found build $build)."
}
Log "Pre-flight OK — Windows $($os.Caption) build $build"

# Reachability to backend
try {
    $u = [Uri]$BackendUrl
    $r = Test-NetConnection -ComputerName $u.Host -Port $u.Port -InformationLevel Quiet
    if (-not $r) { Fail "Cannot reach $($u.Host):$($u.Port) — check firewall/Wi-Fi." }
    Log "Connectivity OK — $($u.Host):$($u.Port) reachable"
} catch {
    Log "Connectivity probe failed: $_" "WARN"
}

# ─── 1. Sysmon ────────────────────────────────────────────────
if (-not $SkipSysmon) {
    if (-not (Test-Path $SysmonExe))   { Fail "Sysmon binary not found: $SysmonExe" }
    if (-not (Test-Path $SysmonConfig)){ Fail "Sysmon config not found: $SysmonConfig" }

    $sysmonSvc = Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue
    if ($null -eq $sysmonSvc) {
        Log "Installing Sysmon with config $SysmonConfig"
        & $SysmonExe -accepteula -i $SysmonConfig | Out-Null
    } else {
        Log "Sysmon already installed — updating config"
        & $SysmonExe -c $SysmonConfig | Out-Null
    }
    Log "Sysmon ready"
} else {
    Log "Sysmon install skipped by flag" "WARN"
}

# ─── 2. Audit policy ──────────────────────────────────────────
Log "Enabling Process Creation audit"
auditpol /set /subcategory:"Process Creation" /success:enable | Out-Null

Log "Enabling command-line inclusion in Event 4688"
$auditKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
if (-not (Test-Path $auditKey)) { New-Item -Path $auditKey -Force | Out-Null }
New-ItemProperty -Path $auditKey -Name "ProcessCreationIncludeCmdLine_Enabled" `
    -Value 1 -PropertyType DWORD -Force | Out-Null

# ─── 3. Time sync ─────────────────────────────────────────────
try {
    Start-Service W32Time -ErrorAction SilentlyContinue
    w32tm /resync 2>$null | Out-Null
    Log "Windows Time service synced"
} catch {
    Log "w32tm resync failed: $_" "WARN"
}

# ─── 4. Deploy binary + config ────────────────────────────────
if (-not (Test-Path $AgentBinary)) { Fail "Agent binary not found: $AgentBinary" }

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Path $AgentBinary -Destination (Join-Path $InstallDir "fortisec-agent.exe") -Force
Log "Agent binary deployed → $InstallDir"

$caLine = ""
if ($CorporateCAPath -and (Test-Path $CorporateCAPath)) {
    $caDest = Join-Path $DataDir "corp-ca.pem"
    Copy-Item -Path $CorporateCAPath -Destination $caDest -Force
    $caLine = "    tls_ca_cert_path: `"$($caDest -replace '\\','\\')`""
    Log "Corporate CA bundle deployed → $caDest"
}

# Write agent.yaml (registration is performed by the agent on first start)
$cfg = @"
agent:
    heartbeat_every: 60s
    version: 2.0.0
buffer:
    batch_size: 50
    capacity: 10000
    flush_every: 5s
collectors:
    eventlog:
        enabled: true
        channels:
            - Security
            - System
            - Microsoft-Windows-Sysmon/Operational
        event_ids: [4688, 4625, 4672, 7045, 4657, 4720, 4732, 1102, 4624,
                    1, 3, 7, 8, 10, 11, 13, 22, 23]
    fim:
        enabled: true
        debounce: 2s
        recursive: true
        paths:
            - C:\Windows\System32\drivers\etc
            - C:\ProgramData
server:
    url: $BackendUrl
    timeout: 10s
    tls_skip_verify: false
$caLine
    captive_portal_probe_enabled: true
    captive_portal_probe_url: ""
"@
$cfgPath = Join-Path $DataDir "agent.yaml"
$cfg | Out-File -Encoding utf8 -FilePath $cfgPath -Force
Log "agent.yaml written → $cfgPath"

# ─── 5. Service install via NSSM ─────────────────────────────
# The agent binary is a plain Go process — it does not call SetServiceStatus.
# sc.exe create would let SCM kill it after 30 s with a timeout error.
# NSSM wraps any binary and handles the SCM handshake transparently.
$nssmExe = Join-Path $InstallDir "nssm.exe"
if (-not (Test-Path $nssmExe)) {
    # Check if nssm.exe was bundled alongside the installer (staging folder)
    $nssmBundled = Join-Path $PSScriptRoot "nssm.exe"
    if (Test-Path $nssmBundled) {
        Copy-Item $nssmBundled $nssmExe -Force
        Log "NSSM copied from staging folder → $nssmExe"
    } else {
        Log "Downloading NSSM (bundle nssm.exe next to installer to skip this)..."
        $nssmZip = Join-Path $env:TEMP "nssm.zip"
        try {
            Invoke-WebRequest -Uri "https://nssm.cc/release/nssm-2.24.zip" `
                -OutFile $nssmZip -UseBasicParsing
            Expand-Archive $nssmZip -DestinationPath "$env:TEMP\nssm_extract" -Force
            Copy-Item "$env:TEMP\nssm_extract\nssm-2.24\win64\nssm.exe" $nssmExe -Force
            Log "NSSM downloaded → $nssmExe"
        } catch {
            Fail "NSSM download failed: $_  Bundle nssm.exe alongside the installer to skip this step."
        }
    }
}

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    Log "Service $ServiceName exists — removing for reinstall"
    try { & $nssmExe stop $ServiceName confirm 2>&1 | Out-Null } catch {}
    try { Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue } catch {}
    try { & $nssmExe remove $ServiceName confirm 2>&1 | Out-Null } catch {}
    $global:LASTEXITCODE = 0
    # Belt-and-braces: if nssm couldn't remove, fall back to sc.exe delete.
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        try { & sc.exe delete $ServiceName 2>&1 | Out-Null } catch {}
        $global:LASTEXITCODE = 0
    }
    try { schtasks.exe /Delete /TN "FortiSecWatchdog" /F 2>&1 | Out-Null } catch {}
    $global:LASTEXITCODE = 0
    Start-Sleep -Seconds 3
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        Fail "Could not remove existing $ServiceName service. If a prior install applied a hardened SDDL, run: reg delete `"HKLM\SYSTEM\CurrentControlSet\Services\$ServiceName`" /f and reboot, then re-run this installer."
    }
}

Log "Creating Windows service $ServiceName via NSSM"
& $nssmExe install $ServiceName (Join-Path $InstallDir "fortisec-agent.exe") | Out-Null
& $nssmExe set $ServiceName AppParameters "-config `"$cfgPath`"" | Out-Null
& $nssmExe set $ServiceName AppDirectory $InstallDir | Out-Null
& $nssmExe set $ServiceName Start SERVICE_AUTO_START | Out-Null
& $nssmExe set $ServiceName ObjectName LocalSystem | Out-Null
& $nssmExe set $ServiceName Description "FortiSec EDR endpoint agent — telemetry + response." | Out-Null
& $nssmExe set $ServiceName AppStdout (Join-Path $DataDir "agent.log") | Out-Null
& $nssmExe set $ServiceName AppStderr (Join-Path $DataDir "agent.log") | Out-Null
& $nssmExe set $ServiceName AppRotateFiles 1 | Out-Null

if (-not (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) {
    Fail "Service $ServiceName was not created — aborting before hardening."
}

# ─── 6. Tamper-resistance (Phase 6) ───────────────────────────
if (-not $SkipHardening) {
    Log "Applying auto-restart on failure"
    & sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null

    # Note: service-ACL hardening (SDDL denying stop/delete to admin) was
    # removed. On Windows, admin can always regain control of their own
    # service via the registry — a hardened SDDL only blocks legitimate
    # operators, not real attackers. Real tamper protection requires a
    # kernel-mode driver (PPL/ELAM), which is out of scope. Watchdog +
    # auto-restart + binary ACL are the protections that actually matter.

    Log "Hardening binary ACL — Administrators read+execute only"
    & icacls.exe (Join-Path $InstallDir "fortisec-agent.exe") `
        /inheritance:r `
        /grant "SYSTEM:F" `
        /grant "Administrators:RX" `
        /grant "Users:RX" | Out-Null

    Log "Installing watchdog scheduled task (every 5 min, SYSTEM)"
    # Drop an on-disk watchdog script so schtasks /TR only needs to launch
    # powershell + a file path (no embedded quotes, no quoting headaches).
    $wdScript = Join-Path $DataDir "watchdog.ps1"
    @"
if ((Get-Service $ServiceName -ErrorAction SilentlyContinue).Status -ne 'Running') {
    Start-Service $ServiceName
}
"@ | Out-File -Encoding ASCII -FilePath $wdScript -Force
    $watchdogTR = "powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$wdScript`""
    # schtasks /Delete exits non-zero when the task doesn't exist, which
    # PowerShell 5.1 surfaces as a terminating NativeCommandError under
    # ErrorActionPreference=Stop — swallow it.
    try { schtasks.exe /Delete /TN "FortiSecWatchdog" /F 2>&1 | Out-Null } catch {}
    $global:LASTEXITCODE = 0
    $wdCreate = "schtasks /Create /TN FortiSecWatchdog /TR `"$watchdogTR`" /SC MINUTE /MO 5 /RU SYSTEM /RL HIGHEST /F"
    $wdOut = cmd.exe /c $wdCreate 2>&1
    if ($LASTEXITCODE -ne 0) {
        Log "Watchdog create failed (exit $LASTEXITCODE): $wdOut" "WARN"
    }
} else {
    Log "Tamper-resistance hardening skipped by flag" "WARN"
}

# ─── 7. Start + verify ────────────────────────────────────────
Log "Starting service"
Start-Service -Name $ServiceName

Start-Sleep -Seconds 5
$svc = Get-Service -Name $ServiceName
if ($svc.Status -ne 'Running') {
    Fail "Service failed to start — status=$($svc.Status). Check $LogFile."
}

Log "Service running. First-time registration may take up to 60 s — verify in dashboard."
Log "Install complete."

Write-Host ""
Write-Host "==============================================================" -ForegroundColor Green
Write-Host " FortiSec EDR Agent installed and running."                      -ForegroundColor Green
Write-Host " Config:   $cfgPath"
Write-Host " Binary:   $InstallDir\fortisec-agent.exe"
Write-Host " Log:      $LogFile"
Write-Host "==============================================================" -ForegroundColor Green
