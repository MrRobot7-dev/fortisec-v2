# FortiSec EDR Agent — uninstaller
#
# Reverses install-fortisec.ps1. Stops the service, removes the
# watchdog task, the service registration, the binary and the config.
# Sysmon is left in place (it's a general Windows tool, may be needed
# by other software).
#
# Run from an elevated PowerShell window:
#   powershell.exe -ExecutionPolicy Bypass -File uninstall-fortisec.ps1

[CmdletBinding()]
param(
    [switch]$RemoveSysmon,
    [switch]$KeepData
)

$ErrorActionPreference = "Stop"

$ServiceName = "FortiSecAgent"
$InstallDir  = "C:\Program Files\FortiSec"
$DataDir     = "C:\ProgramData\FortiSec"

function Log { Write-Host "[$(Get-Date -Format o)] $args" }

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Must run as Administrator."
}

# Service-stop ACL hardening blocks 'net stop'; reset SDDL first so
# we can stop the service cleanly. LocalSystem can always reset its
# own service SDDL.
Log "Resetting service SDDL to default to allow stop"
try {
    $defaultSddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)'
    & sc.exe sdset $ServiceName $defaultSddl | Out-Null
} catch { Log "sdset: $_ (continuing)" }

Log "Stopping service $ServiceName"
try { Stop-Service -Name $ServiceName -Force -ErrorAction Stop } catch { Log "stop: $_" }

Log "Removing watchdog scheduled task"
schtasks.exe /Delete /TN "FortiSecWatchdog" /F 2>$null | Out-Null

Log "Removing service registration"
& sc.exe delete $ServiceName | Out-Null

Log "Removing binary directory $InstallDir"
if (Test-Path $InstallDir) {
    # Reset ACL inheritance so Remove-Item can actually remove it
    icacls.exe $InstallDir /reset /T /C /Q | Out-Null
    Remove-Item -Recurse -Force -Path $InstallDir
}

if ($KeepData) {
    Log "Keeping $DataDir (--KeepData)"
} else {
    Log "Removing data directory $DataDir"
    if (Test-Path $DataDir) { Remove-Item -Recurse -Force -Path $DataDir }
}

if ($RemoveSysmon) {
    Log "Removing Sysmon"
    $sysmonExe = (Get-Command Sysmon64.exe -ErrorAction SilentlyContinue).Source
    if ($sysmonExe) {
        & $sysmonExe -u force | Out-Null
    } else {
        Log "Sysmon64.exe not on PATH — skipping unload"
    }
}

Log "Uninstall complete."
