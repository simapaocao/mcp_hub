[CmdletBinding()]
param([switch]$InstallTask)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$bun = (Get-Command bun.exe -CommandType Application -ErrorAction Stop).Source

# Bun reads the local .env and resolves HUB_CONFIG from the project root.
if ($InstallTask) {
    $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $action = New-ScheduledTaskAction -Execute $bun -Argument "run bridge" -WorkingDirectory $root
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
    $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName "MCP Hub Bridge" -Action $action -Trigger $trigger `
        -Principal $principal -Settings $settings
    return
}

Push-Location -LiteralPath $root
try {
    & $bun run bridge
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
