<#
.SYNOPSIS
    Uninstall Muse Desk.

.DESCRIPTION
    Closes the running app, removes the Desktop and Start Menu shortcuts
    and the autostart entry, and deletes the install folder
    (%LOCALAPPDATA%\2BDesk).

    User data (configuration, pairing keys, audit log) in
    %APPDATA%\2BDesk is asked about separately; the default is to keep
    it so pairing and settings survive a reinstall.

    - No administrator rights required.
    - Parts that are already gone are skipped without error.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\uninstall.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\uninstall.ps1 -RemoveData
#>

[CmdletBinding()]
param(
    # Also delete user data, without asking.
    [switch]$RemoveData,

    # Keep user data, without asking.
    [switch]$KeepData,

    # Skip the final uninstall confirmation prompt.
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

$AppName      = 'Muse Desk'
$InstallDir   = Join-Path $env:LOCALAPPDATA '2BDesk'
$DataDir      = Join-Path $env:APPDATA '2BDesk'
$RunKeyPath   = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$RunValueName = '2BDesk'

function Write-Step {
    param([string]$Message)
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Write-Ok {
    param([string]$Message)
    Write-Host "    $Message" -ForegroundColor Green
}

function Remove-PathSafe {
    param(
        [string]$Path,
        [string]$Label
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Ok "$Label did not exist; skipped."
        return
    }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "$Label is a junction/symlink and recursive deletion is not safe; please check it manually: $Path"
    }
    try {
        Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
        Write-Ok "$Label removed: $Path"
    }
    catch {
        throw "Removing $Label failed ($Path): $($_.Exception.Message)`nIf a file is in use, close the related apps and try again."
    }
}

try {
    Write-Host ''
    Write-Host "Uninstalling $AppName" -ForegroundColor White
    Write-Host '------------------------------'

    if ($RemoveData -and $KeepData) {
        throw 'The -RemoveData and -KeepData switches cannot be used together.'
    }

    $scriptDir = $PSScriptRoot
    if ($scriptDir -and ($scriptDir.TrimEnd('\') -ieq $InstallDir.TrimEnd('\'))) {
        Write-Warning 'This script is running from inside the install folder and will be deleted along with it.'
    }

    if (-not $Force) {
        $confirm = Read-Host "Are you sure you want to uninstall $AppName? [y/N] (default: No)"
        if ($confirm -notmatch '^(y|yes)$') {
            Write-Host 'Uninstall cancelled; nothing was changed.'
            exit 0
        }
    }

    # --- Close the app ---------------------------------------------------
    $installedExe = Join-Path $InstallDir '2BDesk.exe'
    $processes = Get-Process -Name '2BDesk' -ErrorAction SilentlyContinue |
        Where-Object { try { $_.Path -eq $installedExe } catch { $false } }
    if ($processes) {
        Write-Step 'Closing the running app...'
        foreach ($proc in $processes) {
            try {
                if ($proc.MainWindowHandle -ne 0) {
                    [void]$proc.CloseMainWindow()
                    if ($proc.WaitForExit(3000)) { continue }
                }
                Stop-Process -Id $proc.Id -Force -ErrorAction Stop
                $proc.WaitForExit(5000) | Out-Null
            }
            catch {
                throw "Could not close the running app (PID $($proc.Id)): $($_.Exception.Message)`nPlease close Muse Desk manually and try again."
            }
        }
        Start-Sleep -Milliseconds 500
        Write-Ok 'App closed.'
    }
    else {
        Write-Ok 'The app was not running.'
    }

    # --- Shortcuts -------------------------------------------------------
    Write-Step 'Removing shortcuts...'
    $shortcutPaths = @(
        (Join-Path ([Environment]::GetFolderPath('Desktop')) "$AppName.lnk"),
        (Join-Path ([Environment]::GetFolderPath('Programs')) "$AppName.lnk")
    )
    foreach ($shortcutPath in $shortcutPaths) {
        Remove-PathSafe -Path $shortcutPath -Label 'Shortcut'
    }

    # --- Autostart -------------------------------------------------------
    Write-Step 'Removing autostart entry...'
    $existing = Get-ItemProperty -Path $RunKeyPath -Name $RunValueName -ErrorAction SilentlyContinue
    if ($existing) {
        Remove-ItemProperty -Path $RunKeyPath -Name $RunValueName -ErrorAction Stop
        Write-Ok "Removed $RunValueName from HKCU Run."
    }
    else {
        Write-Ok 'No autostart entry was registered; skipped.'
    }

    # --- User data -------------------------------------------------------
    $wantRemoveData = $null
    if ($RemoveData) {
        $wantRemoveData = $true
    }
    elseif ($KeepData) {
        $wantRemoveData = $false
    }
    elseif (Test-Path -LiteralPath $DataDir) {
        Write-Host ''
        Write-Host 'User data is stored in this folder:'
        Write-Host "  $DataDir"
        Write-Host 'It contains the configuration, pairing information and audit log.'
        Write-Host 'If you keep it, your settings and pairing survive a reinstall.'
        $answer = Read-Host 'Delete the user data too? [y/N] (default: keep the data)'
        $wantRemoveData = ($answer -match '^(y|yes)$')
    }
    else {
        $wantRemoveData = $false
    }

    # --- Install folder --------------------------------------------------
    Write-Step 'Removing the install folder...'
    Remove-PathSafe -Path $InstallDir -Label 'Install folder'

    if ($wantRemoveData) {
        Write-Step 'Removing user data...'
        Remove-PathSafe -Path $DataDir -Label 'Data folder'
    }
    elseif (Test-Path -LiteralPath $DataDir) {
        Write-Ok "User data kept: $DataDir"
    }

    Write-Host ''
    Write-Host 'Uninstall completed successfully.' -ForegroundColor Green
    if (-not $wantRemoveData -and (Test-Path -LiteralPath $DataDir)) {
        Write-Host 'If you later want to delete the data as well, remove this folder manually:'
        Write-Host "  $DataDir"
    }
    Write-Host ''
}
catch {
    Write-Host ''
    Write-Host 'Uninstall error:' -ForegroundColor Red
    Write-Host "  $($_.Exception.Message)" -ForegroundColor Red
    Write-Host ''
    exit 1
}
