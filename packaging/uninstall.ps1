<#
.SYNOPSIS
    Uninstall Muse Desk.

.DESCRIPTION
    Closes the running app, removes the Desktop and Start Menu
    shortcuts and the autostart entry, and deletes the install folder
    (%LOCALAPPDATA%\MuseDesk). Leftovers from a pre-0.2.0 install
    (%LOCALAPPDATA%\2BDesk, "2B Desk" shortcuts, the 2BDesk autostart
    entry) are removed as well.

    User data (configuration, pairing keys, audit log) in
    %APPDATA%\MuseDesk (and the old %APPDATA%\2BDesk backup) is asked
    about separately; the default is to keep it so pairing and
    settings survive a reinstall.

    The shared folders %USERPROFILE%\MuseDeskFiles and
    %USERPROFILE%\2BDeskFiles are never deleted: they may contain
    your own files.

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

$AppName         = 'Muse Desk'
$InstallDir      = Join-Path $env:LOCALAPPDATA 'MuseDesk'
$DataDir         = Join-Path $env:APPDATA 'MuseDesk'
$OldInstallDir   = Join-Path $env:LOCALAPPDATA '2BDesk'
$OldDataDir      = Join-Path $env:APPDATA '2BDesk'
$RunKeyPath      = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$RunValueNames   = @('MuseDesk', '2BDesk')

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
    if ($scriptDir -and (($scriptDir.TrimEnd('\') -ieq $InstallDir.TrimEnd('\')) -or
                         ($scriptDir.TrimEnd('\') -ieq $OldInstallDir.TrimEnd('\')))) {
        Write-Warning 'This script is running from inside the install folder and will be deleted along with it.'
    }

    if (-not $Force) {
        $confirm = Read-Host "Are you sure you want to uninstall $AppName? [y/N] (default: No)"
        if ($confirm -notmatch '^(y|yes)$') {
            Write-Host 'Uninstall cancelled; nothing was changed.'
            exit 0
        }
    }

    # --- Close the app (new or old install, exact path match) -----------
    $exePaths = @(
        (Join-Path $InstallDir 'MuseDesk.exe'),
        (Join-Path $OldInstallDir '2BDesk.exe')
    )
    $processes = @()
    foreach ($procName in @('MuseDesk', '2BDesk')) {
        $processes += Get-Process -Name $procName -ErrorAction SilentlyContinue |
            Where-Object { try { $exePaths -contains $_.Path } catch { $false } }
    }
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

    # --- Shortcuts (current and pre-0.2.0 names) -------------------------
    Write-Step 'Removing shortcuts...'
    foreach ($shortcutName in @("$AppName.lnk", '2B Desk.lnk')) {
        foreach ($folder in @('Desktop', 'Programs')) {
            $shortcutPath = Join-Path ([Environment]::GetFolderPath($folder)) $shortcutName
            Remove-PathSafe -Path $shortcutPath -Label 'Shortcut'
        }
    }

    # --- Autostart (current and pre-0.2.0 entries) -----------------------
    Write-Step 'Removing autostart entries...'
    foreach ($valueName in $RunValueNames) {
        $existing = Get-ItemProperty -Path $RunKeyPath -Name $valueName -ErrorAction SilentlyContinue
        if ($existing) {
            Remove-ItemProperty -Path $RunKeyPath -Name $valueName -ErrorAction Stop
            Write-Ok "Removed $valueName from HKCU Run."
        }
        else {
            Write-Ok "No $valueName autostart entry was registered; skipped."
        }
    }

    # --- User data --------------------------------------------------------
    $dataDirs = @($DataDir, $OldDataDir) |
        Where-Object { Test-Path -LiteralPath $_ }
    $wantRemoveData = $null
    if ($RemoveData) {
        $wantRemoveData = $true
    }
    elseif ($KeepData) {
        $wantRemoveData = $false
    }
    elseif ($dataDirs) {
        Write-Host ''
        Write-Host 'User data is stored in:'
        foreach ($dir in $dataDirs) { Write-Host "  $dir" }
        Write-Host 'It contains the configuration, pairing information and audit log.'
        Write-Host 'If you keep it, your settings and pairing survive a reinstall.'
        $answer = Read-Host 'Delete the user data too? [y/N] (default: keep the data)'
        $wantRemoveData = ($answer -match '^(y|yes)$')
    }
    else {
        $wantRemoveData = $false
    }

    # --- Install folders ---------------------------------------------------
    Write-Step 'Removing the install folder...'
    Remove-PathSafe -Path $InstallDir -Label 'Install folder'
    if (Test-Path -LiteralPath $OldInstallDir) {
        Write-Step 'Removing the old pre-0.2.0 install folder...'
        Remove-PathSafe -Path $OldInstallDir -Label 'Old install folder'
    }

    if ($wantRemoveData) {
        Write-Step 'Removing user data...'
        Remove-PathSafe -Path $DataDir -Label 'Data folder'
        Remove-PathSafe -Path $OldDataDir -Label 'Old data folder'
    }
    else {
        foreach ($dir in $dataDirs) {
            Write-Ok "User data kept: $dir"
        }
    }

    Write-Host ''
    Write-Host 'Uninstall completed successfully.' -ForegroundColor Green
    Write-Host 'Your shared folders (MuseDeskFiles / 2BDeskFiles in your user'
    Write-Host 'profile) were not touched.'
    if (-not $wantRemoveData -and $dataDirs) {
        Write-Host 'If you later want to delete the data as well, remove these'
        Write-Host 'folders manually:'
        foreach ($dir in $dataDirs) { Write-Host "  $dir" }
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
