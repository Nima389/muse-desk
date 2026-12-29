<#
.SYNOPSIS
    Install Muse Desk without administrator rights.

.DESCRIPTION
    Copies MuseDesk.exe and the files next to it from this script's
    folder to %LOCALAPPDATA%\MuseDesk, creates Desktop and Start Menu
    shortcuts, and optionally registers autostart for the current user.

    - No administrator rights required.
    - Safe to run repeatedly (idempotent); an existing install is updated.
    - If the app is running, it is closed before files are copied.
    - Migrates a pre-0.2.0 install automatically:
        * stops the old 2BDesk.exe (exact path match only),
        * copies configuration/pairing from %APPDATA%\2BDesk to
          %APPDATA%\MuseDesk if the new folder does not exist yet
          (the old folder is left in place as a backup),
        * removes the old install folder %LOCALAPPDATA%\2BDesk,
        * removes old "2B Desk" shortcuts and the old autostart entry,
        * creates the default shared folder %USERPROFILE%\MuseDeskFiles
          (an old 2BDeskFiles folder is left untouched).
    - With -Update (used by the in-app auto-updater) the script never
      prompts: configuration is preserved, the previous autostart
      choice is kept, and the app is restarted when done.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\install.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -Update
#>

[CmdletBinding()]
param(
    # Enable autostart without an interactive prompt.
    [switch]$EnableAutostart,

    # Skip autostart without an interactive prompt.
    [switch]$NoAutostart,

    # Do not launch the app when installation finishes.
    [switch]$NoLaunch,

    # Update mode for the auto-updater: no prompts, keep config and the
    # previous autostart choice, restart the app afterwards.
    [switch]$Update
)

$ErrorActionPreference = 'Stop'

$AppName       = 'Muse Desk'
$ExeName       = 'MuseDesk.exe'
$InstallDir    = Join-Path $env:LOCALAPPDATA 'MuseDesk'
$DataDir       = Join-Path $env:APPDATA 'MuseDesk'
$DefaultFiles  = Join-Path $env:USERPROFILE 'MuseDeskFiles'
$SourceDir     = $PSScriptRoot
$RunKeyPath    = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$RunValueName  = 'MuseDesk'

# Pre-0.2.0 names, migrated away from below.
$OldExeName      = '2BDesk.exe'
$OldInstallDir   = Join-Path $env:LOCALAPPDATA '2BDesk'
$OldDataDir      = Join-Path $env:APPDATA '2BDesk'
$OldRunValueName = '2BDesk'

function Write-Step {
    param([string]$Message)
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Write-Ok {
    param([string]$Message)
    Write-Host "    $Message" -ForegroundColor Green
}

function Stop-RunningApp {
    # Close only processes whose exe path matches exactly, so an
    # unrelated program that happens to share the name is never killed.
    param([string[]]$AllowedPaths)
    $processes = @()
    foreach ($procName in @('MuseDesk', '2BDesk')) {
        $processes += Get-Process -Name $procName -ErrorAction SilentlyContinue |
            Where-Object {
                try { $AllowedPaths -contains $_.Path } catch { $false }
            }
    }
    if (-not $processes) { return }

    Write-Step 'Muse Desk is running; closing it...'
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
            throw "Could not close the running app (PID $($proc.Id)): $($_.Exception.Message)`nPlease close Muse Desk manually and run this script again."
        }
    }
    Start-Sleep -Milliseconds 500
    Write-Ok 'App closed.'
}

function Test-ReparsePoint {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $item = Get-Item -LiteralPath $Path -Force
    return [bool]($item.Attributes -band [IO.FileAttributes]::ReparsePoint)
}

try {
    Write-Host ''
    if ($Update) {
        Write-Host "Updating $AppName" -ForegroundColor White
    }
    else {
        Write-Host "Installing $AppName" -ForegroundColor White
    }
    Write-Host '------------------------------'

    if ($EnableAutostart -and $NoAutostart) {
        throw 'The -EnableAutostart and -NoAutostart switches cannot be used together.'
    }

    # Remember the previous autostart choice before we touch anything,
    # so -Update (and migration) can preserve it.
    $hadAutostart = $false
    foreach ($valueName in @($RunValueName, $OldRunValueName)) {
        if (Get-ItemProperty -Path $RunKeyPath -Name $valueName -ErrorAction SilentlyContinue) {
            $hadAutostart = $true
        }
    }

    # --- Check the source files -----------------------------------------
    $sourceExe = Join-Path $SourceDir $ExeName
    if (-not (Test-Path -LiteralPath $sourceExe -PathType Leaf)) {
        throw "$ExeName was not found next to this script.`nChecked path: $sourceExe`nMake sure you extracted the whole zip and that install.ps1 sits next to MuseDesk.exe."
    }

    $resolvedSource  = (Resolve-Path -LiteralPath $SourceDir).Path.TrimEnd('\')
    $resolvedInstall = $InstallDir.TrimEnd('\')
    $alreadyInPlace  = ($resolvedSource -ieq $resolvedInstall)

    # --- Close a running copy (new or old install) ----------------------
    Stop-RunningApp -AllowedPaths @(
        $sourceExe,
        (Join-Path $InstallDir $ExeName),
        (Join-Path $OldInstallDir $OldExeName)
    )

    # --- Migrate configuration from the pre-0.2.0 data folder -----------
    if ((Test-Path -LiteralPath $OldDataDir) -and
        -not (Test-Path -LiteralPath $DataDir)) {
        Write-Step "Migrating settings from $OldDataDir ..."
        if (Test-ReparsePoint -Path $OldDataDir) {
            Write-Warning "Old data folder is a junction/symlink; skipping migration: $OldDataDir"
        }
        else {
            New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
            Copy-Item -Path (Join-Path $OldDataDir '*') -Destination $DataDir `
                -Recurse -Force -ErrorAction Stop
            Write-Ok "Settings copied to $DataDir (old folder kept as backup)."
        }
    }

    # --- Copy files ------------------------------------------------------
    if ($alreadyInPlace) {
        Write-Step 'Script is running from the install folder; skipping the copy step.'
    }
    else {
        Write-Step "Copying files to $InstallDir ..."
        if (Test-ReparsePoint -Path $InstallDir) {
            throw "The install folder is a junction/symlink and will not be used for safety: $InstallDir"
        }
        if (-not (Test-Path -LiteralPath $InstallDir)) {
            New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
        }

        # Copy everything (including docs/, relay/ and client/) except
        # the install/uninstall scripts themselves.
        $exclude = @('install.ps1', 'uninstall.ps1')
        $files = Get-ChildItem -LiteralPath $SourceDir -File -Recurse |
            Where-Object { $exclude -notcontains $_.Name }

        if (-not $files) {
            throw "No files to copy were found in $SourceDir."
        }

        foreach ($file in $files) {
            $relative = $file.FullName.Substring($SourceDir.TrimEnd('\').Length).TrimStart('\')
            $destination = Join-Path $InstallDir $relative
            $destinationDir = Split-Path -Parent $destination
            try {
                if (-not (Test-Path -LiteralPath $destinationDir)) {
                    New-Item -ItemType Directory -Path $destinationDir -Force | Out-Null
                }
                Copy-Item -LiteralPath $file.FullName -Destination $destination -Force -ErrorAction Stop
            }
            catch {
                throw "Copying '$relative' failed: $($_.Exception.Message)`nIf the app or an antivirus is locking the file, close it and try again."
            }
            Write-Ok $relative
        }
    }

    $installedExe = Join-Path $InstallDir $ExeName
    if (-not (Test-Path -LiteralPath $installedExe -PathType Leaf)) {
        throw "After copying, $ExeName was not found in the install folder: $installedExe"
    }

    # --- Remove the old pre-0.2.0 install folder -------------------------
    if ((Test-Path -LiteralPath $OldInstallDir) -and
        ($OldInstallDir.TrimEnd('\') -ine $InstallDir.TrimEnd('\')) -and
        ($resolvedSource -ine $OldInstallDir.TrimEnd('\'))) {
        if (Test-ReparsePoint -Path $OldInstallDir) {
            Write-Warning "Old install folder is a junction/symlink; leaving it alone: $OldInstallDir"
        }
        elseif (Test-Path -LiteralPath (Join-Path $OldInstallDir $OldExeName) -PathType Leaf) {
            Write-Step "Removing old install folder $OldInstallDir ..."
            Remove-Item -LiteralPath $OldInstallDir -Recurse -Force -ErrorAction Stop
            Write-Ok 'Old install folder removed.'
        }
    }

    # --- Default shared folder -------------------------------------------
    if (-not (Test-Path -LiteralPath $DefaultFiles)) {
        New-Item -ItemType Directory -Path $DefaultFiles -Force | Out-Null
        Write-Ok "Created default folder: $DefaultFiles"
    }

    # --- Shortcuts -------------------------------------------------------
    Write-Step 'Creating Desktop and Start Menu shortcuts...'
    $shell = New-Object -ComObject WScript.Shell

    $shortcutTargets = @(
        (Join-Path ([Environment]::GetFolderPath('Desktop')) "$AppName.lnk"),
        (Join-Path ([Environment]::GetFolderPath('Programs')) "$AppName.lnk")
    )

    # Remove shortcuts left by the old "2B Desk" name and any stale
    # "Muse Desk" shortcut, then recreate them pointing at the new exe.
    foreach ($oldShortcut in @(
        (Join-Path ([Environment]::GetFolderPath('Desktop')) '2B Desk.lnk'),
        (Join-Path ([Environment]::GetFolderPath('Programs')) '2B Desk.lnk'),
        (Join-Path ([Environment]::GetFolderPath('Desktop')) "$AppName.lnk"),
        (Join-Path ([Environment]::GetFolderPath('Programs')) "$AppName.lnk")
    )) {
        if (Test-Path -LiteralPath $oldShortcut) {
            Remove-Item -LiteralPath $oldShortcut -Force -ErrorAction SilentlyContinue
        }
    }

    # Shortcuts open the Tauri panel app when it was installed
    # alongside the agent; otherwise they launch the agent itself
    # (which then opens the panel in the browser as a fallback).
    $panelExe = Join-Path $InstallDir 'MuseDeskPanel.exe'
    $shortcutTarget = if (Test-Path -LiteralPath $panelExe -PathType Leaf) { $panelExe } else { $installedExe }
    if ($shortcutTarget -eq $panelExe) {
        Write-Ok 'Muse Desk panel app (Tauri) found; shortcuts will open it.'
    }
    foreach ($shortcutPath in $shortcutTargets) {
        try {
            $shortcut = $shell.CreateShortcut($shortcutPath)
            $shortcut.TargetPath       = $shortcutTarget
            $shortcut.WorkingDirectory = $InstallDir
            $shortcut.Description      = 'Muse Desk - local desktop agent'
            $shortcut.IconLocation     = "$shortcutTarget,0"
            $shortcut.Save()
            Write-Ok $shortcutPath
        }
        catch {
            Write-Warning "Creating shortcut '$shortcutPath' failed: $($_.Exception.Message)"
        }
    }

    # --- Autostart -------------------------------------------------------
    # The old 2BDesk Run value always goes away; the new MuseDesk value
    # follows the switches, the prompt, or (in -Update mode) whatever
    # was configured before.
    if (Get-ItemProperty -Path $RunKeyPath -Name $OldRunValueName -ErrorAction SilentlyContinue) {
        Remove-ItemProperty -Path $RunKeyPath -Name $OldRunValueName -ErrorAction SilentlyContinue
        Write-Ok 'Old autostart entry (2BDesk) removed.'
    }

    $wantAutostart = $null
    if ($EnableAutostart) {
        $wantAutostart = $true
    }
    elseif ($NoAutostart) {
        $wantAutostart = $false
    }
    elseif ($Update) {
        $wantAutostart = $hadAutostart
    }
    else {
        Write-Host ''
        $answer = Read-Host 'Start Muse Desk automatically when you sign in to Windows? [y/N] (default: No)'
        if ($answer -match '^(y|yes)$') {
            $wantAutostart = $true
        }
        elseif ([string]::IsNullOrWhiteSpace($answer) -or $answer -match '^(n|no)$') {
            $wantAutostart = $false
        }
        else {
            Write-Warning "Answer '$answer' was not recognized; using the default (No)."
            $wantAutostart = $false
        }
    }

    if ($wantAutostart) {
        Write-Step 'Enabling autostart on sign-in...'
        if (-not (Test-Path -LiteralPath $RunKeyPath)) {
            New-Item -Path $RunKeyPath -Force | Out-Null
        }
        Set-ItemProperty -Path $RunKeyPath -Name $RunValueName -Value "`"$installedExe`""
        Write-Ok "Registered in HKCU Run as $RunValueName."
    }
    else {
        $existing = Get-ItemProperty -Path $RunKeyPath -Name $RunValueName -ErrorAction SilentlyContinue
        if ($existing) {
            Remove-ItemProperty -Path $RunKeyPath -Name $RunValueName -ErrorAction SilentlyContinue
            Write-Ok 'Previous autostart entry removed.'
        }
        else {
            Write-Ok 'Autostart was not enabled.'
        }
    }

    # --- Launch and next steps ------------------------------------------
    Write-Host ''
    if ($Update) {
        Write-Host 'Update completed successfully.' -ForegroundColor Green
    }
    else {
        Write-Host 'Installation completed successfully.' -ForegroundColor Green
    }
    Write-Host "Install folder: $InstallDir"

    if (-not $NoLaunch) {
        Write-Step 'Starting Muse Desk...'
        $proc = Start-Process -FilePath $installedExe -WorkingDirectory $InstallDir -PassThru
        Start-Sleep -Seconds 3
        $proc.Refresh()
        if ($proc.HasExited) {
            Write-Warning "Muse Desk exited right after starting (exit code $($proc.ExitCode))."
            $logPath = Join-Path $DataDir 'agent.log'
            if (-not (Test-Path -LiteralPath $logPath)) {
                $logPath = Join-Path $OldDataDir 'agent.log'
            }
            if (Test-Path -LiteralPath $logPath) {
                Write-Host "Last lines of $logPath :"
                Get-Content -LiteralPath $logPath -Tail 20 | ForEach-Object { Write-Host "    $_" }
            }
            else {
                Write-Warning "No log file was created at $logPath - the exe may have been blocked by SmartScreen or an antivirus. Check Windows Security protection history."
            }
        }
        else {
            Write-Ok "Muse Desk is running (PID $($proc.Id)); the panel should open in your browser."
        }
    }

    if (-not $Update) {
        Write-Host ''
        Write-Host 'Next steps:' -ForegroundColor White
        Write-Host '  1. Click the Muse Desk icon in the system tray (next to the clock)'
        Write-Host '     to open the local panel with its security-token link. Opening'
        Write-Host '     the panel address directly without that link will not work,'
        Write-Host '     for security reasons.'
        Write-Host '  2. In the panel, review the allowed folders and the access level,'
        Write-Host '     then confirm them.'
        Write-Host '  3. To stop everything immediately at any time, use the emergency'
        Write-Host '     stop button in the panel, press Ctrl+Alt+P, or quit the app'
        Write-Host '     from the tray icon.'
        Write-Host ''
        Write-Host 'To uninstall, run uninstall.ps1.'
        Write-Host ''
    }
}
catch {
    Write-Host ''
    Write-Host 'Installation error:' -ForegroundColor Red
    Write-Host "  $($_.Exception.Message)" -ForegroundColor Red
    Write-Host ''
    exit 1
}
