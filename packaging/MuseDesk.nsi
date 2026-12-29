; Muse Desk installer (NSIS), per-user, no administrator rights.
;
; Build (CI does this; see .github/workflows/release.yml):
;   makensis /DVERSION=0.2.0 /DSTAGE=<staged MuseDesk folder> ^
;            /DOUTFILE=MuseDesk-0.2.0-setup.exe packaging\MuseDesk.nsi
;
; The staged folder must contain MuseDesk.exe, MuseDeskPanel.exe,
; install.ps1, uninstall.ps1, README files, docs\, relay\, client\.
; Defaults below let a local build work from a dist\stage\MuseDesk
; folder next to this script's parent directory.

Unicode True
RequestExecutionLevel user
SetCompressor /SOLID lzma

!ifndef VERSION
  !define VERSION "0.2.0"
!endif
!ifndef STAGE
  !define STAGE "..\dist\stage\MuseDesk"
!endif
!ifndef OUTFILE
  !define OUTFILE "MuseDesk-${VERSION}-setup.exe"
!endif

!define APPNAME "Muse Desk"
!define PUBLISHER "Nima389"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\MuseDesk"
!define RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"

Name "${APPNAME} ${VERSION}"
OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\MuseDesk"
InstallDirRegKey HKCU "${UNINSTALL_KEY}" "InstallLocation"
Icon "..\assets\icon.ico"
UninstallIcon "..\assets\icon.ico"
BrandingText "${APPNAME} ${VERSION}"

!include "MUI2.nsh"
!include "LogicLib.nsh"

!define MUI_ICON "..\assets\icon.ico"
!define MUI_UNICON "..\assets\icon.ico"
!define MUI_ABORTWARNING

Var AutostartCheckbox
Var LaunchCheckbox
Var DoAutostart
Var DoLaunch

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
Page custom OptionsPage OptionsPageLeave
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Function OptionsPage
  nsDialogs::Create 1018
  Pop $0
  ${NSD_CreateLabel} 0 0 100% 24u "Choose optional settings:"
  Pop $0
  ${NSD_CreateCheckbox} 0 30u 100% 12u "Start Muse Desk automatically when I sign in to Windows"
  Pop $AutostartCheckbox
  ${NSD_CreateCheckbox} 0 48u 100% 12u "Launch Muse Desk after installation"
  Pop $LaunchCheckbox
  ${NSD_Check} $LaunchCheckbox
  nsDialogs::Show
FunctionEnd

Function OptionsPageLeave
  ${NSD_GetState} $AutostartCheckbox $DoAutostart
  ${NSD_GetState} $LaunchCheckbox $DoLaunch
FunctionEnd

Function .onInit
  StrCpy $DoAutostart ${BST_UNCHECKED}
  StrCpy $DoLaunch ${BST_CHECKED}
FunctionEnd

Section "Install"
  SetShellVarContext current

  ; Stop running Muse Desk processes (agent + panel, new and old
  ; names) so files can be overwritten. taskkill exits nonzero when
  ; nothing matches; that is fine.
  nsExec::ExecToLog 'taskkill /IM MuseDeskPanel.exe /F'
  nsExec::ExecToLog 'taskkill /IM MuseDesk.exe /F'
  nsExec::ExecToLog 'taskkill /IM 2BDesk.exe /F'
  Sleep 500

  ; Migrate pre-0.2.0 configuration/pairing, keeping the old folder
  ; as a backup. Only when the new data folder does not exist yet.
  ${IfNot} ${FileExists} "$APPDATA\MuseDesk\*.*"
    ${If} ${FileExists} "$APPDATA\2BDesk\*.*"
      DetailPrint "Migrating configuration from 2B Desk..."
      CreateDirectory "$APPDATA\MuseDesk"
      CopyFiles /SILENT "$APPDATA\2BDesk\*.*" "$APPDATA\MuseDesk"
    ${EndIf}
  ${EndIf}

  ; Remove old (pre-0.2.0) shortcuts and autostart entry.
  Delete "$DESKTOP\2B Desk.lnk"
  Delete "$SMPROGRAMS\2B Desk.lnk"
  DeleteRegValue HKCU "${RUN_KEY}" "2BDesk"
  RMDir /r "$LOCALAPPDATA\2BDesk"

  SetOutPath "$INSTDIR"
  File /r "${STAGE}\*.*"

  ; Default shared folder.
  CreateDirectory "$PROFILE\MuseDeskFiles"

  ; Shortcuts point at the Tauri panel when present.
  ${If} ${FileExists} "$INSTDIR\MuseDeskPanel.exe"
    CreateShortcut "$DESKTOP\Muse Desk.lnk" "$INSTDIR\MuseDeskPanel.exe" "" "$INSTDIR\MuseDeskPanel.exe" 0
    CreateShortcut "$SMPROGRAMS\Muse Desk.lnk" "$INSTDIR\MuseDeskPanel.exe" "" "$INSTDIR\MuseDeskPanel.exe" 0
  ${Else}
    CreateShortcut "$DESKTOP\Muse Desk.lnk" "$INSTDIR\MuseDesk.exe" "" "$INSTDIR\MuseDesk.exe" 0
    CreateShortcut "$SMPROGRAMS\Muse Desk.lnk" "$INSTDIR\MuseDesk.exe" "" "$INSTDIR\MuseDesk.exe" 0
  ${EndIf}

  ; Autostart (optional checkbox).
  ${If} $DoAutostart == ${BST_CHECKED}
    WriteRegStr HKCU "${RUN_KEY}" "MuseDesk" '"$INSTDIR\MuseDesk.exe"'
  ${Else}
    DeleteRegValue HKCU "${RUN_KEY}" "MuseDesk"
  ${EndIf}

  ; Uninstaller + Windows Apps registration (per-user).
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "${APPNAME}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "${PUBLISHER}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  ${If} ${FileExists} "$INSTDIR\MuseDeskPanel.exe"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\MuseDeskPanel.exe"
  ${Else}
    WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\MuseDesk.exe"
  ${EndIf}
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1

  ; Launch after install (optional checkbox). Starting the agent
  ; opens the panel in the Tauri app.
  ${If} $DoLaunch == ${BST_CHECKED}
    Exec '"$INSTDIR\MuseDesk.exe"'
  ${EndIf}
SectionEnd

Section "Uninstall"
  SetShellVarContext current
  nsExec::ExecToLog 'taskkill /IM MuseDeskPanel.exe /F'
  nsExec::ExecToLog 'taskkill /IM MuseDesk.exe /F'
  Sleep 500

  Delete "$DESKTOP\Muse Desk.lnk"
  Delete "$SMPROGRAMS\Muse Desk.lnk"
  DeleteRegValue HKCU "${RUN_KEY}" "MuseDesk"
  DeleteRegKey HKCU "${UNINSTALL_KEY}"

  ; Remove installed files. User data in %APPDATA%\MuseDesk and
  ; %USERPROFILE%\MuseDeskFiles is intentionally kept.
  RMDir /r "$INSTDIR"
SectionEnd
