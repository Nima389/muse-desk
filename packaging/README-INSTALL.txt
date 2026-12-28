Muse Desk 0.1.0 - Installation
============================

Requirements
------------
- Windows 10 or 11, 64-bit (x64).
- No administrator rights are needed.
- No runtime needs to be installed; 2BDesk.exe is a single native binary.

Install
-------
1. Extract the whole zip to a folder (do not run the installer from
   inside the zip).
2. Open PowerShell in that folder and run:

       powershell -ExecutionPolicy Bypass -File .\install.ps1

   The installer copies the app to %LOCALAPPDATA%\2BDesk, creates
   Desktop and Start Menu shortcuts, asks whether to start the app
   automatically when you sign in (default: No), and then launches it.

   Note: the exe is not code-signed yet, so Windows SmartScreen may
   show a warning. Only run it if you received the zip from a source
   you trust and its SHA-256 matches SHA256SUMS.txt. In the SmartScreen
   dialog, choose "More info" and then "Run anyway".

First run
---------
- Muse Desk runs in the system tray (next to the clock). Click its tray
  icon to open the local control panel; the panel link contains a
  security token, so opening the panel address directly will not work.
- In the panel you can review allowed folders, access levels, pairing,
  pending confirmations, and the audit log. The panel interface is in
  Persian; the installer and this file are in English so they display
  correctly in any terminal.
- Emergency stop: the button in the panel, the tray menu, or Ctrl+Alt+P.

Portable use
------------
You can also just run 2BDesk.exe directly from the extracted folder
without installing. Settings and pairing data are stored in
%APPDATA%\2BDesk either way.

Uninstall
---------
Run:

    powershell -ExecutionPolicy Bypass -File .\uninstall.ps1

It closes the app, removes shortcuts, the autostart entry and the
install folder, and asks whether to also delete your data in
%APPDATA%\2BDesk (default: keep it, so pairing survives a reinstall).

More documentation (in Persian) is in README.fa.md and the docs folder.
