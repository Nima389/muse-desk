Muse Desk 0.3.2 - Installation
============================

Requirements
------------
- Windows 10 or 11, 64-bit (x64).
- No administrator rights are needed.
- No runtime needs to be installed; MuseDesk.exe is a single native binary.

Install
-------
1. Extract the whole zip to a folder (do not run the installer from
   inside the zip).
2. Open PowerShell in that folder and run:

       powershell -ExecutionPolicy Bypass -File .\install.ps1

   The installer copies the app to %LOCALAPPDATA%\MuseDesk, creates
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
  pending confirmations, and the audit log. The panel is available in
  Persian and English; the installer and this file are in English so
  they display correctly in any terminal.
- Emergency stop: the button in the panel, the tray menu, or Ctrl+Alt+P.

Portable use
------------
You can also just run MuseDesk.exe directly from the extracted folder
without installing. Settings and pairing data are stored in
%APPDATA%\MuseDesk either way.

Upgrading from 0.1.x (2BDesk)
-----------------------------
Just run the new install.ps1. It stops the old app, copies your
settings and pairing from %APPDATA%\2BDesk to %APPDATA%\MuseDesk
(the old folder is kept as a backup), removes the old install folder
and shortcuts, creates the default shared folder
%USERPROFILE%\MuseDeskFiles (your old 2BDeskFiles folder is left
untouched), and keeps your previous autostart choice.

Updates
-------
Muse Desk can check for and install updates itself from the panel.
Downloads are verified against SHA256SUMS.txt (and a detached
signature when published) before anything is replaced, and your
configuration is preserved. You can also update manually at any time
by extracting a newer zip and running its install.ps1.

Uninstall
---------
Run:

    powershell -ExecutionPolicy Bypass -File .\uninstall.ps1

It closes the app, removes shortcuts, the autostart entry and the
install folder, and asks whether to also delete your data in
%APPDATA%\MuseDesk (default: keep it, so pairing survives a reinstall).

More documentation (in Persian) is in README.fa.md and the docs folder.
