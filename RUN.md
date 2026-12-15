# Build PIA AmneziaWG Finder Setup EXE

This produces an **unsigned, single-file installer** for native Intel/AMD x64 Windows 10 and 11. It does not support Windows on Arm. You do not need a PIA account or administrator access to compile it. Windows prompts for administrator access when you run the finished installer.

## Windows

1. Install Go 1.25.14 and [NSIS](https://nsis.sourceforge.io/Download) 3.11. Make sure `go` and `makensis` are on your PATH. Reopen PowerShell after changing PATH.
2. In PowerShell, from the repository root, run:

   ```powershell
   git pull --ff-only
   .\build-finder.ps1
   makensis /WX .\packaging\Finder.nsi
   Get-FileHash .\dist\PIA-AmneziaWG-Finder-Setup.exe -Algorithm SHA256
   ```

   If `makensis` is not on PATH, run the compiler by its full path. For a default NSIS installation, use:

   ```powershell
   & "${env:ProgramFiles(x86)}\NSIS\makensis.exe" /WX .\packaging\Finder.nsi
   ```

## Linux cross-build

With Go 1.25.14, NSIS 3.11, Bash, curl, unzip, zip, and sha256sum installed:

```bash
git pull --ff-only
./build-finder.sh
makensis -WX packaging/Finder.nsi
sha256sum dist/PIA-AmneziaWG-Finder-Setup.exe
```

The app build checks the official Wintun archive's SHA-256. If the download host is unavailable, set `WINTUN_ZIP` to a local copy of that exact archive before running the app build.

## Output and installation

- **`dist/PIA-AmneziaWG-Finder-Setup.exe`** is the standalone installer. Send this file by itself.
- **`dist/finder/`** holds the app EXE, Wintun DLL, and documentation that NSIS packages. Rebuild the app first when the code changes; running NSIS alone just repackages the existing files.
- **`dist/PIA-AmneziaWG-Finder-Windows-x64.zip`** is the alternative installation bundle. It uses the PowerShell installer instead of Setup EXE.

For an upgrade, disconnect and quit Finder from the system tray before opening Setup. Double-click the installer, approve the Windows administrator prompt, then open **PIA AmneziaWG Finder** from Start. Setup installs to Program Files. It does not auto-start Finder, install a separate uninstaller, or change the machine's execution policy.

## Check before sharing

Run `7z t dist/PIA-AmneziaWG-Finder-Setup.exe` to verify archive integrity. For a stronger check, extract the installer using 7-Zip and compare the SHA-256 of its `PIA-AmneziaWG-Finder.exe` and `wintun.dll` to those in `dist/finder`. Before releasing a new build, smoke-test installation and launch on a native x64 Windows PC. Archive checks do not test the Windows installer or VPN connection at runtime.
