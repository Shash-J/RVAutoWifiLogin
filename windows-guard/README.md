# RVCE LinkGuard (Browser-Free Wi-Fi & Sophos Guard)

<p align="center">
  <img src="./assets/rvce_linkguard_256.png" alt="RVCE LinkGuard Logo" width="128" />
</p>

Optional Windows companion app for keeping a laptop connected to **RVCE Wi-Fi (802.1X PEAP)** and **Sophos Captive Portal** across multi-day unattended runs, even when the browser is closed or sleeping tabs.

> **Security:** Zero credentials are stored in this repository. Credentials are entered interactively on the user's own PC and encrypted with **Windows DPAPI** in `%LOCALAPPDATA%\RVCEAlwaysOn\creds.xml` (readable only by that Windows user account).

## Option 1 (Recommended): **RVCE LinkGuard** (`v2.1.0` Single-File Native Engine)

Double-click `RVCE_AlwaysOn.bat` (100% self-contained with embedded C# engine + multi-resolution `rvce_linkguard.ico`):

- **Branded native engine (`rvce_guard.exe`):** Compiles once via built-in `.NET Framework 4.x` `csc.exe` with embedded `RVCE LinkGuard` metadata and 6-size logo (`16`-`256 px`), then runs with **zero PowerShell** in memory (`~20.4 MB` flat Private RAM, `0` handle leak, `0 netsh` polling spawns).
- **Direct `wlanapi.dll` + `.NET NetworkInterface`:** Eliminates PowerShell 5.1 `Get-NetIPConfiguration` CIM leak (`9.3 GB` / `49.6k` handles in v1.0).
- **Battery-aware adaptive intervals:** AC (`15s` Wi-Fi / `45s` probe / `120s` live / `120s` log) vs Battery (`30s` Wi-Fi / `90s` probe / `150s` live / `300s` log) + `NetworkChange` wake-up + releases `Keep-Awake` at `<=15%` battery on DC.
- **Close the window (`X` or `Ctrl+C`):** Instantly restores normal Wi-Fi and sleep.

Optional flags: `--selftest`, `--status`, `--soak <N>`, `--reset-creds`.

Use `Toggle_RVCE_AutoStart.bat` to toggle Windows sign-in auto-start ON/OFF.

## Option 2: Background Scheduled Task (No CMD Window)

```powershell
.\setup_rvce_watchdog.ps1
.\rvce_watchdog.ps1 -Mode Status
.\rvce_watchdog.ps1 -Mode TestProbe
.\uninstall_rvce_watchdog.ps1 -DeleteData
```
