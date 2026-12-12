# Running winget from the Agent's SYSTEM service

Research for issue #294. Date of research: 2026-12-12. Latest winget release at that date: v1.30.320.

Items marked **(inference)** are my reading of the sources, not something a source states. Items marked **(unverified)** I could not confirm from a primary source.

## Summary

- Microsoft says the winget CLI is **not supported** in the SYSTEM context. The App Installer is an MSIX package registered per user, and it cannot be registered for SYSTEM. Microsoft supports only the `Microsoft.WinGet.Client` PowerShell module there, for machine-wide apps. [1]
- In practice `winget.exe` runs as SYSTEM from its versioned `WindowsApps` folder. This is a community workaround that a winget maintainer called "not an officially supported workaround" but said he knew of nothing about to break it. [2]
- winget ships only on Windows 10 1809+, Windows 11 and Windows Server 2025 with the desktop experience. Server 2016 is out. Server 2019 and 2022 are manual installs and not supported. The Agent must feature-detect it. [1][3][4]
- As SYSTEM, winget sees only machine-scope apps. User-scope apps live under each user's registry hive and are invisible. [5]
- There is no stable machine-readable output in a released winget. `--format json` for `list` and `upgrade` is an open PR. Today the choices are text-table parsing, the PowerShell module, or the in-process COM API. [6]
- Recommendation: spawn the resolved `winget.exe` by absolute path, run one package at a time, key on the exit code (an HRESULT), and parse the `upgrade` table only to discover candidates. Switch to `--format json` once it ships. Details in "Recommendation".

## 1. Where winget exists, and how to detect it

| OS | winget status | Source |
|---|---|---|
| Windows 10 1809 (build 17763) or later | Supported, via App Installer (Store-delivered). Not available until a user has signed in once, because the Store registers it per user. | [1] |
| Windows 11 | Included, same delivery. | [1] |
| Windows Server 2025, desktop experience | Included, delivered via Windows updates. | [1][3] |
| Windows Server 2025 Server Core / headless | Not available. | [3] |
| Windows Server 2022 | Not shipped. A maintainer called it "experimental" (2024). An open issue asks where the install instructions are. Server Core 2022 needs hacks. | [4][7][8] |
| Windows Server 2019 (build 17763) | Same build as 1809, so the CLI floor is met, but it is not shipped. v1.7.10514 crashed with `0xc0000005` on this build when using a REST source (issue closed; I did not verify the fix). | [9] |
| Windows Server 2016 (build 14393) | Below the 1809 floor. Not supported. **(inference from [1])** | [1] |
| Windows 10 LTSC | LTSC 2019 is build 17763, so the floor is met, but LTSC has no Store, so App Installer is a manual install. **(unverified)** | |
| Windows Sandbox | No winget; bootstrap it with `Repair-WinGetPackageManager`. | [1] |

The Learn page also says a freshly provisioned machine has no winget until the first user logs in, and that `Add-AppxPackage -RegisterByFamilyName -MainPackage Microsoft.DesktopAppInstaller_8wekyb3d8bbwe` forces registration. [1]

The Agent already supports Windows 10 and Server 2016 or later, so winget being absent is a normal case.

**Detection (inference):** winget is present when the path resolver in section 2 finds a `winget.exe` and `winget.exe --version` exits 0. Treat anything else (no folder, no output, exit `0xC0000135`) as "winget unavailable on this Endpoint" and report that rather than failing the job. The winget-cli troubleshooting guide says the App Installer version should be above 1.11.11451. [12]

Observed failure to plan for: winget printing nothing and exiting `-1073741515` (`0xC0000135`, a missing DLL) on some machines. Installing the Visual C++ redistributable fixed it. [11] A related workaround adds the `Microsoft.VCLibs.140.00.UWPDesktop_*` folder from `WindowsApps` to PATH. [2]

## 2. Finding the absolute path as SYSTEM

The facts:

- winget lives at `C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_<version>_<arch>__8wekyb3d8bbwe\winget.exe`. The version is in the folder name and changes on every App Installer update. [2][11]
- The `%LOCALAPPDATA%\Microsoft\WindowsApps\winget.exe` alias is per user. SYSTEM's profile does not have it. [10][12] An open issue shows the COM server lookup resolving into SYSTEM's missing `systemprofile\...\windowsapps` folder. [13]
- The community SYSTEM workaround enumerates `C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe` with `Resolve-Path`, takes the last entry, and runs `winget.exe` in it. A maintainer endorsed it as unofficial but not about to break. [2]
- A log from a manually installed Server 2019 shows `C:\Program Files\Microsoft\winget\winget.exe`. This appears to be a non-Store install location. **(inference)** [9]

**Fitting this into the absolute-path rule.** `system_tool()` in `valencermm-agent/src/system_tool.rs` maps a name into `GetSystemDirectoryW` and cannot express winget, because the path is versioned and outside System32. Suggested approach **(inference)**:

1. Add a separate `winget_path()` next to `system_tool`, not a change to it.
2. Take the base directory from the Windows API, not from an environment variable the service could inherit. Use `SHGetKnownFolderPath(FOLDERID_ProgramFiles)` (native 64-bit) and append `WindowsApps`.
3. Enumerate `Microsoft.DesktopAppInstaller_*__8wekyb3d8bbwe` directories that match the machine architecture (x64 or arm64). Skip the `neutral` resource packages and the x86 package.
4. Parse the version from the folder name numerically (not as a string) and pick the highest. Old versions may linger after updates (issue title only; I did not read it). [14]
5. Require `winget.exe` to exist in it and return the absolute path. Return `None` otherwise, as the "not available" signal.
6. Resolve it at each job, not once at startup, because App Installer updates change the path.
7. Extend `valencermm-agent/tests/system_tool_scan.rs` so it allows only this resolver to spawn something not under System32.

Why this keeps the rule's intent: the rule exists so a planted binary cannot run as SYSTEM. `WindowsApps` is a protected package directory, so a standard user cannot plant a file there **(unverified; check the ACL on a test machine)**. The bare name `winget` would be found via PATH or the Agent's own folder, which is exactly the risk the module doc describes.

Spawn it with the working directory set to a fixed safe directory, and consider prepending the VCLibs folder to the child's PATH only (not the service's). [2][11]

## 3. Scope: what SYSTEM can and cannot see

- winget reads installed-app data from the registry for the local machine and the **current user**. As SYSTEM, apps installed in a specific user's scope are not visible, because their data sits under that user's SID. Quote from a maintainer: "any applications installed in a specific user scope won't be visible to SYSTEM". [5]
- `winget list` and `winget upgrade` accept `--scope user|machine` as an installed-package filter. [15][16] A bug report says `winget list --scope machine` fails with an error (open). [17]
- Reports that machine-scope installs are shown with the wrong ID under SYSTEM (for example `{GUID}` or `Chromium` instead of the winget ID) and then not upgraded (open, winget 1.6.3133). [18] So "SYSTEM can upgrade everything machine-scope" is not guaranteed; expect some installed apps to go unmatched. **(inference)**
- Maintainer's stated intent for system context: only packages that support machine scope are allowed by default; `--force` can override but the installer may not honor it. [19] The `install --scope` option and the module's `-Scope` parameter exist; the module accepts `Any`, `User`, `System`, `UserOrUnknown`, `SystemOrUnknown`. [15][20]
- MSIX/Store-style packages need a user. For those, the module's `Install-WinGetPackage -Scope System` is said to register the package for each user at login. [19] The Learn page also says scope behavior is reliable for MSIX, mostly reliable for MSI, and "not necessarily deterministic" for EXE installers. [1]
- `winget upgrade` has no documented `--scope` for choosing where to install; the issue asking for it is open. [21] The Learn page does list `--scope` for upgrade as a "scope filter". [16]

Practical consequence: the Agent can inventory and upgrade machine-wide apps (MSI, most EXE with machine installers). It cannot see or upgrade per-user apps, and the UI should say "machine-wide applications only".

## 4. Machine-readable output

| Option | State | Notes |
|---|---|---|
| Text table from `winget upgrade` / `winget list --upgrade-available` | Works today | Fixed-width table, header names are localized, progress spinner characters (`- \ | /`) appear when stdout is captured. [22] Brittle. |
| `winget export -o file.json` | Works today | JSON with `Sources` and `Packages` (`PackageIdentifier`, optional `Version`) for installed packages matched to a source. Has `--include-versions`. [23] It lists what is installed, not what has an upgrade. Reported to work under SYSTEM. [18] |
| `winget list/upgrade --format json` | Open PR #6346, not merged. The release notes of v1.30.320 do not mention it. | Covers list and upgrade-listing only; it rejects `upgrade --all --format json`. [6][24] Tracked by parent issue #184. |
| `Microsoft.WinGet.Client` PowerShell module | Released, works as SYSTEM with conditions | `Get-WinGetPackage`, `Update-WinGetPackage`, `Install-WinGetPackage`. Update/install return `PSInstallResult` with `Id`, `Name`, `Source`, `InstallerErrorCode`, `ExtendedErrorCode`, `RebootRequired`, `Status`. [25] Conditions: a maintainer says SYSTEM needs PowerShell 7 run with `-MTA`. [2] Windows PowerShell 5.1 gives "This cmdlet is not supported in Windows PowerShell" under a service. [26] Regression reports: `Get-WinGetPackage` exits 1 under SYSTEM since v1.12.440 for one user, which a maintainer could not reproduce. [27] Also `Find-WinGetPackage` crash on Server 2022. [4] |
| COM API (`Microsoft.Management.Deployment`) | Released | Out-of-process COM fails under SYSTEM because it cannot find `WindowsPackageManagerServer.exe`. [13] The in-process variant is the intended SYSTEM route, per a maintainer. [2][13] A working sample is lacking. [13] Needs a C++/C# shim, not natural from Rust. |

PowerShell 7 is not part of Windows, so the module path adds a dependency the Agent would have to install and manage. **(inference)**

## 5. Exit codes and non-interactive flags

The process exit code is the winget HRESULT as a signed 32-bit integer. For example `0x8A15002B` is `-1978335189`. The full table is generated from the source by `winget error --output`. [28] Relevant entries:

| Code | Name | Meaning |
|---|---|---|
| `0` | success | |
| `0x8A15002B` | UPDATE_NOT_APPLICABLE | No applicable update found. Not a failure for an upgrade job. |
| `0x8A15002C` | UPDATE_ALL_HAS_FAILURE | `upgrade --all` completed with failures. Gives no per-package detail. |
| `0x8A150109` | INSTALL_REBOOT_REQUIRED_TO_FINISH | Restart to finish installation. |
| `0x8A15010A` | INSTALL_REBOOT_REQUIRED_FOR_INSTALL | Install failed; restart then retry. |
| `0x8A15010B` | INSTALL_REBOOT_INITIATED | PC will restart. |
| `0x8A150102` | INSTALL_IN_PROGRESS | Another installation is running. Retry later. |
| `0x8A150101` / `0x8A150103` / `0x8A150111` | PACKAGE_IN_USE / FILE_IN_USE / IN_USE_BY_APPLICATION | App is running or files locked. |
| `0x8A150041` | PACKAGE_AGREEMENTS_NOT_ACCEPTED | Needs `--accept-package-agreements`. |
| `0x8A150046` | SOURCE_AGREEMENTS_NOT_ACCEPTED | Needs `--accept-source-agreements`. |
| `0x8A150010` | NO_APPLICABLE_INSTALLER | No installer fits this system (often scope or architecture). |
| `0x8A150050` | UPGRADE_VERSION_UNKNOWN | Version unknown and no override. |
| `0x8A150107` | INSTALL_NO_NETWORK | No connectivity. |
| `0x8A150105` | INSTALL_DISK_FULL | Disk full. |
| `0x8A15010F` / `0x8A15003A` | INSTALL_BLOCKED_BY_POLICY / BLOCKED_BY_POLICY | Group Policy blocks it. |
| `0x8A150115` | INSTALL_CUSTOM_ERROR | Installer-specific error. |
| `0x8A150019` | COMMAND_REQUIRES_ADMIN | Needs elevation. |
| `0xC0000135` (`-1073741515`) | not a winget code | A DLL was missing; winget never started. [11] |

For installer-native codes that winget passes through (MSI 1603, 3010 and so on), `winget error <code>` describes them. [10] Whether an MSI 3010 "reboot required" is mapped to `0x8A150109` I could not confirm. **(unverified)**

**Non-interactive flags** (per the `install` and `upgrade` pages [15][16]):

- `--silent` (`-h`): suppress installer UI. Default is progress UI.
- `--accept-package-agreements`: avoid the license prompt. It does not cover optional bundled software.
- `--accept-source-agreements`: avoid the source terms prompt. Also accepted by `list` and `export`. [15][23]
- `--disable-interactivity`: disable interactive prompts. Global option. [1]
- `--allow-reboot`: lets winget reboot. The Agent should not pass this; report reboot-needed instead. **(inference)**
- `--nowarn` / `--ignore-warnings`: suppress warnings.
- `--include-unknown`, `--include-pinned`: widen `upgrade`. Without `--include-unknown`, apps whose version cannot be read are never upgraded. [16]
- `--log <file>` / `--verbose-logs`: logs go by default to `%LOCALAPPDATA%\Packages\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe\LocalState\DiagOutputDir`, a per-user path, so under SYSTEM pass `--log` to a path the Agent controls. [10][16]

**Per-package results.** `upgrade --all` gives one exit code (`0x8A15002C` on any failure) and the per-package outcome only in text. `upgrade --id <id> --exact` gives a clean per-package exit code. **(inference)** So: list candidates once, then run one `upgrade` per package.

## 6. Hangs, prompts, reboots, durations

- **Source agreement prompt.** A first-time account can fail on the `msstore` source agreement even when both accept flags are passed (winget 1.6.2771 on Server 2022, via Ansible; open). A maintainer said the source can change its agreement. The reporter's workaround was a manual `winget source update`. [29] Mitigation **(inference)**: run `winget source update --accept-source-agreements --disable-interactivity` first, or pass `--source winget` to avoid `msstore`.
- **No output.** Some SYSTEM runs print nothing (see `0xC0000135` above). [11]
- **Spinner noise.** Captured output contains spinner characters. [22]
- **Installer UI.** `--silent` depends on the installer type; Learn lists EXE, MSI, MSIX, Inno, NSIS, Burn, ZIP, portable and font types, and scope or silent behavior varies by type. [1] An installer that ignores silent mode and waits for a click will hang in session 0 with no visible window. **(inference; winget has no documented timeout)** The Agent must enforce its own timeout and kill the process tree.
- **Running apps.** `INSTALL_PACKAGE_IN_USE` and `FILE_IN_USE` mean the target is open; the Agent should report and retry later, not force-kill.
- **Reboots.** `0x8A150109` means the install worked but needs a restart; surface as "reboot required". Do not treat as failure.
- **Concurrency.** `0x8A150102` means another install is running (could be another winget or Windows Installer). Serialize winget runs in the Agent.
- **Typical durations.** I found no primary source giving durations. They depend on the package's installer and download size. Measure on test machines and set the timeout from that. **(unverified)**

## Recommendation

1. Treat winget as an optional capability. Detect it per job via the resolver in section 2, and report "winget not available" on Server 2016, most Server 2019/2022 and Server Core.
2. Use the CLI by absolute path now. It is the only option with no extra runtime, even though Microsoft calls the CLI unsupported under SYSTEM. Record this in the doc as an accepted risk, and keep the PowerShell module as the fallback if a future App Installer breaks SYSTEM CLI use. The module needs PowerShell 7 with `-MTA`, which the Agent cannot assume.
3. Discover upgrades with `winget upgrade --accept-source-agreements --disable-interactivity --source winget` (and optionally `--scope machine`), parsed by header column positions, tolerant of spinner lines. Replace with `--format json` when PR #6346 ships and a release containing it is the minimum we require.
4. Apply upgrades one package at a time: `upgrade --id <id> --exact --silent --accept-package-agreements --accept-source-agreements --disable-interactivity --log <agent-owned file>`. Map the signed exit code to the HRESULT table above. Treat `0x8A15002B` as "already current" and `0x8A150109` as "success, reboot required".
5. Run `winget source update` before listing and apply a per-run timeout with process-tree kill.
6. Tell Operators in the UI and `doc/guide/` that only machine-wide apps are covered. Update `doc/security.md` (a SYSTEM service spawning an app from `WindowsApps` and running third-party installers as SYSTEM).

## Not covered

I did not run winget on a Windows machine. The `WindowsApps` ACL, the LTSC behavior, MSI 3010 mapping, and installer durations need a test on real Windows 10, Server 2019, 2022 and 2025 machines.

## Sources

1. Microsoft Learn, Use WinGet to install and manage applications: https://learn.microsoft.com/en-us/windows/package-manager/winget/
2. winget-cli issue 3049, System Context (maintainer comments): https://github.com/microsoft/winget-cli/issues/3049
3. winget-cli issue 5207, Clarification on Windows Server 2025: https://github.com/microsoft/winget-cli/issues/5207
4. winget-cli issue 5626, Find-WinGetPackage crashes PowerShell on Windows Server 2022: https://github.com/microsoft/winget-cli/issues/5626
5. winget-cli issue 4332, Winget as SYSTEM fails to upgrade certain packages: https://github.com/microsoft/winget-cli/issues/4332
6. winget-cli pull request 6346, Add JSON format for list outputs: https://github.com/microsoft/winget-cli/pull/6346
7. winget-cli issue 4146, Winget fails to update source ... (maintainer: experimental on Server 2022): https://github.com/microsoft/winget-cli/issues/4146
8. winget-cli issue 4502, where are Windows Server 2022 installation instructions: https://github.com/microsoft/winget-cli/issues/4502
9. winget-cli issue 5318, Windows 10 v1809 and Server 2019 support was lost after v1.7.3481-preview: https://github.com/microsoft/winget-cli/issues/5318
10. Microsoft Learn, Debugging and troubleshooting WinGet (includes the "System Context" section and exit codes): https://learn.microsoft.com/en-us/windows/package-manager/winget/troubleshooting
11. winget-cli issue 2748, No output for winget running as system: https://github.com/microsoft/winget-cli/issues/2748
12. winget-cli troubleshooting guide: https://github.com/microsoft/winget-cli/tree/master/doc/troubleshooting
13. winget-cli issue 4944, COM API FindPackages fails under LOCAL SYSTEM: https://github.com/microsoft/winget-cli/issues/4944
14. winget-cli issue 5277, Old Winget Version Files Exist: https://github.com/microsoft/winget-cli/issues/5277
15. Microsoft Learn, install command: https://learn.microsoft.com/en-us/windows/package-manager/winget/install
16. Microsoft Learn, upgrade command: https://learn.microsoft.com/en-us/windows/package-manager/winget/upgrade
17. winget-cli issue 3898, `winget list --scope machine` fails: https://github.com/microsoft/winget-cli/issues/3898
18. winget-cli issue 3921, cannot update machine-scope apps in system context: https://github.com/microsoft/winget-cli/issues/3921
19. winget-cli issue 4365, Better support for system context: https://github.com/microsoft/winget-cli/issues/4365
20. Update-WinGetPackage help source: https://github.com/microsoft/winget-cli/blob/master/src/PowerShell/Help/Microsoft.WinGet.Client/Update-WinGetPackage.md
21. winget-cli issue 2145, Add ability to specify `--scope` to `winget upgrade`: https://github.com/microsoft/winget-cli/issues/2145
22. winget-cli issue 4332 (spinner output in the reporter's log): https://github.com/microsoft/winget-cli/issues/4332
23. Microsoft Learn, export command: https://learn.microsoft.com/en-us/windows/package-manager/winget/export
24. winget-cli issue 184, JSON Formatted Output Support: https://github.com/microsoft/winget-cli/issues/184
25. PSInstallResult source: https://github.com/microsoft/winget-cli/blob/master/src/PowerShell/Microsoft.WinGet.Client.Engine/PSObjects/PSInstallResult.cs
26. winget-cli issue 4838, Get-WinGetPackage in a Windows Service context: https://github.com/microsoft/winget-cli/issues/4838
27. winget-cli issue 5991, PowerShell module not working in system context: https://github.com/microsoft/winget-cli/issues/5991
28. winget-cli return codes (generated by `winget error --output`): https://github.com/microsoft/winget-cli/blob/master/doc/windows/package-manager/winget/returnCodes.md
29. winget-cli issue 4146 (source agreement failure): https://github.com/microsoft/winget-cli/issues/4146
