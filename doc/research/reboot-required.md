# Detecting a required reboot after an Update Install (apt, dnf, Windows)

Research for [#161](https://github.com/mtelahun/rusty-rmm/issues/161) (map
[#160](https://github.com/mtelahun/rusty-rmm/issues/160)). The question: after an Update
Install, how does the Agent reliably tell whether the Endpoint needs a reboot, does the
signal hold when the install ran in a `systemd-run` unit (Linux) or a SYSTEM scheduled task
(Windows), and how does the Agent reboot after a short delay so it can report first?

Sources: man pages and package files read on the research machine (Ubuntu, systemd 259.9,
`update-notifier-common` 3.207, `unattended-upgrades` 2.12), the dnf-plugins-core and dnf5
upstream source and docs, Fedora package pages, Debian's package contents search, and
Microsoft Learn. Where no primary source says something, the doc says "not documented" or
"unverified". Web pages were read through a summarizer, except the dnf-plugins-core
`needs_restarting.py` source, which was read raw. Quoted text is verbatim. Repo context:
`rustyrmm-agent/src/update_install.rs` (Linux installs run in `systemd-run --unit=… --collect`)
and `update_install_windows.rs` (SYSTEM scheduled task; `BUSY_SCRIPT` already reads
`Microsoft.Update.SystemInfo` `RebootRequired`).

## Summary

- **apt.** The signal is the file `/var/run/reboot-required` (`/var/run` is a symlink to
  `/run`), with `/var/run/reboot-required.pkgs` listing the packages. dpkg and apt don't write
  it. Maintainer scripts and kernel hooks do, by calling
  `/usr/share/update-notifier/notify-reboot-required` (shipped by `update-notifier-common` on
  Ubuntu, `reboot-notifier` on Debian) or by touching the file. Ubuntu Server has it through
  the `ubuntu-server` metapackage. A Debian or minimal image without those packages may never
  write it, so a missing file means "unknown", not "no reboot needed". `/run` is tmpfs, so a
  reboot clears the file.
- **dnf.** `dnf needs-restarting -r`: exit 1 = reboot recommended, 0 = not. dnf 4: from
  `dnf-plugins-core`. dnf5: `dnf5 needs-restarting` from `dnf5-plugins`, which `dnf5` only
  *recommends* (and only when `dnf-plugins-core` is installed). In dnf5 `-r` is a no-op kept
  for compatibility, and the command has the same meaning. Not documented as installed on
  every image, so the Agent must treat a missing command as "unknown".
- **Neither Linux signal depends on where the install ran.** The file is in `/run` and
  `needs-restarting` compares package install times with boot time, so a `systemd-run` unit
  doesn't hide them. Neither says *this install* caused the reboot: both stay true until the
  next boot. Take a baseline before the install.
- **Windows.** `ISystemInformation.RebootRequired` (`Microsoft.Update.SystemInfo`) is the
  machine-wide "restart is required to complete the installation or uninstallation of one or
  more updates". `IInstallationResult.RebootRequired` is the answer for the batch just
  installed. No page read restricts either for a local SYSTEM caller. That `RebootRequired`
  really turns True under a SYSTEM scheduled task is unverified (needs a VM).
- **Reboot after a delay.** Linux: `shutdown -r +1 "<msg>"`. Windows:
  `shutdown /r /t 60 /c "<msg>" /d p:2:17`. Send the Command's result first, then reboot.
- **Recommendation.** Record the reboot flag before the install (the Windows busy check
  already refuses to start while one is pending), read it again after, and report "reboot
  required by this install" only when the flag is new, or (Windows) when the install result
  says so.

## 1. apt (Debian/Ubuntu): `/var/run/reboot-required`

**Who writes it** (files on the research machine, Ubuntu):

| Writer | Package | Behaviour |
|---|---|---|
| `/usr/share/update-notifier/notify-reboot-required` | `update-notifier-common` (Ubuntu) | writes `*** System restart required ***` to `/var/run/reboot-required` and appends `$DPKG_MAINTSCRIPT_PACKAGE` to `/var/run/reboot-required.pkgs`. Exits early for `linux-image-extra*` postrm |
| `/etc/kernel/postinst.d/update-notifier` | `update-notifier-common` | same script, attributed to `linux-base`. Skips kernel packages when canonical-livepatch covers the kernel |
| `/etc/kernel/postinst.d/unattended-upgrades` | `unattended-upgrades` (Ubuntu) | `touch /var/run/reboot-required` and appends the package to `.pkgs` if not listed |
| maintainer scripts | `libc6`, `dbus`, `libpam0g`, `gnome-shell` and others (found with `grep` in `/var/lib/dpkg/info/*.postinst`) | the libc6 postinst runs `if [ -x /usr/share/update-notifier/notify-reboot-required ]; then … fi` |

The libc6 guard shows the dependency: where the notify script isn't installed, a libc6
upgrade writes nothing. (The dbus postinst prints "A reboot is required to replace the running
dbus-daemon" to stderr and, on this machine, also calls the script elsewhere in the file.)

**Minimal and server images.**

- `update-notifier-common` has `Priority: optional` and is a reverse dependency of
  `ubuntu-server`, `update-notifier` and `byobu` (`apt-cache rdepends`). A standard Ubuntu
  Server install therefore has it. A container or minimal cloud image without `ubuntu-server`
  may not (not checked on such an image).
- Debian: Debian's package contents search on trixie finds `notify-reboot-required` only in
  `reboot-notifier` (at `/usr/share/reboot-notifier/` and `/usr/share/update-notifier/`), and
  finds no package with `/etc/kernel/postinst.d/unattended-upgrades`. So a stock Debian
  server writes the file only if `reboot-notifier` (or something else providing the script) is
  installed. Other Debian releases were not searched, and that package's contents were not
  read.
- unattended-upgrades treats the file as the reboot signal: `reboot_required()` is
  `os.path.isfile(REBOOT_REQUIRED_FILE)`, and its automatic reboot runs
  `/sbin/shutdown -r <Automatic-Reboot-Time>` (default `now`) [`/usr/bin/unattended-upgrade`].
  The file is the Debian-family convention, but only where something writes it.
- `needrestart` (not installed by default on the research machine) is a possible second signal
  on Debian. Its output and exit codes were not checked (open question).

**In a `systemd-run` unit.** The writers run from dpkg maintainer scripts inside the unit and
write to `/run`. systemd's service defaults don't give a unit a private `/run`; sandboxing
such as `ProtectSystem=` and `PrivateTmp=` is opt-in [systemd.exec(5)], and `systemd_run_args`
sets none. So the file is visible from the Agent. This is inferred from the defaults, not
tested.

**Stale file.** The file can predate the install (an earlier Update, or the user never
rebooted). Record whether it exists, and its `.pkgs` lines, before the install. After the
install, "required by this install" means the file is new or `.pkgs` has a new package.

## 2. dnf (Fedora/RHEL): `needs-restarting`

| | dnf 4 | dnf5 |
|---|---|---|
| command | `dnf needs-restarting -r` (plugin `needs_restarting.py`) | `dnf5 needs-restarting` |
| exit codes | `-r, --reboothint`: "Only report whether a reboot is required (exit code 1) or not (exit code 0)." Source: `raise dnf.exceptions.Error()  # Sets exit code 1` | exit 1 if a reboot is recommended (with `--services`, also if a service needs restarting), 0 otherwise. `-r` "Has no effect, kept for compatibility with DNF 4", and `dnf4 needs-restarting -r` gives the same result as `dnf5 needs-restarting` |
| what counts | a package from `NEED_REBOOT = ['kernel', 'kernel-core', 'kernel-rt', 'glibc', 'linux-firmware', 'systemd', 'dbus', 'dbus-broker', 'dbus-daemon', 'microcode_ctl']` (extensible from configuration) with `pkg.installtime > boot_time` | "any important packages were installed or upgraded since boot": the kernel, systemd, packages with a `reboot_suggested` advisory, and packages named in `suggest-reboot.d` directories (install time compared with boot time) |
| boot time | systemd units-load timestamp, falling back to the newer of PID 1's start and the kernel boot time | same approach (systemd first, then the newer of the two) |
| side effect | none | when a reboot is needed and the process runs as root, writes `/run/reboot-required` (write errors ignored) |
| package | the plugin is in `python3-dnf-plugins-core`, from the `dnf-plugins-core` source. `/usr/bin/needs-restarting` is a separate symlink in `dnf-utils` (Fedora) / `yum-utils` (RHEL 8+ naming in the spec) | `dnf5-plugins`. `dnf5` has `Recommends: (dnf5-plugins if dnf-plugins-core)`, so it is a weak dependency |

Sources: [dnf4 needs-restarting](https://dnf-plugins-core.readthedocs.io/en/latest/needs_restarting.html),
[`needs_restarting.py`](https://github.com/rpm-software-management/dnf-plugins-core/blob/master/plugins/needs_restarting.py),
[dnf-plugins-core.spec](https://github.com/rpm-software-management/dnf-plugins-core/blob/master/dnf-plugins-core.spec),
[dnf5 needs-restarting](https://dnf5.readthedocs.io/en/latest/dnf5_plugins/needs_restarting.8.html),
dnf5 `needs_restarting.cpp` and `dnf5.spec`, and the [Fedora package page](https://packages.fedoraproject.org/pkgs/dnf5/dnf5-plugins/).

- Call the plugin form (`dnf needs-restarting -r` on dnf 4, `dnf5 needs-restarting` on dnf5),
  not `/usr/bin/needs-restarting`, which needs `dnf-utils`/`yum-utils`.
- Installed by default? Not documented in any page read. The Fedora page lists
  `needs-restarting` under the plugin packages, and `dnf5` only recommends its plugins, so an
  image built with weak dependencies off (`install_weak_deps=False`, common in minimal and
  container images) can lack it. Treat "command not found" or an unknown-command error as
  "unknown", and tell it apart from exit 1.
- Which dnf an Endpoint uses is the Agent's existing choice. The `-r` flag is harmless on
  dnf5, so one command line `needs-restarting -r` works on both through the matching binary.
- Both versions answer "since boot", not "since this install". Take a baseline before the
  install, as with apt.
- In a `systemd-run` unit. The check reads the rpm database and boot time, not the unit, so it
  can run from the Agent's own process after the unit ends. Not tested on a VM.

## 3. Windows

- `ISystemInformation::get_RebootRequired`: "Gets a Boolean value that indicates whether a
  system restart is required to complete the installation or uninstallation of one or more
  updates." Read-only. Created with the ProgID `Microsoft.Update.SystemInfo`
  [[ISystemInformation](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nn-wuapi-isysteminformation),
  [get_RebootRequired](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nf-wuapi-isysteminformation-get_rebootrequired)].
  The pages say nothing about what it reads, or about the calling account.
- `IInstallationResult::get_RebootRequired`: "Gets a Boolean value that indicates whether you
  must restart the computer to complete the installation or uninstallation of an update."
  `IInstallationResult` is what `IUpdateInstaller::Install` returns, and `GetUpdateResult(i)`
  gives the per-Update `IUpdateInstallationResult`
  [[IInstallationResult](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nn-wuapi-iinstallationresult),
  [get_RebootRequired](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nf-wuapi-iinstallationresult-get_rebootrequired)].
  The pages don't say how the batch value relates to the per-Update ones, and the
  `IUpdateInstallationResult` page was not read, so a per-Update `RebootRequired` is unverified.
- Before the install, `IUpdate.InstallationBehavior.RebootBehavior` (0 never, 1 always, 2 can
  request) predicts it, and `IUpdateInstaller.RebootRequiredBeforeInstallation` says one is
  already pending (previous research, `os-update-install.md`).
- The `...\WindowsUpdate\Auto Update\RebootRequired` registry key is only a fallback. The WUA
  SDK doesn't mention it.

**Which to read.** `IInstallationResult.RebootRequired` answers "does this install need a
reboot", with no stale-state problem, so `update_install.ps1` should write it into the result
file `update-<id>.json`, where a restarted Agent reads it after the task is gone.
`SystemInfo.RebootRequired` answers "is any reboot pending on this machine" (already used by
`BUSY_SCRIPT` to refuse a new install). It stays true until the next boot.

**In a SYSTEM scheduled task.** No page read restricts a local caller. The documented
restrictions are for remote use, where `ISystemInformation` is unavailable (previous
research). `BUSY_SCRIPT` already creates `Microsoft.Update.SystemInfo` and
`Microsoft.Update.Installer` from the Agent's own LocalSystem service. The per-install result
returns in-process to whichever process called `Install`, so the task sees it directly. Whether
`SystemInfo.RebootRequired` turns True under SYSTEM after an install that needs a restart is
unverified.

## 4. Rebooting after a short delay

The Agent should send the Command's result first and only then request the reboot, so the
Server doesn't see a dropped connection mid-Command.

| OS | Command | Source |
|---|---|---|
| Linux | `shutdown -r +1 "<message>"` | shutdown(8): `+m` is "the specified number of minutes m from now"; with no time, "+1" is implied. The time "specifies the earliest point in time the shutdown may take place; it is a lower bound only". If a time argument is used, "5 minutes before the system goes down the /run/nologin file is created", so with `+1` logins are blocked at once. A wall message "must specify a time argument, too". `-c` cancels, `--show` shows the pending one |
| Linux (alt) | `systemctl reboot --when=+1min` | systemctl(1): `--when=` schedules the action at a systemd.time(7) timestamp, "a lower bound only", `cancel` cancels. `reboot` "is asynchronous; it will return after the reboot operation is enqueued". The page lists `reboot` as "Added in version 246"; the version that added `--when=` was not found, so older systemd (RHEL 8/9) may lack it. Prefer `shutdown -r` |
| Windows | `shutdown /r /t 60 /c "<message>" /d p:2:17` | [shutdown](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/shutdown): `/r` restarts, `/t xxx` is the time-out in seconds, "The valid range is 0-315360000 (10 years), with a default of 30. If the timeout period is greater than 0, the /f parameter is implied", `/c` takes up to 512 characters, `/d p:xx:yy` marks a planned reason (2:17 is "Operating System: Hot fix (Planned)", 2:18 "Security fix (Planned)"), `/a` aborts "during the time-out period" |
| Windows (API) | `InitiateShutdownW(NULL, msg, 60, SHUTDOWN_RESTART \| SHUTDOWN_FORCE_SELF \| SHUTDOWN_FORCE_OTHERS, reason)` | [InitiateShutdownW](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-initiateshutdownw): needs `SE_SHUTDOWN_NAME`. A grace period above 0 without `SHUTDOWN_FORCE_SELF` fails with `ERROR_INVALID_PARAMETER`. A zero reason is logged as unplanned. "Even if the timeout value is zero, the shutdown can still be aborted by applications, services, or even the system." A second request while one is scheduled fails with `ERROR_SHUTDOWN_IS_SCHEDULED` unless `SHUTDOWN_GRACE_OVERRIDE` is set |

- Existing practice: unattended-upgrades runs `/sbin/shutdown -r <when>`; dnf-automatic's
  default `reboot_command` is `shutdown -r +5 '…'` (previous research).
- The shutdown(8) page doesn't say whether `shutdown -r +1` returns at once or stays in the
  foreground until the time arrives. Spawn it without waiting on it. The Agent's systemd unit
  uses `KillMode=control-group`, so a shutdown process left running inside the Agent's cgroup
  would be killed on an Agent restart: schedule it through logind (which is what `shutdown`
  with a time does on systemd hosts, per systemctl's `--when=`; not confirmed for `shutdown`
  itself) or run it in a transient unit.
- `/t > 0` on Windows implies `/f`, so it force-closes applications. Whether a Command-driven
  reboot may discard unsaved data is a product decision.
- After the restart, the Agent can confirm the outcome from the new boot time (previous
  research, section 5).

## Open questions (unverified)

- On a Windows VM, after installing a cumulative Update from the SYSTEM scheduled task: do
  `IInstallationResult.RebootRequired` and `SystemInfo.RebootRequired` both turn True?
- Does `IUpdateInstallationResult` expose its own `RebootRequired` per Update?
- Does a stock Debian server write `/var/run/reboot-required` after a kernel or libc6
  upgrade without `reboot-notifier`? Only the trixie contents search was read.
- Is `needs-restarting` present by default on Fedora Server, Fedora/RHEL minimal and cloud
  images (dnf4 `dnf-plugins-core`, dnf5 `dnf5-plugins`)? The pages read don't say what each
  image installs.
- Which systemd version added `systemctl reboot --when=`? Does `shutdown -r +N` stay in the
  foreground?
- `needrestart` as a Debian fallback: its output and exit codes.
