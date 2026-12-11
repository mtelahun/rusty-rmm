# Patching

Pending Updates, installing them by hand or on a schedule, keeping packages back with Holds, and Compliance. Patching works on Linux (apt, dnf) and Windows Endpoints; macOS Endpoints report no Updates.

## See pending Updates

The Agent reports its pending Updates, security ones marked.

**Web UI:** the Endpoint's **Updates** tab.

**CLI:**

```sh
valencermm updates list web-01      # security Updates first
valencermm updates check web-01     # refresh package metadata and re-check now (Online only)
```

## Install Updates on one Endpoint

**Web UI:** on the **Updates** tab, click **Install**, choose **All pending Updates** or **Security Updates only**, and a reboot choice:

- **Don't reboot**
- **Reboot if required**: only when the Endpoint reports it needs one.
- **Always reboot**: about a minute after the install, even if nothing was installed.

The **Update Installs** list below shows each install's state, results and reboot state.

**CLI:**

```sh
valencermm updates install web-01 --security --reboot if-required --wait
valencermm updates installs web-01
```

`--wait` waits for the end and exits 0 only if the install succeeded. If an Endpoint does not come back within 30 minutes of a reboot, a *not back after reboot* Alert opens.

## Schedule installs with an Update policy

Each Environment can have one Update policy: on which days, from what time and for how long Updates may install. During each window the Server starts one Update Install on every Online Endpoint of the Environment, retrying busy ones every 15 minutes. Times are in each Endpoint's own timezone; the policy's timezone is used for Endpoints that report none.

**Web UI:** the Environment's **Update policy** tab shows the next window, the last window's results and the one in progress, above a form for the whole policy: on or off, days, start time, length (1 to 8 hours), all or security Updates, reboot (never or if required), timezone and the Compliance thresholds. From an Endpoint, **Edit policy** on its **Scheduled patching** tab opens this tab.

**CLI:**

```sh
valencermm env policy show "Home"
valencermm env policy set "Home" --days tue,thu --start 02:00 --length 3 --security --reboot if-required
valencermm env policy set "Home" --days tue,thu --start 02:00 --length 3 --off   # keep it, but off
```

`set` replaces the days, start, length, selection and reboot, and turns the policy on unless `--off`. The timezone and Compliance thresholds keep their stored values unless you give them.

## Hold packages back

A Hold keeps matching Updates from being installed, by hand or by the policy, on one Endpoint or a whole Environment, until it is removed or expires. Installs report held Updates as *held*, and Updates that would pull in a held package as *blocked by hold*; neither counts as a failure.

Holds are managed from the CLI only:

```sh
valencermm updates hold add --environment "Home" --os apt --match 'linux-image-*' --note "kernel freeze until the 20th" --until 2026-12-20
valencermm updates hold add --endpoint web-01 --os windows --match KB5034441 --note "breaks the recovery partition"
valencermm updates holds --environment "Home"
valencermm updates hold remove <id>
```

`--match` is a glob (`*`, `?`) for apt and dnf, or a KB number for Windows.

## Compliance

The Server rates each Linux and Windows Endpoint:

- **Compliant**: up to date by the policy's thresholds.
- **Behind**: a security Update (not held) has been pending longer than `behind_days` (default 14), the Update list is older than `stale_days` (default 7), or the Endpoint missed `behind_windows` scheduled windows in a row (default 2), or its last scheduled run failed.
- **Unknown**: it never reported Updates, or its last check failed without a reason.

Compliance is a column and filter on **Endpoints**, a section on each Endpoint's **Overview**, and `--compliance` on `valencermm endpoint list`. A Behind Endpoint opens a *behind* Alert. Change the thresholds with the policy (`--behind-days`, `--behind-windows`, `--stale-days`, or the policy form).
