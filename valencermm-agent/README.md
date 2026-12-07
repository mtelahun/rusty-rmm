# ValenceRMM Server Daemon
[![License](https://img.shields.io/badge/License-BSD_2--Clause-orange.svg)](https://opensource.org/licenses/BSD-2-Clause)

ValenceRMM - the Open Source Remote Management and Monitoring Agent

## Usage
```
Usage: valencermm-agent [OPTIONS]

OPTIONS:
-s, --server                 The IP address of the ValenceRMM server daemon
-p, --port                   The TCP port the ValenceRMM server is listening on [default: 50052]
```

## Update Installs (Linux)

On request the Agent installs the pending Updates (all, or security only) with apt-get or dnf.
It runs the package manager directly in its own transient systemd unit,
`systemd-run --unit=valencermm-update-<id> --collect`, so a restarting Agent never stops it and
the Agent never kills it. The output goes to `<state dir>/update-<id>.log`.

`<state dir>/update-install.json` holds the install's id, unit name and pending packages.
After a restart the Agent reattaches to the unit, and resends the outcome until the Server
acknowledges it, then deletes both files. A unit that ended while the Agent was down, with no
outcome recorded, is reported Interrupted.

The request also names the install keys of held Updates. The Agent leaves those out and, with a
dry run (`apt-get -s install`, `dnf --assumeno upgrade`), the pending Updates that would install
or upgrade a held package. They end `held` and `blocked by hold`, which are not failures. When
nothing is left, no package manager runs. On Windows the install script skips Updates a held key
names by UpdateID or KB.

`valencermm-agent install-service` (or `pair --install-service`) also writes `/etc/needrestart/conf.d/valencermm.conf` so
needrestart does not restart the Agent after an install; `uninstall-service` removes it.
