# valencermm-agent

The ValenceRMM Agent. It runs as a service on each Endpoint (Linux, Windows, macOS), keeps a Session open with the Server's Agent port over mutual TLS, reports inventory and Samples, and carries out Commands, Update Installs and Agent updates.

## Usage

```
valencermm-agent [--state-dir <dir>] <command>

pair <token> --server <host:port> --ca-fingerprint <sha256> [--install-service]
                     Pair this Endpoint with a Server using a Pairing Token
install-service      Install and start the Agent as an OS service (needs root/Administrator)
uninstall-service    Stop and remove the OS service; pairing state is kept
run                  Keep a Session open with the Server (what the service runs)
```

You rarely type these: `valencermm pairing-token create` prints a one-liner that installs the Agent, pairs it and installs its service (see [doc/deploy.md](../doc/deploy.md#10-first-endpoint)).

`--state-dir` holds the Agent's key, certificate and Server details. It defaults to `/var/lib/valencermm-agent` on Linux, `/Library/Application Support/ValenceRMM` on macOS and `C:\ProgramData\ValenceRMM` on Windows.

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
