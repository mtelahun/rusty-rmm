# Changelog

## Unreleased

### Added

- An Operator guide (`doc/guide/`), a security document (`doc/security.md`), a
  documentation index (`doc/README.md`) and `SECURITY.md` for reporting vulnerabilities.
- `compose.yaml` runs the Server with its own Postgres 17 container
  (`docker compose up -d --build`); `doc/deploy.md` covers setup, backups and upgrades.

## 0.4.2 - 2026-12-11

### Web UI

- The Endpoint page is split into tabs. Overview shows Monitoring, with
  Compliance and Agent side by side.
- The Environments and Operators pages are split into tabs. The selected
  Environment and tab are in the URL, so links and Back work.
- Edit the whole Update policy in the web UI. An Edit policy link opens the
  Environment's Update policy tab.

### Added

- A `Dockerfile` that builds the Server, with the web UI, into a non-root image;
  `doc/deploy.md` says how to run it.

### Fixed

- A revoked or deleted Endpoint can no longer keep a Session by holding back its Hello.
- A Command that leaves a background process running reports the output it wrote, within
  5 seconds of ending, instead of empty output after its whole timeout.
- Failed logins lock a username only for the IP address they came from, so nobody can lock
  an Operator out from elsewhere.
- Cancelled process-list and check-updates requests no longer leave an entry behind on
  the Server.
- `SMTP_FROM` is quoted in `server.env.example`, so sourcing the file no longer fails.

### Documentation

- A README and LICENSE (BSD 2-Clause) for the project. The Agent README
  describes the Agent's commands, and the Update policy entry in `CONTEXT.md`
  says the Server starts Update Installs in each window.

## 0.4.0 - 2026-12-07

### Breaking

- The project is renamed from RustyRMM to ValenceRMM. Crates, binaries,
  installers, proto packages, service and unit names, install and state paths,
  environment variables, the session cookie and the webhook header all change.
  A 0.3.0 Server or Agent cannot upgrade in place: install the 0.4.0 Server
  fresh by `doc/deploy.md`, then install and pair each Agent again.

### Patching

- Enforce Holds in Update Installs.
- Update policy scheduler starts Update Installs in each window, defers late
  scheduled reboots and retries scheduled installs when the Agent is busy.
- An Endpoint is Behind after missing K scheduled windows in a row or when its
  last scheduled run failed; update window rollups, and each Endpoint's next
  window and last scheduled result in the web UI and CLI.
- Reboot Windows Endpoints after Update Installs per the reboot policy.
- Push Agent updates from the Server.

### Monitoring and alerts

- Alerts on high CPU, high memory and almost-full disks.
- Service down alerts for watched services (systemd, Windows and macOS), with a
  per-Endpoint override of the watched services list.
- Webhook Notifications for Slack, Teams and generic JSON, configurable in the
  CLI and in the web Environment page.

### Endpoints and software

- Installed software inventory, searchable across Endpoints and grouped by
  package and version (CLI and web Software page).
- Endpoint Tags, search and filters (including compliance state) in
  ListEndpoints, the CLI and the web UI.
- Run a Command across an Environment as a batch, from the CLI or the web.
- Saved Scripts, run with `run --script`.
- Delete an empty Environment.

### Operators and audit

- Change and reset Operator passwords (CLI and web).
- Disable and enable Operators (CLI and web Operators table).
- Limit failed logins per username and per IP.
- Audit log of Operator actions, covering every Operator action including
  disable/enable, Endpoint tags and watched services; web Audit page and
  Environment Audit section.
- CLI commands for alerts, notifications and installed software.

### Security and fixes

- Harden the webhook SSRF guard, add a DNS timeout and escape Slack text.
- The Agent runs every system tool by absolute path.
- The Windows Agent service binary is installed in an admin-only folder.
- The Windows install one-liner runs in the current PowerShell.
- Retry the new Agent's `--version` check on ETXTBSY during self-update.
- Fix the Agent build (tokio `fs`) and check it in CI.
- Web UI fixes: phone-width layout, stale Operators messages, "1 Endpoint".
