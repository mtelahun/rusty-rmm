# ValenceRMM Feature List

## Pairing
Download client installer from specially crafted url to associate an endpoint with a specific environment

## Tunneling (planned, not built yet)
Create local or remote tunnels through an endpoint. A local tunnel talks to a port on the endpoint. A remote tunnel talks to a host on a network reachable by the endpoint but not directly accessable from the management server.

## Endpoint Information
Get information about the Endpoint:
- id/uuid
- hostname
- Timezone
- OS - full name, family, version, OS Virtualization system, OS Virtualization Role
- CPU - family, model, core count, thread count
- Memory - total, usage
- Per Disk - total, usage, io usage
- IP addresses
- Update status - normal updates, security updates
- Update Install (Linux: apt, dnf; Windows) - install all pending or security Updates on one Endpoint, with a reboot policy (never, if required or always) that reboots with `shutdown -r +1` (Windows: `shutdown /r /t 60`) once the outcome is stored; the web install form offers the choice and shows each install's reboot state and whether an Endpoint needs a reboot
- Run a Command on an Environment from the web Environments page - on all Endpoints or the ones you choose, after a confirm step; Offline and Revoked Endpoints are skipped; a batch view shows each Command's result and the skipped Endpoints with reasons, only right after the run
- Holds are enforced by Update Install - the Server sends the pending Updates an active Hold matches as `held`; the Agent leaves them out (result *held*), also leaves out Updates that would pull in a held package (result *blocked by hold*, found with a dry run), and a request to an Agent older than protocol 2 is refused while a Hold matches
- Delete an empty Environment (Admins only; `valencermm env delete <name> --confirm <name>`, or the Delete button on the web UI Environments page, which asks for the name); refused while it has any Endpoint, revoked ones included. Its Pairing Tokens, Holds, Update policy, alert settings and memberships go with it; Notifications stay, showing the Environment's name
- Update policy per Environment - days, start time, length, selection, reboot policy and compliance thresholds (`behind_days` 14, `behind_windows` 2, the missed scheduled windows in a row that make an Endpoint Behind, `stale_days` 7); set with `valencermm env policy show|set` (a one-minute sweep starts one Update Install per Online Endpoint in each open window, as requester `policy`; busy Endpoints are retried every 15 minutes); the Environment's next window, last window rollup (succeeded, failed, interrupted, missed counts) and window in progress show above the form in the web UI settings and in `env policy show`; the web settings edit the full policy (on/off, days, start time, length, selection, reboot, timezone and thresholds)
- Compliance - each Linux and Windows Endpoint is Compliant, Behind or Unknown, computed by the Server from stored Update data: Behind when a non-held security Update has been pending longer than `behind_days`, or the Update list is older than `stale_days`; Unknown when never reported or the last check failed with no reason. Shown as a column with a filter in the Endpoints list and a section on the Endpoint page
- Scheduled patching on the Endpoint - the next update window (and the open one, if any) in the Endpoint's own timezone, and the last scheduled run with its Update Install result; a section on the Endpoint page and `next window` / `last scheduled result` in `valencermm endpoint show`
- client version
- Agent updates from the Server - an Admin puts Agent release binaries in the Server's Agent releases folder (`<version>/<target>/valencermm-agent`); an Operator updates one Endpoint's Agent or every Online Agent of an Environment (`valencermm agent update`, or the Agent section of the Endpoint page). The Agent downloads it over its mTLS port, checks size, SHA-256 and `--version`, swaps it in (keeping the old binary) and restarts its service; the update succeeds when it reconnects on the new version, fails on the Agent's error or after 30 minutes. History with `valencermm agent updates`
- Watched services per Endpoint - add services to or exclude them from the Environment's watch list for one Endpoint, applied when its Agent reconnects; `valencermm endpoint watch <endpoint> [--add <name>]... [--exclude <name>]...` replaces both lists, and `endpoint show` prints them and the effective list
- Tags - free-text labels on an Endpoint (32 characters, 20 per Endpoint); `valencermm endpoint tag <endpoint> add|rm <tag>`, and `valencermm endpoint list` filters by `--search` (hostname), `--online`/`--offline`, `--os`, `--tag` and `--compliance`

## Installed Software
- the last software list an Agent reported - name, version, publisher, architecture; `valencermm endpoint software <endpoint> [--name <text>]`
- search across Endpoints - which Endpoints have a package whose name contains some text (any case; `%`, `_` and `\` match literally), optionally at one exact version or in one Environment; Administrators search every Environment, other Operators only their own, and an Environment they cannot reach is reported as not found; results are paged and ordered by name, version and Endpoint; `valencermm software search <name> [--version <v>] [--environment <env>]`; grouping by package and version (the web page's "Group by version" checkbox, or `valencermm software search <name> --by-version`, not combinable with `--version`) lists each package name and version with the number of distinct Endpoints that have that package at it, and clicking a row in the page shows its rows (searching that package name as a substring at that version)

## Monitoring
real-time monitoring:
- CPU usage
- Memory usage
- Network usage
- process list - PID, name, PPID, state, memory usage, cpu usage, disk usage, net usage, command line
- Webhook Notifications - an Environment's webhooks (Slack, Teams or signed generic JSON) get one post per check run's digest, retried for 24 hours (`valencermm env webhook add|list|rm|test`; Admins only; needs `--public-url`; also a Webhooks section on the web Environment page, Admins only, with the signing secret shown once)
- Alerts and Notifications from the CLI - `valencermm alert list|resolve|snooze|note` and `valencermm notification list|read [--all]`
- Audit log of Operator actions - one Audit entry per successful Command, Update Install, Agent update, Hold, Pairing Token, Webhook, Revoke and delete, and one per Environment, member, alert setting, update policy, Alert (resolve, snooze), Operator, Admin, password and sign-in change (actor, action, Environment, target, details; scripts cut at 1,024 characters; no secrets), kept a year; `valencermm audit list [--env <name or id>]` shows the latest 50; the web has an Admin-only Audit page (filter by Environment) and an Audit section on each Environment, Operators see only their own Environments' entries

## Security

- Operators change their own password (`valencermm operator password`, or the Change your password form on the web UI Operators page; ends their other sign-in sessions) and Admins reset another Operator's password (`valencermm operator reset-password <username>`, or Reset password in the web UI Operators table; ends all of that Operator's sign-in sessions)
- Operator logins are locked for 15 minutes after 5 failures per username from one IP address (for that IP address only) or 20 per IP address
