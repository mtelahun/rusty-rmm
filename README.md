# ValenceRMM

Open source remote monitoring and management (RMM). A central Server watches and acts on many managed machines (Endpoints) through a small Agent installed on each. Operators work from a web UI or a command-line tool.

![The Overview tab of an Endpoint in the web UI](doc/endpoint-overview.png)

**Status:** version 0.4.2. ValenceRMM is early software: it is used, but not yet production-hardened. Read [CHANGELOG.md](CHANGELOG.md) before upgrading.

## The pieces

| Component | What it does |
|---|---|
| [`valencermm-server`](valencermm-server) | The Server. Stores everything in Postgres, serves the web UI and the Operator API on one port, and talks to Agents over mutual TLS on another (7443). |
| [`valencermm-agent`](valencermm-agent) | The Agent. Runs as a service on each Endpoint (Linux, Windows, macOS), reports inventory and Samples, and carries out Commands and Update Installs. |
| [`valencermm-cli`](valencermm-cli) | `valencermm`, the Operator command-line interface. |
| [`valencermm-web`](valencermm-web) | The web UI (Preact), built into the Server binary. |
| [`valencermm-proto`](valencermm-proto) | The gRPC definitions the others share. |

## Features

- **Pairing.** Create a Pairing Token for an Environment; its one-liner installs the Agent on an Endpoint, pairs it and starts its service.
- **Inventory.** OS, CPU, memory, disks, IP addresses and timezone for each Endpoint, plus its installed software. Search software across Endpoints by name and version.
- **Updates and patching.** Pending and security Updates on Linux (apt, dnf) and Windows. Install them on one Endpoint, with a reboot policy, or let an Environment's Update policy install them in scheduled windows. Holds keep chosen packages back. Each Endpoint shows whether it is Compliant or Behind.
- **Monitoring and alerts.** CPU, memory, disk and network charts, an on-demand process list and watched services. Alerts for offline Endpoints, high CPU or memory, almost-full disks, stopped services, Endpoints Behind on Updates and Endpoints not back after a reboot, sent by email or webhook (Slack, Teams or signed JSON).
- **Commands.** Run a script (sh, bash, PowerShell or cmd) on one Endpoint or across an Environment, and see each result.
- **Agent updates.** Push a new Agent release from the Server to one Endpoint or a whole Environment.
- **Organisation and access.** Environments group Endpoints; Tags label them. Operators belong to Environments; Admins manage everything. Every change is recorded in an Audit log.

The full list, with the CLI commands for each feature, is in [doc/feature-list.md](doc/feature-list.md).

## Quick start

1. **Deploy the Server.** [doc/deploy.md](doc/deploy.md) walks through one Debian or Ubuntu VM with Postgres 17, a Let's Encrypt certificate, systemd and backups.
2. **Install the CLI** on your own machine:

   ```sh
   curl --proto '=https' --tlsv1.2 -LsSf \
     https://github.com/mtelahun/valence-rmm/releases/latest/download/valencermm-cli-installer.sh | sh
   ```

   On Windows, use `valencermm-cli-installer.ps1` from the same [release](https://github.com/mtelahun/valence-rmm/releases/latest).
3. **Add your first Endpoint:**

   ```sh
   valencermm login https://rmm.example.com
   valencermm env create "Home"
   valencermm pairing-token create Home
   ```

   Run the printed one-liner on the Endpoint. It appears in the web UI within a minute.

The CLI's commands are in [valencermm-cli/README.md](valencermm-cli/README.md).

## Documentation

Start at [doc/README.md](doc/README.md), the index.

| Document | For |
|---|---|
| [doc/guide/](doc/README.md#using-valencermm) | Using ValenceRMM: pairing, patching, Alerts, Commands, Operators, in the web UI and CLI |
| [doc/security.md](doc/security.md) | The trust model, what each role can do, stored data, hardening and known limits |
| [doc/deploy.md](doc/deploy.md) | Installing, backing up, restoring and upgrading the Server and Agents |
| [doc/feature-list.md](doc/feature-list.md) | Everything ValenceRMM does |
| [valencermm-cli/README.md](valencermm-cli/README.md) | The `valencermm` commands |
| [CONTEXT.md](CONTEXT.md) | What each term (Endpoint, Environment, Update window, ...) means |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each release |

## Development

You need a stable Rust toolchain (with rustfmt and clippy), Node 24 and Docker. [AGENTS.md](AGENTS.md) covers setup, running the web UI on its own, the conventions, and the checks a change must pass (`factory/checks.sh` runs them all).

## License

BSD 2-Clause. See [LICENSE](LICENSE).
