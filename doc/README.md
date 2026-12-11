# ValenceRMM documentation

## Using ValenceRMM

For Operators: how to do things, in the web UI and with the `valencermm` CLI. Read them in this order the first time.

1. [Getting started](guide/getting-started.md): sign in, create an Environment, pair an Endpoint
2. [Endpoints and inventory](guide/endpoints.md): find Endpoints, Inventory, Tags, installed software, revoke and delete
3. [Patching](guide/patching.md): pending Updates, Update Installs, Update policies, Holds, Compliance
4. [Monitoring and Alerts](guide/monitoring-and-alerts.md): Samples, watched services, Alert kinds, thresholds, handling Alerts
5. [Notifications](guide/notifications.md): recipients, email, webhooks
6. [Commands and Scripts](guide/commands-and-scripts.md): run scripts on one Endpoint or an Environment, saved Scripts
7. [Operators and access](guide/operators-and-access.md): roles, Operators, membership, passwords, the Audit log
8. [Agent updates](guide/agent-updates.md): update Agents from the Server

## Running the Server

- [Deploying the Server](deploy.md): install, Docker, certificates, backups, restore, upgrades

## Evaluating it

- [Security](security.md): trust model, what each role can do, stored data, hardening, known limits
- [Reporting a vulnerability](../SECURITY.md)

## Reference

- [Feature list](feature-list.md): every feature in one page
- [CLI commands](../valencermm-cli/README.md), and `valencermm <command> --help`
- [Glossary](../CONTEXT.md): what each term (Endpoint, Environment, Update window, ...) means
- [Changelog](../CHANGELOG.md): what changed in each release
