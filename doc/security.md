# Security

How ValenceRMM protects the machines it manages, what each role can do, what the Server stores, how to harden a deployment, and the limits you should know before trusting it. To report a vulnerability, see [SECURITY.md](../SECURITY.md).

ValenceRMM runs scripts as root or SYSTEM on every Endpoint. Whoever controls the Server, or an Operator account with access to an Environment, controls those machines. Protect them accordingly.

## Trust model

### The Agent CA

On first start the Server creates its own certificate authority, the Agent CA, in its state directory (`/var/lib/valencermm` by default): `ca.crt` and `ca.key`, the key readable only by the Server's user. The CA is valid for 10 years. It is separate from the public certificate on the Operator port.

The CA key is the most sensitive file on the Server: with it, anyone can impersonate the Server to Agents or issue Agent certificates. Back it up, encrypted, off the Server ([deploy.md](deploy.md#8-backups)). If it is lost, every Endpoint must be paired again.

### Pairing

A Pairing Token is a 256-bit random secret tied to one Environment. The Server stores only its SHA-256 hash. It can pair any number of machines until it expires (7 days by default) or is revoked.

The install one-liner carries the token and the SHA-256 fingerprint of the Agent CA. When pairing, the Agent:

1. Trusts only the Server whose certificate chain includes a CA with that fingerprint, and validates the chain against it.
2. Generates its own key pair. The private key never leaves the Endpoint.
3. Sends the token and a certificate request. The Server issues a certificate valid for one year, naming only the new Endpoint's id (whatever names the request asks for are ignored).

From then on the Agent trusts only the Agent CA it saved, not the system's CA list.

### The Agent connection

Agents connect to the Agent port (7443) with mutual TLS: both sides present certificates from the Agent CA. On every call the Server checks that the certificate was issued by it to an Endpoint that still exists and is not Revoked, so revoking or deleting an Endpoint cuts it off at once, including an open connection. Agents renew their certificate when it has under 30 days left.

### Operators

The Operator port serves the web UI and the CLI over TLS with a certificate from a public CA. Passwords are stored as Argon2 hashes. Signing in gives a session token, stored on the Server only as a hash, that lasts 12 hours and ends at logout, on a password change or reset, or when the Operator is disabled.

- **Web UI:** the session is a cookie marked `HttpOnly`, `Secure` and `SameSite=Strict`, accepted only on the web UI's own requests. Pages are served with a Content Security Policy that allows only the Server's own scripts and forbids framing.
- **CLI:** the session token is saved in `session.json` in the user's config directory, readable only by that user.

Sign-in failures are limited: 5 per username from one IP address, or 20 from one IP address, lock for 15 minutes ([Operators and access](guide/operators-and-access.md#failed-sign-ins)).

### Agent updates

An Agent update is downloaded from the Server over the Agent's mutual-TLS connection. The Agent checks the size and SHA-256 the Server sent, and that the new binary reports the expected version, before swapping it in. The Server can only offer binaries an Admin placed in its Agent releases folder.

### Webhooks and email

Webhook URLs must be `https`. Before each post the Server resolves the host and refuses private, loopback, link-local and similar addresses (unless started with `--webhook-allow-private-addresses`), then connects to the address it checked. `json` posts are signed with HMAC-SHA256 ([Notifications](guide/notifications.md#verifying-json-posts)). Webhook URLs and secrets are never logged. Email goes through the SMTP server you configure, over STARTTLS or TLS if you choose it.

## What each role can do

| | Admin | Operator (in their Environments) |
|---|---|---|
| See Endpoints, Inventory, software, Samples, Alerts | all Environments | yes |
| Run Commands (as root or SYSTEM) | yes | yes |
| Install Updates, set the Update policy and Holds | yes | yes |
| Create and revoke Pairing Tokens | yes | yes |
| Update Agents, revoke and delete Endpoints | yes | yes |
| Resolve, snooze and annotate Alerts | yes | yes |
| Read and run saved Scripts | yes | yes |
| Add and remove saved Scripts | yes | no |
| Create and delete Environments, manage membership | yes | no |
| One Endpoint's alert thresholds and watched services | yes | yes |
| An Environment's alert thresholds, recipients, watched services and webhooks | yes | no |
| Manage Operators and Admins, reset passwords | yes | no |
| Audit log | everything | their Environments' entries |

Every Operator can read every saved Script, in any Environment. Never put secrets in one.

## What the Server stores

Everything is in Postgres, except the Agent CA in the state directory.

| Data | Kept |
|---|---|
| Raw Samples (every 30 seconds) | 7 days (`--sample-retention-days`) |
| 5-minute Sample averages | 90 days (`--rollup-retention-days`) |
| Commands, including scripts and their full output | 1 year |
| Inventory history | 1 year; the latest Inventory always stays |
| Update window results and scheduled runs | 1 year |
| Audit log | 1 year |
| Notifications | 30 days |
| Endpoints, installed software, pending Updates, Update Installs, Alerts, Holds, Pairing Token hashes | until deleted |
| Operators, password hashes, webhook URLs and secrets | until deleted |

Command output can contain anything a script printed, including secrets. Treat the database and its backups as sensitive.

## Hardening checklist

- Open only the Operator port (443) and the Agent port (7443). Keep Postgres on localhost or a private network.
- Back up the database and the state directory, encrypted and off the Server. Keep the backup password somewhere else.
- Give each person their own Operator account, add them only to the Environments they need, and keep the Admin group small.
- Use short Pairing Token expiries and revoke tokens once the machines are paired.
- Revoke an Endpoint as soon as a machine is lost, retired or suspected compromised.
- Keep the Server and Agents up to date ([CHANGELOG.md](../CHANGELOG.md)).
- Review the Audit log, especially Commands and Operator changes.

## Known limits

Stated plainly, so you can decide whether they matter for you:

- **No multi-factor sign-in, single sign-on or API keys.** Operators sign in with a username and password.
- **One Server process.** Sign-in limits and live Sessions are held in that process's memory; restarting the Server clears the sign-in locks. Running several Server instances behind a load balancer is not supported.
- **Broad Environment access.** There are no finer roles: an Operator in an Environment can run any Command on all of its Endpoints.
- **Scripts are global.** Every Operator can read every saved Script.
- **The Pairing Token is on the command line.** The install one-liner contains it, so it can stay in shell history and be seen in the process list while it runs.
- **The CA key is unencrypted on disk**, protected only by file permissions.
- **Webhook signatures have no timestamp**, so a captured post can be replayed. Receivers should ignore digests they have already processed.
- **Logs go to standard error** (the systemd journal) without structured fields.
