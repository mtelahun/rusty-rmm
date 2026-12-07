# Deploying the Server

Run the Server on one public VM (Debian/Ubuntu, systemd) with a DNS name. Postgres 17 runs on the same VM. The Operator port listens on 443 with a Let's Encrypt certificate. The Agent port stays at its default, 7443. All commands run as root. Config files live in [`deploy/`](../deploy).

Set the name once:

```sh
export RMM_HOST=rmm.example.com   # DNS A/AAAA record must already point at the VM
```

## 1. Firewall

Allow inbound TCP 80 (certbot), 443 (Operator port) and 7443 (Agent port).

```sh
ufw allow 80/tcp && ufw allow 443/tcp && ufw allow 7443/tcp
```

Postgres listens on localhost only; do not open 5432.

## 2. Install the Server

Create the `valancermm` user, then install the binary from the release installer into `/opt/valancermm/bin` (the installer puts binaries in `$CARGO_HOME/bin`).

```sh
useradd --system --no-create-home --shell /usr/sbin/nologin valancermm
curl --proto '=https' --tlsv1.2 -LsSf \
  https://github.com/mtelahun/valance-rmm/releases/download/v0.3.0/valancermm-server-installer.sh \
  | CARGO_HOME=/opt/valancermm INSTALLER_NO_MODIFY_PATH=1 sh
/opt/valancermm/bin/valancermm-server --version
```

## 3. Postgres 17

Install Postgres 17 from your distro or [apt.postgresql.org](https://wiki.postgresql.org/wiki/Apt), then create the role and database. The Server applies its own migrations on startup.

```sh
apt install -y postgresql-17
DB_PASSWORD=$(openssl rand -hex 24); echo "$DB_PASSWORD"
sudo -u postgres psql -c "CREATE ROLE valancermm LOGIN PASSWORD '$DB_PASSWORD'"
sudo -u postgres createdb -O valancermm valancermm
```

## 4. Environment file

```sh
install -d -o valancermm -g valancermm -m 0750 /etc/valancermm
install -o valancermm -g valancermm -m 0600 deploy/server.env.example /etc/valancermm/server.env
$EDITOR /etc/valancermm/server.env   # set DATABASE_URL (password from step 3) and VALANCERMM_HOSTNAME
```

`VALANCERMM_HOSTNAME` becomes `--agent-name`: the name Agents dial. Pairing one-liners carry `VALANCERMM_HOSTNAME:7443`.

### Email Notifications (optional)

Alert emails are off unless the Server knows an SMTP server. Set these in `/etc/valancermm/server.env`; the unit's `ExecStart` needs no change, because `serve` reads each flag from its environment variable.

| Flag | Environment variable | Meaning |
| --- | --- | --- |
| `--smtp-host` | `VALANCERMM_SMTP_HOST` | SMTP server (email is on when this and `--smtp-from` are set) |
| `--smtp-port` | `VALANCERMM_SMTP_PORT` | Default 25 for `none`, 587 for `starttls`, 465 for `tls` |
| `--smtp-tls` | `VALANCERMM_SMTP_TLS` | `none`, `starttls` (default) or `tls` |
| `--smtp-username` | `VALANCERMM_SMTP_USERNAME` | Optional |
| (no flag) | `VALANCERMM_SMTP_PASSWORD` | Optional; only the environment, so it stays out of `ps` |
| `--smtp-from` | `VALANCERMM_SMTP_FROM` | Sender, e.g. `ValanceRMM <rmm@example.com>` |
| `--public-url` | `VALANCERMM_PUBLIC_URL` | Web UI base URL for links in emails, e.g. `https://rmm.example.com`; required when email is on |

The Server refuses to start if email is on and `--public-url` is missing or `--smtp-from` is not a valid mailbox. An Operator needs an email address to receive email. A failed send is retried after 1, 5 and 25 minutes, then dropped with a line in the journal. A message is recorded as sent right after SMTP accepts it; if the Server crashes mid-send, the message may be sent again once about 15 minutes have passed.

### Webhook Notifications (optional)

An Admin can add webhooks to an Environment (`valancermm env webhook add`, see the CLI README). Each check run that opens or resolves Alerts in the Environment posts its digest once to every webhook. Webhooks need `--public-url` (`VALANCERMM_PUBLIC_URL`) for the links in the digest, but not SMTP; `add` is refused without it.

| Format | Body |
| --- | --- |
| `slack`, `teams` | `{"text": "<subject>\n\n<digest>"}` |
| `json` | `{"environment", "subject", "text", "changes": [{"endpoint_id", "hostname", "kind", "last_seen_at", "offline_seconds", "detail"}]}` |

Slack text escapes `&`, `<` and `>` (as `&amp;`, `&lt;` and `&gt;`), so a hostname or detail can't become a Slack link or mention. Teams and `json` bodies are not escaped.

A `json` post carries `X-ValanceRMM-Signature: sha256=<hex>`, the HMAC-SHA256 of the exact body bytes keyed with the webhook's secret (UTF-8). `add` prints the secret once; it is not shown again. Slack and Teams posts are not signed. Webhook URLs are credentials: `list` and the audit log show only the host, and the Server never logs the URL.

Only `https://` URLs are allowed, and the host must resolve to public addresses: loopback, private (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`), link-local (`169.254/16`, including cloud metadata), multicast, unique-local and unspecified addresses are refused on add, on test and before every post. So are IPv4-mapped (`::ffff:a.b.c.d`) and IPv4-compatible (`::a.b.c.d`), NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`) addresses that embed a refused IPv4 address, and NAT64 local-use `64:ff9b:1::/48`. The name lookup has a 5 s limit; a slower lookup fails the post, which is then retried. The Server connects to the address it checked, and does not follow redirects. For a lab or a receiver on your own network, set `--webhook-allow-private-addresses` (`VALANCERMM_WEBHOOK_ALLOW_PRIVATE_ADDRESSES=true`); it turns off only the address check, never `https`.

Only a 2xx answer counts as delivered. A failed post is retried after 1, 5 and 25 minutes, then every 25 minutes, and dropped with a line in the journal once it is 24 hours old. A post is recorded as delivered right after the receiver answers; if the Server crashes mid-post, it may be sent again once about 15 minutes have passed.

## 5. Certificate (certbot)

certbot runs standalone on port 80. The deploy hook copies the certificate and key to `/etc/valancermm/` (owner `valancermm`, 0600) and restarts the Server. It runs on issue and on every renewal. The Server reads the certificate only at startup, so the restart is required; Agents reconnect with backoff.

```sh
apt install -y certbot
install -D -m 0755 deploy/certbot-deploy-hook.sh /etc/letsencrypt/renewal-hooks/deploy/valancermm.sh
certbot certonly --standalone -d "$RMM_HOST" --deploy-hook /etc/letsencrypt/renewal-hooks/deploy/valancermm.sh
```

The Server does not exist as a unit yet, so the first hook run fails at `systemctl restart`. The files are already copied; continue. Renewal uses the packaged `certbot.timer` and needs port 80 free.

## 6. Run the Server

```sh
install -m 0644 deploy/valancermm-server.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now valancermm-server
journalctl -u valancermm-server -n 20
```

The log shows the Agent CA fingerprint and both listeners. On first start the Server creates the CA in `/var/lib/valancermm`. If the unit fails, check that `/etc/valancermm/operator.crt` and `operator.key` exist.

## 7. First Operator

```sh
sudo -u valancermm sh -c 'set -a; . /etc/valancermm/server.env; exec /opt/valancermm/bin/valancermm-server operator add admin admin@example.com'
```

Open `https://$RMM_HOST/` and log in.

## 8. Backups

Nightly: `pg_dump` plus `/var/lib/valancermm`, sent by restic to an S3-compatible bucket, keeping 14 daily snapshots. The state directory holds the CA key. Losing it means re-pairing every Endpoint.

```sh
apt install -y restic
install -m 0600 deploy/backup.env.example /etc/valancermm/backup.env
$EDITOR /etc/valancermm/backup.env   # bucket, restic password, S3 keys
set -a; . /etc/valancermm/backup.env; set +a
restic init
install -m 0755 deploy/valancermm-backup /usr/local/sbin/valancermm-backup
install -m 0644 deploy/valancermm-backup.service deploy/valancermm-backup.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now valancermm-backup.timer
systemctl start valancermm-backup.service && restic snapshots
```

Store the restic password somewhere off the VM; without it the backups cannot be read.

## 9. Restore

On a fresh VM, repeat steps 1-5 (installer, Postgres, firewall, certbot; skip `createdb`), keep the DNS name the same, and do not start the Server. Then:

```sh
set -a; . /etc/valancermm/backup.env; set +a   # recreate backup.env first
restic restore latest --host valancermm --target /tmp/restore
systemctl stop valancermm-server 2>/dev/null || true
rm -rf /var/lib/valancermm && cp -a /tmp/restore/var/lib/valancermm /var/lib/valancermm
chown -R valancermm:valancermm /var/lib/valancermm
sudo -u postgres createdb -O valancermm valancermm       # skip if it exists
sudo -u postgres pg_restore --clean --if-exists --no-owner --role=valancermm \
  -d valancermm /tmp/restore/var/backups/valancermm/valancermm.dump
systemctl start valancermm-server
rm -rf /tmp/restore
```

Agents trust the same CA key and reconnect on their own. If the hostname changed, they cannot find the Server and must be re-paired.

## 10. First Endpoint

On the Server host (or anywhere with the `valancermm` CLI), create an Environment and a Pairing Token:

```sh
valancermm login https://$RMM_HOST
valancermm env create "Home"   # optionally: --owner "<customer or site>"
valancermm pairing-token create Home
```

After 5 wrong passwords for a username, or 20 wrong passwords from one IP address, further logins from that username or IP address are locked for 15 minutes. Restarting the Server clears the locks.

The command prints one-liners for Linux/macOS and Windows. Run the right one on the Endpoint; it installs the Agent, pairs it and installs its service. On Windows, run it in PowerShell as Administrator (required): the service runs from `%ProgramFiles%\ValanceRMM\valancermm-agent.exe`, which only Administrators and SYSTEM can write (`.cargo\bin` holds only the installer's first run), and Pairing restricts the state directory (`C:\ProgramData\ValanceRMM`) to SYSTEM and Administrators, and fails otherwise. The web UI shows the Endpoint in its Environment within a minute. The token is shown only once.

## 11. Upgrading

### Server

As root, rerun the installer with the new release's version, then restart. The Server applies new migrations on startup.

```sh
curl --proto '=https' --tlsv1.2 -LsSf \
  https://github.com/mtelahun/valance-rmm/releases/download/v0.3.0/valancermm-server-installer.sh \
  | CARGO_HOME=/opt/valancermm INSTALLER_NO_MODIFY_PATH=1 sh
systemctl restart valancermm-server
/opt/valancermm/bin/valancermm-server --version
```

From a non-root shell, put `sudo` on the `sh` side of the pipe, with the variables after it: `| sudo CARGO_HOME=/opt/valancermm INSTALLER_NO_MODIFY_PATH=1 sh`.

### Agent

#### From the Server

The Server pushes Agent updates from its Agent releases folder, `/var/lib/valancermm/agent-releases` (set another with `--agent-releases-dir`). Each release is a folder named for its version, with one folder per Rust target triple holding the Agent binary: `valancermm-agent`, or `valancermm-agent.exe` for Windows. As root, unpack a GitHub release into it:

```sh
VERSION=0.4.0
REL=/var/lib/valancermm/agent-releases/$VERSION
URL=https://github.com/mtelahun/valance-rmm/releases/download/v$VERSION
for t in x86_64-unknown-linux-gnu x86_64-apple-darwin aarch64-apple-darwin; do
  mkdir -p "$REL/$t"
  curl --proto '=https' --tlsv1.2 -LsSf "$URL/valancermm-agent-$t.tar.xz" \
    | tar -xJ -C "$REL/$t" --strip-components=1 --wildcards '*/valancermm-agent'
done
mkdir -p "$REL/x86_64-pc-windows-msvc"
curl --proto '=https' --tlsv1.2 -LsSf -o /tmp/agent.zip "$URL/valancermm-agent-x86_64-pc-windows-msvc.zip"
unzip -j -o /tmp/agent.zip valancermm-agent.exe -d "$REL/x86_64-pc-windows-msvc" && rm /tmp/agent.zip
chown -R valancermm:valancermm /var/lib/valancermm/agent-releases
valancermm agent releases
```

The Server reads the folder on each request, so no restart is needed. Then update one Endpoint or every Online Endpoint of an Environment, from the Endpoint page in the web UI or the CLI:

```sh
valancermm agent update 0.4.0 --endpoint web-01
valancermm agent update 0.4.0 --environment Home   # lists the Endpoints it skipped, and why
valancermm agent updates                           # newest first: pending, succeeded or failed
```

The Agent downloads the binary from the Server over its mTLS Agent port, checks its size and SHA-256 against what the Server sent, checks that it runs and reports the expected `--version`, then swaps it in and restarts its service. It keeps the previous binary beside it as `valancermm-agent-old` (`valancermm-agent-old.exe` on Windows) for a manual rollback. The update succeeds when the Endpoint reconnects on the new version, and fails with the Agent's error, or after 30 minutes without it. Only Online Endpoints are updated; nothing is queued. Backups include the releases folder.

Agents older than the first release with Agent updates can't update themselves (the CLI and web UI say so): update those once by hand, as below.

#### By hand

On each Endpoint, download the new Agent, then reinstall its service. Pairing state is kept, so the Agent comes back as the same Endpoint; no new Pairing Token is needed. Reinstalling alone does not restart a running service, so uninstall first.

Linux/macOS:

```sh
curl --proto '=https' --tlsv1.2 -LsSf \
  https://github.com/mtelahun/valance-rmm/releases/download/v0.3.0/valancermm-agent-installer.sh | sh
sudo ~/.cargo/bin/valancermm-agent uninstall-service
sudo ~/.cargo/bin/valancermm-agent install-service
/usr/local/bin/valancermm-agent --version
```

Windows (PowerShell as Administrator):

```powershell
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; irm https://github.com/mtelahun/valance-rmm/releases/download/v0.3.0/valancermm-agent-installer.ps1 | iex
& "$env:USERPROFILE\.cargo\bin\valancermm-agent.exe" uninstall-service
& "$env:USERPROFILE\.cargo\bin\valancermm-agent.exe" install-service
sc qc valancermm-agent   # BINARY_PATH_NAME should be under Program Files
```

On Windows a plain `install-service` also works (the uninstall above is optional): it stops the service, copies the Agent to `%ProgramFiles%\ValanceRMM`, re-points the service there and starts it. An old Agent registered from `.cargo\bin` cannot self-update until it has run `install-service` once.
