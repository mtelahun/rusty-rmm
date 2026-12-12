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

Create the `valencermm` user, then install the binary from the release installer into `/opt/valencermm/bin` (the installer puts binaries in `$CARGO_HOME/bin`).

```sh
useradd --system --no-create-home --shell /usr/sbin/nologin valencermm
curl --proto '=https' --tlsv1.2 -LsSf \
  https://github.com/mtelahun/valence-rmm/releases/download/v0.4.2/valencermm-server-installer.sh \
  | CARGO_HOME=/opt/valencermm INSTALLER_NO_MODIFY_PATH=1 sh
/opt/valencermm/bin/valencermm-server --version
```

## 3. Postgres 17

Install Postgres 17 from your distro or [apt.postgresql.org](https://wiki.postgresql.org/wiki/Apt), then create the role and database. The Server applies its own migrations on startup.

```sh
apt install -y postgresql-17
DB_PASSWORD=$(openssl rand -hex 24); echo "$DB_PASSWORD"
sudo -u postgres psql -c "CREATE ROLE valencermm LOGIN PASSWORD '$DB_PASSWORD'"
sudo -u postgres createdb -O valencermm valencermm
```

## 4. Environment file

```sh
install -d -o valencermm -g valencermm -m 0750 /etc/valencermm
install -o valencermm -g valencermm -m 0600 deploy/server.env.example /etc/valencermm/server.env
$EDITOR /etc/valencermm/server.env   # set DATABASE_URL (password from step 3) and VALENCERMM_HOSTNAME
```

`VALENCERMM_HOSTNAME` becomes `--agent-name`: the name Agents dial. Pairing one-liners carry `VALENCERMM_HOSTNAME:7443`.

### Email Notifications (optional)

Alert emails are off unless the Server knows an SMTP server. Set these in `/etc/valencermm/server.env`; the unit's `ExecStart` needs no change, because `serve` reads each flag from its environment variable.

| Flag | Environment variable | Meaning |
| --- | --- | --- |
| `--smtp-host` | `VALENCERMM_SMTP_HOST` | SMTP server (email is on when this and `--smtp-from` are set) |
| `--smtp-port` | `VALENCERMM_SMTP_PORT` | Default 25 for `none`, 587 for `starttls`, 465 for `tls` |
| `--smtp-tls` | `VALENCERMM_SMTP_TLS` | `none`, `starttls` (default) or `tls` |
| `--smtp-username` | `VALENCERMM_SMTP_USERNAME` | Optional |
| (no flag) | `VALENCERMM_SMTP_PASSWORD` | Optional; only the environment, so it stays out of `ps` |
| `--smtp-from` | `VALENCERMM_SMTP_FROM` | Sender, e.g. `ValenceRMM <rmm@example.com>` |
| `--public-url` | `VALENCERMM_PUBLIC_URL` | Web UI base URL for links in emails, e.g. `https://rmm.example.com`; required when email is on |

The Server refuses to start if email is on and `--public-url` is missing or `--smtp-from` is not a valid mailbox. An Operator needs an email address to receive email. A failed send is retried after 1, 5 and 25 minutes, then dropped with a line in the journal. A message is recorded as sent right after SMTP accepts it; if the Server crashes mid-send, the message may be sent again once about 15 minutes have passed.

### Webhook Notifications (optional)

An Admin can add webhooks to an Environment (`valencermm env webhook add`, see the CLI README). Each check run that opens or resolves Alerts in the Environment posts its digest once to every webhook. Webhooks need `--public-url` (`VALENCERMM_PUBLIC_URL`) for the links in the digest, but not SMTP; `add` is refused without it.

| Format | Body |
| --- | --- |
| `slack`, `teams` | `{"text": "<subject>\n\n<digest>"}` |
| `json` | `{"environment", "subject", "text", "changes": [{"endpoint_id", "hostname", "kind", "last_seen_at", "offline_seconds", "detail"}]}` |

Slack text escapes `&`, `<` and `>` (as `&amp;`, `&lt;` and `&gt;`), so a hostname or detail can't become a Slack link or mention. Teams and `json` bodies are not escaped.

A `json` post carries `X-ValenceRMM-Signature: sha256=<hex>`, the HMAC-SHA256 of the exact body bytes keyed with the webhook's secret (UTF-8). `add` prints the secret once; it is not shown again. Slack and Teams posts are not signed. Webhook URLs are credentials: `list` and the audit log show only the host, and the Server never logs the URL.

Only `https://` URLs are allowed, and the host must resolve to public addresses: loopback, private (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`), link-local (`169.254/16`, including cloud metadata), multicast, unique-local and unspecified addresses are refused on add, on test and before every post. So are IPv4-mapped (`::ffff:a.b.c.d`) and IPv4-compatible (`::a.b.c.d`), NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`) addresses that embed a refused IPv4 address, and NAT64 local-use `64:ff9b:1::/48`. The name lookup has a 5 s limit; a slower lookup fails the post, which is then retried. The Server connects to the address it checked, and does not follow redirects. For a lab or a receiver on your own network, set `--webhook-allow-private-addresses` (`VALENCERMM_WEBHOOK_ALLOW_PRIVATE_ADDRESSES=true`); it turns off only the address check, never `https`.

Only a 2xx answer counts as delivered. A failed post is retried after 1, 5 and 25 minutes, then every 25 minutes, and dropped with a line in the journal once it is 24 hours old. A post is recorded as delivered right after the receiver answers; if the Server crashes mid-post, it may be sent again once about 15 minutes have passed.

## 5. Certificate (certbot)

certbot runs standalone on port 80. The deploy hook copies the certificate and key to `/etc/valencermm/` (owner `valencermm`, 0600) and restarts the Server. It runs on issue and on every renewal. The Server reads the certificate only at startup, so the restart is required; Agents reconnect with backoff.

```sh
apt install -y certbot
install -D -m 0755 deploy/certbot-deploy-hook.sh /etc/letsencrypt/renewal-hooks/deploy/valencermm.sh
certbot certonly --standalone -d "$RMM_HOST" --deploy-hook /etc/letsencrypt/renewal-hooks/deploy/valencermm.sh
```

The Server does not exist as a unit yet, so the first hook run fails at `systemctl restart`. The files are already copied; continue. Renewal uses the packaged `certbot.timer` and needs port 80 free.

## 6. Run the Server

```sh
install -m 0644 deploy/valencermm-server.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now valencermm-server
journalctl -u valencermm-server -n 20
```

The log shows the Agent CA fingerprint and both listeners. On first start the Server creates the CA in `/var/lib/valencermm`. If the unit fails, check that `/etc/valencermm/operator.crt` and `operator.key` exist.

## 7. First Operator

```sh
sudo -u valencermm sh -c 'set -a; . /etc/valencermm/server.env; exec /opt/valencermm/bin/valencermm-server operator add admin admin@example.com'
```

Open `https://$RMM_HOST/` and log in.

## 8. Backups

Nightly: `pg_dump` plus `/var/lib/valencermm`, sent by restic to an S3-compatible bucket, keeping 14 daily snapshots. The state directory holds the CA key. Losing it means re-pairing every Endpoint.

```sh
apt install -y restic
install -m 0600 deploy/backup.env.example /etc/valencermm/backup.env
$EDITOR /etc/valencermm/backup.env   # bucket, restic password, S3 keys
set -a; . /etc/valencermm/backup.env; set +a
restic init
install -m 0755 deploy/valencermm-backup /usr/local/sbin/valencermm-backup
install -m 0644 deploy/valencermm-backup.service deploy/valencermm-backup.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now valencermm-backup.timer
systemctl start valencermm-backup.service && restic snapshots
```

Store the restic password somewhere off the VM; without it the backups cannot be read.

## 9. Restore

On a fresh VM, repeat steps 1-5 (installer, Postgres, firewall, certbot; skip `createdb`), keep the DNS name the same, and do not start the Server. Then:

```sh
set -a; . /etc/valencermm/backup.env; set +a   # recreate backup.env first
restic restore latest --host valencermm --target /tmp/restore
systemctl stop valencermm-server 2>/dev/null || true
rm -rf /var/lib/valencermm && cp -a /tmp/restore/var/lib/valencermm /var/lib/valencermm
chown -R valencermm:valencermm /var/lib/valencermm
sudo -u postgres createdb -O valencermm valencermm       # skip if it exists
sudo -u postgres pg_restore --clean --if-exists --no-owner --role=valencermm \
  -d valencermm /tmp/restore/var/backups/valencermm/valencermm.dump
systemctl start valencermm-server
rm -rf /tmp/restore
```

Agents trust the same CA key and reconnect on their own. If the hostname changed, they cannot find the Server and must be re-paired.

## 10. First Endpoint

On the Server host (or anywhere with the `valencermm` CLI), create an Environment and a Pairing Token:

```sh
valencermm login https://$RMM_HOST
valencermm env create "Home"   # optionally: --owner "<customer or site>"
valencermm pairing-token create Home
```

After 5 wrong passwords for a username from one IP address, that username is locked for 15 minutes from that IP address only, so nobody elsewhere can lock an Operator out. After 20 wrong passwords from one IP address, every login from it is locked for 15 minutes. Restarting the Server clears the locks.

The command prints one-liners for Linux/macOS and Windows. Run the right one on the Endpoint; it installs the Agent, pairs it and installs its service. The Windows Agent needs Windows 10 or Windows Server 2016 or later (the minimum of Rust's Windows target), and its installer needs PowerShell 5 or later. On Windows, run it in PowerShell as Administrator (required): the service runs from `%ProgramFiles%\ValenceRMM\valencermm-agent.exe`, which only Administrators and SYSTEM can write (`.cargo\bin` holds only the installer's first run), and Pairing restricts the state directory (`C:\ProgramData\ValenceRMM`) to SYSTEM and Administrators, and fails otherwise. The web UI shows the Endpoint in its Environment within a minute. The token is shown only once.

## 11. Upgrading

These steps upgrade within ValenceRMM. A RustyRMM 0.3.0 deployment cannot upgrade in place to 0.4.0, because the rename changed the protocol, service names, paths and environment variables: install the Server fresh from section 1 and install and pair each Agent again.

### Server

As root, rerun the installer with the new release's version, then restart. The Server applies new migrations on startup.

```sh
curl --proto '=https' --tlsv1.2 -LsSf \
  https://github.com/mtelahun/valence-rmm/releases/download/v0.4.2/valencermm-server-installer.sh \
  | CARGO_HOME=/opt/valencermm INSTALLER_NO_MODIFY_PATH=1 sh
systemctl restart valencermm-server
/opt/valencermm/bin/valencermm-server --version
```

From a non-root shell, put `sudo` on the `sh` side of the pipe, with the variables after it: `| sudo CARGO_HOME=/opt/valencermm INSTALLER_NO_MODIFY_PATH=1 sh`.

### Agent

#### From the Server

The Server pushes Agent updates from its Agent releases folder, `/var/lib/valencermm/agent-releases` (set another with `--agent-releases-dir`). Each release is a folder named for its version, with one folder per Rust target triple holding the Agent binary: `valencermm-agent`, or `valencermm-agent.exe` for Windows. As root, unpack a GitHub release into it:

```sh
VERSION=0.4.2
REL=/var/lib/valencermm/agent-releases/$VERSION
URL=https://github.com/mtelahun/valence-rmm/releases/download/v$VERSION
for t in x86_64-unknown-linux-gnu x86_64-apple-darwin aarch64-apple-darwin; do
  mkdir -p "$REL/$t"
  curl --proto '=https' --tlsv1.2 -LsSf "$URL/valencermm-agent-$t.tar.xz" \
    | tar -xJ -C "$REL/$t" --strip-components=1 --wildcards '*/valencermm-agent'
done
mkdir -p "$REL/x86_64-pc-windows-msvc"
curl --proto '=https' --tlsv1.2 -LsSf -o /tmp/agent.zip "$URL/valencermm-agent-x86_64-pc-windows-msvc.zip"
unzip -j -o /tmp/agent.zip valencermm-agent.exe -d "$REL/x86_64-pc-windows-msvc" && rm /tmp/agent.zip
chown -R valencermm:valencermm /var/lib/valencermm/agent-releases
valencermm agent releases
```

The Server reads the folder on each request, so no restart is needed. Then update one Endpoint or every Online Endpoint of an Environment, from the Endpoint page in the web UI or the CLI:

```sh
valencermm agent update 0.4.0 --endpoint web-01
valencermm agent update 0.4.0 --environment Home   # lists the Endpoints it skipped, and why
valencermm agent updates                           # newest first: pending, succeeded or failed
```

The Agent downloads the binary from the Server over its mTLS Agent port, checks its size and SHA-256 against what the Server sent, checks that it runs and reports the expected `--version`, then swaps it in and restarts its service. It keeps the previous binary beside it as `valencermm-agent-old` (`valencermm-agent-old.exe` on Windows) for a manual rollback. The update succeeds when the Endpoint reconnects on the new version, and fails with the Agent's error, or after 30 minutes without it. Only Online Endpoints are updated; nothing is queued. Backups include the releases folder.

Agents older than the first release with Agent updates can't update themselves (the CLI and web UI say so): update those once by hand, as below.

#### By hand

On each Endpoint, download the new Agent, then reinstall its service. Pairing state is kept, so the Agent comes back as the same Endpoint; no new Pairing Token is needed. Reinstalling alone does not restart a running service, so uninstall first.

Linux/macOS:

```sh
curl --proto '=https' --tlsv1.2 -LsSf \
  https://github.com/mtelahun/valence-rmm/releases/download/v0.4.2/valencermm-agent-installer.sh | sh
sudo ~/.cargo/bin/valencermm-agent uninstall-service
sudo ~/.cargo/bin/valencermm-agent install-service
/usr/local/bin/valencermm-agent --version
```

Windows (PowerShell as Administrator):

```powershell
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; irm https://github.com/mtelahun/valence-rmm/releases/download/v0.4.2/valencermm-agent-installer.ps1 | iex
& "$env:USERPROFILE\.cargo\bin\valencermm-agent.exe" uninstall-service
& "$env:USERPROFILE\.cargo\bin\valencermm-agent.exe" install-service
sc qc valencermm-agent   # BINARY_PATH_NAME should be under Program Files
```

On Windows a plain `install-service` also works (the uninstall above is optional): it stops the service, copies the Agent to `%ProgramFiles%\ValenceRMM`, re-points the service there and starts it. An old Agent registered from `.cargo\bin` cannot self-update until it has run `install-service` once.

## Docker

The [`Dockerfile`](../Dockerfile) builds the Server, with the web UI embedded, into a small image that runs as a non-root user (uid 65532). [`compose.yaml`](../compose.yaml) runs it with its own Postgres 17, so the VM needs only Docker: skip sections 2, 3, 4 and 6. The firewall (section 1) and the certificate (section 5) still apply.

From the repository root, checked out at the release's tag:

```sh
install -m 0600 deploy/compose.env.example .env
$EDITOR .env   # POSTGRES_PASSWORD (letters and digits), VALENCERMM_HOSTNAME, optional email
install -d -m 0750 -o 65532 certs
install -m 0600 -o 65532 /etc/letsencrypt/live/$RMM_HOST/fullchain.pem certs/operator.crt
install -m 0600 -o 65532 /etc/letsencrypt/live/$RMM_HOST/privkey.pem certs/operator.key
docker compose up -d --build
docker compose logs server
```

Postgres is reachable only by the Server, on the Compose network. Two volumes hold the data: `postgres` (the database) and `state` (the Agent CA and its key; lose it and every Agent must pair again). The first Operator:

```sh
docker compose exec server /usr/local/bin/valencermm-server operator add admin admin@example.com
```

**Certificates.** The Server reads the certificate only at startup: after a renewal, copy the two files into `certs/` again as above and run `docker compose restart server`.

**Backups.** Back up a database dump and the `state` volume, and keep them off the VM:

```sh
docker compose exec -T postgres pg_dump -U valencermm -Fc valencermm > valencermm.dump
docker run --rm -v valence-rmm_state:/state:ro -v "$PWD":/backup busybox tar czf /backup/state.tgz -C /state .
```

The volume name starts with the Compose project name, which is the checkout's folder name (`docker volume ls` shows it).

**Upgrading.** Check out the new release's tag, then `docker compose up -d --build`. The Server applies new migrations on startup.

**Your own Postgres.** To run only the Server container against an existing database, build the image with `docker build -t valencermm-server .` and run it with `DATABASE_URL`, the certificate folder and a volume for `/var/lib/valencermm`:

```sh
docker run -d --name valencermm-server --restart unless-stopped \
  -e DATABASE_URL=postgres://valencermm:CHANGE_ME@db.example.com/valencermm \
  -p 443:8443 -p 7443:7443 \
  -v valencermm-state:/var/lib/valencermm -v "$PWD/certs":/etc/valencermm:ro \
  valencermm-server serve --agent-name $RMM_HOST \
    --operator-cert /etc/valencermm/operator.crt --operator-key /etc/valencermm/operator.key
```

`localhost` in `DATABASE_URL` is the container itself, not the VM.
