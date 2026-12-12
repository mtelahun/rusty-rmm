# Getting started

From a fresh Server to your first managed Endpoint. The Server must already be running ([deploy.md](../deploy.md)) and its first Operator created.

The words used here (Endpoint, Environment, Pairing Token, ...) are defined in [CONTEXT.md](../../CONTEXT.md).

## Sign in

**Web UI:** open the Server's address (for example `https://rmm.example.com/`) and sign in with your username and password. A session lasts 12 hours.

**CLI:** install `valencermm` (see the [README](../../README.md#quick-start)), then:

```sh
valencermm login https://rmm.example.com
```

It prompts for your username and password and saves the session in `~/.config/valencermm/session.json` (owner-only). `valencermm logout` ends it.

If the web UI says you have no access to any Environments, an Admin has to add you to one ([Operators and access](operators-and-access.md)).

## Create an Environment

An Environment groups Endpoints, for example one customer or one site. Admins create them.

**Web UI:** go to **Environments**, type a name (and optionally an owner label) and click **Create**.

**CLI:**

```sh
valencermm env create "Home"
valencermm env set-owner "Home" "Acme Ltd"   # optional label
```

## Pair your first Endpoint

Pairing installs the Agent on a machine and adds it to an Environment. It uses a Pairing Token: a secret that works for any number of machines until it expires or is revoked.

**Web UI:** open the Environment, go to the **Pairing Tokens** tab, choose an expiry (default 7 days) and create a token. Copy an install command right away: the token is shown only once.

**CLI:**

```sh
valencermm pairing-token create "Home"               # expires in 7 days
valencermm pairing-token create "Home" --expires 1d  # or 12h, 30m, ...
```

It prints two one-liners. Run the one for the machine's OS on the Endpoint:

- **Linux or macOS:** in a shell, as a user who can `sudo`.
- **Windows:** in PowerShell as Administrator. Needs Windows 10 or Windows Server 2016 or later, and PowerShell 5 or later. On older Windows, such as Server 2012 R2 (PowerShell 4), the installer fails with `'Write-Information' is not recognized`. Installing WMF 5.1 fixes the installer, but the Agent is not supported there.

The one-liner installs the Agent, pairs it with the Server (checking the Server's identity against the CA fingerprint in the command), and installs it as a service. The Endpoint appears in **Endpoints** within a minute.

The command contains the token, so it may stay in the machine's shell history. Revoke the token once you have paired the machines you meant to:

```sh
valencermm pairing-token list "Home"
valencermm pairing-token revoke <id>
```

or click **Revoke** on the **Pairing Tokens** tab. Endpoints already paired are not affected.

## Next

- [Endpoints and inventory](endpoints.md): find and inspect your machines.
- [Patching](patching.md): install Updates by hand or on a schedule.
- [Monitoring and Alerts](monitoring-and-alerts.md): what gets watched and when you are told.
