# Operators and access

Who can do what, managing Operators, and the Audit log.

## Roles

- **Admins** (the Administrator group) access every Environment and manage Operators, Environments, membership, each Environment's alert settings and webhooks, and Scripts. The first Operator is an Admin, and the last Admin cannot be removed.
- **Operators** access only the Environments they belong to. There they can see and act on Endpoints: run Commands, install Updates, set the Update policy and Holds, create Pairing Tokens, update Agents, set one Endpoint's alert thresholds and watched services, and handle Alerts.

Access to an Environment means root (or SYSTEM) on all its Endpoints, through Commands. Add people only to the Environments they need.

## Add an Operator

**Web UI (Admins):** **Operators** → **Operators** tab → **Add an Operator**.

**CLI (Admins):**

```sh
valencermm operator add alice alice@example.com   # prompts for her password
```

On the Server host, `valencermm-server operator add <username> <email>` does the same without signing in. That is how the first Admin is created.

## Environment membership

An Operator sees nothing until an Admin adds them to an Environment. Membership is managed from the CLI only:

```sh
valencermm env member add "Home" alice
valencermm env member remove "Home" alice
valencermm operator list    # each Operator's Environments, Admin flag, state and email
```

## Admins

CLI only:

```sh
valencermm operator admin add alice
valencermm operator admin remove alice
```

## Passwords

- **Your own:** **Operators** → **Your account** → **Change your password**, or `valencermm operator password`. Your other sign-in sessions end.
- **Someone else's (Admins):** **Reset password** in the Operators table, or `valencermm operator reset-password alice`. All of that Operator's sessions end.

## Disable an Operator

A disabled Operator cannot sign in, their sessions end, and they get no Notifications or email. Their history stays.

**Web UI (Admins):** the Operators table. **CLI:**

```sh
valencermm operator disable alice
valencermm operator enable alice
```

## Failed sign-ins

After 5 wrong passwords for a username from one IP address, that username is locked for 15 minutes from that address only. After 20 wrong passwords from one IP address, every sign-in from it is locked for 15 minutes. Restarting the Server clears the locks.

## Audit log

Every action that changes something is recorded with who, what, the Environment, the target and the details: Commands, Update Installs, Agent updates, Holds, Pairing Tokens, webhooks, revokes and deletes, policies and alert settings, Alerts resolved and snoozed, and Operator, membership, Admin, password and sign-in changes. Secrets are never recorded; scripts are cut at 1,024 characters. Entries are kept for a year.

**Web UI:** **Audit** in the top bar (Admins, filter by Environment), or the **Audit** tab of an Environment.

**CLI:**

```sh
valencermm audit list              # latest 50
valencermm audit list --env "Home"
```

Operators see only their own Environments' entries; entries with no Environment are for Admins.
