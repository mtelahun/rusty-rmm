# rustyrmm-cli

The `rustyrmm` Operator command-line interface.

## Operators

```sh
rustyrmm operator add <username> <email>     # Admins only; prompts for the password
rustyrmm operator email <username> <email>   # your own address, or anyone's as an Admin
rustyrmm operator list                       # Admins only; includes each email and disabled state
rustyrmm operator disable <username>         # Admins only; refuses sign-in, ends their sessions, drops queued email
rustyrmm operator enable <username>          # Admins only; they can sign in again
```

## Webhooks

Admins only. Each check run's digest for the Environment is posted to its webhooks; they need the Server's `--public-url`. `--format` is `slack`, `teams` or `json` (signed with `X-RustyRMM-Signature`).

```sh
rustyrmm env webhook add <env> --url <https-url> --format slack|teams|json   # prints the secret once
rustyrmm env webhook list <env>                                             # id, format, host, created (never the URL)
rustyrmm env webhook rm <env> <id>
rustyrmm env webhook test <env> <id>                                        # posts a sample now; exit 0 only if accepted
```

## Endpoints

```sh
rustyrmm endpoint list [--env <env>] [--search <text>] [--online | --offline] [--os <family>] [--tag <tag>]   # filters combine (AND)
rustyrmm endpoint tag <endpoint> add|rm <tag>    # prints the Endpoint's Tags; `endpoint show` lists them too
```

`--search` matches hostnames containing the text (any case); `--os` is the OS family (linux, windows, macos).

## Update Installs

Linux Endpoints (apt, dnf) only; macOS Endpoints are refused. `--reboot never|if-required|always` sets the reboot policy (default never).

```sh
rustyrmm updates install <endpoint>              # all pending Updates; prints the record
rustyrmm updates install <endpoint> --security   # only security Updates
rustyrmm updates install <endpoint> --wait       # wait, print each Update's result; exit 0 only if Succeeded and (with a reboot policy) not 'not back' or 'reboot failed'
rustyrmm updates installs [<endpoint>]           # Update Installs, newest first
```

With a reboot policy, `--wait` also waits for the reboot state to settle (not needed, unknown, back,
not back, reboot failed, reboot deferred). The install record and `updates installs --json` carry `reboot`,
`reboot_state`, `reboot_state_at` and `reboot_error`; `endpoint show` prints `reboot required` and
`reboot required since`.

An Offline Endpoint's request ends Skipped (Offline), and one made while another is Requested
or Running ends Rejected (busy). Others end Succeeded, Failed or Interrupted.
