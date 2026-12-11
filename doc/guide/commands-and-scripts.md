# Commands and Scripts

Running a script on one Endpoint or on a whole Environment, and saving Scripts to reuse.

A Command runs with the Agent's own rights: **root** on Linux and macOS, **SYSTEM** on Windows. Anyone who can access an Environment can run anything on its Endpoints. See [security.md](../security.md).

## How Commands run

- **Interpreters:** `sh`, `bash`, `powershell` (Windows PowerShell on Windows, `pwsh` elsewhere) and `cmd` (Windows only). The default is `powershell` on Windows and `sh` elsewhere.
- **Timeout:** 300 seconds unless you set one, at most 3600. At the timeout the Agent kills the script and everything it started.
- **Output:** stdout and stderr are kept, up to 1 MiB each; beyond that the result is marked truncated.
- **Offline Endpoints:** a Command is never queued. Run it when the Endpoint is Online.
- **Background processes:** a script can start a process that keeps running, but the Agent reports the result about 5 seconds after the script ends. If that process still holds the script's output open, the result is marked truncated.
- **Lost results:** if no result arrives within 5 minutes after the Command's timeout (for example, the Endpoint restarted mid-run), the Command shows *outcome unknown*. A result that arrives later still completes it.

## Run on one Endpoint

**Web UI:** on the Endpoint's **Overview** tab, under **Run a Command**, choose the interpreter and timeout, type the script and click **Run**. **Command history** below shows each result with its exit code, stdout and stderr.

**CLI:**

```sh
valencermm run web-01 -c 'df -h /'
valencermm run web-01 -f ./check.ps1 --interpreter powershell --timeout 600
valencermm command list --ep web-01
valencermm command show <id>
```

`run` waits for the result and exits with the script's exit code.

## Run on a whole Environment

The Command goes to every Online Endpoint of the Environment, or the ones you pick. Offline and Revoked Endpoints are skipped and listed with the reason.

**Web UI:** the Environment's **Overview** tab, **Run on Environment**: pick the Endpoints, the interpreter, timeout and script, confirm, and the batch view shows each Endpoint's result. The batch view is available only right after the run; each Command stays in its Endpoint's **Command history**.

**CLI:**

```sh
valencermm run --environment "Home" --interpreter sh -c 'uptime'
valencermm run --environment "Home" --endpoint web-01 --endpoint web-02 --script disk-report
```

With `--environment`, `run` starts the Commands, prints the batch id and returns without waiting. `valencermm command list --batch <id>` shows the results.

## Saved Scripts

A Script is a named interpreter, body and timeout stored on the Server. Admins add and remove Scripts; every Operator can read and run them, so **never put secrets in a Script**. Scripts are managed and run from the CLI only.

```sh
valencermm script add disk-report --interpreter sh -f ./disk-report.sh --timeout 120
valencermm script list
valencermm script show disk-report
valencermm run web-01 --script disk-report
valencermm script rm disk-report
```

`--timeout` on `run` overrides the Script's own. Commands record the Script's name, so removing a Script keeps their history.

## History and audit

Commands are kept for a year. Every Command is also an entry in the Audit log, with the script cut at 1,024 characters ([Operators and access](operators-and-access.md#audit-log)).
