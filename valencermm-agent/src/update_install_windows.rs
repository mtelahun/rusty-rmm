//! Update Installs on Windows. The Agent registers a one-shot scheduled task that runs as SYSTEM
//! and drives the Windows Update Agent through COM (`update_install.ps1`), apart from the Agent,
//! so an Agent restart never stops it, and the Agent never ends the task. The script writes each
//! Update's result to `update-<id>.json`; a restarted Agent reads it after the task is gone.
//! Everything but `System` is plain logic that is tested on every OS.

use std::path::Path;

use serde::Deserialize;
use valencermm_proto::common::v1::{RebootRequired, UpdateResult, UpdateResultStatus};

use crate::system_tool::system_tool;
use crate::update_install::{result_path, valid_id, Record};

/// `Security Updates` category GUID, as in `updates.rs`. Prints `<UpdateID> <0|1>` per Update.
pub const SEARCH_SCRIPT: &str = "$r = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search(\"IsInstalled=0 and IsHidden=0 and Type='Software'\"); \
    foreach ($u in $r.Updates) { $s = [int](@($u.Categories | Where-Object { $_.CategoryID -eq '0FA1201D-4330-4FA8-8AE9-B877473B6441' }).Count -gt 0); \"$($u.Identity.UpdateID) $s\" }";
/// Prints `<IsBusy> <RebootRequired>`.
pub const BUSY_SCRIPT: &str = "\"$((New-Object -ComObject Microsoft.Update.Installer).IsBusy) $((New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired)\"";
pub const INSTALL_SCRIPT: &str = include_str!("update_install.ps1");

/// The UpdateIDs from `SEARCH_SCRIPT` output; only the security ones if `security`.
pub fn parse_pending(out: &str, security: bool) -> Vec<String> {
    out.lines()
        .filter_map(|l| l.split_once(' '))
        .filter(|(_, sec)| !security || sec.trim() == "1")
        .map(|(id, _)| id.to_string())
        .collect()
}

/// Why no install can start, from `BUSY_SCRIPT` output; unreadable output counts as busy.
pub fn busy_reason(out: &str) -> Option<String> {
    match out.split_whitespace().collect::<Vec<_>>()[..] {
        ["False", "False"] => None,
        ["True", _] => Some("Windows Update is busy installing".into()),
        [_, "True"] => Some("a reboot is pending".into()),
        _ => Some("cannot tell whether Windows Update is busy".into()),
    }
}

/// One Update's line in the result file the script writes.
#[derive(Debug, Deserialize)]
pub struct Wua {
    #[serde(rename = "UpdateID")]
    pub id: String,
    #[serde(rename = "ResultCode")]
    pub code: i32,
}

/// The result file: the per-Update results and the reboot state (null when the script couldn't tell).
#[derive(Debug, Deserialize)]
pub struct Results {
    #[serde(rename = "Updates")]
    pub updates: Vec<Wua>,
    #[serde(
        default,
        rename = "RebootRequired",
        deserialize_with = "bool_or_unknown"
    )]
    pub reboot: Option<bool>,
    /// The UpdateIDs the script left out because a held key names them (by KB).
    #[serde(default, rename = "Held")]
    pub held: Vec<String>,
}

/// A non-boolean reboot state is unknown; it must not lose the per-Update results with it.
fn bool_or_unknown<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
    Ok(serde_json::Value::deserialize(d)?.as_bool())
}

/// Also reads the bare array an earlier script wrote, with the reboot state unknown.
pub fn parse_results(json: &[u8]) -> Option<Results> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum File {
        Object(Results),
        Array(Vec<Wua>),
    }
    Some(match serde_json::from_slice(json).ok()? {
        File::Object(r) => r,
        File::Array(updates) => Results {
            updates,
            reboot: None,
            held: Vec::new(),
        },
    })
}

/// The Reboot required signal for a reboot state from the result file; only a boolean is known.
pub fn reboot_state(reboot: Option<bool>) -> RebootRequired {
    match reboot {
        Some(true) => RebootRequired::Yes,
        Some(false) => RebootRequired::No,
        None => RebootRequired::Unknown,
    }
}

/// The Reboot required signal of an ended install, from its result file.
pub fn read_reboot(record: &Record, dir: &Path) -> RebootRequired {
    let file = std::fs::read(result_path(dir, &record.id)).ok();
    reboot_state(file.and_then(|f| parse_results(&f)).and_then(|r| r.reboot))
}

/// WUA's `OperationResultCode` for a succeeded operation; 3 (succeeded with errors) is not.
const SUCCEEDED: i32 = 2;

/// Each selected Update's result: installed if its result code is 2, failed (with the code) for
/// any other code or none at all, not pending if it wasn't pending at request time.
pub fn windows_results(selection: &[String], before: &[String], wua: &[Wua]) -> Vec<UpdateResult> {
    selection
        .iter()
        .map(|id| {
            let code = wua.iter().find(|w| &w.id == id).map(|w| w.code);
            let (status, exit_code) = match code {
                _ if !before.contains(id) => (UpdateResultStatus::NotPending, None),
                Some(SUCCEEDED) => (UpdateResultStatus::Installed, None),
                code => (UpdateResultStatus::Failed, code),
            };
            UpdateResult {
                package: id.clone(),
                status: status as i32,
                exit_code,
            }
        })
        .collect()
}

/// The results of an ended install, from its result file; None if the task left none.
pub fn read_results(record: &Record, dir: &Path) -> Option<Vec<UpdateResult>> {
    let wua = parse_results(&std::fs::read(result_path(dir, &record.id)).ok()?)?;
    let mut install = record.install();
    let (script_held, _): (Vec<String>, Vec<String>) = wua
        .held
        .iter()
        .cloned()
        .partition(|id| install.contains(id));
    install.retain(|id| !script_held.contains(id));
    let mut done = windows_results(&install, &install, &wua.updates);
    done.extend(script_held.into_iter().map(|package| UpdateResult {
        package,
        status: UpdateResultStatus::Held as i32,
        exit_code: None,
    }));
    done.extend(record.skipped());
    Some(done)
}

/// `shutdown` arguments for the reboot after an Update Install: in 60 seconds (which also
/// closes apps without asking), recorded as a planned restart for an operating system hotfix.
pub const SHUTDOWN_ARGS: [&str; 7] = [
    "/r",
    "/t",
    "60",
    "/d",
    "p:2:17",
    "/c",
    "ValenceRMM: restarting to finish installing updates",
];

pub fn task_name(id: &str) -> Option<String> {
    valid_id(id).then(|| format!("valencermm-update-{id}"))
}

/// Whether `unit`, read back from the state file, is a task name this module made.
pub fn is_task_name(unit: &str) -> bool {
    unit.strip_prefix("valencermm-update-")
        .is_some_and(valid_id)
}

/// The `/TR` command line: PowerShell, by absolute path, runs the script with the id.
fn task_run(powershell: &Path, id: &str, script: &Path) -> String {
    format!(
        "\"{}\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{}\" {id}",
        powershell.display(),
        script.display()
    )
}

/// `schtasks /Create` arguments: a one-shot task that runs the script as SYSTEM with the
/// highest privileges. The id is the script's only argument.
pub fn create_args(id: &str, script: &Path) -> Option<Vec<String>> {
    let name = task_name(id)?;
    let run = task_run(&system_tool("powershell"), id, script);
    Some(
        ["/Create", "/TN", &name, "/TR", &run]
            .into_iter()
            .chain([
                "/SC", "ONCE", "/ST", "00:00", "/RU", "SYSTEM", "/RL", "HIGHEST", "/F",
            ])
            .map(String::from)
            .collect(),
    )
}

pub fn run_args(id: &str) -> Option<Vec<String>> {
    Some(vec!["/Run".into(), "/TN".into(), task_name(id)?])
}

#[cfg(windows)]
pub use host::System;

#[cfg(windows)]
mod host {
    use super::*;
    use crate::update_install::{script_path, Host, Manager, Unit};
    use crate::updates;
    use valencermm_proto::common::v1::UpdateStatus;

    async fn powershell(script: &str) -> Option<String> {
        let args = ["-NoProfile", "-NonInteractive", "-Command", script];
        match updates::output("powershell", &args).await? {
            (0, out) => Some(out),
            _ => None,
        }
    }

    async fn schtasks(args: &[String]) -> anyhow::Result<()> {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        match updates::output("schtasks", &args).await {
            Some((0, _)) => Ok(()),
            Some((code, _)) => anyhow::bail!("schtasks exit code {code}"),
            None => anyhow::bail!("could not run schtasks"),
        }
    }

    /// The real machine.
    pub struct System;

    impl Host for System {
        async fn pending(&self, security: bool) -> Option<(Manager, Vec<String>)> {
            let out = powershell(SEARCH_SCRIPT).await?;
            Some((Manager::Windows, parse_pending(&out, security)))
        }

        async fn busy(&self, _: Manager) -> Option<String> {
            match powershell(BUSY_SCRIPT).await {
                Some(out) => busy_reason(&out),
                None => busy_reason(""),
            }
        }

        async fn start(&self, record: &Record, dir: &Path) -> anyhow::Result<()> {
            let script = script_path(dir, &record.id);
            std::fs::write(&script, INSTALL_SCRIPT)?;
            let create = create_args(&record.id, &script)
                .ok_or_else(|| anyhow::anyhow!("invalid Update Install id"))?;
            schtasks(&create).await?;
            schtasks(&run_args(&record.id).expect("valid id")).await
        }

        async fn unit(&self, unit: &str) -> Unit {
            // The name goes into a SYSTEM PowerShell command: never from unchecked disk text.
            if !is_task_name(unit) {
                return Unit::Gone;
            }
            let script =
                format!("(Get-ScheduledTask -TaskName {unit} -ErrorAction SilentlyContinue).State");
            match powershell(&script).await.as_deref().map(str::trim) {
                None | Some("Running" | "Queued") => Unit::Active,
                Some("") => Unit::Gone,
                Some(_) => Unit::Exited(None),
            }
        }

        async fn finish(
            &self,
            record: &Record,
            dir: &Path,
            _ran: bool,
        ) -> Option<Vec<UpdateResult>> {
            read_results(record, dir)
        }

        async fn check(&self) -> UpdateStatus {
            updates::check().await.0
        }

        async fn reboot_required(&self, record: &Record, dir: &Path) -> RebootRequired {
            read_reboot(record, dir)
        }

        fn boot_time(&self) -> u64 {
            sysinfo::System::boot_time().unwrap_or(0)
        }

        async fn reboot(&self) -> anyhow::Result<()> {
            let out = tokio::process::Command::new(system_tool("shutdown"))
                .args(SHUTDOWN_ARGS)
                .output()
                .await?;
            anyhow::ensure!(
                out.status.success(),
                "shutdown exited with {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            );
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::update_install::Manager;

    const ID: &str = "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";

    fn names(n: &[&str]) -> Vec<String> {
        n.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn only_made_task_names_are_queried() {
        assert!(is_task_name(&task_name(ID).unwrap()));
        assert!(!is_task_name("x; calc"));
        assert!(!is_task_name(&format!("valencermm-update-{ID}; calc")));
        assert!(!is_task_name(ID));
    }

    #[test]
    fn selection_is_all_or_security_only() {
        let out = "aaa 0\r\nbbb 1\r\nccc 0\r\n";
        assert_eq!(parse_pending(out, false), names(&["aaa", "bbb", "ccc"]));
        assert_eq!(parse_pending(out, true), names(&["bbb"]));
    }

    #[test]
    fn results_map_wua_codes() {
        let wua = parse_results(
            br#"{"Updates":[{"UpdateID":"a","ResultCode":2,"HResult":0},{"UpdateID":"b","ResultCode":4,"HResult":-1},{"UpdateID":"c","ResultCode":3,"HResult":0}],"RebootRequired":null}"#,
        )
        .unwrap()
        .updates;
        let r = windows_results(
            &names(&["a", "b", "c", "d", "e"]),
            &names(&["a", "b", "c", "d"]),
            &wua,
        );
        let got: Vec<_> = r.iter().map(|r| (r.status, r.exit_code)).collect();
        let (installed, failed, not_pending) = (
            UpdateResultStatus::Installed as i32,
            UpdateResultStatus::Failed as i32,
            UpdateResultStatus::NotPending as i32,
        );
        assert_eq!(
            got,
            [
                (installed, None),
                (failed, Some(4)),
                (failed, Some(3)),
                (failed, None),
                (not_pending, None)
            ]
        );
        assert!(parse_results(br#"{"Updates":[]}"#)
            .unwrap()
            .updates
            .is_empty());
    }

    #[test]
    fn held_updates_are_not_installed_and_end_held() {
        let (a, b, c) = ("id-a", "id-b", "id-c");
        let dir = tempfile::tempdir().unwrap();
        // `id-a` is held by its UpdateID; the script left `id-c` out because of its KB.
        let record = Record {
            id: ID.into(),
            unit: String::new(),
            security: false,
            manager: Manager::Windows,
            pending: names(&[a, b, c]),
            started_at: 0,
            exit_code: None,
            outcome: None,
            reboot_policy: 0,
            reboot_boot_time: None,
            reboot_acked: false,
            reboot_acked_at: None,
            held: names(&[a, "KB5034441"]),
            blocked: Vec::new(),
        };
        std::fs::write(
            result_path(dir.path(), &record.id),
            format!(r#"{{"Updates":[{{"UpdateID":"{b}","ResultCode":2}}],"Held":["{c}"]}}"#),
        )
        .unwrap();
        let got: Vec<(String, i32)> = read_results(&record, dir.path())
            .unwrap()
            .into_iter()
            .map(|r| (r.package, r.status))
            .collect();
        assert_eq!(
            got,
            [
                (b.into(), UpdateResultStatus::Installed as i32),
                (c.into(), UpdateResultStatus::Held as i32),
                (a.into(), UpdateResultStatus::Held as i32),
            ]
        );
        // The script itself drops held Updates before building the collection.
        assert!(INSTALL_SCRIPT.contains("Test-Held $u"));
    }

    #[test]
    fn reboot_state_comes_from_the_result_file() {
        let reboot =
            |json: &str| reboot_state(parse_results(json.as_bytes()).and_then(|r| r.reboot));
        assert_eq!(
            reboot(r#"{"Updates":[],"RebootRequired":true}"#),
            RebootRequired::Yes
        );
        assert_eq!(
            reboot(r#"{"Updates":[],"RebootRequired":false}"#),
            RebootRequired::No
        );
        assert_eq!(reboot(r#"{"Updates":[]}"#), RebootRequired::Unknown);
        assert_eq!(
            reboot(r#"{"Updates":[],"RebootRequired":null}"#),
            RebootRequired::Unknown
        );
        assert_eq!(
            reboot(r#"{"Updates":[],"RebootRequired":"yes"}"#),
            RebootRequired::Unknown
        );
        assert_eq!(reboot("not json"), RebootRequired::Unknown);
        // A non-boolean reboot state keeps the Update results.
        let odd = parse_results(
            br#"{"Updates":[{"UpdateID":"a","ResultCode":2}],"RebootRequired":{"x":1}}"#,
        )
        .unwrap();
        assert_eq!((odd.updates.len(), odd.reboot), (1, None));
    }

    #[test]
    fn an_old_bare_array_file_is_still_read() {
        let old = parse_results(br#"[{"UpdateID":"a","ResultCode":2,"HResult":0}]"#).unwrap();
        assert_eq!(old.updates.len(), 1);
        assert_eq!(reboot_state(old.reboot), RebootRequired::Unknown);
    }

    #[test]
    fn busy_and_pending_reboot_are_reasons() {
        assert_eq!(busy_reason("False False\r\n"), None);
        assert!(busy_reason("True False").unwrap().contains("busy"));
        assert!(busy_reason("False True").unwrap().contains("reboot"));
        assert!(busy_reason("").is_some());
    }

    #[test]
    fn the_task_runs_as_system_once_and_is_never_stopped() {
        let script = Path::new("C:\\state\\update.ps1");
        let create = create_args(ID, script).unwrap();
        let has = |a: &[String], s: &str| a.iter().any(|x| x == s);
        assert!(has(&create, &format!("valencermm-update-{ID}")));
        assert!(has(&create, "SYSTEM") && has(&create, "HIGHEST") && has(&create, "ONCE"));
        assert!(create
            .iter()
            .any(|a| a.ends_with(ID) && a.contains("-File")));
        let tr = &create[create.iter().position(|a| a == "/TR").unwrap() + 1];
        let powershell = format!("\"{}\" ", system_tool("powershell").display());
        assert!(tr.starts_with(&powershell), "{tr}");
        // schtasks rejects a /TR longer than 261 characters.
        let default = task_run(
            Path::new(&crate::system_tool::windows_path(
                r"C:\Windows\System32",
                "powershell",
            )),
            ID,
            Path::new(&format!(r"C:\ProgramData\ValenceRMM\update-{ID}.ps1")),
        );
        assert!(
            default.len() <= 261,
            "{} characters: {default}",
            default.len()
        );
        assert_eq!(run_args(ID).unwrap()[0], "/Run");
        for banned in [
            "/End",
            "/Delete",
            "Stop-ScheduledTask",
            "Stop-Process",
            "taskkill",
        ] {
            assert!(!create.iter().any(|a| a.contains(banned)), "{banned}");
            assert!(!run_args(ID).unwrap().iter().any(|a| a.contains(banned)));
        }
        for banned in ["/End", "Stop-ScheduledTask", "Stop-Process", "taskkill"] {
            assert!(!INSTALL_SCRIPT.contains(banned), "{banned}");
        }
        for bad in [
            "",
            "x",
            "../../etc/passwd-0000000000000000000",
            &format!("{ID}x"),
        ] {
            assert!(create_args(bad, script).is_none(), "{bad}");
            assert!(run_args(bad).is_none());
            assert!(task_name(bad).is_none());
        }
    }
}
