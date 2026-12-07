//! The state of the Environment's watched services, for each Sample.

#[cfg(any(target_os = "linux", windows, target_os = "macos", test))]
use std::future::Future;

use valencermm_proto::common::v1::ServiceState;
#[cfg(any(target_os = "linux", windows, target_os = "macos", test))]
use valencermm_proto::common::v1::ServiceStatus;

#[cfg(any(target_os = "linux", test))]
use crate::update_install::{parse_unit, Unit};

/// The state of each watched service. A name that fails validation is never run, and one whose
/// state cannot be read (systemctl missing or timed out) is left out.
#[cfg(target_os = "linux")]
pub async fn states(names: &[String]) -> Vec<ServiceState> {
    states_with(names, |args| async move {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        crate::updates::output("systemctl", &args).await
    })
    .await
}

/// The state of each watched service, from `sc query`. A name that fails validation is never run,
/// and one whose state cannot be read is left out.
#[cfg(windows)]
pub async fn states(names: &[String]) -> Vec<ServiceState> {
    states_by(names, windows_args, parse_sc, |args| async move {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        crate::updates::output("sc", &args).await
    })
    .await
}

/// The state of each watched service, from `launchctl print system/<name>`. A name that fails
/// validation is never run, and one whose state cannot be read is left out.
#[cfg(target_os = "macos")]
pub async fn states(names: &[String]) -> Vec<ServiceState> {
    states_by(names, macos_args, parse_launchctl, |args| async move {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        crate::updates::output("launchctl", &args).await
    })
    .await
}

/// Other targets do not report services.
#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
pub async fn states(_names: &[String]) -> Vec<ServiceState> {
    Vec::new()
}

#[cfg(any(target_os = "linux", test))]
/// `states`, with `run` standing in for running systemctl: (exit code, stdout), or None.
async fn states_with<F, Fut>(names: &[String], run: F) -> Vec<ServiceState>
where
    F: Fn(Vec<String>) -> Fut,
    Fut: Future<Output = Option<(i32, String)>>,
{
    states_by(
        names,
        |name| {
            ["show", "-p", "LoadState", "-p", "ActiveState", "--", name]
                .map(String::from)
                .to_vec()
        },
        |code, text| {
            (code == 0).then(|| match parse_unit(text) {
                Unit::Active => ServiceStatus::Running,
                Unit::Gone => ServiceStatus::NotFound,
                Unit::Exited(_) => ServiceStatus::Stopped,
            })
        },
        run,
    )
    .await
}

/// For each valid name, runs `run(args(name))` and maps (exit code, stdout) with `parse`. A name
/// that is invalid, whose command fails to run or whose output `parse` rejects is left out.
#[cfg(any(target_os = "linux", windows, target_os = "macos", test))]
async fn states_by<A, P, F, Fut>(names: &[String], args: A, parse: P, run: F) -> Vec<ServiceState>
where
    A: Fn(&str) -> Vec<String>,
    P: Fn(i32, &str) -> Option<ServiceStatus>,
    F: Fn(Vec<String>) -> Fut,
    Fut: Future<Output = Option<(i32, String)>>,
{
    let mut out = Vec::new();
    for name in names {
        if valencermm_proto::service_name_error(name).is_some() {
            continue;
        }
        let Some((code, text)) = run(args(name)).await else {
            continue;
        };
        let Some(status) = parse(code, &text) else {
            continue;
        };
        out.push(ServiceState {
            name: name.clone(),
            status: status as i32,
        });
    }
    out
}

#[cfg(any(windows, test))]
fn windows_args(name: &str) -> Vec<String> {
    vec!["query".into(), name.into()]
}

/// Maps `sc query` output: RUNNING is Running, any other STATE is Stopped, error 1060 (no such
/// service) is NotFound. The exit code is not used: `sc` exits 1060 for a missing service.
#[cfg(any(windows, test))]
fn parse_sc(_code: i32, text: &str) -> Option<ServiceStatus> {
    if text.contains("FAILED 1060") {
        return Some(ServiceStatus::NotFound);
    }
    let state = text.lines().find(|l| l.trim_start().starts_with("STATE"))?;
    Some(if state.contains("RUNNING") {
        ServiceStatus::Running
    } else {
        ServiceStatus::Stopped
    })
}

#[cfg(any(target_os = "macos", test))]
fn macos_args(name: &str) -> Vec<String> {
    vec!["print".into(), format!("system/{name}")]
}

/// Maps `launchctl print` (exit code, stdout). `output` drops stderr, where launchctl writes
/// "Could not find service", so exit 113 (its "could not find service" code) is NotFound too.
#[cfg(any(target_os = "macos", test))]
fn parse_launchctl(code: i32, text: &str) -> Option<ServiceStatus> {
    if code != 0 {
        return (code == 113 || text.contains("Could not find service"))
            .then_some(ServiceStatus::NotFound);
    }
    let running = text.lines().any(|l| {
        let l = l.trim();
        l == "state = running"
            || l.strip_prefix("pid = ")
                .is_some_and(|n| n.parse::<u32>().is_ok())
    });
    Some(if running {
        ServiceStatus::Running
    } else {
        ServiceStatus::Stopped
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    async fn run(names: &[&str], outputs: &[&str]) -> (Vec<ServiceState>, Vec<Vec<String>>) {
        let names: Vec<String> = names.iter().map(|s| s.to_string()).collect();
        let calls = Mutex::new(Vec::new());
        let states = states_with(&names, |args| {
            let mut calls = calls.lock().unwrap();
            let out = outputs[calls.len()].to_string();
            calls.push(args);
            async move { Some((0, out)) }
        })
        .await;
        (states, calls.into_inner().unwrap())
    }

    #[tokio::test]
    async fn systemctl_output_maps_to_a_status() {
        let (states, calls) = run(
            &["a", "b.service", "c", "d", "e"],
            &[
                "LoadState=loaded\nActiveState=active\n",
                "LoadState=loaded\nActiveState=inactive\n",
                "LoadState=loaded\nActiveState=failed\n",
                "LoadState=not-found\nActiveState=inactive\n",
                "LoadState=loaded\nActiveState=reloading\n",
            ],
        )
        .await;
        let status: Vec<_> = states.iter().map(|s| s.status()).collect();
        assert_eq!(
            status,
            [
                ServiceStatus::Running,
                ServiceStatus::Stopped,
                ServiceStatus::Stopped,
                ServiceStatus::NotFound,
                ServiceStatus::Running
            ]
        );
        assert_eq!(calls[1].last().unwrap(), "b.service");
        assert_eq!(calls[1][calls[1].len() - 2], "--");
    }

    #[tokio::test]
    async fn invalid_names_never_reach_systemctl() {
        let long = "a".repeat(257);
        let (states, calls) = run(
            &["a b", "-x", "x;y", "$(id)", "", &long, "ok"],
            &["LoadState=loaded\nActiveState=active\n"],
        )
        .await;
        assert_eq!(calls.len(), 1);
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].name, "ok");
    }

    /// Runs `states_by` for one platform; `outputs[i]` is the result of the i-th command call.
    async fn run_by(
        names: &[&str],
        args: fn(&str) -> Vec<String>,
        parse: fn(i32, &str) -> Option<ServiceStatus>,
        outputs: &[Option<(i32, &str)>],
    ) -> (Vec<ServiceState>, Vec<Vec<String>>) {
        let names: Vec<String> = names.iter().map(|s| s.to_string()).collect();
        let calls = Mutex::new(Vec::new());
        let states = states_by(&names, args, parse, |a| {
            let mut calls = calls.lock().unwrap();
            let out = outputs[calls.len()].map(|(c, t)| (c, t.to_string()));
            calls.push(a);
            async move { out }
        })
        .await;
        (states, calls.into_inner().unwrap())
    }

    const SC_RUNNING: &str = "\nSERVICE_NAME: Spooler\n        TYPE               : 110  WIN32_OWN_PROCESS  (interactive)\n        STATE              : 4  RUNNING \n                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)\n        WIN32_EXIT_CODE    : 0  (0x0)\n";
    const SC_STOPPED: &str = "\nSERVICE_NAME: Spooler\n        TYPE               : 110  WIN32_OWN_PROCESS  (interactive)\n        STATE              : 1  STOPPED \n        WIN32_EXIT_CODE    : 0  (0x0)\n";
    const SC_MISSING: &str = "[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\n\nThe specified service does not exist as an installed service.\n\n";

    #[tokio::test]
    async fn sc_output_maps_to_a_status() {
        let (states, calls) = run_by(
            &["a", "b", "c", "d", "e"],
            windows_args,
            parse_sc,
            &[
                Some((0, SC_RUNNING)),
                Some((0, SC_STOPPED)),
                Some((1060, SC_MISSING)),
                Some((0, "        STATE              : 2  START_PENDING \n")),
                Some((0, "garbage")),
            ],
        )
        .await;
        let status: Vec<_> = states.iter().map(|s| s.status()).collect();
        assert_eq!(
            status,
            [
                ServiceStatus::Running,
                ServiceStatus::Stopped,
                ServiceStatus::NotFound,
                ServiceStatus::Stopped
            ]
        );
        assert_eq!(calls[1], ["query", "b"]);
    }

    #[tokio::test]
    async fn invalid_names_never_reach_sc() {
        let long = "a".repeat(257);
        let (states, calls) = run_by(
            &["a b", "-x", "x;y", "$(id)", "", &long, "ok", "gone"],
            windows_args,
            parse_sc,
            &[Some((0, SC_RUNNING)), None],
        )
        .await;
        assert_eq!(calls.len(), 2);
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].name, "ok");
    }

    const LC_RUNNING: &str = "system/com.example.agent = {\n\tactive count = 1\n\tpath = /Library/LaunchDaemons/com.example.agent.plist\n\tstate = running\n\n\tpid = 412\n}\n";
    const LC_PID_ONLY: &str = "system/com.example.agent = {\n\tpid = 412\n}\n";
    const LC_LOADED: &str = "system/com.example.agent = {\n\tactive count = 0\n\tstate = not running\n\n\tlast exit code = 0\n}\n";

    #[tokio::test]
    async fn launchctl_output_maps_to_a_status() {
        let (states, calls) = run_by(
            &["a", "b", "c", "d", "e", "f", "g"],
            macos_args,
            parse_launchctl,
            &[
                Some((0, LC_RUNNING)),
                Some((0, LC_PID_ONLY)),
                Some((0, LC_LOADED)),
                Some((113, "")),
                Some((1, "Could not find service \"d\" in domain for system")),
                Some((1, "something else")),
                None,
            ],
        )
        .await;
        let status: Vec<_> = states.iter().map(|s| s.status()).collect();
        assert_eq!(
            status,
            [
                ServiceStatus::Running,
                ServiceStatus::Running,
                ServiceStatus::Stopped,
                ServiceStatus::NotFound,
                ServiceStatus::NotFound
            ]
        );
        assert_eq!(calls[1], ["print", "system/b"]);
    }

    #[tokio::test]
    async fn invalid_names_never_reach_launchctl() {
        let long = "a".repeat(257);
        let (states, calls) = run_by(
            &["a b", "-x", "x;y", "$(id)", "", &long, "ok", "gone"],
            macos_args,
            parse_launchctl,
            &[Some((0, LC_RUNNING)), None],
        )
        .await;
        assert_eq!(calls.len(), 2);
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].name, "ok");
    }
}
