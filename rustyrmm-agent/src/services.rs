//! The state of the Environment's watched services, for each Sample.

#[cfg(any(target_os = "linux", test))]
use std::future::Future;

use rustyrmm_proto::common::v1::ServiceState;
#[cfg(any(target_os = "linux", test))]
use rustyrmm_proto::common::v1::ServiceStatus;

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

/// Only Linux (systemd) reports services so far.
#[cfg(not(target_os = "linux"))]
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
    let mut out = Vec::new();
    for name in names {
        if rustyrmm_proto::service_name_error(name).is_some() {
            continue;
        }
        let args = ["show", "-p", "LoadState", "-p", "ActiveState", "--", name];
        let Some((0, text)) = run(args.map(String::from).to_vec()).await else {
            continue;
        };
        let status = match parse_unit(&text) {
            Unit::Active => ServiceStatus::Running,
            Unit::Gone => ServiceStatus::NotFound,
            Unit::Exited(_) => ServiceStatus::Stopped,
        };
        out.push(ServiceState {
            name: name.clone(),
            status: status as i32,
        });
    }
    out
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
}
