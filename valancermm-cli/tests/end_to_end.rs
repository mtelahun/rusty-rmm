//! The `valancermm` binary against the real Server (both ports) and a real paired Agent.
#![cfg(unix)]

use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use valancermm_proto::agent::v1::agent_service_server::AgentServiceServer;
use valancermm_server::sessions::{Sessions, Settings};
use valancermm_server::{agent_service, agent_updates, ca::Ca, operator_service, operators};

const PASSWORD: &str = "correct horse battery";

struct Rig {
    operator_url: String,
    operator_ca: std::path::PathBuf,
    config: tempfile::TempDir,
    _state: tempfile::TempDir,
}

impl Rig {
    fn cli(&self, args: &[&str]) -> Output {
        self.cli_with_stdin(args, "")
    }

    fn cli_with_stdin(&self, args: &[&str], stdin: &str) -> Output {
        use std::io::Write;
        let mut child = Command::new(env!("CARGO_BIN_EXE_valancermm"))
            .args(args)
            .env("VALANCERMM_CONFIG_DIR", self.config.path())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    /// Runs the CLI with --json and parses stdout; panics with stderr on failure.
    fn json(&self, args: &[&str]) -> serde_json::Value {
        let mut all = vec!["--json"];
        all.extend_from_slice(args);
        let out = self.cli(&all);
        assert!(
            out.status.success(),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }
}

async fn start(pool: PgPool) -> Rig {
    let state = tempfile::tempdir().unwrap();
    let ca = Arc::new(Ca::load_or_create(state.path()).unwrap());
    let sessions = Arc::new(Sessions::default());
    let settings = Settings {
        sample_interval: Duration::from_millis(500),
        ..Settings::default()
    };

    let releases = agent_updates::Releases::new(state.path().join("agent-releases"));
    let agent_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let agent_addr = agent_listener.local_addr().unwrap();
    tokio::spawn(
        tonic::transport::Server::builder()
            .tls_config(agent_service::tls_config(&ca, vec!["127.0.0.1".into()]).unwrap())
            .unwrap()
            .add_service(AgentServiceServer::new(agent_service::AgentApi {
                pool: pool.clone(),
                ca: ca.clone(),
                sessions: sessions.clone(),
                settings,
                releases: releases.clone(),
            }))
            .serve_with_incoming(tonic::transport::server::TcpIncoming::from(agent_listener)),
    );

    // A self-signed certificate stands in for the Operator port's public-CA one.
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let operator_ca = state.path().join("operator-ca.pem");
    std::fs::write(&operator_ca, cert.pem()).unwrap();
    let operator_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = operator_listener.local_addr().unwrap().port();
    let api = operator_service::OperatorApi {
        pool: pool.clone(),
        sessions,
        agent_address: agent_addr.to_string(),
        ca_fingerprint: ca.fingerprint_sha256(),
        email_enabled: false,
        webhook_allow_private: true,
        public_url: Some("https://rmm.example.com".to_string()),
        webhook_tls: valancermm_server::webhooks::client_config(),
        releases,
        login_limiter: Default::default(),
    };
    tokio::spawn(operator_service::serve(
        api,
        operator_service::tls_config(&cert.pem(), &key.serialize_pem()),
        operator_listener,
    ));
    operators::add_operator(&pool, "admin", PASSWORD, "admin@example.com")
        .await
        .unwrap();
    Rig {
        operator_url: format!("https://localhost:{port}"),
        operator_ca,
        config: tempfile::tempdir().unwrap(),
        _state: state,
    }
}

/// Runs a blocking CLI call without stalling the in-process Server.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

#[sqlx::test(migrations = "../valancermm-server/migrations")]
async fn operator_pairs_an_agent_and_runs_a_command(pool: PgPool) {
    let rig = Arc::new(start(pool).await);

    let r = rig.clone();
    let login = blocking(move || {
        r.cli_with_stdin(
            &[
                "login",
                &r.operator_url,
                "--username",
                "admin",
                "--password-stdin",
                "--ca-cert",
                r.operator_ca.to_str().unwrap(),
            ],
            PASSWORD,
        )
    })
    .await;
    assert!(
        login.status.success(),
        "{}",
        String::from_utf8_lossy(&login.stderr)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(rig.config.path().join("session.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "the session token file is owner-only");
    }

    let r = rig.clone();
    let token = blocking(move || {
        r.json(&["env", "create", "lab", "--owner", "Acme"]);
        let set = r.json(&["env", "set-owner", "lab", "Beta"]);
        assert_eq!(set["owner"], "Beta");
        let policy = r.json(&["env", "policy", "show", "lab"]);
        assert_eq!(policy["enabled"], false);
        assert!(policy["length_hours"].is_number() && policy["behind_days"].is_number());
        let set = r.json(&[
            "env", "policy", "set", "lab", "--days", "mon", "--start", "02:00", "--length", "3",
        ]);
        assert_eq!(set["enabled"], true);
        assert_eq!(set["length_hours"], 3);
        let hook = r.json(&[
            "env",
            "webhook",
            "add",
            "lab",
            "--url",
            "https://127.0.0.1:9/hook",
            "--format",
            "json",
        ]);
        assert_eq!(hook["host"], "127.0.0.1");
        assert!(hook["secret"].as_str().is_some_and(|s| !s.is_empty()));
        let listed = r.cli(&["env", "webhook", "list", "lab"]);
        let listed = String::from_utf8_lossy(&listed.stdout).into_owned();
        assert!(listed.contains("127.0.0.1") && !listed.contains("/hook"));
        let id = hook["id"].as_str().unwrap().to_string();
        assert!(r
            .cli(&["env", "webhook", "rm", "lab", &id])
            .status
            .success());
        assert_eq!(
            r.json(&["env", "webhook", "list", "lab"]),
            serde_json::json!([])
        );
        let by_name = r.json(&[
            "updates",
            "hold",
            "add",
            "--environment",
            "lab",
            "--match",
            "kernel*",
            "--os",
            "apt",
            "--note",
            "pin",
        ]);
        let holds = r.json(&["updates", "holds", "--environment", "lab"]);
        assert_eq!(holds[0]["id"], by_name["id"]);
        assert_eq!(holds[0]["match"], "kernel*");
        let missing = r.cli(&[
            "updates",
            "hold",
            "add",
            "--environment",
            "NoSuchName",
            "--match",
            "x",
            "--os",
            "apt",
            "--note",
            "n",
        ]);
        assert!(!missing.status.success());
        assert!(String::from_utf8_lossy(&missing.stderr).contains("no Environment named"));
        r.json(&["pairing-token", "create", "lab", "--expires", "1h"])
    })
    .await;
    let one_liner = token["install_(Linux/macOS)"].as_str().unwrap();
    assert!(
        one_liner.contains("valancermm-agent-installer.sh")
            && one_liner.contains("--install-service")
    );

    // Pair a real Agent with exactly what the one-liner carries.
    let words: Vec<&str> = one_liner.split_whitespace().collect();
    let arg = |flag: &str| words[words.iter().position(|w| *w == flag).unwrap() + 1].to_owned();
    let agent_dir = tempfile::tempdir().unwrap();
    valancermm_agent::pairing::pair(
        agent_dir.path(),
        &arg("--server"),
        token["secret"].as_str().unwrap(),
        &arg("--ca-fingerprint"),
    )
    .await
    .unwrap();
    let path = agent_dir.path().to_path_buf();
    let agent = tokio::spawn(async move { valancermm_agent::session::run(&path).await });

    // Wait until the Endpoint is Online and has reported its hostname.
    let mut hostname = String::new();
    for _ in 0..600 {
        let r = rig.clone();
        let list = blocking(move || r.json(&["endpoint", "list"])).await;
        if let Some(e) = list.as_array().unwrap().first() {
            assert!(e["compliance"].is_string(), "list rows carry compliance");
            if e["online"] == "yes" && !e["hostname"].as_str().unwrap().is_empty() {
                hostname = e["hostname"].as_str().unwrap().to_owned();
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        !hostname.is_empty(),
        "Endpoint never came Online with a hostname"
    );

    // The Agent samples every 500ms, so at least one Sample arrives shortly.
    let mut samples = 0;
    for _ in 0..100 {
        let (r, h) = (rig.clone(), hostname.clone());
        let list = blocking(move || r.json(&["samples", &h])).await;
        samples = list.as_array().unwrap().len();
        if samples > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(samples > 0, "Endpoint never reported a Sample");

    // `run` by hostname prints the output and exits with the remote exit code.
    let (r, h) = (rig.clone(), hostname.clone());
    let run =
        blocking(move || r.cli(&["run", &h, "-c", "echo hello from the Endpoint; exit 7"])).await;
    assert_eq!(
        String::from_utf8_lossy(&run.stdout),
        "hello from the Endpoint\n"
    );
    assert_eq!(run.status.code(), Some(7));

    let (r, h) = (rig.clone(), hostname.clone());
    let (ps, commands, show) = blocking(move || {
        (
            r.json(&["ps", &h]),
            r.json(&["command", "list", "--ep", &h]),
            r.json(&["endpoint", "show", &h]),
        )
    })
    .await;
    assert!(!ps.as_array().unwrap().is_empty());
    assert_eq!(commands[0]["exit"], "7");
    assert_eq!(commands[0]["operator"], "admin");
    assert_eq!(show["hostname"], hostname.as_str());
    if !show["compliance"].is_null() {
        for k in ["compliance_reasons", "held_updates", "last_check_failed"] {
            assert!(show[k].is_string(), "{k} is shown with Compliance");
        }
    }

    assert_eq!(show["agent_target"], valancermm_agent::self_update::TARGET);

    // Agent update: the Server hosts a release; this test Agent is not the installed service,
    // so it refuses and the update ends failed with its reason.
    #[cfg(unix)]
    {
        let dir = rig
            ._state
            .path()
            .join("agent-releases/9.0.0")
            .join(valancermm_agent::self_update::TARGET);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("valancermm-agent"),
            "#!/bin/sh\necho valancermm-agent 9.0.0\n",
        )
        .unwrap();
        let r = rig.clone();
        let (releases, update, unknown) = blocking(move || {
            (
                r.json(&["agent", "releases"]),
                r.json(&["agent", "update", "9.0.0", "--environment", "lab"]),
                r.cli(&["agent", "update", "9.9.9", "--environment", "lab"]),
            )
        })
        .await;
        assert_eq!(releases[0]["version"], "9.0.0");
        assert_eq!(update["updates"][0]["to"], "9.0.0");
        assert_eq!(update["skipped"].as_array().unwrap().len(), 0);
        assert!(String::from_utf8_lossy(&unknown.stderr).contains("no Agent release 9.9.9"));
        let mut last = serde_json::Value::Null;
        for _ in 0..100 {
            let (r, h) = (rig.clone(), hostname.clone());
            last = blocking(move || r.json(&["agent", "updates", &h])).await;
            if last[0]["status"] != "pending" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(last[0]["status"], "failed", "{last}");
        assert!(last[0]["error"]
            .as_str()
            .unwrap()
            .contains("not running as the installed service"));
    }

    let (r, h) = (rig.clone(), hostname.clone());
    let after = blocking(move || {
        assert!(r.cli(&["endpoint", "revoke", &h]).status.success());
        r.json(&["endpoint", "show", &h])
    })
    .await;
    assert_eq!(after["revoked"], "yes");
    assert_eq!(after["online"], "no");

    // Update Installs run only after the Agent is gone (Skipped (Offline)), so this machine's
    // packages are never touched. The Agent reported this machine's OS, which must be Linux.
    if cfg!(target_os = "linux") {
        let (r, h) = (rig.clone(), hostname.clone());
        let (all, security, installs, help) = blocking(move || {
            (
                r.json(&["updates", "install", &h]),
                r.json(&["updates", "install", &h, "--security"]),
                r.json(&["updates", "installs"]),
                r.cli(&["updates", "install", "--help"]),
            )
        })
        .await;
        assert_eq!(security["status"], "skipped (offline)");
        assert_eq!(security["selection"], "security");
        assert_eq!(security["operator"], "admin");
        let installs = installs.as_array().unwrap();
        assert_eq!(installs.len(), 2);
        assert_eq!(installs[0]["id"], security["id"], "newest first");
        assert_eq!(installs[1]["id"], all["id"]);
        assert_eq!(installs[1]["selection"], "all");
        for key in ["reboot", "reboot_state", "reboot_state_at", "reboot_error"] {
            assert!(installs[0].get(key).is_some(), "installs rows have {key}");
            assert!(all.get(key).is_some(), "install record has {key}");
        }
        let help = String::from_utf8_lossy(&help.stdout);
        assert!(help.contains("--security") && help.contains("--wait"));
        assert!(help.contains("--reboot") && help.contains("always"));
    }

    {
        let r = rig.clone();
        let (add, disable, listed, enable) = blocking(move || {
            let add = r.cli_with_stdin(
                &[
                    "operator",
                    "add",
                    "bob",
                    "bob@example.com",
                    "--password-stdin",
                ],
                PASSWORD,
            );
            let disable = r.cli(&["operator", "disable", "bob"]);
            let listed = r.json(&["operator", "list"]);
            let enable = r.cli(&["operator", "enable", "bob"]);
            (add, disable, listed, enable)
        })
        .await;
        assert!(add.status.success());
        assert!(disable.status.success() && enable.status.success());
        let bob = listed
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["username"] == "bob")
            .unwrap();
        assert_eq!(bob["disabled"], "true");
    }

    let r = rig.clone();
    let (logout, after_logout) =
        blocking(move || (r.cli(&["logout"]), r.cli(&["env", "list"]))).await;
    assert!(logout.status.success());
    assert!(
        !after_logout.status.success(),
        "commands need a session after logout"
    );
    agent.abort();
}
