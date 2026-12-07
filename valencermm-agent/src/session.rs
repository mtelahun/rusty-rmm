//! `valencermm-agent run`: keep a Session open with the Server, reconnecting with backoff.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rcgen::{CertificateParams, KeyPair};
use tokio::sync::mpsc;
use tokio::time::{interval, sleep, Instant, MissedTickBehavior};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity};
use valencermm_proto::agent::v1::agent_service_client::AgentServiceClient;
use valencermm_proto::agent::v1::{
    agent_message, server_message, AgentMessage, Heartbeat, Hello, ProcessList,
    RenewCertificateRequest,
};

use crate::commands::{self, Outbox};
use crate::pairing::host;
use crate::self_update::{self, Updater};
use crate::state::Paired;
use crate::telemetry;
use crate::update_install::{self, Installer};

/// Sent in Hello; the Server refuses Agents below its minimum.
/// 3: says its target in Hello and can update itself.
/// 4: reports the Environment's watched services in Samples.
pub const PROTOCOL_VERSION: u32 = 4;
/// Renew the certificate when it expires within this window.
pub const RENEW_WITHIN: Duration = Duration::from_secs(30 * 86_400);
const RENEW_CHECK_EVERY: Duration = Duration::from_secs(86_400);
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(300);
/// A Session that lasted this long resets the backoff.
const STABLE_SESSION: Duration = Duration::from_secs(60);

/// Runs forever, keeping a Session open. Returns only if the Agent is not paired.
pub async fn run(dir: &Path) -> anyhow::Result<()> {
    Paired::load(dir)?; // Fail fast if not paired.
                        // Outlives each Session, so results finished while disconnected are resent.
    let outbox = Arc::new(Outbox::default());
    // An Update Install left from before a restart is waited for, or settled, apart from the
    // Sessions.
    let installer = Installer::new(dir, update_install::System);
    tokio::spawn(installer.clone().reattach());
    let updater = Arc::new(Updater::default());
    let mut backoff = BACKOFF_MIN;
    loop {
        let started = Instant::now();
        // Reload each time: the certificate may have been renewed.
        let result = match Paired::load(dir) {
            Ok(paired) => session_once(&paired, &outbox, &installer, &updater).await,
            Err(e) => Err(e),
        };
        match result {
            Ok(()) => eprintln!("Session closed by the Server"),
            Err(e) => eprintln!("Session failed: {e:#}"),
        }
        if started.elapsed() >= STABLE_SESSION {
            backoff = BACKOFF_MIN;
        }
        sleep(jittered(backoff)).await;
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}

/// Between half and all of `backoff`, so Agents reconnecting after an outage spread out.
fn jittered(backoff: Duration) -> Duration {
    backoff.mul_f64(0.5 + rand::random::<f64>() * 0.5)
}

pub async fn connect(paired: &Paired) -> anyhow::Result<Channel> {
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(&paired.ca_pem))
        .identity(Identity::from_pem(&paired.cert_pem, &paired.key_pem))
        .domain_name(host(&paired.config.server)?);
    Ok(
        Channel::from_shared(format!("https://{}", paired.config.server))?
            .tls_config(tls)?
            .connect()
            .await?,
    )
}

/// One Session: Hello, then heartbeats at the Server's interval, until the stream ends.
/// Returns Ok when the Server closes the Session cleanly.
pub async fn session_once(
    paired: &Paired,
    outbox: &Arc<Outbox>,
    installer: &Arc<Installer<update_install::System>>,
    updater: &Arc<Updater>,
) -> anyhow::Result<()> {
    let mut client = AgentServiceClient::new(connect(paired).await?);
    let (tx, rx) = mpsc::channel(16);
    tx.send(message(agent_message::Message::Hello(Hello {
        agent_version: env!("CARGO_PKG_VERSION").into(),
        protocol_version: PROTOCOL_VERSION,
        target: self_update::TARGET.into(),
        // An error or 0 means the boot time is unreadable.
        boot_time: match sysinfo::System::boot_time().unwrap_or(0) {
            0 => None,
            secs => Some(prost_types::Timestamp {
                seconds: secs as i64,
                nanos: 0,
            }),
        },
    })))
    .await?;
    let mut inbound = client
        .open_session(ReceiverStream::new(rx))
        .await?
        .into_inner();

    let ack = match inbound.message().await?.and_then(|m| m.message) {
        Some(server_message::Message::HelloAck(ack)) => ack,
        other => anyhow::bail!("expected HelloAck, got {other:?}"),
    };
    let interval_or = |d: Option<prost_types::Duration>, default: u64| {
        d.and_then(|d| Duration::try_from(d).ok())
            .filter(|d| !d.is_zero())
            .unwrap_or(Duration::from_secs(default))
    };
    let heartbeat_every = interval_or(ack.heartbeat_interval, 30);
    // Telemetry runs beside the Session loop (a slow update check must not delay heartbeats)
    // and stops when the Session ends.
    let _samples = AbortOnDrop(tokio::spawn(telemetry::send_samples(
        tx.clone(),
        interval_or(ack.sample_interval, 30),
        ack.watched_services,
    )));
    let _inventory = AbortOnDrop(tokio::spawn(telemetry::send_inventory(
        tx.clone(),
        interval_or(ack.inventory_interval, 3600),
    )));

    let mut heartbeat = interval(heartbeat_every);
    heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
    heartbeat.tick().await; // The first tick is immediate; Hello just went out.
    let mut renew_check = interval(RENEW_CHECK_EVERY);
    // Results already sent in this Session; everything else retained gets (re)sent.
    let mut sent: HashSet<String> = HashSet::new();
    send_new_results(&tx, outbox, &mut sent).await?;
    send_update_install_outcome(&tx, installer).await?;

    loop {
        tokio::select! {
            _ = heartbeat.tick() => {
                tx.send(message(agent_message::Message::Heartbeat(Heartbeat {}))).await?;
                // Resent until acknowledged: the Server ignores duplicates.
                send_update_install_outcome(&tx, installer).await?;
            }
            _ = outbox.added.notified() => send_new_results(&tx, outbox, &mut sent).await?,
            _ = installer.ready.notified() => send_update_install_outcome(&tx, installer).await?,
            _ = renew_check.tick() => {
                if let Err(e) = renew_if_due(&mut client, paired, RENEW_WITHIN).await {
                    eprintln!("certificate renewal failed (will retry): {e:#}");
                }
            }
            msg = inbound.message() => match msg? {
                None => return Ok(()),
                Some(msg) => match msg.message {
                    // Commands outlive the Session: results go to the outbox, not this stream.
                    Some(server_message::Message::Command(cmd)) => {
                        let (dir, outbox) = (paired.dir.clone(), outbox.clone());
                        tokio::spawn(async move { outbox.push(commands::run(&dir, cmd).await) });
                    }
                    Some(server_message::Message::ProcessListRequest(req)) => {
                        let tx = tx.clone();
                        tokio::spawn(async move {
                            let Ok(processes) = tokio::task::spawn_blocking(telemetry::process_list).await else {
                                return;
                            };
                            let list = ProcessList { request_id: req.request_id, processes };
                            let _ = tx.send(message(agent_message::Message::ProcessList(list))).await;
                        });
                    }
                    Some(server_message::Message::CheckUpdatesRequest(req)) => {
                        tokio::spawn(telemetry::check_updates(tx.clone(), req.request_id));
                    }
                    // Runs apart from the Session; the outcome is recorded and resent.
                    Some(server_message::Message::UpdateInstall(req)) => {
                        tokio::spawn(installer.clone().request(req, tx.clone()));
                    }
                    Some(server_message::Message::UpdateInstallAck(ack)) => installer.acknowledge(&ack.id, ack.reboot_deferred, &tx).await,
                    // Restarts the Agent on success; an error goes back on this Session.
                    Some(server_message::Message::AgentUpdate(req)) => {
                        tokio::spawn(updater.clone().request(client.clone(), req, tx.clone()));
                    }
                    Some(server_message::Message::HelloAck(_)) | None => {}
                },
            },
        }
    }
}

/// Renews the certificate if it expires within `window`. The new certificate is saved and used
/// from the next connection; the current Session keeps running. Returns whether it renewed.
pub async fn renew_if_due(
    client: &mut AgentServiceClient<Channel>,
    paired: &Paired,
    window: Duration,
) -> anyhow::Result<bool> {
    if !expires_within(&paired.cert_pem, window)? {
        return Ok(false);
    }
    // Same key: renewal proves continued possession; the key never leaves the Endpoint.
    let key = KeyPair::from_pem(&paired.key_pem)?;
    let csr = CertificateParams::new(Vec::<String>::new())?
        .serialize_request(&key)?
        .pem()?;
    let renewed = client
        .renew_certificate(RenewCertificateRequest { csr_pem: csr })
        .await?
        .into_inner();
    paired.save_cert(&renewed.certificate_pem)?;
    Ok(true)
}

fn expires_within(cert_pem: &str, window: Duration) -> anyhow::Result<bool> {
    let der = pem::parse(cert_pem)?.into_contents();
    let (_, cert) = x509_parser::parse_x509_certificate(&der)?;
    let remaining = cert.validity().time_to_expiration();
    Ok(remaining.is_none_or(|left| left.unsigned_abs() < window))
}

async fn send_new_results(
    tx: &mpsc::Sender<AgentMessage>,
    outbox: &Outbox,
    sent: &mut HashSet<String>,
) -> anyhow::Result<()> {
    for result in outbox.retained() {
        if sent.insert(result.id.clone()) {
            tx.send(message(agent_message::Message::CommandResult(result)))
                .await?;
        }
    }
    Ok(())
}

async fn send_update_install_outcome(
    tx: &mpsc::Sender<AgentMessage>,
    installer: &Installer<update_install::System>,
) -> anyhow::Result<()> {
    if let Some(outcome) = installer.unsent() {
        tx.send(message(agent_message::Message::UpdateInstallOutcome(
            outcome,
        )))
        .await?;
    }
    Ok(())
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn message(m: agent_message::Message) -> AgentMessage {
    AgentMessage { message: Some(m) }
}
