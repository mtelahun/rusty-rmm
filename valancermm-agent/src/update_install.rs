//! Update Installs (Linux: apt, dnf; Windows: see `update_install_windows`). The package manager runs in its own transient systemd
//! unit (`systemd-run --unit=… --collect`), apart from the Agent, so an Agent restart never
//! stops it, and the Agent never kills it. Its output goes to a file in the state directory,
//! never back through systemd-run. The id and unit name are kept in the state directory: a
//! restarted Agent reattaches, and the outcome is resent until the Server acknowledges it.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use prost::Message;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, Notify};
use valancermm_proto::agent::v1::{
    agent_message, AgentMessage, UpdateInstallRebootFailed, UpdateInstallStarted,
};
use valancermm_proto::common::v1::{
    RebootDecision, RebootPolicy, RebootRequired, UpdateInstallOutcome, UpdateInstallOutcomeKind,
    UpdateInstallRequest, UpdateResult, UpdateResultStatus, UpdateSelection, UpdateStatus,
};

use crate::system_tool::system_tool;
#[cfg(not(windows))]
use crate::updates;

const STATE: &str = "update-install.json";
/// How often a running install unit is checked.
const POLL: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Manager {
    Apt,
    Dnf,
    /// The Windows Update Agent.
    Windows,
}

/// The on-disk record of the current Update Install, written before the unit starts.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub id: String,
    pub unit: String,
    pub security: bool,
    pub manager: Manager,
    /// The selected packages pending at request time.
    pub pending: Vec<String>,
    /// Unix seconds.
    pub started_at: i64,
    /// The package manager's exit code, if it was seen before the unit was collected.
    pub exit_code: Option<i32>,
    /// The protobuf-encoded outcome (hex) once known; resent until acknowledged.
    pub outcome: Option<String>,
    /// The request's `common.v1.RebootPolicy`.
    #[serde(default)]
    pub reboot_policy: i32,
    /// The boot time (Unix seconds) at which the outcome decided to reboot; the reboot is
    /// pending while the Endpoint is still on that boot.
    #[serde(default)]
    pub reboot_boot_time: Option<u64>,
    /// The Server acknowledged the outcome; set before `shutdown` runs so it never runs twice.
    #[serde(default)]
    pub reboot_acked: bool,
    /// When `reboot_acked` was set (Unix seconds); absent in records from older Agents.
    #[serde(default)]
    pub reboot_acked_at: Option<i64>,
    /// The install keys the Server held at request time.
    #[serde(default)]
    pub held: Vec<String>,
    /// Pending packages dropped because installing them would touch a held package.
    #[serde(default)]
    pub blocked: Vec<String>,
}

impl Record {
    /// Whether the Server's held key `key` holds `package` (dnf keys are `name.arch`).
    fn holds(&self, package: &str) -> bool {
        self.held.iter().any(|k| {
            k == package
                || (self.manager == Manager::Dnf
                    && k.rsplit_once('.').is_some_and(|(name, _)| name == package))
        })
    }

    /// The pending packages that may be installed: neither held nor blocked by a Hold.
    pub fn install(&self) -> Vec<String> {
        let mut set = self.pending.clone();
        set.retain(|p| !self.holds(p) && !self.blocked.contains(p));
        set
    }

    /// The results of the pending packages left out of `install`.
    pub fn skipped(&self) -> Vec<UpdateResult> {
        let result = |package: &String, status: UpdateResultStatus| UpdateResult {
            package: package.clone(),
            status: status as i32,
            exit_code: None,
        };
        self.pending
            .iter()
            .filter_map(|p| match () {
                _ if self.holds(p) => Some(result(p, UpdateResultStatus::Held)),
                _ if self.blocked.contains(p) => Some(result(p, UpdateResultStatus::BlockedByHold)),
                _ => None,
            })
            .collect()
    }
}

/// The state of an install unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    Active,
    /// Ended but not yet collected, with the main process's exit code.
    Exited(Option<i32>),
    /// Collected (or never existed): the exit code is lost.
    Gone,
}

/// What an Update Install needs from the machine; tests use a fake.
pub trait Host: Send + Sync + 'static {
    /// The package manager and the names of the pending packages for the selection, or None if
    /// neither apt nor dnf can be checked.
    fn pending(
        &self,
        security: bool,
    ) -> impl Future<Output = Option<(Manager, Vec<String>)>> + Send;
    /// Why an install can't start now (the package manager's lock is held, a reboot is
    /// pending), or None.
    fn busy(&self, manager: Manager) -> impl Future<Output = Option<String>> + Send;
    /// The packages of `set` that installing would pull a package of `held` into (it would be
    /// installed or upgraded). Only called when there are Holds.
    fn blocked(
        &self,
        _manager: Manager,
        _set: &[String],
        _held: &[String],
    ) -> impl Future<Output = Vec<String>> + Send {
        async { Vec::new() }
    }
    /// Starts the install apart from the Agent; returns once it is started.
    fn start(&self, record: &Record, dir: &Path)
        -> impl Future<Output = anyhow::Result<()>> + Send;
    fn unit(&self, unit: &str) -> impl Future<Output = Unit> + Send;
    /// Each selected Update's result once the install has ended, or None if it can't be told
    /// (Interrupted). `ran`: the install was seen running or ended. By default the fresh
    /// pending list decides.
    fn finish(
        &self,
        record: &Record,
        _dir: &Path,
        ran: bool,
    ) -> impl Future<Output = Option<Vec<UpdateResult>>> + Send {
        async move {
            if !ran {
                return None;
            }
            let (_, after) = self.pending(record.security).await?;
            let install = record.install();
            let mut done = results(&install, &install, &after, record.exit_code);
            done.extend(record.skipped());
            Some(done)
        }
    }
    /// The read-only Update check (counts).
    fn check(&self) -> impl Future<Output = UpdateStatus> + Send;
    /// Whether the machine needs a reboot. Unknown unless the host can tell (Linux).
    fn reboot_required(
        &self,
        _record: &Record,
        _dir: &Path,
    ) -> impl Future<Output = RebootRequired> + Send {
        async { RebootRequired::Unknown }
    }
    /// When the machine booted, in Unix seconds; 0 if unreadable.
    fn boot_time(&self) -> u64 {
        0
    }
    /// Schedules a reboot a minute from now (`shutdown -r +1`, `shutdown /r /t 60`).
    fn reboot(&self) -> impl Future<Output = anyhow::Result<()>> + Send {
        async { anyhow::bail!("rebooting is not supported here") }
    }
}

/// The Agent's Update Install, shared across Sessions.
pub struct Installer<H> {
    dir: PathBuf,
    host: H,
    /// Signalled when an outcome is recorded and should be sent.
    pub ready: Notify,
}

impl<H: Host> Installer<H> {
    pub fn new(dir: &Path, host: H) -> Arc<Self> {
        Arc::new(Self {
            dir: dir.to_path_buf(),
            host,
            ready: Notify::new(),
        })
    }

    /// Handles a request from the Server. "Started" and a busy refusal go to `tx` (the current
    /// Session); every other outcome is recorded and announced through `ready`.
    pub async fn request(
        self: Arc<Self>,
        req: UpdateInstallRequest,
        tx: mpsc::Sender<AgentMessage>,
    ) {
        let id = req.id.clone();
        match self.begin(req).await {
            Begin::Busy(outcome) => {
                let _ = tx
                    .send(message(agent_message::Message::UpdateInstallOutcome(
                        outcome,
                    )))
                    .await;
            }
            Begin::Recorded => self.ready.notify_one(),
            Begin::Started => {
                let started = UpdateInstallStarted { id };
                let _ = tx
                    .send(message(agent_message::Message::UpdateInstallStarted(
                        started,
                    )))
                    .await;
                drop(tx); // Don't hold the Session open while the install runs.
                self.watch(true).await;
            }
        }
    }

    /// After an Agent restart: waits for a still-running unit, or settles one that ended while
    /// the Agent was down. A recorded outcome is left for the Sessions to resend.
    pub async fn reattach(self: Arc<Self>) {
        self.watch(false).await;
    }

    /// The recorded outcome not yet acknowledged by the Server.
    pub fn unsent(&self) -> Option<UpdateInstallOutcome> {
        let record = load(&self.dir).filter(|r| !r.reboot_acked)?;
        let hex = record.outcome?;
        UpdateInstallOutcome::decode(hex::decode(hex).ok()?.as_slice()).ok()
    }

    /// The Server stored the outcome: forget the Update Install, or, when it decided to
    /// reboot (unless the Server deferred it) and the machine is still on the same boot, run
    /// `shutdown` and keep the record (busy) until the next boot. A `shutdown` failure goes to
    /// `tx` once; it is not resent.
    pub async fn acknowledge(
        &self,
        id: &str,
        reboot_deferred: bool,
        tx: &mpsc::Sender<AgentMessage>,
    ) {
        let Some(mut record) =
            load(&self.dir).filter(|r| r.id == id && r.outcome.is_some() && !r.reboot_acked)
        else {
            return;
        };
        if !reboot_deferred && self.same_boot(record.reboot_boot_time) {
            record.reboot_acked = true;
            record.reboot_acked_at = Some(unix(SystemTime::now()));
            // Saved first: a restart after this point must not reboot again.
            if save(&self.dir, &record).is_ok() {
                let Err(e) = self.host.reboot().await else {
                    return;
                };
                eprintln!("Update Install {id}: cannot reboot: {e:#}");
                forget(&self.dir, id);
                let failed = UpdateInstallRebootFailed {
                    id: id.into(),
                    error: format!("{e:#}"),
                };
                let _ = tx
                    .send(message(agent_message::Message::UpdateInstallRebootFailed(
                        failed,
                    )))
                    .await;
                return;
            }
        }
        forget(&self.dir, id);
    }

    /// Whether the machine is still on the boot that `saved` names. A reboot takes more than
    /// the 30 seconds of slack that a stepped clock can move the boot time by.
    fn same_boot(&self, saved: Option<u64>) -> bool {
        saved.is_some_and(|t| t.abs_diff(self.host.boot_time()) <= 30)
    }

    async fn begin(&self, req: UpdateInstallRequest) -> Begin {
        let now = SystemTime::now();
        match load(&self.dir) {
            // A reboot was issued and the machine has since booted, or it never came (cancelled
            // with `shutdown -c`): nothing is pending.
            Some(r)
                if r.reboot_acked
                    && (!self.same_boot(r.reboot_boot_time)
                        || r.reboot_acked_at
                            .is_some_and(|t| unix(now) - t > REBOOT_OVERDUE_SECS)) =>
            {
                forget(&self.dir, &r.id)
            }
            Some(_) => {
                return Begin::Busy(outcome(
                    &req.id,
                    UpdateInstallOutcomeKind::RejectedBusy,
                    now,
                ));
            }
            None => {}
        }
        let security = req.selection == UpdateSelection::Security as i32;
        let mut record = Record {
            unit: format!("valancermm-update-{}", req.id),
            id: req.id,
            security,
            manager: Manager::Apt,
            pending: Vec::new(),
            started_at: unix(now),
            exit_code: None,
            outcome: None,
            reboot_policy: req.reboot,
            reboot_boot_time: None,
            reboot_acked: false,
            reboot_acked_at: None,
            held: req.held,
            blocked: Vec::new(),
        };
        // The id becomes part of a unit and file name: only a Server-made UUID is accepted.
        let pending = if valid_id(&record.id) {
            self.host.pending(security).await
        } else {
            None
        };
        let Some((manager, pending)) = pending else {
            return self
                .record(
                    record,
                    UpdateInstallOutcomeKind::FailedToStart,
                    Vec::new(),
                    None,
                )
                .await;
        };
        (record.manager, record.pending) = (manager, pending);
        if let Some(reason) = self.host.busy(manager).await {
            eprintln!("Update Install {}: busy: {reason}", record.id);
            let _ = std::fs::write(log_path(&self.dir, &record.id), format!("{reason}\n"));
            return self
                .record(
                    record,
                    UpdateInstallOutcomeKind::RejectedBusy,
                    Vec::new(),
                    None,
                )
                .await;
        }
        // Drop what would drag in a held package, until the rest installs cleanly.
        let held: Vec<String> = record
            .pending
            .iter()
            .filter(|p| record.holds(p))
            .cloned()
            .collect();
        while !held.is_empty() {
            let set = record.install();
            let blocked = self.host.blocked(manager, &set, &held).await;
            let blocked: Vec<String> = set.into_iter().filter(|p| blocked.contains(p)).collect();
            if blocked.is_empty() {
                break;
            }
            record.blocked.extend(blocked);
        }
        if record.install().is_empty() {
            // Nothing to do; never run the package manager without packages (dnf would
            // upgrade everything).
            let check = self.host.check().await;
            let skipped = record.skipped();
            return self
                .record(
                    record,
                    UpdateInstallOutcomeKind::Finished,
                    skipped,
                    Some(check),
                )
                .await;
        }

        if let Err(e) = save(&self.dir, &record) {
            eprintln!("Update Install {}: cannot write its state: {e}", record.id);
            return self
                .record(
                    record,
                    UpdateInstallOutcomeKind::FailedToStart,
                    Vec::new(),
                    None,
                )
                .await;
        }
        if let Err(e) = self.host.start(&record, &self.dir).await {
            eprintln!("Update Install {}: cannot start: {e:#}", record.id);
            return self
                .record(
                    record,
                    UpdateInstallOutcomeKind::FailedToStart,
                    Vec::new(),
                    None,
                )
                .await;
        }
        Begin::Started
    }

    /// Records an outcome; resent until acknowledged.
    async fn record(
        &self,
        mut record: Record,
        kind: UpdateInstallOutcomeKind,
        results: Vec<UpdateResult>,
        updates: Option<UpdateStatus>,
    ) -> Begin {
        let mut o = outcome(&record.id, kind, SystemTime::now());
        let signal = if kind == UpdateInstallOutcomeKind::Finished {
            self.host.reboot_required(&record, &self.dir).await
        } else {
            RebootRequired::Unknown
        };
        o.reboot_required = signal as i32;
        let mut decision = decide(kind, record.reboot_policy, signal);
        if decision == RebootDecision::Rebooting {
            // Without a boot time a reboot could not be told from a pending one: don't.
            match self.host.boot_time() {
                0 => decision = RebootDecision::Unknown,
                boot => record.reboot_boot_time = Some(boot),
            }
        }
        o.reboot_decision = decision as i32;
        o.started_at = Some(prost_types::Timestamp {
            seconds: record.started_at,
            nanos: 0,
        });
        o.results = results;
        o.updates = updates;
        record.outcome = Some(hex::encode(o.encode_to_vec()));
        if let Err(e) = save(&self.dir, &record) {
            eprintln!(
                "Update Install {}: cannot record its outcome: {e}",
                record.id
            );
        }
        Begin::Recorded
    }

    /// Waits for the unit to end, then records the outcome. `seen_active`: this Agent saw the
    /// unit running, so a vanished unit ended normally; otherwise its end was missed and,
    /// without an exit code, it is Interrupted.
    async fn watch(&self, mut seen_active: bool) {
        loop {
            let Some(mut record) = load(&self.dir).filter(|r| r.outcome.is_none()) else {
                return;
            };
            match self.host.unit(&record.unit).await {
                Unit::Active => {
                    seen_active = true;
                    tokio::time::sleep(POLL).await;
                    continue;
                }
                Unit::Exited(code) => {
                    record.exit_code = code;
                    seen_active = true;
                    // Kept in case the Agent stops before the outcome is recorded.
                    if let Err(e) = save(&self.dir, &record) {
                        eprintln!(
                            "Update Install {}: cannot record its exit code: {e}",
                            record.id
                        );
                    }
                }
                Unit::Gone => {}
            }
            let ran = seen_active || record.exit_code.is_some();
            match self.host.finish(&record, &self.dir, ran).await {
                Some(results) => {
                    let check = self.host.check().await;
                    self.record(
                        record,
                        UpdateInstallOutcomeKind::Finished,
                        results,
                        Some(check),
                    )
                    .await;
                }
                None => {
                    self.record(
                        record,
                        UpdateInstallOutcomeKind::Interrupted,
                        Vec::new(),
                        None,
                    )
                    .await;
                }
            }
            self.ready.notify_one();
            return;
        }
    }
}

enum Begin {
    /// Another Update Install is unfinished: refused without touching its state.
    Busy(UpdateInstallOutcome),
    Recorded,
    Started,
}

/// Each selected package's result: installed if pending before and not after, failed (with the
/// exit code, when known) if still pending, not pending if it wasn't pending at request time.
pub fn results(
    selection: &[String],
    before: &[String],
    after: &[String],
    exit_code: Option<i32>,
) -> Vec<UpdateResult> {
    selection
        .iter()
        .map(|package| {
            let (status, exit_code) = if !before.contains(package) {
                (UpdateResultStatus::NotPending, None)
            } else if after.contains(package) {
                (UpdateResultStatus::Failed, exit_code)
            } else {
                (UpdateResultStatus::Installed, None)
            };
            UpdateResult {
                package: package.clone(),
                status: status as i32,
                exit_code,
            }
        })
        .collect()
}

/// The `systemd-run` arguments: a transient unit that execs the package manager directly (no
/// shell or script), collected when it ends, with output to `log`. Never `--pipe` or `--wait`:
/// the Agent must not be tied to the install.
pub fn systemd_run_args(
    unit: &str,
    manager: Manager,
    packages: &[String],
    log: &Path,
) -> Vec<String> {
    let mut args = vec![
        format!("--unit={unit}"),
        "--collect".into(),
        format!("--property=StandardOutput=file:{}", log.display()),
        "--setenv=DEBIAN_FRONTEND=noninteractive".into(),
    ];
    let (program, command): (&str, &[&str]) = match manager {
        Manager::Apt => (
            "apt-get",
            &["-y", "-o", "Dpkg::Options::=--force-confold", "install"],
        ),
        Manager::Dnf => ("dnf", &["-y", "upgrade"]),
        Manager::Windows => unreachable!("Windows installs run through a scheduled task"),
    };
    args.push(system_tool(program).to_string_lossy().into_owned());
    args.extend(command.iter().map(|s| s.to_string()));
    args.extend(packages.iter().cloned());
    args
}

/// Whether a dry run of installing `set` touches a package of `held`. An unreadable dry run
/// counts as touching: a held package must never be installed.
#[cfg(not(windows))]
async fn touches(manager: Manager, set: &[String], held: &[String]) -> bool {
    let (cmd, args): (&str, &[&str]) = match manager {
        Manager::Apt => ("apt-get", &["-s", "-q", "install"]),
        Manager::Dnf => ("dnf", &["-y", "--assumeno", "upgrade"]),
        Manager::Windows => return false,
    };
    let args: Vec<&str> = args
        .iter()
        .copied()
        .chain(set.iter().map(String::as_str))
        .collect();
    updates::output(cmd, &args)
        .await
        .is_none_or(|(_, out)| dry_run_touches(manager, &out, held))
}

/// Whether a dry run's output installs or upgrades any package of `held` (names): apt prints
/// `Inst <name> …`; dnf's transaction table starts a row with `<name> <arch> …`.
pub fn dry_run_touches(manager: Manager, out: &str, held: &[String]) -> bool {
    out.lines().any(|l| {
        let mut cols = l.split_whitespace();
        let name = match manager {
            Manager::Apt => (cols.next() == Some("Inst")).then(|| cols.next()).flatten(),
            _ => cols.next(),
        };
        name.is_some_and(|n| held.iter().any(|h| h == n))
    })
}

/// `systemctl show -p LoadState -p ActiveState -p ExecMainStatus` output. A collected unit
/// shows `LoadState=not-found` (with a meaningless `ExecMainStatus=0`).
pub fn parse_unit(out: &str) -> Unit {
    let field = |name: &str| {
        out.lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix('='))
            .unwrap_or_default()
    };
    if field("LoadState") == "not-found" {
        return Unit::Gone;
    }
    match field("ActiveState") {
        "active" | "activating" | "deactivating" | "reloading" => Unit::Active,
        _ => Unit::Exited(field("ExecMainStatus").parse().ok()),
    }
}

fn outcome(id: &str, kind: UpdateInstallOutcomeKind, finished: SystemTime) -> UpdateInstallOutcome {
    UpdateInstallOutcome {
        id: id.into(),
        kind: kind as i32,
        finished_at: Some(prost_types::Timestamp::from(finished)),
        ..Default::default()
    }
}

fn message(m: agent_message::Message) -> AgentMessage {
    AgentMessage { message: Some(m) }
}

/// What to do about rebooting after an outcome: only a Finished one can reboot.
fn decide(kind: UpdateInstallOutcomeKind, policy: i32, signal: RebootRequired) -> RebootDecision {
    if kind != UpdateInstallOutcomeKind::Finished {
        return RebootDecision::Unspecified;
    }
    match RebootPolicy::try_from(policy) {
        Ok(RebootPolicy::Always) => RebootDecision::Rebooting,
        Ok(RebootPolicy::IfRequired) => match signal {
            RebootRequired::Yes => RebootDecision::Rebooting,
            RebootRequired::No => RebootDecision::NotNeeded,
            _ => RebootDecision::Unknown,
        },
        _ => RebootDecision::Unspecified,
    }
}

/// Removes the Update Install's state and files.
fn forget(dir: &Path, id: &str) {
    let _ = std::fs::remove_file(dir.join(STATE));
    let _ = std::fs::remove_file(log_path(dir, id));
    let _ = std::fs::remove_file(result_path(dir, id));
    let _ = std::fs::remove_file(script_path(dir, id));
}

/// `shutdown -r +1` reboots within a minute or two; a reboot still missing after this long on
/// the same boot was cancelled, and the Agent stops refusing installs as busy.
const REBOOT_OVERDUE_SECS: i64 = 10 * 60;

fn unix(t: SystemTime) -> i64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn log_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("update-{id}.log"))
}

pub(crate) fn result_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("update-{id}.json"))
}

pub(crate) fn script_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("update-{id}.ps1"))
}

/// The id becomes part of a unit, task and file name: only a Server-made UUID is accepted.
pub(crate) fn valid_id(id: &str) -> bool {
    id.len() == 36 && id.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

pub fn load(dir: &Path) -> Option<Record> {
    let record: Record = serde_json::from_slice(&std::fs::read(dir.join(STATE)).ok()?).ok()?;
    // The state directory may be writable by others: the id names files and a task.
    valid_id(&record.id).then_some(record)
}

/// Atomic, so a crash never leaves the record half-written.
fn save(dir: &Path, record: &Record) -> std::io::Result<()> {
    let tmp = dir.join(format!("{STATE}.tmp"));
    std::fs::write(&tmp, serde_json::to_vec_pretty(record)?)?;
    std::fs::rename(tmp, dir.join(STATE))
}

#[cfg(windows)]
pub use crate::update_install_windows::System;

/// The real machine.
#[cfg(not(windows))]
pub struct System;

#[cfg(not(windows))]
impl Host for System {
    async fn pending(&self, security: bool) -> Option<(Manager, Vec<String>)> {
        if !cfg!(target_os = "linux") {
            return None; // Linux only: the install runs in a systemd unit.
        }
        if let Some((0, out)) = updates::output("apt-get", &["-s", "-q", "dist-upgrade"]).await {
            return Some((Manager::Apt, updates::apt_packages(&out, security)));
        }
        // check-update exits 100 when updates exist.
        let (code @ (0 | 100), out) = updates::output("dnf", &["-q", "check-update"]).await? else {
            return None;
        };
        let all = if code == 0 {
            Vec::new()
        } else {
            updates::dnf_packages(&out)
        };
        if !security {
            return Some((Manager::Dnf, all));
        }
        let (0, sec) = updates::output("dnf", &["-q", "updateinfo", "list", "--security"]).await?
        else {
            return None;
        };
        let sec = updates::dnf_advisory_packages(&sec);
        Some((
            Manager::Dnf,
            all.into_iter().filter(|p| sec.contains(p)).collect(),
        ))
    }

    async fn busy(&self, manager: Manager) -> Option<String> {
        let paths: &[&str] = match manager {
            Manager::Apt => &["/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock"],
            Manager::Dnf => &["/var/lib/rpm/.rpm.lock"],
            Manager::Windows => &[],
        };
        paths
            .iter()
            .any(|p| lock_held(Path::new(p)))
            .then(|| "the package manager's lock is held".into())
    }

    async fn blocked(&self, manager: Manager, set: &[String], held: &[String]) -> Vec<String> {
        if !touches(manager, set, held).await {
            return Vec::new();
        }
        // The set as a whole touches a held package: find which packages do it alone. If none
        // does, they only do it together, so none can be installed.
        let mut culprits = Vec::new();
        for p in set {
            if touches(manager, std::slice::from_ref(p), held).await {
                culprits.push(p.clone());
            }
        }
        if culprits.is_empty() {
            set.to_vec()
        } else {
            culprits
        }
    }

    async fn start(&self, record: &Record, dir: &Path) -> anyhow::Result<()> {
        let args = systemd_run_args(
            &record.unit,
            record.manager,
            &record.install(),
            &log_path(dir, &record.id),
        );
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        match updates::output("systemd-run", &args).await {
            Some((0, _)) => Ok(()),
            Some((code, _)) => anyhow::bail!("exit code {code}"),
            None => anyhow::bail!("could not run systemd-run"),
        }
    }

    async fn unit(&self, unit: &str) -> Unit {
        let unit = format!("{unit}.service");
        let args = [
            "show",
            &unit,
            "-p",
            "LoadState",
            "-p",
            "ActiveState",
            "-p",
            "ExecMainStatus",
        ];
        match updates::output("systemctl", &args).await {
            Some((0, out)) => parse_unit(&out),
            // Not known to be gone (e.g. systemd itself is being upgraded): ask again later.
            _ => Unit::Active,
        }
    }

    async fn check(&self) -> UpdateStatus {
        updates::check().await.0
    }

    fn boot_time(&self) -> u64 {
        sysinfo::System::boot_time().unwrap_or(0)
    }

    async fn reboot(&self) -> anyhow::Result<()> {
        let out = tokio::process::Command::new(system_tool("shutdown"))
            .args(["-r", "+1"])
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

    async fn reboot_required(&self, record: &Record, dir: &Path) -> RebootRequired {
        match record.manager {
            Manager::Apt => {
                let mut installed = false;
                for package in ["update-notifier-common", "reboot-notifier"] {
                    let status =
                        updates::output("dpkg-query", &["-W", "-f=${Status}", package]).await;
                    installed |= matches!(status, Some((0, s)) if s.ends_with("ok installed"));
                }
                apt_reboot_required(Path::new("/var/run/reboot-required").exists(), installed)
            }
            Manager::Dnf => {
                let mut code = updates::output("dnf", &["needs-restarting", "-r"]).await;
                if code.is_none() {
                    code = updates::output("dnf5", &["needs-restarting"]).await;
                }
                dnf_reboot_required(code.map(|(c, _)| c))
            }
            Manager::Windows => crate::update_install_windows::read_reboot(record, dir),
        }
    }
}

#[cfg(not(windows))]
/// The flag file means yes; without it, only a notifier package makes the absence mean no.
fn apt_reboot_required(flag_file: bool, notifier_installed: bool) -> RebootRequired {
    match (flag_file, notifier_installed) {
        (true, _) => RebootRequired::Yes,
        (false, true) => RebootRequired::No,
        (false, false) => RebootRequired::Unknown,
    }
}

#[cfg(not(windows))]
/// `needs-restarting -r` exits 1 when a reboot is needed; None: the command could not run.
fn dnf_reboot_required(exit: Option<i32>) -> RebootRequired {
    match exit {
        Some(1) => RebootRequired::Yes,
        Some(0) => RebootRequired::No,
        _ => RebootRequired::Unknown,
    }
}

/// Whether another process holds a write lock on the file. dpkg, apt and rpm use fcntl record
/// locks, which `flock` does not see, so this asks with `F_GETLK` without taking the lock.
#[cfg(target_os = "linux")]
fn lock_held(path: &Path) -> bool {
    use std::os::fd::AsRawFd;
    let Ok(file) = std::fs::File::open(path) else {
        return false; // No lock file: nothing holds it.
    };
    // SAFETY: a zeroed flock is a valid value, and F_GETLK only writes into it.
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = libc::F_WRLCK as _;
    lock.l_whence = libc::SEEK_SET as _;
    let r = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut lock) };
    r == 0 && i32::from(lock.l_type) != libc::F_UNLCK
}

#[cfg(all(unix, not(target_os = "linux")))]
fn lock_held(_: &Path) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    const ID: &str = "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";

    /// Pending lists are returned in order (before, after, ...); units likewise.
    #[derive(Default)]
    struct Fake {
        pending: Mutex<VecDeque<Vec<String>>>,
        units: Mutex<VecDeque<Unit>>,
        locked: bool,
        reboot: bool,
        reason: Option<String>,
        runs: Mutex<Vec<Vec<String>>>,
        boot: std::sync::atomic::AtomicU64,
        shutdowns: std::sync::atomic::AtomicU32,
        shutdown_error: Option<String>,
        /// (dependant, held package it would pull in), as a dry run would show.
        needs: Vec<(String, String)>,
        installs: Mutex<Vec<Vec<String>>>,
    }

    impl Fake {
        fn new(pending: &[&[&str]], units: &[Unit]) -> Self {
            Self {
                pending: Mutex::new(pending.iter().map(|p| names(p)).collect()),
                units: Mutex::new(units.iter().copied().collect()),
                ..Default::default()
            }
        }
    }

    impl Host for Fake {
        async fn pending(&self, _security: bool) -> Option<(Manager, Vec<String>)> {
            let next = self.pending.lock().unwrap().pop_front()?;
            Some((Manager::Apt, next))
        }
        async fn busy(&self, _: Manager) -> Option<String> {
            self.reason
                .clone()
                .or_else(|| self.locked.then(|| "locked".into()))
        }
        async fn blocked(&self, _: Manager, set: &[String], held: &[String]) -> Vec<String> {
            let hit = |p: &String| self.needs.iter().any(|(a, h)| a == p && held.contains(h));
            set.iter().filter(|p| hit(p)).cloned().collect()
        }
        async fn start(&self, record: &Record, _: &Path) -> anyhow::Result<()> {
            self.runs.lock().unwrap().push(vec![record.unit.clone()]);
            self.installs.lock().unwrap().push(record.install());
            Ok(())
        }
        async fn unit(&self, _: &str) -> Unit {
            self.units.lock().unwrap().pop_front().unwrap_or(Unit::Gone)
        }
        async fn check(&self) -> UpdateStatus {
            UpdateStatus {
                regular: Some(0),
                security: Some(0),
            }
        }
        fn boot_time(&self) -> u64 {
            self.boot.load(std::sync::atomic::Ordering::SeqCst)
        }
        async fn reboot(&self) -> anyhow::Result<()> {
            self.shutdowns
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match &self.shutdown_error {
                Some(e) => anyhow::bail!("{e}"),
                None => Ok(()),
            }
        }
        async fn reboot_required(&self, _: &Record, _: &Path) -> RebootRequired {
            if self.reboot {
                RebootRequired::Yes
            } else {
                RebootRequired::No
            }
        }
    }

    fn names(n: &[&str]) -> Vec<String> {
        n.iter().map(|s| s.to_string()).collect()
    }

    fn request() -> UpdateInstallRequest {
        UpdateInstallRequest {
            id: ID.into(),
            selection: UpdateSelection::All as i32,
            ..Default::default()
        }
    }

    /// A channel for `acknowledge` to report on; the receiver is dropped.
    fn ack_tx() -> mpsc::Sender<AgentMessage> {
        mpsc::channel(8).0
    }

    fn with_policy(policy: RebootPolicy) -> UpdateInstallRequest {
        UpdateInstallRequest {
            reboot: policy as i32,
            ..request()
        }
    }

    fn shutdowns(i: &Installer<Fake>) -> u32 {
        i.host.shutdowns.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// A finished install whose policy decided to reboot, on boot 1000.
    async fn rebooting(dir: &Path, host: Fake) -> Arc<Installer<Fake>> {
        host.boot.store(1000, std::sync::atomic::Ordering::SeqCst);
        let installer = Installer::new(dir, host);
        installer.begin(with_policy(RebootPolicy::Always)).await;
        assert_eq!(
            installer.unsent().unwrap().reboot_decision,
            RebootDecision::Rebooting as i32
        );
        installer
    }

    fn kind(o: &UpdateInstallOutcome) -> UpdateInstallOutcomeKind {
        UpdateInstallOutcomeKind::try_from(o.kind).unwrap()
    }

    #[test]
    fn results_are_installed_failed_or_not_pending() {
        let r = results(
            &names(&["a", "b", "c"]),
            &names(&["a", "b"]),
            &names(&["b"]),
            Some(100),
        );
        let got: Vec<(&str, i32, Option<i32>)> = r
            .iter()
            .map(|r| (r.package.as_str(), r.status, r.exit_code))
            .collect();
        assert_eq!(
            got,
            [
                ("a", UpdateResultStatus::Installed as i32, None),
                ("b", UpdateResultStatus::Failed as i32, Some(100)),
                ("c", UpdateResultStatus::NotPending as i32, None),
            ]
        );
        let unknown = results(&names(&["b"]), &names(&["b"]), &names(&["b"]), None);
        assert_eq!(
            unknown[0].exit_code, None,
            "an unobserved exit code stays absent"
        );
    }

    #[test]
    fn systemd_run_execs_the_package_manager_in_a_collected_unit() {
        for (manager, program) in [(Manager::Apt, "apt-get"), (Manager::Dnf, "dnf")] {
            let args = systemd_run_args(
                "valancermm-update-x",
                manager,
                &names(&["openssl"]),
                Path::new("/var/lib/valancermm-agent/update-x.log"),
            );
            assert!(args.contains(&"--unit=valancermm-update-x".to_string()));
            assert!(args.contains(&"--collect".to_string()));
            let first_command = args.iter().find(|a| !a.starts_with("--")).unwrap();
            assert_eq!(first_command, &system_tool(program).to_string_lossy());
            assert!(Path::new(first_command).is_absolute(), "{first_command}");
            assert_eq!(args.last().unwrap(), "openssl");
            for banned in ["--pipe", "--wait", "-P"] {
                assert!(!args.iter().any(|a| a == banned), "{banned} in {args:?}");
            }
            assert!(
                !args.iter().any(|a| a.ends_with("sh") || a.ends_with(".sh")),
                "no shell or script: {args:?}"
            );
        }
    }

    #[test]
    fn unit_state_comes_from_systemctl_show() {
        let gone = "LoadState=not-found\nActiveState=inactive\nExecMainStatus=0\n";
        assert_eq!(parse_unit(gone), Unit::Gone);
        let running = "LoadState=loaded\nActiveState=active\nExecMainStatus=0\n";
        assert_eq!(parse_unit(running), Unit::Active);
        let failed = "LoadState=loaded\nActiveState=failed\nExecMainStatus=100\n";
        assert_eq!(parse_unit(failed), Unit::Exited(Some(100)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sees_a_package_manager_lock() {
        use std::os::fd::AsRawFd;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock-frontend");
        assert!(!lock_held(&path), "no lock file");
        let file = std::fs::File::create(&path).unwrap();
        assert!(!lock_held(&path));
        // An open-file-description lock conflicts with record locks even in this process.
        let mut lock: libc::flock = unsafe { std::mem::zeroed() };
        lock.l_type = libc::F_WRLCK as _;
        lock.l_whence = libc::SEEK_SET as _;
        assert_eq!(
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_SETLK, &mut lock) },
            0
        );
        assert!(lock_held(&path));
    }

    #[tokio::test]
    async fn install_runs_and_its_outcome_is_resent_until_acknowledged() {
        let dir = tempfile::tempdir().unwrap();
        let host = Fake::new(
            &[&["openssl", "curl"], &["curl"]],
            &[Unit::Exited(Some(100))],
        );
        let installer = Installer::new(dir.path(), host);
        let (tx, mut rx) = mpsc::channel(4);
        installer.clone().request(request(), tx).await;
        let started = rx.recv().await.unwrap();
        assert!(matches!(
            started.message,
            Some(agent_message::Message::UpdateInstallStarted(ref s)) if s.id == ID
        ));
        assert_eq!(installer.host.runs.lock().unwrap().len(), 1);

        let outcome = installer.unsent().unwrap();
        assert_eq!(kind(&outcome), UpdateInstallOutcomeKind::Finished);
        let got: Vec<(&str, i32, Option<i32>)> = outcome
            .results
            .iter()
            .map(|r| (r.package.as_str(), r.status, r.exit_code))
            .collect();
        assert_eq!(
            got,
            [
                ("openssl", UpdateResultStatus::Installed as i32, None),
                ("curl", UpdateResultStatus::Failed as i32, Some(100)),
            ]
        );
        assert!(outcome.updates.is_some());

        // Every Session pass resends it until the Server's acknowledgement for this id.
        assert_eq!(installer.unsent(), Some(outcome.clone()));
        installer.acknowledge("another-id", false, &ack_tx()).await;
        assert_eq!(installer.unsent(), Some(outcome));
        installer.acknowledge(ID, false, &ack_tx()).await;
        assert_eq!(installer.unsent(), None);
        assert!(!dir.path().join(STATE).exists());
    }

    #[tokio::test]
    async fn a_second_request_or_a_held_lock_is_busy() {
        let dir = tempfile::tempdir().unwrap();
        let host = Fake::new(&[&["openssl"]], &[Unit::Active]);
        let installer = Installer::new(dir.path(), host);
        installer.begin(request()).await;
        let before = load(dir.path()).unwrap();

        let (tx, mut rx) = mpsc::channel(4);
        let mut second = request();
        second.id = "0193a1b2-c3d4-7e5f-8a9b-000000000002".into();
        installer.clone().request(second, tx).await;
        let reply = rx.recv().await.unwrap();
        let Some(agent_message::Message::UpdateInstallOutcome(o)) = reply.message else {
            panic!("expected an outcome, got {reply:?}");
        };
        assert_eq!(kind(&o), UpdateInstallOutcomeKind::RejectedBusy);
        assert_eq!(
            load(dir.path()).unwrap(),
            before,
            "the running one is untouched"
        );

        let dir = tempfile::tempdir().unwrap();
        let host = Fake {
            locked: true,
            ..Fake::new(&[&["openssl"]], &[])
        };
        let installer = Installer::new(dir.path(), host);
        installer.begin(request()).await;
        assert_eq!(
            kind(&installer.unsent().unwrap()),
            UpdateInstallOutcomeKind::RejectedBusy
        );
        assert!(installer.host.runs.lock().unwrap().is_empty());
    }

    #[cfg(not(windows))]
    #[test]
    fn apt_signal_comes_from_the_flag_file_and_the_notifier_package() {
        assert_eq!(apt_reboot_required(true, false), RebootRequired::Yes);
        assert_eq!(apt_reboot_required(false, true), RebootRequired::No);
        assert_eq!(apt_reboot_required(false, false), RebootRequired::Unknown);
    }

    #[cfg(not(windows))]
    #[test]
    fn dnf_signal_comes_from_the_exit_code() {
        assert_eq!(dnf_reboot_required(Some(1)), RebootRequired::Yes);
        assert_eq!(dnf_reboot_required(Some(0)), RebootRequired::No);
        assert_eq!(dnf_reboot_required(None), RebootRequired::Unknown);
        assert_eq!(dnf_reboot_required(Some(2)), RebootRequired::Unknown);
    }

    #[tokio::test]
    async fn outcomes_carry_the_signal_only_when_finished() {
        let signal = |o: &UpdateInstallOutcome| RebootRequired::try_from(o.reboot_required);
        let dir = tempfile::tempdir().unwrap();
        let host = Fake {
            reboot: true,
            ..Fake::new(&[&[]], &[])
        };
        let installer = Installer::new(dir.path(), host);
        installer.begin(request()).await;
        let o = installer.unsent().unwrap();
        assert_eq!(kind(&o), UpdateInstallOutcomeKind::Finished);
        assert_eq!(signal(&o), Ok(RebootRequired::Yes));

        let dir = tempfile::tempdir().unwrap();
        let host = Fake {
            locked: true,
            reboot: true,
            ..Fake::new(&[&["openssl"]], &[])
        };
        let installer = Installer::new(dir.path(), host);
        installer.begin(request()).await;
        let o = installer.unsent().unwrap();
        assert_eq!(kind(&o), UpdateInstallOutcomeKind::RejectedBusy);
        assert_eq!(signal(&o), Ok(RebootRequired::Unknown));

        let dir = tempfile::tempdir().unwrap();
        let installer = Installer::new(dir.path(), Fake::new(&[], &[]));
        installer.begin(request()).await;
        let o = installer.unsent().unwrap();
        assert_eq!(kind(&o), UpdateInstallOutcomeKind::FailedToStart);
        assert_eq!(signal(&o), Ok(RebootRequired::Unknown));
    }

    #[tokio::test]
    async fn nothing_pending_finishes_without_running_anything() {
        let dir = tempfile::tempdir().unwrap();
        let installer = Installer::new(dir.path(), Fake::new(&[&[]], &[]));
        installer.begin(request()).await;
        let outcome = installer.unsent().unwrap();
        assert_eq!(kind(&outcome), UpdateInstallOutcomeKind::Finished);
        assert!(outcome.results.is_empty());
        assert!(installer.host.runs.lock().unwrap().is_empty());
    }

    fn held_request(held: &[&str]) -> UpdateInstallRequest {
        UpdateInstallRequest {
            held: names(held),
            ..request()
        }
    }

    fn statuses(outcome: &UpdateInstallOutcome) -> Vec<(&str, i32)> {
        outcome
            .results
            .iter()
            .map(|r| (r.package.as_str(), r.status))
            .collect()
    }

    #[tokio::test]
    async fn a_held_package_is_not_installed_and_ends_held() {
        let dir = tempfile::tempdir().unwrap();
        let host = Fake::new(
            &[&["openssl", "curl", "vim"], &[]],
            &[Unit::Exited(Some(0))],
        );
        let installer = Installer::new(dir.path(), host);
        let (tx, _rx) = mpsc::channel(4);
        installer.clone().request(held_request(&["curl"]), tx).await;
        assert_eq!(
            *installer.host.installs.lock().unwrap(),
            [names(&["openssl", "vim"])]
        );
        let outcome = installer.unsent().unwrap();
        assert_eq!(
            statuses(&outcome),
            [
                ("openssl", UpdateResultStatus::Installed as i32),
                ("vim", UpdateResultStatus::Installed as i32),
                ("curl", UpdateResultStatus::Held as i32),
            ]
        );
    }

    #[tokio::test]
    async fn a_dependant_of_a_held_package_is_blocked_by_hold() {
        let dir = tempfile::tempdir().unwrap();
        let mut host = Fake::new(&[&["a", "h", "b"], &["a", "h"]], &[Unit::Exited(Some(0))]);
        host.needs = vec![("a".into(), "h".into())];
        let installer = Installer::new(dir.path(), host);
        let (tx, _rx) = mpsc::channel(4);
        installer.clone().request(held_request(&["h"]), tx).await;
        assert_eq!(*installer.host.installs.lock().unwrap(), [names(&["b"])]);
        let outcome = installer.unsent().unwrap();
        assert_eq!(
            statuses(&outcome),
            [
                ("b", UpdateResultStatus::Installed as i32),
                ("a", UpdateResultStatus::BlockedByHold as i32),
                ("h", UpdateResultStatus::Held as i32),
            ]
        );
    }

    #[tokio::test]
    async fn everything_held_runs_no_package_manager() {
        let dir = tempfile::tempdir().unwrap();
        let mut host = Fake::new(&[&["a", "h"]], &[]);
        host.needs = vec![("a".into(), "h".into())];
        let installer = Installer::new(dir.path(), host);
        installer.begin(held_request(&["h"])).await;
        let outcome = installer.unsent().unwrap();
        assert_eq!(kind(&outcome), UpdateInstallOutcomeKind::Finished);
        assert_eq!(
            statuses(&outcome),
            [
                ("a", UpdateResultStatus::BlockedByHold as i32),
                ("h", UpdateResultStatus::Held as i32),
            ]
        );
        assert!(installer.host.runs.lock().unwrap().is_empty());
    }

    #[test]
    fn dry_runs_show_held_packages_being_touched() {
        let apt = "Inst a [1] (2 stable)\nConf a (2 stable)\nInst h [1] (2 stable)\n";
        assert!(dry_run_touches(Manager::Apt, apt, &names(&["h"])));
        assert!(!dry_run_touches(Manager::Apt, apt, &names(&["Conf", "x"])));
        let dnf = "Upgrading:\n h   x86_64  2.0  updates  1 k\n a   noarch  2.0  updates  1 k\n";
        assert!(dry_run_touches(Manager::Dnf, dnf, &names(&["h"])));
        assert!(!dry_run_touches(Manager::Dnf, dnf, &names(&["z"])));
    }

    #[test]
    fn a_dnf_key_holds_its_package_without_the_arch() {
        let mut record = Record {
            id: ID.into(),
            unit: String::new(),
            security: false,
            manager: Manager::Dnf,
            pending: names(&["openssl", "curl"]),
            started_at: 0,
            exit_code: None,
            outcome: None,
            reboot_policy: 0,
            reboot_boot_time: None,
            reboot_acked: false,
            reboot_acked_at: None,
            held: names(&["openssl.x86_64"]),
            blocked: Vec::new(),
        };
        assert_eq!(record.install(), names(&["curl"]));
        record.manager = Manager::Apt;
        assert_eq!(record.install(), names(&["openssl", "curl"]));
    }

    #[tokio::test]
    async fn reattach_after_a_restart() {
        let record = Record {
            id: ID.into(),
            unit: format!("valancermm-update-{ID}"),
            security: false,
            manager: Manager::Apt,
            pending: names(&["openssl"]),
            started_at: 0,
            exit_code: None,
            outcome: None,
            reboot_policy: 0,
            reboot_boot_time: None,
            reboot_acked: false,
            reboot_acked_at: None,
            held: Vec::new(),
            blocked: Vec::new(),
        };

        // The unit ended while the Agent was down and nothing was recorded: Interrupted.
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), &record).unwrap();
        let installer = Installer::new(dir.path(), Fake::new(&[&[]], &[Unit::Gone]));
        installer.clone().reattach().await;
        assert_eq!(
            kind(&installer.unsent().unwrap()),
            UpdateInstallOutcomeKind::Interrupted
        );

        // Still running: wait for it, then the fresh check decides.
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), &record).unwrap();
        let installer = Installer::new(dir.path(), Fake::new(&[&[]], &[Unit::Exited(Some(0))]));
        installer.clone().reattach().await;
        let outcome = installer.unsent().unwrap();
        assert_eq!(kind(&outcome), UpdateInstallOutcomeKind::Finished);
        assert_eq!(
            outcome.results[0].status,
            UpdateResultStatus::Installed as i32
        );

        // An outcome already recorded is left alone, to be resent.
        installer.clone().reattach().await;
        assert_eq!(installer.unsent(), Some(outcome));
    }

    /// A Windows-like host: the results come from the result file.
    struct WinFake(Fake);

    impl Host for WinFake {
        async fn pending(&self, s: bool) -> Option<(Manager, Vec<String>)> {
            let (_, p) = self.0.pending(s).await?;
            Some((Manager::Windows, p))
        }
        async fn busy(&self, m: Manager) -> Option<String> {
            self.0.busy(m).await
        }
        async fn start(&self, record: &Record, dir: &Path) -> anyhow::Result<()> {
            self.0.start(record, dir).await
        }
        async fn unit(&self, unit: &str) -> Unit {
            self.0.unit(unit).await
        }
        async fn finish(&self, r: &Record, dir: &Path, _: bool) -> Option<Vec<UpdateResult>> {
            crate::update_install_windows::read_results(r, dir)
        }
        async fn check(&self) -> UpdateStatus {
            self.0.check().await
        }
        async fn reboot_required(&self, r: &Record, dir: &Path) -> RebootRequired {
            crate::update_install_windows::read_reboot(r, dir)
        }
        fn boot_time(&self) -> u64 {
            self.0.boot_time()
        }
        async fn reboot(&self) -> anyhow::Result<()> {
            self.0.reboot().await
        }
    }

    #[tokio::test]
    async fn windows_reboots_by_policy_and_the_result_file() {
        use std::sync::atomic::Ordering::SeqCst;
        for (policy, file_says, want, shuts_down) in [
            (
                RebootPolicy::IfRequired,
                "true",
                RebootDecision::Rebooting,
                1,
            ),
            (
                RebootPolicy::IfRequired,
                "false",
                RebootDecision::NotNeeded,
                0,
            ),
            (RebootPolicy::IfRequired, "null", RebootDecision::Unknown, 0),
            (RebootPolicy::Always, "false", RebootDecision::Rebooting, 1),
            (RebootPolicy::Never, "true", RebootDecision::Unspecified, 0),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let fake = Fake::new(&[&["u1"]], &[Unit::Gone]);
            fake.boot.store(1000, SeqCst);
            let installer = Installer::new(dir.path(), WinFake(fake));
            assert!(matches!(
                installer.begin(with_policy(policy)).await,
                Begin::Started
            ));
            let json = format!(
                r#"{{"Updates":[{{"UpdateID":"u1","ResultCode":2,"HResult":0}}],"RebootRequired":{file_says}}}"#
            );
            std::fs::write(result_path(dir.path(), ID), json).unwrap();
            installer.watch(true).await;
            let o = installer.unsent().unwrap();
            assert_eq!(kind(&o), UpdateInstallOutcomeKind::Finished);
            assert_eq!(o.reboot_decision, want as i32, "{policy:?} {file_says}");
            installer.acknowledge(ID, false, &ack_tx()).await;
            assert_eq!(
                installer.host.0.shutdowns.load(SeqCst),
                shuts_down,
                "{policy:?} {file_says}"
            );
        }
    }

    #[tokio::test]
    async fn busy_reasons_reject_without_starting() {
        let dir = tempfile::tempdir().unwrap();
        let busy = crate::update_install_windows::busy_reason("False True").unwrap();
        let host = Fake {
            reason: Some(busy),
            ..Fake::new(&[&["u1"]], &[])
        };
        let installer = Installer::new(dir.path(), host);
        installer.begin(request()).await;
        assert_eq!(
            kind(&installer.unsent().unwrap()),
            UpdateInstallOutcomeKind::RejectedBusy
        );
        assert!(installer.host.runs.lock().unwrap().is_empty());
        let log = std::fs::read_to_string(log_path(dir.path(), ID)).unwrap();
        assert!(log.contains("reboot"), "{log}");
    }

    #[tokio::test]
    async fn windows_reattach_reads_the_result_file() {
        let record = Record {
            id: ID.into(),
            unit: format!("valancermm-update-{ID}"),
            security: false,
            manager: Manager::Windows,
            pending: names(&["u1", "u2"]),
            started_at: 0,
            exit_code: None,
            outcome: None,
            reboot_policy: 0,
            reboot_boot_time: None,
            reboot_acked: false,
            reboot_acked_at: None,
            held: Vec::new(),
            blocked: Vec::new(),
        };
        let json = br#"[{"UpdateID":"u1","ResultCode":2,"HResult":0},{"UpdateID":"u2","ResultCode":4,"HResult":1}]"#;

        // The task is gone, its result file is there: the outcome is resent until acknowledged.
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), &record).unwrap();
        std::fs::write(result_path(dir.path(), ID), json).unwrap();
        std::fs::write(log_path(dir.path(), ID), "log").unwrap();
        let installer = Installer::new(dir.path(), WinFake(Fake::new(&[], &[Unit::Gone])));
        installer.clone().reattach().await;
        let outcome = installer.unsent().unwrap();
        assert_eq!(kind(&outcome), UpdateInstallOutcomeKind::Finished);
        let got: Vec<_> = outcome
            .results
            .iter()
            .map(|r| (r.status, r.exit_code))
            .collect();
        assert_eq!(
            got,
            [
                (UpdateResultStatus::Installed as i32, None),
                (UpdateResultStatus::Failed as i32, Some(4))
            ]
        );
        installer.clone().reattach().await;
        assert_eq!(installer.unsent(), Some(outcome));
        installer.acknowledge(ID, false, &ack_tx()).await;
        assert_eq!(installer.unsent(), None);
        assert!(!dir.path().join(STATE).exists());
        assert!(!log_path(dir.path(), ID).exists());
        assert!(!result_path(dir.path(), ID).exists());

        // The task is gone and left no result file: Interrupted.
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), &record).unwrap();
        let installer = Installer::new(dir.path(), WinFake(Fake::new(&[], &[Unit::Gone])));
        installer.clone().reattach().await;
        assert_eq!(
            kind(&installer.unsent().unwrap()),
            UpdateInstallOutcomeKind::Interrupted
        );
    }

    #[test]
    fn decision_by_policy_and_signal() {
        use RebootDecision::*;
        use RebootRequired as S;
        let fin = UpdateInstallOutcomeKind::Finished;
        let d = |p: RebootPolicy, s| decide(fin, p as i32, s);
        for (policy, expected) in [
            (RebootPolicy::Never, [Unspecified; 3]),
            (RebootPolicy::IfRequired, [Rebooting, NotNeeded, Unknown]),
            (RebootPolicy::Always, [Rebooting; 3]),
        ] {
            for (signal, want) in [S::Yes, S::No, S::Unknown].into_iter().zip(expected) {
                assert_eq!(d(policy, signal), want, "{policy:?} {signal:?}");
            }
        }
    }

    #[tokio::test]
    async fn unfinished_outcomes_carry_no_decision_and_never_shut_down() {
        use UpdateInstallOutcomeKind as K;
        // Failed to start: nothing to pend.
        let dir = tempfile::tempdir().unwrap();
        let installer = Installer::new(dir.path(), Fake::new(&[], &[]));
        installer.begin(with_policy(RebootPolicy::Always)).await;
        let o = installer.unsent().unwrap();
        assert_eq!(kind(&o), K::FailedToStart);
        assert_eq!(o.reboot_decision, 0);
        installer.acknowledge(ID, false, &ack_tx()).await;
        // Rejected busy (the lock is held).
        let dir = tempfile::tempdir().unwrap();
        let host = Fake {
            locked: true,
            ..Fake::new(&[&["a"]], &[])
        };
        let installer = Installer::new(dir.path(), host);
        installer.begin(with_policy(RebootPolicy::Always)).await;
        let o = installer.unsent().unwrap();
        assert_eq!(kind(&o), K::RejectedBusy);
        assert_eq!(o.reboot_decision, 0);
        installer.acknowledge(ID, false, &ack_tx()).await;
        assert_eq!(shutdowns(&installer), 0);
        // Interrupted: the unit is gone and was never seen.
        let dir = tempfile::tempdir().unwrap();
        let installer = Installer::new(dir.path(), Fake::new(&[&[]], &[Unit::Gone]));
        let record = Record {
            id: ID.into(),
            unit: format!("valancermm-update-{ID}"),
            security: false,
            manager: Manager::Apt,
            pending: names(&["openssl"]),
            started_at: 0,
            exit_code: None,
            outcome: None,
            reboot_policy: RebootPolicy::Always as i32,
            reboot_boot_time: None,
            reboot_acked: false,
            reboot_acked_at: None,
            held: Vec::new(),
            blocked: Vec::new(),
        };
        save(dir.path(), &record).unwrap();
        installer.clone().reattach().await;
        let o = installer.unsent().unwrap();
        assert_eq!(kind(&o), K::Interrupted);
        assert_eq!(o.reboot_decision, 0);
        installer.acknowledge(ID, false, &ack_tx()).await;
        assert_eq!(shutdowns(&installer), 0);
    }

    #[tokio::test]
    async fn shutdown_runs_once_after_the_ack_and_only_on_the_same_boot() {
        let dir = tempfile::tempdir().unwrap();
        let installer = rebooting(dir.path(), Fake::new(&[&[]], &[])).await;
        assert_eq!(shutdowns(&installer), 0, "not before the Ack");
        installer.acknowledge("another-id", false, &ack_tx()).await;
        assert_eq!(shutdowns(&installer), 0);
        installer.acknowledge(ID, false, &ack_tx()).await;
        installer.acknowledge(ID, false, &ack_tx()).await;
        assert_eq!(shutdowns(&installer), 1);
        assert_eq!(installer.unsent(), None);

        // The Agent restarts after the shutdown was issued: no second reboot.
        let host = Fake::new(&[], &[]);
        host.boot.store(1000, std::sync::atomic::Ordering::SeqCst);
        let restarted = Installer::new(dir.path(), host);
        restarted.clone().reattach().await;
        restarted.acknowledge(ID, false, &ack_tx()).await;
        assert_eq!(shutdowns(&restarted), 0);

        // A new request is busy while the reboot is pending ...
        let busy = restarted.begin(request()).await;
        assert!(
            matches!(busy, Begin::Busy(o) if kind(&o) == UpdateInstallOutcomeKind::RejectedBusy)
        );
        // ... and starts once the machine has booted again.
        restarted
            .host
            .boot
            .store(2000, std::sync::atomic::Ordering::SeqCst);
        assert!(!matches!(restarted.begin(request()).await, Begin::Busy(_)));
    }

    #[tokio::test]
    async fn a_cancelled_reboot_stops_being_busy_once_overdue() {
        let dir = tempfile::tempdir().unwrap();
        let installer = rebooting(dir.path(), Fake::new(&[&[]], &[])).await;
        installer.acknowledge(ID, false, &ack_tx()).await;
        assert_eq!(shutdowns(&installer), 1);
        // Same boot, shortly after the shutdown was issued: still busy.
        assert!(matches!(installer.begin(request()).await, Begin::Busy(_)));
        // Same boot, past the overdue window (someone ran `shutdown -c`): not busy.
        let mut record = load(dir.path()).unwrap();
        record.reboot_acked_at = Some(record.reboot_acked_at.unwrap() - REBOOT_OVERDUE_SECS - 60);
        save(dir.path(), &record).unwrap();
        assert!(!matches!(installer.begin(request()).await, Begin::Busy(_)));
    }

    #[tokio::test]
    async fn no_shutdown_when_the_boot_time_changed_before_the_ack() {
        let dir = tempfile::tempdir().unwrap();
        let installer = rebooting(dir.path(), Fake::new(&[&[]], &[])).await;
        installer
            .host
            .boot
            .store(5000, std::sync::atomic::Ordering::SeqCst);
        installer.acknowledge(ID, false, &ack_tx()).await;
        assert_eq!(shutdowns(&installer), 0);
        assert_eq!(installer.unsent(), None);
        assert!(!dir.path().join(STATE).exists());
    }

    #[tokio::test]
    async fn a_deferred_reboot_forgets_without_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let installer = rebooting(dir.path(), Fake::new(&[&[]], &[])).await;
        installer.acknowledge(ID, true, &ack_tx()).await;
        assert_eq!(shutdowns(&installer), 0);
        assert_eq!(installer.unsent(), None);
        assert!(!dir.path().join(STATE).exists());
    }

    #[tokio::test]
    async fn a_failing_shutdown_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let host = Fake {
            shutdown_error: Some("no systemd".into()),
            ..Fake::new(&[&[]], &[])
        };
        let installer = rebooting(dir.path(), host).await;
        let (tx, mut rx) = mpsc::channel(8);
        installer.acknowledge(ID, false, &tx).await;
        let Some(agent_message::Message::UpdateInstallRebootFailed(f)) =
            rx.recv().await.unwrap().message
        else {
            panic!("expected UpdateInstallRebootFailed");
        };
        assert_eq!((f.id.as_str(), f.error.as_str()), (ID, "no systemd"));
        // Nothing stays pending.
        assert!(!dir.path().join(STATE).exists());
    }
}
