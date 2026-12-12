mod output;
mod session;

use std::io::Read;
use std::process::ExitCode;
use std::time::Duration;

use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use tonic::Status;
use valencermm_proto::common::v1::{
    Interpreter, RebootPolicy, RebootRequired, UpdateResultStatus, UpdateSelection,
};
use valencermm_proto::operator::v1::*;

use output::{
    alert_details, bytes, details, parse_duration, parse_until, render_alerts,
    render_notifications, render_software, render_software_matches, render_software_versions,
    render_updates, safe, time, watched_services_details, Table,
};
use session::{connect, server_url, Api, Saved};

#[derive(Parser)]
#[command(name = "valencermm", version, about = "ValenceRMM Operator CLI")]
struct Cli {
    /// Print JSON instead of tables.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Log in to a Server's Operator port and save the session.
    Login {
        /// The Operator port, e.g. https://rmm.example.com:8443
        server_url: String,
        #[arg(long)]
        username: Option<String>,
        /// Read the password from stdin instead of prompting.
        #[arg(long)]
        password_stdin: bool,
        /// Also trust this CA certificate (PEM), for Servers without a public certificate.
        #[arg(long)]
        ca_cert: Option<std::path::PathBuf>,
    },
    /// End the saved session.
    Logout,
    /// Environments.
    #[command(alias = "environments")]
    Env {
        #[command(subcommand)]
        command: EnvCmd,
    },
    /// Pairing Tokens for adding Endpoints to an Environment.
    PairingToken {
        #[command(subcommand)]
        command: TokenCmd,
    },
    /// Endpoints.
    Endpoint {
        #[command(subcommand)]
        command: EndpointCmd,
    },
    /// Recent Samples (Monitoring) of an Endpoint.
    Samples {
        /// Endpoint id or hostname.
        endpoint: String,
        #[arg(long, default_value = "1h")]
        since: String,
    },
    /// The live process list of an Endpoint.
    Ps {
        /// Endpoint id or hostname.
        endpoint: String,
    },
    /// Run a Command on an Endpoint and wait for its result (exits with the remote exit code), or
    /// with --environment on every Online Endpoint of an Environment without waiting.
    Run {
        /// Endpoint id or hostname.
        #[arg(required_unless_present = "environment")]
        endpoint: Option<String>,
        /// Run on the Online Endpoints of this Environment (name or id). Offline and Revoked
        /// Endpoints are skipped, never queued.
        #[arg(long, conflicts_with = "endpoint")]
        environment: Option<String>,
        /// With --environment, only these Endpoints (id or hostname); repeatable.
        #[arg(long = "endpoint", requires = "environment")]
        endpoints: Vec<String>,
        /// Defaults to powershell on Windows Endpoints, sh elsewhere; required with --environment
        /// unless --script is given.
        #[arg(long, value_enum, conflicts_with = "saved")]
        interpreter: Option<Shell>,
        /// The script to run.
        #[arg(
            short = 'c',
            conflicts_with_all = ["file", "saved"],
            required_unless_present_any = ["file", "saved"]
        )]
        script: Option<String>,
        /// Read the script from a file.
        #[arg(short = 'f', conflicts_with = "saved")]
        file: Option<std::path::PathBuf>,
        /// Run the saved Script of this name instead (see `script list`).
        #[arg(long = "script", value_name = "NAME")]
        saved: Option<String>,
        /// Seconds before the Agent kills it (default 300, max 3600); with --script, overrides
        /// the Script's own timeout.
        #[arg(long, default_value_t = 0)]
        timeout: u32,
    },
    /// Saved Scripts. Anyone signed in can read them, so they must not contain secrets; only
    /// Admins can add or remove them.
    Script {
        #[command(subcommand)]
        command: ScriptCmd,
    },
    /// Commands that were run.
    Command {
        #[command(subcommand)]
        command: CommandCmd,
    },
    /// Pending Updates and their installs (Linux: apt, dnf; Windows). Installs can reboot per policy.
    Updates {
        #[command(subcommand)]
        command: UpdatesCmd,
    },
    /// Operators.
    Operator {
        #[command(subcommand)]
        command: OperatorCmd,
    },
    /// Update Agents to a release the Server hosts.
    Agent {
        #[command(subcommand)]
        command: AgentCmd,
    },
    /// Alerts: list, resolve, snooze and add notes.
    Alert {
        #[command(subcommand)]
        command: AlertCmd,
    },
    /// Search installed software across Endpoints.
    Software {
        #[command(subcommand)]
        command: SoftwareCmd,
    },
    /// Notifications: list and mark as read.
    Notification {
        #[command(subcommand)]
        command: NotificationCmd,
    },
    /// The audit log of Operator actions.
    Audit {
        #[command(subcommand)]
        command: AuditCmd,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    /// The latest 50 audit entries, newest first.
    List {
        /// Only this Environment (name or id).
        #[arg(long)]
        env: Option<String>,
    },
}

#[derive(Subcommand)]
enum AlertCmd {
    /// Open Alerts, newest first.
    List {
        /// Only this Environment (name or id).
        #[arg(long)]
        environment: Option<String>,
        #[arg(long, value_enum)]
        kind: Option<AlertKindArg>,
        #[arg(long, value_enum)]
        severity: Option<AlertSeverityArg>,
        /// Also resolved Alerts.
        #[arg(long)]
        include_resolved: bool,
        /// Also snoozed Alerts.
        #[arg(long)]
        include_snoozed: bool,
    },
    /// Resolve an Alert.
    Resolve { id: String },
    /// Hide an open Alert from the unhandled count for 12 hours.
    Snooze { id: String },
    /// Add a note (one line, up to 200 characters) to an Alert.
    Note { id: String, text: String },
}

#[derive(Subcommand)]
enum SoftwareCmd {
    /// Find Endpoints with software whose name contains this (any case).
    Search {
        name: String,
        /// Only this exact version.
        #[arg(long)]
        version: Option<String>,
        /// Only this Environment (name or id).
        #[arg(long)]
        environment: Option<String>,
        /// Count Endpoints per version instead of listing them.
        #[arg(long, conflicts_with = "version")]
        by_version: bool,
    },
}

#[derive(Subcommand)]
enum NotificationCmd {
    /// Your Notifications, unread first.
    List {
        /// Only unread ones.
        #[arg(long)]
        unread: bool,
    },
    /// Mark one Notification, or all of them, as read.
    Read {
        #[arg(conflicts_with = "all", required_unless_present = "all")]
        id: Option<String>,
        #[arg(long)]
        all: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum AlertKindArg {
    Offline,
    Behind,
    NotBackAfterReboot,
    HighCpu,
    HighMemory,
    DiskAlmostFull,
    ServiceDown,
}

#[derive(Clone, Copy, ValueEnum)]
enum AlertSeverityArg {
    Informational,
    Warning,
    Error,
}

impl From<AlertKindArg> for AlertKind {
    fn from(k: AlertKindArg) -> Self {
        match k {
            AlertKindArg::Offline => AlertKind::Offline,
            AlertKindArg::Behind => AlertKind::Behind,
            AlertKindArg::NotBackAfterReboot => AlertKind::NotBackAfterReboot,
            AlertKindArg::HighCpu => AlertKind::HighCpu,
            AlertKindArg::HighMemory => AlertKind::HighMemory,
            AlertKindArg::DiskAlmostFull => AlertKind::DiskAlmostFull,
            AlertKindArg::ServiceDown => AlertKind::ServiceDown,
        }
    }
}

impl From<AlertSeverityArg> for AlertSeverity {
    fn from(s: AlertSeverityArg) -> Self {
        match s {
            AlertSeverityArg::Informational => AlertSeverity::Informational,
            AlertSeverityArg::Warning => AlertSeverity::Warning,
            AlertSeverityArg::Error => AlertSeverity::Error,
        }
    }
}

#[derive(Subcommand)]
enum AgentCmd {
    /// The Agent versions in the Server's Agent releases folder, newest first.
    Releases,
    /// Update the Agent on an Endpoint, or on every Online Endpoint of an Environment, to a
    /// release the Server hosts. The Agent downloads it, checks it and restarts on it.
    Update {
        /// The version, as `agent releases` lists it.
        version: String,
        /// Endpoint id or hostname.
        #[arg(
            long,
            conflicts_with = "environment",
            required_unless_present = "environment"
        )]
        endpoint: Option<String>,
        /// Environment name or id.
        #[arg(long)]
        environment: Option<String>,
    },
    /// Agent updates, newest first.
    Updates {
        /// Only this Endpoint (id or hostname).
        endpoint: Option<String>,
    },
}

#[derive(Subcommand)]
enum EnvCmd {
    List,
    Create {
        name: String,
        /// Free-text label, such as the customer or site.
        #[arg(long)]
        owner: Option<String>,
    },
    /// Set or clear (leave out the owner) an Environment's owner label.
    SetOwner {
        /// Environment name or id.
        environment: String,
        owner: Option<String>,
    },
    /// Delete an Environment with no Endpoints (Admins only).
    Delete {
        /// Environment name or id.
        environment: String,
        /// The Environment's name again, to confirm.
        #[arg(long)]
        confirm: String,
    },
    /// Which Operators belong to an Environment (Admins only).
    Member {
        #[command(subcommand)]
        command: MemberCmd,
    },
    /// Show an Environment's watched services, or replace them (Admins only). Agents
    /// report each one; one that stays not running opens a service down Alert.
    WatchServices {
        /// Environment name or id.
        environment: String,
        /// A service to watch (a systemd unit on Linux, a Windows service or a launchd system
        /// job on macOS), e.g. nginx; repeat for more. Replaces the list.
        #[arg(long = "watch-service")]
        services: Vec<String>,
        /// Watch nothing.
        #[arg(long = "clear-watch-services", conflicts_with = "services")]
        clear: bool,
    },
    /// The Environment's Update policy: when Updates may be installed.
    Policy {
        #[command(subcommand)]
        command: PolicyCmd,
    },
    /// Webhooks that get each check run's digest (Admins only).
    Webhook {
        #[command(subcommand)]
        command: WebhookCmd,
    },
}

#[derive(Subcommand)]
enum ScriptCmd {
    /// List the saved Scripts.
    List,
    /// Add or replace a saved Script (Admins only). Every Operator can read Scripts: no secrets.
    Add {
        /// Script name (at most 64 characters); an existing name is updated, its name never changes.
        name: String,
        #[arg(long, value_enum)]
        interpreter: Shell,
        /// The script body.
        #[arg(short = 'c', conflicts_with = "file", required_unless_present = "file")]
        script: Option<String>,
        /// Read the body from a file.
        #[arg(short = 'f')]
        file: Option<std::path::PathBuf>,
        /// Seconds before the Agent kills it (default 300, max 3600).
        #[arg(long, default_value_t = 0)]
        timeout: u32,
    },
    /// Show a Script's settings and body.
    Show { name: String },
    /// Remove a Script (Admins only); Commands already run from it are kept.
    Rm { name: String },
}

#[derive(Subcommand)]
enum WebhookCmd {
    /// Add a webhook; its secret is shown once.
    Add {
        /// Environment name or id.
        environment: String,
        /// The https URL to post to.
        #[arg(long)]
        url: String,
        #[arg(long, value_parser = ["slack", "teams", "json"])]
        format: String,
    },
    List {
        /// Environment name or id.
        environment: String,
    },
    #[command(name = "rm")]
    Remove {
        /// Environment name or id.
        environment: String,
        id: String,
    },
    /// Post a sample digest now and report the result.
    Test {
        /// Environment name or id.
        environment: String,
        id: String,
    },
}

#[derive(Subcommand)]
enum PolicyCmd {
    Show {
        /// Environment name or id.
        environment: String,
    },
    /// Replace the policy. It is saved enabled unless --off.
    Set {
        /// Environment name or id.
        environment: String,
        /// Comma-separated weekdays, e.g. mon,wed,fri.
        #[arg(long, value_parser = parse_days)]
        days: Days,
        /// Window start, HH:MM in each Endpoint's local time.
        #[arg(long, value_parser = parse_start)]
        start: String,
        /// Window length in hours.
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=8))]
        length: u32,
        /// Only security Updates.
        #[arg(long)]
        security: bool,
        #[arg(long, value_parser = ["never", "if-required"], default_value = "if-required")]
        reboot: String,
        /// Save the policy disabled.
        #[arg(long)]
        off: bool,
        /// IANA timezone for Endpoints that report none (default: keep the stored one).
        #[arg(long)]
        timezone: Option<String>,
        /// Days without an Update before an Endpoint is Behind (default: keep the stored one).
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=3650))]
        behind_days: Option<u32>,
        /// Missed windows before an Endpoint is Behind (default: keep the stored one).
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=3650))]
        behind_windows: Option<u32>,
        /// Days without a report before an Endpoint is Stale (default: keep the stored one).
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=3650))]
        stale_days: Option<u32>,
    },
}

#[derive(Clone)]
struct Days(Vec<u32>);

const WEEKDAYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

fn parse_days(s: &str) -> Result<Days, String> {
    s.split(',')
        .map(|d| {
            let d = d.trim().to_lowercase();
            WEEKDAYS
                .iter()
                .position(|w| *w == d)
                .map(|i| i as u32 + 1)
                .ok_or_else(|| format!("unknown day {d:?}; use mon,tue,wed,thu,fri,sat,sun"))
        })
        .collect::<Result<_, _>>()
        .map(Days)
}

fn parse_start(s: &str) -> Result<String, String> {
    chrono::NaiveTime::parse_from_str(s, "%H:%M")
        .ok()
        .filter(|_| s.len() == 5)
        .map(|_| s.to_owned())
        .ok_or_else(|| format!("invalid start {s:?}; use HH:MM"))
}

/// "Tue 02:00" for a window key.
fn window_label(k: &WindowKey) -> String {
    let day = chrono::NaiveDate::parse_from_str(&k.local_date, "%Y-%m-%d")
        .map(|d| d.format("%a ").to_string())
        .unwrap_or_default();
    format!("{day}{}", k.start_time)
}

fn next_window_line(st: &UpdatePolicyStatus) -> Option<String> {
    let k = st.next_window.as_ref()?;
    Some(format!("Next window: {}", window_label(k)))
}

/// The non-zero ", N interrupted" and ", N missed (busy)" counts.
fn rollup_extras(r: &WindowRollup) -> String {
    let mut out = String::new();
    if r.interrupted > 0 {
        out += &format!(", {} interrupted", r.interrupted);
    }
    if r.missed_busy > 0 {
        out += &format!(", {} missed (busy)", r.missed_busy);
    }
    out
}

fn last_rollup_line(st: &UpdatePolicyStatus) -> Option<String> {
    let r = st.last_closed.as_ref()?;
    Some(format!(
        "{} window: {} succeeded, {} missed, {} failed{}",
        window_label(r.key.as_ref()?),
        r.succeeded,
        r.missed,
        r.failed,
        rollup_extras(r)
    ))
}

fn in_progress_line(st: &UpdatePolicyStatus) -> Option<String> {
    let r = st.in_progress.as_ref()?;
    Some(format!(
        "{} window (in progress): {} succeeded, {} failed, {} in progress{}",
        window_label(r.key.as_ref()?),
        r.succeeded,
        r.failed,
        r.in_progress,
        rollup_extras(r)
    ))
}

/// The policy; with `st`, also its next window and last and current rollups.
fn render_policy(p: &UpdatePolicy, st: Option<&UpdatePolicyStatus>, json: bool) -> String {
    let days: Vec<&str> = p.days.iter().map(|d| WEEKDAYS[*d as usize - 1]).collect();
    let selection = match UpdateSelection::try_from(p.selection) {
        Ok(UpdateSelection::Security) => "security",
        _ => "all",
    };
    let reboot = match UpdateRebootPolicy::try_from(p.reboot) {
        Ok(UpdateRebootPolicy::Never) => "never",
        _ => "if-required",
    };
    if json {
        // `details` makes every value a string; the policy's flags and numbers stay typed.
        let mut v = serde_json::json!({
            "enabled": p.enabled,
            "days": days.join(","),
            "start": p.start_time,
            "length_hours": p.length_hours,
            "selection": selection,
            "reboot": reboot,
            "timezone": p.timezone,
            "behind_days": p.behind_days,
            "behind_windows": p.behind_windows,
            "stale_days": p.stale_days,
        });
        if let Some(st) = st {
            v["next_window"] = next_window_line(st).into();
            v["last_rollup"] = last_rollup_line(st).into();
            v["in_progress"] = in_progress_line(st).into();
        }
        return serde_json::to_string_pretty(&v).expect("policy serializes");
    }
    let mut rows = vec![
        ("enabled", p.enabled.to_string()),
        ("days", days.join(",")),
        ("start", p.start_time.clone()),
        ("length_hours", p.length_hours.to_string()),
        ("selection", selection.into()),
        ("reboot", reboot.into()),
        ("timezone", p.timezone.clone()),
        ("behind_days", p.behind_days.to_string()),
        ("behind_windows", p.behind_windows.to_string()),
        ("stale_days", p.stale_days.to_string()),
    ];
    if let Some(st) = st {
        let next = match (p.enabled, next_window_line(st)) {
            (false, _) => "Update policy is off".into(),
            (true, None) => "No upcoming window".into(),
            (true, Some(line)) => line,
        };
        rows.push(("next_window", next));
        rows.push((
            "last_rollup",
            last_rollup_line(st).unwrap_or_else(|| "No window closed yet".into()),
        ));
        if let Some(line) = in_progress_line(st) {
            rows.push(("in_progress", line));
        }
    }
    details(&rows, false)
}

#[derive(Subcommand)]
enum MemberCmd {
    Add {
        /// Environment name or id.
        environment: String,
        username: String,
    },
    Remove {
        /// Environment name or id.
        environment: String,
        username: String,
    },
}

#[derive(Subcommand)]
enum TokenCmd {
    /// Create a token and print the Agent install one-liners (the token is shown only once).
    Create {
        /// Environment name or id.
        environment: String,
        #[arg(long, default_value = "7d")]
        expires: String,
    },
    List {
        /// Environment name or id.
        environment: String,
    },
    Revoke {
        id: String,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum TagAction {
    Add,
    Rm,
}

#[derive(Clone, Copy, ValueEnum)]
enum ComplianceFilter {
    Compliant,
    Behind,
    Unknown,
}

#[derive(Subcommand)]
enum EndpointCmd {
    List {
        /// Only this Environment (name or id).
        #[arg(long)]
        env: Option<String>,
        /// Only hostnames containing this (any case).
        #[arg(long)]
        search: Option<String>,
        /// Only Online Endpoints.
        #[arg(long, conflicts_with = "offline")]
        online: bool,
        /// Only Offline Endpoints.
        #[arg(long)]
        offline: bool,
        /// Only this OS family (linux, windows, macos).
        #[arg(long)]
        os: Option<String>,
        /// Only Endpoints with this Tag.
        #[arg(long)]
        tag: Option<String>,
        /// Only Endpoints in this Compliance state.
        #[arg(long, value_enum)]
        compliance: Option<ComplianceFilter>,
    },
    Show {
        endpoint: String,
    },
    /// Add or remove a Tag.
    Tag {
        endpoint: String,
        #[arg(value_enum)]
        action: TagAction,
        tag: String,
    },
    /// Set the services this Endpoint watches beyond or despite its Environment's list; replaces
    /// both lists, so give none to clear them.
    Watch {
        endpoint: String,
        /// Also watch this service (repeatable).
        #[arg(long)]
        add: Vec<String>,
        /// Do not watch this service, even if the Environment does (repeatable).
        #[arg(long)]
        exclude: Vec<String>,
    },
    /// Show an Endpoint's effective Alert thresholds, or set or clear its own overrides.
    Alerts {
        endpoint: String,
        /// Offline threshold in minutes; the Server checks the range.
        #[arg(long)]
        offline_minutes: Option<u32>,
        /// CPU threshold in percent: 0 (off) or 50 to 99.
        #[arg(long, value_parser = percent)]
        cpu: Option<u32>,
        /// Memory threshold in percent: 0 (off) or 50 to 99.
        #[arg(long, value_parser = percent)]
        memory: Option<u32>,
        /// Disk threshold in percent: 0 (off) or 50 to 99.
        #[arg(long, value_parser = percent)]
        disk: Option<u32>,
        /// Go back to the Environment's value for this threshold (repeatable).
        #[arg(long, value_enum)]
        clear: Vec<ThresholdKind>,
    },
    Revoke {
        endpoint: String,
    },
    Delete {
        endpoint: String,
    },
    /// The installed software an Agent last reported.
    Software {
        endpoint: String,
        /// Only software whose name contains this (any case).
        #[arg(long)]
        name: Option<String>,
    },
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
enum ThresholdKind {
    Offline,
    Cpu,
    Memory,
    Disk,
}

fn percent(s: &str) -> Result<u32, String> {
    match s.parse::<u32>() {
        Ok(n) if n == 0 || (50..=99).contains(&n) => Ok(n),
        _ => Err(format!(
            "{s:?} is not 0 (off) or a whole percent from 50 to 99"
        )),
    }
}

/// Parses the arguments, also rejecting a threshold that is both set and cleared.
fn parse_cli(args: impl IntoIterator<Item = std::ffi::OsString>) -> Result<Cli, clap::Error> {
    let cli = Cli::try_parse_from(args)?;
    if let Cmd::Endpoint {
        command:
            EndpointCmd::Alerts {
                offline_minutes,
                cpu,
                memory,
                disk,
                clear,
                ..
            },
    } = &cli.command
    {
        for (kind, name, set) in [
            (ThresholdKind::Offline, "offline-minutes", offline_minutes),
            (ThresholdKind::Cpu, "cpu", cpu),
            (ThresholdKind::Memory, "memory", memory),
            (ThresholdKind::Disk, "disk", disk),
        ] {
            if set.is_some() && clear.contains(&kind) {
                return Err(Cli::command().error(
                    clap::error::ErrorKind::ArgumentConflict,
                    format!("--{name} cannot be used with --clear {name}"),
                ));
            }
        }
    }
    Ok(cli)
}

/// The request that applies the given changes to an Endpoint's current Alert settings.
fn alert_settings_request(
    e: &Endpoint,
    offline: Option<u32>,
    cpu: Option<u32>,
    memory: Option<u32>,
    disk: Option<u32>,
    clear: &[ThresholdKind],
) -> SetEndpointAlertSettingsRequest {
    let pick = |kind: ThresholdKind, new: Option<u32>, old: Option<u32>| {
        if clear.contains(&kind) {
            None
        } else {
            new.or(old)
        }
    };
    SetEndpointAlertSettingsRequest {
        endpoint_id: e.id.clone(),
        alerts_enabled: e.alerts_enabled,
        offline_threshold_minutes: pick(
            ThresholdKind::Offline,
            offline,
            e.offline_threshold_minutes,
        ),
        cpu_threshold_percent: pick(ThresholdKind::Cpu, cpu, e.cpu_threshold_percent),
        memory_threshold_percent: pick(ThresholdKind::Memory, memory, e.memory_threshold_percent),
        disk_threshold_percent: pick(ThresholdKind::Disk, disk, e.disk_threshold_percent),
    }
}

/// The effective thresholds of an Endpoint and where each comes from.
fn alert_threshold_fields(e: &Endpoint, env: &Environment) -> Vec<(&'static str, String)> {
    let show = |own: Option<u32>, inherited: u32, unit: &str| {
        let (value, source) = match own {
            Some(v) => (v, "Endpoint"),
            None => (inherited, "Environment"),
        };
        match unit {
            "%" if value == 0 => format!("off ({source})"),
            _ => format!("{value}{unit} ({source})"),
        }
    };
    vec![
        (
            "offline",
            show(
                e.offline_threshold_minutes,
                env.offline_threshold_minutes,
                " minutes",
            ),
        ),
        (
            "cpu",
            show(e.cpu_threshold_percent, env.cpu_threshold_percent, "%"),
        ),
        (
            "memory",
            show(
                e.memory_threshold_percent,
                env.memory_threshold_percent,
                "%",
            ),
        ),
        (
            "disk",
            show(e.disk_threshold_percent, env.disk_threshold_percent, "%"),
        ),
    ]
}

#[derive(Subcommand)]
enum CommandCmd {
    List {
        /// Only this Endpoint (id or hostname).
        #[arg(long)]
        ep: Option<String>,
        /// Only the Commands of this batch (id from `run --environment`).
        #[arg(long)]
        batch: Option<String>,
    },
    Show {
        id: String,
    },
}

#[derive(Subcommand)]
enum UpdatesCmd {
    /// Check now: refresh the Endpoint's package metadata, re-check for Updates and print the
    /// counts. The Endpoint must be Online.
    Check {
        /// Endpoint id or hostname.
        endpoint: String,
    },
    /// The pending Updates of an Endpoint, security first.
    List {
        /// Endpoint id or hostname.
        endpoint: String,
    },
    /// Install all pending Updates on a Linux or Windows Endpoint, or only security ones.
    Install {
        /// Endpoint id or hostname.
        endpoint: String,
        /// Only security Updates.
        #[arg(long)]
        security: bool,
        /// Reboot afterwards: never, only if the Endpoint reports it is required, or always.
        #[arg(long, value_parser = ["never", "if-required", "always"], default_value = "never")]
        reboot: String,
        /// Wait until it ends; exits 0 only if it Succeeded.
        #[arg(long)]
        wait: bool,
    },
    /// Update Installs, newest first.
    Installs {
        /// Only this Endpoint (id or hostname).
        endpoint: Option<String>,
    },
    /// Holds on an Endpoint (with its Environment's, inherited) or on an Environment.
    Holds {
        /// Endpoint id or hostname.
        #[arg(
            long,
            conflicts_with = "environment",
            required_unless_present = "environment"
        )]
        endpoint: Option<String>,
        /// Environment name or id.
        #[arg(long)]
        environment: Option<String>,
        /// Also removed and expired Holds.
        #[arg(long)]
        all: bool,
    },
    /// Keep matching Updates from being installed.
    Hold {
        #[command(subcommand)]
        command: HoldCmd,
    },
}

#[derive(Subcommand)]
enum HoldCmd {
    /// Add a Hold on an Endpoint or on a whole Environment.
    Add {
        /// Endpoint id or hostname.
        #[arg(
            long,
            conflicts_with = "environment",
            required_unless_present = "environment"
        )]
        endpoint: Option<String>,
        /// Environment name or id.
        #[arg(long)]
        environment: Option<String>,
        /// A glob (`*`, `?`) for apt and dnf, a KB number for windows.
        #[arg(long = "match")]
        pattern: String,
        #[arg(long)]
        os: HoldOsArg,
        /// Why, on one line.
        #[arg(long)]
        note: String,
        /// Expire at the end of this day (YYYY-MM-DD, UTC) or at this RFC 3339 time.
        #[arg(long)]
        until: Option<String>,
    },
    /// Remove a Hold; it stays on record.
    Remove { id: String },
}

#[derive(Clone, Copy, ValueEnum)]
enum HoldOsArg {
    Apt,
    Dnf,
    Windows,
}

#[derive(Subcommand)]
enum OperatorCmd {
    /// Add an Operator; prompts for their password.
    Add {
        username: String,
        /// Email address, used for Notifications.
        email: String,
        #[arg(long)]
        password_stdin: bool,
    },
    /// Set an Operator's email address (your own, or anyone's as an Admin).
    Email { username: String, email: String },
    /// List Operators with their Admin flag, disabled state, email and Environments (Admins only).
    List,
    /// Change your own password.
    Password,
    /// Set another Operator's password (Admins only).
    ResetPassword { username: String },
    /// Disable an Operator: sign-in is refused and their sessions end (Admins only).
    Disable { username: String },
    /// Enable a disabled Operator (Admins only).
    Enable { username: String },
    /// Add or remove an Operator from the Admin group.
    Admin {
        #[command(subcommand)]
        command: AdminCmd,
    },
}

#[derive(Subcommand)]
enum AdminCmd {
    Add { username: String },
    Remove { username: String },
}

fn interpreter_text(i: i32) -> String {
    Interpreter::try_from(i)
        .map_or("?", |i| i.as_str_name())
        .trim_start_matches("INTERPRETER_")
        .to_lowercase()
}

#[derive(Clone, Copy, ValueEnum)]
enum Shell {
    Sh,
    Bash,
    Powershell,
    Cmd,
}

impl From<Shell> for Interpreter {
    fn from(s: Shell) -> Self {
        match s {
            Shell::Sh => Interpreter::Sh,
            Shell::Bash => Interpreter::Bash,
            Shell::Powershell => Interpreter::Powershell,
            Shell::Cmd => Interpreter::Cmd,
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = parse_cli(std::env::args_os()).unwrap_or_else(|e| e.exit());
    match run(cli).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    let json = cli.json;
    match cli.command {
        Cmd::Login {
            server_url: url,
            username,
            password_stdin,
            ca_cert,
        } => {
            let server = server_url(&url);
            let ca_cert_pem = ca_cert.map(std::fs::read_to_string).transpose()?;
            let username = match username {
                Some(u) => u,
                None => prompt("Username: ")?,
            };
            let password = password(password_stdin, "Password: ")?;
            let mut client = connect(&server, ca_cert_pem.as_deref()).await?;
            let resp = client
                .login(LoginRequest { username, password })
                .await
                .map_err(status)?
                .into_inner();
            Saved {
                server,
                token: resp.session_token,
                ca_cert_pem,
            }
            .save()?;
            println!("Logged in until {}", time(resp.expires_at.as_ref()));
        }
        Cmd::Logout => {
            if let Ok(mut api) = Api::from_saved().await {
                // The session ends even if the Server is unreachable: the token is deleted here.
                let _ = api.client.logout(api.req(LogoutRequest {})).await;
            }
            Saved::remove()?;
            println!("Logged out");
        }
        Cmd::Env { command } => {
            let mut api = Api::from_saved().await?;
            match command {
                EnvCmd::List => {
                    let mut t = Table::new(&["name", "owner", "watched services", "id", "created"]);
                    for e in environments(&mut api).await? {
                        t.row(vec![
                            e.name,
                            e.owner,
                            e.watched_services.join(", "),
                            e.id,
                            time(e.created_at.as_ref()),
                        ]);
                    }
                    println!("{}", t.render(json));
                }
                EnvCmd::Create { name, owner } => {
                    let owner = owner.unwrap_or_default();
                    let req = api.req(CreateEnvironmentRequest { name, owner });
                    let e = api
                        .client
                        .create_environment(req)
                        .await
                        .map_err(status)?
                        .into_inner();
                    println!(
                        "{}",
                        details(&[("name", e.name), ("id", e.id), ("owner", e.owner)], json)
                    );
                }
                EnvCmd::SetOwner { environment, owner } => {
                    let id = environment_id(&mut api, &environment).await?;
                    let req = api.req(UpdateEnvironmentRequest {
                        id,
                        owner: owner.unwrap_or_default(),
                    });
                    let e = api
                        .client
                        .update_environment(req)
                        .await
                        .map_err(status)?
                        .into_inner();
                    println!(
                        "{}",
                        details(&[("name", e.name), ("id", e.id), ("owner", e.owner)], json)
                    );
                }
                EnvCmd::Delete {
                    environment,
                    confirm,
                } => {
                    if confirm != environment {
                        anyhow::bail!("--confirm must equal the Environment name exactly");
                    }
                    let id = environment_id(&mut api, &environment).await?;
                    let req = api.req(DeleteEnvironmentRequest {
                        id,
                        confirm_name: confirm,
                    });
                    api.client.delete_environment(req).await.map_err(status)?;
                    println!("Deleted Environment {environment}.");
                }
                EnvCmd::WatchServices {
                    environment,
                    services,
                    clear,
                } => {
                    let mut e = environments(&mut api)
                        .await?
                        .into_iter()
                        .find(|e| e.id == environment || e.name == environment)
                        .ok_or_else(|| anyhow::anyhow!("no Environment named {environment:?}"))?;
                    if clear || !services.is_empty() {
                        // The request replaces the offline threshold and recipients too.
                        let req = api.req(SetEnvironmentAlertSettingsRequest {
                            environment_id: e.id.clone(),
                            offline_threshold_minutes: e.offline_threshold_minutes,
                            alert_recipients: e.alert_recipients.clone(),
                            watched_services: Some(WatchedServices { names: services }),
                            ..Default::default()
                        });
                        e = api
                            .client
                            .set_environment_alert_settings(req)
                            .await
                            .map_err(status)?
                            .into_inner();
                    }
                    println!("{}", watched_services_details(&e, json));
                }
                EnvCmd::Policy { command } => match command {
                    PolicyCmd::Show { environment } => {
                        let environment_id = environment_id(&mut api, &environment).await?;
                        let req = api.req(GetUpdatePolicyRequest {
                            environment_id: environment_id.clone(),
                        });
                        let p = api.client.get_update_policy(req).await.map_err(status)?;
                        let req = api.req(GetUpdatePolicyRequest { environment_id });
                        let st = api
                            .client
                            .get_update_policy_status(req)
                            .await
                            .map_err(status)?;
                        println!(
                            "{}",
                            render_policy(&p.into_inner(), Some(&st.into_inner()), json)
                        );
                    }
                    PolicyCmd::Set {
                        environment,
                        days,
                        start,
                        length,
                        security,
                        reboot,
                        off,
                        timezone,
                        behind_days,
                        behind_windows,
                        stale_days,
                    } => {
                        let environment_id = environment_id(&mut api, &environment).await?;
                        // Thresholds left out keep their current values.
                        let req = api.req(GetUpdatePolicyRequest {
                            environment_id: environment_id.clone(),
                        });
                        let current = api
                            .client
                            .get_update_policy(req)
                            .await
                            .map_err(status)?
                            .into_inner();
                        let timezone = timezone.unwrap_or(current.timezone);
                        let selection = if security {
                            UpdateSelection::Security
                        } else {
                            UpdateSelection::All
                        };
                        let reboot = if reboot == "never" {
                            UpdateRebootPolicy::Never
                        } else {
                            UpdateRebootPolicy::IfRequired
                        };
                        let req = api.req(SetUpdatePolicyRequest {
                            environment_id,
                            policy: Some(UpdatePolicy {
                                enabled: !off,
                                days: days.0,
                                start_time: start,
                                length_hours: length,
                                selection: selection.into(),
                                reboot: reboot.into(),
                                timezone,
                                behind_days: behind_days.unwrap_or(current.behind_days),
                                behind_windows: behind_windows.unwrap_or(current.behind_windows),
                                stale_days: stale_days.unwrap_or(current.stale_days),
                            }),
                        });
                        let p = api.client.set_update_policy(req).await.map_err(status)?;
                        println!("{}", render_policy(&p.into_inner(), None, json));
                    }
                },
                EnvCmd::Webhook { command } => match command {
                    WebhookCmd::Add {
                        environment,
                        url,
                        format,
                    } => {
                        let environment_id = environment_id(&mut api, &environment).await?;
                        let req = api.req(AddEnvironmentWebhookRequest {
                            environment_id,
                            url,
                            format,
                        });
                        let w = api
                            .client
                            .add_environment_webhook(req)
                            .await
                            .map_err(status)?
                            .into_inner();
                        println!(
                            "{}",
                            details(
                                &[
                                    ("id", w.id),
                                    ("format", w.format),
                                    ("host", w.host),
                                    ("secret", w.secret),
                                ],
                                json
                            )
                        );
                        if !json {
                            eprintln!("The secret is shown only once.");
                        }
                    }
                    WebhookCmd::List { environment } => {
                        let environment_id = environment_id(&mut api, &environment).await?;
                        let req = api.req(ListEnvironmentWebhooksRequest { environment_id });
                        let r = api
                            .client
                            .list_environment_webhooks(req)
                            .await
                            .map_err(status)?
                            .into_inner();
                        let mut t = Table::new(&["id", "format", "host", "created"]);
                        for w in r.webhooks {
                            t.row(vec![w.id, w.format, w.host, time(w.created_at.as_ref())]);
                        }
                        println!("{}", t.render(json));
                    }
                    WebhookCmd::Remove { environment, id } => {
                        let environment_id = environment_id(&mut api, &environment).await?;
                        let req = api.req(EnvironmentWebhookRequest {
                            environment_id,
                            id: id.clone(),
                        });
                        api.client
                            .remove_environment_webhook(req)
                            .await
                            .map_err(status)?;
                        println!("Removed webhook {id}");
                    }
                    WebhookCmd::Test { environment, id } => {
                        let environment_id = environment_id(&mut api, &environment).await?;
                        let req = api.req(EnvironmentWebhookRequest { environment_id, id });
                        api.client
                            .test_environment_webhook(req)
                            .await
                            .map_err(status)?;
                        println!("The webhook accepted the test post.");
                    }
                },
                EnvCmd::Member { command } => {
                    let (add, environment, username) = match command {
                        MemberCmd::Add {
                            environment,
                            username,
                        } => (true, environment, username),
                        MemberCmd::Remove {
                            environment,
                            username,
                        } => (false, environment, username),
                    };
                    let environment_id = environment_id(&mut api, &environment).await?;
                    let req = api.req(EnvironmentMemberRequest {
                        environment_id,
                        username: username.clone(),
                    });
                    if add {
                        api.client.add_environment_member(req).await
                    } else {
                        api.client.remove_environment_member(req).await
                    }
                    .map_err(status)?;
                    let (verb, prep) = if add {
                        ("Added", "to")
                    } else {
                        ("Removed", "from")
                    };
                    println!("{verb} {username} {prep} {environment}");
                }
            }
        }
        Cmd::PairingToken { command } => {
            let mut api = Api::from_saved().await?;
            match command {
                TokenCmd::Create {
                    environment,
                    expires,
                } => {
                    let environment_id = environment_id(&mut api, &environment).await?;
                    let ttl = parse_duration(&expires)?;
                    let ttl = Some(prost_types::Duration {
                        seconds: ttl.num_seconds(),
                        nanos: 0,
                    });
                    let req = api.req(CreatePairingTokenRequest {
                        environment_id,
                        ttl,
                    });
                    let r = api
                        .client
                        .create_pairing_token(req)
                        .await
                        .map_err(status)?
                        .into_inner();
                    let token = r.pairing_token.unwrap_or_default();
                    let pair = format!(
                        "pair {} --server {} --ca-fingerprint {} --install-service",
                        r.secret, r.agent_address, r.ca_fingerprint_sha256
                    );
                    let releases =
                        concat!(env!("CARGO_PKG_REPOSITORY"), "/releases/latest/download");
                    let unix = format!("curl --proto '=https' --tlsv1.2 -LsSf {releases}/valencermm-agent-installer.sh | sh && sudo ~/.cargo/bin/valencermm-agent {pair}");
                    let windows = format!("[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; irm {releases}/valencermm-agent-installer.ps1 | iex; & \"$env:USERPROFILE\\.cargo\\bin\\valencermm-agent.exe\" {pair}");
                    println!(
                        "{}",
                        details(
                            &[
                                ("id", token.id),
                                ("expires", time(token.expires_at.as_ref())),
                                ("secret", r.secret),
                                ("install (Linux/macOS)", unix),
                                ("install (Windows, admin PowerShell; the Agent runs from %ProgramFiles%\\ValenceRMM, .cargo\\bin is only the installer's first run)", windows),
                            ],
                            json,
                        )
                    );
                    if !json {
                        eprintln!("The secret is shown only once.");
                    }
                }
                TokenCmd::List { environment } => {
                    let environment_id = environment_id(&mut api, &environment).await?;
                    let mut t = Table::new(&["id", "created", "expires", "revoked"]);
                    let mut page_token = String::new();
                    loop {
                        let req = api.req(ListPairingTokensRequest {
                            environment_id: environment_id.clone(),
                            page_size: 0,
                            page_token,
                        });
                        let r = api
                            .client
                            .list_pairing_tokens(req)
                            .await
                            .map_err(status)?
                            .into_inner();
                        for p in r.pairing_tokens {
                            t.row(vec![
                                p.id,
                                time(p.created_at.as_ref()),
                                time(p.expires_at.as_ref()),
                                yes_no(p.revoked),
                            ]);
                        }
                        if r.next_page_token.is_empty() {
                            break;
                        }
                        page_token = r.next_page_token;
                    }
                    println!("{}", t.render(json));
                }
                TokenCmd::Revoke { id } => {
                    api.client
                        .revoke_pairing_token(api.req(RevokePairingTokenRequest { id }))
                        .await
                        .map_err(status)?;
                    println!("Revoked");
                }
            }
        }
        Cmd::Endpoint { command } => {
            let mut api = Api::from_saved().await?;
            match command {
                EndpointCmd::List {
                    env,
                    search,
                    online,
                    offline,
                    os,
                    tag,
                    compliance,
                } => {
                    let environment_id = match env {
                        Some(e) => Some(environment_id(&mut api, &e).await?),
                        None => None,
                    };
                    let mut t = Table::new(&[
                        "hostname",
                        "id",
                        "online",
                        "os",
                        "last seen",
                        "revoked",
                        "compliance",
                    ]);
                    let filter = ListEndpointsRequest {
                        environment_id,
                        hostname_contains: search,
                        online: (online || offline).then_some(online),
                        os_family: os,
                        tag,
                        compliance_state: compliance.map(|c| match c {
                            ComplianceFilter::Compliant => ComplianceState::Compliant as i32,
                            ComplianceFilter::Behind => ComplianceState::Behind as i32,
                            ComplianceFilter::Unknown => ComplianceState::Unknown as i32,
                        }),
                        ..Default::default()
                    };
                    for e in endpoints(&mut api, filter).await? {
                        let compliance = compliance_state(&e);
                        let os = e
                            .inventory
                            .as_ref()
                            .and_then(|i| i.os.as_ref())
                            .map(|o| o.name.clone())
                            .unwrap_or_default();
                        t.row(vec![
                            e.hostname,
                            e.id,
                            yes_no(e.online),
                            os,
                            time(e.last_seen_at.as_ref()),
                            yes_no(e.revoked),
                            compliance,
                        ]);
                    }
                    println!("{}", t.render(json));
                }
                EndpointCmd::Show { endpoint } => {
                    // The list call leaves out the watched services; GetEndpoint has them.
                    let id = endpoint_by_ref(&mut api, &endpoint).await?.id;
                    let e = api
                        .client
                        .get_endpoint(api.req(GetEndpointRequest { id }))
                        .await
                        .map_err(status)?
                        .into_inner();
                    println!("{}", details(&endpoint_fields(e), json));
                }
                EndpointCmd::Alerts {
                    endpoint,
                    offline_minutes,
                    cpu,
                    memory,
                    disk,
                    clear,
                } => {
                    let id = endpoint_by_ref(&mut api, &endpoint).await?.id;
                    let mut e = api
                        .client
                        .get_endpoint(api.req(GetEndpointRequest { id }))
                        .await
                        .map_err(status)?
                        .into_inner();
                    if offline_minutes.is_some()
                        || cpu.is_some()
                        || memory.is_some()
                        || disk.is_some()
                        || !clear.is_empty()
                    {
                        // The request replaces every setting, so it carries the current ones.
                        let req =
                            alert_settings_request(&e, offline_minutes, cpu, memory, disk, &clear);
                        e = api
                            .client
                            .set_endpoint_alert_settings(api.req(req))
                            .await
                            .map_err(status)?
                            .into_inner();
                    }
                    let env = environments(&mut api)
                        .await?
                        .into_iter()
                        .find(|env| env.id == e.environment_id)
                        .ok_or_else(|| anyhow::anyhow!("Environment of the Endpoint not found"))?;
                    println!("{}", details(&alert_threshold_fields(&e, &env), json));
                }
                EndpointCmd::Watch {
                    endpoint,
                    add,
                    exclude,
                } => {
                    let endpoint_id = endpoint_by_ref(&mut api, &endpoint).await?.id;
                    let e = api
                        .client
                        .set_endpoint_watched_services(api.req(SetEndpointWatchedServicesRequest {
                            endpoint_id,
                            add,
                            exclude,
                        }))
                        .await
                        .map_err(status)?
                        .into_inner();
                    println!("watched services: {}", e.watched_services.join(", "));
                }
                EndpointCmd::Tag {
                    endpoint,
                    action,
                    tag,
                } => {
                    let endpoint_id = endpoint_by_ref(&mut api, &endpoint).await?.id;
                    let e = match action {
                        TagAction::Add => {
                            api.client
                                .add_endpoint_tag(
                                    api.req(AddEndpointTagRequest { endpoint_id, tag }),
                                )
                                .await
                        }
                        TagAction::Rm => {
                            api.client
                                .remove_endpoint_tag(
                                    api.req(RemoveEndpointTagRequest { endpoint_id, tag }),
                                )
                                .await
                        }
                    }
                    .map_err(status)?
                    .into_inner();
                    println!("tags: {}", e.tags.join(", "));
                }
                EndpointCmd::Revoke { endpoint } => {
                    let id = endpoint_by_ref(&mut api, &endpoint).await?.id;
                    api.client
                        .revoke_endpoint(api.req(RevokeEndpointRequest { id }))
                        .await
                        .map_err(status)?;
                    println!("Revoked");
                }
                EndpointCmd::Delete { endpoint } => {
                    let id = endpoint_by_ref(&mut api, &endpoint).await?.id;
                    api.client
                        .delete_endpoint(api.req(DeleteEndpointRequest { id }))
                        .await
                        .map_err(status)?;
                    println!("Deleted");
                }
                EndpointCmd::Software { endpoint, name } => {
                    let endpoint_id = endpoint_by_ref(&mut api, &endpoint).await?.id;
                    let r = api
                        .client
                        .list_installed_software(
                            api.req(ListInstalledSoftwareRequest { endpoint_id }),
                        )
                        .await
                        .map_err(access)?
                        .into_inner();
                    println!("{}", render_software(&r, name.as_deref(), json));
                }
            }
        }
        Cmd::Alert { command } => {
            let mut api = Api::from_saved().await?;
            let now = chrono::Utc::now().timestamp();
            match command {
                AlertCmd::List {
                    environment,
                    kind,
                    severity,
                    include_resolved,
                    include_snoozed,
                } => {
                    let environment_id = match environment {
                        Some(e) => Some(environment_id(&mut api, &e).await?),
                        None => None,
                    };
                    let mut all = Vec::new();
                    let mut page_token = String::new();
                    loop {
                        let req = list_alerts_request(
                            environment_id.clone(),
                            kind,
                            severity,
                            include_resolved,
                            include_snoozed,
                            page_token,
                        );
                        let r = api
                            .client
                            .list_alerts(api.req(req))
                            .await
                            .map_err(access)?
                            .into_inner();
                        all.extend(r.alerts);
                        if r.next_page_token.is_empty() {
                            break;
                        }
                        page_token = r.next_page_token;
                    }
                    println!("{}", render_alerts(&all, now, json));
                }
                AlertCmd::Resolve { id } => {
                    let a = api
                        .client
                        .resolve_alert(api.req(AlertIdRequest { id }))
                        .await
                        .map_err(access)?
                        .into_inner();
                    println!("{}", alert_details(&a, now, json));
                }
                AlertCmd::Snooze { id } => {
                    let a = api
                        .client
                        .snooze_alert(api.req(AlertIdRequest { id }))
                        .await
                        .map_err(access)?
                        .into_inner();
                    println!("{}", alert_details(&a, now, json));
                }
                AlertCmd::Note { id, text } => {
                    let a = api
                        .client
                        .add_alert_action(api.req(AddAlertActionRequest { id, text }))
                        .await
                        .map_err(access)?
                        .into_inner();
                    println!("{}", alert_details(&a, now, json));
                }
            }
        }
        Cmd::Software {
            command:
                SoftwareCmd::Search {
                    name,
                    version,
                    environment,
                    by_version,
                },
        } => {
            let mut api = Api::from_saved().await?;
            let environment = match environment {
                Some(e) => environment_id(&mut api, &e).await?,
                None => String::new(),
            };
            if by_version {
                let req = api.req(GroupInstalledSoftwareByVersionRequest { name, environment });
                let r = api
                    .client
                    .group_installed_software_by_version(req)
                    .await
                    .map_err(access)?
                    .into_inner();
                println!("{}", render_software_versions(&r.versions, json));
            } else {
                let mut all = Vec::new();
                let mut page_token = String::new();
                loop {
                    let req = api.req(SearchInstalledSoftwareRequest {
                        name: name.clone(),
                        version: version.clone().unwrap_or_default(),
                        environment: environment.clone(),
                        page_size: 0,
                        page_token,
                    });
                    let r = api
                        .client
                        .search_installed_software(req)
                        .await
                        .map_err(access)?
                        .into_inner();
                    all.extend(r.matches);
                    if r.next_page_token.is_empty() {
                        break;
                    }
                    page_token = r.next_page_token;
                }
                println!("{}", render_software_matches(&all, json));
            }
        }
        Cmd::Audit {
            command: AuditCmd::List { env },
        } => {
            let mut api = Api::from_saved().await?;
            let environment_id = match env {
                Some(e) => Some(environment_id(&mut api, &e).await?),
                None => None,
            };
            let names = environments(&mut api).await?;
            let req = api.req(ListAuditLogRequest {
                environment_id,
                page_size: 50,
                page_token: String::new(),
            });
            let r = api
                .client
                .list_audit_log(req)
                .await
                .map_err(access)?
                .into_inner();
            let mut t = Table::new(&["time", "actor", "action", "environment", "target", "detail"]);
            for e in r.entries {
                let environment = e.environment_id.unwrap_or_default();
                let environment = names
                    .iter()
                    .find(|n| n.id == environment)
                    .map_or(environment, |n| n.name.clone());
                t.row(vec![
                    time(e.at.as_ref()),
                    safe(&e.actor),
                    e.action,
                    safe(&environment),
                    if e.target_name.is_empty() {
                        e.target_id.unwrap_or_default()
                    } else {
                        safe(&e.target_name)
                    },
                    e.detail,
                ]);
            }
            println!("{}", t.render(json));
        }
        Cmd::Notification { command } => {
            let mut api = Api::from_saved().await?;
            match command {
                NotificationCmd::List { unread } => {
                    let mut all = Vec::new();
                    let mut page_token = String::new();
                    loop {
                        let req = api.req(ListNotificationsRequest {
                            page_size: 0,
                            page_token,
                        });
                        let r = api
                            .client
                            .list_notifications(req)
                            .await
                            .map_err(access)?
                            .into_inner();
                        all.extend(r.notifications);
                        if r.next_page_token.is_empty() {
                            break;
                        }
                        page_token = r.next_page_token;
                    }
                    println!("{}", render_notifications(&all, unread, json));
                }
                NotificationCmd::Read { id, all } => {
                    if let (false, Some(id)) = (all, id) {
                        api.client
                            .mark_notification_read(api.req(MarkNotificationReadRequest { id }))
                            .await
                            .map_err(access)?;
                        println!("Marked as read");
                    } else {
                        api.client
                            .mark_all_notifications_read(
                                api.req(MarkAllNotificationsReadRequest {}),
                            )
                            .await
                            .map_err(access)?;
                        println!("Marked all as read");
                    }
                }
            }
        }
        Cmd::Samples { endpoint, since } => {
            let mut api = Api::from_saved().await?;
            let endpoint_id = endpoint_by_ref(&mut api, &endpoint).await?.id;
            let end = chrono::Utc::now();
            let start = end - parse_duration(&since)?;
            let ts = |t: chrono::DateTime<chrono::Utc>| prost_types::Timestamp {
                seconds: t.timestamp(),
                nanos: 0,
            };
            let mut t = Table::new(&[
                "time",
                "cpu %",
                "memory",
                "disk read/s",
                "disk write/s",
                "net rx/s",
                "net tx/s",
            ]);
            let mut page_token = String::new();
            loop {
                let req = api.req(ListSamplesRequest {
                    endpoint_id: endpoint_id.clone(),
                    start: Some(ts(start)),
                    end: Some(ts(end)),
                    page_size: 0,
                    page_token,
                });
                let r = api
                    .client
                    .list_samples(req)
                    .await
                    .map_err(status)?
                    .into_inner();
                for s in r.samples {
                    let sum = |f: fn(&valencermm_proto::common::v1::DiskSample) -> u64| {
                        s.disks.iter().map(f).sum::<u64>()
                    };
                    let net = |f: fn(&valencermm_proto::common::v1::InterfaceSample) -> u64| {
                        s.interfaces.iter().map(f).sum::<u64>()
                    };
                    t.row(vec![
                        time(s.collected_at.as_ref()),
                        format!("{:.1}", s.cpu_usage_percent),
                        format!(
                            "{} / {}",
                            bytes(s.memory_used_bytes),
                            bytes(s.memory_total_bytes)
                        ),
                        bytes(sum(|d| d.read_bytes_per_sec)),
                        bytes(sum(|d| d.write_bytes_per_sec)),
                        bytes(net(|i| i.rx_bytes_per_sec)),
                        bytes(net(|i| i.tx_bytes_per_sec)),
                    ]);
                }
                if r.next_page_token.is_empty() {
                    break;
                }
                page_token = r.next_page_token;
            }
            println!("{}", t.render(json));
        }
        Cmd::Ps { endpoint } => {
            let mut api = Api::from_saved().await?;
            let endpoint_id = endpoint_by_ref(&mut api, &endpoint).await?.id;
            let r = api
                .client
                .get_process_list(api.req(GetProcessListRequest { endpoint_id }))
                .await
                .map_err(status)?
                .into_inner();
            let mut t = Table::new(&["pid", "ppid", "name", "cpu %", "memory", "command"]);
            for p in r.processes {
                let ppid = p.ppid.map(|p| p.to_string()).unwrap_or_default();
                t.row(vec![
                    p.pid.to_string(),
                    ppid,
                    p.name,
                    format!("{:.1}", p.cpu_usage_percent),
                    bytes(p.memory_bytes),
                    p.command_line.join(" "),
                ]);
            }
            println!("{}", t.render(json));
        }
        Cmd::Run {
            endpoint,
            environment,
            endpoints,
            interpreter,
            script,
            file,
            saved,
            timeout,
        } => {
            let mut api = Api::from_saved().await?;
            let script = match (script, file) {
                (Some(s), _) => s,
                (None, Some(f)) => std::fs::read_to_string(f)?,
                (None, None) => String::new(), // clap requires -c, -f or --script
            };
            let script_name = saved.unwrap_or_default();
            if let Some(environment) = environment {
                let environment_id = environment_id(&mut api, &environment).await?;
                let mut endpoint_ids = Vec::new();
                for e in &endpoints {
                    endpoint_ids.push(endpoint_by_ref(&mut api, e).await?.id);
                }
                if interpreter.is_none() && script_name.is_empty() {
                    anyhow::bail!("--environment needs --interpreter or --script");
                }
                let interpreter = interpreter.map_or(Interpreter::Unspecified, Interpreter::from);
                let r = api
                    .client
                    .run_command_batch(api.req(RunCommandBatchRequest {
                        environment_id,
                        endpoint_ids,
                        interpreter: interpreter as i32,
                        script,
                        timeout_seconds: timeout,
                        script_name,
                    }))
                    .await
                    .map_err(status)?
                    .into_inner();
                let mut created = Table::new(&["command", "endpoint"]);
                for c in r.commands {
                    created.row(vec![c.command_id, c.endpoint_hostname]);
                }
                let mut skipped = Table::new(&["skipped", "reason"]);
                for s in r.skipped {
                    skipped.row(vec![s.endpoint_hostname, s.reason]);
                }
                if json {
                    println!(
                        "{{\"batch_id\": \"{}\", \"commands\": {}, \"skipped\": {}}}",
                        r.batch_id,
                        created.render(true),
                        skipped.render(true)
                    );
                } else {
                    println!("batch {}\n\n{}", r.batch_id, created.render(false));
                    if !skipped.rows.is_empty() {
                        println!("\n{}", skipped.render(false));
                    }
                }
                return Ok(ExitCode::SUCCESS);
            }
            let endpoint = endpoint.expect("clap requires an endpoint without --environment");
            let ep = endpoint_by_ref(&mut api, &endpoint).await?;
            let windows = ep
                .inventory
                .as_ref()
                .and_then(|i| i.os.as_ref())
                .is_some_and(|o| o.family == "windows");
            let interpreter = match interpreter {
                Some(s) => s.into(),
                None if !script_name.is_empty() => Interpreter::Unspecified,
                None if windows => Interpreter::Powershell,
                None => Interpreter::Sh,
            };
            let req = api.req(RunCommandRequest {
                endpoint_id: ep.id,
                interpreter: interpreter as i32,
                script,
                timeout_seconds: timeout,
                script_name,
            });
            let id = api
                .client
                .run_command(req)
                .await
                .map_err(status)?
                .into_inner()
                .command_id;
            return wait_for(&mut api, id, json).await;
        }
        Cmd::Script { command } => {
            let mut api = Api::from_saved().await?;
            match command {
                ScriptCmd::List => {
                    let r = api
                        .client
                        .list_scripts(api.req(ListScriptsRequest {}))
                        .await
                        .map_err(status)?
                        .into_inner();
                    let mut t = Table::new(&["name", "interpreter", "timeout", "updated"]);
                    for s in r.scripts {
                        t.row(vec![
                            s.name,
                            interpreter_text(s.interpreter),
                            s.timeout_seconds.to_string(),
                            time(s.updated_at.as_ref()),
                        ]);
                    }
                    println!("{}", t.render(json));
                }
                ScriptCmd::Add {
                    name,
                    interpreter,
                    script,
                    file,
                    timeout,
                } => {
                    let body = match (script, file) {
                        (Some(s), _) => s,
                        (None, Some(f)) => std::fs::read_to_string(f)?,
                        (None, None) => unreachable!("clap requires -c or -f"),
                    };
                    let req = ScriptRequest {
                        name: name.clone(),
                        interpreter: Interpreter::from(interpreter) as i32,
                        body,
                        timeout_seconds: timeout,
                    };
                    // An existing name is updated, so `add` can also edit a Script.
                    let created = api.client.create_script(api.req(req.clone())).await;
                    match created {
                        Err(e) if e.code() == tonic::Code::AlreadyExists => {
                            api.client
                                .update_script(api.req(req))
                                .await
                                .map_err(status)?;
                            println!("Updated Script {name}.");
                        }
                        r => {
                            r.map_err(status)?;
                            println!("Added Script {name}.");
                        }
                    }
                }
                ScriptCmd::Show { name } => {
                    let s = api
                        .client
                        .get_script(api.req(GetScriptRequest { name }))
                        .await
                        .map_err(status)?
                        .into_inner();
                    println!(
                        "{}",
                        details(
                            &[
                                ("name", s.name),
                                ("interpreter", interpreter_text(s.interpreter)),
                                ("timeout", s.timeout_seconds.to_string()),
                                ("created by", s.created_by),
                                ("created", time(s.created_at.as_ref())),
                                ("updated", time(s.updated_at.as_ref())),
                                ("body", s.body),
                            ],
                            json,
                        )
                    );
                }
                ScriptCmd::Rm { name } => {
                    api.client
                        .delete_script(api.req(GetScriptRequest { name: name.clone() }))
                        .await
                        .map_err(status)?;
                    println!("Removed Script {name}.");
                }
            }
        }
        Cmd::Command { command } => {
            let mut api = Api::from_saved().await?;
            match command {
                CommandCmd::List { ep, batch } => {
                    let endpoint_id = match ep {
                        Some(e) => Some(endpoint_by_ref(&mut api, &e).await?.id),
                        None => None,
                    };
                    let req = api.req(ListCommandsRequest {
                        endpoint_id,
                        page_size: 50,
                        page_token: String::new(),
                        batch_id: batch,
                    });
                    let r = api
                        .client
                        .list_commands(req)
                        .await
                        .map_err(status)?
                        .into_inner();
                    let mut t =
                        Table::new(&["id", "created", "endpoint", "operator", "status", "exit"]);
                    for c in r.commands {
                        let exit = c.result.as_ref().map(exit_text).unwrap_or_default();
                        t.row(vec![
                            c.id,
                            time(c.created_at.as_ref()),
                            c.endpoint_hostname,
                            c.operator_username,
                            status_text(c.status),
                            exit,
                        ]);
                    }
                    println!("{}", t.render(json));
                }
                CommandCmd::Show { id } => {
                    let c = api
                        .client
                        .get_command(api.req(GetCommandRequest { id }))
                        .await
                        .map_err(status)?
                        .into_inner();
                    let r = c.result.clone().unwrap_or_default();
                    println!(
                        "{}",
                        details(
                            &[
                                ("id", c.id),
                                ("endpoint", c.endpoint_hostname),
                                ("operator", c.operator_username),
                                ("status", status_text(c.status)),
                                ("exit", exit_text(&r)),
                                ("created", time(c.created_at.as_ref())),
                                ("script", c.script),
                                ("script name", c.script_name),
                                ("stdout", String::from_utf8_lossy(&r.stdout).into_owned()),
                                ("stderr", String::from_utf8_lossy(&r.stderr).into_owned()),
                            ],
                            json,
                        )
                    );
                }
            }
        }
        Cmd::Agent { command } => {
            let mut api = Api::from_saved().await?;
            match command {
                AgentCmd::Releases => {
                    let r = api
                        .client
                        .list_agent_releases(api.req(ListAgentReleasesRequest {}))
                        .await
                        .map_err(status)?
                        .into_inner();
                    let mut t = Table::new(&["version", "targets"]);
                    for rel in r.releases {
                        t.row(vec![rel.version, rel.targets.join(", ")]);
                    }
                    println!("{}", t.render(json));
                }
                AgentCmd::Update {
                    version,
                    endpoint,
                    environment,
                } => {
                    let endpoint_id = match endpoint {
                        Some(e) => Some(endpoint_by_ref(&mut api, &e).await?.id),
                        None => None,
                    };
                    let environment_id = match environment {
                        Some(e) => Some(environment_id(&mut api, &e).await?),
                        None => None,
                    };
                    let r = api
                        .client
                        .update_agent(api.req(UpdateAgentRequest {
                            endpoint_id,
                            environment_id,
                            version,
                        }))
                        .await
                        .map_err(status)?
                        .into_inner();
                    let mut skipped = Table::new(&["skipped", "reason"]);
                    for s in r.skipped {
                        skipped.row(vec![s.endpoint_hostname, s.reason]);
                    }
                    let updates = agent_updates_table(r.updates, json);
                    if json {
                        println!(
                            "{{\"updates\": {updates}, \"skipped\": {}}}",
                            skipped.render(true)
                        );
                    } else {
                        println!("{updates}");
                        if !skipped.rows.is_empty() {
                            println!("\n{}", skipped.render(false));
                        }
                    }
                }
                AgentCmd::Updates { endpoint } => {
                    let endpoint_id = match endpoint {
                        Some(e) => Some(endpoint_by_ref(&mut api, &e).await?.id),
                        None => None,
                    };
                    let r = api
                        .client
                        .list_agent_updates(api.req(ListAgentUpdatesRequest {
                            endpoint_id,
                            limit: 0,
                        }))
                        .await
                        .map_err(status)?
                        .into_inner();
                    println!("{}", agent_updates_table(r.updates, json));
                }
            }
        }
        Cmd::Updates { command } => {
            let mut api = Api::from_saved().await?;
            match command {
                UpdatesCmd::Check { endpoint } => {
                    let endpoint_id = endpoint_by_ref(&mut api, &endpoint).await?.id;
                    let r = api
                        .client
                        .check_updates(api.req(CheckUpdatesRequest { endpoint_id }))
                        .await
                        .map_err(status)?
                        .into_inner();
                    println!(
                        "{}",
                        details(
                            &[
                                ("regular", r.regular.to_string()),
                                ("security", r.security.to_string()),
                                ("refreshed", time(r.metadata_refreshed_at.as_ref())),
                            ],
                            json,
                        )
                    );
                }
                UpdatesCmd::List { endpoint } => {
                    let endpoint_id = endpoint_by_ref(&mut api, &endpoint).await?.id;
                    let r = api
                        .client
                        .list_pending_updates(api.req(ListPendingUpdatesRequest { endpoint_id }))
                        .await
                        .map_err(status)?
                        .into_inner();
                    println!("{}", render_updates(&r, json));
                }
                UpdatesCmd::Install {
                    endpoint,
                    security,
                    reboot,
                    wait,
                } => {
                    let ep = endpoint_by_ref(&mut api, &endpoint).await?;
                    let reboot = match reboot.as_str() {
                        "if-required" => RebootPolicy::IfRequired,
                        "always" => RebootPolicy::Always,
                        _ => RebootPolicy::Never,
                    };
                    let req = api.req(InstallUpdatesRequest {
                        endpoint_id: ep.id,
                        security_only: security,
                        reboot: reboot as i32,
                    });
                    let r = api
                        .client
                        .install_updates(req)
                        .await
                        .map_err(status)?
                        .into_inner();
                    if !wait {
                        println!("{}", update_install_details(r, json));
                        return Ok(ExitCode::SUCCESS);
                    }
                    return wait_for_update_install(&mut api, r.id, json).await;
                }
                UpdatesCmd::Installs { endpoint } => {
                    let endpoint_id = match endpoint {
                        Some(e) => Some(endpoint_by_ref(&mut api, &e).await?.id),
                        None => None,
                    };
                    let req = api.req(ListUpdateInstallsRequest {
                        endpoint_id,
                        page_size: 50,
                        page_token: String::new(),
                    });
                    let r = api
                        .client
                        .list_update_installs(req)
                        .await
                        .map_err(status)?
                        .into_inner();
                    let mut t = Table::new(&[
                        "id",
                        "created",
                        "endpoint",
                        "operator",
                        "selection",
                        "status",
                    ]);
                    // The text table has one Reboot column; JSON carries the four fields.
                    if json {
                        t.headers.extend([
                            "reboot",
                            "reboot_state",
                            "reboot_state_at",
                            "reboot_error",
                        ]);
                    } else {
                        t.headers.push("reboot");
                    }
                    for u in r.update_installs {
                        let never = u.reboot != RebootPolicy::IfRequired as i32
                            && u.reboot != RebootPolicy::Always as i32;
                        let state = reboot_state_text(u.reboot_state);
                        let mut row = vec![
                            u.id,
                            time(u.created_at.as_ref()),
                            u.endpoint_hostname,
                            u.operator_username,
                            selection_text(u.selection),
                            update_install_status_text(u.status),
                        ];
                        if json {
                            row.extend([
                                reboot_policy_text(u.reboot),
                                state,
                                time(u.reboot_state_at.as_ref()),
                                u.reboot_error,
                            ]);
                        } else {
                            row.push(if never || state.is_empty() {
                                "—".into()
                            } else {
                                state
                            });
                        }
                        t.row(row);
                    }
                    println!("{}", t.render(json));
                }
                UpdatesCmd::Holds {
                    endpoint,
                    environment,
                    all,
                } => {
                    let endpoint_id = match endpoint {
                        Some(e) => Some(endpoint_by_ref(&mut api, &e).await?.id),
                        None => None,
                    };
                    let environment = match environment {
                        Some(e) => Some(environment_id(&mut api, &e).await?),
                        None => None,
                    };
                    let inherits = endpoint_id.is_some();
                    let req = api.req(ListHoldsRequest {
                        environment_id: environment,
                        endpoint_id,
                        include_ended: all,
                    });
                    let r = api
                        .client
                        .list_holds(req)
                        .await
                        .map_err(status)?
                        .into_inner();
                    let mut t = Table::new(&[
                        "id", "scope", "os", "match", "note", "until", "by", "created", "ended",
                    ]);
                    for h in r.holds {
                        let scope = if h.endpoint_id.is_some() {
                            "endpoint"
                        } else if inherits {
                            "environment (inherited)"
                        } else {
                            "environment"
                        };
                        let os = HoldOs::try_from(h.os).unwrap_or(HoldOs::Unspecified);
                        t.row(vec![
                            h.id,
                            scope.into(),
                            os.as_str_name()
                                .trim_start_matches("HOLD_OS_")
                                .to_lowercase(),
                            safe(&h.r#match),
                            safe(&h.note),
                            time(h.expires_at.as_ref()),
                            h.created_by,
                            time(h.created_at.as_ref()),
                            time(h.ended_at.as_ref()),
                        ]);
                    }
                    println!("{}", t.render(json));
                }
                UpdatesCmd::Hold { command } => {
                    let hold = match command {
                        HoldCmd::Add {
                            endpoint,
                            environment,
                            pattern,
                            os,
                            note,
                            until,
                        } => {
                            let expires_at = until.as_deref().map(parse_until).transpose()?;
                            let endpoint_id = match endpoint {
                                Some(e) => Some(endpoint_by_ref(&mut api, &e).await?.id),
                                None => None,
                            };
                            let environment = match environment {
                                Some(e) => Some(environment_id(&mut api, &e).await?),
                                None => None,
                            };
                            let req = api.req(CreateHoldRequest {
                                environment_id: environment,
                                endpoint_id,
                                os: match os {
                                    HoldOsArg::Apt => HoldOs::Apt,
                                    HoldOsArg::Dnf => HoldOs::Dnf,
                                    HoldOsArg::Windows => HoldOs::Windows,
                                } as i32,
                                r#match: pattern,
                                note,
                                expires_at: expires_at.map(|t| prost_types::Timestamp {
                                    seconds: t.timestamp(),
                                    nanos: 0,
                                }),
                            });
                            api.client.create_hold(req).await
                        }
                        HoldCmd::Remove { id } => {
                            let req = api.req(RemoveHoldRequest { id });
                            api.client.remove_hold(req).await
                        }
                    }
                    .map_err(status)?
                    .into_inner();
                    println!("{}", details(&[("id", hold.id)], json));
                }
            }
        }
        Cmd::Operator {
            command:
                OperatorCmd::Add {
                    username,
                    email,
                    password_stdin,
                },
        } => {
            let mut api = Api::from_saved().await?;
            let password = password(password_stdin, &format!("Password for {username}: "))?;
            let req = api.req(AddOperatorRequest {
                username: username.clone(),
                password,
                email,
            });
            let r = api
                .client
                .add_operator(req)
                .await
                .map_err(status)?
                .into_inner();
            println!("Added Operator {username} ({})", r.operator_id);
        }
        Cmd::Operator {
            command: OperatorCmd::Email { username, email },
        } => {
            let mut api = Api::from_saved().await?;
            let req = api.req(SetOperatorEmailRequest {
                username: username.clone(),
                email,
            });
            api.client.set_operator_email(req).await.map_err(status)?;
            println!("Set the email address of {username}");
        }
        Cmd::Operator {
            command: OperatorCmd::List,
        } => {
            let mut api = Api::from_saved().await?;
            let req = api.req(ListOperatorsRequest {});
            let r = api
                .client
                .list_operators(req)
                .await
                .map_err(status)?
                .into_inner();
            let names: std::collections::HashMap<_, _> = environments(&mut api)
                .await?
                .into_iter()
                .map(|e| (e.id, e.name))
                .collect();
            let mut t = Table::new(&["username", "email", "admin", "disabled", "environments"]);
            for o in r.operators {
                let envs: Vec<_> = o
                    .environment_ids
                    .iter()
                    .map(|id| names.get(id).unwrap_or(id).as_str())
                    .collect();
                t.row(vec![
                    o.username,
                    o.email.unwrap_or_default(),
                    o.is_admin.to_string(),
                    o.disabled.to_string(),
                    envs.join(", "),
                ]);
            }
            println!("{}", t.render(json));
        }
        Cmd::Operator {
            command: OperatorCmd::Password,
        } => {
            let mut api = Api::from_saved().await?;
            let current_password = password(false, "Current password: ")?;
            let new_password = password(false, "New password: ")?;
            let req = api.req(ChangePasswordRequest {
                current_password,
                new_password,
            });
            api.client.change_password(req).await.map_err(status)?;
            println!("Changed your password; your other sign-in sessions have ended");
        }
        Cmd::Operator {
            command: OperatorCmd::ResetPassword { username },
        } => {
            let mut api = Api::from_saved().await?;
            let new_password = password(false, &format!("New password for {username}: "))?;
            let req = api.req(ResetPasswordRequest {
                username: username.clone(),
                new_password,
            });
            api.client.reset_password(req).await.map_err(status)?;
            println!(
                "Reset the password of {username}; their sign-in sessions have ended. If that was you, run valencermm login again."
            );
        }
        Cmd::Operator {
            command: OperatorCmd::Disable { username },
        } => {
            let mut api = Api::from_saved().await?;
            let req = api.req(DisableOperatorRequest {
                username: username.clone(),
            });
            api.client.disable_operator(req).await.map_err(status)?;
            println!("Disabled {username}; their sign-in sessions have ended.");
        }
        Cmd::Operator {
            command: OperatorCmd::Enable { username },
        } => {
            let mut api = Api::from_saved().await?;
            let req = api.req(EnableOperatorRequest {
                username: username.clone(),
            });
            api.client.enable_operator(req).await.map_err(status)?;
            println!("Enabled {username}.");
        }
        Cmd::Operator {
            command: OperatorCmd::Admin { command },
        } => {
            let (username, is_admin) = match command {
                AdminCmd::Add { username } => (username, true),
                AdminCmd::Remove { username } => (username, false),
            };
            let mut api = Api::from_saved().await?;
            let req = api.req(SetAdminRequest {
                username: username.clone(),
                is_admin,
            });
            api.client.set_admin(req).await.map_err(status)?;
            let verb = if is_admin { "Added" } else { "Removed" };
            println!(
                "{verb} {username} {} the Admin group",
                if is_admin { "to" } else { "from" }
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Polls until the Command finishes, prints its output, and returns its exit code.
async fn wait_for(api: &mut Api, id: String, json: bool) -> anyhow::Result<ExitCode> {
    loop {
        let c = api
            .client
            .get_command(api.req(GetCommandRequest { id: id.clone() }))
            .await
            .map_err(status)?
            .into_inner();
        if c.status == CommandStatus::OutcomeUnknown as i32 {
            anyhow::bail!(
                "Command {id}: outcome unknown (no result arrived; the Agent may have restarted)"
            );
        }
        if let Some(r) = c
            .result
            .filter(|_| c.status == CommandStatus::Completed as i32)
        {
            if json {
                println!(
                    "{}",
                    details(
                        &[
                            ("id", id),
                            ("exit", exit_text(&r)),
                            ("stdout", String::from_utf8_lossy(&r.stdout).into_owned()),
                            ("stderr", String::from_utf8_lossy(&r.stderr).into_owned()),
                        ],
                        true,
                    )
                );
            } else {
                use std::io::Write;
                std::io::stdout().write_all(&r.stdout)?;
                std::io::stderr().write_all(&r.stderr)?;
                if r.truncated {
                    eprintln!("[valencermm: output was cut off at 1 MiB per stream]");
                }
                if r.timed_out {
                    eprintln!("[valencermm: timed out; the Command was killed]");
                }
            }
            // 124 for a timeout, like `timeout(1)`; 1 if killed without an exit code.
            let code = match (r.timed_out, r.exit_code) {
                (true, _) => 124,
                (false, Some(code)) => code.clamp(0, 255),
                (false, None) => 1,
            };
            return Ok(ExitCode::from(code as u8));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Polls until the Update Install ends (and, with a reboot policy, its reboot state settles),
/// prints it with each Update's result, and exits 0 only if it Succeeded and did not fail to
/// reboot or come back.
async fn wait_for_update_install(
    api: &mut Api,
    id: String,
    json: bool,
) -> anyhow::Result<ExitCode> {
    loop {
        let r = api
            .client
            .get_update_install(api.req(GetUpdateInstallRequest { id: id.clone() }))
            .await
            .map_err(status)?
            .into_inner();
        let unfinished = [UpdateInstallStatus::Requested, UpdateInstallStatus::Running];
        if unfinished.iter().any(|s| *s as i32 == r.status) || !reboot_settled(&r) {
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        }
        let ok = wait_succeeded(&r);
        println!("{}", update_install_details(r, json));
        return Ok(if ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }
}

/// False while an ended install with a reboot policy has no final reboot state yet. Only
/// Succeeded installs wait: the Server sets a reboot state for a Failed outcome only if the
/// Agent decided one, so waiting on a Failed install could hang.
fn reboot_settled(r: &UpdateInstallRecord) -> bool {
    let policy = RebootPolicy::try_from(r.reboot).unwrap_or(RebootPolicy::Never);
    if policy == RebootPolicy::Never || r.status != UpdateInstallStatus::Succeeded as i32 {
        return true;
    }
    !matches!(
        UpdateInstallRebootState::try_from(r.reboot_state),
        Ok(UpdateInstallRebootState::Unspecified | UpdateInstallRebootState::Rebooting) | Err(_)
    )
}

/// The `--wait` exit decision for an ended, settled install.
fn wait_succeeded(r: &UpdateInstallRecord) -> bool {
    let policy = RebootPolicy::try_from(r.reboot).unwrap_or(RebootPolicy::Never);
    let bad_reboot = policy != RebootPolicy::Never
        && matches!(
            UpdateInstallRebootState::try_from(r.reboot_state),
            Ok(UpdateInstallRebootState::NotBack | UpdateInstallRebootState::RebootFailed)
        );
    r.status == UpdateInstallStatus::Succeeded as i32 && !bad_reboot
}

fn reboot_policy_text(policy: i32) -> String {
    match RebootPolicy::try_from(policy) {
        Ok(RebootPolicy::IfRequired) => "if-required",
        Ok(RebootPolicy::Always) => "always",
        _ => "never",
    }
    .into()
}

/// Empty when the Server has not set a state.
fn reboot_state_text(state: i32) -> String {
    match UpdateInstallRebootState::try_from(state) {
        Ok(UpdateInstallRebootState::NotNeeded) => "not needed",
        Ok(UpdateInstallRebootState::Unknown) => "unknown",
        Ok(UpdateInstallRebootState::Rebooting) => "rebooting",
        Ok(UpdateInstallRebootState::RebootFailed) => "reboot failed",
        Ok(UpdateInstallRebootState::Back) => "back",
        Ok(UpdateInstallRebootState::NotBack) => "not back",
        Ok(UpdateInstallRebootState::RebootDeferred) => "reboot deferred",
        _ => "",
    }
    .into()
}

fn update_install_details(r: UpdateInstallRecord, json: bool) -> String {
    let results = r
        .results
        .iter()
        .map(|u| {
            let status = match UpdateResultStatus::try_from(u.status) {
                Ok(UpdateResultStatus::Installed) => "installed".into(),
                Ok(UpdateResultStatus::Failed) => match u.exit_code {
                    Some(code) => format!("failed (exit code {code})"),
                    None => "failed".into(),
                },
                Ok(UpdateResultStatus::NotPending) => "not pending".into(),
                Ok(UpdateResultStatus::Held) => "held".into(),
                Ok(UpdateResultStatus::BlockedByHold) => "blocked by hold".into(),
                _ => "unknown".into(),
            };
            format!("{}: {status}", u.package)
        })
        .collect::<Vec<_>>()
        .join("\n");
    details(
        &[
            ("id", r.id),
            ("endpoint", r.endpoint_hostname),
            ("operator", r.operator_username),
            ("selection", selection_text(r.selection)),
            ("status", update_install_status_text(r.status)),
            ("created", time(r.created_at.as_ref())),
            ("finished", time(r.finished_at.as_ref())),
            ("reboot", reboot_policy_text(r.reboot)),
            ("reboot state", reboot_state_text(r.reboot_state)),
            ("reboot state at", time(r.reboot_state_at.as_ref())),
            ("reboot error", r.reboot_error),
            ("held", r.held.join(", ")),
            ("updates", results),
        ],
        json,
    )
}

fn selection_text(selection: i32) -> String {
    match UpdateSelection::try_from(selection) {
        Ok(UpdateSelection::Security) => "security",
        Ok(UpdateSelection::All) => "all",
        _ => "unknown",
    }
    .into()
}

fn update_install_status_text(status: i32) -> String {
    match UpdateInstallStatus::try_from(status) {
        Ok(UpdateInstallStatus::Requested) => "requested",
        Ok(UpdateInstallStatus::Running) => "running",
        Ok(UpdateInstallStatus::Succeeded) => "succeeded",
        Ok(UpdateInstallStatus::Failed) => "failed",
        Ok(UpdateInstallStatus::Interrupted) => "interrupted",
        Ok(UpdateInstallStatus::RejectedBusy) => "rejected (busy)",
        Ok(UpdateInstallStatus::SkippedOffline) => "skipped (offline)",
        _ => "unknown",
    }
    .into()
}

async fn environments(api: &mut Api) -> anyhow::Result<Vec<Environment>> {
    let mut all = Vec::new();
    let mut page_token = String::new();
    loop {
        let req = api.req(ListEnvironmentsRequest {
            page_size: 0,
            page_token,
        });
        let r = api
            .client
            .list_environments(req)
            .await
            .map_err(status)?
            .into_inner();
        all.extend(r.environments);
        if r.next_page_token.is_empty() {
            return Ok(all);
        }
        page_token = r.next_page_token;
    }
}

/// An Environment given by name or id.
async fn environment_id(api: &mut Api, name_or_id: &str) -> anyhow::Result<String> {
    environments(api)
        .await?
        .into_iter()
        .find(|e| e.id == name_or_id || e.name == name_or_id)
        .map(|e| e.id)
        .ok_or_else(|| anyhow::anyhow!("no Environment named {name_or_id:?}"))
}

async fn endpoints(api: &mut Api, filter: ListEndpointsRequest) -> anyhow::Result<Vec<Endpoint>> {
    let mut all = Vec::new();
    let mut page_token = String::new();
    loop {
        let req = api.req(ListEndpointsRequest {
            page_token,
            ..filter.clone()
        });
        let r = api
            .client
            .list_endpoints(req)
            .await
            .map_err(status)?
            .into_inner();
        all.extend(r.endpoints);
        if r.next_page_token.is_empty() {
            return Ok(all);
        }
        page_token = r.next_page_token;
    }
}

/// An Endpoint given by id, or by a hostname that only one Endpoint has.
async fn endpoint_by_ref(api: &mut Api, id_or_hostname: &str) -> anyhow::Result<Endpoint> {
    if uuid::Uuid::parse_str(id_or_hostname).is_ok() {
        let req = api.req(GetEndpointRequest {
            id: id_or_hostname.to_owned(),
        });
        return Ok(api
            .client
            .get_endpoint(req)
            .await
            .map_err(status)?
            .into_inner());
    }
    let mut matches: Vec<Endpoint> = endpoints(api, ListEndpointsRequest::default())
        .await?
        .into_iter()
        .filter(|e| e.hostname == id_or_hostname)
        .collect();
    match matches.len() {
        0 => anyhow::bail!("no Endpoint with hostname {id_or_hostname:?}"),
        1 => Ok(matches.remove(0)),
        _ => anyhow::bail!(
            "{} Endpoints have hostname {id_or_hostname:?}; use an id: {}",
            matches.len(),
            matches
                .iter()
                .map(|e| e.id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// The Compliance state as a word; empty without Compliance or with an unspecified state.
fn compliance_state(e: &Endpoint) -> String {
    match e
        .compliance
        .as_ref()
        .map(|c| ComplianceState::try_from(c.state))
    {
        Some(Ok(ComplianceState::Compliant)) => "Compliant",
        Some(Ok(ComplianceState::Behind)) => "Behind",
        Some(Ok(ComplianceState::Unknown)) => "Unknown",
        _ => "",
    }
    .into()
}

fn compliance_reasons(c: &Compliance) -> String {
    c.reasons
        .iter()
        .filter_map(|r| match BehindReason::try_from(*r) {
            Ok(BehindReason::PendingSecurityTooLong) => Some("pending security too long"),
            Ok(BehindReason::ScheduledPatching) => Some("scheduled patching"),
            Ok(BehindReason::ListStale) => Some("list stale"),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The instant as local time in the IANA timezone `tz` (UTC when it isn't one), `-` when absent.
fn local_time(ts: Option<&prost_types::Timestamp>, tz: &str) -> String {
    let tz: chrono_tz::Tz = tz.parse().unwrap_or(chrono_tz::UTC);
    ts.and_then(|t| chrono::DateTime::from_timestamp(t.seconds, t.nanos.max(0) as u32))
        .map(|t| t.with_timezone(&tz).format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| "-".into())
}

/// The "next window" and "last scheduled result" fields.
fn scheduled_fields(sp: &ScheduledPatching) -> [(&'static str, String); 2] {
    let tz = sp.timezone.as_str();
    let next = match (&sp.next_window, sp.policy_enabled) {
        (Some(w), _) => format!(
            "{} to {} ({tz})",
            local_time(w.start.as_ref(), tz),
            local_time(w.end.as_ref(), tz)
        ),
        (None, false) => "none (update policy off)".into(),
        (None, true) => "none".into(),
    };
    let last = match &sp.last_run {
        None => "none yet".into(),
        Some(r) => {
            let state = match ScheduledRunState::try_from(r.state) {
                Ok(ScheduledRunState::Pending) => "pending".into(),
                Ok(ScheduledRunState::Started) => r
                    .install_status
                    .map(update_install_status_text)
                    .unwrap_or_else(|| "started".into()),
                Ok(ScheduledRunState::Missed) => "missed".into(),
                Ok(ScheduledRunState::MissedBusy) => "missed (busy)".into(),
                _ => "unknown".to_string(),
            };
            format!(
                "{state}, window {}",
                local_time(r.window_start.as_ref(), tz)
            )
        }
    };
    [("next window", next), ("last scheduled result", last)]
}

fn endpoint_fields(e: Endpoint) -> Vec<(&'static str, String)> {
    let state = compliance_state(&e);
    let compliance = e.compliance;
    let scheduled = e.scheduled_patching;
    let inv = e.inventory.unwrap_or_default();
    let os = inv.os.unwrap_or_default();
    let cpu = inv.cpu.unwrap_or_default();
    let updates = inv.updates.unwrap_or_default();
    let count = |n: Option<u32>| n.map(|n| n.to_string()).unwrap_or_else(|| "unknown".into());
    let ips: Vec<String> = inv
        .interfaces
        .iter()
        .flat_map(|i| i.ipv4.iter().chain(&i.ipv6).cloned())
        .collect();
    let mut fields = vec![
        ("hostname", e.hostname),
        ("id", e.id),
        ("online", yes_no(e.online)),
        ("revoked", yes_no(e.revoked)),
        ("tags", e.tags.join(", ")),
        ("watched services added", e.watched_services_add.join(", ")),
        (
            "watched services excluded",
            e.watched_services_exclude.join(", "),
        ),
        ("watched services", e.watched_services.join(", ")),
        ("last seen", time(e.last_seen_at.as_ref())),
        ("paired", time(e.paired_at.as_ref())),
        ("os", format!("{} ({})", os.name, os.family)),
        (
            "virtualization",
            os.virt_system.unwrap_or_else(|| "unknown".into()),
        ),
        ("timezone", inv.timezone),
        (
            "cpu",
            format!(
                "{} ({} cores, {} threads)",
                cpu.brand, cpu.core_count, cpu.thread_count
            ),
        ),
        ("memory", bytes(inv.memory_total_bytes)),
        (
            "disks",
            inv.disks
                .iter()
                .map(|d| format!("{} {}", d.mount_point, bytes(d.total_bytes)))
                .collect::<Vec<_>>()
                .join(", "),
        ),
        ("ip addresses", ips.join(", ")),
        (
            "updates",
            format!(
                "{} regular, {} security",
                count(updates.regular),
                count(updates.security)
            ),
        ),
        (
            "agent version",
            if e.agent_version.is_empty() {
                inv.agent_version
            } else {
                e.agent_version
            },
        ),
        ("agent target", e.agent_target),
        (
            "reboot required",
            match e.reboot_required.map(RebootRequired::try_from) {
                Some(Ok(RebootRequired::Yes)) => "yes",
                Some(Ok(RebootRequired::No)) => "no",
                _ => "unknown",
            }
            .into(),
        ),
        (
            "reboot required since",
            time(e.reboot_required_since.as_ref()),
        ),
    ];
    if let Some(c) = &compliance {
        fields.push(("compliance", state));
        fields.push(("compliance reasons", compliance_reasons(c)));
        if c.behind_since.is_some() {
            fields.push(("behind since", time(c.behind_since.as_ref())));
        }
        fields.push(("held updates", c.held_count.to_string()));
        fields.push(("last check failed", yes_no(c.last_check_failed)));
    }
    if let Some(sp) = &scheduled {
        fields.extend(scheduled_fields(sp));
    }
    if let Some(u) = e.latest_agent_update {
        let mut text = format!(
            "{} {} ({})",
            u.version,
            agent_update_status_text(u.status),
            time(u.created_at.as_ref())
        );
        if !u.error.is_empty() {
            text.push_str(&format!(": {}", u.error));
        }
        fields.push(("agent update", text));
    }
    fields
}

fn agent_update_status_text(status: i32) -> String {
    match AgentUpdateStatus::try_from(status) {
        Ok(AgentUpdateStatus::Pending) => "pending",
        Ok(AgentUpdateStatus::Succeeded) => "succeeded",
        Ok(AgentUpdateStatus::Failed) => "failed",
        _ => "unknown",
    }
    .into()
}

fn agent_updates_table(updates: Vec<AgentUpdateRecord>, json: bool) -> String {
    let mut t = Table::new(&[
        "id", "created", "endpoint", "operator", "from", "to", "status", "error",
    ]);
    for u in updates {
        t.row(vec![
            u.id,
            time(u.created_at.as_ref()),
            u.endpoint_hostname,
            u.operator_username,
            u.from_version,
            u.version,
            agent_update_status_text(u.status),
            u.error,
        ]);
    }
    t.render(json)
}

fn exit_text(r: &valencermm_proto::common::v1::CommandResult) -> String {
    match (r.timed_out, r.exit_code) {
        (true, _) => "timed out".into(),
        (false, Some(c)) => c.to_string(),
        (false, None) => "killed".into(),
    }
}

fn status_text(status: i32) -> String {
    match CommandStatus::try_from(status) {
        Ok(CommandStatus::Dispatched) => "running",
        Ok(CommandStatus::Completed) => "completed",
        Ok(CommandStatus::OutcomeUnknown) => "outcome unknown",
        _ => "unknown",
    }
    .into()
}

fn yes_no(b: bool) -> String {
    if b { "yes" } else { "no" }.into()
}

/// The Server's error message, without tonic's wrapping.
fn status(s: Status) -> anyhow::Error {
    anyhow::anyhow!("{} ({:?})", s.message(), s.code())
}

/// `status`, but a denied Environment gets a plain message. For the Alert, Notification and
/// software commands.
fn access(s: Status) -> anyhow::Error {
    if s.code() == tonic::Code::PermissionDenied {
        anyhow::anyhow!("You don't have access to that Environment.")
    } else {
        status(s)
    }
}

fn list_alerts_request(
    environment_id: Option<String>,
    kind: Option<AlertKindArg>,
    severity: Option<AlertSeverityArg>,
    include_resolved: bool,
    include_snoozed: bool,
    page_token: String,
) -> ListAlertsRequest {
    ListAlertsRequest {
        environment_id,
        severity: severity.map(|s| AlertSeverity::from(s) as i32),
        kind: kind.map(|k| AlertKind::from(k) as i32),
        include_snoozed,
        include_resolved,
        page_token,
        ..Default::default()
    }
}

fn prompt(label: &str) -> anyhow::Result<String> {
    use std::io::Write;
    print!("{label}");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

fn password(from_stdin: bool, label: &str) -> anyhow::Result<String> {
    if from_stdin {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        Ok(s.trim_end_matches(['\r', '\n']).to_owned())
    } else {
        Ok(rpassword::prompt_password(label)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        parse_cli(
            std::iter::once("valencermm")
                .chain(args.iter().copied())
                .map(Into::into),
        )
    }

    #[test]
    fn endpoint_alerts_flags() {
        assert!(parse(&["endpoint", "alerts", "h"]).is_ok());
        assert!(parse(&[
            "endpoint",
            "alerts",
            "h",
            "--cpu",
            "80",
            "--offline-minutes",
            "10"
        ])
        .is_ok());
        assert!(parse(&["endpoint", "alerts", "h", "--clear", "cpu", "--clear", "disk"]).is_ok());
        assert!(parse(&["endpoint", "alerts", "h", "--cpu", "80", "--clear", "cpu"]).is_err());
        assert!(parse(&["endpoint", "alerts", "h", "--cpu", "80", "--clear", "disk"]).is_ok());
        assert!(parse(&["endpoint", "alerts", "h", "--clear", "bogus"]).is_err());
        for ok in ["0", "50", "99"] {
            assert!(parse(&["endpoint", "alerts", "h", "--cpu", ok]).is_ok());
        }
        for bad in ["49", "100", "7", "x", "5.5"] {
            assert!(parse(&["endpoint", "alerts", "h", "--memory", bad]).is_err());
            assert!(parse(&["endpoint", "alerts", "h", "--disk", bad]).is_err());
        }
    }

    #[test]
    fn alert_settings_request_changes_only_given() {
        let e = Endpoint {
            id: "e1".into(),
            alerts_enabled: false,
            offline_threshold_minutes: Some(30),
            cpu_threshold_percent: Some(90),
            memory_threshold_percent: Some(70),
            disk_threshold_percent: None,
            ..Default::default()
        };
        let r = alert_settings_request(&e, None, Some(80), None, None, &[]);
        assert_eq!(r.endpoint_id, "e1");
        assert!(!r.alerts_enabled);
        assert_eq!(r.offline_threshold_minutes, Some(30));
        assert_eq!(r.cpu_threshold_percent, Some(80));
        assert_eq!(r.memory_threshold_percent, Some(70));
        assert_eq!(r.disk_threshold_percent, None);
        let r = alert_settings_request(&e, None, None, Some(0), Some(60), &[ThresholdKind::Cpu]);
        assert_eq!(r.cpu_threshold_percent, None);
        assert_eq!(r.memory_threshold_percent, Some(0));
        assert_eq!(r.disk_threshold_percent, Some(60));
        assert_eq!(r.offline_threshold_minutes, Some(30));
    }

    #[test]
    fn alert_threshold_fields_show_source() {
        let e = Endpoint {
            cpu_threshold_percent: Some(0),
            ..Default::default()
        };
        let env = Environment {
            offline_threshold_minutes: 15,
            memory_threshold_percent: 85,
            ..Default::default()
        };
        let f = alert_threshold_fields(&e, &env);
        assert_eq!(f[0].1, "15 minutes (Environment)");
        assert_eq!(f[1].1, "off (Endpoint)");
        assert_eq!(f[2].1, "85% (Environment)");
        assert_eq!(f[3].1, "off (Environment)");
    }

    #[test]
    fn run_script_flags() {
        assert!(parse(&["run", "h", "--script", "x"]).is_ok());
        assert!(parse(&["run", "--environment", "e", "--script", "x"]).is_ok());
        assert!(parse(&["run", "h", "--script", "x", "-c", "y"]).is_err());
        assert!(parse(&["run", "h", "--script", "x", "--interpreter", "sh"]).is_err());
        assert!(parse(&["run", "h", "--script", "x", "-f", "y"]).is_err());
        assert!(parse(&["run", "h"]).is_err());
        assert!(parse(&["script", "add", "n", "--interpreter", "sh", "-c", "true"]).is_ok());
    }

    #[test]
    fn watch_service_flags_parse() {
        assert!(parse(&["env", "watch-services", "Home"]).is_ok());
        assert!(parse(&[
            "env",
            "watch-services",
            "Home",
            "--watch-service",
            "nginx",
            "--watch-service",
            "sshd.service"
        ])
        .is_ok());
        assert!(parse(&["env", "watch-services", "Home", "--clear-watch-services"]).is_ok());
        assert!(parse(&[
            "env",
            "watch-services",
            "Home",
            "--clear-watch-services",
            "--watch-service",
            "nginx"
        ])
        .is_err());
        assert!(parse(&["alert", "list", "--kind", "service-down"]).is_ok());
    }

    #[test]
    fn alert_and_notification_commands_parse() {
        assert!(parse(&["alert", "list"]).is_ok());
        assert!(parse(&[
            "alert",
            "list",
            "--environment",
            "Home",
            "--kind",
            "disk-almost-full",
            "--severity",
            "warning",
            "--include-resolved",
            "--include-snoozed"
        ])
        .is_ok());
        assert!(parse(&["alert", "list", "--kind", "bogus"]).is_err());
        assert!(parse(&["alert", "list", "--severity", "bogus"]).is_err());
        assert!(parse(&["alert", "resolve", "a1"]).is_ok());
        assert!(parse(&["alert", "snooze", "a1"]).is_ok());
        assert!(parse(&["alert", "snooze", "a1", "--duration", "1h"]).is_err());
        assert!(parse(&["alert", "note", "a1", "looking into it"]).is_ok());
        assert!(parse(&["alert", "note", "a1"]).is_err());
        assert!(parse(&["notification", "list", "--unread"]).is_ok());
        assert!(parse(&["notification", "read"]).is_err());
        assert!(parse(&["notification", "read", "n1", "--all"]).is_err());
        assert!(parse(&["notification", "read", "n1"]).is_ok());
        assert!(parse(&["notification", "read", "--all"]).is_ok());
        assert!(parse(&["endpoint", "software", "host", "--name", "Fire"]).is_ok());
        assert!(parse(&["--json", "endpoint", "software", "host"]).is_ok());
        assert!(parse(&["software", "search", "ssl"]).is_ok());
        assert!(parse(&[
            "software",
            "search",
            "ssl",
            "--version",
            "3.0",
            "--environment",
            "lab"
        ])
        .is_ok());
        assert!(parse(&["software", "search"]).is_err());
        assert!(parse(&["software", "search", "ssl", "--by-version"]).is_ok());
        assert!(parse(&[
            "software",
            "search",
            "ssl",
            "--by-version",
            "--version",
            "1"
        ])
        .is_err());
    }

    #[test]
    fn alert_list_flags_fill_the_request() {
        let r = list_alerts_request(None, None, None, false, false, String::new());
        assert!(!r.include_resolved && !r.include_snoozed);
        assert_eq!((r.environment_id, r.kind, r.severity), (None, None, None));
        let r = list_alerts_request(
            Some("e1".into()),
            Some(AlertKindArg::HighCpu),
            Some(AlertSeverityArg::Error),
            true,
            true,
            "tok".into(),
        );
        assert!(r.include_resolved && r.include_snoozed);
        assert_eq!(r.environment_id.as_deref(), Some("e1"));
        assert_eq!(r.kind, Some(AlertKind::HighCpu as i32));
        assert_eq!(r.severity, Some(AlertSeverity::Error as i32));
        assert_eq!(r.page_token, "tok");
    }

    #[test]
    fn permission_denied_has_a_plain_message() {
        let e = access(Status::permission_denied("nope"));
        assert_eq!(e.to_string(), "You don't have access to that Environment.");
        assert_eq!(
            access(Status::not_found("gone")).to_string(),
            "gone (NotFound)"
        );
    }

    #[test]
    fn reboot_deferred_has_text() {
        assert_eq!(
            reboot_state_text(UpdateInstallRebootState::RebootDeferred as i32),
            "reboot deferred"
        );
    }

    #[test]
    fn policy_json_is_typed() {
        let p = UpdatePolicy {
            enabled: true,
            days: vec![1, 3],
            start_time: "02:00".into(),
            length_hours: 3,
            behind_days: 14,
            behind_windows: 2,
            stale_days: 7,
            ..Default::default()
        };
        let v: serde_json::Value = serde_json::from_str(&render_policy(&p, None, true)).unwrap();
        assert_eq!(v["enabled"], true);
        assert_eq!(v["length_hours"], 3);
        assert_eq!(v["behind_days"], 14);
        assert_eq!(v["behind_windows"], 2);
        assert_eq!(v["stale_days"], 7);
        assert_eq!(v["days"], "mon,wed");
        assert_eq!(v["start"], "02:00");
        assert!(render_policy(&p, None, false).contains("enabled         true"));
    }

    #[test]
    fn policy_status_lines() {
        let key = Some(WindowKey {
            local_date: "2026-03-10".into(),
            start_time: "02:00".into(),
        });
        let on = UpdatePolicy {
            enabled: true,
            ..Default::default()
        };
        let off = UpdatePolicy::default();
        let none = UpdatePolicyStatus::default();
        let human = render_policy(&off, Some(&none), false);
        assert!(human.contains("Update policy is off") && human.contains("No window closed yet"));
        assert!(!human.contains("in_progress"));
        let human = render_policy(&on, Some(&none), false);
        assert!(human.contains("No upcoming window"));
        let v: serde_json::Value =
            serde_json::from_str(&render_policy(&on, Some(&none), true)).unwrap();
        assert!(v["next_window"].is_null() && v["last_rollup"].is_null());
        assert!(v["in_progress"].is_null() && v["enabled"] == true);
        let st = UpdatePolicyStatus {
            enabled: true,
            next_window: key.clone(),
            last_closed: Some(WindowRollup {
                key: key.clone(),
                succeeded: 40,
                failed: 1,
                interrupted: 2,
                missed: 3,
                missed_busy: 4,
                in_progress: 0,
            }),
            in_progress: Some(WindowRollup {
                key,
                succeeded: 12,
                in_progress: 1,
                missed_busy: 2,
                ..Default::default()
            }),
        };
        let v: serde_json::Value =
            serde_json::from_str(&render_policy(&on, Some(&st), true)).unwrap();
        assert_eq!(v["next_window"], "Next window: Tue 02:00");
        assert_eq!(
            v["last_rollup"],
            "Tue 02:00 window: 40 succeeded, 3 missed, 1 failed, 2 interrupted, 4 missed (busy)"
        );
        assert_eq!(
            v["in_progress"],
            "Tue 02:00 window (in progress): 12 succeeded, 0 failed, 1 in progress, 2 missed (busy)"
        );
        assert!(render_policy(&on, Some(&st), false).contains("Next window: Tue 02:00"));
    }

    fn install(
        reboot: RebootPolicy,
        status: UpdateInstallStatus,
        state: i32,
    ) -> UpdateInstallRecord {
        UpdateInstallRecord {
            reboot: reboot as i32,
            status: status as i32,
            reboot_state: state,
            ..Default::default()
        }
    }

    #[test]
    fn wait_decision_follows_the_reboot_state() {
        use UpdateInstallRebootState as S;
        let ok = UpdateInstallStatus::Succeeded;
        for (state, settled, exit_ok) in [
            (S::NotNeeded, true, true),
            (S::Back, true, true),
            (S::Unknown, true, true),
            (S::NotBack, true, false),
            (S::RebootFailed, true, false),
            (S::Rebooting, false, true),
            (S::Unspecified, false, true),
        ] {
            let r = install(RebootPolicy::IfRequired, ok, state as i32);
            assert_eq!(reboot_settled(&r), settled, "{state:?}");
            if settled {
                assert_eq!(wait_succeeded(&r), exit_ok, "{state:?}");
            }
        }
        // Never ignores the reboot state.
        let r = install(RebootPolicy::Never, ok, S::NotBack as i32);
        assert!(reboot_settled(&r) && wait_succeeded(&r));
        let r = install(RebootPolicy::Never, ok, S::Unspecified as i32);
        assert!(reboot_settled(&r));
        // Installs that cannot reboot do not wait, and never exit zero.
        for status in [
            UpdateInstallStatus::Interrupted,
            UpdateInstallStatus::RejectedBusy,
            UpdateInstallStatus::SkippedOffline,
            UpdateInstallStatus::Failed,
        ] {
            let r = install(RebootPolicy::Always, status, S::Unspecified as i32);
            assert!(reboot_settled(&r) && !wait_succeeded(&r));
        }
    }

    #[test]
    fn held_results_and_keys_in_details() {
        let result = |package: &str, status: UpdateResultStatus| {
            valencermm_proto::common::v1::UpdateResult {
                package: package.into(),
                status: status as i32,
                exit_code: None,
            }
        };
        let r = UpdateInstallRecord {
            held: vec!["openssl".into(), "kb5034441".into()],
            results: vec![
                result("openssl", UpdateResultStatus::Held),
                result("curl", UpdateResultStatus::BlockedByHold),
            ],
            ..Default::default()
        };
        let text = update_install_details(r, false);
        assert!(text.contains("openssl: held"), "{text}");
        assert!(text.contains("curl: blocked by hold"), "{text}");
        assert!(text.contains("openssl, kb5034441"), "{text}");
    }

    #[test]
    fn endpoint_list_filters_and_tag_command() {
        assert!(parse(&["endpoint", "list", "--online", "--offline"]).is_err());
        assert!(
            parse(&["endpoint", "list", "--search", "x", "--os", "linux", "--tag", "db"]).is_ok()
        );
        assert!(parse(&["endpoint", "tag", "web-01", "add", "db"]).is_ok());
        assert!(parse(&["endpoint", "tag", "web-01", "rm", "db"]).is_ok());
        assert!(parse(&["endpoint", "tag", "web-01", "x", "db"]).is_err());
    }

    #[test]
    fn reboot_keys_in_details_and_endpoint_fields() {
        let r = install(
            RebootPolicy::Always,
            UpdateInstallStatus::Succeeded,
            UpdateInstallRebootState::NotBack as i32,
        );
        let v: serde_json::Value = serde_json::from_str(&update_install_details(r, true)).unwrap();
        assert_eq!(v["reboot"], "always");
        assert_eq!(v["reboot_state"], "not back");
        assert_eq!(v["reboot_state_at"], time(None));
        assert_eq!(v["reboot_error"], "");
        let get =
            |f: &[(&str, String)], k: &str| f.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone());
        let f = endpoint_fields(Endpoint::default());
        assert_eq!(get(&f, "reboot required").as_deref(), Some("unknown"));
        assert!(get(&f, "reboot required since").is_some());
        let e = Endpoint {
            reboot_required: Some(RebootRequired::Yes as i32),
            ..Default::default()
        };
        assert_eq!(
            get(&endpoint_fields(e), "reboot required").as_deref(),
            Some("yes")
        );
    }

    #[test]
    fn watched_services_in_endpoint_fields() {
        let f = endpoint_fields(Endpoint {
            watched_services_add: vec!["redis".into()],
            watched_services_exclude: vec!["sshd".into()],
            watched_services: vec!["nginx".into(), "redis".into()],
            ..Default::default()
        });
        let get = |k: &str| f.iter().find(|(n, _)| *n == k).unwrap().1.clone();
        assert_eq!(get("watched services added"), "redis");
        assert_eq!(get("watched services excluded"), "sshd");
        assert_eq!(get("watched services"), "nginx, redis");
    }

    #[test]
    fn compliance_in_endpoint_fields() {
        let none = Endpoint::default();
        assert_eq!(compliance_state(&none), "");
        assert!(!endpoint_fields(none)
            .iter()
            .any(|(k, _)| *k == "compliance"));
        let e = Endpoint {
            compliance: Some(Compliance {
                state: ComplianceState::Behind as i32,
                reasons: vec![
                    BehindReason::PendingSecurityTooLong as i32,
                    BehindReason::ScheduledPatching as i32,
                    BehindReason::ListStale as i32,
                ],
                held_count: 2,
                behind_since: Some(prost_types::Timestamp {
                    seconds: 1_700_000_000,
                    nanos: 0,
                }),
                last_check_failed: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(compliance_state(&e), "Behind");
        let f = endpoint_fields(e);
        let get = |k: &str| f.iter().find(|(n, _)| *n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("compliance"), Some("Behind"));
        assert_eq!(
            get("compliance reasons"),
            Some("pending security too long, scheduled patching, list stale")
        );
        assert!(get("behind since").is_some());
        assert_eq!(get("held updates"), Some("2"));
        assert_eq!(get("last check failed"), Some("yes"));
    }

    #[test]
    fn scheduled_patching_in_endpoint_fields() {
        let get = |sp: Option<ScheduledPatching>| {
            endpoint_fields(Endpoint {
                scheduled_patching: sp,
                ..Default::default()
            })
        };
        let value =
            |f: &[(&str, String)], k: &str| f.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone());
        assert_eq!(value(&get(None), "next window"), None);
        let ts = |seconds| Some(prost_types::Timestamp { seconds, nanos: 0 });
        let mut sp = ScheduledPatching {
            timezone: "Pacific/Auckland".into(),
            policy_enabled: false,
            ..Default::default()
        };
        let f = get(Some(sp.clone()));
        assert_eq!(
            value(&f, "next window").as_deref(),
            Some("none (update policy off)")
        );
        assert_eq!(
            value(&f, "last scheduled result").as_deref(),
            Some("none yet")
        );
        // 2023-11-14 22:13:20 UTC is 2023-11-15 11:13 in Auckland (UTC+13).
        sp.policy_enabled = true;
        sp.next_window = Some(ScheduledWindow {
            start: ts(1_700_000_000),
            end: ts(1_700_007_200),
        });
        sp.last_run = Some(LastScheduledRun {
            window_start: ts(1_700_000_000),
            state: ScheduledRunState::Started as i32,
            install_status: Some(UpdateInstallStatus::Failed as i32),
        });
        let f = get(Some(sp.clone()));
        assert_eq!(
            value(&f, "next window").as_deref(),
            Some("2023-11-15 11:13 to 2023-11-15 13:13 (Pacific/Auckland)")
        );
        assert_eq!(
            value(&f, "last scheduled result").as_deref(),
            Some("failed, window 2023-11-15 11:13")
        );
        for (state, want) in [
            (ScheduledRunState::Pending, "pending"),
            (ScheduledRunState::Missed, "missed"),
            (ScheduledRunState::MissedBusy, "missed (busy)"),
        ] {
            let run = sp.last_run.as_mut().unwrap();
            run.state = state as i32;
            run.install_status = None;
            let got = value(&get(Some(sp.clone())), "last scheduled result").unwrap();
            assert!(got.starts_with(want), "{got}");
        }
    }

    #[test]
    fn password_commands_parse() {
        assert!(Cli::try_parse_from(["valencermm", "operator", "password"]).is_ok());
        assert!(Cli::try_parse_from(["valencermm", "operator", "reset-password", "bob"]).is_ok());
        assert!(Cli::try_parse_from(["valencermm", "operator", "reset-password"]).is_err());
    }

    #[test]
    fn policy_arguments() {
        assert_eq!(parse_days("mon,wed,FRI").unwrap().0, [1, 3, 5]);
        assert!(parse_days("mon,funday").is_err());
        assert!(parse_start("02:30").is_ok());
        assert!(parse_start("25:00").is_err());
        assert!(parse_start("2:30").is_err());
        let try_set = |len: &str| {
            Cli::try_parse_from([
                "valencermm",
                "environments",
                "policy",
                "set",
                "e",
                "--days",
                "mon",
                "--start",
                "01:00",
                "--length",
                len,
            ])
        };
        assert!(try_set("8").is_ok());
        assert!(try_set("9").is_err());
        // No threshold flags: still parses.
        assert!(try_set("1").is_ok());
        let with = |flag: &str, v: &str| {
            Cli::try_parse_from([
                "valencermm",
                "environments",
                "policy",
                "set",
                "e",
                "--days",
                "mon",
                "--start",
                "01:00",
                "--length",
                "1",
                flag,
                v,
            ])
        };
        for flag in ["--behind-days", "--behind-windows", "--stale-days"] {
            assert!(with(flag, "1").is_ok() && with(flag, "3650").is_ok());
            assert!(with(flag, "0").is_err() && with(flag, "3651").is_err());
        }
    }
}
