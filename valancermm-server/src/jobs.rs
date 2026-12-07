//! Background jobs run on a timer inside the Server: Command timeouts, Sample rollups, retention.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;
use valancermm_proto::operator::v1::{
    AlertSeverity, ComplianceState, NotificationKind, UpdateInstallRebootState,
};

use crate::email;
use crate::resource_alerts;
use crate::service_alerts;
use crate::sessions::Sessions;
use crate::update_policy_runs;
use crate::webhooks;
use crate::{agent_updates, commands};

#[derive(Clone, Copy, Debug)]
pub struct Retention {
    pub raw_samples: Duration,
    pub rollups: Duration,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            raw_samples: Duration::from_secs(7 * 86_400),
            rollups: Duration::from_secs(90 * 86_400),
        }
    }
}

/// How long past a Command's own timeout to wait for its result (covers an Agent reconnecting
/// and resending) before marking it "outcome unknown".
// Fixed by Grilling: Command execution limits.
pub const OUTCOME_UNKNOWN_GRACE: Duration = Duration::from_secs(300);

/// Runs forever: the Command sweep, offline Alerts, reboot states, Update policies, not back, Behind and resource Alerts every
/// minute; rollups and retention every 5 minutes. `started_at` is when the Server started: Agents
/// need a threshold's time to reconnect.
pub async fn run(
    pool: PgPool,
    retention: Retention,
    sessions: Arc<Sessions>,
    started_at: DateTime<Utc>,
    public_url: Option<String>,
    email: bool,
) {
    let links = Links {
        public_url: public_url.as_deref(),
        email,
    };
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    for n in 0u64..=u64::MAX {
        tick.tick().await;
        report(
            "command timeouts",
            commands::mark_outcome_unknown(&pool, OUTCOME_UNKNOWN_GRACE).await,
        );
        report(
            "offline alerts",
            check_offline_alerts(&pool, &sessions, started_at, Utc::now(), links).await,
        );
        report(
            "agent update timeouts",
            agent_updates::time_out(&pool, Utc::now()).await,
        );
        report(
            "reboot states",
            check_reboot_states(&pool, &sessions, started_at, Utc::now()).await,
        );
        report(
            "update policies",
            update_policy_runs::run_policies(&pool, &sessions, started_at, Utc::now()).await,
        );
        report(
            "not back alerts",
            check_not_back_alerts(&pool, &sessions, started_at, Utc::now(), links).await,
        );
        report(
            "behind alerts",
            check_behind_alerts(&pool, Utc::now(), links).await,
        );
        report(
            "resource alerts",
            resource_alerts::check_resource_alerts(&pool, Utc::now(), links).await,
        );
        report(
            "service alerts",
            service_alerts::check_service_alerts(&pool, Utc::now(), links).await,
        );
        if n % 5 == 0 {
            report("sample rollup", rollup_samples(&pool).await);
            report("retention", apply_retention(&pool, retention).await);
        }
    }
}

fn report(job: &str, r: sqlx::Result<u64>) {
    if let Err(e) = r {
        // shortcut: stderr until the Server adopts structured logging.
        eprintln!("{job} job failed: {e}");
    }
}

const WENT_OFFLINE: i16 = 1;
const BACK_ONLINE: i16 = 2;
/// `alerts.kind` of an offline Alert.
const OFFLINE: i16 = 1;
const WENT_BEHIND: i16 = 3;
const NO_LONGER_BEHIND: i16 = 4;
/// `alerts.kind` of a Behind Alert.
const BEHIND: i16 = 2;
const WENT_NOT_BACK: i16 = 5;
const BACK_AFTER_REBOOT: i16 = 6;
const BACK_WITHOUT_REBOOTING: i16 = 7;
/// `alerts.kind` of a not back after reboot Alert.
const NOT_BACK: i16 = 3;

/// An Endpoint, its effective threshold in minutes, and its open Alert (id, last_seen_at), if any.
#[derive(sqlx::FromRow)]
struct AlertCandidate {
    id: Uuid,
    environment_id: Uuid,
    environment_name: String,
    hostname: String,
    last_seen_at: Option<DateTime<Utc>>,
    alerts_enabled: bool,
    revoked: bool,
    threshold_minutes: i32,
    alert_id: Option<Uuid>,
    alert_last_seen_at: Option<DateTime<Utc>>,
    /// A past Alert was resolved by hand and the Endpoint has not been Online since.
    hand_resolved: bool,
    /// A not back after reboot Alert is open: it stands for this outage.
    not_back: bool,
}

/// How long an Update Install may stay *rebooting* before the Endpoint counts as not back.
const REBOOT_WAIT: chrono::Duration = chrono::Duration::minutes(30);

/// Moves Update Installs that are *rebooting* or *not back* forward when the Endpoint's boot time
/// did not change (a later boot is handled by the hello): *rebooting* for `REBOOT_WAIT` becomes
/// *reboot failed* if the Endpoint is Online on its old boot time, else *not back*; *not back*
/// becomes *reboot failed* once the Endpoint is Online on its old boot time. Skips Endpoints
/// inside the startup grace. Returns the Update Installs changed.
pub async fn check_reboot_states(
    pool: &PgPool,
    sessions: &Sessions,
    started_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> sqlx::Result<u64> {
    let rows: Vec<(Uuid, Uuid, i16, DateTime<Utc>, bool, i32)> = sqlx::query_as(
        "SELECT i.id, i.endpoint_id, i.reboot_state, i.reboot_state_at,
                e.boot_time IS NULL OR e.boot_time <= i.finished_at AS old_boot,
                coalesce(e.offline_threshold_minutes, env.offline_threshold_minutes)
         FROM update_installs i
         JOIN endpoints e ON e.id = i.endpoint_id
         JOIN environments env ON env.id = e.environment_id
         WHERE i.reboot_state IN ($1, $2) AND i.finished_at IS NOT NULL
               AND i.reboot_state_at IS NOT NULL",
    )
    .bind(UpdateInstallRebootState::Rebooting as i16)
    .bind(UpdateInstallRebootState::NotBack as i16)
    .fetch_all(pool)
    .await?;
    let mut changed = 0;
    for (id, endpoint_id, state, state_at, old_boot, threshold) in rows {
        if now - started_at <= chrono::Duration::minutes(threshold.into()) {
            continue;
        }
        let stuck = old_boot && sessions.is_online(endpoint_id);
        let rebooting = state == UpdateInstallRebootState::Rebooting as i16;
        let (to, error) = match (rebooting, stuck) {
            (true, _) if now - state_at < REBOOT_WAIT => continue,
            (true, true) => (
                UpdateInstallRebootState::RebootFailed,
                Some("the Endpoint stayed online without rebooting"),
            ),
            (true, false) => (UpdateInstallRebootState::NotBack, None),
            (false, true) => (
                UpdateInstallRebootState::RebootFailed,
                Some("the Endpoint came back without rebooting"),
            ),
            (false, false) => continue,
        };
        changed += sqlx::query(
            "UPDATE update_installs SET reboot_state = $3, reboot_state_at = $4, reboot_error = $5
             WHERE id = $1 AND reboot_state = $2",
        )
        .bind(id)
        .bind(state)
        .bind(to as i16)
        .bind(now)
        .bind(error)
        .execute(pool)
        .await?
        .rows_affected();
    }
    Ok(changed)
}

/// Opens an Alert for each Endpoint that has been Offline past its threshold, and resolves the
/// open Alerts of Endpoints that are Online again (or no longer alerting). Notifies the
/// Environment's recipients who still have access: a dashboard Notification each, and with
/// `public_url` (email is configured) one queued digest email per emailed recipient and
/// Environment. An Endpoint whose last Alert was resolved by hand gets no new one until it has
/// been seen Online, and none opens while a not back after reboot Alert is open. Returns the
/// Alerts opened plus resolved.
pub async fn check_offline_alerts<'a>(
    pool: &PgPool,
    sessions: &Sessions,
    started_at: DateTime<Utc>,
    now: DateTime<Utc>,
    links: impl Into<Links<'a>>,
) -> sqlx::Result<u64> {
    let links = links.into();
    let candidates: Vec<AlertCandidate> = sqlx::query_as(
        "SELECT e.id, e.environment_id, env.name AS environment_name, e.hostname, e.last_seen_at, e.alerts_enabled,
                e.revoked_at IS NOT NULL AS revoked,
                coalesce(e.offline_threshold_minutes, env.offline_threshold_minutes)
                    AS threshold_minutes,
                a.id AS alert_id, a.last_seen_at AS alert_last_seen_at,
                EXISTS (SELECT 1 FROM alerts h
                        WHERE h.endpoint_id = e.id AND h.kind = 1 AND h.resolved_by_hand) AS hand_resolved,
                EXISTS (SELECT 1 FROM alerts n
                        WHERE n.endpoint_id = e.id AND n.kind = 3 AND n.resolved_at IS NULL) AS not_back
         FROM endpoints e
         JOIN environments env ON env.id = e.environment_id
         LEFT JOIN alerts a ON a.endpoint_id = e.id AND a.kind = 1 AND a.resolved_at IS NULL
         WHERE a.id IS NOT NULL
            OR (e.revoked_at IS NULL AND e.alerts_enabled AND e.last_seen_at IS NOT NULL)",
    )
    .fetch_all(pool)
    .await?;
    let mut changed = 0;
    // (Operator, Environment) to the Environment's name and the Endpoints that changed.
    let mut digests = Digests::new();
    for c in candidates {
        let online = sessions.is_online(c.id);
        let threshold = chrono::Duration::minutes(c.threshold_minutes.into());
        let mut tx = pool.begin().await?;
        // (kind, last_seen_at, offline_seconds) of the Notification to send, if any.
        let mut pending = None;
        let notify = match (c.alert_id, c.last_seen_at) {
            (Some(alert), _) if !c.alerts_enabled || c.revoked || online => {
                sqlx::query("UPDATE alerts SET resolved_at = $2 WHERE id = $1")
                    .bind(alert)
                    .bind(now)
                    .execute(&mut *tx)
                    .await?;
                // Alerts turned off, or the Endpoint Revoked: resolve silently.
                let seen = c.alert_last_seen_at.unwrap_or(now);
                (c.alerts_enabled && !c.revoked)
                    .then(|| (BACK_ONLINE, seen, Some((now - seen).num_seconds())))
            }
            // Resolved by hand: stay quiet until the Endpoint is seen Online.
            (None, _) if c.hand_resolved => {
                if online {
                    sqlx::query(
                        "UPDATE alerts SET resolved_by_hand = false WHERE endpoint_id = $1 AND kind = 1",
                    )
                    .bind(c.id)
                    .execute(&mut *tx)
                    .await?;
                    tx.commit().await?;
                }
                continue;
            }
            (None, Some(seen))
                if !online
                    && !c.not_back
                    && now - seen > threshold
                    && now - started_at > threshold =>
            {
                sqlx::query(
                    "INSERT INTO alerts (id, endpoint_id, last_seen_at, opened_at, kind)
                     VALUES ($1, $2, $3, $4, $5)",
                )
                .bind(Uuid::now_v7())
                .bind(c.id)
                .bind(seen)
                .bind(now)
                .bind(OFFLINE)
                .execute(&mut *tx)
                .await?;
                Some((WENT_OFFLINE, seen, None))
            }
            _ => continue,
        };
        if let Some((kind, seen, offline_seconds)) = notify {
            pending = Some(
                notify_recipients(
                    &mut tx,
                    (c.id, c.environment_id, &c.hostname),
                    (kind, seen, offline_seconds),
                    None,
                    now,
                    links,
                )
                .await?,
            );
        }
        tx.commit().await?;
        digests.add(c.environment_id, &c.environment_name, pending);
        changed += 1;
    }
    queue_digests(pool, digests, links).await;
    Ok(changed)
}

/// Where the Server's digests go: `public_url` is the base for their links, and webhooks need it;
/// `email` is whether the Server has SMTP, so recipients may be emailed.
#[derive(Clone, Copy)]
pub struct Links<'a> {
    pub public_url: Option<&'a str>,
    pub email: bool,
}

/// A bare `public_url` means email is on when it is set.
impl<'a> From<Option<&'a str>> for Links<'a> {
    fn from(public_url: Option<&'a str>) -> Self {
        Links {
            public_url,
            email: public_url.is_some(),
        }
    }
}

/// An Endpoint's change, and the recipients to email it to.
pub(crate) type Pending = (email::Change, Vec<Uuid>);

/// The changes of one run: for the emails, per (Operator, Environment); for the webhooks, per
/// Environment. Each with the Environment's name.
#[derive(Default)]
pub(crate) struct Digests {
    emails: BTreeMap<(Uuid, Uuid), (String, Vec<email::Change>)>,
    webhooks: BTreeMap<Uuid, (String, Vec<email::Change>)>,
}

impl Digests {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn add(&mut self, environment_id: Uuid, name: &str, pending: Option<Pending>) {
        let Some((change, emailed)) = pending else {
            return;
        };
        for operator_id in emailed {
            self.emails
                .entry((operator_id, environment_id))
                .or_insert_with(|| (name.to_string(), Vec::new()))
                .1
                .push(change.clone());
        }
        self.webhooks
            .entry(environment_id)
            .or_insert_with(|| (name.to_string(), Vec::new()))
            .1
            .push(change);
    }
}

/// Inserts a dashboard Notification for each recipient of the Environment who has access and wants
/// one. Returns the change and the recipients to email it to (none unless email is on and there
/// is a public URL).
pub(crate) async fn notify_recipients(
    tx: &mut sqlx::PgConnection,
    (endpoint_id, environment_id, hostname): (Uuid, Uuid, &str),
    (kind, seen, offline_seconds): (i16, DateTime<Utc>, Option<i64>),
    detail: Option<&str>,
    now: DateTime<Utc>,
    links: Links<'_>,
) -> sqlx::Result<Pending> {
    let recipients: Vec<(Uuid, bool, bool)> = sqlx::query_as(
        "SELECT r.operator_id, r.dashboard, r.email AND o.email IS NOT NULL
         FROM environment_alert_recipients r
         JOIN operators o ON o.id = r.operator_id
         WHERE r.environment_id = $1
           AND o.disabled_at IS NULL
           AND (o.is_admin OR EXISTS (SELECT 1 FROM environment_members m
                                      WHERE m.environment_id = r.environment_id
                                        AND m.operator_id = r.operator_id))",
    )
    .bind(environment_id)
    .fetch_all(&mut *tx)
    .await?;
    let change = email::Change {
        endpoint_id,
        hostname: hostname.to_string(),
        kind: NotificationKind::try_from(i32::from(kind)).unwrap_or_default(),
        last_seen_at: seen,
        offline_seconds,
        detail: detail.map(str::to_string),
    };
    let mut emailed = Vec::new();
    for (operator_id, dashboard, email) in recipients {
        if email && links.email && links.public_url.is_some() {
            emailed.push(operator_id);
        }
        if !dashboard {
            continue;
        }
        sqlx::query(
            "INSERT INTO notifications (id, operator_id, environment_id, hostname, kind,
                                        last_seen_at, offline_seconds, created_at, detail,
                                        environment_name)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9,
                     (SELECT name FROM environments WHERE id = $3))",
        )
        .bind(Uuid::now_v7())
        .bind(operator_id)
        .bind(environment_id)
        .bind(hostname)
        .bind(kind)
        .bind(seen)
        .bind(offline_seconds)
        .bind(now)
        .bind(detail)
        .execute(&mut *tx)
        .await?;
    }
    Ok((change, emailed))
}

/// Queues one digest email per (Operator, Environment) and one post per webhook of each
/// Environment; a no-op without a public URL.
pub(crate) async fn queue_digests(pool: &PgPool, digests: Digests, links: Links<'_>) {
    let Some(public_url) = links.public_url else {
        return;
    };
    webhooks::queue(pool, digests.webhooks, public_url).await;
    for ((operator_id, _), (environment, changes)) in digests.emails {
        let (subject, body) = email::digest(&environment, public_url, &changes);
        let queued = sqlx::query(
            "INSERT INTO email_outbox (id, operator_id, subject, body) VALUES ($1, $2, $3, $4)",
        )
        .bind(Uuid::now_v7())
        .bind(operator_id)
        .bind(subject)
        .bind(body)
        .execute(pool)
        .await;
        // Not fatal: the Alerts and dashboard Notifications are already committed.
        report("email enqueue", queued.map(|r| r.rows_affected()));
    }
}

/// An Endpoint and its open Behind Alert (id, last_seen_at), if any.
#[derive(sqlx::FromRow)]
struct BehindCandidate {
    id: Uuid,
    environment_id: Uuid,
    environment_name: String,
    hostname: String,
    last_seen_at: Option<DateTime<Utc>>,
    alerts_enabled: bool,
    revoked: bool,
    alert_id: Option<Uuid>,
    alert_last_seen_at: Option<DateTime<Utc>>,
    /// A past Behind Alert was resolved by hand and the Endpoint has not stopped being Behind since.
    hand_resolved: bool,
}

/// Opens a Behind Alert for each Endpoint whose Compliance is Behind, and resolves the open ones of
/// Endpoints that no longer are (or are Revoked, or have alerts off: silently). Notifies like
/// `check_offline_alerts`. An Alert resolved by hand is not reopened until the Endpoint has
/// stopped being Behind. Returns the Alerts opened plus resolved.
pub async fn check_behind_alerts<'a>(
    pool: &PgPool,
    now: DateTime<Utc>,
    links: impl Into<Links<'a>>,
) -> sqlx::Result<u64> {
    let links = links.into();
    let candidates: Vec<BehindCandidate> = sqlx::query_as(
        "SELECT e.id, e.environment_id, env.name AS environment_name, e.hostname, e.last_seen_at, e.alerts_enabled,
                e.revoked_at IS NOT NULL AS revoked,
                a.id AS alert_id, a.last_seen_at AS alert_last_seen_at,
                EXISTS (SELECT 1 FROM alerts h
                        WHERE h.endpoint_id = e.id AND h.kind = 2 AND h.resolved_by_hand) AS hand_resolved
         FROM endpoints e
         JOIN environments env ON env.id = e.environment_id
         LEFT JOIN alerts a ON a.endpoint_id = e.id AND a.kind = 2 AND a.resolved_at IS NULL
         WHERE a.id IS NOT NULL
            OR (e.revoked_at IS NULL AND e.alerts_enabled)
            OR EXISTS (SELECT 1 FROM alerts h
                       WHERE h.endpoint_id = e.id AND h.kind = 2 AND h.resolved_by_hand)",
    )
    .fetch_all(pool)
    .await?;
    let ids: Vec<Uuid> = candidates.iter().map(|c| c.id).collect();
    let compliance = crate::compliance::load(pool, &ids, now).await?;
    let mut changed = 0;
    let mut digests = Digests::new();
    for c in candidates {
        let behind = compliance
            .get(&c.id)
            .is_some_and(|k| k.state == ComplianceState::Behind as i32);
        let mut tx = pool.begin().await?;
        let notify = match c.alert_id {
            Some(alert) if !c.alerts_enabled || c.revoked || !behind => {
                sqlx::query("UPDATE alerts SET resolved_at = $2 WHERE id = $1")
                    .bind(alert)
                    .bind(now)
                    .execute(&mut *tx)
                    .await?;
                // Alerts turned off, or the Endpoint Revoked: resolve silently.
                (c.alerts_enabled && !c.revoked)
                    .then(|| (NO_LONGER_BEHIND, c.alert_last_seen_at.unwrap_or(now), None))
            }
            // Resolved by hand: stay quiet until the Endpoint is not Behind.
            None if c.hand_resolved => {
                if !behind {
                    sqlx::query(
                        "UPDATE alerts SET resolved_by_hand = false WHERE endpoint_id = $1 AND kind = 2",
                    )
                    .bind(c.id)
                    .execute(&mut *tx)
                    .await?;
                    tx.commit().await?;
                }
                continue;
            }
            None if behind && c.alerts_enabled && !c.revoked => {
                let seen = c.last_seen_at.unwrap_or(now);
                sqlx::query(
                    "INSERT INTO alerts (id, endpoint_id, last_seen_at, opened_at, kind)
                     VALUES ($1, $2, $3, $4, $5)",
                )
                .bind(Uuid::now_v7())
                .bind(c.id)
                .bind(seen)
                .bind(now)
                .bind(BEHIND)
                .execute(&mut *tx)
                .await?;
                Some((WENT_BEHIND, seen, None))
            }
            _ => continue,
        };
        let mut pending = None;
        if let Some(n) = notify {
            pending = Some(
                notify_recipients(
                    &mut tx,
                    (c.id, c.environment_id, &c.hostname),
                    n,
                    None,
                    now,
                    links,
                )
                .await?,
            );
        }
        tx.commit().await?;
        digests.add(c.environment_id, &c.environment_name, pending);
        changed += 1;
    }
    queue_digests(pool, digests, links).await;
    Ok(changed)
}

/// An Endpoint, its open not back after reboot Alert, and its latest *not back* Update Install.
#[derive(sqlx::FromRow)]
struct NotBackCandidate {
    id: Uuid,
    environment_id: Uuid,
    environment_name: String,
    hostname: String,
    alerts_enabled: bool,
    revoked: bool,
    threshold_minutes: i32,
    alert_id: Option<Uuid>,
    alert_last_seen_at: Option<DateTime<Utc>>,
    /// The open Alert's Update Install is still *not back*.
    alert_not_back: bool,
    /// The open Alert's Update Install is *back*.
    alert_back: bool,
    install_id: Option<Uuid>,
    install_finished_at: Option<DateTime<Utc>>,
    /// Some Alert (open or resolved) already belongs to `install_id`.
    install_alerted: bool,
}

/// Opens a not back after reboot Alert (an error) for each Endpoint that is not Online and has an
/// Update Install in *not back*, resolving its open offline Alert silently (it supersedes it), and
/// resolves it once that install is no longer *not back* or the Endpoint is Online (or Revoked, or
/// has alerts off: silently). Skips the startup grace like `check_offline_alerts` and notifies
/// like it. An Update Install gets at most one Alert, so one resolved by hand is not reopened.
/// Returns the Alerts opened plus resolved.
pub async fn check_not_back_alerts<'a>(
    pool: &PgPool,
    sessions: &Sessions,
    started_at: DateTime<Utc>,
    now: DateTime<Utc>,
    links: impl Into<Links<'a>>,
) -> sqlx::Result<u64> {
    let links = links.into();
    let candidates: Vec<NotBackCandidate> = sqlx::query_as(
        "SELECT e.id, e.environment_id, env.name AS environment_name, e.hostname, e.alerts_enabled,
                e.revoked_at IS NOT NULL AS revoked,
                coalesce(e.offline_threshold_minutes, env.offline_threshold_minutes)
                    AS threshold_minutes,
                a.id AS alert_id, a.last_seen_at AS alert_last_seen_at,
                coalesce(ai.reboot_state = $1, false) AS alert_not_back,
                coalesce(ai.reboot_state = $2, false) AS alert_back,
                i.id AS install_id, i.finished_at AS install_finished_at,
                EXISTS (SELECT 1 FROM alerts h WHERE h.update_install_id = i.id) AS install_alerted
         FROM endpoints e
         JOIN environments env ON env.id = e.environment_id
         LEFT JOIN alerts a ON a.endpoint_id = e.id AND a.kind = 3 AND a.resolved_at IS NULL
         LEFT JOIN update_installs ai ON ai.id = a.update_install_id
         LEFT JOIN LATERAL (SELECT u.id, u.finished_at FROM update_installs u
                            WHERE u.endpoint_id = e.id AND u.reboot_state = $1
                            ORDER BY u.reboot_state_at DESC NULLS LAST LIMIT 1) i ON true
         WHERE a.id IS NOT NULL
            OR (i.id IS NOT NULL AND e.revoked_at IS NULL AND e.alerts_enabled)",
    )
    .bind(UpdateInstallRebootState::NotBack as i16)
    .bind(UpdateInstallRebootState::Back as i16)
    .fetch_all(pool)
    .await?;
    let mut changed = 0;
    let mut digests = Digests::new();
    for c in candidates {
        let online = sessions.is_online(c.id);
        let threshold = chrono::Duration::minutes(c.threshold_minutes.into());
        let mut tx = pool.begin().await?;
        let notify = match (c.alert_id, c.install_id) {
            (Some(alert), _) if !c.alerts_enabled || c.revoked || online || !c.alert_not_back => {
                sqlx::query("UPDATE alerts SET resolved_at = $2 WHERE id = $1")
                    .bind(alert)
                    .bind(now)
                    .execute(&mut *tx)
                    .await?;
                // Alerts turned off, or the Endpoint Revoked: resolve silently.
                let kind = if c.alert_back {
                    BACK_AFTER_REBOOT
                } else {
                    BACK_WITHOUT_REBOOTING
                };
                (c.alerts_enabled && !c.revoked)
                    .then(|| (kind, c.alert_last_seen_at.unwrap_or(now), None))
            }
            (None, Some(install))
                if !online && !c.install_alerted && now - started_at > threshold =>
            {
                // Supersedes the open offline Alert: no "back online", the Endpoint is still away.
                sqlx::query(
                    "UPDATE alerts SET resolved_at = $2
                     WHERE endpoint_id = $1 AND kind = $3 AND resolved_at IS NULL",
                )
                .bind(c.id)
                .bind(now)
                .bind(OFFLINE)
                .execute(&mut *tx)
                .await?;
                // The Notification's time is when the Update Install finished.
                let finished = c.install_finished_at.unwrap_or(now);
                sqlx::query(
                    "INSERT INTO alerts (id, endpoint_id, last_seen_at, opened_at, kind, severity,
                                         update_install_id)
                     VALUES ($1, $2, $3, $4, $5, $6, $7)",
                )
                .bind(Uuid::now_v7())
                .bind(c.id)
                .bind(finished)
                .bind(now)
                .bind(NOT_BACK)
                .bind(AlertSeverity::Error as i16)
                .bind(install)
                .execute(&mut *tx)
                .await?;
                Some((WENT_NOT_BACK, finished, None))
            }
            _ => continue,
        };
        let mut pending = None;
        if let Some(n) = notify {
            pending = Some(
                notify_recipients(
                    &mut tx,
                    (c.id, c.environment_id, &c.hostname),
                    n,
                    None,
                    now,
                    links,
                )
                .await?,
            );
        }
        tx.commit().await?;
        digests.add(c.environment_id, &c.environment_name, pending);
        changed += 1;
    }
    queue_digests(pool, digests, links).await;
    Ok(changed)
}

/// (Re)computes 5-minute rollups for completed buckets in the last hour. Recomputing the hour
/// picks up late-arriving Samples; the upsert keeps it idempotent.
pub async fn rollup_samples(pool: &PgPool) -> sqlx::Result<u64> {
    let done = sqlx::query(
        r#"
        WITH bounds AS (
            SELECT date_bin('5 minutes', now(), TIMESTAMPTZ 'epoch') AS hi
        ),
        w AS (
            SELECT s.*, date_bin('5 minutes', s.collected_at, TIMESTAMPTZ 'epoch') AS bucket
            FROM samples s, bounds
            WHERE s.collected_at >= bounds.hi - interval '1 hour' AND s.collected_at < bounds.hi
        ),
        base AS (
            SELECT endpoint_id, bucket,
                   avg(cpu_usage_percent)::real    AS cpu_avg,
                   max(cpu_usage_percent)          AS cpu_max,
                   avg(memory_used_bytes)::bigint  AS mem_avg,
                   max(memory_used_bytes)          AS mem_max
            FROM w GROUP BY endpoint_id, bucket
        ),
        disks AS (
            SELECT endpoint_id, bucket, jsonb_agg(jsonb_build_object(
                       'name', name,
                       'used_bytes_max', used_max,
                       'read_bytes_per_sec_avg', r_avg, 'read_bytes_per_sec_max', r_max,
                       'write_bytes_per_sec_avg', w_avg, 'write_bytes_per_sec_max', w_max)
                       ORDER BY name) AS disks
            FROM (
                SELECT endpoint_id, bucket, d->>'name' AS name,
                       max((d->>'used_bytes')::bigint)                    AS used_max,
                       avg((d->>'read_bytes_per_sec')::numeric)::bigint   AS r_avg,
                       max((d->>'read_bytes_per_sec')::bigint)            AS r_max,
                       avg((d->>'write_bytes_per_sec')::numeric)::bigint  AS w_avg,
                       max((d->>'write_bytes_per_sec')::bigint)           AS w_max
                FROM w, jsonb_array_elements(w.disks) d
                GROUP BY endpoint_id, bucket, d->>'name'
            ) per_disk
            GROUP BY endpoint_id, bucket
        ),
        ifaces AS (
            SELECT endpoint_id, bucket, jsonb_agg(jsonb_build_object(
                       'name', name,
                       'rx_bytes_per_sec_avg', rx_avg, 'rx_bytes_per_sec_max', rx_max,
                       'tx_bytes_per_sec_avg', tx_avg, 'tx_bytes_per_sec_max', tx_max,
                       'link_speed_bps', link_speed)
                       ORDER BY name) AS interfaces
            FROM (
                SELECT endpoint_id, bucket, i->>'name' AS name,
                       avg((i->>'rx_bytes_per_sec')::numeric)::bigint AS rx_avg,
                       max((i->>'rx_bytes_per_sec')::bigint)          AS rx_max,
                       avg((i->>'tx_bytes_per_sec')::numeric)::bigint AS tx_avg,
                       max((i->>'tx_bytes_per_sec')::bigint)          AS tx_max,
                       max((i->>'link_speed_bps')::bigint)            AS link_speed -- null if unknown
                FROM w, jsonb_array_elements(w.interfaces) i
                GROUP BY endpoint_id, bucket, i->>'name'
            ) per_iface
            GROUP BY endpoint_id, bucket
        )
        INSERT INTO sample_rollups (endpoint_id, bucket_start,
            cpu_usage_percent_avg, cpu_usage_percent_max,
            memory_used_bytes_avg, memory_used_bytes_max, disks, interfaces)
        SELECT b.endpoint_id, b.bucket, b.cpu_avg, b.cpu_max, b.mem_avg, b.mem_max,
               coalesce(d.disks, '[]'), coalesce(i.interfaces, '[]')
        FROM base b
        LEFT JOIN disks d USING (endpoint_id, bucket)
        LEFT JOIN ifaces i USING (endpoint_id, bucket)
        ON CONFLICT (endpoint_id, bucket_start) DO UPDATE SET
            cpu_usage_percent_avg = EXCLUDED.cpu_usage_percent_avg,
            cpu_usage_percent_max = EXCLUDED.cpu_usage_percent_max,
            memory_used_bytes_avg = EXCLUDED.memory_used_bytes_avg,
            memory_used_bytes_max = EXCLUDED.memory_used_bytes_max,
            disks = EXCLUDED.disks,
            interfaces = EXCLUDED.interfaces
        "#,
    )
    .execute(pool)
    .await?;
    Ok(done.rows_affected())
}

/// Deletes data past its retention period. Returns the number of rows deleted.
pub async fn apply_retention(pool: &PgPool, retention: Retention) -> sqlx::Result<u64> {
    let mut deleted = 0;
    for (sql, keep) in [
        (
            "DELETE FROM samples WHERE received_at < now() - make_interval(secs => $1)",
            retention.raw_samples,
        ),
        (
            "DELETE FROM sample_rollups WHERE bucket_start < now() - make_interval(secs => $1)",
            retention.rollups,
        ),
        (
            "DELETE FROM commands WHERE created_at < now() - make_interval(secs => $1)",
            ONE_YEAR,
        ),
        // Old Inventory history goes, but each Endpoint's latest Inventory always stays.
        (
            "DELETE FROM inventories old
             WHERE old.received_at < now() - make_interval(secs => $1)
               AND EXISTS (SELECT 1 FROM inventories newer
                           WHERE newer.endpoint_id = old.endpoint_id AND newer.id > old.id)",
            ONE_YEAR,
        ),
        (
            "DELETE FROM update_window_rollups
             WHERE local_date < (now() - make_interval(secs => $1))::date",
            ONE_YEAR,
        ),
        (
            "DELETE FROM update_policy_runs WHERE window_start < now() - make_interval(secs => $1)",
            ONE_YEAR,
        ),
        (
            "DELETE FROM audit_log WHERE at < now() - make_interval(secs => $1)",
            ONE_YEAR,
        ),
        (
            "DELETE FROM notifications WHERE created_at < now() - make_interval(secs => $1)",
            Duration::from_secs(30 * 86_400),
        ),
        (
            "DELETE FROM operator_sessions WHERE expires_at < now() - make_interval(secs => $1)",
            Duration::ZERO,
        ),
    ] {
        deleted += sqlx::query(sql)
            .bind(keep.as_secs_f64())
            .execute(pool)
            .await?
            .rows_affected();
    }
    Ok(deleted)
}

const ONE_YEAR: Duration = Duration::from_secs(365 * 86_400);

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use uuid::Uuid;

    async fn endpoint(pool: &PgPool) -> Uuid {
        let env = Uuid::now_v7();
        let ep = Uuid::now_v7();
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, $1::text)")
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO endpoints (id, environment_id, hostname) VALUES ($1, $2, 'h')")
            .bind(ep)
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        ep
    }

    /// Inserts a Sample `ago` before the start of the current 5-minute bucket.
    async fn sample(
        pool: &PgPool,
        ep: Uuid,
        ago: &str,
        cpu: f32,
        read_bps: i64,
        link: Option<i64>,
    ) {
        sqlx::query(
            "INSERT INTO samples (endpoint_id, collected_at, received_at, cpu_usage_percent,
                                  memory_used_bytes, memory_total_bytes, disks, interfaces)
             VALUES ($1, date_bin('5 minutes', now(), TIMESTAMPTZ 'epoch') - $2::interval,
                     now(), $3, 100, 1000, $4, $5)",
        )
        .bind(ep)
        .bind(ago)
        .bind(cpu)
        .bind(json!([{"name": "sda", "used_bytes": 5, "read_bytes_per_sec": read_bps, "write_bytes_per_sec": 0}]))
        .bind(json!([{"name": "eth0", "rx_bytes_per_sec": 10, "tx_bytes_per_sec": 20, "link_speed_bps": link}]))
        .execute(pool)
        .await
        .unwrap();
    }

    #[sqlx::test]
    async fn rollup_averages_and_maxes_per_bucket_and_is_idempotent(pool: PgPool) {
        let ep = endpoint(&pool).await;
        // Two Samples in the bucket 10..5 minutes ago, one in the bucket before.
        sample(&pool, ep, "6 minutes", 10.0, 100, None).await;
        sample(&pool, ep, "9 minutes", 30.0, 300, None).await;
        sample(&pool, ep, "12 minutes", 50.0, 500, Some(1000)).await;
        // The current, incomplete bucket is not rolled up.
        sqlx::query(
            "INSERT INTO samples (endpoint_id, collected_at, received_at, cpu_usage_percent,
                                  memory_used_bytes, memory_total_bytes, disks, interfaces)
             VALUES ($1, now(), now(), 99, 1, 1, '[]', '[]')",
        )
        .bind(ep)
        .execute(&pool)
        .await
        .unwrap();

        assert_eq!(rollup_samples(&pool).await.unwrap(), 2);
        assert_eq!(
            rollup_samples(&pool).await.unwrap(),
            2,
            "upsert, not duplicate"
        );

        let (avg, max, disks, ifaces): (f32, f32, serde_json::Value, serde_json::Value) =
            sqlx::query_as(
                "SELECT cpu_usage_percent_avg, cpu_usage_percent_max, disks, interfaces
                 FROM sample_rollups
                 WHERE bucket_start = date_bin('5 minutes', now(), TIMESTAMPTZ 'epoch') - interval '10 minutes'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!((avg, max), (20.0, 30.0));
        assert_eq!(disks[0]["read_bytes_per_sec_avg"], 200);
        assert_eq!(disks[0]["read_bytes_per_sec_max"], 300);
        assert!(
            ifaces[0]["link_speed_bps"].is_null(),
            "unknown stays unknown"
        );
    }

    #[sqlx::test]
    async fn retention_deletes_old_data_but_keeps_latest_inventory(pool: PgPool) {
        let ep = endpoint(&pool).await;
        for age in ["400 days", "300 days"] {
            sqlx::query(
                "INSERT INTO inventories (endpoint_id, collected_at, received_at, inventory)
                 VALUES ($1, now() - $2::interval, now() - $2::interval, '')",
            )
            .bind(ep)
            .bind(age)
            .execute(&pool)
            .await
            .unwrap();
        }
        // A lone Inventory older than a year on another Endpoint is still its latest.
        let lone = endpoint(&pool).await;
        sqlx::query(
            "INSERT INTO inventories (endpoint_id, collected_at, received_at, inventory)
             VALUES ($1, now() - interval '500 days', now() - interval '500 days', '')",
        )
        .bind(lone)
        .execute(&pool)
        .await
        .unwrap();
        for (age, keep) in [("8 days", false), ("6 days", true)] {
            sqlx::query(
                "INSERT INTO samples (endpoint_id, collected_at, received_at, cpu_usage_percent,
                                      memory_used_bytes, memory_total_bytes, disks, interfaces)
                 VALUES ($1, now() - $2::interval, now() - $2::interval, $3, 0, 0, '[]', '[]')",
            )
            .bind(ep)
            .bind(age)
            .bind(if keep { 1.0f32 } else { 0.0 })
            .execute(&pool)
            .await
            .unwrap();
        }

        apply_retention(&pool, Retention::default()).await.unwrap();

        let inventories: Vec<Uuid> =
            sqlx::query_scalar("SELECT endpoint_id FROM inventories ORDER BY id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(
            inventories,
            vec![ep, lone],
            "the 400-day one went; latest ones stay"
        );
        let samples: Vec<f32> = sqlx::query_scalar("SELECT cpu_usage_percent FROM samples")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(samples, vec![1.0]);
    }

    #[sqlx::test]
    async fn commands_without_result_become_outcome_unknown(pool: PgPool) {
        let ep = endpoint(&pool).await;
        for (age, timeout) in [("10 minutes", 60), ("1 minute", 60)] {
            sqlx::query(
                "INSERT INTO commands (id, endpoint_id, endpoint_hostname, operator_username,
                                       interpreter, script, timeout_seconds, status, created_at)
                 VALUES ($1, $2, 'h', 'alice', 1, 'true', $3, 1, now() - $4::interval)",
            )
            .bind(Uuid::now_v7())
            .bind(ep)
            .bind(timeout)
            .bind(age)
            .execute(&pool)
            .await
            .unwrap();
        }
        // 10 minutes > 60s timeout + 5 min grace; 1 minute is still within it.
        let marked = commands::mark_outcome_unknown(&pool, OUTCOME_UNKNOWN_GRACE)
            .await
            .unwrap();
        assert_eq!(marked, 1);
    }

    /// An Environment (default threshold) with an Admin recipient "alice" and a member
    /// recipient "bob"; returns it and the two Operators' ids.
    async fn alert_env(pool: &PgPool) -> (Uuid, Uuid, Uuid) {
        let env = Uuid::now_v7();
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, 'lab')")
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        let mut ids = Vec::new();
        for name in ["alice", "bob"] {
            ids.push(
                crate::operators::add_operator(
                    pool,
                    name,
                    "correct horse battery",
                    &format!("{name}@example.com"),
                )
                .await
                .unwrap(),
            );
        }
        sqlx::query(
            "INSERT INTO environment_members (environment_id, operator_id) VALUES ($1, $2)",
        )
        .bind(env)
        .bind(ids[1])
        .execute(pool)
        .await
        .unwrap();
        for id in &ids {
            sqlx::query(
                "INSERT INTO environment_alert_recipients (environment_id, operator_id) VALUES ($1, $2)",
            )
            .bind(env)
            .bind(id)
            .execute(pool)
            .await
            .unwrap();
        }
        (env, ids[0], ids[1])
    }

    /// An Endpoint of `env` last seen `minutes` before `now`.
    async fn seen_endpoint(pool: &PgPool, env: Uuid, now: DateTime<Utc>, minutes: i64) -> Uuid {
        let ep = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO endpoints (id, environment_id, hostname, last_seen_at)
             VALUES ($1, $2, 'h', $3)",
        )
        .bind(ep)
        .bind(env)
        .bind(now - chrono::Duration::minutes(minutes))
        .execute(pool)
        .await
        .unwrap();
        ep
    }

    async fn count(pool: &PgPool, sql: &str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
    }

    const URL: &str = "https://rmm.example.com/";

    async fn set_channels(pool: &PgPool, operator: Uuid, dashboard: bool, email: bool) {
        sqlx::query(
            "UPDATE environment_alert_recipients SET dashboard = $2, email = $3
             WHERE operator_id = $1",
        )
        .bind(operator)
        .bind(dashboard)
        .bind(email)
        .execute(pool)
        .await
        .unwrap();
    }

    #[sqlx::test]
    async fn offline_endpoints_become_one_digest_email_per_operator(pool: PgPool) {
        let (env, alice, _) = alert_env(&pool).await;
        set_channels(&pool, alice, true, true).await;
        let now = Utc::now();
        let started = now - chrono::Duration::hours(2);
        let mut eps = Vec::new();
        for _ in 0..3 {
            eps.push(seen_endpoint(&pool, env, now, 60).await);
        }
        let sessions = Sessions::default();
        check_offline_alerts(&pool, &sessions, started, now, Some(URL))
            .await
            .unwrap();

        let rows: Vec<(Uuid, String, String)> =
            sqlx::query_as("SELECT operator_id, subject, body FROM email_outbox")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, alice);
        assert_eq!(rows[0].1, "3 Endpoints in lab went offline");
        for ep in &eps {
            assert!(rows[0]
                .2
                .contains(&format!("https://rmm.example.com/#/endpoints/{ep}")));
        }
        // Dashboard Notifications are unchanged: one per Endpoint per recipient.
        assert_eq!(count(&pool, "SELECT count(*) FROM notifications").await, 6);

        // Two more go Offline while one comes Back Online: one mixed digest.
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let _reg = sessions.register(eps[0], tx, 2);
        seen_endpoint(&pool, env, now, 60).await;
        seen_endpoint(&pool, env, now, 60).await;
        sqlx::query("DELETE FROM email_outbox")
            .execute(&pool)
            .await
            .unwrap();
        check_offline_alerts(&pool, &sessions, started, now, Some(URL))
            .await
            .unwrap();
        let (subject, body): (String, String) =
            sqlx::query_as("SELECT subject, body FROM email_outbox")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(subject, "lab: 2 Endpoints went offline, 1 back online");
        assert!(body.contains("Went offline:") && body.contains("Back online:"));
    }

    #[sqlx::test]
    async fn disabled_operators_get_no_notification_or_email_until_enabled(pool: PgPool) {
        let (env, alice, bob) = alert_env(&pool).await;
        set_channels(&pool, alice, true, true).await;
        set_channels(&pool, bob, true, true).await;
        let queued = |id: Uuid| {
            sqlx::query(
                "INSERT INTO email_outbox (id, operator_id, subject, body) VALUES ($1, $2, 's', 'b')",
            )
            .bind(Uuid::now_v7())
            .bind(id)
        };
        queued(bob).execute(&pool).await.unwrap();
        crate::operators::set_disabled(&pool, "admin", "bob", true)
            .await
            .unwrap();
        assert_eq!(count(&pool, "SELECT count(*) FROM email_outbox").await, 0);

        let now = Utc::now();
        let started = now - chrono::Duration::hours(2);
        seen_endpoint(&pool, env, now, 60).await;
        let sessions = Sessions::default();
        check_offline_alerts(&pool, &sessions, started, now, Some(URL))
            .await
            .unwrap();
        let per_operator = |id: Uuid| {
            sqlx::query_scalar::<_, i64>(
                "SELECT (SELECT count(*) FROM notifications WHERE operator_id = $1)
                      + (SELECT count(*) FROM email_outbox WHERE operator_id = $1)",
            )
            .bind(id)
        };
        assert_eq!(per_operator(bob).fetch_one(&pool).await.unwrap(), 0);
        assert_eq!(per_operator(alice).fetch_one(&pool).await.unwrap(), 2);

        crate::operators::set_disabled(&pool, "admin", "bob", false)
            .await
            .unwrap();
        seen_endpoint(&pool, env, now, 60).await;
        check_offline_alerts(&pool, &sessions, started, now, Some(URL))
            .await
            .unwrap();
        assert_eq!(per_operator(bob).fetch_one(&pool).await.unwrap(), 2);
    }

    #[sqlx::test]
    async fn only_recipients_with_email_on_and_an_address_are_emailed(pool: PgPool) {
        let (env, alice, bob) = alert_env(&pool).await;
        let now = Utc::now();
        let started = now - chrono::Duration::hours(2);
        seen_endpoint(&pool, env, now, 60).await;
        let sessions = Sessions::default();

        // Email off for alice; bob wants email but has no address.
        set_channels(&pool, bob, true, true).await;
        sqlx::query("UPDATE operators SET email = NULL WHERE id = $1")
            .bind(bob)
            .execute(&pool)
            .await
            .unwrap();
        check_offline_alerts(&pool, &sessions, started, now, Some(URL))
            .await
            .unwrap();
        assert_eq!(count(&pool, "SELECT count(*) FROM email_outbox").await, 0);

        // SMTP off: nothing is queued even for an emailed recipient.
        set_channels(&pool, alice, true, true).await;
        let ep = seen_endpoint(&pool, env, now, 60).await;
        sqlx::query("DELETE FROM alerts WHERE endpoint_id = $1")
            .bind(ep)
            .execute(&pool)
            .await
            .unwrap();
        check_offline_alerts(&pool, &sessions, started, now, None)
            .await
            .unwrap();
        assert_eq!(count(&pool, "SELECT count(*) FROM email_outbox").await, 0);

        // Dashboard off, email on: emailed but no dashboard Notification.
        sqlx::query("DELETE FROM notifications")
            .execute(&pool)
            .await
            .unwrap();
        set_channels(&pool, alice, false, true).await;
        seen_endpoint(&pool, env, now, 60).await;
        check_offline_alerts(&pool, &sessions, started, now, Some(URL))
            .await
            .unwrap();
        assert_eq!(count(&pool, "SELECT count(*) FROM email_outbox").await, 1);
        assert_eq!(
            count(
                &pool,
                &format!("SELECT count(*) FROM notifications WHERE operator_id = '{alice}'")
            )
            .await,
            0
        );
    }

    #[sqlx::test]
    async fn one_outage_is_one_alert_with_a_notification_per_recipient(pool: PgPool) {
        let (env, _, _) = alert_env(&pool).await;
        let now = Utc::now();
        let started = now - chrono::Duration::hours(2);
        let ep = seen_endpoint(&pool, env, now, 60).await;
        let sessions = Sessions::default();

        assert_eq!(
            check_offline_alerts(&pool, &sessions, started, now, None)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            check_offline_alerts(&pool, &sessions, started, now, None)
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM alerts WHERE resolved_at IS NULL"
            )
            .await,
            1
        );
        let rows: Vec<(i16, Option<i64>)> =
            sqlx::query_as("SELECT kind, offline_seconds FROM notifications")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(rows, vec![(WENT_OFFLINE, None); 2]);

        // Back Online: resolved, and each recipient hears how long it was Offline.
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let _reg = sessions.register(ep, tx, 2);
        assert_eq!(
            check_offline_alerts(&pool, &sessions, started, now, None)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            check_offline_alerts(&pool, &sessions, started, now, None)
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM alerts WHERE resolved_at IS NULL"
            )
            .await,
            0
        );
        let rows: Vec<(i16, Option<i64>)> =
            sqlx::query_as("SELECT kind, offline_seconds FROM notifications WHERE kind = 2")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(rows, vec![(BACK_ONLINE, Some(3600)); 2]);
    }

    #[sqlx::test]
    async fn no_alert_when_revoked_never_seen_disabled_or_the_server_just_started(pool: PgPool) {
        let (env, _, _) = alert_env(&pool).await;
        let now = Utc::now();
        let long_ago = now - chrono::Duration::hours(2);
        let revoked = seen_endpoint(&pool, env, now, 60).await;
        sqlx::query("UPDATE endpoints SET revoked_at = now() WHERE id = $1")
            .bind(revoked)
            .execute(&pool)
            .await
            .unwrap();
        let never = seen_endpoint(&pool, env, now, 60).await;
        sqlx::query("UPDATE endpoints SET last_seen_at = NULL WHERE id = $1")
            .bind(never)
            .execute(&pool)
            .await
            .unwrap();
        let disabled = seen_endpoint(&pool, env, now, 60).await;
        sqlx::query("UPDATE endpoints SET alerts_enabled = false WHERE id = $1")
            .bind(disabled)
            .execute(&pool)
            .await
            .unwrap();
        let control = seen_endpoint(&pool, env, now, 60).await;
        let sessions = Sessions::default();

        // The Server started 5 minutes ago: Agents haven't had a threshold to reconnect.
        let just_started = now - chrono::Duration::minutes(5);
        assert_eq!(
            check_offline_alerts(&pool, &sessions, just_started, now, None)
                .await
                .unwrap(),
            0
        );

        assert_eq!(
            check_offline_alerts(&pool, &sessions, long_ago, now, None)
                .await
                .unwrap(),
            1
        );
        let alerted: Vec<Uuid> = sqlx::query_scalar("SELECT endpoint_id FROM alerts")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(alerted, vec![control]);
    }

    #[sqlx::test]
    async fn an_endpoint_threshold_overrides_the_environment_default(pool: PgPool) {
        let (env, _, _) = alert_env(&pool).await;
        let now = Utc::now();
        let started = now - chrono::Duration::hours(2);
        // The default is 15 minutes; all three have been Offline for 20 or 10.
        let raised = seen_endpoint(&pool, env, now, 20).await;
        let default = seen_endpoint(&pool, env, now, 20).await;
        let lowered = seen_endpoint(&pool, env, now, 10).await;
        let _quiet = seen_endpoint(&pool, env, now, 10).await;
        for (id, minutes) in [(raised, 30), (lowered, 5)] {
            sqlx::query("UPDATE endpoints SET offline_threshold_minutes = $2 WHERE id = $1")
                .bind(id)
                .bind(minutes)
                .execute(&pool)
                .await
                .unwrap();
        }
        let sessions = Sessions::default();
        assert_eq!(
            check_offline_alerts(&pool, &sessions, started, now, None)
                .await
                .unwrap(),
            2
        );
        let mut alerted: Vec<Uuid> = sqlx::query_scalar("SELECT endpoint_id FROM alerts")
            .fetch_all(&pool)
            .await
            .unwrap();
        alerted.sort();
        let mut expected = vec![default, lowered];
        expected.sort();
        assert_eq!(alerted, expected);
    }

    #[sqlx::test]
    async fn only_recipients_with_access_are_notified_and_disabling_resolves_silently(
        pool: PgPool,
    ) {
        let (env, _, bob) = alert_env(&pool).await;
        let now = Utc::now();
        let started = now - chrono::Duration::hours(2);
        let ep = seen_endpoint(&pool, env, now, 60).await;
        let sessions = Sessions::default();
        sqlx::query("DELETE FROM environment_members WHERE operator_id = $1")
            .bind(bob)
            .execute(&pool)
            .await
            .unwrap();

        check_offline_alerts(&pool, &sessions, started, now, None)
            .await
            .unwrap();
        assert_eq!(count(&pool, "SELECT count(*) FROM notifications").await, 1);
        assert_eq!(
            count(
                &pool,
                &format!("SELECT count(*) FROM notifications WHERE operator_id = '{bob}'")
            )
            .await,
            0
        );

        sqlx::query("UPDATE endpoints SET alerts_enabled = false WHERE id = $1")
            .bind(ep)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            check_offline_alerts(&pool, &sessions, started, now, None)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM alerts WHERE resolved_at IS NULL"
            )
            .await,
            0
        );
        assert_eq!(count(&pool, "SELECT count(*) FROM notifications").await, 1);
    }

    #[sqlx::test]
    async fn retention_deletes_year_old_rollups_and_scheduled_runs(pool: PgPool) {
        let ep = endpoint(&pool).await;
        let env: Uuid = sqlx::query_scalar("SELECT environment_id FROM endpoints WHERE id = $1")
            .bind(ep)
            .fetch_one(&pool)
            .await
            .unwrap();
        for days in [400, 10] {
            sqlx::query(
                "INSERT INTO update_window_rollups
                     (environment_id, local_date, start_time, succeeded, failed, interrupted,
                      missed, missed_busy, in_progress, closed_at)
                 VALUES ($1, current_date - $2::int, '02:00', 0, 0, 0, 0, 0, 0, now())",
            )
            .bind(env)
            .bind(days)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO update_policy_runs
                     (endpoint_id, window_start, window_end, state, selection, reboot)
                 VALUES ($1, now() - make_interval(days => $2), now() - make_interval(days => $2)
                         + interval '3 hours', 3, 2, 1)",
            )
            .bind(ep)
            .bind(days)
            .execute(&pool)
            .await
            .unwrap();
        }
        apply_retention(&pool, Retention::default()).await.unwrap();
        for table in ["update_window_rollups", "update_policy_runs"] {
            assert_eq!(
                count(&pool, &format!("SELECT count(*) FROM {table}")).await,
                1
            );
        }
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM update_window_rollups WHERE local_date > current_date - 30"
            )
            .await,
            1
        );
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM update_policy_runs WHERE window_start > now() - interval '30 days'"
            )
            .await,
            1
        );
    }

    #[sqlx::test]
    async fn retention_deletes_notifications_after_30_days(pool: PgPool) {
        let (env, alice, _) = alert_env(&pool).await;
        for days in [31, 29] {
            sqlx::query(
                "INSERT INTO notifications (id, operator_id, environment_id, hostname, kind,
                                            last_seen_at, created_at, environment_name)
                 VALUES ($1, $2, $3, 'h', 1, now(), now() - make_interval(days => $4), 'e')",
            )
            .bind(Uuid::now_v7())
            .bind(alice)
            .bind(env)
            .bind(days)
            .execute(&pool)
            .await
            .unwrap();
        }
        apply_retention(&pool, Retention::default()).await.unwrap();
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM notifications WHERE created_at < now() - interval '30 days'"
            )
            .await,
            0
        );
        assert_eq!(count(&pool, "SELECT count(*) FROM notifications").await, 1);
    }

    #[sqlx::test]
    async fn an_alert_resolved_by_hand_stays_closed_until_the_endpoint_is_seen_online(
        pool: PgPool,
    ) {
        let (env, _, _) = alert_env(&pool).await;
        let now = Utc::now();
        let started = now - chrono::Duration::hours(2);
        let ep = seen_endpoint(&pool, env, now, 60).await;
        let sessions = Sessions::default();
        check_offline_alerts(&pool, &sessions, started, now, None)
            .await
            .unwrap();
        sqlx::query("UPDATE alerts SET resolved_at = now(), resolved_by_hand = true")
            .execute(&pool)
            .await
            .unwrap();

        // Still Offline: no new Alert, however many ticks.
        for _ in 0..2 {
            assert_eq!(
                check_offline_alerts(&pool, &sessions, started, now, None)
                    .await
                    .unwrap(),
                0
            );
        }
        assert_eq!(count(&pool, "SELECT count(*) FROM alerts").await, 1);

        // Online clears the flag; going Offline again opens a new Alert.
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let reg = sessions.register(ep, tx, 2);
        check_offline_alerts(&pool, &sessions, started, now, None)
            .await
            .unwrap();
        assert_eq!(
            count(&pool, "SELECT count(*) FROM alerts WHERE resolved_by_hand").await,
            0
        );
        sessions.disconnect(ep);
        drop((reg, rx));
        check_offline_alerts(&pool, &sessions, started, now, None)
            .await
            .unwrap();
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM alerts WHERE resolved_at IS NULL"
            )
            .await,
            1
        );
    }

    /// An Endpoint of `env` with a pending security Update first seen 20 days ago (Behind).
    async fn behind_endpoint(pool: &PgPool, env: Uuid, now: DateTime<Utc>) -> Uuid {
        let ep = seen_endpoint(pool, env, now, 0).await;
        sqlx::query(
            "UPDATE endpoints SET update_metadata_refreshed_at = $2, behind_since = $3 WHERE id = $1",
        )
        .bind(ep)
        .bind(now)
        .bind(now - chrono::Duration::days(20))
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO pending_updates (endpoint_id, install_key, title, security, new_version)
             VALUES ($1, 'pkg', 'pkg', true, '2')",
        )
        .bind(ep)
        .execute(pool)
        .await
        .unwrap();
        ep
    }

    async fn make_compliant(pool: &PgPool, ep: Uuid) {
        sqlx::query("DELETE FROM pending_updates WHERE endpoint_id = $1")
            .bind(ep)
            .execute(pool)
            .await
            .unwrap();
    }

    #[sqlx::test]
    async fn a_behind_endpoint_gets_one_alert_and_resolves_when_compliant(pool: PgPool) {
        let (env, _, _) = alert_env(&pool).await;
        let now = Utc::now();
        let ep = behind_endpoint(&pool, env, now).await;
        assert_eq!(check_behind_alerts(&pool, now, None).await.unwrap(), 1);
        assert_eq!(check_behind_alerts(&pool, now, None).await.unwrap(), 0);
        let open = "SELECT count(*) FROM alerts WHERE kind = 2 AND resolved_at IS NULL";
        assert_eq!(count(&pool, open).await, 1);
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM notifications WHERE kind = 3 AND offline_seconds IS NULL"
            )
            .await,
            2
        );

        make_compliant(&pool, ep).await;
        assert_eq!(check_behind_alerts(&pool, now, None).await.unwrap(), 1);
        assert_eq!(count(&pool, open).await, 0);
        assert_eq!(
            count(&pool, "SELECT count(*) FROM notifications WHERE kind = 4").await,
            2
        );
        assert_eq!(check_behind_alerts(&pool, now, None).await.unwrap(), 0);
    }

    #[sqlx::test]
    async fn behind_ignores_connection_and_a_stale_list_is_behind(pool: PgPool) {
        let (env, _, _) = alert_env(&pool).await;
        let now = Utc::now();
        // Offline with an open Offline Alert, and Behind.
        let ep = behind_endpoint(&pool, env, now).await;
        sqlx::query("UPDATE endpoints SET last_seen_at = $2 WHERE id = $1")
            .bind(ep)
            .bind(now - chrono::Duration::hours(3))
            .execute(&pool)
            .await
            .unwrap();
        let sessions = Sessions::default();
        check_offline_alerts(&pool, &sessions, now - chrono::Duration::days(1), now, None)
            .await
            .unwrap();
        // A second Endpoint with a stale package list only.
        let stale = seen_endpoint(&pool, env, now, 0).await;
        sqlx::query("UPDATE endpoints SET update_metadata_refreshed_at = $2 WHERE id = $1")
            .bind(stale)
            .bind(now - chrono::Duration::days(8))
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(check_behind_alerts(&pool, now, None).await.unwrap(), 2);
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM alerts WHERE kind = 2 AND resolved_at IS NULL"
            )
            .await,
            2
        );

        // Both kinds are open for the first Endpoint; resolving one leaves the other.
        let open = |kind| {
            format!("SELECT count(*) FROM alerts WHERE endpoint_id = '{ep}' AND kind = {kind} AND resolved_at IS NULL")
        };
        assert_eq!(
            count(&pool, &open(1)).await + count(&pool, &open(2)).await,
            2
        );
        make_compliant(&pool, ep).await;
        check_behind_alerts(&pool, now, None).await.unwrap();
        assert_eq!(
            (count(&pool, &open(1)).await, count(&pool, &open(2)).await),
            (1, 0)
        );
    }

    #[sqlx::test]
    async fn no_behind_alert_when_revoked_disabled_or_not_behind_and_those_resolve_silently(
        pool: PgPool,
    ) {
        let (env, _, _) = alert_env(&pool).await;
        let now = Utc::now();
        let revoked = behind_endpoint(&pool, env, now).await;
        let disabled = behind_endpoint(&pool, env, now).await;
        sqlx::query("UPDATE endpoints SET revoked_at = now() WHERE id = $1")
            .bind(revoked)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE endpoints SET alerts_enabled = false WHERE id = $1")
            .bind(disabled)
            .execute(&pool)
            .await
            .unwrap();
        // Compliant, and Unknown (never reported).
        let compliant = behind_endpoint(&pool, env, now).await;
        make_compliant(&pool, compliant).await;
        seen_endpoint(&pool, env, now, 0).await;
        assert_eq!(check_behind_alerts(&pool, now, None).await.unwrap(), 0);

        let open = behind_endpoint(&pool, env, now).await;
        check_behind_alerts(&pool, now, None).await.unwrap();
        let notifications = count(&pool, "SELECT count(*) FROM notifications").await;
        sqlx::query("UPDATE endpoints SET alerts_enabled = false WHERE id = $1")
            .bind(open)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(check_behind_alerts(&pool, now, None).await.unwrap(), 1);
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM alerts WHERE resolved_at IS NULL"
            )
            .await,
            0
        );
        assert_eq!(
            count(&pool, "SELECT count(*) FROM notifications").await,
            notifications
        );
    }

    #[sqlx::test]
    async fn a_behind_alert_resolved_by_hand_reopens_only_after_not_being_behind(pool: PgPool) {
        let (env, _, _) = alert_env(&pool).await;
        let now = Utc::now();
        let ep = behind_endpoint(&pool, env, now).await;
        check_behind_alerts(&pool, now, None).await.unwrap();
        sqlx::query(
            "UPDATE alerts SET resolved_at = now(), resolved_by_hand = true WHERE kind = 2",
        )
        .execute(&pool)
        .await
        .unwrap();
        for _ in 0..3 {
            assert_eq!(check_behind_alerts(&pool, now, None).await.unwrap(), 0);
        }
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM alerts WHERE resolved_at IS NULL"
            )
            .await,
            0
        );

        make_compliant(&pool, ep).await;
        check_behind_alerts(&pool, now, None).await.unwrap();
        sqlx::query(
            "INSERT INTO pending_updates (endpoint_id, install_key, title, security, new_version)
             VALUES ($1, 'pkg', 'pkg', true, '2')",
        )
        .bind(ep)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(check_behind_alerts(&pool, now, None).await.unwrap(), 1);
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM alerts WHERE resolved_at IS NULL"
            )
            .await,
            1
        );
    }

    #[sqlx::test]
    async fn behind_notifies_only_recipients_with_access_and_emails_a_digest(pool: PgPool) {
        let (env, alice, bob) = alert_env(&pool).await;
        set_channels(&pool, alice, true, true).await;
        sqlx::query("DELETE FROM environment_members WHERE operator_id = $1")
            .bind(bob)
            .execute(&pool)
            .await
            .unwrap();
        let now = Utc::now();
        behind_endpoint(&pool, env, now).await;
        check_behind_alerts(&pool, now, Some(URL)).await.unwrap();
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM notifications WHERE kind = 3 AND offline_seconds IS NULL"
            )
            .await,
            1
        );
        let (op, subject): (Uuid, String) =
            sqlx::query_as("SELECT operator_id, subject FROM email_outbox")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            (op, subject.as_str()),
            (alice, "1 Endpoint in lab went behind")
        );

        sqlx::query("DELETE FROM email_outbox")
            .execute(&pool)
            .await
            .unwrap();
        let ep2 = behind_endpoint(&pool, env, now).await;
        check_behind_alerts(&pool, now, None).await.unwrap();
        assert_eq!(count(&pool, "SELECT count(*) FROM email_outbox").await, 0);
        assert_eq!(
            count(
                &pool,
                &format!("SELECT count(*) FROM alerts WHERE endpoint_id = '{ep2}'")
            )
            .await,
            1
        );
    }

    /// An Update Install of `ep` that finished 2 hours ago; its reboot state is `state` since
    /// `age` ago. Returns its id.
    async fn install_since(
        pool: &PgPool,
        ep: Uuid,
        state: UpdateInstallRebootState,
        age: i64,
    ) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO update_installs (id, endpoint_id, endpoint_hostname, operator_username,
                 selection, reboot, status, finished_at, reboot_state, reboot_state_at)
             VALUES ($1, $2, 'h', 'op', 1, 1, 3, now() - interval '2 hours', $3,
                     now() - make_interval(mins => $4::int))",
        )
        .bind(id)
        .bind(ep)
        .bind(state as i16)
        .bind(age as i32)
        .execute(pool)
        .await
        .unwrap();
        id
    }

    async fn reboot_row(pool: &PgPool, id: Uuid) -> (i16, Option<String>) {
        sqlx::query_as("SELECT reboot_state, reboot_error FROM update_installs WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn reboot_sweep_waits_30_minutes_then_fails_or_marks_not_back(pool: PgPool) {
        use UpdateInstallRebootState as S;
        let now = Utc::now();
        let started = now - chrono::Duration::hours(2);
        let offline = endpoint(&pool).await;
        let online = endpoint(&pool).await;
        let sessions = Sessions::default();
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let _reg = sessions.register(online, tx, 2);
        let young = install_since(&pool, offline, S::Rebooting, 29).await;
        let gone = install_since(&pool, offline, S::Rebooting, 31).await;
        let stuck = install_since(&pool, online, S::Rebooting, 31).await;
        assert_eq!(
            check_reboot_states(&pool, &sessions, started, now)
                .await
                .unwrap(),
            2
        );
        assert_eq!(reboot_row(&pool, young).await, (S::Rebooting as i16, None));
        assert_eq!(reboot_row(&pool, gone).await, (S::NotBack as i16, None));
        let (state, error) = reboot_row(&pool, stuck).await;
        assert_eq!(state, S::RebootFailed as i16);
        assert!(error.is_some());
    }

    #[sqlx::test]
    async fn reboot_sweep_skips_the_startup_grace(pool: PgPool) {
        use UpdateInstallRebootState as S;
        let now = Utc::now();
        let ep = endpoint(&pool).await;
        let id = install_since(&pool, ep, S::Rebooting, 45).await;
        let sessions = Sessions::default();
        let started = now - chrono::Duration::minutes(5);
        assert_eq!(
            check_reboot_states(&pool, &sessions, started, now)
                .await
                .unwrap(),
            0
        );
        assert_eq!(reboot_row(&pool, id).await.0, S::Rebooting as i16);
    }

    #[sqlx::test]
    async fn reboot_sweep_fails_not_back_when_online_on_the_old_boot_and_hello_wins_otherwise(
        pool: PgPool,
    ) {
        use UpdateInstallRebootState as S;
        let now = Utc::now();
        let started = now - chrono::Duration::hours(2);
        let ep = endpoint(&pool).await;
        let id = install_since(&pool, ep, S::NotBack, 1).await;
        let sessions = Sessions::default();
        // Offline: stays not back until a newer boot arrives.
        assert_eq!(
            check_reboot_states(&pool, &sessions, started, now)
                .await
                .unwrap(),
            0
        );
        let later = install_since(&pool, ep, S::NotBack, 1).await;
        crate::ingest::set_boot_time(&pool, ep, now).await.unwrap();
        assert_eq!(reboot_row(&pool, id).await.0, S::Back as i16);
        assert_eq!(reboot_row(&pool, later).await.0, S::Back as i16);
        // Online on an old boot time: not back becomes reboot failed.
        let other = endpoint(&pool).await;
        let stuck = install_since(&pool, other, S::NotBack, 1).await;
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let _reg = sessions.register(other, tx, 2);
        assert_eq!(
            check_reboot_states(&pool, &sessions, started, now)
                .await
                .unwrap(),
            1
        );
        let (state, error) = reboot_row(&pool, stuck).await;
        assert_eq!(state, S::RebootFailed as i16);
        assert!(error.is_some());
    }

    /// An Endpoint of `env` last seen an hour ago with an Update Install *not back* for `age`
    /// minutes; returns both ids.
    async fn not_back_endpoint(pool: &PgPool, env: Uuid, age: i64) -> (Uuid, Uuid) {
        let ep = seen_endpoint(pool, env, Utc::now(), 60).await;
        let install = install_since(pool, ep, UpdateInstallRebootState::NotBack, age).await;
        (ep, install)
    }

    async fn check_not_back(pool: &PgPool, sessions: &Sessions) -> u64 {
        let started = Utc::now() - chrono::Duration::hours(2);
        check_not_back_alerts(pool, sessions, started, Utc::now(), None)
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn not_back_opens_one_error_alert_and_resolves_when_the_install_is_back(pool: PgPool) {
        let (env, _, _) = alert_env(&pool).await;
        let (_, install) = not_back_endpoint(&pool, env, 1).await;
        let sessions = Sessions::default();

        assert_eq!(check_not_back(&pool, &sessions).await, 1);
        assert_eq!(check_not_back(&pool, &sessions).await, 0);
        let open: Vec<(i16, i16, Option<Uuid>)> = sqlx::query_as(
            "SELECT kind, severity, update_install_id FROM alerts WHERE resolved_at IS NULL",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(open, vec![(NOT_BACK, 3, Some(install))]);
        // Each recipient hears when the Update Install finished.
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM notifications n JOIN update_installs i
                 ON i.finished_at = n.last_seen_at WHERE n.kind = 5"
            )
            .await,
            2
        );

        // A late return: the install is back.
        sqlx::query("UPDATE update_installs SET reboot_state = $2 WHERE id = $1")
            .bind(install)
            .bind(UpdateInstallRebootState::Back as i16)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(check_not_back(&pool, &sessions).await, 1);
        assert_eq!(check_not_back(&pool, &sessions).await, 0);
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM alerts WHERE resolved_at IS NULL"
            )
            .await,
            0
        );
        assert_eq!(
            count(&pool, "SELECT count(*) FROM notifications WHERE kind = 6").await,
            2
        );
        assert_eq!(
            count(&pool, "SELECT count(*) FROM notifications WHERE kind = 7").await,
            0
        );
    }

    #[sqlx::test]
    async fn back_without_rebooting_when_the_install_ends_reboot_failed(pool: PgPool) {
        let (env, _, _) = alert_env(&pool).await;
        let (_, install) = not_back_endpoint(&pool, env, 1).await;
        let sessions = Sessions::default();
        assert_eq!(check_not_back(&pool, &sessions).await, 1);

        sqlx::query("UPDATE update_installs SET reboot_state = $2 WHERE id = $1")
            .bind(install)
            .bind(UpdateInstallRebootState::RebootFailed as i16)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(check_not_back(&pool, &sessions).await, 1);
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM alerts WHERE resolved_at IS NULL"
            )
            .await,
            0
        );
        assert_eq!(
            count(&pool, "SELECT count(*) FROM notifications WHERE kind = 7").await,
            2
        );
        assert_eq!(
            count(&pool, "SELECT count(*) FROM notifications WHERE kind = 6").await,
            0
        );
    }

    #[sqlx::test]
    async fn not_back_resolves_when_online_and_does_not_reopen_for_the_install(pool: PgPool) {
        let (env, _, _) = alert_env(&pool).await;
        let (ep, _) = not_back_endpoint(&pool, env, 1).await;
        let sessions = Sessions::default();
        assert_eq!(check_not_back(&pool, &sessions).await, 1);

        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let _reg = sessions.register(ep, tx, 2);
        assert_eq!(check_not_back(&pool, &sessions).await, 1);
        assert_eq!(
            count(&pool, "SELECT count(*) FROM notifications WHERE kind = 7").await,
            2
        );
        assert_eq!(check_not_back(&pool, &sessions).await, 0);
        // Offline again with the install still not back: no new Alert.
        sessions.disconnect(ep);
        assert_eq!(check_not_back(&pool, &sessions).await, 0);
        assert_eq!(count(&pool, "SELECT count(*) FROM alerts").await, 1);
    }

    #[sqlx::test]
    async fn a_not_back_alert_supersedes_the_open_offline_alert_and_blocks_a_new_one(pool: PgPool) {
        let (env, _, _) = alert_env(&pool).await;
        let now = Utc::now();
        let started = now - chrono::Duration::hours(2);
        let sessions = Sessions::default();
        let ep = seen_endpoint(&pool, env, now, 60).await;
        let offline = || async {
            check_offline_alerts(&pool, &sessions, started, Utc::now(), None)
                .await
                .unwrap()
        };
        assert_eq!(offline().await, 1);

        // The install turns not back: the offline Alert is resolved (not by hand) and kind 3 opens.
        install_since(&pool, ep, UpdateInstallRebootState::NotBack, 1).await;
        assert_eq!(check_not_back(&pool, &sessions).await, 1);
        let alerts: Vec<(i16, bool, bool)> = sqlx::query_as(
            "SELECT kind, resolved_at IS NULL, resolved_by_hand FROM alerts ORDER BY kind",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            alerts,
            vec![(OFFLINE, false, false), (NOT_BACK, true, false)]
        );
        // Still away: no "back online", just "not back after reboot".
        let kinds: Vec<i16> = sqlx::query_scalar("SELECT kind FROM notifications ORDER BY kind")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(
            kinds,
            [WENT_OFFLINE, WENT_OFFLINE, WENT_NOT_BACK, WENT_NOT_BACK]
        );

        // While kind 3 is open, the Endpoint past its threshold gets no offline Alert.
        assert_eq!(offline().await, 0);
        assert_eq!(count(&pool, "SELECT count(*) FROM alerts").await, 2);

        // Online resolves kind 3; a later outage gets an offline Alert as usual.
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let _reg = sessions.register(ep, tx, 2);
        assert_eq!(check_not_back(&pool, &sessions).await, 1);
        assert_eq!(offline().await, 0);
        sessions.disconnect(ep);
        assert_eq!(offline().await, 1);
        assert_eq!(check_not_back(&pool, &sessions).await, 0);
        let open: Vec<i16> =
            sqlx::query_scalar("SELECT kind FROM alerts WHERE resolved_at IS NULL")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(open, [OFFLINE]);
    }

    #[sqlx::test]
    async fn not_back_ignores_reboot_failed(pool: PgPool) {
        let (env, _, _) = alert_env(&pool).await;
        let ep = seen_endpoint(&pool, env, Utc::now(), 60).await;
        install_since(&pool, ep, UpdateInstallRebootState::RebootFailed, 1).await;
        assert_eq!(check_not_back(&pool, &Sessions::default()).await, 0);
        assert_eq!(count(&pool, "SELECT count(*) FROM alerts").await, 0);
    }

    #[sqlx::test]
    async fn a_not_back_alert_resolved_by_hand_reopens_only_for_a_later_install(pool: PgPool) {
        let (env, _, _) = alert_env(&pool).await;
        let (ep, _) = not_back_endpoint(&pool, env, 5).await;
        let sessions = Sessions::default();
        assert_eq!(check_not_back(&pool, &sessions).await, 1);
        sqlx::query("UPDATE alerts SET resolved_by_hand = true, resolved_at = now()")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(check_not_back(&pool, &sessions).await, 0);
        assert_eq!(count(&pool, "SELECT count(*) FROM alerts").await, 1);

        let later = install_since(&pool, ep, UpdateInstallRebootState::NotBack, 1).await;
        assert_eq!(check_not_back(&pool, &sessions).await, 1);
        let open: Option<Uuid> =
            sqlx::query_scalar("SELECT update_install_id FROM alerts WHERE resolved_at IS NULL")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(open, Some(later));
    }

    #[sqlx::test]
    async fn not_back_skips_the_grace_and_resolves_silently_when_disabled_or_revoked(pool: PgPool) {
        let (env, _, _) = alert_env(&pool).await;
        let (disabled, _) = not_back_endpoint(&pool, env, 1).await;
        let (revoked, _) = not_back_endpoint(&pool, env, 1).await;
        let sessions = Sessions::default();
        let just_started = Utc::now() - chrono::Duration::minutes(5);
        assert_eq!(
            check_not_back_alerts(&pool, &sessions, just_started, Utc::now(), None)
                .await
                .unwrap(),
            0
        );
        assert_eq!(check_not_back(&pool, &sessions).await, 2);

        sqlx::query("UPDATE endpoints SET alerts_enabled = false WHERE id = $1")
            .bind(disabled)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE endpoints SET revoked_at = now() WHERE id = $1")
            .bind(revoked)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(check_not_back(&pool, &sessions).await, 2);
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM alerts WHERE resolved_at IS NULL"
            )
            .await,
            0
        );
        assert_eq!(
            count(&pool, "SELECT count(*) FROM notifications WHERE kind = 6").await,
            0
        );
        // Neither opens again while off or Revoked.
        sqlx::query("DELETE FROM alerts")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(check_not_back(&pool, &sessions).await, 0);
    }

    #[sqlx::test]
    async fn not_back_notifies_only_recipients_with_access_and_emails_a_digest(pool: PgPool) {
        let (env, alice, bob) = alert_env(&pool).await;
        set_channels(&pool, alice, true, true).await;
        // Bob has access but only email on.
        set_channels(&pool, bob, false, true).await;
        let started = Utc::now() - chrono::Duration::hours(2);
        let notified = || async {
            let rows: Vec<(Uuid, i16)> =
                sqlx::query_as("SELECT operator_id, kind FROM notifications")
                    .fetch_all(&pool)
                    .await
                    .unwrap();
            rows
        };
        not_back_endpoint(&pool, env, 1).await;
        check_not_back_alerts(&pool, &Sessions::default(), started, Utc::now(), Some(URL))
            .await
            .unwrap();
        assert_eq!(notified().await, vec![(alice, WENT_NOT_BACK)]);
        let mut emailed: Vec<(Uuid, String)> =
            sqlx::query_as("SELECT operator_id, subject FROM email_outbox")
                .fetch_all(&pool)
                .await
                .unwrap();
        emailed.sort();
        let subject = "1 Endpoint in lab not back after reboot".to_string();
        let mut expected = vec![(alice, subject.clone()), (bob, subject)];
        expected.sort();
        assert_eq!(emailed, expected);

        // Bob loses access: the dashboard on is not enough.
        sqlx::query("DELETE FROM environment_members WHERE operator_id = $1")
            .bind(bob)
            .execute(&pool)
            .await
            .unwrap();
        set_channels(&pool, bob, true, false).await;
        not_back_endpoint(&pool, env, 1).await;
        check_not_back_alerts(&pool, &Sessions::default(), started, Utc::now(), None)
            .await
            .unwrap();
        assert_eq!(notified().await, vec![(alice, WENT_NOT_BACK); 2]);
    }

    #[sqlx::test]
    async fn audit_retention_removes_a_year_old_entry_and_keeps_a_recent_one(pool: PgPool) {
        for (name, age) in [("old", "13 months"), ("recent", "1 day")] {
            sqlx::query(
                "INSERT INTO audit_log (id, at, actor, action, target_name)
                 VALUES ($1, now() - $2::interval, 'x', 'create_hold', $3)",
            )
            .bind(Uuid::now_v7())
            .bind(age)
            .bind(name)
            .execute(&pool)
            .await
            .unwrap();
        }
        apply_retention(&pool, Retention::default()).await.unwrap();
        let left: Vec<String> = sqlx::query_scalar("SELECT target_name FROM audit_log")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(left, ["recent"]);
    }

    async fn add_webhook(pool: &PgPool, env: Uuid) {
        sqlx::query(
            "INSERT INTO environment_webhooks (id, environment_id, url, format, secret)
             VALUES ($1, $2, 'https://hooks.example.com/x', 'slack', 's')",
        )
        .bind(Uuid::now_v7())
        .bind(env)
        .execute(pool)
        .await
        .unwrap();
    }

    #[sqlx::test]
    async fn webhook_outbox_gets_one_row_per_webhook_per_check_run_without_email(pool: PgPool) {
        let (env, _, _) = alert_env(&pool).await;
        add_webhook(&pool, env).await;
        add_webhook(&pool, env).await;
        let now = Utc::now();
        let started = now - chrono::Duration::hours(2);
        for _ in 0..2 {
            seen_endpoint(&pool, env, now, 60).await;
        }
        // Email is off (no SMTP) but the Server has a public URL.
        let links = Links {
            public_url: Some(URL),
            email: false,
        };
        check_offline_alerts(&pool, &Sessions::default(), started, now, links)
            .await
            .unwrap();
        assert_eq!(count(&pool, "SELECT count(*) FROM webhook_outbox").await, 2);
        assert_eq!(count(&pool, "SELECT count(*) FROM email_outbox").await, 0);
        let body: String = sqlx::query_scalar("SELECT body FROM webhook_outbox LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(body.contains("2 Endpoints in lab went offline"));
    }

    #[sqlx::test]
    async fn webhook_outbox_stays_empty_without_webhooks_or_public_url(pool: PgPool) {
        let (env, _, _) = alert_env(&pool).await;
        let now = Utc::now();
        let started = now - chrono::Duration::hours(2);
        seen_endpoint(&pool, env, now, 60).await;
        check_offline_alerts(&pool, &Sessions::default(), started, now, Some(URL))
            .await
            .unwrap();
        assert_eq!(count(&pool, "SELECT count(*) FROM webhook_outbox").await, 0);

        let env2 = Uuid::now_v7();
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, 'lab2')")
            .bind(env2)
            .execute(&pool)
            .await
            .unwrap();
        add_webhook(&pool, env2).await;
        seen_endpoint(&pool, env2, now, 60).await;
        check_offline_alerts(&pool, &Sessions::default(), started, now, None)
            .await
            .unwrap();
        assert_eq!(count(&pool, "SELECT count(*) FROM webhook_outbox").await, 0);
    }
}
