//! The Update policy scheduler: starts one Update Install per Online Endpoint in each open Update
//! window. State is in `update_policy_runs`, so a restart resumes where it left off.

use chrono::{DateTime, Duration, NaiveDate, NaiveTime, Utc};
use chrono_tz::Tz;
use prost::Message;
use sqlx::PgPool;
use uuid::Uuid;
use valencermm_proto::common::v1::{Inventory, RebootPolicy, UpdateSelection};
use valencermm_proto::operator::v1::{
    UpdateInstallStatus, UpdatePolicy, UpdatePolicyStatus, WindowKey, WindowRollup,
};

use crate::sessions::Sessions;
use crate::update_installs::{self, NewUpdateInstall, RequestError};
use crate::update_window::{next_window, window_containing};

const PENDING: i16 = 1;
const STARTED: i16 = 2;
const MISSED: i16 = 3;
const MISSED_BUSY: i16 = 4;

/// The reserved requester name of scheduled installs; `add_operator` rejects it.
pub const REQUESTER: &str = "policy";

/// How long a busy Endpoint waits before the next start attempt.
const BUSY_RETRY: Duration = Duration::minutes(15);

/// Opens a row for each Endpoint in an enabled policy's open window, starts the pending ones that
/// are Online and not busy, and closes pending ones whose window ended. Endpoints inside the
/// startup grace are left alone. Returns the rows changed.
pub async fn run_policies(
    pool: &PgPool,
    sessions: &Sessions,
    started_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> sqlx::Result<u64> {
    let in_grace = |threshold: Option<i32>| {
        threshold.is_some_and(|t| now - started_at <= Duration::minutes(t.into()))
    };
    let mut changed = 0;

    type Open = (
        Uuid,
        Vec<i16>,
        NaiveTime,
        i16,
        i16,
        i16,
        String,
        i32,
        Option<Vec<u8>>,
    );
    let endpoints: Vec<Open> = sqlx::query_as(
        "SELECT e.id, p.days, p.start_time, p.length_hours, p.selection, p.reboot, p.timezone,
                coalesce(e.offline_threshold_minutes, env.offline_threshold_minutes),
                (SELECT inventory FROM inventories WHERE endpoint_id = e.id
                 ORDER BY received_at DESC, id DESC LIMIT 1)
         FROM endpoints e
         JOIN environments env ON env.id = e.environment_id
         JOIN update_policies p ON p.environment_id = env.id
         WHERE p.enabled AND e.revoked_at IS NULL",
    )
    .fetch_all(pool)
    .await?;
    for (id, days, start, hours, selection, reboot, timezone, threshold, inventory) in endpoints {
        if in_grace(Some(threshold)) {
            continue;
        }
        let inventory = inventory.and_then(|b| Inventory::decode(b.as_slice()).ok());
        if inventory
            .as_ref()
            .and_then(|i| i.os.as_ref())
            .is_some_and(|os| os.family == "macos")
        {
            continue;
        }
        let policy = UpdatePolicy {
            enabled: true,
            days: days.into_iter().map(|d| d as u32).collect(),
            start_time: start.format("%H:%M").to_string(),
            length_hours: hours as u32,
            timezone,
            ..Default::default()
        };
        let tz = inventory.as_ref().map(|i| i.timezone.as_str());
        let Some(w) = window_containing(&policy, tz.filter(|t| !t.is_empty()), now) else {
            continue;
        };
        // The zone `window_containing` used, so the key's date matches the window.
        let Some(zone) = tz
            .and_then(|t| t.parse::<Tz>().ok())
            .or_else(|| policy.timezone.parse().ok())
        else {
            continue;
        };
        changed += sqlx::query(
            "INSERT INTO update_policy_runs
                 (endpoint_id, window_start, window_end, state, selection, reboot,
                  rollup_local_date, rollup_start_time)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(w.start)
        .bind(w.end)
        .bind(PENDING)
        .bind(selection)
        .bind(reboot)
        .bind(w.start.with_timezone(&zone).date_naive())
        .bind(start)
        .execute(pool)
        .await?
        .rows_affected();
    }

    type Pending = (
        Uuid,
        DateTime<Utc>,
        DateTime<Utc>,
        i16,
        i16,
        Option<DateTime<Utc>>,
        bool,
        Option<i32>,
    );
    let pending: Vec<Pending> = sqlx::query_as(
        "SELECT r.endpoint_id, r.window_start, r.window_end, r.selection, r.reboot, r.next_attempt_at,
                coalesce(p.enabled, false),
                coalesce(e.offline_threshold_minutes, env.offline_threshold_minutes)
         FROM update_policy_runs r
         LEFT JOIN endpoints e ON e.id = r.endpoint_id
         LEFT JOIN environments env ON env.id = e.environment_id
         LEFT JOIN update_policies p ON p.environment_id = env.id
         WHERE r.state = $1",
    )
    .bind(PENDING)
    .fetch_all(pool)
    .await?;
    for (id, start, end, selection, reboot, next_attempt, enabled, threshold) in pending {
        if in_grace(threshold) {
            continue;
        }
        let key = (id, start);
        if end <= now {
            let state = if next_attempt.is_some() {
                MISSED_BUSY
            } else {
                MISSED
            };
            changed += set_state(pool, key, state, None, None).await?;
            continue;
        }
        if !enabled || next_attempt.is_some_and(|t| t > now) || !sessions.is_online(id) {
            continue;
        }
        let busy: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM update_installs WHERE endpoint_id = $1 AND status IN ($2, $3))",
        )
        .bind(id)
        .bind(UpdateInstallStatus::Requested as i16)
        .bind(UpdateInstallStatus::Running as i16)
        .fetch_one(pool)
        .await?;
        let new = NewUpdateInstall {
            endpoint_id: id,
            operator_username: REQUESTER.into(),
            selection: UpdateSelection::try_from(selection as i32).unwrap_or_default(),
            reboot: RebootPolicy::try_from(reboot as i32).unwrap_or_default(),
        };
        let result = if busy {
            Ok((Uuid::nil(), UpdateInstallStatus::RejectedBusy))
        } else {
            update_installs::request(pool, sessions, new).await
        };
        changed += match result {
            Ok((install, UpdateInstallStatus::Requested)) => {
                set_state(pool, key, STARTED, Some(install), None).await?
            }
            Ok((_, UpdateInstallStatus::RejectedBusy)) => {
                set_state(pool, key, PENDING, None, Some(now + BUSY_RETRY)).await?
            }
            // Offline (a race), no supported inventory yet, or a Hold the Agent is too old to honour: try again next tick.
            Ok(_)
            | Err(
                RequestError::NotFound | RequestError::Unsupported | RequestError::HoldsUnsupported,
            ) => 0,
            Err(RequestError::Db(e)) => return Err(e),
        };
    }
    close_rollups(pool, now).await?;
    Ok(changed)
}

/// The six rollup counts of a window's runs, in column order; binds $2 to $4 are the run states
/// and $5 to $7 the install statuses. Shared by the rollup writer and the in-progress read.
const COUNTS: &str = "(count(*) FILTER (WHERE r.state = $2 AND i.status = $5))::int,
                (count(*) FILTER (WHERE r.state = $2 AND i.status = $6))::int,
                (count(*) FILTER (WHERE r.state = $2 AND i.status = $7))::int,
                (count(*) FILTER (WHERE r.state = $3))::int,
                (count(*) FILTER (WHERE r.state = $4))::int,
                (count(*) FILTER (WHERE r.state = $2
                                    AND coalesce(i.status, 0) NOT IN ($5, $6, $7)))::int";

type RollupRow = (NaiveDate, NaiveTime, i32, i32, i32, i32, i32, i32);

fn rollup((date, time, a, b, c, d, e, f): RollupRow) -> WindowRollup {
    WindowRollup {
        key: Some(key(date, time)),
        succeeded: a as u32,
        failed: b as u32,
        interrupted: c as u32,
        missed: d as u32,
        missed_busy: e as u32,
        in_progress: f as u32,
    }
}

fn key(date: NaiveDate, time: NaiveTime) -> WindowKey {
    WindowKey {
        local_date: date.format("%Y-%m-%d").to_string(),
        start_time: time.format("%H:%M").to_string(),
    }
}

/// The Environment's next window (the earliest across its tracked Endpoints, each in its own
/// timezone), its last closed rollup and the newest window not yet closed.
pub async fn status(
    pool: &PgPool,
    environment: Uuid,
    policy: &UpdatePolicy,
    now: DateTime<Utc>,
) -> sqlx::Result<UpdatePolicyStatus> {
    let inventories: Vec<(Option<Vec<u8>>,)> = sqlx::query_as(
        "SELECT (SELECT inventory FROM inventories WHERE endpoint_id = e.id
                 ORDER BY received_at DESC, id DESC LIMIT 1)
         FROM endpoints e WHERE e.environment_id = $1 AND e.revoked_at IS NULL",
    )
    .bind(environment)
    .fetch_all(pool)
    .await?;
    let mut zones: Vec<Option<String>> = Vec::new();
    for (inventory,) in inventories {
        let inventory = inventory.and_then(|b| Inventory::decode(b.as_slice()).ok());
        if inventory
            .as_ref()
            .and_then(|i| i.os.as_ref())
            .is_some_and(|os| os.family == "macos")
        {
            continue;
        }
        // An unparseable Inventory timezone falls back to the policy's, as the scheduler does.
        zones.push(
            inventory
                .map(|i| i.timezone)
                .filter(|t| t.parse::<Tz>().is_ok()),
        );
    }
    if zones.is_empty() {
        zones.push(None);
    }
    let next = zones
        .iter()
        .filter_map(|tz| {
            let w = next_window(policy, tz.as_deref(), now)?;
            let zone: Tz = tz.as_deref().unwrap_or(&policy.timezone).parse().ok()?;
            Some((w.start, w.start.with_timezone(&zone).date_naive()))
        })
        .min()
        .and_then(|(_, date)| {
            Some(key(
                date,
                NaiveTime::parse_from_str(&policy.start_time, "%H:%M").ok()?,
            ))
        });
    let last_closed: Option<RollupRow> = sqlx::query_as(
        "SELECT local_date, start_time, succeeded, failed, interrupted, missed, missed_busy,
                in_progress
         FROM update_window_rollups WHERE environment_id = $1
         ORDER BY local_date DESC, start_time DESC LIMIT 1",
    )
    .bind(environment)
    .fetch_optional(pool)
    .await?;
    let in_progress: Option<RollupRow> = sqlx::query_as(&format!(
        "SELECT r.rollup_local_date, r.rollup_start_time, {COUNTS}
         FROM update_policy_runs r
         JOIN endpoints e ON e.id = r.endpoint_id
         LEFT JOIN update_installs i ON i.id = r.update_install_id
         WHERE e.environment_id = $1 AND r.rollup_local_date IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM update_window_rollups w
                           WHERE w.environment_id = e.environment_id
                             AND w.local_date = r.rollup_local_date
                             AND w.start_time = r.rollup_start_time)
         GROUP BY r.rollup_local_date, r.rollup_start_time
         ORDER BY r.rollup_local_date DESC, r.rollup_start_time DESC LIMIT 1"
    ))
    .bind(environment)
    .bind(STARTED)
    .bind(MISSED)
    .bind(MISSED_BUSY)
    .bind(UpdateInstallStatus::Succeeded as i16)
    .bind(UpdateInstallStatus::Failed as i16)
    .bind(UpdateInstallStatus::Interrupted as i16)
    .fetch_optional(pool)
    .await?;
    Ok(UpdatePolicyStatus {
        enabled: policy.enabled,
        next_window: next,
        last_closed: last_closed.map(rollup),
        in_progress: in_progress.map(rollup),
    })
}

/// Writes a rollup for each window key whose runs have all ended and none is pending. Idempotent:
/// a closed rollup is never recomputed.
async fn close_rollups(pool: &PgPool, now: DateTime<Utc>) -> sqlx::Result<()> {
    sqlx::query(&format!(
        "INSERT INTO update_window_rollups
             (environment_id, local_date, start_time, succeeded, failed, interrupted, missed,
              missed_busy, in_progress, closed_at)
         SELECT e.environment_id, r.rollup_local_date, r.rollup_start_time,
                {COUNTS},
                $1
         FROM update_policy_runs r
         JOIN endpoints e ON e.id = r.endpoint_id
         LEFT JOIN update_installs i ON i.id = r.update_install_id
         WHERE r.rollup_local_date IS NOT NULL
         GROUP BY e.environment_id, r.rollup_local_date, r.rollup_start_time
         HAVING bool_and(r.window_end <= $1) AND bool_and(r.state <> $8)
         ON CONFLICT DO NOTHING",
    ))
    .bind(now)
    .bind(STARTED)
    .bind(MISSED)
    .bind(MISSED_BUSY)
    .bind(UpdateInstallStatus::Succeeded as i16)
    .bind(UpdateInstallStatus::Failed as i16)
    .bind(UpdateInstallStatus::Interrupted as i16)
    .bind(PENDING)
    .execute(pool)
    .await?;
    Ok(())
}

/// The Agent rejected a started run's install as busy: back to pending, to retry later.
pub async fn retry_busy(pool: &PgPool, install: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE update_policy_runs
         SET state = $2, next_attempt_at = now() + make_interval(secs => $3)
         WHERE update_install_id = $1 AND state = $4",
    )
    .bind(install)
    .bind(PENDING)
    .bind(BUSY_RETRY.num_seconds() as f64)
    .bind(STARTED)
    .execute(pool)
    .await?;
    Ok(())
}

/// Sets a pending row's state, install and next attempt. Returns the rows changed.
async fn set_state(
    pool: &PgPool,
    (endpoint_id, window_start): (Uuid, DateTime<Utc>),
    state: i16,
    install: Option<Uuid>,
    next_attempt: Option<DateTime<Utc>>,
) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE update_policy_runs
         SET state = $3, update_install_id = $4, next_attempt_at = coalesce($5, next_attempt_at)
         WHERE endpoint_id = $1 AND window_start = $2 AND state = $6",
    )
    .bind(endpoint_id)
    .bind(window_start)
    .bind(state)
    .bind(install)
    .bind(next_attempt)
    .bind(PENDING)
    .execute(pool)
    .await?
    .rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;
    use valencermm_proto::common::v1::{UpdateInstallOutcome, UpdateInstallOutcomeKind};

    fn utc(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    // 2026-06-03 is a Wednesday. Window: Wed 02:00 UTC, 3 h.
    const OPEN: &str = "2026-06-03T02:30:00Z";

    async fn env_with_policy(pool: &PgPool) -> Uuid {
        let env = Uuid::now_v7();
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, $1::text)")
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO update_policies (environment_id, enabled, days, start_time, length_hours,
                                          selection, reboot, timezone)
             VALUES ($1, true, '{3}', '02:00', 3, 2, 1, 'UTC')",
        )
        .bind(env)
        .execute(pool)
        .await
        .unwrap();
        env
    }

    async fn endpoint_in(pool: &PgPool, env: Uuid, family: &str, tz: &str) -> Uuid {
        let ep = Uuid::now_v7();
        sqlx::query("INSERT INTO endpoints (id, environment_id, hostname) VALUES ($1, $2, 'h')")
            .bind(ep)
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        let inv = Inventory {
            timezone: tz.into(),
            os: Some(valencermm_proto::common::v1::OsInfo {
                family: family.into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        sqlx::query(
            "INSERT INTO inventories (endpoint_id, collected_at, received_at, inventory)
             VALUES ($1, now(), now(), $2)",
        )
        .bind(ep)
        .bind(inv.encode_to_vec())
        .execute(pool)
        .await
        .unwrap();
        ep
    }

    async fn endpoint(pool: &PgPool) -> (Uuid, Uuid) {
        let env = env_with_policy(pool).await;
        (env, endpoint_in(pool, env, "linux", "UTC").await)
    }

    fn online(sessions: &Sessions, ep: Uuid) -> impl Sized {
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        (rx, sessions.register(ep, tx, 2))
    }

    /// `run_policies` with a Server that started long ago.
    async fn tick(pool: &PgPool, sessions: &Sessions, now: &str) -> u64 {
        run_policies(pool, sessions, utc("2026-06-01T00:00:00Z"), utc(now))
            .await
            .unwrap()
    }

    async fn runs(pool: &PgPool, ep: Uuid) -> Vec<(i16, i16, i16, Option<Uuid>)> {
        sqlx::query_as(
            "SELECT state, selection, reboot, update_install_id FROM update_policy_runs
             WHERE endpoint_id = $1 ORDER BY window_start",
        )
        .bind(ep)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    async fn installs(pool: &PgPool, ep: Uuid) -> Vec<(Uuid, String, i16)> {
        sqlx::query_as(
            "SELECT id, operator_username, status FROM update_installs WHERE endpoint_id = $1",
        )
        .bind(ep)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    #[sqlx::test]
    async fn two_ticks_start_one_install(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        let _on = online(&sessions, ep);
        assert_eq!(tick(&pool, &sessions, OPEN).await, 2);
        assert_eq!(tick(&pool, &sessions, "2026-06-03T02:31:00Z").await, 0);
        let i = installs(&pool, ep).await;
        assert_eq!(i.len(), 1);
        assert_eq!(i[0].1, "policy");
        assert_eq!(runs(&pool, ep).await, vec![(STARTED, 2, 1, Some(i[0].0))]);
    }

    #[sqlx::test]
    async fn starts_once_the_endpoint_comes_online(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        tick(&pool, &sessions, OPEN).await;
        assert_eq!(runs(&pool, ep).await[0].0, PENDING);
        let _on = online(&sessions, ep);
        tick(&pool, &sessions, "2026-06-03T03:00:00Z").await;
        assert_eq!(runs(&pool, ep).await[0].0, STARTED);
        assert_eq!(installs(&pool, ep).await.len(), 1);
    }

    #[sqlx::test]
    async fn busy_endpoint_retries_every_15_minutes_then_misses_busy(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        sqlx::query("INSERT INTO update_installs (id, endpoint_id, endpoint_hostname, operator_username, selection, reboot, status) VALUES ($1, $2, 'h', 'alice', 1, 1, 2)")
            .bind(Uuid::now_v7())
            .bind(ep)
            .execute(&pool)
            .await
            .unwrap();
        let sessions = Sessions::default();
        let _on = online(&sessions, ep);
        assert_eq!(tick(&pool, &sessions, OPEN).await, 2);
        // Next attempt at 02:45.
        assert_eq!(tick(&pool, &sessions, "2026-06-03T02:44:00Z").await, 0);
        assert_eq!(tick(&pool, &sessions, "2026-06-03T02:45:00Z").await, 1);
        assert_eq!(tick(&pool, &sessions, "2026-06-03T05:00:00Z").await, 1);
        assert_eq!(runs(&pool, ep).await[0].0, MISSED_BUSY);
        assert_eq!(installs(&pool, ep).await.len(), 1);
    }

    #[sqlx::test]
    async fn offline_all_window_is_missed(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        tick(&pool, &sessions, OPEN).await;
        assert_eq!(tick(&pool, &sessions, "2026-06-03T04:59:00Z").await, 0);
        assert_eq!(tick(&pool, &sessions, "2026-06-03T05:00:00Z").await, 1);
        assert_eq!(runs(&pool, ep).await[0].0, MISSED);
        assert!(installs(&pool, ep).await.is_empty());
    }

    #[sqlx::test]
    async fn failed_install_is_not_retried(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        let _on = online(&sessions, ep);
        tick(&pool, &sessions, OPEN).await;
        sqlx::query("UPDATE update_installs SET status = $1")
            .bind(UpdateInstallStatus::Failed as i16)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(tick(&pool, &sessions, "2026-06-03T03:00:00Z").await, 0);
        assert_eq!(installs(&pool, ep).await.len(), 1);
        assert_eq!(runs(&pool, ep).await.len(), 1);
    }

    /// Starts the policy install at `OPEN`, then stores `outcome` for it as the Endpoint's.
    async fn started_then(
        pool: &PgPool,
        sessions: &Sessions,
        ep: Uuid,
        kind: UpdateInstallOutcomeKind,
    ) -> Uuid {
        tick(pool, sessions, OPEN).await;
        let id = installs(pool, ep).await[0].0;
        let outcome = UpdateInstallOutcome {
            id: id.to_string(),
            kind: kind as i32,
            ..Default::default()
        };
        update_installs::record_outcome(pool, ep, &outcome)
            .await
            .unwrap();
        id
    }

    #[sqlx::test]
    async fn agent_busy_retries_in_15_minutes_then_misses_busy(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        let _on = online(&sessions, ep);
        started_then(&pool, &sessions, ep, UpdateInstallOutcomeKind::RejectedBusy).await;
        let (state, wait): (i16, f64) = sqlx::query_as(
            "SELECT state, extract(epoch FROM next_attempt_at - now())::float8
             FROM update_policy_runs",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(state, PENDING);
        assert!((wait - 900.0).abs() < 60.0, "{wait}");
        // The test clock is fake: pin the attempt to 02:45.
        sqlx::query("UPDATE update_policy_runs SET next_attempt_at = $1")
            .bind(utc("2026-06-03T02:45:00Z"))
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(tick(&pool, &sessions, "2026-06-03T02:44:00Z").await, 0);
        assert_eq!(installs(&pool, ep).await.len(), 1);
        assert_eq!(tick(&pool, &sessions, "2026-06-03T02:45:00Z").await, 1);
        assert_eq!(installs(&pool, ep).await.len(), 2);
        assert_eq!(runs(&pool, ep).await[0].0, STARTED);
        // Busy again, window closed.
        sqlx::query("UPDATE update_policy_runs SET state = $1, next_attempt_at = $2")
            .bind(PENDING)
            .bind(utc("2026-06-03T03:00:00Z"))
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(tick(&pool, &sessions, "2026-06-03T05:00:00Z").await, 1);
        assert_eq!(runs(&pool, ep).await[0].0, MISSED_BUSY);
    }

    #[sqlx::test]
    async fn a_failed_outcome_leaves_the_run_started(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        let _on = online(&sessions, ep);
        started_then(
            &pool,
            &sessions,
            ep,
            UpdateInstallOutcomeKind::FailedToStart,
        )
        .await;
        assert_eq!(runs(&pool, ep).await[0].0, STARTED);
        assert_eq!(tick(&pool, &sessions, "2026-06-03T03:00:00Z").await, 0);
        assert_eq!(installs(&pool, ep).await.len(), 1);
    }

    #[sqlx::test]
    async fn the_snapshot_wins_over_later_edits(pool: PgPool) {
        let (env, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        tick(&pool, &sessions, OPEN).await;
        sqlx::query("UPDATE update_policies SET selection = 1, reboot = 2, days = '{3,4}'")
            .execute(&pool)
            .await
            .unwrap();
        let _on = online(&sessions, ep);
        tick(&pool, &sessions, "2026-06-03T03:00:00Z").await;
        let stored: (i16, i16) =
            sqlx::query_as("SELECT selection, reboot FROM update_installs WHERE endpoint_id = $1")
                .bind(ep)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(stored, (2, 1));
        // Thursday's window carries the new values.
        tick(&pool, &sessions, "2026-06-04T02:30:00Z").await;
        let r = runs(&pool, ep).await;
        assert_eq!((r[1].1, r[1].2), (1, 2));
        let _ = env;
    }

    #[sqlx::test]
    async fn restart_resumes_pending_and_leaves_started(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        tick(&pool, &sessions, OPEN).await;
        let _on = online(&sessions, ep);
        // A fresh Server inside its grace starts nothing; later it starts exactly one.
        let restarted = utc("2026-06-03T02:35:00Z");
        let now = utc("2026-06-03T02:40:00Z");
        assert_eq!(
            run_policies(&pool, &sessions, restarted, now)
                .await
                .unwrap(),
            0
        );
        let now = utc("2026-06-03T03:00:00Z");
        assert_eq!(
            run_policies(&pool, &sessions, restarted, now)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            run_policies(&pool, &sessions, restarted, now)
                .await
                .unwrap(),
            0
        );
        assert_eq!(installs(&pool, ep).await.len(), 1);
    }

    #[sqlx::test]
    async fn disabled_policy_stops_new_rows_and_starts(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        tick(&pool, &sessions, OPEN).await;
        sqlx::query("UPDATE update_policies SET enabled = false")
            .execute(&pool)
            .await
            .unwrap();
        let _on = online(&sessions, ep);
        assert_eq!(tick(&pool, &sessions, "2026-06-03T03:00:00Z").await, 0);
        assert!(installs(&pool, ep).await.is_empty());
        // The old pending row closes, but next week's window gets no row.
        assert_eq!(tick(&pool, &sessions, "2026-06-10T02:30:00Z").await, 1);
        assert_eq!(runs(&pool, ep).await.len(), 1);
        assert_eq!(runs(&pool, ep).await[0].0, MISSED);
    }

    #[sqlx::test]
    async fn disabled_policy_leaves_started_rows(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        let _on = online(&sessions, ep);
        tick(&pool, &sessions, OPEN).await;
        sqlx::query("UPDATE update_policies SET enabled = false")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(tick(&pool, &sessions, "2026-06-03T06:00:00Z").await, 0);
        assert_eq!(runs(&pool, ep).await[0].0, STARTED);
    }

    #[sqlx::test]
    async fn each_endpoint_uses_its_own_timezone(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        let utc_ep = endpoint_in(&pool, env, "linux", "UTC").await;
        // 02:00 in Tokyo is 17:00 UTC the day before.
        let tokyo = endpoint_in(&pool, env, "linux", "Asia/Tokyo").await;
        let sessions = Sessions::default();
        tick(&pool, &sessions, OPEN).await;
        assert_eq!(runs(&pool, utc_ep).await.len(), 1);
        assert!(runs(&pool, tokyo).await.is_empty());
        // 2026-06-02 17:30Z is Wed 02:30 in Tokyo.
        tick(&pool, &sessions, "2026-06-02T17:30:00Z").await;
        assert_eq!(runs(&pool, tokyo).await.len(), 1);
    }

    #[sqlx::test]
    async fn revoked_and_macos_endpoints_get_no_row(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        let revoked = endpoint_in(&pool, env, "linux", "UTC").await;
        sqlx::query("UPDATE endpoints SET revoked_at = now() WHERE id = $1")
            .bind(revoked)
            .execute(&pool)
            .await
            .unwrap();
        let mac = endpoint_in(&pool, env, "macos", "UTC").await;
        let sessions = Sessions::default();
        assert_eq!(tick(&pool, &sessions, OPEN).await, 0);
        assert!(runs(&pool, revoked).await.is_empty());
        assert!(runs(&pool, mac).await.is_empty());
    }

    type Rollup = (NaiveDate, NaiveTime, i32, i32, i32, i32, i32, i32);

    async fn rollups(pool: &PgPool) -> Vec<Rollup> {
        sqlx::query_as(
            "SELECT local_date, start_time, succeeded, failed, interrupted, missed, missed_busy,
                    in_progress FROM update_window_rollups ORDER BY local_date, start_time",
        )
        .fetch_all(pool)
        .await
        .unwrap()
    }

    async fn closed_at(pool: &PgPool) -> DateTime<Utc> {
        sqlx::query_scalar("SELECT closed_at FROM update_window_rollups")
            .fetch_one(pool)
            .await
            .unwrap()
    }

    fn date(s: &str) -> NaiveDate {
        s.parse().unwrap()
    }

    fn time(s: &str) -> NaiveTime {
        s.parse().unwrap()
    }

    #[sqlx::test]
    async fn one_rollup_across_timezones_closes_once_and_stays(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        let a = endpoint_in(&pool, env, "linux", "UTC").await;
        let b = endpoint_in(&pool, env, "linux", "America/New_York").await;
        let sessions = Sessions::default();
        // A's window is 02:00-05:00 UTC, B's 06:00-09:00 UTC; both are 02:00 on 2026-06-03 locally.
        tick(&pool, &sessions, OPEN).await;
        tick(&pool, &sessions, "2026-06-03T06:30:00Z").await;
        let key = "SELECT rollup_local_date, rollup_start_time FROM update_policy_runs
                   WHERE endpoint_id = $1";
        for ep in [a, b] {
            let k: (NaiveDate, NaiveTime) =
                sqlx::query_as(key).bind(ep).fetch_one(&pool).await.unwrap();
            assert_eq!(k, (date("2026-06-03"), time("02:00")));
        }
        // A's window has ended, B's has not.
        assert!(rollups(&pool).await.is_empty());
        tick(&pool, &sessions, "2026-06-03T09:00:00Z").await;
        assert_eq!(
            rollups(&pool).await,
            vec![(date("2026-06-03"), time("02:00"), 0, 0, 0, 2, 0, 0)]
        );
        let first = closed_at(&pool).await;
        tick(&pool, &sessions, "2026-06-03T10:00:00Z").await;
        assert_eq!(closed_at(&pool).await, first);
        assert_eq!(rollups(&pool).await.len(), 1);
    }

    #[sqlx::test]
    async fn rollup_counts_each_outcome(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        let sessions = Sessions::default();
        // (run state, install status): succeeded, failed, interrupted, missed, missed (busy), running.
        let cases = [
            (STARTED, Some(3)),
            (STARTED, Some(4)),
            (STARTED, Some(5)),
            (MISSED, None),
            (MISSED_BUSY, None),
            (STARTED, Some(2)),
        ];
        let mut eps = Vec::new();
        for _ in cases {
            eps.push(endpoint_in(&pool, env, "linux", "UTC").await);
        }
        tick(&pool, &sessions, OPEN).await;
        for (ep, (state, status)) in eps.into_iter().zip(cases) {
            let install = status.map(|s| (Uuid::now_v7(), s));
            if let Some((id, status)) = install {
                sqlx::query(
                    "INSERT INTO update_installs
                         (id, endpoint_id, endpoint_hostname, operator_username, selection, reboot,
                          status)
                     VALUES ($1, $2, 'h', 'policy', 2, 1, $3)",
                )
                .bind(id)
                .bind(ep)
                .bind(status as i16)
                .execute(&pool)
                .await
                .unwrap();
            }
            sqlx::query(
                "UPDATE update_policy_runs SET state = $2, update_install_id = $3
                 WHERE endpoint_id = $1",
            )
            .bind(ep)
            .bind(state)
            .bind(install.map(|(id, _)| id))
            .execute(&pool)
            .await
            .unwrap();
        }
        tick(&pool, &sessions, "2026-06-03T05:00:00Z").await;
        assert_eq!(
            rollups(&pool).await,
            vec![(date("2026-06-03"), time("02:00"), 1, 1, 1, 1, 1, 1)]
        );
    }

    #[sqlx::test]
    async fn a_start_time_edit_gives_the_next_window_a_new_key(pool: PgPool) {
        let (env, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        tick(&pool, &sessions, OPEN).await;
        sqlx::query("UPDATE update_policies SET start_time = '04:00' WHERE environment_id = $1")
            .bind(env)
            .execute(&pool)
            .await
            .unwrap();
        tick(&pool, &sessions, "2026-06-10T04:30:00Z").await;
        tick(&pool, &sessions, "2026-06-10T07:00:00Z").await;
        let keys: Vec<(NaiveDate, NaiveTime)> = sqlx::query_as(
            "SELECT rollup_local_date, rollup_start_time FROM update_policy_runs
             WHERE endpoint_id = $1 ORDER BY window_start",
        )
        .bind(ep)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            keys,
            vec![
                (date("2026-06-03"), time("02:00")),
                (date("2026-06-10"), time("04:00"))
            ]
        );
        let r = rollups(&pool).await;
        assert_eq!(r.len(), 2);
        assert_eq!((r[0].0, r[0].1), keys[0]);
        assert_eq!((r[1].0, r[1].1), keys[1]);
    }

    #[sqlx::test]
    async fn rows_without_a_key_never_roll_up(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        sqlx::query(
            "INSERT INTO update_policy_runs
                 (endpoint_id, window_start, window_end, state, selection, reboot)
             VALUES ($1, '2026-05-27T02:00:00Z', '2026-05-27T05:00:00Z', 3, 2, 1)",
        )
        .bind(ep)
        .execute(&pool)
        .await
        .unwrap();
        tick(&pool, &Sessions::default(), "2026-06-03T05:00:00Z").await;
        assert!(rollups(&pool)
            .await
            .iter()
            .all(|r| r.0 != date("2026-05-27")));
        let (null_rows,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM update_policy_runs WHERE rollup_local_date IS NULL",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(null_rows, 1);
    }
}
