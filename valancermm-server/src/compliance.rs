//! An Endpoint's Compliance state from its stored Update data: pure, the caller passes `now`.

use std::collections::HashMap;

use chrono::{DateTime, Duration, Utc};
use valancermm_proto::operator::v1::{
    BehindReason, Compliance, ComplianceState, Hold, UpdateInstallStatus,
};

use sqlx::PgPool;
use uuid::Uuid;

use crate::holds::matching_hold;
use crate::operator_service::{hold_from_row, HoldRow, HOLD_SELECT};

/// The Environment's thresholds, in days.
pub struct Thresholds {
    pub behind_days: u32,
    pub stale_days: u32,
    /// Consecutive missed Update windows that make an Endpoint Behind (0: never).
    pub behind_windows: u32,
}

/// What is stored about one Endpoint.
pub struct Stored<'a> {
    pub refreshed_at: Option<DateTime<Utc>>,
    pub behind_since: Option<DateTime<Utc>>,
    pub last_check_failed: bool,
    /// The latest started scheduled run's Update Install failed (false when the policy is off).
    pub last_run_failed: bool,
    /// Missed scheduled windows in a row, newest first (0 when the policy is off).
    pub missed_in_a_row: u32,
    /// Pending Updates as (install key, security, first seen).
    pub pending: &'a [(String, Option<bool>, DateTime<Utc>)],
}

pub fn compute(stored: &Stored, holds: &[Hold], t: &Thresholds, now: DateTime<Utc>) -> Compliance {
    let held = |key: &str| matching_hold(holds, key, now).is_some();
    let mut reasons = Vec::new();
    // Never clean (no `behind_since`): the oldest non-held security Update's first-seen time starts the clock.
    let oldest_open_security = stored
        .pending
        .iter()
        .filter(|(key, security, _)| *security == Some(true) && !held(key))
        .map(|p| p.2)
        .min();
    if let Some(first) = oldest_open_security {
        let since = stored.behind_since.unwrap_or(first);
        if now - since > Duration::days(t.behind_days.into()) {
            reasons.push(BehindReason::PendingSecurityTooLong);
        }
    }
    if stored
        .refreshed_at
        .is_some_and(|r| now - r > Duration::days(t.stale_days.into()))
    {
        reasons.push(BehindReason::ListStale);
    }
    if stored.last_run_failed
        || (t.behind_windows > 0 && stored.missed_in_a_row >= t.behind_windows)
    {
        reasons.push(BehindReason::ScheduledPatching);
    }
    let state = if !reasons.is_empty() {
        ComplianceState::Behind
    } else if stored.refreshed_at.is_none() || stored.last_check_failed {
        ComplianceState::Unknown
    } else {
        ComplianceState::Compliant
    };
    Compliance {
        state: state.into(),
        reasons: reasons.into_iter().map(Into::into).collect(),
        last_check_failed: stored.last_check_failed,
        held_count: stored.pending.iter().filter(|(k, _, _)| held(k)).count() as u32,
        behind_since: stored.behind_since.map(|t| prost_types::Timestamp {
            seconds: t.timestamp(),
            nanos: t.timestamp_subsec_nanos() as i32,
        }),
        behind_days: t.behind_days,
        stale_days: t.stale_days,
    }
}

/// The scheduled-run facts from one Endpoint's runs, newest first, as (run state, linked install
/// status): whether the latest started run's install failed, and the leading count of missed runs.
fn scheduled_facts(runs: &[(i16, Option<i16>)]) -> (bool, u32) {
    // 2 started, 3 and 4 missed; install status 4 is Failed.
    let last_run_failed = runs
        .iter()
        .find(|r| r.0 == 2)
        .is_some_and(|r| r.1 == Some(UpdateInstallStatus::Failed as i16));
    let missed = runs.iter().take_while(|r| matches!(r.0, 3 | 4)).count();
    (last_run_failed, missed as u32)
}

/// Computes the Compliance of each given Endpoint from stored data: its Environment's thresholds
/// (14 and 7 days without a policy row), pending Updates and active Holds. Unknown ids are absent.
pub async fn load(
    pool: &PgPool,
    ids: &[Uuid],
    now: DateTime<Utc>,
) -> sqlx::Result<HashMap<Uuid, Compliance>> {
    type Row = (
        Uuid,
        Uuid,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        bool,
    );
    let stored: Vec<Row> = sqlx::query_as(
        "SELECT id, environment_id, update_metadata_refreshed_at, behind_since,
                update_check_failed_at IS NOT NULL
         FROM endpoints WHERE id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(pool)
    .await?;
    let pending: Vec<(Uuid, String, Option<bool>, DateTime<Utc>)> = sqlx::query_as(
        "SELECT endpoint_id, install_key, security, first_seen_at FROM pending_updates
         WHERE endpoint_id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(pool)
    .await?;
    let env_ids: Vec<Uuid> = stored.iter().map(|s| s.1).collect();
    let policies: Vec<(Uuid, i32, i32, i32, bool)> = sqlx::query_as(
        "SELECT environment_id, behind_days, stale_days, behind_windows, enabled FROM update_policies
         WHERE environment_id = ANY($1)",
    )
    .bind(&env_ids)
    .fetch_all(pool)
    .await?;
    let runs: Vec<(Uuid, i16, Option<i16>)> = sqlx::query_as(
        "SELECT r.endpoint_id, r.state, i.status FROM update_policy_runs r
         LEFT JOIN update_installs i ON i.id = r.update_install_id
         WHERE r.endpoint_id = ANY($1) ORDER BY r.window_start DESC",
    )
    .bind(ids)
    .fetch_all(pool)
    .await?;
    let holds: Vec<Hold> = sqlx::query_as::<_, HoldRow>(&format!(
        "{HOLD_SELECT} WHERE environment_id = ANY($1)
         AND ended_at IS NULL AND (expires_at IS NULL OR expires_at > now())"
    ))
    .bind(&env_ids)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(hold_from_row)
    .collect();
    Ok(stored
        .iter()
        .map(|(id, env, refreshed_at, behind_since, failed)| {
            let (behind_days, stale_days, behind_windows, enabled) = policies
                .iter()
                .find(|p| p.0 == *env)
                .map_or((14, 7, 2, false), |p| {
                    (p.1 as u32, p.2 as u32, p.3 as u32, p.4)
                });
            let (last_run_failed, missed_in_a_row) = if enabled {
                let runs: Vec<_> = runs
                    .iter()
                    .filter(|r| r.0 == *id)
                    .map(|r| (r.1, r.2))
                    .collect();
                scheduled_facts(&runs)
            } else {
                (false, 0)
            };
            let pending: Vec<(String, Option<bool>, DateTime<Utc>)> = pending
                .iter()
                .filter(|p| p.0 == *id)
                .map(|p| (p.1.clone(), p.2, p.3))
                .collect();
            let holds: Vec<Hold> = holds
                .iter()
                .filter(|h| {
                    h.environment_id == env.to_string()
                        && h.endpoint_id.as_deref().is_none_or(|x| x == id.to_string())
                })
                .cloned()
                .collect();
            let c = compute(
                &Stored {
                    refreshed_at: *refreshed_at,
                    behind_since: *behind_since,
                    last_check_failed: *failed,
                    last_run_failed,
                    missed_in_a_row,
                    pending: &pending,
                },
                &holds,
                &Thresholds {
                    behind_days,
                    stale_days,
                    behind_windows,
                },
                now,
            );
            (*id, c)
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Thresholds = Thresholds {
        behind_days: 14,
        stale_days: 7,
        behind_windows: 2,
    };

    fn now() -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).unwrap()
    }

    fn ago(days: i64) -> Option<DateTime<Utc>> {
        Some(now() - Duration::days(days))
    }

    fn hold(pattern: &str) -> Hold {
        Hold {
            os: valancermm_proto::operator::v1::HoldOs::Apt.into(),
            r#match: pattern.into(),
            ..Default::default()
        }
    }

    fn run(
        refreshed: Option<i64>,
        since: Option<i64>,
        failed: bool,
        pending: &[(&str, Option<bool>)],
        holds: &[Hold],
    ) -> Compliance {
        run_seen(refreshed, since, failed, pending, holds, 1)
    }

    /// Like `run`, with every pending Update first seen `seen` days ago.
    fn run_seen(
        refreshed: Option<i64>,
        since: Option<i64>,
        failed: bool,
        pending: &[(&str, Option<bool>)],
        holds: &[Hold],
        seen: i64,
    ) -> Compliance {
        let pending: Vec<_> = pending
            .iter()
            .map(|(k, s)| (k.to_string(), *s, ago(seen).unwrap()))
            .collect();
        let stored = Stored {
            refreshed_at: refreshed.and_then(ago),
            behind_since: since.and_then(ago),
            last_check_failed: failed,
            last_run_failed: false,
            missed_in_a_row: 0,
            pending: &pending,
        };
        compute(&stored, holds, &T, now())
    }

    fn reasons(c: &Compliance) -> Vec<BehindReason> {
        c.reasons
            .iter()
            .map(|r| BehindReason::try_from(*r).unwrap())
            .collect()
    }

    const SEC: &[(&str, Option<bool>)] = &[("curl", Some(true))];

    #[test]
    fn security_pending_too_long_alone() {
        let c = run(Some(1), Some(15), false, SEC, &[]);
        assert_eq!(c.state, ComplianceState::Behind as i32);
        assert_eq!(reasons(&c), [BehindReason::PendingSecurityTooLong]);
        assert!(!c.last_check_failed);
    }

    #[test]
    fn stale_list_alone() {
        let c = run(Some(8), Some(1), false, &[], &[]);
        assert_eq!(c.state, ComplianceState::Behind as i32);
        assert_eq!(reasons(&c), [BehindReason::ListStale]);
    }

    #[test]
    fn both_reasons() {
        let c = run(Some(8), Some(15), false, SEC, &[]);
        assert_eq!(
            reasons(&c),
            [
                BehindReason::PendingSecurityTooLong,
                BehindReason::ListStale
            ]
        );
    }

    #[test]
    fn held_security_update_is_excluded_but_counted() {
        let c = run(Some(1), Some(15), false, SEC, &[hold("curl")]);
        assert_eq!(c.state, ComplianceState::Compliant as i32);
        assert_eq!(c.held_count, 1);
    }

    #[test]
    fn non_security_updates_do_not_count() {
        let pending = [("vim", Some(false)), ("nano", None)];
        let c = run(Some(1), Some(15), false, &pending, &[]);
        assert_eq!(c.state, ComplianceState::Compliant as i32);
    }

    #[test]
    fn never_reported_is_unknown() {
        let c = run(None, None, false, &[], &[]);
        assert_eq!(c.state, ComplianceState::Unknown as i32);
    }

    #[test]
    fn failed_check_without_reason_is_unknown() {
        let c = run(Some(1), Some(1), true, SEC, &[]);
        assert_eq!(c.state, ComplianceState::Unknown as i32);
        assert!(c.last_check_failed);
    }

    #[test]
    fn failed_check_with_reason_is_behind_with_note() {
        let c = run(Some(8), None, true, &[], &[]);
        assert_eq!(c.state, ComplianceState::Behind as i32);
        assert!(c.last_check_failed);
    }

    #[test]
    fn missing_behind_since_falls_back_to_first_seen() {
        let c = run_seen(Some(1), None, false, SEC, &[], 15);
        assert_eq!(c.state, ComplianceState::Behind as i32);
        assert_eq!(reasons(&c), [BehindReason::PendingSecurityTooLong]);
        assert!(c.behind_since.is_none());
        let c = run_seen(Some(1), None, false, SEC, &[], 13);
        assert_eq!(c.state, ComplianceState::Compliant as i32);
        assert!(c.behind_since.is_none());
    }

    #[test]
    fn behind_since_wins_over_first_seen() {
        let c = run_seen(Some(1), Some(3), false, SEC, &[], 30);
        assert_eq!(c.state, ComplianceState::Compliant as i32);
        assert!(c.behind_since.is_some());
    }

    #[test]
    fn held_security_update_does_not_start_the_clock() {
        let c = run_seen(Some(1), None, false, SEC, &[hold("curl")], 30);
        assert_eq!(c.state, ComplianceState::Compliant as i32);
        assert_eq!(c.held_count, 1);
        assert!(c.behind_since.is_none());
        let pending = [
            ("curl".to_string(), Some(true), ago(30).unwrap()),
            ("git".to_string(), Some(true), ago(2).unwrap()),
        ];
        let stored = Stored {
            refreshed_at: ago(1),
            behind_since: None,
            last_check_failed: false,
            last_run_failed: false,
            missed_in_a_row: 0,
            pending: &pending,
        };
        let c = compute(&stored, &[hold("curl")], &T, now());
        assert_eq!(c.state, ComplianceState::Compliant as i32);
    }

    #[test]
    fn compliant() {
        let c = run(Some(1), Some(3), false, SEC, &[]);
        assert_eq!(c.state, ComplianceState::Compliant as i32);
        assert!(c.reasons.is_empty());
    }

    fn scheduled(failed: bool, missed: u32) -> Compliance {
        let stored = Stored {
            refreshed_at: ago(1),
            behind_since: None,
            last_check_failed: false,
            last_run_failed: failed,
            missed_in_a_row: missed,
            pending: &[],
        };
        compute(&stored, &[], &T, now())
    }

    #[test]
    fn scheduled_reason_cases() {
        let c = scheduled(true, 0);
        assert_eq!(c.state, ComplianceState::Behind as i32);
        assert_eq!(reasons(&c), [BehindReason::ScheduledPatching]);
        assert_eq!(
            reasons(&scheduled(false, 2)),
            [BehindReason::ScheduledPatching]
        );
        // Both conditions: reported once, after the other reasons.
        assert_eq!(
            reasons(&scheduled(true, 5)),
            [BehindReason::ScheduledPatching]
        );
        assert_eq!(scheduled(false, 1).state, ComplianceState::Compliant as i32);
        let c = run(Some(8), Some(15), false, SEC, &[]);
        assert_eq!(c.reasons.len(), 2);
    }

    #[test]
    fn zero_behind_windows_never_misses() {
        let t = Thresholds {
            behind_windows: 0,
            ..T
        };
        let stored = Stored {
            refreshed_at: ago(1),
            behind_since: None,
            last_check_failed: false,
            last_run_failed: false,
            missed_in_a_row: 5,
            pending: &[],
        };
        let c = compute(&stored, &[], &t, now());
        assert_eq!(c.state, ComplianceState::Compliant as i32);
    }

    #[test]
    fn scheduled_facts_from_runs() {
        let failed = UpdateInstallStatus::Failed as i16;
        let interrupted = UpdateInstallStatus::Interrupted as i16;
        // Newest first: (run state, install status).
        assert_eq!(scheduled_facts(&[(2, Some(failed))]), (true, 0));
        assert_eq!(scheduled_facts(&[(2, Some(interrupted))]), (false, 0));
        assert_eq!(scheduled_facts(&[(2, None)]), (false, 0));
        assert_eq!(
            scheduled_facts(&[(3, None), (4, None), (3, None)]),
            (false, 3)
        );
        // A started or pending row breaks the run; an earlier failed started run still counts.
        assert_eq!(
            scheduled_facts(&[(3, None), (4, None), (2, Some(failed)), (3, None)]),
            (true, 2)
        );
        assert_eq!(scheduled_facts(&[(1, None), (3, None)]), (false, 0));
        assert_eq!(scheduled_facts(&[]), (false, 0));
    }

    async fn load_one(
        pool: &PgPool,
        enabled: Option<bool>,
        runs: &[(i64, i16, Option<i16>)],
    ) -> Compliance {
        let (env, ep) = (Uuid::now_v7(), Uuid::now_v7());
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, $1::text)")
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO endpoints (id, environment_id, hostname, update_metadata_refreshed_at) VALUES ($1, $2, 'a', now())")
            .bind(ep)
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        if let Some(enabled) = enabled {
            sqlx::query("INSERT INTO update_policies (environment_id, enabled, behind_windows) VALUES ($1, $2, 2)")
                .bind(env)
                .bind(enabled)
                .execute(pool)
                .await
                .unwrap();
        }
        for (hours_ago, state, status) in runs {
            let install = Uuid::now_v7();
            if let Some(status) = status {
                sqlx::query("INSERT INTO update_installs (id, endpoint_id, endpoint_hostname, operator_username, selection, reboot, status) VALUES ($1, $2, 'a', 'policy', 1, 1, $3)")
                    .bind(install)
                    .bind(ep)
                    .bind(status)
                    .execute(pool)
                    .await
                    .unwrap();
            }
            sqlx::query("INSERT INTO update_policy_runs (endpoint_id, window_start, window_end, state, selection, reboot, update_install_id) VALUES ($1, now() - make_interval(hours => $2), now() - make_interval(hours => $2) + interval '1 hour', $3, 1, 1, $4)")
                .bind(ep)
                .bind(*hours_ago as i32)
                .bind(state)
                .bind(status.map(|_| install))
                .execute(pool)
                .await
                .unwrap();
        }
        load(pool, &[ep], Utc::now())
            .await
            .unwrap()
            .remove(&ep)
            .unwrap()
    }

    #[sqlx::test]
    async fn load_scheduled_reason(pool: PgPool) {
        let failed = UpdateInstallStatus::Failed as i16;
        let interrupted = UpdateInstallStatus::Interrupted as i16;
        let sched = vec![BehindReason::ScheduledPatching];
        // Failed last run.
        let c = load_one(&pool, Some(true), &[(24, 2, Some(failed))]).await;
        assert_eq!(c.state, ComplianceState::Behind as i32);
        assert_eq!(reasons(&c), sched);
        // Interrupted last run.
        let c = load_one(&pool, Some(true), &[(24, 2, Some(interrupted))]).await;
        assert_eq!(c.state, ComplianceState::Compliant as i32);
        // K misses, busy counting as a miss; K-1 misses; a started run breaks the run.
        let c = load_one(&pool, Some(true), &[(48, 3, None), (24, 4, None)]).await;
        assert_eq!(reasons(&c), sched);
        let c = load_one(&pool, Some(true), &[(24, 4, None)]).await;
        assert_eq!(c.state, ComplianceState::Compliant as i32);
        let c = load_one(
            &pool,
            Some(true),
            &[(72, 3, None), (48, 2, None), (24, 3, None)],
        )
        .await;
        assert_eq!(c.state, ComplianceState::Compliant as i32);
        // Policy disabled or absent.
        let c = load_one(&pool, Some(false), &[(24, 2, Some(failed))]).await;
        assert_eq!(c.state, ComplianceState::Compliant as i32);
        let c = load_one(&pool, None, &[(48, 3, None), (24, 3, None)]).await;
        assert_eq!(c.state, ComplianceState::Compliant as i32);
    }
}
