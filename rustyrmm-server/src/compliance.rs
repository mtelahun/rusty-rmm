//! An Endpoint's Compliance state from its stored Update data: pure, the caller passes `now`.

use std::collections::HashMap;

use chrono::{DateTime, Duration, Utc};
use rustyrmm_proto::operator::v1::{BehindReason, Compliance, ComplianceState, Hold};

use sqlx::PgPool;
use uuid::Uuid;

use crate::holds::matching_hold;
use crate::operator_service::{hold_from_row, HoldRow, HOLD_SELECT};

/// The Environment's thresholds, in days.
pub struct Thresholds {
    pub behind_days: u32,
    pub stale_days: u32,
}

/// What is stored about one Endpoint.
pub struct Stored<'a> {
    pub refreshed_at: Option<DateTime<Utc>>,
    pub behind_since: Option<DateTime<Utc>>,
    pub last_check_failed: bool,
    /// Pending Updates as (install key, security).
    pub pending: &'a [(String, Option<bool>)],
}

pub fn compute(stored: &Stored, holds: &[Hold], t: &Thresholds, now: DateTime<Utc>) -> Compliance {
    let held = |key: &str| matching_hold(holds, key, now).is_some();
    let mut reasons = Vec::new();
    // No `behind_since` (never seen without a pending security Update) leaves this reason off.
    if let Some(since) = stored.behind_since {
        let open_security = stored
            .pending
            .iter()
            .any(|(key, security)| *security == Some(true) && !held(key));
        if open_security && now - since > Duration::days(t.behind_days.into()) {
            reasons.push(BehindReason::PendingSecurityTooLong);
        }
    }
    if stored
        .refreshed_at
        .is_some_and(|r| now - r > Duration::days(t.stale_days.into()))
    {
        reasons.push(BehindReason::ListStale);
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
        held_count: stored.pending.iter().filter(|(k, _)| held(k)).count() as u32,
        behind_since: stored.behind_since.map(|t| prost_types::Timestamp {
            seconds: t.timestamp(),
            nanos: t.timestamp_subsec_nanos() as i32,
        }),
        behind_days: t.behind_days,
        stale_days: t.stale_days,
    }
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
    let pending: Vec<(Uuid, String, Option<bool>)> = sqlx::query_as(
        "SELECT endpoint_id, install_key, security FROM pending_updates
         WHERE endpoint_id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(pool)
    .await?;
    let env_ids: Vec<Uuid> = stored.iter().map(|s| s.1).collect();
    let policies: Vec<(Uuid, i32, i32)> = sqlx::query_as(
        "SELECT environment_id, behind_days, stale_days FROM update_policies
         WHERE environment_id = ANY($1)",
    )
    .bind(&env_ids)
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
            let (behind_days, stale_days) = policies
                .iter()
                .find(|p| p.0 == *env)
                .map_or((14, 7), |p| (p.1 as u32, p.2 as u32));
            let pending: Vec<(String, Option<bool>)> = pending
                .iter()
                .filter(|p| p.0 == *id)
                .map(|p| (p.1.clone(), p.2))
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
                    pending: &pending,
                },
                &holds,
                &Thresholds {
                    behind_days,
                    stale_days,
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
    };

    fn now() -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).unwrap()
    }

    fn ago(days: i64) -> Option<DateTime<Utc>> {
        Some(now() - Duration::days(days))
    }

    fn hold(pattern: &str) -> Hold {
        Hold {
            os: rustyrmm_proto::operator::v1::HoldOs::Apt.into(),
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
        let pending: Vec<_> = pending.iter().map(|(k, s)| (k.to_string(), *s)).collect();
        let stored = Stored {
            refreshed_at: refreshed.and_then(ago),
            behind_since: since.and_then(ago),
            last_check_failed: failed,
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
    fn missing_behind_since_turns_reason_off() {
        let c = run(Some(1), None, false, SEC, &[]);
        assert_eq!(c.state, ComplianceState::Compliant as i32);
    }

    #[test]
    fn compliant() {
        let c = run(Some(1), Some(3), false, SEC, &[]);
        assert_eq!(c.state, ComplianceState::Compliant as i32);
        assert!(c.reasons.is_empty());
    }
}
