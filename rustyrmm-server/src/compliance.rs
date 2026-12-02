//! An Endpoint's Compliance state from its stored Update data: pure, the caller passes `now`.

use chrono::{DateTime, Duration, Utc};
use rustyrmm_proto::operator::v1::{BehindReason, Compliance, ComplianceState, Hold};

use crate::holds::matching_hold;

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
