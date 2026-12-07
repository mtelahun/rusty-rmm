//! Update windows: when an Update policy lets Updates install on an Endpoint. Pure maths, no
//! database; `update_policy_runs` is the scheduler that uses it.

use chrono::{DateTime, Datelike, Duration, NaiveDate, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;
use valancermm_proto::operator::v1::UpdatePolicy;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}

/// Parses `HH:MM`.
pub fn parse_start_time(s: &str) -> Option<NaiveTime> {
    NaiveTime::parse_from_str(s, "%H:%M")
        .ok()
        .filter(|_| s.len() == 5)
}

/// The first window starting strictly after `after`.
pub fn next_window(
    policy: &UpdatePolicy,
    endpoint_tz: Option<&str>,
    after: DateTime<Utc>,
) -> Option<Window> {
    windows_near(policy, endpoint_tz, after)?
        .into_iter()
        .find(|w| w.start > after)
}

/// The window with `start <= at < end`, if any.
pub fn window_containing(
    policy: &UpdatePolicy,
    endpoint_tz: Option<&str>,
    at: DateTime<Utc>,
) -> Option<Window> {
    windows_near(policy, endpoint_tz, at)?
        .into_iter()
        .find(|w| w.start <= at && at < w.end)
}

/// Windows opening on local dates from two days before to nine days after `around`, in order.
/// Local dates differ from UTC dates by under a day, so this covers a week either way.
fn windows_near(
    policy: &UpdatePolicy,
    endpoint_tz: Option<&str>,
    around: DateTime<Utc>,
) -> Option<Vec<Window>> {
    if !policy.enabled || policy.days.is_empty() {
        return None;
    }
    let tz = endpoint_tz
        .and_then(|s| s.parse::<Tz>().ok())
        .or_else(|| policy.timezone.parse().ok())?;
    let time = parse_start_time(&policy.start_time)?;
    let first = around.date_naive() - Duration::days(2);
    let mut out: Vec<Window> = (0..12)
        .map(|i| first + Duration::days(i))
        .filter(|d| policy.days.contains(&d.weekday().number_from_monday()))
        .filter_map(|d| {
            let start = local_start(tz, d, time)?;
            Some(Window {
                start,
                end: start + Duration::hours(policy.length_hours.into()),
            })
        })
        .collect();
    out.sort_by_key(|w| w.start);
    Some(out)
}

/// The local `date time` as UTC. A time skipped by spring-forward resolves to the first valid
/// time after the gap; a repeated one at fall-back to its first occurrence.
fn local_start(tz: Tz, date: NaiveDate, time: NaiveTime) -> Option<DateTime<Utc>> {
    let local = date.and_time(time);
    (0..=180)
        .find_map(|m| {
            tz.from_local_datetime(&(local + Duration::minutes(m)))
                .earliest()
        })
        .map(|t| t.with_timezone(&Utc))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(days: &[u32], start: &str, hours: u32, tz: &str) -> UpdatePolicy {
        UpdatePolicy {
            enabled: true,
            days: days.to_vec(),
            start_time: start.into(),
            length_hours: hours,
            timezone: tz.into(),
            ..Default::default()
        }
    }

    fn utc(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    #[test]
    fn utc_window_and_weekday_rolling() {
        // 2026-06-01 is a Monday. Policy: Wed (3) and Fri (5), 02:00, 3 h.
        let p = policy(&[3, 5], "02:00", 3, "UTC");
        let w = next_window(&p, None, utc("2026-06-01T12:00:00Z")).unwrap();
        assert_eq!(w.start, utc("2026-06-03T02:00:00Z"));
        assert_eq!(w.end, utc("2026-06-03T05:00:00Z"));
        // After Friday's start, the next window is Wednesday of the next week.
        let w = next_window(&p, None, utc("2026-06-05T02:00:00Z")).unwrap();
        assert_eq!(w.start, utc("2026-06-10T02:00:00Z"));
        // Start inclusive, end exclusive.
        let at = |s| window_containing(&p, None, utc(s));
        assert!(at("2026-06-03T01:59:59Z").is_none());
        assert!(at("2026-06-03T02:00:00Z").is_some());
        assert!(at("2026-06-03T04:59:59Z").is_some());
        assert!(at("2026-06-03T05:00:00Z").is_none());
        assert!(at("2026-06-04T03:00:00Z").is_none());
    }

    #[test]
    fn off_or_no_days_is_none() {
        let mut p = policy(&[1], "02:00", 1, "UTC");
        p.enabled = false;
        assert!(next_window(&p, None, utc("2026-06-01T00:00:00Z")).is_none());
        p.enabled = true;
        p.days.clear();
        assert!(next_window(&p, None, utc("2026-06-01T00:00:00Z")).is_none());
    }

    #[test]
    fn zones_and_timezone_fallback() {
        let p = policy(&[1], "03:00", 2, "UTC");
        let after = utc("2026-06-01T00:00:00Z"); // Monday
        let start = |tz| next_window(&p, tz, after).unwrap().start;
        assert_eq!(start(Some("Europe/Berlin")), utc("2026-06-01T01:00:00Z"));
        assert_eq!(start(Some("America/New_York")), utc("2026-06-01T07:00:00Z"));
        assert_eq!(start(None), utc("2026-06-01T03:00:00Z"));
        assert_eq!(start(Some("")), utc("2026-06-01T03:00:00Z"));
        assert_eq!(start(Some("Mars/Base")), utc("2026-06-01T03:00:00Z"));
        // The fallback applies when the Endpoint has none.
        let p = policy(&[1], "03:00", 2, "Europe/Berlin");
        assert_eq!(
            next_window(&p, None, after).unwrap().start,
            utc("2026-06-01T01:00:00Z")
        );
    }

    #[test]
    fn spring_forward_and_fall_back() {
        // 2026-03-08 and 2026-11-01 are Sundays (7).
        let p = policy(&[7], "02:30", 2, "UTC");
        let w = next_window(&p, Some("America/New_York"), utc("2026-03-08T00:00:00Z")).unwrap();
        assert_eq!(w.start, utc("2026-03-08T07:00:00Z"));
        let p = policy(&[7], "01:30", 2, "UTC");
        let w = next_window(&p, Some("America/New_York"), utc("2026-11-01T00:00:00Z")).unwrap();
        assert_eq!(w.start, utc("2026-11-01T05:30:00Z"));
        // Sydney: DST starts 2026-10-04 (02:00 -> 03:00), ends 2026-04-05 (03:00 -> 02:00).
        let p = policy(&[7], "02:30", 2, "UTC");
        let w = next_window(&p, Some("Australia/Sydney"), utc("2026-10-03T00:00:00Z")).unwrap();
        assert_eq!(w.start, utc("2026-10-03T16:00:00Z")); // 03:00 AEDT
        let w = next_window(&p, Some("Australia/Sydney"), utc("2026-04-04T00:00:00Z")).unwrap();
        assert_eq!(w.start, utc("2026-04-04T15:30:00Z")); // first 02:30, AEDT
    }

    #[test]
    fn length_is_elapsed_time_across_dst() {
        let p = policy(&[7], "00:30", 4, "UTC");
        let w = next_window(&p, Some("America/New_York"), utc("2026-03-08T00:00:00Z")).unwrap();
        assert_eq!(w.start, utc("2026-03-08T05:30:00Z"));
        assert_eq!(w.end - w.start, Duration::hours(4));
        // Spans midnight: belongs to the day it opened.
        let p = policy(&[1], "23:00", 3, "UTC");
        let at = utc("2026-06-02T01:00:00Z"); // Tuesday
        assert_eq!(
            window_containing(&p, None, at).unwrap().start,
            utc("2026-06-01T23:00:00Z")
        );
    }

    #[test]
    fn start_time_parsing() {
        assert!(parse_start_time("23:59").is_some());
        assert!(parse_start_time("25:00").is_none());
        assert!(parse_start_time("9:00").is_none());
        assert!(parse_start_time("").is_none());
    }
}
