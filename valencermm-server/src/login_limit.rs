//! Limits failed Operator logins per username from one client IP, and per client IP.
//! A username is locked only for the IP that failed, so nobody can lock another Operator out.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const MAX_FAILURES_PER_USERNAME: u32 = 5;
pub const MAX_FAILURES_PER_IP: u32 = 20;
/// Longer usernames are never stored or logged in full: they can't exist, and the input is unauthenticated.
pub const MAX_USERNAME_LEN: usize = 256;
/// Failures count for this long after the latest one; at that point the lock lifts.
pub const WINDOW: Duration = Duration::from_secs(15 * 60);

#[derive(Default)]
struct Entry {
    /// Failures inside the window.
    failures: Vec<Instant>,
    /// Set by the failure that reaches the limit.
    locked_until: Option<Instant>,
    /// Logins started and not yet finished; they count toward the limit so parallel guesses can't slip past it.
    in_flight: u32,
}

impl Entry {
    fn expire(&mut self, now: Instant) {
        if self.locked_until.is_some_and(|t| t <= now) {
            self.locked_until = None;
            self.failures.clear();
        }
        if self.locked_until.is_none() {
            self.failures
                .retain(|&t| now.saturating_duration_since(t) < WINDOW);
        }
    }

    fn at_limit(&self, limit: u32) -> bool {
        self.locked_until.is_some() || self.failures.len() as u32 + self.in_flight >= limit
    }

    fn is_idle(&self) -> bool {
        self.failures.is_empty() && self.locked_until.is_none() && self.in_flight == 0
    }
}

#[derive(Default)]
struct State {
    usernames: HashMap<(String, Option<IpAddr>), Entry>,
    ips: HashMap<IpAddr, Entry>,
}

#[derive(Default)]
pub struct LoginLimiter {
    // shortcut: counters are in memory, reset on restart and are per Server process; move them to a table if the Server ever runs more than one instance.
    state: Mutex<State>,
}

enum Outcome {
    Dropped,
    Failed(Instant),
    Succeeded,
}

/// A login that `begin` allowed. Finish it with `failed` or `succeeded`; dropping it records nothing.
pub struct Attempt<'a> {
    limiter: &'a LoginLimiter,
    username: String,
    ip: Option<IpAddr>,
    outcome: Outcome,
}

impl LoginLimiter {
    /// Checks the limits and, if allowed, registers the attempt in flight, in one step.
    /// Returns `None` when the username (from this IP) or the IP is locked.
    pub fn begin(&self, now: Instant, ip: Option<IpAddr>, username: &str) -> Option<Attempt<'_>> {
        let mut state = self.state.lock().unwrap();
        state.usernames.retain(|_, e| {
            e.expire(now);
            !e.is_idle()
        });
        state.ips.retain(|_, e| {
            e.expire(now);
            !e.is_idle()
        });
        let user_locked = state
            .usernames
            .get(&(username.to_string(), ip))
            .is_some_and(|e| e.at_limit(MAX_FAILURES_PER_USERNAME));
        let ip_locked = ip
            .and_then(|ip| state.ips.get(&ip))
            .is_some_and(|e| e.at_limit(MAX_FAILURES_PER_IP));
        if user_locked || ip_locked {
            return None;
        }
        state
            .usernames
            .entry((username.to_string(), ip))
            .or_default()
            .in_flight += 1;
        if let Some(ip) = ip {
            state.ips.entry(ip).or_default().in_flight += 1;
        }
        Some(Attempt {
            limiter: self,
            username: username.to_string(),
            ip,
            outcome: Outcome::Dropped,
        })
    }
}

#[cfg(test)]
impl LoginLimiter {
    pub(crate) fn tracked_usernames(&self) -> usize {
        self.state.lock().unwrap().usernames.len()
    }
}

impl Attempt<'_> {
    /// The password was wrong: counts a failure against the username and the IP.
    pub fn failed(mut self, now: Instant) {
        self.outcome = Outcome::Failed(now);
    }

    /// The password was right: clears the username's failures (the IP's stay).
    pub fn succeeded(mut self) {
        self.outcome = Outcome::Succeeded;
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        let mut state = self.limiter.state.lock().unwrap();
        let State { usernames, ips } = &mut *state;
        let entries = usernames
            .get_mut(&(self.username.clone(), self.ip))
            .into_iter()
            .chain(self.ip.and_then(|ip| ips.get_mut(&ip)));
        for (i, e) in entries.enumerate() {
            e.in_flight -= 1;
            match self.outcome {
                Outcome::Failed(now) => {
                    e.failures.push(now);
                    let limit = if i == 0 {
                        MAX_FAILURES_PER_USERNAME
                    } else {
                        MAX_FAILURES_PER_IP
                    };
                    if e.failures.len() as u32 >= limit {
                        e.locked_until = Some(now + WINDOW);
                    }
                }
                Outcome::Succeeded if i == 0 => e.failures.clear(),
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> Option<IpAddr> {
        Some(IpAddr::from([10, 0, 0, n]))
    }

    fn fail(l: &LoginLimiter, now: Instant, ip: Option<IpAddr>, user: &str) {
        l.begin(now, ip, user).expect("allowed").failed(now);
    }

    #[test]
    fn five_failures_lock_four_do_not() {
        let l = LoginLimiter::default();
        let t = Instant::now();
        for _ in 0..4 {
            fail(&l, t, ip(1), "a");
        }
        assert!(l.begin(t, ip(1), "a").is_some());
        fail(&l, t, ip(1), "a");
        assert!(l.begin(t, ip(1), "a").is_none());
        assert!(l.begin(t, ip(1), "b").is_some());
        assert!(
            l.begin(t, ip(2), "a").is_some(),
            "another IP can still log in as a"
        );
    }

    #[test]
    fn lock_lifts_after_window_and_refusals_do_not_extend_it() {
        let l = LoginLimiter::default();
        let t = Instant::now();
        for _ in 0..5 {
            fail(&l, t, None, "a");
        }
        assert!(l
            .begin(t + WINDOW - Duration::from_secs(1), None, "a")
            .is_none());
        assert!(l.begin(t + WINDOW, None, "a").is_some());
    }

    #[test]
    fn failures_spread_over_more_than_the_window_do_not_lock() {
        let l = LoginLimiter::default();
        let t = Instant::now();
        let step = Duration::from_secs(3 * 60);
        for i in 0..5 {
            fail(&l, t + step * i, None, "a");
        }
        assert!(
            l.begin(t + step * 5, None, "a").is_none(),
            "5 within 12 min"
        );
        let l = LoginLimiter::default();
        for i in 0..5 {
            fail(&l, t + step * 3 * i, None, "a");
        }
        assert!(l.begin(t + step * 15, None, "a").is_some());
    }

    #[test]
    fn old_failures_do_not_count() {
        let l = LoginLimiter::default();
        let t = Instant::now();
        for _ in 0..4 {
            fail(&l, t, None, "a");
        }
        let later = t + WINDOW;
        fail(&l, later, None, "a");
        assert!(l.begin(later, None, "a").is_some());
    }

    #[test]
    fn success_clears_username_failures_only() {
        let l = LoginLimiter::default();
        let t = Instant::now();
        for _ in 0..4 {
            fail(&l, t, ip(1), "a");
        }
        l.begin(t, ip(1), "a").unwrap().succeeded();
        for _ in 0..4 {
            fail(&l, t, ip(1), "a");
        }
        assert!(l.begin(t, ip(1), "a").is_some());
        // The IP kept all 8 failures: 12 more reach 20.
        for u in ["b", "c", "d"] {
            for _ in 0..4 {
                fail(&l, t, ip(1), u);
            }
        }
        assert!(l.begin(t, ip(1), "e").is_none());
    }

    #[test]
    fn twenty_failures_from_one_ip_lock_any_username() {
        let l = LoginLimiter::default();
        let t = Instant::now();
        for u in ["a", "b", "c", "d", "e"] {
            for _ in 0..4 {
                fail(&l, t, ip(1), u);
            }
        }
        assert!(l.begin(t, ip(1), "fresh").is_none());
        assert!(l.begin(t, ip(2), "fresh").is_some());
        assert!(l.begin(t + WINDOW, ip(1), "fresh").is_some());
    }

    #[test]
    fn expired_entries_are_pruned() {
        let l = LoginLimiter::default();
        let t = Instant::now();
        fail(&l, t, ip(1), "a");
        drop(l.begin(t + WINDOW, ip(2), "b"));
        let s = l.state.lock().unwrap();
        assert!(!s.usernames.contains_key(&("a".to_string(), ip(1))));
        assert!(!s.ips.contains_key(&ip(1).unwrap()));
    }

    #[test]
    fn in_flight_attempts_count_toward_the_limit() {
        let l = LoginLimiter::default();
        let t = Instant::now();
        let mut held: Vec<_> = (0..5).map(|_| l.begin(t, None, "a").unwrap()).collect();
        assert!(l.begin(t, None, "a").is_none());
        held.pop();
        let one = l.begin(t, None, "a");
        assert!(one.is_some());
        assert!(l.begin(t, None, "a").is_none());
    }
}
