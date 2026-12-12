//! Resource Alerts: high CPU, high memory and disk almost full, judged from recent Samples.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use prost::Message;
use sqlx::PgPool;
use uuid::Uuid;
use valencermm_proto::common::v1::Inventory;
use valencermm_proto::operator::v1::AlertSeverity;

use crate::jobs::{notify_recipients, queue_digests, Digests, Links};

/// CPU and memory are averaged over the Samples received in this window; disk uses the latest.
pub const WINDOW: chrono::Duration = chrono::Duration::minutes(15);
/// Fewer Samples than this in the window (e.g. an Endpoint that just connected) is no data.
pub const MIN_SAMPLES: i64 = 10;
/// An open Alert resolves once its value is this many points under the threshold, so a value
/// hovering at the threshold does not open and resolve it every minute.
pub const HYSTERESIS: f64 = 5.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Resource {
    Cpu,
    Memory,
    Disk,
}

impl Resource {
    const ALL: [Resource; 3] = [Resource::Cpu, Resource::Memory, Resource::Disk];

    /// `alerts.kind`.
    fn alert_kind(self) -> i16 {
        match self {
            Resource::Cpu => 4,
            Resource::Memory => 5,
            Resource::Disk => 6,
        }
    }

    /// `notifications.kind` of the Alert opening and resolving.
    fn notification_kinds(self) -> (i16, i16) {
        match self {
            Resource::Cpu => (8, 9),
            Resource::Memory => (10, 11),
            Resource::Disk => (12, 13),
        }
    }
}

/// An Endpoint with its effective thresholds (its own override, else its Environment's) and its recent Samples.
#[derive(sqlx::FromRow)]
struct Candidate {
    id: Uuid,
    environment_id: Uuid,
    environment_name: String,
    hostname: String,
    alerts_enabled: bool,
    revoked: bool,
    cpu_threshold_percent: i32,
    memory_threshold_percent: i32,
    disk_threshold_percent: i32,
    samples: i64,
    cpu_avg: Option<f64>,
    memory_avg: Option<f64>,
    /// The latest recent Sample's disks: `[{"name", "used_bytes", ...}]`.
    disks: Option<serde_json::Value>,
    /// The latest Inventory (encoded), for each disk's size.
    inventory: Option<Vec<u8>>,
}

impl Candidate {
    /// 0 is off.
    fn threshold(&self, r: Resource) -> i32 {
        match r {
            Resource::Cpu => self.cpu_threshold_percent,
            Resource::Memory => self.memory_threshold_percent,
            Resource::Disk => self.disk_threshold_percent,
        }
    }

    /// The value judged against `threshold` and the text that explains it; None without enough data.
    fn measure(&self, r: Resource, threshold: i32) -> Option<(f64, String)> {
        let average = |avg: Option<f64>, what: &str| {
            let v = avg.filter(|_| self.samples >= MIN_SAMPLES)?;
            Some((
                v,
                format!(
                    "{what} averaged {v:.0}% over {} minutes",
                    WINDOW.num_minutes()
                ),
            ))
        };
        match r {
            Resource::Cpu => average(self.cpu_avg, "CPU"),
            Resource::Memory => average(self.memory_avg, "memory"),
            Resource::Disk => disk_usage(self.disks.as_ref()?, self.inventory.as_deref()?)
                .and_then(|d| disk_detail(&d, threshold)),
        }
    }
}

/// Each disk's (mount point, percent used), fullest first. Sizes come from the Inventory, matched
/// by mount point (the name a Sample's disk carries); disks of unknown or zero size are skipped.
fn disk_usage(disks: &serde_json::Value, inventory: &[u8]) -> Option<Vec<(String, f64)>> {
    let inventory = Inventory::decode(inventory).ok()?;
    let sizes: HashMap<&str, u64> = inventory
        .disks
        .iter()
        .map(|d| (d.mount_point.as_str(), d.total_bytes))
        .collect();
    let mut usage: Vec<(String, f64)> = disks
        .as_array()?
        .iter()
        .filter_map(|d| {
            let name = d["name"].as_str()?;
            let used = d["used_bytes"].as_u64()?;
            let total = *sizes.get(name).filter(|&&t| t > 0)?;
            Some((name.to_string(), used as f64 * 100.0 / total as f64))
        })
        .collect();
    usage.sort_by(|a, b| b.1.total_cmp(&a.1));
    Some(usage)
}

/// The fullest disk's percent, and the disks at or over `threshold` (or else the fullest) as text.
fn disk_detail(usage: &[(String, f64)], threshold: i32) -> Option<(f64, String)> {
    let fullest = usage.first()?.1;
    let over: Vec<_> = usage
        .iter()
        .filter(|(_, p)| *p >= f64::from(threshold))
        .collect();
    let shown = if over.is_empty() {
        vec![&usage[0]]
    } else {
        over
    };
    let text = shown
        .iter()
        .map(|(name, p)| format!("{name} is {p:.0}% full"))
        .collect::<Vec<_>>()
        .join(", ");
    Some((fullest, text))
}

/// For each Endpoint and resource whose threshold is on: opens a warning Alert when the value is
/// at or over the threshold (CPU and memory: the 15-minute average; disk: the fullest disk), and
/// resolves it once the value is `HYSTERESIS` points under (or the Endpoint is Revoked, has alerts
/// off, or the threshold is turned off: silently). Without recent Samples nothing changes: an
/// Offline Endpoint keeps its open Alerts. An Alert resolved by hand is not reopened until the
/// value has dropped under. Notifies like `check_offline_alerts`. Returns the Alerts opened plus
/// resolved.
pub async fn check_resource_alerts<'a>(
    pool: &PgPool,
    now: DateTime<Utc>,
    links: impl Into<Links<'a>>,
) -> sqlx::Result<u64> {
    let links = links.into();
    let since = now - WINDOW;
    let open: HashMap<(Uuid, i16), Uuid> = sqlx::query_as::<_, (Uuid, i16, Uuid)>(
        "SELECT endpoint_id, kind, id FROM alerts WHERE kind BETWEEN 4 AND 6 AND resolved_at IS NULL",
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|(e, k, a)| ((e, k), a))
    .collect();
    let hand: HashSet<(Uuid, i16)> = sqlx::query_as(
        "SELECT DISTINCT endpoint_id, kind FROM alerts WHERE kind BETWEEN 4 AND 6 AND resolved_by_hand",
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .collect();
    let candidates: Vec<Candidate> = sqlx::query_as(
        "SELECT e.id, e.environment_id, env.name AS environment_name, e.hostname, e.alerts_enabled,
                e.revoked_at IS NOT NULL AS revoked,
                coalesce(e.cpu_threshold_percent, env.cpu_threshold_percent) AS cpu_threshold_percent,
                coalesce(e.memory_threshold_percent, env.memory_threshold_percent)
                    AS memory_threshold_percent,
                coalesce(e.disk_threshold_percent, env.disk_threshold_percent)
                    AS disk_threshold_percent,
                s.samples, s.cpu_avg, s.memory_avg,
                (SELECT l.disks FROM samples l WHERE l.endpoint_id = e.id AND l.received_at > $1
                 ORDER BY l.received_at DESC LIMIT 1) AS disks,
                (SELECT i.inventory FROM inventories i WHERE i.endpoint_id = e.id
                 ORDER BY i.received_at DESC, i.id DESC LIMIT 1) AS inventory
         FROM endpoints e
         JOIN environments env ON env.id = e.environment_id
         CROSS JOIN LATERAL (
             SELECT count(*) AS samples, avg(x.cpu_usage_percent)::float8 AS cpu_avg,
                    avg(x.memory_used_bytes::float8 * 100 / nullif(x.memory_total_bytes, 0))
                        AS memory_avg
             FROM samples x WHERE x.endpoint_id = e.id AND x.received_at > $1) s
         WHERE (e.revoked_at IS NULL AND e.alerts_enabled AND s.samples > 0)
            OR EXISTS (SELECT 1 FROM alerts a WHERE a.endpoint_id = e.id AND a.kind BETWEEN 4 AND 6
                       AND (a.resolved_at IS NULL OR a.resolved_by_hand))",
    )
    .bind(since)
    .fetch_all(pool)
    .await?;
    let mut changed = 0;
    let mut digests = Digests::new();
    for c in candidates {
        for r in Resource::ALL {
            let kind = r.alert_kind();
            let (went, back) = r.notification_kinds();
            let threshold = c.threshold(r);
            let on = threshold > 0;
            let measured = c.measure(r, threshold);
            let under = measured
                .as_ref()
                .is_some_and(|(v, _)| *v < f64::from(threshold) - HYSTERESIS);
            let over = measured
                .as_ref()
                .is_some_and(|(v, _)| *v >= f64::from(threshold));
            let detail = measured.map(|(_, d)| d);
            let mut tx = pool.begin().await?;
            let notify = match open.get(&(c.id, kind)) {
                Some(&alert) if !c.alerts_enabled || c.revoked || !on || under => {
                    sqlx::query("UPDATE alerts SET resolved_at = $2 WHERE id = $1")
                        .bind(alert)
                        .bind(now)
                        .execute(&mut *tx)
                        .await?;
                    // Alerts turned off, the Endpoint Revoked or the threshold off: silently.
                    (c.alerts_enabled && !c.revoked && on).then_some(back)
                }
                // Resolved by hand: stay quiet until the value is under the threshold.
                None if hand.contains(&(c.id, kind)) => {
                    if under {
                        sqlx::query(
                            "UPDATE alerts SET resolved_by_hand = false
                             WHERE endpoint_id = $1 AND kind = $2",
                        )
                        .bind(c.id)
                        .bind(kind)
                        .execute(&mut *tx)
                        .await?;
                        tx.commit().await?;
                    }
                    continue;
                }
                None if c.alerts_enabled && !c.revoked && on && over => {
                    sqlx::query(
                        "INSERT INTO alerts (id, endpoint_id, last_seen_at, opened_at, kind,
                                             severity, detail)
                         VALUES ($1, $2, $3, $3, $4, $5, $6)",
                    )
                    .bind(Uuid::now_v7())
                    .bind(c.id)
                    .bind(now)
                    .bind(kind)
                    .bind(AlertSeverity::Warning as i16)
                    .bind(&detail)
                    .execute(&mut *tx)
                    .await?;
                    Some(went)
                }
                _ => continue,
            };
            let mut pending = None;
            if let Some(n) = notify {
                pending = Some(
                    notify_recipients(
                        &mut tx,
                        (c.id, c.environment_id, &c.hostname),
                        (n, now, None),
                        detail.as_deref(),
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
    }
    queue_digests(pool, digests, links).await;
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use valencermm_proto::common::v1::DiskInfo;

    const URL: &str = "https://rmm.example.com/";

    /// An Environment "lab" with Operator alice as a dashboard and email recipient, and one
    /// Endpoint "h" whose Inventory has a 1000-byte "/" disk. Returns (Environment, Endpoint).
    async fn setup(pool: &PgPool) -> (Uuid, Uuid) {
        let env = Uuid::now_v7();
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, 'lab')")
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        let alice = crate::operators::add_operator(
            pool,
            "alice",
            "correct horse battery",
            "alice@example.com",
        )
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO environment_members (environment_id, operator_id) VALUES ($1, $2)",
        )
        .bind(env)
        .bind(alice)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO environment_alert_recipients (environment_id, operator_id, email)
             VALUES ($1, $2, true)",
        )
        .bind(env)
        .bind(alice)
        .execute(pool)
        .await
        .unwrap();
        let ep = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO endpoints (id, environment_id, hostname, last_seen_at)
             VALUES ($1, $2, 'h', now())",
        )
        .bind(ep)
        .bind(env)
        .execute(pool)
        .await
        .unwrap();
        let inv = Inventory {
            disks: vec![DiskInfo {
                name: "sda1".into(),
                mount_point: "/".into(),
                total_bytes: 1000,
            }],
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
        (env, ep)
    }

    /// Replaces the Endpoint's Samples with `n` received in the last few minutes, each at `cpu`
    /// percent, `memory` percent of 1000 bytes, and `disk` bytes used on "/".
    async fn samples(pool: &PgPool, ep: Uuid, n: i32, cpu: f32, memory: i64, disk: i64) {
        sqlx::query("DELETE FROM samples WHERE endpoint_id = $1")
            .bind(ep)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO samples (endpoint_id, collected_at, received_at, cpu_usage_percent,
                                  memory_used_bytes, memory_total_bytes, disks, interfaces)
             SELECT $1, now() - make_interval(secs => g * 30), now() - make_interval(secs => g * 30),
                    $3, $4 * 10, 1000, $5, '[]'
             FROM generate_series(0, $2 - 1) g",
        )
        .bind(ep)
        .bind(n)
        .bind(cpu)
        .bind(memory)
        .bind(json!([{"name": "/", "used_bytes": disk, "read_bytes_per_sec": 0, "write_bytes_per_sec": 0}]))
        .execute(pool)
        .await
        .unwrap();
    }

    async fn count(pool: &PgPool, sql: &str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
    }

    async fn open_kinds(pool: &PgPool) -> Vec<i16> {
        sqlx::query_scalar("SELECT kind FROM alerts WHERE resolved_at IS NULL ORDER BY kind")
            .fetch_all(pool)
            .await
            .unwrap()
    }

    async fn notified(pool: &PgPool) -> Vec<(i16, Option<String>)> {
        sqlx::query_as("SELECT kind, detail FROM notifications ORDER BY id")
            .fetch_all(pool)
            .await
            .unwrap()
    }

    #[test]
    fn disks_are_sized_from_the_inventory_by_mount_point() {
        let inv = Inventory {
            disks: vec![
                DiskInfo {
                    name: "sda1".into(),
                    mount_point: "/".into(),
                    total_bytes: 1000,
                },
                DiskInfo {
                    name: "sdb1".into(),
                    mount_point: "/var".into(),
                    total_bytes: 200,
                },
                DiskInfo {
                    name: "empty".into(),
                    mount_point: "/e".into(),
                    total_bytes: 0,
                },
            ],
            ..Default::default()
        }
        .encode_to_vec();
        let disks = json!([
            {"name": "/", "used_bytes": 920},
            {"name": "/var", "used_bytes": 190},
            {"name": "/e", "used_bytes": 1},
            {"name": "/unknown", "used_bytes": 1},
        ]);
        let usage = disk_usage(&disks, &inv).unwrap();
        assert_eq!(
            usage,
            vec![("/var".to_string(), 95.0), ("/".to_string(), 92.0)]
        );
        assert_eq!(
            disk_detail(&usage, 90).unwrap(),
            (95.0, "/var is 95% full, / is 92% full".to_string())
        );
        assert_eq!(
            disk_detail(&usage, 99).unwrap(),
            (95.0, "/var is 95% full".to_string())
        );
        assert!(disk_detail(&[], 90).is_none());
    }

    #[sqlx::test]
    async fn high_cpu_opens_one_warning_and_resolves_under_the_threshold(pool: PgPool) {
        let (_, ep) = setup(&pool).await;
        samples(&pool, ep, 12, 97.0, 10, 100).await;
        assert_eq!(
            check_resource_alerts(&pool, Utc::now(), Some(URL))
                .await
                .unwrap(),
            1
        );
        let (kind, severity, detail): (i16, i16, String) =
            sqlx::query_as("SELECT kind, severity, detail FROM alerts WHERE resolved_at IS NULL")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            (kind, severity, detail.as_str()),
            (4, 2, "CPU averaged 97% over 15 minutes")
        );
        assert_eq!(
            notified(&pool).await,
            vec![(8, Some("CPU averaged 97% over 15 minutes".into()))]
        );
        let subject: String = sqlx::query_scalar("SELECT subject FROM email_outbox")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(subject, "1 Endpoint in lab high CPU");

        // Still high: nothing changes. Just under the threshold: stays open (hysteresis).
        assert_eq!(
            check_resource_alerts(&pool, Utc::now(), None)
                .await
                .unwrap(),
            0
        );
        samples(&pool, ep, 12, 87.0, 10, 100).await;
        assert_eq!(
            check_resource_alerts(&pool, Utc::now(), None)
                .await
                .unwrap(),
            0
        );
        assert_eq!(open_kinds(&pool).await, [4]);

        // Well under: resolves with a back to normal Notification.
        samples(&pool, ep, 12, 40.0, 10, 100).await;
        assert_eq!(
            check_resource_alerts(&pool, Utc::now(), None)
                .await
                .unwrap(),
            1
        );
        assert!(open_kinds(&pool).await.is_empty());
        assert_eq!(
            notified(&pool).await[1],
            (9, Some("CPU averaged 40% over 15 minutes".into()))
        );
    }

    #[sqlx::test]
    async fn memory_and_disk_open_their_own_alerts(pool: PgPool) {
        let (_, ep) = setup(&pool).await;
        samples(&pool, ep, 12, 5.0, 95, 960).await;
        assert_eq!(
            check_resource_alerts(&pool, Utc::now(), None)
                .await
                .unwrap(),
            2
        );
        assert_eq!(open_kinds(&pool).await, [5, 6]);
        assert_eq!(
            notified(&pool).await,
            vec![
                (10, Some("memory averaged 95% over 15 minutes".into())),
                (12, Some("/ is 96% full".into())),
            ]
        );
    }

    #[sqlx::test]
    async fn too_few_or_no_recent_samples_change_nothing(pool: PgPool) {
        let (_, ep) = setup(&pool).await;
        // Too few Samples for an average.
        samples(&pool, ep, MIN_SAMPLES as i32 - 1, 99.0, 99, 100).await;
        check_resource_alerts(&pool, Utc::now(), None)
            .await
            .unwrap();
        assert!(open_kinds(&pool).await.is_empty());
        // Enough: CPU and memory open. Then the Endpoint goes quiet: they stay open.
        samples(&pool, ep, 12, 99.0, 99, 100).await;
        check_resource_alerts(&pool, Utc::now(), None)
            .await
            .unwrap();
        assert_eq!(open_kinds(&pool).await, [4, 5]);
        let later = Utc::now() + chrono::Duration::hours(1);
        assert_eq!(check_resource_alerts(&pool, later, None).await.unwrap(), 0);
        assert_eq!(open_kinds(&pool).await, [4, 5]);
    }

    #[sqlx::test]
    async fn off_thresholds_disabled_or_revoked_resolve_silently(pool: PgPool) {
        let (env, ep) = setup(&pool).await;
        samples(&pool, ep, 12, 99.0, 99, 990).await;
        check_resource_alerts(&pool, Utc::now(), None)
            .await
            .unwrap();
        assert_eq!(open_kinds(&pool).await, [4, 5, 6]);
        sqlx::query("UPDATE environments SET disk_threshold_percent = 0 WHERE id = $1")
            .bind(env)
            .execute(&pool)
            .await
            .unwrap();
        check_resource_alerts(&pool, Utc::now(), None)
            .await
            .unwrap();
        assert_eq!(open_kinds(&pool).await, [4, 5]);
        sqlx::query("UPDATE endpoints SET alerts_enabled = false")
            .execute(&pool)
            .await
            .unwrap();
        check_resource_alerts(&pool, Utc::now(), None)
            .await
            .unwrap();
        assert!(open_kinds(&pool).await.is_empty());
        // Only the three opening Notifications: resolving was silent.
        assert_eq!(count(&pool, "SELECT count(*) FROM notifications").await, 3);
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM notifications WHERE kind IN (9, 11, 13)"
            )
            .await,
            0
        );
        // Revoked with alerts on: still nothing opens.
        sqlx::query("UPDATE endpoints SET alerts_enabled = true, revoked_at = now()")
            .execute(&pool)
            .await
            .unwrap();
        check_resource_alerts(&pool, Utc::now(), None)
            .await
            .unwrap();
        assert!(open_kinds(&pool).await.is_empty());
    }

    #[sqlx::test]
    async fn an_alert_resolved_by_hand_reopens_only_after_dropping_under(pool: PgPool) {
        let (_, ep) = setup(&pool).await;
        samples(&pool, ep, 12, 99.0, 10, 100).await;
        check_resource_alerts(&pool, Utc::now(), None)
            .await
            .unwrap();
        sqlx::query("UPDATE alerts SET resolved_at = now(), resolved_by_hand = true")
            .execute(&pool)
            .await
            .unwrap();
        check_resource_alerts(&pool, Utc::now(), None)
            .await
            .unwrap();
        assert!(open_kinds(&pool).await.is_empty());
        samples(&pool, ep, 12, 20.0, 10, 100).await;
        check_resource_alerts(&pool, Utc::now(), None)
            .await
            .unwrap();
        samples(&pool, ep, 12, 99.0, 10, 100).await;
        check_resource_alerts(&pool, Utc::now(), None)
            .await
            .unwrap();
        assert_eq!(open_kinds(&pool).await, [4]);
    }

    async fn second_endpoint(pool: &PgPool, env: Uuid) -> Uuid {
        let b = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO endpoints (id, environment_id, hostname, last_seen_at)
             VALUES ($1, $2, 'b', now())",
        )
        .bind(b)
        .bind(env)
        .execute(pool)
        .await
        .unwrap();
        b
    }

    async fn set_override(pool: &PgPool, ep: Uuid, column: &str, value: i32) {
        sqlx::query(&format!("UPDATE endpoints SET {column} = $2 WHERE id = $1"))
            .bind(ep)
            .bind(value)
            .execute(pool)
            .await
            .unwrap();
    }

    #[sqlx::test]
    async fn an_endpoint_override_beats_the_environments_threshold(pool: PgPool) {
        let (env, a) = setup(&pool).await;
        let b = second_endpoint(&pool, env).await;
        sqlx::query("UPDATE environments SET cpu_threshold_percent = 90 WHERE id = $1")
            .bind(env)
            .execute(&pool)
            .await
            .unwrap();
        set_override(&pool, a, "cpu_threshold_percent", 97).await;
        samples(&pool, a, 12, 95.0, 10, 100).await;
        samples(&pool, b, 12, 95.0, 10, 100).await;
        check_resource_alerts(&pool, Utc::now(), None)
            .await
            .unwrap();
        let alerts: Vec<(Uuid, i16)> =
            sqlx::query_as("SELECT endpoint_id, kind FROM alerts WHERE resolved_at IS NULL")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(alerts, [(b, 4)]);
    }

    #[sqlx::test]
    async fn an_override_of_zero_is_off_and_a_value_is_on_where_the_environment_is_off(
        pool: PgPool,
    ) {
        let (env, ep) = setup(&pool).await;
        sqlx::query("UPDATE environments SET cpu_threshold_percent = 0 WHERE id = $1")
            .bind(env)
            .execute(&pool)
            .await
            .unwrap();
        set_override(&pool, ep, "memory_threshold_percent", 0).await;
        set_override(&pool, ep, "cpu_threshold_percent", 80).await;
        samples(&pool, ep, 12, 85.0, 99, 100).await;
        check_resource_alerts(&pool, Utc::now(), None)
            .await
            .unwrap();
        assert_eq!(open_kinds(&pool).await, [4]);
    }

    #[sqlx::test]
    async fn hysteresis_follows_the_override(pool: PgPool) {
        let (_, ep) = setup(&pool).await;
        set_override(&pool, ep, "cpu_threshold_percent", 80).await;
        samples(&pool, ep, 12, 85.0, 10, 100).await;
        check_resource_alerts(&pool, Utc::now(), None)
            .await
            .unwrap();
        assert_eq!(open_kinds(&pool).await, [4]);
        samples(&pool, ep, 12, 76.0, 10, 100).await;
        check_resource_alerts(&pool, Utc::now(), None)
            .await
            .unwrap();
        assert_eq!(open_kinds(&pool).await, [4]);
        samples(&pool, ep, 12, 74.0, 10, 100).await;
        check_resource_alerts(&pool, Utc::now(), None)
            .await
            .unwrap();
        assert!(open_kinds(&pool).await.is_empty());
    }

    #[sqlx::test]
    async fn an_override_of_zero_resolves_an_open_alert_silently(pool: PgPool) {
        let (_, ep) = setup(&pool).await;
        samples(&pool, ep, 12, 99.0, 10, 100).await;
        check_resource_alerts(&pool, Utc::now(), None)
            .await
            .unwrap();
        assert_eq!(open_kinds(&pool).await, [4]);
        set_override(&pool, ep, "cpu_threshold_percent", 0).await;
        check_resource_alerts(&pool, Utc::now(), None)
            .await
            .unwrap();
        assert!(open_kinds(&pool).await.is_empty());
        assert_eq!(count(&pool, "SELECT count(*) FROM notifications").await, 1);
    }
}
