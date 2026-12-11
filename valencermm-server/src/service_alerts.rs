//! Service down Alerts: a watched service (a systemd unit on Linux, a Windows service or a launchd system job on macOS) that Samples report as not running.

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;
use valencermm_proto::operator::v1::AlertSeverity;

use crate::jobs::{notify_recipients, queue_digests, Digests, Links};

/// `alerts.kind` of a service down Alert.
const SERVICE_DOWN: i16 = 7;
/// `notifications.kind` of the Alert opening and resolving.
const WENT_DOWN: i16 = 14;
const BACK_UP: i16 = 15;
/// `endpoint_services.status` of a running service.
const RUNNING: i16 = 1;
/// `endpoint_services.status` of a stopped service.
const STOPPED: i16 = 2;
/// Consecutive Samples reporting a service stopped before its Alert opens.
pub const DOWN_REPORTS: i32 = 2;
/// A report older than this is stale: an Offline Endpoint changes nothing.
pub const FRESH: chrono::Duration = chrono::Duration::minutes(10);

/// An Endpoint's service with its Environment, and the open Alert if the row is from that pass.
#[derive(sqlx::FromRow)]
struct Row {
    endpoint_id: Uuid,
    environment_id: Uuid,
    environment_name: String,
    hostname: String,
    service: String,
    alert_id: Option<Uuid>,
    /// Alerts are on, the Endpoint is not Revoked and the service is on the watch list.
    active: bool,
    status: Option<i16>,
}

/// Opens a warning Alert for each watched service that `DOWN_REPORTS` fresh Samples in a row
/// reported stopped, and resolves it once a fresh Sample reports it running. An Alert for a
/// service removed from the watch list, or whose Endpoint is Revoked or has alerts off, resolves
/// silently. A stale report changes nothing, so an Offline Endpoint keeps its open Alerts. An
/// Alert resolved by hand is not reopened until the service has run again. "Not found" opens
/// nothing. Notifies like `check_resource_alerts`. Returns the Alerts opened plus resolved.
pub async fn check_service_alerts<'a>(
    pool: &PgPool,
    now: DateTime<Utc>,
    links: impl Into<Links<'a>>,
) -> sqlx::Result<u64> {
    let links = links.into();
    sqlx::query(
        "UPDATE alerts a SET resolved_by_hand = false
         WHERE a.kind = $1 AND a.resolved_by_hand
           AND EXISTS (SELECT 1 FROM endpoint_services s WHERE s.endpoint_id = a.endpoint_id
                       AND s.name = a.detail AND s.status = $2)",
    )
    .bind(SERVICE_DOWN)
    .bind(RUNNING)
    .execute(pool)
    .await?;
    let open: Vec<Row> = sqlx::query_as(
        "SELECT e.id AS endpoint_id, e.environment_id, env.name AS environment_name, e.hostname,
                a.detail AS service, a.id AS alert_id,
                e.alerts_enabled AND e.revoked_at IS NULL AND a.detail = ANY(endpoint_watched_services(e.id))
                    AS active,
                CASE WHEN x.reported_at > $2 THEN x.status END AS status
         FROM alerts a
         JOIN endpoints e ON e.id = a.endpoint_id
         JOIN environments env ON env.id = e.environment_id
         LEFT JOIN endpoint_services x ON x.endpoint_id = a.endpoint_id AND x.name = a.detail
         WHERE a.kind = $1 AND a.resolved_at IS NULL",
    )
    .bind(SERVICE_DOWN)
    .bind(now - FRESH)
    .fetch_all(pool)
    .await?;
    let down: Vec<Row> = sqlx::query_as(
        "SELECT e.id AS endpoint_id, e.environment_id, env.name AS environment_name, e.hostname,
                s.name AS service, NULL::uuid AS alert_id,
                e.alerts_enabled AND e.revoked_at IS NULL AND s.name = ANY(endpoint_watched_services(e.id))
                    AS active,
                s.status
         FROM endpoint_services s
         JOIN endpoints e ON e.id = s.endpoint_id
         JOIN environments env ON env.id = e.environment_id
         WHERE s.status = $2 AND s.down_reports >= $3 AND s.reported_at > $4
           AND NOT EXISTS (SELECT 1 FROM alerts a WHERE a.endpoint_id = e.id AND a.kind = $1
                           AND a.detail = s.name AND (a.resolved_at IS NULL OR a.resolved_by_hand))",
    )
    .bind(SERVICE_DOWN)
    .bind(STOPPED)
    .bind(DOWN_REPORTS)
    .bind(now - FRESH)
    .fetch_all(pool)
    .await?;

    let mut changed = 0;
    let mut digests = Digests::new();
    for r in open
        .into_iter()
        .chain(down.into_iter().filter(|r| r.active))
    {
        let mut tx = pool.begin().await?;
        let (kind, text) = match r.alert_id {
            Some(alert) if !r.active || r.status == Some(RUNNING) => {
                sqlx::query(
                    "UPDATE alerts SET resolved_at = $2 WHERE id = $1 AND resolved_at IS NULL",
                )
                .bind(alert)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                // Silently when the service is no longer watched or alerts are off.
                (
                    r.active.then_some(BACK_UP),
                    format!("{} is running again", r.service),
                )
            }
            Some(_) => continue,
            None => {
                let opened = sqlx::query(
                    "INSERT INTO alerts (id, endpoint_id, last_seen_at, opened_at, kind, severity,
                                         detail)
                     VALUES ($1, $2, $3, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
                )
                .bind(Uuid::now_v7())
                .bind(r.endpoint_id)
                .bind(now)
                .bind(SERVICE_DOWN)
                .bind(AlertSeverity::Warning as i16)
                .bind(&r.service)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                if opened == 0 {
                    continue;
                }
                (Some(WENT_DOWN), format!("{} is not running", r.service))
            }
        };
        let mut pending = None;
        if let Some(kind) = kind {
            pending = Some(
                notify_recipients(
                    &mut tx,
                    (r.endpoint_id, r.environment_id, &r.hostname),
                    (kind, now, None),
                    Some(&text),
                    now,
                    links,
                )
                .await?,
            );
        }
        tx.commit().await?;
        digests.add(r.environment_id, &r.environment_name, pending);
        changed += 1;
    }
    queue_digests(pool, digests, links).await;
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use valencermm_proto::common::v1::{Sample, ServiceState, ServiceStatus};

    const URL: &str = "https://rmm.example.com/";

    /// An Environment "lab" watching nginx and sshd, with Operator alice as a dashboard
    /// recipient, and one Endpoint "h". Returns the Endpoint.
    async fn setup(pool: &PgPool) -> Uuid {
        let env = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO environments (id, name, watched_services)
             VALUES ($1, 'lab', '{nginx,sshd}')",
        )
        .bind(env)
        .execute(pool)
        .await
        .unwrap();
        let alice =
            crate::operators::add_operator(pool, "alice", "correct horse battery", "a@example.com")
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
            "INSERT INTO environment_alert_recipients (environment_id, operator_id, dashboard)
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
        ep
    }

    /// Ingests a Sample reporting these (name, status) pairs.
    async fn report(pool: &PgPool, ep: Uuid, states: &[(&str, ServiceStatus)]) {
        let services = states
            .iter()
            .map(|(name, status)| ServiceState {
                name: name.to_string(),
                status: *status as i32,
            })
            .collect();
        crate::ingest::sample(
            pool,
            ep,
            &Sample {
                services,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    }

    async fn check(pool: &PgPool) -> u64 {
        check_service_alerts(pool, Utc::now(), Some(URL))
            .await
            .unwrap()
    }

    /// (detail, open) of every Alert, with its kind and severity checked.
    async fn alerts(pool: &PgPool) -> Vec<(String, bool)> {
        let rows: Vec<(i16, i16, String, bool)> = sqlx::query_as(
            "SELECT kind, severity, detail, resolved_at IS NULL FROM alerts ORDER BY detail, id",
        )
        .fetch_all(pool)
        .await
        .unwrap();
        for r in &rows {
            assert_eq!((r.0, r.1), (7, AlertSeverity::Warning as i16));
        }
        rows.into_iter().map(|r| (r.2, r.3)).collect()
    }

    async fn notified(pool: &PgPool) -> Vec<(i16, String)> {
        sqlx::query_as("SELECT kind, detail FROM notifications ORDER BY id")
            .fetch_all(pool)
            .await
            .unwrap()
    }

    use ServiceStatus::{NotFound, Running, Stopped};

    #[sqlx::test]
    async fn two_stopped_reports_open_one_alert_and_one_opens_none(pool: PgPool) {
        let ep = setup(&pool).await;
        report(&pool, ep, &[("nginx", Stopped)]).await;
        assert_eq!(check(&pool).await, 0);
        assert!(alerts(&pool).await.is_empty());
        report(&pool, ep, &[("nginx", Stopped)]).await;
        assert_eq!(check(&pool).await, 1);
        assert_eq!(alerts(&pool).await, [("nginx".to_string(), true)]);
        assert_eq!(
            notified(&pool).await,
            [(14, "nginx is not running".to_string())]
        );
    }

    #[sqlx::test]
    async fn running_resolves_with_a_back_up_notification(pool: PgPool) {
        let ep = setup(&pool).await;
        for _ in 0..2 {
            report(&pool, ep, &[("nginx", Stopped)]).await;
        }
        check(&pool).await;
        report(&pool, ep, &[("nginx", Running)]).await;
        assert_eq!(check(&pool).await, 1);
        assert_eq!(alerts(&pool).await, [("nginx".to_string(), false)]);
        let kinds: Vec<_> = notified(&pool).await.into_iter().map(|n| n.0).collect();
        assert_eq!(kinds, [14, 15]);
    }

    #[sqlx::test]
    async fn one_alert_per_endpoint_and_service(pool: PgPool) {
        let ep = setup(&pool).await;
        for _ in 0..4 {
            report(&pool, ep, &[("nginx", Stopped), ("sshd", Stopped)]).await;
            check(&pool).await;
        }
        assert_eq!(check(&pool).await, 0);
        assert_eq!(
            alerts(&pool).await,
            [("nginx".to_string(), true), ("sshd".to_string(), true)]
        );
    }

    #[sqlx::test]
    async fn unwatched_and_not_found_services_open_nothing(pool: PgPool) {
        let ep = setup(&pool).await;
        for _ in 0..3 {
            report(&pool, ep, &[("cron", Stopped), ("nginx", NotFound)]).await;
        }
        assert_eq!(check(&pool).await, 0);
        assert!(alerts(&pool).await.is_empty());
        // Only the watched service's state is kept, and it is readable.
        let rows: Vec<(String, i16, i32)> =
            sqlx::query_as("SELECT name, status, down_reports FROM endpoint_services")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(rows, [("nginx".to_string(), 3, 0)]);
    }

    #[sqlx::test]
    async fn removed_from_the_list_resolves_silently_and_hand_resolved_stays_closed(pool: PgPool) {
        let ep = setup(&pool).await;
        for _ in 0..2 {
            report(&pool, ep, &[("nginx", Stopped), ("sshd", Stopped)]).await;
        }
        check(&pool).await;
        sqlx::query("UPDATE environments SET watched_services = '{nginx}'")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(check(&pool).await, 1);
        assert_eq!(
            alerts(&pool).await,
            [("nginx".to_string(), true), ("sshd".to_string(), false)]
        );
        assert_eq!(notified(&pool).await.len(), 2); // Both went-down; no back-up.

        sqlx::query(
            "UPDATE alerts SET resolved_at = now(), resolved_by_hand = true WHERE detail = 'nginx'",
        )
        .execute(&pool)
        .await
        .unwrap();
        report(&pool, ep, &[("nginx", Stopped)]).await;
        assert_eq!(check(&pool).await, 0);
        report(&pool, ep, &[("nginx", Running)]).await;
        check(&pool).await;
        for _ in 0..2 {
            report(&pool, ep, &[("nginx", Stopped)]).await;
        }
        assert_eq!(check(&pool).await, 1);
    }

    async fn effective(pool: &PgPool, ep: Uuid) -> Vec<String> {
        sqlx::query_scalar("SELECT endpoint_watched_services($1)")
            .bind(ep)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn effective_list_is_env_plus_additions_minus_exclusions(pool: PgPool) {
        let ep = setup(&pool).await;
        assert_eq!(effective(&pool, ep).await, ["nginx", "sshd"]);
        sqlx::query(
            "UPDATE endpoints SET watched_services_add = '{redis,cron}',
             watched_services_exclude = '{sshd,cron}'",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(effective(&pool, ep).await, ["nginx", "redis"]);
    }

    #[sqlx::test]
    async fn endpoint_overrides_drive_ingest_and_alerts(pool: PgPool) {
        let ep = setup(&pool).await;
        for _ in 0..2 {
            report(&pool, ep, &[("nginx", Stopped), ("sshd", Stopped)]).await;
        }
        assert_eq!(check(&pool).await, 2);
        sqlx::query(
            "UPDATE endpoints SET watched_services_add = '{redis}',
             watched_services_exclude = '{sshd}'",
        )
        .execute(&pool)
        .await
        .unwrap();
        // The open sshd Alert resolves; the added redis opens one; sshd's state is dropped.
        for _ in 0..2 {
            report(&pool, ep, &[("redis", Stopped), ("sshd", Stopped)]).await;
        }
        assert_eq!(check(&pool).await, 2);
        assert_eq!(
            alerts(&pool).await,
            [
                ("nginx".to_string(), true),
                ("redis".to_string(), true),
                ("sshd".to_string(), false)
            ]
        );
        let mut names: Vec<String> = sqlx::query_scalar("SELECT name FROM endpoint_services")
            .fetch_all(&pool)
            .await
            .unwrap();
        names.sort();
        assert_eq!(names, ["nginx", "redis"]);
    }

    #[sqlx::test]
    async fn stale_reports_change_nothing(pool: PgPool) {
        let ep = setup(&pool).await;
        for _ in 0..2 {
            report(&pool, ep, &[("nginx", Stopped)]).await;
        }
        sqlx::query("UPDATE endpoint_services SET reported_at = now() - interval '1 hour'")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(check(&pool).await, 0);
        check(&pool).await;
        report(&pool, ep, &[("nginx", Stopped)]).await;
        assert_eq!(check(&pool).await, 1);
        sqlx::query(
            "UPDATE endpoint_services SET status = 1, reported_at = now() - interval '1 hour'",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(check(&pool).await, 0); // The open Alert stays.
    }

    #[sqlx::test]
    async fn the_index_allows_one_open_alert_per_service_and_one_per_other_kind(pool: PgPool) {
        let ep = setup(&pool).await;
        let open = |kind: i16, detail: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query(
                    "INSERT INTO alerts (id, endpoint_id, last_seen_at, opened_at, kind, severity, detail)
                     VALUES ($1, $2, now(), now(), $3, 2, $4)",
                )
                .bind(Uuid::now_v7())
                .bind(ep)
                .bind(kind)
                .bind(detail)
                .execute(&pool)
                .await
                .is_ok()
            }
        };
        assert!(open(7, "a").await);
        assert!(open(7, "b").await);
        assert!(!open(7, "a").await);
        assert!(open(4, "x").await);
        assert!(!open(4, "y").await);
    }
}
