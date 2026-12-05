//! Stores what Agents send over their Sessions.

use chrono::{DateTime, Utc};
use prost::Message;
use rustyrmm_proto::common::v1::{
    InstalledSoftware, Inventory, PendingUpdates, Sample, ServiceState, ServiceStatus,
};
use rustyrmm_proto::operator::v1::UpdateInstallRebootState;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

/// Stores the Inventory only if it differs from the latest one (ignoring `collected_at`),
/// and keeps the Endpoint's hostname current. Returns whether a row was written.
pub async fn inventory(pool: &PgPool, endpoint_id: Uuid, inv: &Inventory) -> sqlx::Result<bool> {
    let latest: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT inventory FROM inventories WHERE endpoint_id = $1
         ORDER BY received_at DESC, id DESC LIMIT 1",
    )
    .bind(endpoint_id)
    .fetch_optional(pool)
    .await?;
    let unchanged = latest
        .and_then(|bytes| Inventory::decode(bytes.as_slice()).ok())
        .is_some_and(|prev| without_timestamp(prev) == without_timestamp(inv.clone()));
    if unchanged {
        return Ok(false);
    }

    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO inventories (endpoint_id, collected_at, received_at, inventory)
         VALUES ($1, $2, now(), $3)",
    )
    .bind(endpoint_id)
    .bind(agent_time(inv.collected_at.as_ref()))
    .bind(inv.encode_to_vec())
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE endpoints SET hostname = $2 WHERE id = $1")
        .bind(endpoint_id)
        .bind(&inv.hostname)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(true)
}

/// Replaces the Endpoint's pending Updates with a known list: new keys get `first_seen_at = now()`,
/// existing keys keep theirs, keys no longer listed are deleted. An unknown list changes nothing
/// but records the failed check. A known list with no security Update sets `behind_since`.
pub async fn pending_updates(
    pool: &PgPool,
    endpoint_id: Uuid,
    list: &PendingUpdates,
) -> sqlx::Result<()> {
    if !list.known {
        sqlx::query("UPDATE endpoints SET update_check_failed_at = now() WHERE id = $1")
            .bind(endpoint_id)
            .execute(pool)
            .await?;
        return Ok(());
    }
    let mut tx = pool.begin().await?;
    for u in &list.updates {
        sqlx::query(
            "INSERT INTO pending_updates (endpoint_id, install_key, title, security,
                                          installed_version, new_version, severity, advisory_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (endpoint_id, install_key) DO UPDATE SET
                 title = EXCLUDED.title, security = EXCLUDED.security,
                 installed_version = EXCLUDED.installed_version,
                 new_version = EXCLUDED.new_version, severity = EXCLUDED.severity,
                 advisory_id = EXCLUDED.advisory_id",
        )
        .bind(endpoint_id)
        .bind(&u.install_key)
        .bind(&u.title)
        .bind(u.security)
        .bind(&u.installed_version)
        .bind(&u.new_version)
        .bind(&u.severity)
        .bind(&u.advisory_id)
        .execute(&mut *tx)
        .await?;
    }
    let keys: Vec<&str> = list
        .updates
        .iter()
        .map(|u| u.install_key.as_str())
        .collect();
    sqlx::query(
        "DELETE FROM pending_updates WHERE endpoint_id = $1 AND NOT (install_key = ANY($2))",
    )
    .bind(endpoint_id)
    .bind(&keys)
    .execute(&mut *tx)
    .await?;
    let any_security = list.updates.iter().any(|u| u.security == Some(true));
    sqlx::query(
        "UPDATE endpoints SET update_metadata_refreshed_at = $2, update_check_failed_at = NULL,
             behind_since = CASE WHEN $3 THEN behind_since ELSE now() END
         WHERE id = $1",
    )
    .bind(endpoint_id)
    .bind(
        list.metadata_refreshed_at
            .as_ref()
            .map(|t| agent_time(Some(t))),
    )
    .bind(any_security)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// At most this many installed software entries are stored per Endpoint; the rest are dropped.
pub const MAX_SOFTWARE_ITEMS: usize = 20_000;

/// Replaces the Endpoint's installed software with a known list and records when it was
/// reported. An unknown list changes nothing.
pub async fn installed_software(
    pool: &PgPool,
    endpoint_id: Uuid,
    list: &InstalledSoftware,
) -> sqlx::Result<()> {
    if !list.known {
        return Ok(());
    }
    let items = &list.items[..list.items.len().min(MAX_SOFTWARE_ITEMS)];
    let names: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
    let versions: Vec<&str> = items.iter().map(|i| i.version.as_str()).collect();
    let publishers: Vec<Option<&str>> = items.iter().map(|i| i.publisher.as_deref()).collect();
    let archs: Vec<Option<&str>> = items.iter().map(|i| i.architecture.as_deref()).collect();
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM installed_software WHERE endpoint_id = $1")
        .bind(endpoint_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO installed_software (endpoint_id, name, version, publisher, architecture)
         SELECT $1, * FROM UNNEST($2::text[], $3::text[], $4::text[], $5::text[])",
    )
    .bind(endpoint_id)
    .bind(&names)
    .bind(&versions)
    .bind(&publishers)
    .bind(&archs)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE endpoints SET software_reported_at = now() WHERE id = $1")
        .bind(endpoint_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

pub async fn sample(pool: &PgPool, endpoint_id: Uuid, s: &Sample) -> sqlx::Result<()> {
    let disks: Vec<_> = s
        .disks
        .iter()
        .map(|d| {
            json!({
                "name": d.name,
                "used_bytes": d.used_bytes,
                "read_bytes_per_sec": d.read_bytes_per_sec,
                "write_bytes_per_sec": d.write_bytes_per_sec,
            })
        })
        .collect();
    let interfaces: Vec<_> = s
        .interfaces
        .iter()
        .map(|i| {
            json!({
                "name": i.name,
                "rx_bytes_per_sec": i.rx_bytes_per_sec,
                "tx_bytes_per_sec": i.tx_bytes_per_sec,
                "link_speed_bps": i.link_speed_bps, // null when unknown
            })
        })
        .collect();
    sqlx::query(
        "INSERT INTO samples (endpoint_id, collected_at, received_at, cpu_usage_percent,
                              memory_used_bytes, memory_total_bytes, disks, interfaces)
         VALUES ($1, $2, now(), $3, $4, $5, $6, $7)",
    )
    .bind(endpoint_id)
    .bind(agent_time(s.collected_at.as_ref()))
    .bind(s.cpu_usage_percent)
    .bind(to_bigint(s.memory_used_bytes))
    .bind(to_bigint(s.memory_total_bytes))
    .bind(json!(disks))
    .bind(json!(interfaces))
    .execute(pool)
    .await?;
    services(pool, endpoint_id, &s.services).await
}

/// Keeps the latest state of each watched service the Sample reports and counts consecutive
/// stopped reports. Names off the Environment's watch list are ignored, and dropped if stored.
async fn services(pool: &PgPool, endpoint_id: Uuid, states: &[ServiceState]) -> sqlx::Result<()> {
    let (names, statuses): (Vec<&str>, Vec<i16>) = states
        .iter()
        .filter(|s| {
            (ServiceStatus::Running as i32..=ServiceStatus::NotFound as i32).contains(&s.status)
        })
        .map(|s| (s.name.as_str(), s.status as i16))
        .unzip();
    sqlx::query(
        "WITH watched AS (
             SELECT env.watched_services AS names FROM endpoints e
             JOIN environments env ON env.id = e.environment_id WHERE e.id = $1),
         gone AS (
             DELETE FROM endpoint_services
             WHERE endpoint_id = $1 AND name <> ALL (SELECT unnest(names) FROM watched))
         INSERT INTO endpoint_services (endpoint_id, name, status, down_reports, reported_at)
         SELECT DISTINCT ON (t.name) $1, t.name, t.status, (t.status = 2)::int, now()
         FROM unnest($2::text[], $3::smallint[]) AS t(name, status)
         WHERE t.name = ANY (SELECT unnest(names) FROM watched)
         ON CONFLICT (endpoint_id, name) DO UPDATE SET status = excluded.status,
             down_reports = CASE WHEN excluded.status = 2
                                 THEN endpoint_services.down_reports + 1 ELSE 0 END,
             reported_at = excluded.reported_at",
    )
    .bind(endpoint_id)
    .bind(names)
    .bind(statuses)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn touch_last_seen(pool: &PgPool, endpoint_id: Uuid) -> sqlx::Result<()> {
    sqlx::query("UPDATE endpoints SET last_seen_at = now() WHERE id = $1")
        .bind(endpoint_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Stores the boot time from a Hello; the latest Session wins. A later boot clears the reboot
/// signal.
pub async fn set_boot_time(
    pool: &PgPool,
    endpoint_id: Uuid,
    boot_time: DateTime<Utc>,
) -> sqlx::Result<()> {
    // A boot after the signal was stored means the reboot happened: the signal is stale.
    sqlx::query(
        "UPDATE endpoints SET boot_time = $1,
             reboot_required = CASE WHEN $1 > reboot_required_since THEN NULL ELSE reboot_required END,
             reboot_required_since = CASE WHEN $1 > reboot_required_since THEN NULL ELSE reboot_required_since END
         WHERE id = $2",
    )
        .bind(boot_time)
        .bind(endpoint_id)
        .execute(pool)
        .await?;
    // Both clocks are the Agent's. Rows already Back or Reboot failed stay final.
    sqlx::query(
        "UPDATE update_installs SET reboot_state = $3, reboot_state_at = now()
         WHERE endpoint_id = $1 AND reboot_state IN ($4, $5) AND finished_at < $2",
    )
    .bind(endpoint_id)
    .bind(boot_time)
    .bind(UpdateInstallRebootState::Back as i16)
    .bind(UpdateInstallRebootState::Rebooting as i16)
    .bind(UpdateInstallRebootState::NotBack as i16)
    .execute(pool)
    .await?;
    Ok(())
}

fn without_timestamp(mut inv: Inventory) -> Inventory {
    inv.collected_at = None;
    inv
}

/// The Agent's timestamp; falls back to now if the Agent omitted or garbled it.
pub fn agent_time(ts: Option<&prost_types::Timestamp>) -> DateTime<Utc> {
    ts.and_then(|t| DateTime::from_timestamp(t.seconds, u32::try_from(t.nanos).ok()?))
        .unwrap_or_else(Utc::now)
}

fn to_bigint(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustyrmm_proto::common::v1::{
        PendingUpdate, RebootRequired, SoftwareItem, UpdateInstallOutcome, UpdateInstallOutcomeKind,
    };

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

    fn list(updates: &[(&str, &str)]) -> PendingUpdates {
        PendingUpdates {
            known: true,
            updates: updates
                .iter()
                .map(|(key, version)| PendingUpdate {
                    install_key: key.to_string(),
                    title: key.to_string(),
                    new_version: version.to_string(),
                    ..Default::default()
                })
                .collect(),
            metadata_refreshed_at: None,
        }
    }

    async fn rows(pool: &PgPool, ep: Uuid) -> Vec<(String, String, DateTime<Utc>)> {
        sqlx::query_as(
            "SELECT install_key, new_version, first_seen_at FROM pending_updates
             WHERE endpoint_id = $1 ORDER BY install_key",
        )
        .bind(ep)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    #[sqlx::test]
    async fn first_seen_is_kept_across_reports_and_a_version_bump(pool: PgPool) {
        let ep = endpoint(&pool).await;
        pending_updates(&pool, ep, &list(&[("curl", "1"), ("vim", "1")]))
            .await
            .unwrap();
        let first = rows(&pool, ep).await;
        pending_updates(&pool, ep, &list(&[("curl", "1"), ("vim", "2")]))
            .await
            .unwrap();
        let second = rows(&pool, ep).await;
        assert_eq!(first[0], second[0], "same report keeps the row");
        assert_eq!(second[1].1, "2", "the version updates");
        assert_eq!(first[1].2, second[1].2, "first seen survives the bump");
    }

    #[sqlx::test]
    async fn an_update_no_longer_listed_is_deleted(pool: PgPool) {
        let ep = endpoint(&pool).await;
        pending_updates(&pool, ep, &list(&[("curl", "1"), ("vim", "1")]))
            .await
            .unwrap();
        pending_updates(&pool, ep, &list(&[("vim", "1")]))
            .await
            .unwrap();
        let keys: Vec<_> = rows(&pool, ep).await.into_iter().map(|r| r.0).collect();
        assert_eq!(keys, ["vim"]);
    }

    #[sqlx::test]
    async fn an_unknown_report_keeps_the_last_list_and_refresh_time(pool: PgPool) {
        let ep = endpoint(&pool).await;
        let mut known = list(&[("curl", "1")]);
        known.metadata_refreshed_at = Some(prost_types::Timestamp {
            seconds: 1_700_000_000,
            nanos: 0,
        });
        pending_updates(&pool, ep, &known).await.unwrap();
        let before = rows(&pool, ep).await;
        pending_updates(&pool, ep, &PendingUpdates::default())
            .await
            .unwrap();
        assert_eq!(rows(&pool, ep).await, before);
        let refreshed: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT update_metadata_refreshed_at FROM endpoints WHERE id = $1")
                .bind(ep)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(refreshed.unwrap().timestamp(), 1_700_000_000);
    }

    #[sqlx::test]
    async fn a_known_empty_list_deletes_all_rows(pool: PgPool) {
        let ep = endpoint(&pool).await;
        pending_updates(&pool, ep, &list(&[("curl", "1"), ("vim", "1")]))
            .await
            .unwrap();
        pending_updates(&pool, ep, &list(&[])).await.unwrap();
        assert!(rows(&pool, ep).await.is_empty());
    }

    #[sqlx::test]
    async fn a_list_adds_no_inventory_row_and_goes_with_its_endpoint(pool: PgPool) {
        let ep = endpoint(&pool).await;
        pending_updates(&pool, ep, &list(&[("curl", "1")]))
            .await
            .unwrap();
        let inventories: i64 = sqlx::query_scalar("SELECT count(*) FROM inventories")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(inventories, 0);
        sqlx::query("DELETE FROM endpoints WHERE id = $1")
            .bind(ep)
            .execute(&pool)
            .await
            .unwrap();
        assert!(rows(&pool, ep).await.is_empty(), "cascade");
    }

    fn software(names: &[(&str, &str)]) -> InstalledSoftware {
        InstalledSoftware {
            known: true,
            items: names
                .iter()
                .map(|(name, version)| SoftwareItem {
                    name: name.to_string(),
                    version: version.to_string(),
                    publisher: Some("Acme".into()),
                    architecture: None,
                })
                .collect(),
            collected_at: None,
        }
    }

    async fn software_rows(pool: &PgPool, ep: Uuid) -> Vec<(String, String, Option<String>)> {
        sqlx::query_as(
            "SELECT name, version, publisher FROM installed_software
             WHERE endpoint_id = $1 ORDER BY name, version",
        )
        .bind(ep)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    async fn software_reported_at(pool: &PgPool, ep: Uuid) -> Option<DateTime<Utc>> {
        sqlx::query_scalar("SELECT software_reported_at FROM endpoints WHERE id = $1")
            .bind(ep)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn a_known_software_list_replaces_the_last_one(pool: PgPool) {
        let ep = endpoint(&pool).await;
        assert!(software_reported_at(&pool, ep).await.is_none());
        installed_software(
            &pool,
            ep,
            &software(&[("curl", "1"), ("vim", "1"), ("vim", "2")]),
        )
        .await
        .unwrap();
        assert_eq!(software_rows(&pool, ep).await.len(), 3);
        assert!(software_reported_at(&pool, ep).await.is_some());
        installed_software(&pool, ep, &software(&[("vim", "3")]))
            .await
            .unwrap();
        assert_eq!(
            software_rows(&pool, ep).await,
            [("vim".to_string(), "3".to_string(), Some("Acme".to_string()))]
        );
        installed_software(&pool, ep, &software(&[])).await.unwrap();
        assert!(software_rows(&pool, ep).await.is_empty());
    }

    #[sqlx::test]
    async fn an_unknown_software_list_keeps_the_last_one(pool: PgPool) {
        let ep = endpoint(&pool).await;
        installed_software(&pool, ep, &software(&[("curl", "1")]))
            .await
            .unwrap();
        let reported = software_reported_at(&pool, ep).await;
        installed_software(&pool, ep, &InstalledSoftware::default())
            .await
            .unwrap();
        assert_eq!(software_rows(&pool, ep).await.len(), 1);
        assert_eq!(software_reported_at(&pool, ep).await, reported);
    }

    #[sqlx::test]
    async fn a_software_list_is_capped(pool: PgPool) {
        let ep = endpoint(&pool).await;
        let names: Vec<(String, String)> = (0..MAX_SOFTWARE_ITEMS + 5)
            .map(|i| (format!("pkg{i}"), "1".to_string()))
            .collect();
        let refs: Vec<(&str, &str)> = names
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        installed_software(&pool, ep, &software(&refs))
            .await
            .unwrap();
        assert_eq!(software_rows(&pool, ep).await.len(), MAX_SOFTWARE_ITEMS);
    }

    fn security_list(updates: &[(&str, &str, bool)]) -> PendingUpdates {
        let mut l = list(&[]);
        l.updates = updates
            .iter()
            .map(|(key, version, security)| PendingUpdate {
                install_key: key.to_string(),
                title: key.to_string(),
                new_version: version.to_string(),
                security: Some(*security),
                ..Default::default()
            })
            .collect();
        l
    }

    async fn marks(pool: &PgPool, ep: Uuid) -> (Option<DateTime<Utc>>, Option<DateTime<Utc>>) {
        sqlx::query_as("SELECT behind_since, update_check_failed_at FROM endpoints WHERE id = $1")
            .bind(ep)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn behind_since_tracks_the_last_list_without_security_updates(pool: PgPool) {
        let ep = endpoint(&pool).await;
        assert_eq!(marks(&pool, ep).await, (None, None), "never known");
        pending_updates(&pool, ep, &security_list(&[("curl", "1", true)]))
            .await
            .unwrap();
        assert_eq!(
            marks(&pool, ep).await.0,
            None,
            "security pending from the start"
        );
        pending_updates(&pool, ep, &security_list(&[("vim", "1", false)]))
            .await
            .unwrap();
        let since = marks(&pool, ep)
            .await
            .0
            .expect("set by a list with no security Update");
        pending_updates(&pool, ep, &security_list(&[("curl", "1", true)]))
            .await
            .unwrap();
        pending_updates(&pool, ep, &security_list(&[("curl", "2", true)]))
            .await
            .unwrap();
        assert_eq!(
            marks(&pool, ep).await.0,
            Some(since),
            "kept across versions"
        );
    }

    #[sqlx::test]
    async fn unknown_list_records_only_the_failure_until_a_known_list(pool: PgPool) {
        let ep = endpoint(&pool).await;
        pending_updates(&pool, ep, &security_list(&[("vim", "1", false)]))
            .await
            .unwrap();
        let (since, _) = marks(&pool, ep).await;
        pending_updates(&pool, ep, &PendingUpdates::default())
            .await
            .unwrap();
        let (kept, failed) = marks(&pool, ep).await;
        assert_eq!(kept, since);
        assert!(failed.is_some());
        pending_updates(&pool, ep, &security_list(&[("vim", "1", false)]))
            .await
            .unwrap();
        assert_eq!(marks(&pool, ep).await.1, None);
    }

    async fn outcome_with(pool: &PgPool, ep: Uuid, signal: RebootRequired) {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO update_installs (id, endpoint_id, endpoint_hostname, operator_username,
                                          selection, reboot, status)
             VALUES ($1, $2, 'h', 'x', 1, 1, 1)",
        )
        .bind(id)
        .bind(ep)
        .execute(pool)
        .await
        .unwrap();
        let outcome = UpdateInstallOutcome {
            id: id.to_string(),
            kind: UpdateInstallOutcomeKind::Finished as i32,
            reboot_required: signal as i32,
            ..Default::default()
        };
        crate::update_installs::record_outcome(pool, ep, &outcome)
            .await
            .unwrap();
        // A resend changes nothing.
        crate::update_installs::record_outcome(pool, ep, &outcome)
            .await
            .unwrap();
    }

    async fn signal(pool: &PgPool, ep: Uuid) -> (Option<i16>, Option<DateTime<Utc>>) {
        sqlx::query_as("SELECT reboot_required, reboot_required_since FROM endpoints WHERE id = $1")
            .bind(ep)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn a_later_outcome_replaces_the_reboot_signal(pool: PgPool) {
        let ep = endpoint(&pool).await;
        outcome_with(&pool, ep, RebootRequired::Yes).await;
        let (yes, first) = signal(&pool, ep).await;
        assert_eq!(yes, Some(RebootRequired::Yes as i16));
        outcome_with(&pool, ep, RebootRequired::No).await;
        let (no, second) = signal(&pool, ep).await;
        assert_eq!(no, Some(RebootRequired::No as i16));
        assert!(second > first);
    }

    #[sqlx::test]
    async fn only_a_later_boot_clears_the_reboot_signal(pool: PgPool) {
        let ep = endpoint(&pool).await;
        outcome_with(&pool, ep, RebootRequired::Yes).await;
        let since = signal(&pool, ep).await.1.unwrap();
        for boot in [since, since - chrono::Duration::hours(1)] {
            set_boot_time(&pool, ep, boot).await.unwrap();
            assert_eq!(signal(&pool, ep).await, (Some(1), Some(since)));
        }
        set_boot_time(&pool, ep, since + chrono::Duration::seconds(1))
            .await
            .unwrap();
        assert_eq!(signal(&pool, ep).await, (None, None));
    }

    /// An Update Install finished an hour ago with the given reboot state.
    async fn install_in(pool: &PgPool, ep: Uuid, state: UpdateInstallRebootState) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO update_installs (id, endpoint_id, endpoint_hostname, operator_username,
                 selection, reboot, status, finished_at, reboot_state)
             VALUES ($1, $2, 'h', 'op', 1, 1, 3, now() - interval '1 hour', $3)",
        )
        .bind(id)
        .bind(ep)
        .bind(state as i16)
        .execute(pool)
        .await
        .unwrap();
        id
    }

    async fn reboot_state_of(pool: &PgPool, id: Uuid) -> (i16, bool) {
        sqlx::query_as(
            "SELECT reboot_state, reboot_state_at IS NOT NULL FROM update_installs WHERE id = $1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    #[sqlx::test]
    async fn reboot_hello_with_a_later_boot_marks_installs_back(pool: PgPool) {
        use UpdateInstallRebootState as S;
        let ep = endpoint(&pool).await;
        let rebooting = install_in(&pool, ep, S::Rebooting).await;
        let not_back = install_in(&pool, ep, S::NotBack).await;
        let failed = install_in(&pool, ep, S::RebootFailed).await;
        let not_needed = install_in(&pool, ep, S::NotNeeded).await;
        let unknown = install_in(&pool, ep, S::Unknown).await;
        // Older than the install's finish: nothing changes.
        set_boot_time(&pool, ep, Utc::now() - chrono::Duration::hours(2))
            .await
            .unwrap();
        assert_eq!(
            reboot_state_of(&pool, rebooting).await,
            (S::Rebooting as i16, false)
        );
        assert_eq!(
            reboot_state_of(&pool, not_back).await,
            (S::NotBack as i16, false)
        );
        set_boot_time(&pool, ep, Utc::now()).await.unwrap();
        assert_eq!(
            reboot_state_of(&pool, rebooting).await,
            (S::Back as i16, true)
        );
        assert_eq!(
            reboot_state_of(&pool, not_back).await,
            (S::Back as i16, true)
        );
        assert_eq!(
            reboot_state_of(&pool, failed).await.0,
            S::RebootFailed as i16
        );
        assert_eq!(
            reboot_state_of(&pool, not_needed).await.0,
            S::NotNeeded as i16
        );
        assert_eq!(reboot_state_of(&pool, unknown).await.0, S::Unknown as i16);
    }
}
