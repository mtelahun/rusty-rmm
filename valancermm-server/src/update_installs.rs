//! Update Installs: sent over a live Session, run by the Agent apart from itself, outcome
//! stored once and acknowledged on every receipt.

use chrono::Utc;
use prost::Message;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;
use valancermm_proto::agent::v1::{server_message, ServerMessage, UpdateInstallAck};
use valancermm_proto::common::v1::{
    Inventory, RebootDecision, RebootPolicy, RebootRequired, UpdateInstallOutcome,
    UpdateInstallOutcomeKind, UpdateInstallRequest, UpdateResultStatus, UpdateSelection,
};
use valancermm_proto::operator::v1::{UpdateInstallRebootState, UpdateInstallStatus};

use crate::audit;
use crate::holds::matching_hold;
use crate::operator_service::holds_for;
use crate::sessions::Sessions;

/// The first Agent protocol version that enforces `UpdateInstallRequest.held`.
const HOLDS_PROTOCOL_VERSION: u32 = 2;

#[derive(Debug, thiserror::Error)]
pub enum RequestError {
    #[error("no such Endpoint")]
    NotFound,
    #[error("Update Install is only supported on Linux (apt, dnf) and Windows Endpoints")]
    Unsupported,
    #[error("this Agent is too old to honour Holds; upgrade it or remove the Holds")]
    HoldsUnsupported,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

pub struct NewUpdateInstall {
    pub endpoint_id: Uuid,
    pub operator_username: String,
    pub selection: UpdateSelection,
    pub reboot: RebootPolicy,
}

/// Records the Update Install and sends it to the Endpoint's live Session. Never queued: an
/// Offline Endpoint's record ends Skipped (Offline), and a second unfinished one for the same
/// Endpoint ends Rejected (busy); neither is sent. Returns the record's id and status.
pub async fn request(
    pool: &PgPool,
    sessions: &Sessions,
    new: NewUpdateInstall,
) -> Result<(Uuid, UpdateInstallStatus), RequestError> {
    let inventory: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT (SELECT inventory FROM inventories WHERE endpoint_id = e.id
                 ORDER BY received_at DESC, id DESC LIMIT 1)
         FROM endpoints e WHERE e.id = $1",
    )
    .bind(new.endpoint_id)
    .fetch_optional(pool)
    .await?
    .ok_or(RequestError::NotFound)?;
    // An Endpoint that has not reported its OS yet is not known to be supported.
    let supported = inventory
        .and_then(|b| Inventory::decode(b.as_slice()).ok())
        .and_then(|i| i.os)
        .is_some_and(|os| matches!(os.family.as_str(), "linux" | "windows"));
    if !supported {
        return Err(RequestError::Unsupported);
    }

    // The pending Updates of the selection that an active Hold holds, matched now.
    let environment_id: Uuid =
        sqlx::query_scalar("SELECT environment_id FROM endpoints WHERE id = $1")
            .bind(new.endpoint_id)
            .fetch_one(pool)
            .await?;
    let holds = holds_for(pool, environment_id, Some(new.endpoint_id), false).await?;
    let now = Utc::now();
    let held: Vec<String> = sqlx::query_scalar(
        "SELECT install_key FROM pending_updates
         WHERE endpoint_id = $1 AND (NOT $2 OR security IS TRUE) ORDER BY install_key",
    )
    .bind(new.endpoint_id)
    .bind(new.selection == UpdateSelection::Security)
    .fetch_all(pool)
    .await?
    .into_iter()
    .filter(|k: &String| matching_hold(&holds, k, now).is_some())
    .collect();
    if !held.is_empty()
        && sessions
            .protocol_version(new.endpoint_id)
            .is_some_and(|v| v < HOLDS_PROTOCOL_VERSION)
    {
        return Err(RequestError::HoldsUnsupported);
    }

    let id = Uuid::now_v7();
    let Some(outbound) = sessions.sender(new.endpoint_id) else {
        insert(
            pool,
            id,
            environment_id,
            &new,
            &held,
            UpdateInstallStatus::SkippedOffline,
        )
        .await?;
        return Ok((id, UpdateInstallStatus::SkippedOffline));
    };
    // The partial unique index decides "busy", so two concurrent requests cannot both pass.
    // Stored before sending so a fast "started" or outcome always finds its row.
    match insert(
        pool,
        id,
        environment_id,
        &new,
        &held,
        UpdateInstallStatus::Requested,
    )
    .await
    {
        Ok(()) => {}
        Err(sqlx::Error::Database(db)) if db.is_unique_violation() => {
            insert(
                pool,
                id,
                environment_id,
                &new,
                &held,
                UpdateInstallStatus::RejectedBusy,
            )
            .await?;
            return Ok((id, UpdateInstallStatus::RejectedBusy));
        }
        Err(e) => return Err(e.into()),
    }

    let message = ServerMessage {
        message: Some(server_message::Message::UpdateInstall(
            UpdateInstallRequest {
                id: id.to_string(),
                selection: new.selection as i32,
                reboot: new.reboot as i32,
                held,
            },
        )),
    };
    if outbound.send(Ok(message)).await.is_err() {
        // The Session closed between lookup and send: it never reached the Agent.
        let mut tx = pool.begin().await?;
        set_status(&mut *tx, id, UpdateInstallStatus::SkippedOffline).await?;
        sqlx::query(
            "UPDATE audit_log SET detail = jsonb_set(detail, '{status}', $2)
             WHERE detail->>'update_install_id' = $1",
        )
        .bind(id.to_string())
        .bind(json!(UpdateInstallStatus::SkippedOffline.as_str_name()))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok((id, UpdateInstallStatus::SkippedOffline));
    }
    Ok((id, UpdateInstallStatus::Requested))
}

/// Stores the record and its audit entry in one transaction.
async fn insert(
    pool: &PgPool,
    id: Uuid,
    environment_id: Uuid,
    new: &NewUpdateInstall,
    held: &[String],
    status: UpdateInstallStatus,
) -> sqlx::Result<()> {
    let mut tx = pool.begin().await?;
    let hostname: String = sqlx::query_scalar(
        "INSERT INTO update_installs (id, endpoint_id, endpoint_hostname, operator_username,
                                     selection, reboot, status, held)
         SELECT $1, id, hostname, $2, $3, $4, $5, $7 FROM endpoints WHERE id = $6
         RETURNING endpoint_hostname",
    )
    .bind(id)
    .bind(&new.operator_username)
    .bind(new.selection as i16)
    .bind(new.reboot as i16)
    .bind(status as i16)
    .bind(new.endpoint_id)
    .bind(held)
    .fetch_one(&mut *tx)
    .await?;
    audit::record(
        &mut *tx,
        audit::Entry {
            actor: &new.operator_username,
            action: audit::INSTALL_UPDATES,
            environment_id: Some(environment_id),
            target_id: Some(new.endpoint_id),
            target_name: &hostname,
            detail: json!({
                "update_install_id": id.to_string(),
                "selection": new.selection.as_str_name(),
                "reboot": new.reboot.as_str_name(),
                "status": status.as_str_name(),
            }),
        },
    )
    .await?;
    tx.commit().await
}

async fn set_status(
    db: impl sqlx::PgExecutor<'_>,
    id: Uuid,
    status: UpdateInstallStatus,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE update_installs SET status = $2 WHERE id = $1")
        .bind(id)
        .bind(status as i16)
        .execute(db)
        .await?;
    Ok(())
}

/// The Agent started the install: Requested becomes Running. Only the Endpoint it was sent to
/// can start it.
pub async fn record_started(pool: &PgPool, endpoint_id: Uuid, id: &str) -> sqlx::Result<()> {
    let Ok(id) = id.parse::<Uuid>() else {
        return Ok(()); // Not one of ours.
    };
    sqlx::query(
        "UPDATE update_installs SET status = $3, started_at = now()
         WHERE id = $1 AND endpoint_id = $2 AND status = $4",
    )
    .bind(id)
    .bind(endpoint_id)
    .bind(UpdateInstallStatus::Running as i16)
    .bind(UpdateInstallStatus::Requested as i16)
    .execute(pool)
    .await?;
    Ok(())
}

/// The record status an Agent outcome ends in; None for an outcome this Server doesn't know.
pub fn final_status(outcome: &UpdateInstallOutcome) -> Option<UpdateInstallStatus> {
    use UpdateInstallOutcomeKind as Kind;
    Some(match Kind::try_from(outcome.kind).ok()? {
        Kind::RejectedBusy => UpdateInstallStatus::RejectedBusy,
        Kind::Interrupted => UpdateInstallStatus::Interrupted,
        Kind::FailedToStart => UpdateInstallStatus::Failed,
        Kind::Finished => {
            let ok = outcome.results.iter().all(|r| {
                matches!(
                    UpdateResultStatus::try_from(r.status),
                    Ok(UpdateResultStatus::Installed
                        | UpdateResultStatus::NotPending
                        | UpdateResultStatus::Held
                        | UpdateResultStatus::BlockedByHold)
                )
            });
            if ok {
                UpdateInstallStatus::Succeeded
            } else {
                UpdateInstallStatus::Failed
            }
        }
        Kind::Unspecified => return None,
    })
}

/// Stores an Update Install outcome. Only the Endpoint it was sent to can end it, and only once:
/// a resent outcome is ignored. A late outcome with results still ends one marked Interrupted.
pub async fn record_outcome(
    pool: &PgPool,
    endpoint_id: Uuid,
    outcome: &UpdateInstallOutcome,
) -> sqlx::Result<()> {
    let (Ok(id), Some(status)) = (outcome.id.parse::<Uuid>(), final_status(outcome)) else {
        return Ok(()); // Not one of ours.
    };
    let late_ok = matches!(
        status,
        UpdateInstallStatus::Succeeded | UpdateInstallStatus::Failed
    );
    let results: Vec<_> = outcome
        .results
        .iter()
        .map(|r| json!({"package": r.package, "status": r.status, "exit_code": r.exit_code}))
        .collect();
    let updates = outcome.updates.unwrap_or_default();
    let stored = sqlx::query(
        "UPDATE update_installs
         SET status = $3, results = $4, updates_regular = $5, updates_security = $6,
             started_at = COALESCE(started_at, $7), finished_at = $8,
             reboot_state = CASE WHEN $13 = $15 AND EXISTS (
                 SELECT 1 FROM update_policy_runs WHERE update_install_id = $1 AND window_end <= now()
             ) THEN $14 ELSE $13 END,
             reboot_state_at = CASE WHEN $13 = 0 THEN NULL ELSE now() END
         WHERE id = $1 AND endpoint_id = $2
           AND (status IN ($9, $10) OR (status = $11 AND $12))",
    )
    .bind(id)
    .bind(endpoint_id)
    .bind(status as i16)
    .bind(serde_json::Value::Array(results))
    .bind(
        updates
            .regular
            .map(|n| i32::try_from(n).unwrap_or(i32::MAX)),
    )
    .bind(
        updates
            .security
            .map(|n| i32::try_from(n).unwrap_or(i32::MAX)),
    )
    .bind(crate::ingest::agent_time(outcome.started_at.as_ref()))
    .bind(crate::ingest::agent_time(outcome.finished_at.as_ref()))
    .bind(UpdateInstallStatus::Requested as i16)
    .bind(UpdateInstallStatus::Running as i16)
    .bind(UpdateInstallStatus::Interrupted as i16)
    .bind(late_ok)
    .bind(match RebootDecision::try_from(outcome.reboot_decision) {
        Ok(RebootDecision::NotNeeded) => UpdateInstallRebootState::NotNeeded,
        Ok(RebootDecision::Unknown) => UpdateInstallRebootState::Unknown,
        Ok(RebootDecision::Rebooting) => UpdateInstallRebootState::Rebooting,
        _ => UpdateInstallRebootState::Unspecified,
    } as i16)
    .bind(UpdateInstallRebootState::RebootDeferred as i16)
    .bind(UpdateInstallRebootState::Rebooting as i16)
    .execute(pool)
    .await?;
    // Only a stored outcome counts: a resend must not reset the time.
    if stored.rows_affected() > 0 {
        // An old Agent's missing signal (0) is unknown.
        let signal = match RebootRequired::try_from(outcome.reboot_required) {
            Ok(r @ (RebootRequired::Yes | RebootRequired::No)) => r,
            _ => RebootRequired::Unknown,
        };
        sqlx::query(
            "UPDATE endpoints SET reboot_required = $1, reboot_required_since = now()
             WHERE id = $2",
        )
        .bind(signal as i16)
        .bind(endpoint_id)
        .execute(pool)
        .await?;
        // The Endpoint was busy: the policy run gets its attempt back and retries later.
        if status == UpdateInstallStatus::RejectedBusy {
            crate::update_policy_runs::retry_busy(pool, id).await?;
        }
    }
    Ok(())
}

/// The Agent could not run `shutdown`. Only an Update Install of this Endpoint that is
/// rebooting changes, so duplicates and late messages do nothing.
pub async fn record_reboot_failed(
    pool: &PgPool,
    endpoint_id: Uuid,
    id: &str,
    error: &str,
) -> sqlx::Result<()> {
    let Ok(id) = id.parse::<Uuid>() else {
        return Ok(()); // Not one of ours.
    };
    sqlx::query(
        "UPDATE update_installs
         SET reboot_state = $3, reboot_state_at = now(), reboot_error = $4
         WHERE id = $1 AND endpoint_id = $2 AND reboot_state = $5",
    )
    .bind(id)
    .bind(endpoint_id)
    .bind(UpdateInstallRebootState::RebootFailed as i16)
    .bind(error)
    .bind(UpdateInstallRebootState::Rebooting as i16)
    .execute(pool)
    .await?;
    Ok(())
}

/// The acknowledgement of a stored outcome. Whether the Agent must not reboot comes from the
/// stored state, so a resent outcome gets the same answer.
pub async fn ack(pool: &PgPool, id: String) -> sqlx::Result<ServerMessage> {
    let reboot_deferred = match id.parse::<Uuid>() {
        Ok(uuid) => {
            sqlx::query_scalar::<_, i16>("SELECT reboot_state FROM update_installs WHERE id = $1")
                .bind(uuid)
                .fetch_optional(pool)
                .await?
                .is_some_and(|s| s == UpdateInstallRebootState::RebootDeferred as i16)
        }
        Err(_) => false,
    };
    Ok(ServerMessage {
        message: Some(server_message::Message::UpdateInstallAck(
            UpdateInstallAck {
                id,
                reboot_deferred,
            },
        )),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc::Receiver;
    use tonic::Status;
    use valancermm_proto::common::v1::OsInfo;

    /// A Linux Endpoint in an Environment, with pending Updates `openssl` and `curl`.
    async fn endpoint(pool: &PgPool) -> (Uuid, Uuid) {
        let (env, ep) = (Uuid::now_v7(), Uuid::now_v7());
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, 'lab')")
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO endpoints (id, environment_id, hostname) VALUES ($1, $2, 'a')")
            .bind(ep)
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        let inventory = Inventory {
            os: Some(OsInfo {
                family: "linux".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        sqlx::query("INSERT INTO inventories (endpoint_id, collected_at, received_at, inventory) VALUES ($1, now(), now(), $2)")
            .bind(ep)
            .bind(inventory.encode_to_vec())
            .execute(pool)
            .await
            .unwrap();
        for key in ["openssl", "curl", "vim"] {
            sqlx::query("INSERT INTO pending_updates (endpoint_id, install_key, title, new_version) VALUES ($1, $2, $2, '2')")
                .bind(ep)
                .bind(key)
                .execute(pool)
                .await
                .unwrap();
        }
        (env, ep)
    }

    /// `endpoint_id` None: an Environment Hold.
    async fn hold(pool: &PgPool, env: Uuid, ep: Option<Uuid>, pattern: &str, state: &str) -> Uuid {
        let id = Uuid::now_v7();
        let (expires, ended) = match state {
            "expired" => ("now() - interval '1 hour'", "NULL"),
            "ended" => ("NULL", "now()"),
            _ => ("NULL", "NULL"),
        };
        sqlx::query(&format!(
            "INSERT INTO holds (id, environment_id, endpoint_id, os, match_pattern, note, created_by, expires_at, ended_at)
             VALUES ($1, $2, $3, 1, $4, '', 'alice', {expires}, {ended})"
        ))
        .bind(id)
        .bind(env)
        .bind(ep)
        .bind(pattern)
        .execute(pool)
        .await
        .unwrap();
        id
    }

    fn online(
        sessions: &Sessions,
        ep: Uuid,
        version: u32,
    ) -> (
        Receiver<Result<ServerMessage, Status>>,
        crate::sessions::Registration,
    ) {
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let reg = sessions.register(ep, tx, version);
        (rx, reg)
    }

    fn new(ep: Uuid, selection: UpdateSelection) -> NewUpdateInstall {
        NewUpdateInstall {
            endpoint_id: ep,
            operator_username: "alice".into(),
            selection,
            reboot: RebootPolicy::Never,
        }
    }

    async fn stored_held(pool: &PgPool, id: Uuid) -> Vec<String> {
        sqlx::query_scalar("SELECT held FROM update_installs WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    fn sent_held(msg: ServerMessage) -> Vec<String> {
        let Some(server_message::Message::UpdateInstall(req)) = msg.message else {
            panic!("expected UpdateInstallRequest, got {msg:?}");
        };
        req.held
    }

    #[sqlx::test]
    async fn active_holds_name_the_held_pending_updates(pool: PgPool) {
        let (env, ep) = endpoint(&pool).await;
        hold(&pool, env, None, "open*", "active").await;
        hold(&pool, env, Some(ep), "curl", "active").await;
        let sessions = Sessions::default();
        let (mut rx, _reg) = online(&sessions, ep, 2);
        let (id, status) = request(&pool, &sessions, new(ep, UpdateSelection::All))
            .await
            .unwrap();
        assert_eq!(status, UpdateInstallStatus::Requested);
        let held = vec!["curl".to_string(), "openssl".to_string()];
        assert_eq!(sent_held(rx.recv().await.unwrap().unwrap()), held);
        assert_eq!(stored_held(&pool, id).await, held);
    }

    #[sqlx::test]
    async fn expired_and_removed_holds_hold_nothing(pool: PgPool) {
        let (env, ep) = endpoint(&pool).await;
        hold(&pool, env, None, "open*", "expired").await;
        hold(&pool, env, Some(ep), "curl", "ended").await;
        let sessions = Sessions::default();
        let (mut rx, _reg) = online(&sessions, ep, 2);
        let (id, _) = request(&pool, &sessions, new(ep, UpdateSelection::All))
            .await
            .unwrap();
        assert!(sent_held(rx.recv().await.unwrap().unwrap()).is_empty());
        assert!(stored_held(&pool, id).await.is_empty());
    }

    #[sqlx::test]
    async fn an_agent_without_hold_support_is_refused_only_when_a_hold_matches(pool: PgPool) {
        let (env, ep) = endpoint(&pool).await;
        hold(&pool, env, Some(ep), "curl", "active").await;
        let sessions = Sessions::default();
        let (mut rx, _reg) = online(&sessions, ep, 1);
        let err = request(&pool, &sessions, new(ep, UpdateSelection::All))
            .await
            .unwrap_err();
        assert!(matches!(err, RequestError::HoldsUnsupported));
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM update_installs")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows, 0);
        assert!(rx.try_recv().is_err());

        // The same Endpoint without a matching Hold starts normally.
        sqlx::query("UPDATE holds SET match_pattern = 'nothing'")
            .execute(&pool)
            .await
            .unwrap();
        let (_, status) = request(&pool, &sessions, new(ep, UpdateSelection::All))
            .await
            .unwrap();
        assert_eq!(status, UpdateInstallStatus::Requested);
        assert!(sent_held(rx.recv().await.unwrap().unwrap()).is_empty());
    }

    #[sqlx::test]
    async fn an_offline_endpoint_keeps_the_held_keys_on_its_record(pool: PgPool) {
        let (env, ep) = endpoint(&pool).await;
        hold(&pool, env, None, "vim", "active").await;
        let (id, status) = request(&pool, &Sessions::default(), new(ep, UpdateSelection::All))
            .await
            .unwrap();
        assert_eq!(status, UpdateInstallStatus::SkippedOffline);
        assert_eq!(stored_held(&pool, id).await, ["vim"]);
    }

    /// Stores a rebooting outcome for a Running install, linked from a run (if `window_end`
    /// is given) that ends at `window_end`; returns the install and the outcome sent.
    async fn rebooting_outcome(
        pool: &PgPool,
        ep: Uuid,
        window_end: Option<&str>,
    ) -> (Uuid, UpdateInstallOutcome) {
        let id = Uuid::now_v7();
        sqlx::query("INSERT INTO update_installs (id, endpoint_id, endpoint_hostname, operator_username, selection, reboot, status) VALUES ($1, $2, 'a', 'policy', 1, 1, $3)")
            .bind(id)
            .bind(ep)
            .bind(UpdateInstallStatus::Running as i16)
            .execute(pool)
            .await
            .unwrap();
        if let Some(end) = window_end {
            sqlx::query("INSERT INTO update_policy_runs (endpoint_id, window_start, window_end, state, selection, reboot, update_install_id) VALUES ($1, $2::timestamptz - interval '3 hours', $2::timestamptz, 2, 1, 1, $3)")
                .bind(ep)
                .bind(end)
                .bind(id)
                .execute(pool)
                .await
                .unwrap();
        }
        let outcome = UpdateInstallOutcome {
            id: id.to_string(),
            kind: UpdateInstallOutcomeKind::Finished as i32,
            reboot_decision: RebootDecision::Rebooting as i32,
            reboot_required: RebootRequired::Yes as i32,
            ..Default::default()
        };
        record_outcome(pool, ep, &outcome).await.unwrap();
        (id, outcome)
    }

    async fn reboot_state(pool: &PgPool, id: Uuid) -> i16 {
        sqlx::query_scalar("SELECT reboot_state FROM update_installs WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn deferred(pool: &PgPool, id: Uuid) -> bool {
        let message = ack(pool, id.to_string()).await.unwrap().message;
        let Some(server_message::Message::UpdateInstallAck(a)) = message else {
            panic!("expected UpdateInstallAck");
        };
        a.reboot_deferred
    }

    #[sqlx::test]
    async fn a_late_scheduled_outcome_defers_the_reboot(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        let (id, outcome) = rebooting_outcome(&pool, ep, Some("2000-01-01T00:00:00Z")).await;
        let deferred_state = UpdateInstallRebootState::RebootDeferred as i16;
        assert_eq!(reboot_state(&pool, id).await, deferred_state);
        let required: i16 =
            sqlx::query_scalar("SELECT reboot_required FROM endpoints WHERE id = $1")
                .bind(ep)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(required, RebootRequired::Yes as i16);
        assert!(deferred(&pool, id).await);
        // A resend changes nothing.
        record_outcome(&pool, ep, &outcome).await.unwrap();
        assert_eq!(reboot_state(&pool, id).await, deferred_state);
        assert!(deferred(&pool, id).await);
    }

    #[sqlx::test]
    async fn in_window_and_on_demand_outcomes_still_reboot(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        let rebooting = UpdateInstallRebootState::Rebooting as i16;
        let (id, _) = rebooting_outcome(&pool, ep, Some("2999-01-01T00:00:00Z")).await;
        assert_eq!(reboot_state(&pool, id).await, rebooting);
        assert!(!deferred(&pool, id).await);
        let (id, _) = rebooting_outcome(&pool, ep, None).await;
        assert_eq!(reboot_state(&pool, id).await, rebooting);
        assert!(!deferred(&pool, id).await);
    }

    #[sqlx::test]
    async fn audit_entry_follows_the_install_and_names_the_requester(pool: PgPool) {
        let (env, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        let rows = || async {
            sqlx::query_as::<_, (String, Option<Uuid>, serde_json::Value)>(
                "SELECT actor, environment_id, detail FROM audit_log ORDER BY id",
            )
            .fetch_all(&pool)
            .await
            .unwrap()
        };

        // Offline: skipped, still one entry.
        request(&pool, &sessions, new(ep, UpdateSelection::All))
            .await
            .unwrap();
        let (_rx, _reg) = online(&sessions, ep, 2);
        // Requested, then busy-rejected: one entry each, and the failed insert leaves none.
        let mut policy = new(ep, UpdateSelection::Security);
        policy.operator_username = "policy".into();
        request(&pool, &sessions, policy).await.unwrap();
        request(&pool, &sessions, new(ep, UpdateSelection::All))
            .await
            .unwrap();
        let rows = rows().await;
        let seen: Vec<_> = rows
            .iter()
            .map(|r| (r.0.as_str(), r.2["status"].as_str().unwrap()))
            .collect();
        assert_eq!(
            seen,
            [
                ("alice", "UPDATE_INSTALL_STATUS_SKIPPED_OFFLINE"),
                ("policy", "UPDATE_INSTALL_STATUS_REQUESTED"),
                ("alice", "UPDATE_INSTALL_STATUS_REJECTED_BUSY")
            ]
        );
        assert!(rows.iter().all(|r| r.1 == Some(env)));
        assert_eq!(rows[1].2["selection"], "UPDATE_SELECTION_SECURITY");

        // Unsupported Endpoints write none.
        let before = rows.len();
        assert!(
            request(&pool, &sessions, new(Uuid::now_v7(), UpdateSelection::All))
                .await
                .is_err()
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_log")
                .fetch_one(&pool)
                .await
                .unwrap(),
            before as i64
        );
    }
}
