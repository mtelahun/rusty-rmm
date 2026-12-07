//! Audit log: one entry per successful Operator action, written in the action's transaction.

use serde_json::Value;
use sqlx::PgExecutor;
use uuid::Uuid;

pub const RUN_COMMAND: &str = "run_command";
pub const REVOKE_ENDPOINT: &str = "revoke_endpoint";
pub const DELETE_ENVIRONMENT: &str = "delete_environment";
pub const DELETE_ENDPOINT: &str = "delete_endpoint";
pub const INSTALL_UPDATES: &str = "install_updates";
pub const UPDATE_AGENT: &str = "update_agent";
pub const CREATE_HOLD: &str = "create_hold";
pub const REMOVE_HOLD: &str = "remove_hold";
pub const CREATE_PAIRING_TOKEN: &str = "create_pairing_token";
pub const REVOKE_PAIRING_TOKEN: &str = "revoke_pairing_token";
pub const ADD_WEBHOOK: &str = "add_webhook";
pub const REMOVE_WEBHOOK: &str = "remove_webhook";
pub const ADD_OPERATOR: &str = "add_operator";
pub const SET_ADMIN: &str = "set_admin";
pub const ADD_ENVIRONMENT_MEMBER: &str = "add_environment_member";
pub const REMOVE_ENVIRONMENT_MEMBER: &str = "remove_environment_member";
pub const CREATE_ENVIRONMENT: &str = "create_environment";
pub const UPDATE_ENVIRONMENT: &str = "update_environment";
pub const SET_ENVIRONMENT_ALERT_SETTINGS: &str = "set_environment_alert_settings";
pub const SET_ENDPOINT_ALERT_SETTINGS: &str = "set_endpoint_alert_settings";
pub const SET_UPDATE_POLICY: &str = "set_update_policy";
pub const RESOLVE_ALERT: &str = "resolve_alert";
pub const SNOOZE_ALERT: &str = "snooze_alert";
pub const CHANGE_PASSWORD: &str = "change_password";
pub const RESET_PASSWORD: &str = "reset_password";
pub const LOGIN: &str = "login";
pub const CREATE_SCRIPT: &str = "create_script";
pub const UPDATE_SCRIPT: &str = "update_script";
pub const DELETE_SCRIPT: &str = "delete_script";
// Operator disable/enable and Endpoint tags/watched services. Every mutating RPC that changes
// state is audited: a new one must be added to this list and write an entry in its transaction.
// Audited RPCs: disable_operator, enable_operator, add_endpoint_tag, remove_endpoint_tag,
// set_endpoint_watched_services (plus those named by the constants above).
pub const DISABLE_OPERATOR: &str = "disable_operator";
pub const ENABLE_OPERATOR: &str = "enable_operator";
pub const ADD_ENDPOINT_TAG: &str = "add_endpoint_tag";
pub const REMOVE_ENDPOINT_TAG: &str = "remove_endpoint_tag";
pub const SET_ENDPOINT_WATCHED_SERVICES: &str = "set_endpoint_watched_services";

/// The most script characters an entry keeps.
const SCRIPT_LIMIT: usize = 1024;

pub struct Entry<'a> {
    pub actor: &'a str,
    pub action: &'static str,
    pub environment_id: Option<Uuid>,
    pub target_id: Option<Uuid>,
    pub target_name: &'a str,
    pub detail: Value,
}

pub async fn record<'e>(db: impl PgExecutor<'e>, e: Entry<'_>) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO audit_log (id, actor, action, environment_id, target_id, target_name, detail)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(Uuid::now_v7())
    .bind(e.actor)
    .bind(e.action)
    .bind(e.environment_id)
    .bind(e.target_id)
    .bind(e.target_name)
    .bind(e.detail)
    .execute(db)
    .await?;
    Ok(())
}

/// The first 1,024 characters of a script, cut on a character boundary.
pub fn truncate_script(script: &str) -> &str {
    match script.char_indices().nth(SCRIPT_LIMIT) {
        Some((end, _)) => &script[..end],
        None => script,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_script_is_cut_to_1024_characters_on_a_boundary() {
        let script = "é".repeat(2000);
        assert_eq!(truncate_script(&script).chars().count(), 1024);
        assert_eq!(truncate_script("short"), "short");
    }
}
