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
pub const CREATE_SCRIPT: &str = "create_script";
pub const UPDATE_SCRIPT: &str = "update_script";
pub const DELETE_SCRIPT: &str = "delete_script";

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
