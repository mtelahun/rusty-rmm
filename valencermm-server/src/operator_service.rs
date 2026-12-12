//! The Operator port's gRPC service (used by the CLI directly and the web UI via grpc-web).

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use prost::Message;
use serde_json::json;
use sqlx::PgPool;
use tonic::metadata::MetadataValue;
use tonic::{Request, Response, Status};
use uuid::Uuid;
use valencermm_proto::common::v1::{
    CommandResult, DiskSample, InterfaceSample, Interpreter, Inventory, RebootPolicy, Sample,
    ServiceState, SoftwareItem, UpdateResult, UpdateSelection, UpdateStatus,
};
use valencermm_proto::operator::v1::operator_service_server::OperatorService;
use valencermm_proto::operator::v1::*;

use crate::agent_updates;
use crate::audit;
use crate::auth::{self, authenticate, internal, Operator};
use crate::commands::{self, DispatchError, NewCommand};
use crate::compliance;
use crate::holds::{self, matching_hold};
use crate::operators::{
    self, AddOperatorError, ChangePasswordError, HashPasswordError, ResetPasswordError,
    SetAdminError, SetEmailError,
};
use crate::pairing;
use crate::sessions::{LiveError, Sessions};
use crate::update_installs::{self, NewUpdateInstall, RequestError};
use crate::update_policy_runs;
use crate::update_window;
use crate::webhooks::{self, Format};

pub const DEFAULT_PAIRING_TOKEN_TTL: chrono::Duration = chrono::Duration::days(7);
const DEFAULT_PAGE_SIZE: u32 = 100;
const MAX_PAGE_SIZE: u32 = 1000;
/// Limits from Grilling: Command execution limits.
const MAX_SCRIPT_BYTES: usize = 64 * 1024;
const DEFAULT_COMMAND_TIMEOUT_SECS: u32 = 300;
const MAX_COMMAND_TIMEOUT_SECS: u32 = 3600;
const PROCESS_LIST_WAIT: Duration = Duration::from_secs(10);
/// Just over the Agent's refresh and check, which may each use its 300 s timeout.
const CHECK_UPDATES_WAIT: Duration = Duration::from_secs(6 * 60);
/// ListSamples ranges up to this long return raw Samples; longer ones return rollups.
const RAW_SAMPLES_MAX_RANGE: chrono::Duration = chrono::Duration::hours(24);

pub struct OperatorApi {
    pub pool: PgPool,
    pub sessions: Arc<Sessions>,
    /// What Agents dial, for the Pairing one-liner (`host:port`).
    pub agent_address: String,
    pub ca_fingerprint: String,
    /// Whether the Server has SMTP settings, so recipients may be emailed.
    pub email_enabled: bool,
    /// Whether webhooks may post to private addresses (the SSRF guard's address check is off).
    pub webhook_allow_private: bool,
    /// The Server's --public-url, for links in webhook posts; webhooks need it.
    pub public_url: Option<String>,
    /// The TLS settings for the webhook `test` post.
    pub webhook_tls: Arc<rustls::ClientConfig>,
    /// The Agent releases folder, for Agent updates.
    pub releases: agent_updates::Releases,
    pub login_limiter: crate::login_limit::LoginLimiter,
}

#[tonic::async_trait]
impl OperatorService for OperatorApi {
    async fn login(&self, req: Request<LoginRequest>) -> Result<Response<LoginResponse>, Status> {
        let web = auth::is_grpc_web(&req);
        // The peer address only: no proxy headers, a client could forge those.
        let ip = req.remote_addr().map(|a| a.ip());
        let LoginRequest { username, password } = req.into_inner();
        let (token, expires_at) =
            auth::login(&self.pool, &self.login_limiter, ip, &username, &password).await?;
        let mut resp = Response::new(LoginResponse {
            session_token: token.clone(),
            expires_at: Some(ts(expires_at)),
        });
        if web {
            let cookie = auth::set_cookie(&token, auth::SESSION_TTL.num_seconds());
            resp.metadata_mut().insert("set-cookie", header(&cookie)?);
        }
        Ok(resp)
    }

    async fn logout(
        &self,
        req: Request<LogoutRequest>,
    ) -> Result<Response<LogoutResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        auth::logout(&self.pool, &operator).await?;
        let mut resp = Response::new(LogoutResponse {});
        if auth::is_grpc_web(&req) {
            resp.metadata_mut()
                .insert("set-cookie", header(&auth::set_cookie("", 0))?);
        }
        Ok(resp)
    }

    async fn add_operator(
        &self,
        req: Request<AddOperatorRequest>,
    ) -> Result<Response<AddOperatorResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        require_admin(&operator)?;
        let AddOperatorRequest {
            username,
            password,
            email,
        } = req.into_inner();
        let id = operators::add_operator_as(
            &self.pool,
            Some(&operator.username),
            &username,
            &password,
            &email,
        )
        .await
        .map_err(|e| match e {
            AddOperatorError::UsernameTaken(_) | AddOperatorError::EmailTaken(_) => {
                Status::already_exists(e.to_string())
            }
            AddOperatorError::InvalidUsername
            | AddOperatorError::PasswordTooShort
            | AddOperatorError::EmptyEmail
            | AddOperatorError::InvalidEmail => Status::invalid_argument(e.to_string()),
            e => internal(e),
        })?;
        Ok(Response::new(AddOperatorResponse {
            operator_id: id.to_string(),
        }))
    }

    async fn create_environment(
        &self,
        req: Request<CreateEnvironmentRequest>,
    ) -> Result<Response<Environment>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        require_admin(&operator)?;
        let req = req.into_inner();
        let name = req.name.trim().to_owned();
        let owner = normalise_owner(&req.owner)?;
        if name.is_empty() {
            return Err(Status::invalid_argument(
                "Environment name must not be empty",
            ));
        }
        let id = Uuid::now_v7();
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let (created_at, offline_threshold_minutes, cpu, memory, disk): (
            DateTime<Utc>,
            i32,
            i32,
            i32,
            i32,
        ) = sqlx::query_as(
            "INSERT INTO environments (id, name, owner) VALUES ($1, $2, $3)
             RETURNING created_at, offline_threshold_minutes, cpu_threshold_percent,
                       memory_threshold_percent, disk_threshold_percent",
        )
        .bind(id)
        .bind(&name)
        .bind(&owner)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(db) if db.is_unique_violation() => {
                Status::already_exists(format!("an Environment named {name:?} already exists"))
            }
            e => internal(e),
        })?;
        audit::record(
            &mut *tx,
            audit::Entry {
                actor: &operator.username,
                action: audit::CREATE_ENVIRONMENT,
                environment_id: Some(id),
                target_id: Some(id),
                target_name: &name,
                detail: json!({ "name": name, "owner": owner }),
            },
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(Response::new(Environment {
            id: id.to_string(),
            name,
            created_at: Some(ts(created_at)),
            owner: owner.unwrap_or_default(),
            offline_threshold_minutes: offline_threshold_minutes as u32,
            alert_recipients: Vec::new(),
            cpu_threshold_percent: cpu as u32,
            memory_threshold_percent: memory as u32,
            disk_threshold_percent: disk as u32,
            watched_services: Vec::new(),
        }))
    }

    async fn delete_environment(
        &self,
        req: Request<DeleteEnvironmentRequest>,
    ) -> Result<Response<DeleteEnvironmentResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        require_admin(&operator)?;
        let req = req.into_inner();
        let id = parse_id(&req.id, "id")?;
        let mut tx = self.pool.begin().await.map_err(internal)?;
        // The row lock keeps a pairing from adding an Endpoint between the count and the delete.
        let name: String =
            sqlx::query_scalar("SELECT name FROM environments WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(internal)?
                .ok_or_else(|| Status::not_found("no such Environment"))?;
        if req.confirm_name != name {
            return Err(Status::invalid_argument(
                "confirm_name does not match the Environment's name",
            ));
        }
        let endpoints: i64 =
            sqlx::query_scalar("SELECT count(*) FROM endpoints WHERE environment_id = $1")
                .bind(id)
                .fetch_one(&mut *tx)
                .await
                .map_err(internal)?;
        if endpoints > 0 {
            return Err(Status::failed_precondition(format!(
                "the Environment still has {endpoints} Endpoint(s); remove them first"
            )));
        }
        sqlx::query("DELETE FROM environments WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        audit::record(
            &mut *tx,
            audit::Entry {
                actor: &operator.username,
                action: audit::DELETE_ENVIRONMENT,
                environment_id: Some(id),
                target_id: Some(id),
                target_name: &name,
                detail: json!({}),
            },
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(Response::new(DeleteEnvironmentResponse {}))
    }

    async fn update_environment(
        &self,
        req: Request<UpdateEnvironmentRequest>,
    ) -> Result<Response<Environment>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let id = parse_id(&req.id, "id")?;
        let owner = normalise_owner(&req.owner)?;
        self.require_environment(&operator, id).await?;
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let (name, old_owner): (String, Option<String>) =
            sqlx::query_as("SELECT name, owner FROM environments WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(internal)?
                .ok_or_else(|| Status::not_found("no such Environment"))?;
        sqlx::query("UPDATE environments SET owner = $2 WHERE id = $1")
            .bind(id)
            .bind(&owner)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        audit::record(
            &mut *tx,
            audit::Entry {
                actor: &operator.username,
                action: audit::UPDATE_ENVIRONMENT,
                environment_id: Some(id),
                target_id: Some(id),
                target_name: &name,
                detail: json!({ "old_owner": old_owner, "new_owner": owner }),
            },
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        let row: EnvironmentRow = sqlx::query_as(&format!("{ENVIRONMENT_SELECT} WHERE e.id = $1"))
            .bind(id)
            .fetch_one(&self.pool)
            .await
            .map_err(internal)?;
        Ok(Response::new(environment(row)))
    }

    async fn get_update_policy(
        &self,
        req: Request<GetUpdatePolicyRequest>,
    ) -> Result<Response<UpdatePolicy>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let id = parse_id(&req.into_inner().environment_id, "environment_id")?;
        self.require_environment(&operator, id).await?;
        // Admins pass require_environment for any id, so check existence here.
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM environments WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?
            .ok_or_else(|| Status::not_found("no such Environment"))?;
        Ok(Response::new(
            load_update_policy(&self.pool, id).await.map_err(internal)?,
        ))
    }

    async fn get_update_policy_status(
        &self,
        req: Request<GetUpdatePolicyRequest>,
    ) -> Result<Response<UpdatePolicyStatus>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let id = parse_id(&req.into_inner().environment_id, "environment_id")?;
        self.require_environment(&operator, id).await?;
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM environments WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?
            .ok_or_else(|| Status::not_found("no such Environment"))?;
        let policy = load_update_policy(&self.pool, id).await.map_err(internal)?;
        Ok(Response::new(
            update_policy_runs::status(&self.pool, id, &policy, Utc::now())
                .await
                .map_err(internal)?,
        ))
    }

    async fn set_update_policy(
        &self,
        req: Request<SetUpdatePolicyRequest>,
    ) -> Result<Response<UpdatePolicy>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let id = parse_id(&req.environment_id, "environment_id")?;
        self.require_environment(&operator, id).await?;
        let policy = req
            .policy
            .ok_or_else(|| Status::invalid_argument("policy is required"))?;
        let start = validate_update_policy(&policy)?;
        let mut tx = self.pool.begin().await.map_err(internal)?;
        // The row lock serialises concurrent writers so the audit's old policy is right.
        sqlx::query("SELECT id FROM environments WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(internal)?
            .ok_or_else(|| Status::not_found("no such Environment"))?;
        let old = load_update_policy(&mut *tx, id).await.map_err(internal)?;
        sqlx::query(
            "INSERT INTO update_policies
                 (environment_id, enabled, days, start_time, length_hours, selection, reboot, timezone,
                  behind_days, behind_windows, stale_days)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             ON CONFLICT (environment_id) DO UPDATE SET
                 enabled = $2, days = $3, start_time = $4, length_hours = $5,
                 selection = $6, reboot = $7, timezone = $8,
                 behind_days = $9, behind_windows = $10, stale_days = $11",
        )
        .bind(id)
        .bind(policy.enabled)
        .bind(policy.days.iter().map(|d| *d as i16).collect::<Vec<_>>())
        .bind(start)
        .bind(policy.length_hours as i16)
        .bind(policy.selection as i16)
        .bind(policy.reboot as i16)
        .bind(&policy.timezone)
        .bind(policy.behind_days as i32)
        .bind(policy.behind_windows as i32)
        .bind(policy.stale_days as i32)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        let name: String = sqlx::query_scalar("SELECT name FROM environments WHERE id = $1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .map_err(internal)?;
        audit::record(
            &mut *tx,
            audit::Entry {
                actor: &operator.username,
                action: audit::SET_UPDATE_POLICY,
                environment_id: Some(id),
                target_id: Some(id),
                target_name: &name,
                detail: json!({ "old": update_policy_json(&old), "new": update_policy_json(&policy) }),
            },
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(Response::new(policy))
    }

    async fn set_environment_alert_settings(
        &self,
        req: Request<SetEnvironmentAlertSettingsRequest>,
    ) -> Result<Response<Environment>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        require_admin(&operator)?;
        let req = req.into_inner();
        let id = parse_id(&req.environment_id, "environment_id")?;
        let minutes = threshold(req.offline_threshold_minutes)?;
        let cpu = req.cpu_threshold_percent.map(percent).transpose()?;
        let memory = req.memory_threshold_percent.map(percent).transpose()?;
        let disk = req.disk_threshold_percent.map(percent).transpose()?;
        let services = req
            .watched_services
            .map(|w| valencermm_proto::clean_service_names(w.names))
            .transpose()
            .map_err(Status::invalid_argument)?;
        for r in &req.alert_recipients {
            if !r.dashboard && !r.email {
                return Err(Status::invalid_argument(format!(
                    "{:?} needs the dashboard, email or both",
                    r.username
                )));
            }
            if r.email && !self.email_enabled {
                return Err(Status::failed_precondition(
                    "the Server has no email settings (SMTP)",
                ));
            }
        }
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let name: String = sqlx::query_scalar(
            "UPDATE environments SET offline_threshold_minutes = $2,
                    cpu_threshold_percent = coalesce($3, cpu_threshold_percent),
                    memory_threshold_percent = coalesce($4, memory_threshold_percent),
                    disk_threshold_percent = coalesce($5, disk_threshold_percent),
                    watched_services = coalesce($6, watched_services)
                 WHERE id = $1 RETURNING name",
        )
        .bind(id)
        .bind(minutes)
        .bind(cpu)
        .bind(memory)
        .bind(disk)
        .bind(&services)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?
        .ok_or_else(|| Status::not_found("no such Environment"))?;
        sqlx::query("DELETE FROM environment_alert_recipients WHERE environment_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        for AlertRecipient {
            username,
            dashboard,
            email,
        } in &req.alert_recipients
        {
            let (operator_id, has_access): (Uuid, bool) = sqlx::query_as(
                "SELECT o.id, o.is_admin OR EXISTS (SELECT 1 FROM environment_members m
                                                    WHERE m.environment_id = $2 AND m.operator_id = o.id)
                 FROM operators o WHERE o.username = $1",
            )
            .bind(username)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(internal)?
            .ok_or_else(|| Status::not_found(format!("no Operator named {username:?}")))?;
            if !has_access {
                return Err(Status::invalid_argument(format!(
                    "{username:?} has no access to that Environment"
                )));
            }
            sqlx::query(
                "INSERT INTO environment_alert_recipients (environment_id, operator_id, dashboard, email)
                 VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
            )
            .bind(id)
            .bind(operator_id)
            .bind(dashboard)
            .bind(email)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        }
        let recipients: Vec<_> = req
            .alert_recipients
            .iter()
            .map(|r| json!({ "username": r.username, "dashboard": r.dashboard, "email": r.email }))
            .collect();
        audit::record(
            &mut *tx,
            audit::Entry {
                actor: &operator.username,
                action: audit::SET_ENVIRONMENT_ALERT_SETTINGS,
                environment_id: Some(id),
                target_id: Some(id),
                target_name: &name,
                detail: json!({
                    "offline_threshold_minutes": minutes,
                    "cpu_threshold_percent": cpu,
                    "memory_threshold_percent": memory,
                    "disk_threshold_percent": disk,
                    "watched_services": services,
                    "alert_recipients": recipients,
                }),
            },
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        let row: EnvironmentRow = sqlx::query_as(&format!("{ENVIRONMENT_SELECT} WHERE e.id = $1"))
            .bind(id)
            .fetch_one(&self.pool)
            .await
            .map_err(internal)?;
        Ok(Response::new(environment(row)))
    }

    async fn list_environments(
        &self,
        req: Request<ListEnvironmentsRequest>,
    ) -> Result<Response<ListEnvironmentsResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let page = Page::new(req.page_size, &req.page_token)?;
        let rows: Vec<EnvironmentRow> = sqlx::query_as(&format!(
            "{ENVIRONMENT_SELECT}
             WHERE ($1::uuid IS NULL OR e.id > $1)
               AND ($3 OR e.id IN (SELECT environment_id FROM environment_members WHERE operator_id = $4))
             ORDER BY e.id LIMIT $2"
        ))
        .bind(page.after)
        .bind(page.fetch())
        .bind(operator.is_admin)
        .bind(operator.id)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        let (rows, next_page_token) = page.split(rows, |r| r.0);
        Ok(Response::new(ListEnvironmentsResponse {
            environments: rows.into_iter().map(environment).collect(),
            next_page_token,
        }))
    }

    async fn create_pairing_token(
        &self,
        req: Request<CreatePairingTokenRequest>,
    ) -> Result<Response<CreatePairingTokenResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let environment_id = parse_id(&req.environment_id, "environment_id")?;
        self.require_environment(&operator, environment_id).await?;
        let ttl = match req.ttl {
            None => DEFAULT_PAIRING_TOKEN_TTL,
            Some(d) => chrono::Duration::new(d.seconds, d.nanos.max(0) as u32)
                .filter(|d| *d > chrono::Duration::zero())
                .ok_or_else(|| Status::invalid_argument("ttl must be positive"))?,
        };
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM environments WHERE id = $1)")
                .bind(environment_id)
                .fetch_one(&self.pool)
                .await
                .map_err(internal)?;
        if !exists {
            return Err(Status::not_found("no such Environment"));
        }
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let (id, secret) = pairing::create_token(&mut *tx, environment_id, ttl)
            .await
            .map_err(internal)?;
        let expires_at: DateTime<Utc> =
            sqlx::query_scalar("SELECT expires_at FROM pairing_tokens WHERE id = $1")
                .bind(id)
                .fetch_one(&mut *tx)
                .await
                .map_err(internal)?;
        audit::record(
            &mut *tx,
            audit::Entry {
                actor: &operator.username,
                action: audit::CREATE_PAIRING_TOKEN,
                environment_id: Some(environment_id),
                target_id: Some(id),
                target_name: "",
                detail: json!({ "expires_at": expires_at.to_rfc3339() }),
            },
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        let token = self.pairing_token(id).await?;
        Ok(Response::new(CreatePairingTokenResponse {
            pairing_token: Some(token),
            secret,
            agent_address: self.agent_address.clone(),
            ca_fingerprint_sha256: self.ca_fingerprint.clone(),
        }))
    }

    async fn list_pairing_tokens(
        &self,
        req: Request<ListPairingTokensRequest>,
    ) -> Result<Response<ListPairingTokensResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let environment_id = parse_id(&req.environment_id, "environment_id")?;
        self.require_environment(&operator, environment_id).await?;
        let page = Page::new(req.page_size, &req.page_token)?;
        let rows: Vec<TokenRow> = sqlx::query_as(
            "SELECT id, environment_id, created_at, expires_at, revoked_at IS NOT NULL
             FROM pairing_tokens
             WHERE environment_id = $1 AND ($2::uuid IS NULL OR id > $2) ORDER BY id LIMIT $3",
        )
        .bind(environment_id)
        .bind(page.after)
        .bind(page.fetch())
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        let (rows, next_page_token) = page.split(rows, |r| r.0);
        Ok(Response::new(ListPairingTokensResponse {
            pairing_tokens: rows.into_iter().map(token_from_row).collect(),
            next_page_token,
        }))
    }

    async fn revoke_pairing_token(
        &self,
        req: Request<RevokePairingTokenRequest>,
    ) -> Result<Response<RevokePairingTokenResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let id = parse_id(&req.into_inner().id, "id")?;
        if !operator.is_admin {
            let environment_id: Option<Uuid> =
                sqlx::query_scalar("SELECT environment_id FROM pairing_tokens WHERE id = $1")
                    .bind(id)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(internal)?;
            let environment_id =
                environment_id.ok_or_else(|| Status::not_found("no such Pairing Token"))?;
            self.require_environment(&operator, environment_id).await?;
        }
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let environment_id: Uuid = sqlx::query_scalar(
            "UPDATE pairing_tokens SET revoked_at = coalesce(revoked_at, now()) WHERE id = $1
             RETURNING environment_id",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?
        .ok_or_else(|| Status::not_found("no such Pairing Token"))?;
        audit::record(
            &mut *tx,
            audit::Entry {
                actor: &operator.username,
                action: audit::REVOKE_PAIRING_TOKEN,
                environment_id: Some(environment_id),
                target_id: Some(id),
                target_name: "",
                detail: json!({}),
            },
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(Response::new(RevokePairingTokenResponse {}))
    }

    async fn list_endpoints(
        &self,
        req: Request<ListEndpointsRequest>,
    ) -> Result<Response<ListEndpointsResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let environment_id = req
            .environment_id
            .as_deref()
            .map(|id| parse_id(id, "environment_id"))
            .transpose()?;
        if let Some(id) = environment_id {
            self.require_environment(&operator, id).await?;
        }
        let page = Page::new(req.page_size, &req.page_token)?;
        let hostname = req.hostname_contains.filter(|h| !h.is_empty()).map(|h| {
            format!(
                "%{}%",
                h.replace('\\', "\\\\")
                    .replace('%', "\\%")
                    .replace('_', "\\_")
            )
        });
        let live = self.sessions.online_ids();
        // shortcut: OS filter scans in Rust, move to a column if lists get large
        let os_family = req.os_family.filter(|f| !f.is_empty());
        // shortcut: Compliance filter computes per scanned batch in Rust, move to SQL or a column if lists get large
        let compliance = match req.compliance_state.map(ComplianceState::try_from) {
            None | Some(Ok(ComplianceState::Unspecified)) => None,
            Some(Ok(state)) => Some(state),
            Some(Err(_)) => {
                return Err(Status::invalid_argument("unknown compliance_state"));
            }
        };
        let batch = if os_family.is_some() || compliance.is_some() {
            200
        } else {
            page.fetch()
        };
        let mut after = page.after;
        let mut rows: Vec<EndpointRow> = Vec::new();
        loop {
            let scanned: Vec<EndpointRow> = sqlx::query_as(&format!(
                "{ENDPOINT_SELECT}
                 WHERE ($1::uuid IS NULL OR e.environment_id = $1)
                   AND ($2::uuid IS NULL OR e.id > $2)
                   AND ($4 OR e.environment_id IN
                        (SELECT environment_id FROM environment_members WHERE operator_id = $5))
                   AND ($6::text IS NULL OR e.hostname ILIKE $6 ESCAPE '\\')
                   AND ($7::text IS NULL OR EXISTS
                        (SELECT 1 FROM endpoint_tags t WHERE t.endpoint_id = e.id AND t.tag = $7))
                   AND ($8::bool IS NULL OR (e.id = ANY($9)) = $8)
                 ORDER BY e.id LIMIT $3"
            ))
            .bind(environment_id)
            .bind(after)
            .bind(batch)
            .bind(operator.is_admin)
            .bind(operator.id)
            .bind(&hostname)
            .bind(&req.tag)
            .bind(req.online)
            .bind(&live)
            .fetch_all(&self.pool)
            .await
            .map_err(internal)?;
            let done = (scanned.len() as i64) < batch;
            after = scanned.last().map(|r| r.0);
            let mut scanned: Vec<EndpointRow> = scanned
                .into_iter()
                .filter(|r| {
                    os_family.as_deref().is_none_or(|f| {
                        r.6.as_deref()
                            .and_then(|b| Inventory::decode(b).ok())
                            .and_then(|i| i.os)
                            .is_some_and(|o| o.family.eq_ignore_ascii_case(f))
                    })
                })
                .collect();
            if let Some(state) = compliance {
                let ids: Vec<Uuid> = scanned
                    .iter()
                    .filter(|r| tracked(&self.endpoint((*r).clone())))
                    .map(|r| r.0)
                    .collect();
                let computed = compliance::load(&self.pool, &ids, Utc::now())
                    .await
                    .map_err(internal)?;
                scanned.retain(|r| computed.get(&r.0).is_some_and(|c| c.state == state as i32));
            }
            rows.extend(scanned);
            if done || rows.len() as i64 >= page.fetch() {
                break;
            }
        }
        let (rows, next_page_token) = page.split(rows, |r| r.0);
        let mut endpoints: Vec<Endpoint> = rows.into_iter().map(|r| self.endpoint(r)).collect();
        self.fill_compliance(&mut endpoints).await?;
        Ok(Response::new(ListEndpointsResponse {
            endpoints,
            next_page_token,
        }))
    }

    async fn get_endpoint(
        &self,
        req: Request<GetEndpointRequest>,
    ) -> Result<Response<Endpoint>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let id = parse_id(&req.into_inner().id, "id")?;
        self.require_endpoint(&operator, id).await?;
        let row: EndpointRow = sqlx::query_as(&format!("{ENDPOINT_SELECT} WHERE e.id = $1"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?
            .ok_or_else(no_endpoint)?;
        let mut endpoint = [self.endpoint(row)];
        self.fill_compliance(&mut endpoint).await?;
        let [mut endpoint] = endpoint;
        endpoint.latest_agent_update = self
            .agent_updates(Some(id), &operator, 1)
            .await?
            .into_iter()
            .next();
        endpoint.services = sqlx::query_as(
            "SELECT name, status::int FROM endpoint_services WHERE endpoint_id = $1 ORDER BY name",
        )
        .bind(id)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?
        .into_iter()
        .map(|(name, status)| ServiceState { name, status })
        .collect();
        self.fill_watched_services(&mut endpoint).await?;
        Ok(Response::new(endpoint))
    }

    async fn revoke_endpoint(
        &self,
        req: Request<RevokeEndpointRequest>,
    ) -> Result<Response<RevokeEndpointResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let id = parse_id(&req.into_inner().id, "id")?;
        self.require_endpoint(&operator, id).await?;
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let (environment_id, hostname): (Uuid, String) = sqlx::query_as(
            "UPDATE endpoints SET revoked_at = coalesce(revoked_at, now()) WHERE id = $1
             RETURNING environment_id, hostname",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?
        .ok_or_else(no_endpoint)?;
        audit::record(
            &mut *tx,
            audit::Entry {
                actor: &operator.username,
                action: audit::REVOKE_ENDPOINT,
                environment_id: Some(environment_id),
                target_id: Some(id),
                target_name: &hostname,
                detail: json!({}),
            },
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        self.sessions.disconnect(id); // Marked Revoked first, so it can't reconnect.
        Ok(Response::new(RevokeEndpointResponse {}))
    }

    async fn set_endpoint_alert_settings(
        &self,
        req: Request<SetEndpointAlertSettingsRequest>,
    ) -> Result<Response<Endpoint>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let id = parse_id(&req.endpoint_id, "endpoint_id")?;
        self.require_endpoint(&operator, id).await?;
        let minutes = req.offline_threshold_minutes.map(threshold).transpose()?;
        let cpu = req.cpu_threshold_percent.map(percent).transpose()?;
        let memory = req.memory_threshold_percent.map(percent).transpose()?;
        let disk = req.disk_threshold_percent.map(percent).transpose()?;
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let (environment_id, hostname): (Uuid, String) = sqlx::query_as(
            "UPDATE endpoints SET alerts_enabled = $2, offline_threshold_minutes = $3,
                    cpu_threshold_percent = $4, memory_threshold_percent = $5,
                    disk_threshold_percent = $6
             WHERE id = $1
             RETURNING environment_id, hostname",
        )
        .bind(id)
        .bind(req.alerts_enabled)
        .bind(minutes)
        .bind(cpu)
        .bind(memory)
        .bind(disk)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?
        .ok_or_else(no_endpoint)?;
        audit::record(
            &mut *tx,
            audit::Entry {
                actor: &operator.username,
                action: audit::SET_ENDPOINT_ALERT_SETTINGS,
                environment_id: Some(environment_id),
                target_id: Some(id),
                target_name: &hostname,
                detail: json!({
                    "alerts_enabled": req.alerts_enabled,
                    "offline_threshold_minutes": minutes,
                    "cpu_threshold_percent": cpu,
                    "memory_threshold_percent": memory,
                    "disk_threshold_percent": disk,
                }),
            },
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        let row: EndpointRow = sqlx::query_as(&format!("{ENDPOINT_SELECT} WHERE e.id = $1"))
            .bind(id)
            .fetch_one(&self.pool)
            .await
            .map_err(internal)?;
        let mut endpoint = [self.endpoint(row)];
        self.fill_compliance(&mut endpoint).await?;
        let [endpoint] = endpoint;
        Ok(Response::new(endpoint))
    }

    async fn set_endpoint_watched_services(
        &self,
        req: Request<SetEndpointWatchedServicesRequest>,
    ) -> Result<Response<Endpoint>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let id = parse_id(&req.endpoint_id, "endpoint_id")?;
        self.require_endpoint(&operator, id).await?;
        let add =
            valencermm_proto::clean_service_names(req.add).map_err(Status::invalid_argument)?;
        let exclude =
            valencermm_proto::clean_service_names(req.exclude).map_err(Status::invalid_argument)?;
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let (environment_id, hostname): (Uuid, String) = sqlx::query_as(
            "UPDATE endpoints SET watched_services_add = $2, watched_services_exclude = $3
             WHERE id = $1 RETURNING environment_id, hostname",
        )
        .bind(id)
        .bind(&add)
        .bind(&exclude)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?
        .ok_or_else(no_endpoint)?;
        audit::record(
            &mut *tx,
            audit::Entry {
                actor: &operator.username,
                action: audit::SET_ENDPOINT_WATCHED_SERVICES,
                environment_id: Some(environment_id),
                target_id: Some(id),
                target_name: &hostname,
                detail: json!({ "add": add, "exclude": exclude }),
            },
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        let row: EndpointRow = sqlx::query_as(&format!("{ENDPOINT_SELECT} WHERE e.id = $1"))
            .bind(id)
            .fetch_one(&self.pool)
            .await
            .map_err(internal)?;
        let mut endpoint = [self.endpoint(row)];
        self.fill_compliance(&mut endpoint).await?;
        let [mut endpoint] = endpoint;
        self.fill_watched_services(&mut endpoint).await?;
        Ok(Response::new(endpoint))
    }

    async fn add_endpoint_tag(
        &self,
        req: Request<AddEndpointTagRequest>,
    ) -> Result<Response<Endpoint>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let id = parse_id(&req.endpoint_id, "endpoint_id")?;
        self.require_endpoint(&operator, id).await?;
        let tag = holds::validate_tag(&req.tag).map_err(Status::invalid_argument)?;
        let mut tx = self.pool.begin().await.map_err(internal)?;
        // Locks the Endpoint row, so concurrent adds can't pass the limit together.
        sqlx::query("SELECT 1 FROM endpoints WHERE id = $1 FOR UPDATE")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        let (known, count): (bool, i64) = sqlx::query_as(
            "SELECT coalesce(bool_or(tag = $2), false), count(*) FROM endpoint_tags
             WHERE endpoint_id = $1",
        )
        .bind(id)
        .bind(&tag)
        .fetch_one(&mut *tx)
        .await
        .map_err(internal)?;
        if !known {
            if count >= MAX_TAGS {
                return Err(Status::invalid_argument(format!(
                    "an Endpoint has at most {MAX_TAGS} tags"
                )));
            }
            sqlx::query("INSERT INTO endpoint_tags (endpoint_id, tag) VALUES ($1, $2)")
                .bind(id)
                .bind(&tag)
                .execute(&mut *tx)
                .await
                .map_err(internal)?;
            endpoint_tag_audit(
                &mut tx,
                audit::ADD_ENDPOINT_TAG,
                &operator.username,
                id,
                &tag,
            )
            .await?;
        }
        tx.commit().await.map_err(internal)?;
        self.endpoint_response(id).await
    }

    async fn remove_endpoint_tag(
        &self,
        req: Request<RemoveEndpointTagRequest>,
    ) -> Result<Response<Endpoint>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let id = parse_id(&req.endpoint_id, "endpoint_id")?;
        self.require_endpoint(&operator, id).await?;
        let tag = req.tag.trim();
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let deleted = sqlx::query("DELETE FROM endpoint_tags WHERE endpoint_id = $1 AND tag = $2")
            .bind(id)
            .bind(tag)
            .execute(&mut *tx)
            .await
            .map_err(internal)?
            .rows_affected();
        if deleted > 0 {
            endpoint_tag_audit(
                &mut tx,
                audit::REMOVE_ENDPOINT_TAG,
                &operator.username,
                id,
                tag,
            )
            .await?;
        }
        tx.commit().await.map_err(internal)?;
        self.endpoint_response(id).await
    }

    async fn list_notifications(
        &self,
        req: Request<ListNotificationsRequest>,
    ) -> Result<Response<ListNotificationsResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let page = Page::new(req.page_size, &req.page_token)?;
        // Newest first: ids are UUIDv7, so the token is an upper bound.
        let rows: Vec<NotificationRow> = sqlx::query_as(
            "SELECT id, hostname, environment_id, kind, last_seen_at, offline_seconds, created_at,
                    read_at, detail, environment_name
             FROM notifications
             WHERE operator_id = $1 AND ($2::uuid IS NULL OR id < $2)
               AND ($4 OR environment_id IN
                    (SELECT environment_id FROM environment_members WHERE operator_id = $1))
             ORDER BY id DESC LIMIT $3",
        )
        .bind(operator.id)
        .bind(page.after)
        .bind(page.fetch())
        .bind(operator.is_admin)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        let (rows, next_page_token) = page.split(rows, |r| r.0);
        Ok(Response::new(ListNotificationsResponse {
            notifications: rows
                .into_iter()
                .map(
                    |(
                        id,
                        hostname,
                        environment_id,
                        kind,
                        last_seen_at,
                        offline_seconds,
                        created_at,
                        read_at,
                        detail,
                        environment_name,
                    )| {
                        Notification {
                            id: id.to_string(),
                            hostname,
                            environment_id: environment_id.to_string(),
                            kind: kind.into(),
                            last_seen_at: Some(ts(last_seen_at)),
                            offline_duration: offline_seconds
                                .map(|seconds| prost_types::Duration { seconds, nanos: 0 }),
                            created_at: Some(ts(created_at)),
                            read_at: read_at.map(ts),
                            detail: detail.unwrap_or_default(),
                            environment_name,
                        }
                    },
                )
                .collect(),
            next_page_token,
        }))
    }

    async fn mark_notification_read(
        &self,
        req: Request<MarkNotificationReadRequest>,
    ) -> Result<Response<MarkNotificationReadResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let id = parse_id(&req.into_inner().id, "id")?;
        let found = sqlx::query(
            "UPDATE notifications SET read_at = coalesce(read_at, now())
             WHERE id = $1 AND operator_id = $2",
        )
        .bind(id)
        .bind(operator.id)
        .execute(&self.pool)
        .await
        .map_err(internal)?
        .rows_affected();
        if found == 0 {
            return Err(Status::not_found("no such Notification"));
        }
        Ok(Response::new(MarkNotificationReadResponse {}))
    }

    async fn mark_all_notifications_read(
        &self,
        req: Request<MarkAllNotificationsReadRequest>,
    ) -> Result<Response<MarkAllNotificationsReadResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        sqlx::query(
            "UPDATE notifications SET read_at = now() WHERE operator_id = $1 AND read_at IS NULL",
        )
        .bind(operator.id)
        .execute(&self.pool)
        .await
        .map_err(internal)?;
        Ok(Response::new(MarkAllNotificationsReadResponse {}))
    }

    async fn list_alerts(
        &self,
        req: Request<ListAlertsRequest>,
    ) -> Result<Response<ListAlertsResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let page = Page::new(req.page_size, &req.page_token)?;
        let environment_id = req
            .environment_id
            .as_deref()
            .map(|s| parse_id(s, "environment_id"))
            .transpose()?;
        let opened_after = req
            .opened_after
            .map(|t| {
                DateTime::from_timestamp(t.seconds, t.nanos as u32)
                    .ok_or_else(|| Status::invalid_argument("opened_after is out of range"))
            })
            .transpose()?;
        // Newest first: ids are UUIDv7, so the token is an upper bound.
        let rows: Vec<AlertRow> = sqlx::query_as(&format!(
            "{ALERT_SELECT}
             WHERE ($1::uuid IS NULL OR a.id < $1)
               AND ($2::uuid IS NULL OR e.environment_id = $2)
               AND ($3::smallint IS NULL OR a.severity = $3)
               AND ($10::smallint IS NULL OR a.kind = $10)
               AND ($4::timestamptz IS NULL OR a.opened_at >= $4)
               AND ($5 OR a.resolved_at IS NOT NULL OR {UNSNOOZED})
               AND ($6 OR a.resolved_at IS NULL)
               AND ($7 OR {})
             ORDER BY a.id DESC LIMIT $8",
            accessible(9)
        ))
        .bind(page.after)
        .bind(environment_id)
        .bind(req.severity.map(|s| s as i16))
        .bind(opened_after)
        .bind(req.include_snoozed)
        .bind(req.include_resolved)
        .bind(operator.is_admin)
        .bind(page.fetch())
        .bind(operator.id)
        .bind(req.kind.map(|k| k as i16))
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        let (rows, next_page_token) = page.split(rows, |r| r.0);
        Ok(Response::new(ListAlertsResponse {
            alerts: rows.into_iter().map(alert).collect(),
            next_page_token,
        }))
    }

    async fn count_unhandled_alerts(
        &self,
        req: Request<CountUnhandledAlertsRequest>,
    ) -> Result<Response<CountUnhandledAlertsResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let count: i64 = sqlx::query_scalar(&format!(
            "SELECT count(*) FROM alerts a JOIN endpoints e ON e.id = a.endpoint_id
             WHERE a.resolved_at IS NULL AND {UNSNOOZED} AND ($1 OR {})",
            accessible(2)
        ))
        .bind(operator.is_admin)
        .bind(operator.id)
        .fetch_one(&self.pool)
        .await
        .map_err(internal)?;
        Ok(Response::new(CountUnhandledAlertsResponse {
            count: count as u32,
        }))
    }

    async fn resolve_alert(&self, req: Request<AlertIdRequest>) -> Result<Response<Alert>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let id = parse_id(&req.into_inner().id, "id")?;
        self.require_open_alert(&operator, id).await?;
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let (environment_id, hostname): (Uuid, String) = sqlx::query_as(
            "WITH u AS (UPDATE alerts SET resolved_at = now(), resolved_by_hand = true
                        WHERE id = $1 RETURNING endpoint_id)
             SELECT e.environment_id, e.hostname FROM u JOIN endpoints e ON e.id = u.endpoint_id",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?
        .ok_or_else(|| Status::not_found("no such Alert"))?;
        audit::record(
            &mut *tx,
            audit::Entry {
                actor: &operator.username,
                action: audit::RESOLVE_ALERT,
                environment_id: Some(environment_id),
                target_id: Some(id),
                target_name: &hostname,
                detail: json!({ "alert_id": id.to_string() }),
            },
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(Response::new(self.get_alert(id).await?))
    }

    async fn snooze_alert(&self, req: Request<AlertIdRequest>) -> Result<Response<Alert>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let id = parse_id(&req.into_inner().id, "id")?;
        self.require_open_alert(&operator, id).await?;
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let (environment_id, hostname, until): (Uuid, String, DateTime<Utc>) = sqlx::query_as(
            "WITH u AS (UPDATE alerts SET snoozed_until = now() + interval '12 hours'
                        WHERE id = $1 RETURNING endpoint_id, snoozed_until)
             SELECT e.environment_id, e.hostname, u.snoozed_until
             FROM u JOIN endpoints e ON e.id = u.endpoint_id",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?
        .ok_or_else(|| Status::not_found("no such Alert"))?;
        audit::record(
            &mut *tx,
            audit::Entry {
                actor: &operator.username,
                action: audit::SNOOZE_ALERT,
                environment_id: Some(environment_id),
                target_id: Some(id),
                target_name: &hostname,
                detail: json!({ "alert_id": id.to_string(), "snoozed_until": until.to_rfc3339() }),
            },
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(Response::new(self.get_alert(id).await?))
    }

    async fn add_alert_action(
        &self,
        req: Request<AddAlertActionRequest>,
    ) -> Result<Response<Alert>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let id = parse_id(&req.id, "id")?;
        let text = req.text.trim();
        if text.is_empty() || text.chars().count() > 200 || text.contains(['\n', '\r']) {
            return Err(Status::invalid_argument(
                "action must be 1 to 200 characters on one line",
            ));
        }
        self.alert_resolved(&operator, id).await?;
        sqlx::query(
            "INSERT INTO alert_actions (id, alert_id, operator_id, text) VALUES ($1, $2, $3, $4)",
        )
        .bind(Uuid::now_v7())
        .bind(id)
        .bind(operator.id)
        .bind(text)
        .execute(&self.pool)
        .await
        .map_err(internal)?;
        Ok(Response::new(self.get_alert(id).await?))
    }

    async fn delete_endpoint(
        &self,
        req: Request<DeleteEndpointRequest>,
    ) -> Result<Response<DeleteEndpointResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let id = parse_id(&req.into_inner().id, "id")?;
        self.require_endpoint(&operator, id).await?;
        // Samples, Inventory and certificates cascade; Commands are kept (no foreign key).
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let (environment_id, hostname): (Uuid, String) = sqlx::query_as(
            "DELETE FROM endpoints WHERE id = $1 RETURNING environment_id, hostname",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?
        .ok_or_else(no_endpoint)?;
        audit::record(
            &mut *tx,
            audit::Entry {
                actor: &operator.username,
                action: audit::DELETE_ENDPOINT,
                environment_id: Some(environment_id),
                target_id: Some(id),
                target_name: &hostname,
                detail: json!({}),
            },
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        self.sessions.disconnect(id); // Its certificate is no longer on record.
        Ok(Response::new(DeleteEndpointResponse {}))
    }

    async fn list_samples(
        &self,
        req: Request<ListSamplesRequest>,
    ) -> Result<Response<ListSamplesResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let endpoint_id = parse_id(&req.endpoint_id, "endpoint_id")?;
        self.require_endpoint(&operator, endpoint_id).await?;
        let (Some(start), Some(end)) = (req.start.and_then(from_ts), req.end.and_then(from_ts))
        else {
            return Err(Status::invalid_argument("start and end are required"));
        };
        if start >= end {
            return Err(Status::invalid_argument("start must be before end"));
        }
        let size = Page::new(req.page_size, "")?.size;
        // Page tokens are the last row's time; resume strictly after it.
        let after = match req.page_token.as_str() {
            "" => start - chrono::Duration::microseconds(1),
            t => t
                .parse::<DateTime<Utc>>()
                .map_err(|_| Status::invalid_argument("page_token is not valid"))?,
        };
        // Short ranges get raw 30-second Samples; longer ones the 5-minute rollups (averages).
        let raw = end - start <= RAW_SAMPLES_MAX_RANGE;
        let sql = if raw {
            "SELECT collected_at, cpu_usage_percent, memory_used_bytes, memory_total_bytes, disks, interfaces
             FROM samples WHERE endpoint_id = $1 AND collected_at > $2 AND collected_at < $3
             ORDER BY collected_at LIMIT $4"
        } else {
            "SELECT r.bucket_start, r.cpu_usage_percent_avg, r.memory_used_bytes_avg,
                    coalesce((SELECT memory_total_bytes FROM samples s WHERE s.endpoint_id = r.endpoint_id
                              ORDER BY collected_at DESC LIMIT 1), 0),
                    r.disks, r.interfaces
             FROM sample_rollups r WHERE r.endpoint_id = $1 AND r.bucket_start > $2 AND r.bucket_start < $3
             ORDER BY r.bucket_start LIMIT $4"
        };
        let rows: Vec<SampleRow> = sqlx::query_as(sql)
            .bind(endpoint_id)
            .bind(after)
            .bind(end)
            .bind(i64::from(size) + 1)
            .fetch_all(&self.pool)
            .await
            .map_err(internal)?;
        let more = rows.len() > size as usize;
        let rows = &rows[..rows.len().min(size as usize)];
        let next_page_token = match (more, rows.last()) {
            (true, Some(last)) => last.0.to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
            _ => String::new(),
        };
        Ok(Response::new(ListSamplesResponse {
            samples: rows.iter().map(|r| sample_from_row(r, raw)).collect(),
            next_page_token,
        }))
    }

    async fn get_process_list(
        &self,
        req: Request<GetProcessListRequest>,
    ) -> Result<Response<GetProcessListResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let id = parse_id(&req.into_inner().endpoint_id, "endpoint_id")?;
        self.require_endpoint(&operator, id).await?;
        match self
            .sessions
            .request_process_list(id, PROCESS_LIST_WAIT)
            .await
        {
            Ok(processes) => Ok(Response::new(GetProcessListResponse {
                processes,
                received_at: Some(ts(Utc::now())),
            })),
            Err(e) => Err(self.live_error(id, e).await),
        }
    }

    async fn check_updates(
        &self,
        req: Request<CheckUpdatesRequest>,
    ) -> Result<Response<CheckUpdatesResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let id = parse_id(&req.into_inner().endpoint_id, "endpoint_id")?;
        self.require_endpoint(&operator, id).await?;
        // A Revoked Endpoint has no Session, so it is refused as Offline, as for Commands.
        match self
            .sessions
            .request_check_updates(id, CHECK_UPDATES_WAIT)
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                return Err(Status::failed_precondition(
                    "the Endpoint could not check for Updates; the previous list is kept",
                ))
            }
            Err(e) => return Err(self.live_error(id, e).await),
        }
        let (regular, security): (i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE security IS NOT TRUE),
                    count(*) FILTER (WHERE security)
             FROM pending_updates WHERE endpoint_id = $1",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .map_err(internal)?;
        let refreshed: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT update_metadata_refreshed_at FROM endpoints WHERE id = $1")
                .bind(id)
                .fetch_one(&self.pool)
                .await
                .map_err(internal)?;
        Ok(Response::new(CheckUpdatesResponse {
            regular: regular as u32,
            security: security as u32,
            metadata_refreshed_at: refreshed.map(ts),
        }))
    }

    async fn list_pending_updates(
        &self,
        req: Request<ListPendingUpdatesRequest>,
    ) -> Result<Response<ListPendingUpdatesResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let id = parse_id(&req.into_inner().endpoint_id, "endpoint_id")?;
        self.require_endpoint(&operator, id).await?;
        let (refreshed_at, environment_id): (Option<DateTime<Utc>>, Uuid) = sqlx::query_as(
            "SELECT update_metadata_refreshed_at, environment_id FROM endpoints WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal)?
        .ok_or_else(no_endpoint)?;
        let rows: Vec<(String, String, Option<String>, String, Option<bool>, Option<String>, Option<String>, DateTime<Utc>)> =
            sqlx::query_as(
                "SELECT install_key, title, installed_version, new_version, security, severity, advisory_id, first_seen_at
                 FROM pending_updates WHERE endpoint_id = $1
                 ORDER BY security IS TRUE DESC, title, install_key",
            )
            .bind(id)
            .fetch_all(&self.pool)
            .await
            .map_err(internal)?;
        let holds = holds_for(&self.pool, environment_id, Some(id), false)
            .await
            .map_err(internal)?;
        let now = Utc::now();
        Ok(Response::new(ListPendingUpdatesResponse {
            refreshed_at: refreshed_at.map(ts),
            known: refreshed_at.is_some(),
            updates: rows
                .into_iter()
                .map(
                    |(
                        install_key,
                        title,
                        installed_version,
                        new_version,
                        security,
                        severity,
                        advisory_id,
                        first,
                    )| {
                        PendingUpdate {
                            title,
                            installed_version,
                            new_version,
                            security,
                            severity,
                            advisory_id,
                            first_seen_at: Some(ts(first)),
                            hold: matching_hold(&holds, &install_key, now).cloned(),
                        }
                    },
                )
                .collect(),
        }))
    }

    async fn list_installed_software(
        &self,
        req: Request<ListInstalledSoftwareRequest>,
    ) -> Result<Response<ListInstalledSoftwareResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let id = parse_id(&req.into_inner().endpoint_id, "endpoint_id")?;
        self.require_endpoint(&operator, id).await?;
        let reported_at: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT software_reported_at FROM endpoints WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(internal)?
                .ok_or_else(no_endpoint)?;
        let rows: Vec<(String, String, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT name, version, publisher, architecture FROM installed_software
             WHERE endpoint_id = $1 ORDER BY lower(name), name, version, architecture",
        )
        .bind(id)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        Ok(Response::new(ListInstalledSoftwareResponse {
            reported_at: reported_at.map(ts),
            items: rows
                .into_iter()
                .map(|(name, version, publisher, architecture)| SoftwareItem {
                    name,
                    version,
                    publisher,
                    architecture,
                })
                .collect(),
        }))
    }

    async fn search_installed_software(
        &self,
        req: Request<SearchInstalledSoftwareRequest>,
    ) -> Result<Response<SearchInstalledSoftwareResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let name = req.name.trim();
        if name.is_empty() {
            return Err(Status::invalid_argument("name must not be empty"));
        }
        // shortcut: offset paging (installed_software has no unique key), slow on deep pages;
        // switch to a keyset if results ever run to many thousands of rows.
        let offset: i64 = match req.page_token.as_str() {
            "" => 0,
            t => t
                .parse::<u32>()
                .map_err(|_| Status::invalid_argument("page_token is not valid"))?
                .into(),
        };
        let page = Page::new(req.page_size, "")?;
        let (environment_id, pattern) = self
            .software_filter(&operator, &req.environment, name)
            .await?;
        let rows: Vec<(String, Uuid, String, String, String, Option<String>)> = sqlx::query_as(
            "SELECT e.hostname, e.id, v.name, s.name, s.version, s.publisher
             FROM installed_software s
             JOIN endpoints e ON e.id = s.endpoint_id
             JOIN environments v ON v.id = e.environment_id
             WHERE lower(s.name) LIKE '%' || lower($1) || '%' ESCAPE '\\'
               AND ($2 = '' OR s.version = $2)
               AND ($3::uuid IS NULL OR e.environment_id = $3)
               AND ($4 OR e.environment_id IN (SELECT environment_id FROM environment_members WHERE operator_id = $5))
             ORDER BY s.name, s.version, e.id, s.architecture, s.publisher
             LIMIT $6 OFFSET $7",
        )
        .bind(&pattern)
        .bind(&req.version)
        .bind(environment_id)
        .bind(operator.is_admin)
        .bind(operator.id)
        .bind(page.fetch())
        .bind(offset)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        let more = rows.len() > page.size as usize;
        Ok(Response::new(SearchInstalledSoftwareResponse {
            matches: rows
                .into_iter()
                .take(page.size as usize)
                .map(
                    |(hostname, endpoint_id, environment, name, version, publisher)| {
                        InstalledSoftwareMatch {
                            hostname,
                            endpoint_id: endpoint_id.to_string(),
                            environment,
                            name,
                            version,
                            publisher,
                        }
                    },
                )
                .collect(),
            next_page_token: if more {
                (offset + i64::from(page.size)).to_string()
            } else {
                String::new()
            },
        }))
    }

    async fn group_installed_software_by_version(
        &self,
        req: Request<GroupInstalledSoftwareByVersionRequest>,
    ) -> Result<Response<GroupInstalledSoftwareByVersionResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let name = req.name.trim();
        if name.is_empty() {
            return Err(Status::invalid_argument("name must not be empty"));
        }
        let (environment_id, pattern) = self
            .software_filter(&operator, &req.environment, name)
            .await?;
        let rows: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT s.name, s.version, COUNT(DISTINCT s.endpoint_id)
             FROM installed_software s
             JOIN endpoints e ON e.id = s.endpoint_id
             WHERE lower(s.name) LIKE '%' || lower($1) || '%' ESCAPE '\\'
               AND ($2::uuid IS NULL OR e.environment_id = $2)
               AND ($3 OR e.environment_id IN (SELECT environment_id FROM environment_members WHERE operator_id = $4))
             GROUP BY s.name, s.version
             ORDER BY s.name, s.version",
        )
        .bind(&pattern)
        .bind(environment_id)
        .bind(operator.is_admin)
        .bind(operator.id)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        Ok(Response::new(GroupInstalledSoftwareByVersionResponse {
            versions: rows
                .into_iter()
                .map(|(name, version, n)| VersionCount {
                    name,
                    version,
                    endpoint_count: n as u32,
                })
                .collect(),
        }))
    }

    async fn run_command(
        &self,
        req: Request<RunCommandRequest>,
    ) -> Result<Response<RunCommandResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let endpoint_id = parse_id(&req.endpoint_id, "endpoint_id")?;
        self.require_endpoint(&operator, endpoint_id).await?;
        let run = self.resolve_run(&req).await?;
        let cmd = NewCommand {
            endpoint_id,
            operator_username: operator.username,
            interpreter: run.interpreter,
            script: run.script,
            timeout_seconds: run.timeout_seconds,
            batch_id: None,
            script_name: run.script_name,
        };
        match commands::dispatch(&self.pool, &self.sessions, cmd).await {
            Ok(id) => Ok(Response::new(RunCommandResponse {
                command_id: id.to_string(),
            })),
            Err(DispatchError::Live(e)) => Err(self.live_error(endpoint_id, e).await),
            Err(DispatchError::Db(e)) => Err(internal(e)),
        }
    }

    async fn run_command_batch(
        &self,
        req: Request<RunCommandBatchRequest>,
    ) -> Result<Response<RunCommandBatchResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let environment_id = parse_id(&req.environment_id, "environment_id")?;
        self.require_environment(&operator, environment_id).await?;
        let run = self.resolve_run(&req).await?;
        let mut wanted = Vec::new();
        for id in &req.endpoint_ids {
            wanted.push(parse_id(id, "endpoint_ids")?);
        }
        wanted.sort();
        wanted.dedup();
        let endpoints: Vec<(Uuid, String, bool)> = sqlx::query_as(
            "SELECT id, hostname, revoked_at IS NOT NULL FROM endpoints
             WHERE environment_id = $1 AND (cardinality($2::uuid[]) = 0 OR id = ANY($2))
             ORDER BY hostname, id",
        )
        .bind(environment_id)
        .bind(&wanted)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        if endpoints.len() < wanted.len() {
            return Err(Status::invalid_argument(
                "an endpoint_ids entry is not an Endpoint of that Environment",
            ));
        }
        let batch_id = Uuid::now_v7();
        let mut resp = RunCommandBatchResponse {
            batch_id: batch_id.to_string(),
            ..Default::default()
        };
        for (endpoint_id, hostname, revoked) in endpoints {
            let skip = |reason: &str| SkippedBatchEndpoint {
                endpoint_id: endpoint_id.to_string(),
                endpoint_hostname: hostname.clone(),
                reason: reason.into(),
            };
            if revoked {
                resp.skipped.push(skip("the Endpoint is Revoked"));
                continue;
            }
            let cmd = NewCommand {
                endpoint_id,
                operator_username: operator.username.clone(),
                interpreter: run.interpreter,
                script: run.script.clone(),
                timeout_seconds: run.timeout_seconds,
                batch_id: Some(batch_id),
                script_name: run.script_name.clone(),
            };
            match commands::dispatch(&self.pool, &self.sessions, cmd).await {
                Ok(id) => resp.commands.push(BatchCommand {
                    command_id: id.to_string(),
                    endpoint_id: endpoint_id.to_string(),
                    endpoint_hostname: hostname,
                }),
                Err(DispatchError::Live(LiveError::Offline)) => {
                    resp.skipped.push(skip("the Endpoint is Offline"))
                }
                Err(DispatchError::Live(e)) => return Err(self.live_error(endpoint_id, e).await),
                Err(DispatchError::Db(e)) => return Err(internal(e)),
            }
        }
        Ok(Response::new(resp))
    }

    async fn get_command(
        &self,
        req: Request<GetCommandRequest>,
    ) -> Result<Response<CommandRecord>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let id = parse_id(&req.into_inner().id, "id")?;
        let row: CommandRow = sqlx::query_as(&format!("{COMMAND_SELECT} WHERE id = $1"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?
            .ok_or_else(|| Status::not_found("no such Command"))?;
        // A deleted Endpoint's Environment is unknown, so only Admins may read its Commands.
        self.require_endpoint(&operator, row.endpoint_id)
            .await
            .map_err(|e| match e.code() {
                tonic::Code::NotFound => Status::permission_denied("that Endpoint was deleted"),
                _ => e,
            })?;
        Ok(Response::new(command_from_row(row)))
    }

    async fn list_commands(
        &self,
        req: Request<ListCommandsRequest>,
    ) -> Result<Response<ListCommandsResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let endpoint_id = req
            .endpoint_id
            .as_deref()
            .map(|id| parse_id(id, "endpoint_id"))
            .transpose()?;
        if let Some(id) = endpoint_id {
            self.require_endpoint(&operator, id).await?;
        }
        let batch_id = req
            .batch_id
            .as_deref()
            .map(|id| parse_id(id, "batch_id"))
            .transpose()?;
        let page = Page::new(req.page_size, &req.page_token)?;
        // Newest first: page backwards through the time-ordered ids.
        let rows: Vec<CommandRow> = sqlx::query_as(&format!(
            "{COMMAND_SELECT}
             WHERE ($1::uuid IS NULL OR endpoint_id = $1) AND ($2::uuid IS NULL OR id < $2)
               AND ($6::uuid IS NULL OR batch_id = $6)
               AND ($4 OR endpoint_id IN
                    (SELECT e.id FROM endpoints e
                     JOIN environment_members m ON m.environment_id = e.environment_id
                     WHERE m.operator_id = $5))
             ORDER BY id DESC LIMIT $3"
        ))
        .bind(endpoint_id)
        .bind(page.after)
        .bind(page.fetch())
        .bind(operator.is_admin)
        .bind(operator.id)
        .bind(batch_id)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        let (rows, next_page_token) = page.split(rows, |r| r.id);
        Ok(Response::new(ListCommandsResponse {
            commands: rows.into_iter().map(command_from_row).collect(),
            next_page_token,
        }))
    }

    async fn create_script(&self, req: Request<ScriptRequest>) -> Result<Response<Script>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        require_admin(&operator)?;
        let req = req.into_inner();
        validate_script_name(&req.name)?;
        let (interpreter, timeout_seconds) =
            validate_command(req.interpreter, &req.body, req.timeout_seconds)?;
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let row: Option<ScriptRow> = sqlx::query_as(&format!(
            "INSERT INTO scripts (name, interpreter, body, timeout_seconds, created_by)
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING RETURNING {SCRIPT_COLUMNS}"
        ))
        .bind(&req.name)
        .bind(interpreter as i16)
        .bind(&req.body)
        .bind(timeout_seconds as i32)
        .bind(&operator.username)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?;
        let row = row.ok_or_else(|| Status::already_exists("a Script with that name exists"))?;
        record_script_audit(
            &mut tx,
            &operator,
            audit::CREATE_SCRIPT,
            &req.name,
            interpreter,
        )
        .await?;
        tx.commit().await.map_err(internal)?;
        Ok(Response::new(script_from_row(row)))
    }

    async fn update_script(&self, req: Request<ScriptRequest>) -> Result<Response<Script>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        require_admin(&operator)?;
        let req = req.into_inner();
        let (interpreter, timeout_seconds) =
            validate_command(req.interpreter, &req.body, req.timeout_seconds)?;
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let row: ScriptRow = sqlx::query_as(&format!(
            "UPDATE scripts SET interpreter = $2, body = $3, timeout_seconds = $4,
                    updated_at = now()
             WHERE name = $1 RETURNING {SCRIPT_COLUMNS}"
        ))
        .bind(&req.name)
        .bind(interpreter as i16)
        .bind(&req.body)
        .bind(timeout_seconds as i32)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?
        .ok_or_else(|| Status::not_found("no such Script"))?;
        record_script_audit(
            &mut tx,
            &operator,
            audit::UPDATE_SCRIPT,
            &req.name,
            interpreter,
        )
        .await?;
        tx.commit().await.map_err(internal)?;
        Ok(Response::new(script_from_row(row)))
    }

    async fn delete_script(
        &self,
        req: Request<GetScriptRequest>,
    ) -> Result<Response<DeleteScriptResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        require_admin(&operator)?;
        let name = req.into_inner().name;
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let interpreter: i16 =
            sqlx::query_scalar("DELETE FROM scripts WHERE name = $1 RETURNING interpreter")
                .bind(&name)
                .fetch_optional(&mut *tx)
                .await
                .map_err(internal)?
                .ok_or_else(|| Status::not_found("no such Script"))?;
        let interpreter = Interpreter::try_from(i32::from(interpreter)).unwrap_or_default();
        record_script_audit(&mut tx, &operator, audit::DELETE_SCRIPT, &name, interpreter).await?;
        tx.commit().await.map_err(internal)?;
        Ok(Response::new(DeleteScriptResponse {}))
    }

    async fn list_scripts(
        &self,
        req: Request<ListScriptsRequest>,
    ) -> Result<Response<ListScriptsResponse>, Status> {
        authenticate(&self.pool, &req).await?;
        let rows: Vec<ScriptRow> = sqlx::query_as(&format!(
            "SELECT {SCRIPT_COLUMNS} FROM scripts ORDER BY name"
        ))
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        Ok(Response::new(ListScriptsResponse {
            scripts: rows.into_iter().map(script_from_row).collect(),
        }))
    }

    async fn get_script(&self, req: Request<GetScriptRequest>) -> Result<Response<Script>, Status> {
        authenticate(&self.pool, &req).await?;
        let row: ScriptRow = sqlx::query_as(&format!(
            "SELECT {SCRIPT_COLUMNS} FROM scripts WHERE name = $1"
        ))
        .bind(&req.into_inner().name)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal)?
        .ok_or_else(|| Status::not_found("no such Script"))?;
        Ok(Response::new(script_from_row(row)))
    }

    async fn install_updates(
        &self,
        req: Request<InstallUpdatesRequest>,
    ) -> Result<Response<UpdateInstallRecord>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let endpoint_id = parse_id(&req.endpoint_id, "endpoint_id")?;
        self.require_endpoint(&operator, endpoint_id).await?;
        let reboot = match RebootPolicy::try_from(req.reboot) {
            Ok(RebootPolicy::Unspecified) => RebootPolicy::Never,
            Ok(p) => p,
            Err(_) => return Err(Status::invalid_argument("unknown reboot policy")),
        };
        let new = NewUpdateInstall {
            endpoint_id,
            operator_username: operator.username,
            selection: if req.security_only {
                UpdateSelection::Security
            } else {
                UpdateSelection::All
            },
            reboot,
        };
        let id = match update_installs::request(&self.pool, &self.sessions, new).await {
            Ok((id, _)) => id,
            Err(RequestError::NotFound) => return Err(no_endpoint()),
            Err(e @ (RequestError::Unsupported | RequestError::HoldsUnsupported)) => {
                return Err(Status::failed_precondition(e.to_string()))
            }
            Err(RequestError::Db(e)) => return Err(internal(e)),
        };
        Ok(Response::new(self.update_install(id).await?))
    }

    async fn get_update_install(
        &self,
        req: Request<GetUpdateInstallRequest>,
    ) -> Result<Response<UpdateInstallRecord>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let id = parse_id(&req.into_inner().id, "id")?;
        let record = self.update_install(id).await?;
        // As for Commands: a deleted Endpoint's records are for Admins only.
        self.require_endpoint(&operator, record.endpoint_id.parse().map_err(internal)?)
            .await
            .map_err(|e| match e.code() {
                tonic::Code::NotFound => Status::permission_denied("that Endpoint was deleted"),
                _ => e,
            })?;
        Ok(Response::new(record))
    }

    async fn list_update_installs(
        &self,
        req: Request<ListUpdateInstallsRequest>,
    ) -> Result<Response<ListUpdateInstallsResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let endpoint_id = req
            .endpoint_id
            .as_deref()
            .map(|id| parse_id(id, "endpoint_id"))
            .transpose()?;
        if let Some(id) = endpoint_id {
            self.require_endpoint(&operator, id).await?;
        }
        let page = Page::new(req.page_size, &req.page_token)?;
        // Newest first: page backwards through the time-ordered ids.
        let rows: Vec<UpdateInstallRow> = sqlx::query_as(&format!(
            "{UPDATE_INSTALL_SELECT}
             WHERE ($1::uuid IS NULL OR endpoint_id = $1) AND ($2::uuid IS NULL OR id < $2)
               AND ($4 OR endpoint_id IN
                    (SELECT e.id FROM endpoints e
                     JOIN environment_members m ON m.environment_id = e.environment_id
                     WHERE m.operator_id = $5))
             ORDER BY id DESC LIMIT $3"
        ))
        .bind(endpoint_id)
        .bind(page.after)
        .bind(page.fetch())
        .bind(operator.is_admin)
        .bind(operator.id)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        let (rows, next_page_token) = page.split(rows, |r| r.id);
        Ok(Response::new(ListUpdateInstallsResponse {
            update_installs: rows.into_iter().map(update_install_from_row).collect(),
            next_page_token,
        }))
    }

    async fn list_audit_log(
        &self,
        req: Request<ListAuditLogRequest>,
    ) -> Result<Response<ListAuditLogResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let environment_id = req
            .environment_id
            .as_deref()
            .map(|id| parse_id(id, "environment_id"))
            .transpose()?;
        if let Some(id) = environment_id {
            self.require_environment(&operator, id).await?;
        }
        let page = Page::new(req.page_size, &req.page_token)?;
        // Newest first: page backwards through the time-ordered ids. Entries of no
        // Environment, or of a deleted one, are for Admins only.
        type Row = (
            Uuid,
            DateTime<Utc>,
            String,
            String,
            Option<Uuid>,
            Option<Uuid>,
            String,
            serde_json::Value,
        );
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT id, at, actor, action, environment_id, target_id, target_name, detail
             FROM audit_log
             WHERE ($1::uuid IS NULL OR environment_id = $1) AND ($2::uuid IS NULL OR id < $2)
               AND ($4 OR environment_id IN
                    (SELECT environment_id FROM environment_members WHERE operator_id = $5))
             ORDER BY id DESC LIMIT $3",
        )
        .bind(environment_id)
        .bind(page.after)
        .bind(page.fetch())
        .bind(operator.is_admin)
        .bind(operator.id)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        let (rows, next_page_token) = page.split(rows, |r| r.0);
        Ok(Response::new(ListAuditLogResponse {
            entries: rows
                .into_iter()
                .map(|r| AuditEntry {
                    id: r.0.to_string(),
                    at: Some(ts(r.1)),
                    actor: r.2,
                    action: r.3,
                    environment_id: r.4.map(|id| id.to_string()),
                    target_id: r.5.map(|id| id.to_string()),
                    target_name: r.6,
                    detail: r.7.to_string(),
                })
                .collect(),
            next_page_token,
        }))
    }

    async fn list_agent_releases(
        &self,
        req: Request<ListAgentReleasesRequest>,
    ) -> Result<Response<ListAgentReleasesResponse>, Status> {
        authenticate(&self.pool, &req).await?;
        let releases = self.releases.clone();
        let releases = tokio::task::spawn_blocking(move || releases.list())
            .await
            .map_err(internal)?;
        Ok(Response::new(ListAgentReleasesResponse { releases }))
    }

    async fn update_agent(
        &self,
        req: Request<UpdateAgentRequest>,
    ) -> Result<Response<UpdateAgentResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let version = req.version.trim();
        if version.is_empty() {
            return Err(Status::invalid_argument("version is required"));
        }
        // For one Endpoint a skip is an error; across an Environment it is listed.
        let single = req.endpoint_id.is_some();
        let endpoints: Vec<(Uuid, String)> = match (req.endpoint_id, req.environment_id) {
            (Some(id), None) => {
                let id = parse_id(&id, "endpoint_id")?;
                self.require_endpoint(&operator, id).await?;
                vec![(id, String::new())]
            }
            (None, Some(id)) => {
                let id = parse_id(&id, "environment_id")?;
                self.require_environment(&operator, id).await?;
                sqlx::query_as(
                    "SELECT id, hostname FROM endpoints WHERE environment_id = $1
                     ORDER BY hostname, id",
                )
                .bind(id)
                .fetch_all(&self.pool)
                .await
                .map_err(internal)?
            }
            _ => {
                return Err(Status::invalid_argument(
                    "give exactly one of endpoint_id and environment_id",
                ))
            }
        };
        let mut resp = UpdateAgentResponse::default();
        for (endpoint_id, hostname) in endpoints {
            use agent_updates::RequestError as E;
            match agent_updates::request(
                &self.pool,
                &self.sessions,
                &self.releases,
                &operator.username,
                endpoint_id,
                version,
            )
            .await
            {
                Ok(id) => resp.updates.push(self.agent_update(id).await?),
                Err(E::NotFound) => return Err(no_endpoint()),
                Err(e @ E::NoSuchRelease(_)) => return Err(Status::not_found(e.to_string())),
                Err(E::Skipped(reason)) if single => {
                    return Err(Status::failed_precondition(reason))
                }
                Err(E::Skipped(reason)) => resp.skipped.push(SkippedAgentUpdate {
                    endpoint_id: endpoint_id.to_string(),
                    endpoint_hostname: hostname,
                    reason,
                }),
                Err(E::Io(e)) => return Err(internal(e)),
                Err(E::Db(e)) => return Err(internal(e)),
            }
        }
        Ok(Response::new(resp))
    }

    async fn list_agent_updates(
        &self,
        req: Request<ListAgentUpdatesRequest>,
    ) -> Result<Response<ListAgentUpdatesResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let req = req.into_inner();
        let endpoint_id = req
            .endpoint_id
            .as_deref()
            .map(|id| parse_id(id, "endpoint_id"))
            .transpose()?;
        if let Some(id) = endpoint_id {
            self.require_endpoint(&operator, id).await?;
        }
        let limit = match req.limit {
            0 => 50,
            n => n.min(MAX_PAGE_SIZE),
        };
        let updates = self.agent_updates(endpoint_id, &operator, limit).await?;
        Ok(Response::new(ListAgentUpdatesResponse { updates }))
    }

    async fn create_hold(&self, req: Request<CreateHoldRequest>) -> Result<Response<Hold>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let r = req.into_inner();
        let (environment_id, endpoint_id) = self
            .hold_scope(&operator, r.environment_id, r.endpoint_id)
            .await?;
        let now = Utc::now();
        let expires_at = match r.expires_at {
            Some(t) => Some(
                from_ts(t).ok_or_else(|| Status::invalid_argument("expires_at is out of range"))?,
            ),
            None => None,
        };
        let os = HoldOs::try_from(r.os).unwrap_or(HoldOs::Unspecified);
        let (pattern, note) = holds::validate(os, &r.r#match, &r.note, expires_at, now)
            .map_err(Status::invalid_argument)?;
        let id = Uuid::now_v7();
        let mut tx = self.pool.begin().await.map_err(internal)?;
        sqlx::query(
            "INSERT INTO holds (id, environment_id, endpoint_id, os, match_pattern, note, expires_at, created_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(id)
        .bind(environment_id)
        .bind(endpoint_id)
        .bind(os as i32 as i16)
        .bind(&pattern)
        .bind(note)
        .bind(expires_at)
        .bind(&operator.username)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        audit::record(
            &mut *tx,
            audit::Entry {
                actor: &operator.username,
                action: audit::CREATE_HOLD,
                environment_id: Some(environment_id),
                target_id: Some(id),
                target_name: &pattern,
                detail: match endpoint_id {
                    Some(ep) => json!({ "endpoint_id": ep.to_string() }),
                    None => json!({}),
                },
            },
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(Response::new(self.hold(&operator, id).await?))
    }

    async fn list_holds(
        &self,
        req: Request<ListHoldsRequest>,
    ) -> Result<Response<ListHoldsResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let r = req.into_inner();
        let (environment_id, endpoint_id) = self
            .hold_scope(&operator, r.environment_id, r.endpoint_id)
            .await?;
        Ok(Response::new(ListHoldsResponse {
            holds: holds_for(&self.pool, environment_id, endpoint_id, r.include_ended)
                .await
                .map_err(internal)?,
        }))
    }

    async fn remove_hold(&self, req: Request<RemoveHoldRequest>) -> Result<Response<Hold>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let id = parse_id(&req.into_inner().id, "id")?;
        let hold = self.hold(&operator, id).await?;
        let mut tx = self.pool.begin().await.map_err(internal)?;
        sqlx::query("UPDATE holds SET ended_at = now() WHERE id = $1 AND ended_at IS NULL")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        audit::record(
            &mut *tx,
            audit::Entry {
                actor: &operator.username,
                action: audit::REMOVE_HOLD,
                environment_id: Some(parse_id(&hold.environment_id, "environment_id")?),
                target_id: Some(id),
                target_name: &hold.r#match,
                detail: json!({}),
            },
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(Response::new(self.hold(&operator, id).await?))
    }

    async fn add_environment_webhook(
        &self,
        req: Request<AddEnvironmentWebhookRequest>,
    ) -> Result<Response<EnvironmentWebhook>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        require_admin(&operator)?;
        let req = req.into_inner();
        let environment_id = parse_id(&req.environment_id, "environment_id")?;
        if self.public_url.is_none() {
            return Err(Status::failed_precondition(
                "webhooks need the Server's --public-url",
            ));
        }
        if Format::parse(&req.format).is_none() {
            return Err(Status::invalid_argument(
                "format must be slack, teams or json",
            ));
        }
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM environments WHERE id = $1)")
                .bind(environment_id)
                .fetch_one(&self.pool)
                .await
                .map_err(internal)?;
        if !exists {
            return Err(Status::not_found("no such Environment"));
        }
        // The messages below never carry the URL: it is a credential.
        let target = webhooks::guard(&req.url, self.webhook_allow_private)
            .await
            .map_err(|f| Status::invalid_argument(format!("webhook URL refused: {f}")))?;
        let id = Uuid::now_v7();
        let secret = hex::encode(rand::random::<[u8; 32]>());
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let created_at: DateTime<Utc> = sqlx::query_scalar(
            "INSERT INTO environment_webhooks (id, environment_id, url, format, secret)
             VALUES ($1, $2, $3, $4, $5) RETURNING created_at",
        )
        .bind(id)
        .bind(environment_id)
        .bind(&req.url)
        .bind(&req.format)
        .bind(&secret)
        .fetch_one(&mut *tx)
        .await
        .map_err(internal)?;
        audit::record(
            &mut *tx,
            audit::Entry {
                actor: &operator.username,
                action: audit::ADD_WEBHOOK,
                environment_id: Some(environment_id),
                target_id: Some(id),
                target_name: &target.host,
                detail: json!({ "format": req.format }),
            },
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(Response::new(EnvironmentWebhook {
            id: id.to_string(),
            format: req.format,
            host: target.host,
            created_at: Some(ts(created_at)),
            secret,
        }))
    }

    async fn list_environment_webhooks(
        &self,
        req: Request<ListEnvironmentWebhooksRequest>,
    ) -> Result<Response<ListEnvironmentWebhooksResponse>, Status> {
        require_admin(&authenticate(&self.pool, &req).await?)?;
        let environment_id = parse_id(&req.into_inner().environment_id, "environment_id")?;
        let rows: Vec<(Uuid, String, String, DateTime<Utc>)> = sqlx::query_as(
            "SELECT id, format, url, created_at FROM environment_webhooks
             WHERE environment_id = $1 ORDER BY created_at, id",
        )
        .bind(environment_id)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        Ok(Response::new(ListEnvironmentWebhooksResponse {
            webhooks: rows
                .into_iter()
                .map(|(id, format, url, created_at)| EnvironmentWebhook {
                    id: id.to_string(),
                    format,
                    host: webhooks::host_of(&url),
                    created_at: Some(ts(created_at)),
                    secret: String::new(),
                })
                .collect(),
        }))
    }

    async fn remove_environment_webhook(
        &self,
        req: Request<EnvironmentWebhookRequest>,
    ) -> Result<Response<RemoveEnvironmentWebhookResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        require_admin(&operator)?;
        let req = req.into_inner();
        let environment_id = parse_id(&req.environment_id, "environment_id")?;
        let id = parse_id(&req.id, "id")?;
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let (url, format): (String, String) = sqlx::query_as(
            "DELETE FROM environment_webhooks WHERE id = $1 AND environment_id = $2 RETURNING url, format",
        )
        .bind(id)
        .bind(environment_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?
        .ok_or_else(|| Status::not_found("no such webhook"))?;
        audit::record(
            &mut *tx,
            audit::Entry {
                actor: &operator.username,
                action: audit::REMOVE_WEBHOOK,
                environment_id: Some(environment_id),
                target_id: Some(id),
                target_name: &webhooks::host_of(&url),
                detail: json!({ "format": format }),
            },
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(Response::new(RemoveEnvironmentWebhookResponse {}))
    }

    async fn test_environment_webhook(
        &self,
        req: Request<EnvironmentWebhookRequest>,
    ) -> Result<Response<TestEnvironmentWebhookResponse>, Status> {
        require_admin(&authenticate(&self.pool, &req).await?)?;
        let req = req.into_inner();
        let environment_id = parse_id(&req.environment_id, "environment_id")?;
        let id = parse_id(&req.id, "id")?;
        let public_url = self.public_url.as_deref().ok_or_else(|| {
            Status::failed_precondition("webhooks need the Server's --public-url")
        })?;
        let (name, url, format, secret): (String, String, String, String) = sqlx::query_as(
            "SELECT e.name, w.url, w.format, w.secret
             FROM environment_webhooks w JOIN environments e ON e.id = w.environment_id
             WHERE w.id = $1 AND w.environment_id = $2",
        )
        .bind(id)
        .bind(environment_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal)?
        .ok_or_else(|| Status::not_found("no such webhook"))?;
        let format =
            Format::parse(&format).ok_or_else(|| Status::internal("bad webhook format"))?;
        let sample = crate::email::Change {
            endpoint_id: Uuid::now_v7(),
            hostname: "sample-endpoint".to_string(),
            kind: NotificationKind::WentOffline,
            last_seen_at: Utc::now(),
            offline_seconds: None,
            detail: None,
        };
        let body = webhooks::payload(format, &name, public_url, &[sample]);
        webhooks::deliver(
            &self.webhook_tls,
            self.webhook_allow_private,
            &url,
            format,
            &secret,
            &body,
        )
        .await
        .map_err(|f| Status::unavailable(format!("webhook test failed: {f}")))?;
        Ok(Response::new(TestEnvironmentWebhookResponse {}))
    }

    async fn who_am_i(
        &self,
        req: Request<WhoAmIRequest>,
    ) -> Result<Response<WhoAmIResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        Ok(Response::new(WhoAmIResponse {
            username: operator.username,
            is_admin: operator.is_admin,
            email: operator.email,
            email_enabled: self.email_enabled,
        }))
    }

    async fn set_operator_email(
        &self,
        req: Request<SetOperatorEmailRequest>,
    ) -> Result<Response<SetOperatorEmailResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let SetOperatorEmailRequest { username, email } = req.into_inner();
        if !operator.is_admin && operator.username != username {
            return Err(Status::permission_denied(
                "only Admins may change another Operator's email address",
            ));
        }
        operators::set_email(&self.pool, &username, &email)
            .await
            .map_err(|e| match e {
                SetEmailError::Invalid(_) => Status::invalid_argument(e.to_string()),
                SetEmailError::EmailTaken(_) => Status::already_exists(e.to_string()),
                SetEmailError::NoSuchOperator(_) => Status::not_found(e.to_string()),
                e => internal(e),
            })?;
        Ok(Response::new(SetOperatorEmailResponse {}))
    }

    async fn list_operators(
        &self,
        req: Request<ListOperatorsRequest>,
    ) -> Result<Response<ListOperatorsResponse>, Status> {
        require_admin(&authenticate(&self.pool, &req).await?)?;
        // Not paged: there are few Operators.
        let rows: Vec<(String, bool, Option<String>, bool, Vec<Uuid>)> = sqlx::query_as(
            "SELECT o.username, o.is_admin, o.email, o.disabled_at IS NOT NULL,
                    coalesce(array_agg(m.environment_id ORDER BY m.environment_id)
                             FILTER (WHERE m.environment_id IS NOT NULL), '{}')
             FROM operators o LEFT JOIN environment_members m ON m.operator_id = o.id
             GROUP BY o.id ORDER BY o.username",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        Ok(Response::new(ListOperatorsResponse {
            operators: rows
                .into_iter()
                .map(|(username, is_admin, email, disabled, ids)| OperatorInfo {
                    username,
                    is_admin,
                    email,
                    disabled,
                    environment_ids: ids.iter().map(Uuid::to_string).collect(),
                })
                .collect(),
        }))
    }

    async fn set_admin(
        &self,
        req: Request<SetAdminRequest>,
    ) -> Result<Response<SetAdminResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        require_admin(&operator)?;
        let SetAdminRequest { username, is_admin } = req.into_inner();
        operators::set_admin(&self.pool, &operator.username, &username, is_admin)
            .await
            .map_err(|e| match e {
                SetAdminError::NoSuchOperator(_) => Status::not_found(e.to_string()),
                SetAdminError::LastAdmin => Status::failed_precondition(e.to_string()),
                e => internal(e),
            })?;
        Ok(Response::new(SetAdminResponse {}))
    }

    async fn disable_operator(
        &self,
        req: Request<DisableOperatorRequest>,
    ) -> Result<Response<DisableOperatorResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        require_admin(&operator)?;
        let DisableOperatorRequest { username } = req.into_inner();
        set_disabled(&self.pool, &operator.username, &username, true).await?;
        Ok(Response::new(DisableOperatorResponse {}))
    }

    async fn enable_operator(
        &self,
        req: Request<EnableOperatorRequest>,
    ) -> Result<Response<EnableOperatorResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        require_admin(&operator)?;
        let EnableOperatorRequest { username } = req.into_inner();
        set_disabled(&self.pool, &operator.username, &username, false).await?;
        Ok(Response::new(EnableOperatorResponse {}))
    }

    async fn change_password(
        &self,
        req: Request<ChangePasswordRequest>,
    ) -> Result<Response<ChangePasswordResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        let ChangePasswordRequest {
            current_password,
            new_password,
        } = req.into_inner();
        operators::change_password(
            &self.pool,
            &operator.username,
            operator.id,
            &current_password,
            &new_password,
            &operator.token_hash,
        )
        .await
        .map_err(|e| match e {
            ChangePasswordError::WrongPassword
            | ChangePasswordError::New(HashPasswordError::TooShort) => {
                Status::invalid_argument(e.to_string())
            }
            e => internal(e),
        })?;
        Ok(Response::new(ChangePasswordResponse {}))
    }

    async fn reset_password(
        &self,
        req: Request<ResetPasswordRequest>,
    ) -> Result<Response<ResetPasswordResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        require_admin(&operator)?;
        let ResetPasswordRequest {
            username,
            new_password,
        } = req.into_inner();
        operators::reset_password(&self.pool, &operator.username, &username, &new_password)
            .await
            .map_err(|e| match e {
                ResetPasswordError::NoSuchOperator(_) => Status::not_found(e.to_string()),
                ResetPasswordError::New(HashPasswordError::TooShort) => {
                    Status::invalid_argument(e.to_string())
                }
                e => internal(e),
            })?;
        Ok(Response::new(ResetPasswordResponse {}))
    }

    async fn add_environment_member(
        &self,
        req: Request<EnvironmentMemberRequest>,
    ) -> Result<Response<EnvironmentMemberResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        require_admin(&operator)?;
        let req = req.into_inner();
        let environment_id = parse_id(&req.environment_id, "environment_id")?;
        let operator_id = self.member_ids(environment_id, &req.username).await?;
        let mut tx = self.pool.begin().await.map_err(internal)?;
        sqlx::query(
            "INSERT INTO environment_members (environment_id, operator_id) VALUES ($1, $2)
             ON CONFLICT DO NOTHING",
        )
        .bind(environment_id)
        .bind(operator_id)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        let name: String = sqlx::query_scalar("SELECT name FROM environments WHERE id = $1")
            .bind(environment_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(internal)?;
        audit::record(
            &mut *tx,
            audit::Entry {
                actor: &operator.username,
                action: audit::ADD_ENVIRONMENT_MEMBER,
                environment_id: Some(environment_id),
                target_id: Some(operator_id),
                target_name: &req.username,
                detail: json!({ "username": req.username, "environment": name }),
            },
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(Response::new(EnvironmentMemberResponse {}))
    }

    async fn remove_environment_member(
        &self,
        req: Request<EnvironmentMemberRequest>,
    ) -> Result<Response<EnvironmentMemberResponse>, Status> {
        let operator = authenticate(&self.pool, &req).await?;
        require_admin(&operator)?;
        let req = req.into_inner();
        let environment_id = parse_id(&req.environment_id, "environment_id")?;
        let operator_id = self.member_ids(environment_id, &req.username).await?;
        let mut tx = self.pool.begin().await.map_err(internal)?;
        sqlx::query(
            "DELETE FROM environment_members WHERE environment_id = $1 AND operator_id = $2",
        )
        .bind(environment_id)
        .bind(operator_id)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        let name: String = sqlx::query_scalar("SELECT name FROM environments WHERE id = $1")
            .bind(environment_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(internal)?;
        audit::record(
            &mut *tx,
            audit::Entry {
                actor: &operator.username,
                action: audit::REMOVE_ENVIRONMENT_MEMBER,
                environment_id: Some(environment_id),
                target_id: Some(operator_id),
                target_name: &req.username,
                detail: json!({ "username": req.username, "environment": name }),
            },
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(Response::new(EnvironmentMemberResponse {}))
    }
}

async fn endpoint_tag_audit(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    action: &'static str,
    actor: &str,
    id: Uuid,
    tag: &str,
) -> Result<(), Status> {
    let (environment_id, hostname): (Uuid, String) =
        sqlx::query_as("SELECT environment_id, hostname FROM endpoints WHERE id = $1")
            .bind(id)
            .fetch_one(&mut **tx)
            .await
            .map_err(internal)?;
    audit::record(
        &mut **tx,
        audit::Entry {
            actor,
            action,
            environment_id: Some(environment_id),
            target_id: Some(id),
            target_name: &hostname,
            detail: json!({ "tag": tag }),
        },
    )
    .await
    .map_err(internal)
}

async fn set_disabled(
    pool: &PgPool,
    actor: &str,
    username: &str,
    disabled: bool,
) -> Result<(), Status> {
    operators::set_disabled(pool, actor, username, disabled)
        .await
        .map_err(|e| match e {
            SetAdminError::NoSuchOperator(_) => Status::not_found(e.to_string()),
            SetAdminError::LastAdmin => Status::failed_precondition(e.to_string()),
            e => internal(e),
        })
}

fn require_admin(operator: &Operator) -> Result<(), Status> {
    if operator.is_admin {
        Ok(())
    } else {
        Err(Status::permission_denied("only Admins may do this"))
    }
}

/// Environment columns plus its alert recipients' usernames.
const ENVIRONMENT_SELECT: &str =
    "SELECT e.id, e.name, e.created_at, e.owner, e.offline_threshold_minutes,
        ARRAY(SELECT o.username::text FROM environment_alert_recipients r
              JOIN operators o ON o.id = r.operator_id
              WHERE r.environment_id = e.id ORDER BY o.username),
        ARRAY(SELECT r.dashboard FROM environment_alert_recipients r
              JOIN operators o ON o.id = r.operator_id
              WHERE r.environment_id = e.id ORDER BY o.username),
        ARRAY(SELECT r.email FROM environment_alert_recipients r
              JOIN operators o ON o.id = r.operator_id
              WHERE r.environment_id = e.id ORDER BY o.username),
        ARRAY[e.cpu_threshold_percent, e.memory_threshold_percent, e.disk_threshold_percent],
        e.watched_services
     FROM environments e";
type EnvironmentRow = (
    Uuid,
    String,
    DateTime<Utc>,
    Option<String>,
    i32,
    Vec<String>,
    Vec<bool>,
    Vec<bool>,
    Vec<i32>,
    Vec<String>,
);

fn environment(
    (
        id,
        name,
        created_at,
        owner,
        minutes,
        usernames,
        dashboards,
        emails,
        percents,
        watched_services,
    ): EnvironmentRow,
) -> Environment {
    let percent = |i: usize| percents.get(i).copied().unwrap_or(0) as u32;
    Environment {
        id: id.to_string(),
        name,
        created_at: Some(ts(created_at)),
        owner: owner.unwrap_or_default(),
        offline_threshold_minutes: minutes as u32,
        cpu_threshold_percent: percent(0),
        memory_threshold_percent: percent(1),
        disk_threshold_percent: percent(2),
        watched_services,
        alert_recipients: usernames
            .into_iter()
            .zip(dashboards)
            .zip(emails)
            .map(|((username, dashboard), email)| AlertRecipient {
                username,
                dashboard,
                email,
            })
            .collect(),
    }
}

/// Checks an Update policy and returns its start time.
fn validate_update_policy(p: &UpdatePolicy) -> Result<chrono::NaiveTime, Status> {
    let bad = Status::invalid_argument;
    let start = update_window::parse_start_time(&p.start_time)
        .ok_or_else(|| bad("start time must be HH:MM"))?;
    if !(1..=8).contains(&p.length_hours) {
        return Err(bad("window length must be 1 to 8 hours"));
    }
    let mut seen = [false; 8];
    for &d in &p.days {
        if !(1..=7).contains(&d) || std::mem::replace(&mut seen[d as usize], true) {
            return Err(bad(
                "days must be distinct weekdays 1 (Monday) to 7 (Sunday)",
            ));
        }
    }
    if p.enabled && p.days.is_empty() {
        return Err(bad("an enabled policy needs at least one day"));
    }
    if UpdateSelection::try_from(p.selection).map_or(true, |s| s == UpdateSelection::Unspecified) {
        return Err(bad("selection must be set"));
    }
    if UpdateRebootPolicy::try_from(p.reboot).map_or(true, |r| r == UpdateRebootPolicy::Unspecified)
    {
        return Err(bad("reboot must be set"));
    }
    if p.timezone.parse::<chrono_tz::Tz>().is_err() {
        return Err(bad("timezone must be an IANA name"));
    }
    for v in [p.behind_days, p.behind_windows, p.stale_days] {
        if !(1..=3650).contains(&v) {
            return Err(bad("compliance thresholds must be 1 to 3650"));
        }
    }
    Ok(start)
}

fn update_policy_json(p: &UpdatePolicy) -> serde_json::Value {
    serde_json::json!({
        "enabled": p.enabled, "days": p.days, "start_time": p.start_time,
        "length_hours": p.length_hours, "selection": p.selection, "reboot": p.reboot,
        "timezone": p.timezone, "behind_days": p.behind_days,
        "behind_windows": p.behind_windows, "stale_days": p.stale_days,
    })
}

type UpdatePolicyRow = (
    bool,
    Vec<i16>,
    chrono::NaiveTime,
    i16,
    i16,
    i16,
    String,
    i32,
    i32,
    i32,
);

/// The stored policy, or the defaults when the Environment has none.
async fn load_update_policy<'e>(
    db: impl sqlx::PgExecutor<'e>,
    id: Uuid,
) -> Result<UpdatePolicy, sqlx::Error> {
    let row: Option<UpdatePolicyRow> = sqlx::query_as(
        "SELECT enabled, days, start_time, length_hours, selection, reboot, timezone,
                behind_days, behind_windows, stale_days
         FROM update_policies WHERE environment_id = $1",
    )
    .bind(id)
    .fetch_optional(db)
    .await?;
    Ok(match row {
        Some((enabled, days, start, hours, selection, reboot, timezone, n, k, m)) => UpdatePolicy {
            enabled,
            days: days.into_iter().map(|d| d as u32).collect(),
            start_time: start.format("%H:%M").to_string(),
            length_hours: hours as u32,
            selection: selection.into(),
            reboot: reboot.into(),
            timezone,
            behind_days: n as u32,
            behind_windows: k as u32,
            stale_days: m as u32,
        },
        None => UpdatePolicy {
            enabled: false,
            days: Vec::new(),
            start_time: "00:00".into(),
            length_hours: 1,
            selection: UpdateSelection::All.into(),
            reboot: UpdateRebootPolicy::IfRequired.into(),
            timezone: "UTC".into(),
            behind_days: 14,
            behind_windows: 2,
            stale_days: 7,
        },
    })
}

/// An offline threshold is 5 minutes to 30 days.
/// A resource Alert threshold: 50..=99 percent, or 0 for off.
fn percent(p: u32) -> Result<i32, Status> {
    if p == 0 || (50..=99).contains(&p) {
        Ok(p as i32)
    } else {
        Err(Status::invalid_argument(
            "resource thresholds must be 50 to 99 percent, or 0 for off",
        ))
    }
}

fn threshold(minutes: u32) -> Result<i32, Status> {
    if (5..=43_200).contains(&minutes) {
        Ok(minutes as i32)
    } else {
        Err(Status::invalid_argument(
            "offline threshold must be 5 to 43200 minutes",
        ))
    }
}

/// Alert columns with its Endpoint, Environment, latest Inventory and latest action note.
const ALERT_SELECT: &str = "SELECT a.id, a.endpoint_id, e.hostname, e.environment_id, env.name,
        (SELECT i.inventory FROM inventories i WHERE i.endpoint_id = e.id
         ORDER BY i.received_at DESC, i.id DESC LIMIT 1),
        a.severity, a.kind, a.last_seen_at, a.opened_at, a.resolved_at, a.snoozed_until,
        (SELECT x.text FROM alert_actions x WHERE x.alert_id = a.id ORDER BY x.id DESC LIMIT 1),
        a.detail
     FROM alerts a
     JOIN endpoints e ON e.id = a.endpoint_id
     JOIN environments env ON env.id = e.environment_id";
/// Not snoozed: never, or the snooze has lapsed.
const UNSNOOZED: &str = "(a.snoozed_until IS NULL OR a.snoozed_until <= now())";

/// The Endpoint's Environment is one of the Operator's, whose id is parameter `$op`.
fn accessible(op: u8) -> String {
    format!(
        "e.environment_id IN (SELECT environment_id FROM environment_members WHERE operator_id = ${op})"
    )
}

type AlertRow = (
    Uuid,
    Uuid,
    String,
    Uuid,
    String,
    Option<Vec<u8>>,
    i16,
    i16,
    DateTime<Utc>,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
    Option<DateTime<Utc>>,
    Option<String>,
    Option<String>,
);

fn alert(
    (
        id,
        endpoint_id,
        hostname,
        environment_id,
        environment_name,
        inventory,
        severity,
        kind,
        last_seen_at,
        opened_at,
        resolved_at,
        snoozed_until,
        last_action,
        detail,
    ): AlertRow,
) -> Alert {
    Alert {
        id: id.to_string(),
        endpoint_id: endpoint_id.to_string(),
        message: match kind {
            2 => format!(
                "{hostname} is Behind on Updates: a security Update has been pending too long, or the Update list is stale."
            ),
            3 => format!(
                "{hostname} has not come back since its reboot, and did not return within 30 minutes."
            ),
            4 => format!("{hostname} has high CPU: {}.", detail.unwrap_or_default()),
            5 => format!("{hostname} has high memory use: {}.", detail.unwrap_or_default()),
            6 => format!("{hostname} is almost out of disk space: {}.", detail.unwrap_or_default()),
            7 => format!("{hostname}: service {} is not running.", detail.unwrap_or_default()),
            _ => format!(
                "{hostname} has been offline since {}",
                last_seen_at.format("%Y-%m-%d %H:%M UTC")
            ),
        },
        hostname,
        environment_id: environment_id.to_string(),
        environment_name,
        agent_version: inventory
            .and_then(|b| Inventory::decode(b.as_slice()).ok())
            .map(|i| i.agent_version)
            .unwrap_or_default(),
        kind: kind.into(),
        severity: severity.into(),
        opened_at: Some(ts(opened_at)),
        resolved_at: resolved_at.map(ts),
        snoozed_until: snoozed_until.map(ts),
        last_action,
    }
}

type NotificationRow = (
    Uuid,
    String,
    Uuid,
    i16,
    DateTime<Utc>,
    Option<i64>,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
    Option<String>,
    String,
);

/// Most Tags an Endpoint can have.
const MAX_TAGS: i64 = 20;

/// Endpoint columns, its alert settings and latest Inventory (encoded), if any.
const ENDPOINT_SELECT: &str =
    "SELECT e.id, e.environment_id, e.hostname, e.paired_at, e.last_seen_at,
        e.revoked_at IS NOT NULL,
        (SELECT i.inventory FROM inventories i WHERE i.endpoint_id = e.id
         ORDER BY i.received_at DESC, i.id DESC LIMIT 1),
        e.alerts_enabled, e.offline_threshold_minutes,
        ARRAY[e.cpu_threshold_percent, e.memory_threshold_percent, e.disk_threshold_percent],
        EXISTS (SELECT 1 FROM alerts a WHERE a.endpoint_id = e.id AND a.resolved_at IS NULL),
        e.boot_time, e.reboot_required, e.reboot_required_since, e.agent_version, e.agent_target
     FROM endpoints e";
/// Whether the Endpoint has a Compliance: not Revoked and not macOS.
fn tracked(e: &Endpoint) -> bool {
    !e.revoked
        && e.inventory
            .as_ref()
            .and_then(|i| i.os.as_ref())
            .map(|o| o.family.as_str())
            != Some("macos")
}

type EndpointRow = (
    Uuid,
    Uuid,
    String,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
    bool,
    Option<Vec<u8>>,
    bool,
    Option<i32>,
    // The CPU, memory and disk threshold overrides.
    Vec<Option<i32>>,
    bool,
    Option<DateTime<Utc>>,
    Option<i16>,
    Option<DateTime<Utc>>,
    String,
    String,
);

const COMMAND_SELECT: &str = "SELECT id, endpoint_id, endpoint_hostname, operator_username,
        interpreter, script, timeout_seconds, status, created_at, exit_code, stdout, stderr,
        truncated, timed_out, started_at, finished_at, batch_id, script_name
     FROM commands";

#[derive(sqlx::FromRow)]
struct CommandRow {
    id: Uuid,
    endpoint_id: Uuid,
    endpoint_hostname: String,
    operator_username: String,
    interpreter: i16,
    script: String,
    timeout_seconds: i32,
    status: i16,
    created_at: DateTime<Utc>,
    exit_code: Option<i32>,
    stdout: Option<Vec<u8>>,
    stderr: Option<Vec<u8>>,
    truncated: Option<bool>,
    timed_out: Option<bool>,
    started_at: Option<DateTime<Utc>>,
    finished_at: Option<DateTime<Utc>>,
    batch_id: Option<Uuid>,
    script_name: Option<String>,
}

fn command_from_row(r: CommandRow) -> CommandRecord {
    let completed = r.status == CommandStatus::Completed as i16;
    CommandRecord {
        id: r.id.to_string(),
        endpoint_id: r.endpoint_id.to_string(),
        endpoint_hostname: r.endpoint_hostname,
        operator_username: r.operator_username,
        interpreter: r.interpreter.into(),
        script: r.script,
        timeout_seconds: r.timeout_seconds.try_into().unwrap_or(0),
        status: r.status.into(),
        created_at: Some(ts(r.created_at)),
        result: completed.then(|| CommandResult {
            id: r.id.to_string(),
            exit_code: r.exit_code,
            stdout: r.stdout.unwrap_or_default(),
            stderr: r.stderr.unwrap_or_default(),
            truncated: r.truncated.unwrap_or(false),
            timed_out: r.timed_out.unwrap_or(false),
            started_at: r.started_at.map(ts),
            finished_at: r.finished_at.map(ts),
        }),
        batch_id: r.batch_id.map(|b| b.to_string()).unwrap_or_default(),
        script_name: r.script_name.unwrap_or_default(),
    }
}

const SCRIPT_COLUMNS: &str =
    "name, interpreter, body, timeout_seconds, created_by, created_at, updated_at";

#[derive(sqlx::FromRow)]
struct ScriptRow {
    name: String,
    interpreter: i16,
    body: String,
    timeout_seconds: i32,
    created_by: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

fn script_from_row(r: ScriptRow) -> Script {
    Script {
        name: r.name,
        interpreter: r.interpreter.into(),
        body: r.body,
        timeout_seconds: r.timeout_seconds.try_into().unwrap_or(0),
        created_by: r.created_by,
        created_at: Some(ts(r.created_at)),
        updated_at: Some(ts(r.updated_at)),
    }
}

fn validate_script_name(name: &str) -> Result<(), Status> {
    if name.is_empty() || name.chars().count() > 64 {
        return Err(Status::invalid_argument("name must be 1 to 64 characters"));
    }
    Ok(())
}

/// Script audit entries have no Environment, so only Admins see them. The body is never logged.
async fn record_script_audit(
    tx: &mut sqlx::PgConnection,
    operator: &Operator,
    action: &'static str,
    name: &str,
    interpreter: Interpreter,
) -> Result<(), Status> {
    audit::record(
        tx,
        audit::Entry {
            actor: &operator.username,
            action,
            environment_id: None,
            target_id: None,
            target_name: name,
            detail: json!({ "name": name, "interpreter": interpreter.as_str_name() }),
        },
    )
    .await
    .map_err(internal)
}

/// What a run request resolves to: inline settings, or a saved Script's.
struct ResolvedRun {
    interpreter: Interpreter,
    script: String,
    timeout_seconds: u32,
    script_name: Option<String>,
}

/// The fields `RunCommandRequest` and `RunCommandBatchRequest` share.
trait RunRequest {
    fn fields(&self) -> (i32, &str, u32, &str);
}

impl RunRequest for RunCommandRequest {
    fn fields(&self) -> (i32, &str, u32, &str) {
        (
            self.interpreter,
            &self.script,
            self.timeout_seconds,
            &self.script_name,
        )
    }
}

impl RunRequest for RunCommandBatchRequest {
    fn fields(&self) -> (i32, &str, u32, &str) {
        (
            self.interpreter,
            &self.script,
            self.timeout_seconds,
            &self.script_name,
        )
    }
}

impl OperatorApi {
    /// The resolved Environment filter and the escaped LIKE pattern of a software search.
    async fn software_filter(
        &self,
        operator: &Operator,
        environment: &str,
        name: &str,
    ) -> Result<(Option<Uuid>, String), Status> {
        let environment = environment.trim();
        // Same NOT_FOUND whether the Environment is missing or out of reach.
        let environment_id: Option<Uuid> = if environment.is_empty() {
            None
        } else {
            Some(
                sqlx::query_scalar(
                    "SELECT id FROM environments
                     WHERE (id::text = lower($1) OR name = $1)
                       AND ($2 OR id IN (SELECT environment_id FROM environment_members WHERE operator_id = $3))
                     ORDER BY id::text = lower($1) DESC LIMIT 1",
                )
                .bind(environment)
                .bind(operator.is_admin)
                .bind(operator.id)
                .fetch_optional(&self.pool)
                .await
                .map_err(internal)?
                .ok_or_else(|| Status::not_found("no such Environment"))?,
            )
        };
        let pattern = name
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        Ok((environment_id, pattern))
    }

    /// Exactly one of an inline script or a Script name; a nonzero timeout overrides the Script's.
    async fn resolve_run(&self, req: &impl RunRequest) -> Result<ResolvedRun, Status> {
        let (interpreter, script, timeout, name) = req.fields();
        if name.is_empty() {
            if script.is_empty() {
                return Err(Status::invalid_argument("give a script or a script_name"));
            }
            let (interpreter, timeout_seconds) = validate_command(interpreter, script, timeout)?;
            return Ok(ResolvedRun {
                interpreter,
                script: script.into(),
                timeout_seconds,
                script_name: None,
            });
        }
        if !script.is_empty() || interpreter != 0 {
            return Err(Status::invalid_argument(
                "give either a script or a script_name, not both",
            ));
        }
        let (interpreter, body, script_timeout): (i16, String, i32) = sqlx::query_as(
            "SELECT interpreter, body, timeout_seconds FROM scripts WHERE name = $1",
        )
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal)?
        .ok_or_else(|| Status::not_found("no such Script"))?;
        let timeout = if timeout == 0 {
            script_timeout.try_into().unwrap_or(0)
        } else {
            timeout
        };
        let (interpreter, timeout_seconds) = validate_command(interpreter.into(), &body, timeout)?;
        Ok(ResolvedRun {
            interpreter,
            script: body,
            timeout_seconds,
            script_name: Some(name.into()),
        })
    }
}

/// The interpreter, script size and timeout checks shared by `run_command` and
/// `run_command_batch`; returns the interpreter and the timeout with the default applied.
fn validate_command(
    interpreter: i32,
    script: &str,
    timeout_seconds: u32,
) -> Result<(Interpreter, u32), Status> {
    let interpreter = Interpreter::try_from(interpreter)
        .ok()
        .filter(|i| *i != Interpreter::Unspecified)
        .ok_or_else(|| Status::invalid_argument("interpreter is required"))?;
    if script.len() > MAX_SCRIPT_BYTES {
        return Err(Status::invalid_argument("script is larger than 64 KiB"));
    }
    let timeout_seconds = match timeout_seconds {
        0 => DEFAULT_COMMAND_TIMEOUT_SECS,
        t if t > MAX_COMMAND_TIMEOUT_SECS => {
            return Err(Status::invalid_argument("timeout_seconds is above 3600"))
        }
        t => t,
    };
    Ok((interpreter, timeout_seconds))
}

const AGENT_UPDATE_SELECT: &str = "SELECT id, endpoint_id, endpoint_hostname, operator_username,
        from_version, version, target, status, error, created_at, finished_at
     FROM agent_updates";

#[derive(sqlx::FromRow)]
struct AgentUpdateRow {
    id: Uuid,
    endpoint_id: Uuid,
    endpoint_hostname: String,
    operator_username: String,
    from_version: String,
    version: String,
    target: String,
    status: i16,
    error: String,
    created_at: DateTime<Utc>,
    finished_at: Option<DateTime<Utc>>,
}

fn agent_update_from_row(r: AgentUpdateRow) -> AgentUpdateRecord {
    AgentUpdateRecord {
        id: r.id.to_string(),
        endpoint_id: r.endpoint_id.to_string(),
        endpoint_hostname: r.endpoint_hostname,
        operator_username: r.operator_username,
        from_version: r.from_version,
        version: r.version,
        target: r.target,
        status: i32::from(r.status),
        error: r.error,
        created_at: Some(ts(r.created_at)),
        finished_at: r.finished_at.map(ts),
    }
}

const UPDATE_INSTALL_SELECT: &str = "SELECT id, endpoint_id, endpoint_hostname, operator_username,
        selection, reboot, status, created_at, started_at, finished_at, results,
        updates_regular, updates_security, reboot_state, reboot_state_at, reboot_error, held
     FROM update_installs";

#[derive(sqlx::FromRow)]
struct UpdateInstallRow {
    id: Uuid,
    endpoint_id: Uuid,
    endpoint_hostname: String,
    operator_username: String,
    selection: i16,
    reboot: i16,
    status: i16,
    created_at: DateTime<Utc>,
    started_at: Option<DateTime<Utc>>,
    finished_at: Option<DateTime<Utc>>,
    results: serde_json::Value,
    updates_regular: Option<i32>,
    updates_security: Option<i32>,
    reboot_state: i16,
    reboot_state_at: Option<DateTime<Utc>>,
    reboot_error: Option<String>,
    held: Vec<String>,
}

fn update_install_from_row(r: UpdateInstallRow) -> UpdateInstallRecord {
    let results = r.results.as_array().map(Vec::as_slice).unwrap_or_default();
    UpdateInstallRecord {
        id: r.id.to_string(),
        endpoint_id: r.endpoint_id.to_string(),
        endpoint_hostname: r.endpoint_hostname,
        operator_username: r.operator_username,
        selection: r.selection.into(),
        reboot: r.reboot.into(),
        reboot_state: r.reboot_state.into(),
        reboot_state_at: r.reboot_state_at.map(ts),
        reboot_error: r.reboot_error.unwrap_or_default(),
        held: r.held,
        status: r.status.into(),
        created_at: Some(ts(r.created_at)),
        started_at: r.started_at.map(ts),
        finished_at: r.finished_at.map(ts),
        results: results
            .iter()
            .map(|v| UpdateResult {
                package: v["package"].as_str().unwrap_or_default().into(),
                status: v["status"].as_i64().unwrap_or_default() as i32,
                exit_code: v["exit_code"].as_i64().map(|c| c as i32),
            })
            .collect(),
        updates: r.finished_at.map(|_| UpdateStatus {
            regular: r.updates_regular.map(|n| n as u32),
            security: r.updates_security.map(|n| n as u32),
        }),
    }
}

/// (time, cpu, memory used, memory total, disks, interfaces) from samples or sample_rollups.
type SampleRow = (
    DateTime<Utc>,
    f32,
    i64,
    i64,
    serde_json::Value,
    serde_json::Value,
);

/// Rollup JSON names averaged fields `*_avg`; raw Samples use the plain names.
fn sample_from_row(r: &SampleRow, raw: bool) -> Sample {
    let field = |v: &serde_json::Value, name: &str| {
        let key = if raw {
            name.to_owned()
        } else {
            format!("{name}_avg")
        };
        v.get(&key).and_then(serde_json::Value::as_u64).unwrap_or(0)
    };
    let items = |v: &serde_json::Value| v.as_array().cloned().unwrap_or_default();
    let name = |v: &serde_json::Value| {
        v.get("name")
            .and_then(|n| n.as_str())
            .unwrap_or("")
            .to_owned()
    };
    Sample {
        collected_at: Some(ts(r.0)),
        cpu_usage_percent: r.1,
        memory_used_bytes: r.2.try_into().unwrap_or(0),
        memory_total_bytes: r.3.try_into().unwrap_or(0),
        disks: items(&r.4)
            .iter()
            .map(|d| DiskSample {
                name: name(d),
                // Rollups keep the maximum used space, not an average.
                used_bytes: d
                    .get(if raw { "used_bytes" } else { "used_bytes_max" })
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0),
                read_bytes_per_sec: field(d, "read_bytes_per_sec"),
                write_bytes_per_sec: field(d, "write_bytes_per_sec"),
            })
            .collect(),
        interfaces: items(&r.5)
            .iter()
            .map(|i| InterfaceSample {
                name: name(i),
                rx_bytes_per_sec: field(i, "rx_bytes_per_sec"),
                tx_bytes_per_sec: field(i, "tx_bytes_per_sec"),
                link_speed_bps: i.get("link_speed_bps").and_then(serde_json::Value::as_u64),
            })
            .collect(),
        services: Vec::new(),
    }
}

fn no_endpoint() -> Status {
    Status::not_found("no such Endpoint")
}

fn from_ts(t: prost_types::Timestamp) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(t.seconds, u32::try_from(t.nanos).ok()?)
}

pub(crate) const HOLD_SELECT: &str = "SELECT id, environment_id, endpoint_id, os, match_pattern, note, expires_at, created_by, created_at, ended_at FROM holds";

pub(crate) type HoldRow = (
    Uuid,
    Uuid,
    Option<Uuid>,
    i16,
    String,
    String,
    Option<DateTime<Utc>>,
    String,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
);

pub(crate) fn hold_from_row(r: HoldRow) -> Hold {
    Hold {
        id: r.0.to_string(),
        environment_id: r.1.to_string(),
        endpoint_id: r.2.map(|e| e.to_string()),
        os: i32::from(r.3),
        r#match: r.4,
        note: r.5,
        expires_at: r.6.map(ts),
        created_by: r.7,
        created_at: Some(ts(r.8)),
        ended_at: r.9.map(ts),
    }
}

impl OperatorApi {
    /// The Environment and optional Endpoint a Hold request names (exactly one is given), after
    /// the access check.
    async fn hold_scope(
        &self,
        operator: &Operator,
        environment_id: Option<String>,
        endpoint_id: Option<String>,
    ) -> Result<(Uuid, Option<Uuid>), Status> {
        match (environment_id, endpoint_id) {
            (Some(env), None) => {
                let env = parse_id(&env, "environment_id")?;
                self.require_environment(operator, env).await?;
                let exists: bool =
                    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM environments WHERE id = $1)")
                        .bind(env)
                        .fetch_one(&self.pool)
                        .await
                        .map_err(internal)?;
                if !exists {
                    return Err(Status::not_found("no such Environment"));
                }
                Ok((env, None))
            }
            (None, Some(ep)) => {
                let ep = parse_id(&ep, "endpoint_id")?;
                self.require_endpoint(operator, ep).await?;
                let env = sqlx::query_scalar("SELECT environment_id FROM endpoints WHERE id = $1")
                    .bind(ep)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(internal)?
                    .ok_or_else(no_endpoint)?;
                Ok((env, Some(ep)))
            }
            _ => Err(Status::invalid_argument(
                "give exactly one of environment_id and endpoint_id",
            )),
        }
    }

    /// The Hold, if it is in one of the Operator's Environments (or they are an Admin).
    async fn hold(&self, operator: &Operator, id: Uuid) -> Result<Hold, Status> {
        sqlx::query_as::<_, HoldRow>(&format!(
            "{HOLD_SELECT} WHERE id = $1 AND ($2 OR environment_id IN
             (SELECT environment_id FROM environment_members WHERE operator_id = $3))"
        ))
        .bind(id)
        .bind(operator.is_admin)
        .bind(operator.id)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal)?
        .map(hold_from_row)
        .ok_or_else(|| Status::not_found("no such Hold"))
    }

    /// One Endpoint with compliance and Tags filled, as the mutating Endpoint calls return it.
    async fn endpoint_response(&self, id: Uuid) -> Result<Response<Endpoint>, Status> {
        let row: EndpointRow = sqlx::query_as(&format!("{ENDPOINT_SELECT} WHERE e.id = $1"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?
            .ok_or_else(no_endpoint)?;
        let mut endpoint = [self.endpoint(row)];
        self.fill_compliance(&mut endpoint).await?;
        let [endpoint] = endpoint;
        Ok(Response::new(endpoint))
    }

    /// Fills Tags (one query) and sets `compliance` on every tracked (not Revoked, not macOS) Endpoint, from stored data.
    async fn fill_compliance(&self, endpoints: &mut [Endpoint]) -> Result<(), Status> {
        let ids: Vec<Uuid> = endpoints.iter().filter_map(|e| e.id.parse().ok()).collect();
        let tags: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT endpoint_id, tag FROM endpoint_tags WHERE endpoint_id = ANY($1) ORDER BY tag",
        )
        .bind(&ids)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        for (id, tag) in tags {
            if let Some(e) = endpoints.iter_mut().find(|e| e.id == id.to_string()) {
                e.tags.push(tag);
            }
        }
        let ids: Vec<Uuid> = endpoints
            .iter()
            .filter(|e| tracked(e))
            .filter_map(|e| e.id.parse().ok())
            .collect();
        if ids.is_empty() {
            return Ok(());
        }
        let mut computed = compliance::load(&self.pool, &ids, Utc::now())
            .await
            .map_err(internal)?;
        for e in endpoints.iter_mut().filter(|e| tracked(e)) {
            if let Ok(id) = e.id.parse::<Uuid>() {
                e.compliance = computed.remove(&id);
            }
        }
        self.fill_scheduled_patching(endpoints, &ids).await
    }

    /// Sets `scheduled_patching` on the Endpoints in `ids` (the tracked ones).
    async fn fill_scheduled_patching(
        &self,
        endpoints: &mut [Endpoint],
        ids: &[Uuid],
    ) -> Result<(), Status> {
        let runs: Vec<(Uuid, DateTime<Utc>, i16, Option<i16>)> = sqlx::query_as(
            "SELECT DISTINCT ON (r.endpoint_id) r.endpoint_id, r.window_start, r.state, i.status
             FROM update_policy_runs r LEFT JOIN update_installs i ON i.id = r.update_install_id
             WHERE r.endpoint_id = ANY($1) ORDER BY r.endpoint_id, r.window_start DESC",
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        let mut runs: std::collections::HashMap<_, _> =
            runs.into_iter().map(|r| (r.0, (r.1, r.2, r.3))).collect();
        let mut policies = std::collections::HashMap::new();
        let now = Utc::now();
        for e in endpoints.iter_mut() {
            let Ok(id) = e.id.parse::<Uuid>() else {
                continue;
            };
            if !ids.contains(&id) {
                continue;
            }
            let Ok(env) = e.environment_id.parse::<Uuid>() else {
                continue;
            };
            if let std::collections::hash_map::Entry::Vacant(v) = policies.entry(env) {
                v.insert(
                    load_update_policy(&self.pool, env)
                        .await
                        .map_err(internal)?,
                );
            }
            let policy = &policies[&env];
            // An unparseable Inventory timezone falls back to the policy's, as the scheduler does.
            let tz = e
                .inventory
                .as_ref()
                .map(|i| i.timezone.as_str())
                .filter(|t| t.parse::<chrono_tz::Tz>().is_ok());
            let window = |w: update_window::Window| ScheduledWindow {
                start: Some(ts(w.start)),
                end: Some(ts(w.end)),
            };
            let current = update_window::window_containing(policy, tz, now);
            let next = update_window::next_window(policy, tz, now);
            e.scheduled_patching = Some(ScheduledPatching {
                timezone: tz.unwrap_or(&policy.timezone).to_string(),
                policy_enabled: policy.enabled,
                current_window: current.map(window),
                next_window: next.map(window),
                last_run: runs
                    .remove(&id)
                    .map(|(start, state, status)| LastScheduledRun {
                        window_start: Some(ts(start)),
                        state: state as i32,
                        install_status: status.map(i32::from),
                    }),
            });
        }
        Ok(())
    }
}

/// The Environment's Holds, plus the Endpoint's own when given; oldest first.
pub(crate) async fn holds_for(
    pool: &PgPool,
    environment_id: Uuid,
    endpoint_id: Option<Uuid>,
    include_ended: bool,
) -> sqlx::Result<Vec<Hold>> {
    let rows = sqlx::query_as::<_, HoldRow>(&format!(
        "{HOLD_SELECT} WHERE environment_id = $1 AND (endpoint_id IS NULL OR endpoint_id = $2)
         AND ($3 OR (ended_at IS NULL AND (expires_at IS NULL OR expires_at > now())))
         ORDER BY created_at, id"
    ))
    .bind(environment_id)
    .bind(endpoint_id)
    .bind(include_ended)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(hold_from_row).collect())
}

type TokenRow = (Uuid, Uuid, DateTime<Utc>, DateTime<Utc>, bool);

impl OperatorApi {
    /// Admins reach every Environment; other Operators only those they belong to. Admins skip
    /// the lookup, so callers still report a missing id themselves.
    async fn require_environment(&self, operator: &Operator, id: Uuid) -> Result<(), Status> {
        if operator.is_admin {
            return Ok(());
        }
        let (exists, member): (bool, bool) = sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM environments WHERE id = $1),
                    EXISTS (SELECT 1 FROM environment_members WHERE environment_id = $1 AND operator_id = $2)",
        )
        .bind(id)
        .bind(operator.id)
        .fetch_one(&self.pool)
        .await
        .map_err(internal)?;
        match (exists, member) {
            (_, true) => Ok(()),
            (true, false) => Err(Status::permission_denied(
                "not a member of that Environment",
            )),
            (false, _) => Err(Status::not_found("no such Environment")),
        }
    }

    /// Access to an Endpoint is access to its Environment. A deleted Endpoint (whose Commands
    /// remain) has none, so only Admins pass.
    async fn require_endpoint(&self, operator: &Operator, id: Uuid) -> Result<(), Status> {
        if operator.is_admin {
            return Ok(());
        }
        let environment_id: Option<Uuid> =
            sqlx::query_scalar("SELECT environment_id FROM endpoints WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(internal)?;
        match environment_id {
            Some(env) => self.require_environment(operator, env).await,
            None => Err(no_endpoint()),
        }
    }

    /// Whether the Alert is resolved; NOT_FOUND when it does not exist or is out of the Operator's reach.
    async fn alert_resolved(&self, operator: &Operator, id: Uuid) -> Result<bool, Status> {
        sqlx::query_scalar(&format!(
            "SELECT a.resolved_at IS NOT NULL FROM alerts a JOIN endpoints e ON e.id = a.endpoint_id
             WHERE a.id = $1 AND ($2 OR {})",
            accessible(3)
        ))
        .bind(id)
        .bind(operator.is_admin)
        .bind(operator.id)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal)?
        .ok_or_else(|| Status::not_found("no such Alert"))
    }

    async fn require_open_alert(&self, operator: &Operator, id: Uuid) -> Result<(), Status> {
        match self.alert_resolved(operator, id).await? {
            true => Err(Status::failed_precondition("the Alert is already resolved")),
            false => Ok(()),
        }
    }

    async fn get_alert(&self, id: Uuid) -> Result<Alert, Status> {
        let row: AlertRow = sqlx::query_as(&format!("{ALERT_SELECT} WHERE a.id = $1"))
            .bind(id)
            .fetch_one(&self.pool)
            .await
            .map_err(internal)?;
        Ok(alert(row))
    }

    /// The Operator's id, once the Environment is known to exist.
    async fn member_ids(&self, environment_id: Uuid, username: &str) -> Result<Uuid, Status> {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM environments WHERE id = $1)")
                .bind(environment_id)
                .fetch_one(&self.pool)
                .await
                .map_err(internal)?;
        if !exists {
            return Err(Status::not_found("no such Environment"));
        }
        sqlx::query_scalar("SELECT id FROM operators WHERE username = $1")
            .bind(username)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?
            .ok_or_else(|| Status::not_found(format!("no Operator named {username:?}")))
    }

    fn endpoint(
        &self,
        (
            id,
            environment_id,
            hostname,
            paired_at,
            last_seen_at,
            revoked,
            inventory,
            alerts_enabled,
            offline_threshold_minutes,
            resource_thresholds,
            alert_open,
            boot_time,
            reboot_required,
            reboot_required_since,
            agent_version,
            agent_target,
        ): EndpointRow,
    ) -> Endpoint {
        Endpoint {
            id: id.to_string(),
            environment_id: environment_id.to_string(),
            hostname,
            online: self.sessions.is_online(id),
            revoked,
            paired_at: Some(ts(paired_at)),
            last_seen_at: last_seen_at.map(ts),
            inventory: inventory.and_then(|b| Inventory::decode(b.as_slice()).ok()),
            alerts_enabled,
            offline_threshold_minutes: offline_threshold_minutes.map(|m| m as u32),
            cpu_threshold_percent: resource_thresholds[0].map(|p| p as u32),
            memory_threshold_percent: resource_thresholds[1].map(|p| p as u32),
            disk_threshold_percent: resource_thresholds[2].map(|p| p as u32),
            alert_open,
            boot_time: boot_time.map(ts),
            compliance: None,
            reboot_required: reboot_required.map(i32::from),
            reboot_required_since: reboot_required_since.map(ts),
            scheduled_patching: None,
            agent_version,
            agent_target,
            latest_agent_update: None,
            tags: Vec::new(),
            services: Vec::new(),
            watched_services_add: Vec::new(),
            watched_services_exclude: Vec::new(),
            watched_services: Vec::new(),
        }
    }

    /// Fills the Endpoint's watched-service overrides and effective list.
    async fn fill_watched_services(&self, endpoint: &mut Endpoint) -> Result<(), Status> {
        let id = parse_id(&endpoint.id, "id")?;
        (
            endpoint.watched_services_add,
            endpoint.watched_services_exclude,
            endpoint.watched_services,
        ) = sqlx::query_as(
            "SELECT watched_services_add, watched_services_exclude, endpoint_watched_services(id)
             FROM endpoints WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .map_err(internal)?;
        Ok(())
    }

    async fn agent_update(&self, id: Uuid) -> Result<AgentUpdateRecord, Status> {
        let row: AgentUpdateRow = sqlx::query_as(&format!("{AGENT_UPDATE_SELECT} WHERE id = $1"))
            .bind(id)
            .fetch_one(&self.pool)
            .await
            .map_err(internal)?;
        Ok(agent_update_from_row(row))
    }

    /// Newest first: one Endpoint's, or every accessible Endpoint's.
    async fn agent_updates(
        &self,
        endpoint_id: Option<Uuid>,
        operator: &Operator,
        limit: u32,
    ) -> Result<Vec<AgentUpdateRecord>, Status> {
        let rows: Vec<AgentUpdateRow> = sqlx::query_as(&format!(
            "{AGENT_UPDATE_SELECT}
             WHERE ($1::uuid IS NULL OR endpoint_id = $1)
               AND ($2 OR endpoint_id IN
                    (SELECT e.id FROM endpoints e
                     JOIN environment_members m ON m.environment_id = e.environment_id
                     WHERE m.operator_id = $3))
             ORDER BY id DESC LIMIT $4"
        ))
        .bind(endpoint_id)
        .bind(operator.is_admin)
        .bind(operator.id)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        Ok(rows.into_iter().map(agent_update_from_row).collect())
    }

    async fn update_install(&self, id: Uuid) -> Result<UpdateInstallRecord, Status> {
        let row: UpdateInstallRow =
            sqlx::query_as(&format!("{UPDATE_INSTALL_SELECT} WHERE id = $1"))
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(internal)?
                .ok_or_else(|| Status::not_found("no such Update Install"))?;
        Ok(update_install_from_row(row))
    }

    /// Maps a live-Session failure to a status, telling an unknown Endpoint from an Offline one.
    async fn live_error(&self, endpoint_id: Uuid, e: LiveError) -> Status {
        if e == LiveError::Timeout {
            return Status::deadline_exceeded(e.to_string());
        }
        let exists: Result<bool, _> =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM endpoints WHERE id = $1)")
                .bind(endpoint_id)
                .fetch_one(&self.pool)
                .await;
        match exists {
            Ok(true) => Status::unavailable(e.to_string()),
            Ok(false) => no_endpoint(),
            Err(err) => internal(err),
        }
    }

    async fn pairing_token(&self, id: Uuid) -> Result<PairingToken, Status> {
        let row: TokenRow = sqlx::query_as(
            "SELECT id, environment_id, created_at, expires_at, revoked_at IS NOT NULL
             FROM pairing_tokens WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .map_err(internal)?;
        Ok(token_from_row(row))
    }
}

fn token_from_row((id, environment_id, created_at, expires_at, revoked): TokenRow) -> PairingToken {
    PairingToken {
        id: id.to_string(),
        environment_id: environment_id.to_string(),
        created_at: Some(ts(created_at)),
        expires_at: Some(ts(expires_at)),
        revoked,
    }
}

/// Keyset paging over UUIDv7 ids (which sort by creation): the token is the last id returned.
struct Page {
    after: Option<Uuid>,
    size: u32,
}

impl Page {
    fn new(page_size: u32, page_token: &str) -> Result<Self, Status> {
        let after = (!page_token.is_empty())
            .then(|| parse_id(page_token, "page_token"))
            .transpose()?;
        let size = match page_size {
            0 => DEFAULT_PAGE_SIZE,
            n => n.min(MAX_PAGE_SIZE),
        };
        Ok(Self { after, size })
    }

    /// Rows to fetch: one extra, to know whether another page exists.
    fn fetch(&self) -> i64 {
        i64::from(self.size) + 1
    }

    fn split<R>(&self, mut rows: Vec<R>, id: impl Fn(&R) -> Uuid) -> (Vec<R>, String) {
        if rows.len() > self.size as usize {
            rows.truncate(self.size as usize);
            let next = rows.last().map(|r| id(r).to_string()).unwrap_or_default();
            (rows, next)
        } else {
            (rows, String::new())
        }
    }
}

/// Trims an owner label; empty means none. Rejects over 200 chars or control characters.
fn normalise_owner(owner: &str) -> Result<Option<String>, Status> {
    let owner = owner.trim();
    if owner.chars().count() > 200 {
        return Err(Status::invalid_argument(
            "owner must be at most 200 characters",
        ));
    }
    if owner.chars().any(char::is_control) {
        return Err(Status::invalid_argument(
            "owner must not contain control characters",
        ));
    }
    Ok((!owner.is_empty()).then(|| owner.to_owned()))
}

fn parse_id(s: &str, field: &str) -> Result<Uuid, Status> {
    s.parse()
        .map_err(|_| Status::invalid_argument(format!("{field} is not a valid id")))
}

fn ts(t: DateTime<Utc>) -> prost_types::Timestamp {
    prost_types::Timestamp {
        seconds: t.timestamp(),
        nanos: t.timestamp_subsec_nanos() as i32,
    }
}

fn header(value: &str) -> Result<MetadataValue<tonic::metadata::Ascii>, Status> {
    value.parse().map_err(internal)
}

/// TLS for the Operator port, from a certificate (a public CA's, per the trust decision).
pub fn tls_config(cert_pem: &str, key_pem: &str) -> tonic::transport::ServerTlsConfig {
    tonic::transport::ServerTlsConfig::new()
        .identity(tonic::transport::Identity::from_pem(cert_pem, key_pem))
}

/// The Operator gRPC service, with the embedded web UI behind it for every other path.
fn web_routes(api: OperatorApi) -> tonic::service::Routes {
    use valencermm_proto::operator::v1::operator_service_server::OperatorServiceServer;
    tonic::service::Routes::new(OperatorServiceServer::new(api))
        .into_axum_router()
        .fallback(crate::web_ui::serve)
        .into()
}

/// Serves the Operator port on `listener`: TLS (HTTP/2 via ALPN, which browsers use), grpc-web, and the
/// grpc-web mark (outside tonic-web, which rewrites the content type) that the cookie rule needs.
/// No CORS layer: only same-origin pages (the embedded web UI) can call it from a browser.
pub async fn serve(
    api: OperatorApi,
    tls: tonic::transport::ServerTlsConfig,
    listener: tokio::net::TcpListener,
) -> anyhow::Result<()> {
    tonic::transport::Server::builder()
        .tls_config(tls)?
        .layer(tower::util::MapRequestLayer::new(|req| {
            auth::mark_grpc_web(req)
        }))
        .layer(tonic_web::GrpcWebLayer::new())
        .add_routes(web_routes(api))
        .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener))
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::password_hash::{phc::PasswordHash, PasswordVerifier};
    use argon2::Argon2;
    use tonic::transport::{Certificate, Channel, ClientTlsConfig};
    use valencermm_proto::operator::v1::operator_service_client::OperatorServiceClient;

    #[test]
    fn alert_message_per_kind() {
        use chrono::TimeZone;
        let msg = |kind| {
            let t = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
            let row: AlertRow = (
                Uuid::nil(),
                Uuid::nil(),
                "h".into(),
                Uuid::nil(),
                "lab".into(),
                None,
                1,
                kind,
                t,
                t,
                None,
                None,
                None,
                Some("CPU averaged 97% over 15 minutes".into()),
            );
            alert(row).message
        };
        let offline = "h has been offline since 2026-01-02 03:04 UTC";
        assert_eq!(msg(1), offline);
        assert_eq!(msg(0), offline);
        assert_eq!(msg(99), offline);
        assert_eq!(
            msg(2),
            "h is Behind on Updates: a security Update has been pending too long, or the Update list is stale."
        );
        assert_eq!(
            msg(3),
            "h has not come back since its reboot, and did not return within 30 minutes."
        );
        assert_eq!(msg(4), "h has high CPU: CPU averaged 97% over 15 minutes.");
    }

    const PASSWORD: &str = "correct horse battery";

    /// Runs the Operator port with a self-signed certificate standing in for a public CA's.
    async fn start(pool: PgPool) -> (OperatorServiceClient<Channel>, PgPool) {
        let (client, pool, _) = start_with_sessions(pool).await;
        (client, pool)
    }

    async fn start_with_sessions(
        pool: PgPool,
    ) -> (OperatorServiceClient<Channel>, PgPool, Arc<Sessions>) {
        start_webhooks(pool, None, webhooks::client_config(), false).await
    }

    async fn start_webhooks(
        pool: PgPool,
        public_url: Option<&str>,
        webhook_tls: Arc<rustls::ClientConfig>,
        webhook_allow_private: bool,
    ) -> (OperatorServiceClient<Channel>, PgPool, Arc<Sessions>) {
        let sessions = Arc::new(Sessions::default());
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let api = OperatorApi {
            pool: pool.clone(),
            sessions: sessions.clone(),
            agent_address: "rmm.example:7443".into(),
            ca_fingerprint: "ab".repeat(32),
            email_enabled: true,
            webhook_allow_private,
            public_url: public_url.map(str::to_string),
            webhook_tls,
            releases: agent_updates::Releases::new("/nonexistent"),
            login_limiter: Default::default(),
        };
        tokio::spawn(serve(
            api,
            tls_config(&cert.pem(), &key.serialize_pem()),
            listener,
        ));
        operators::add_operator(&pool, "admin", PASSWORD, "admin@example.com")
            .await
            .unwrap();
        let channel = Channel::from_shared(format!("https://{addr}"))
            .unwrap()
            .tls_config(
                ClientTlsConfig::new()
                    .ca_certificate(Certificate::from_pem(cert.pem()))
                    .domain_name("localhost"),
            )
            .unwrap()
            .connect()
            .await
            .unwrap();
        (OperatorServiceClient::new(channel), pool, sessions)
    }

    fn authed<T>(msg: T, token: &str) -> Request<T> {
        let mut req = Request::new(msg);
        req.metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        req
    }

    async fn login(
        client: &mut OperatorServiceClient<Channel>,
        user: &str,
        pw: &str,
    ) -> Result<String, Status> {
        client
            .login(LoginRequest {
                username: user.into(),
                password: pw.into(),
            })
            .await
            .map(|r| r.into_inner().session_token)
    }

    #[sqlx::test]
    async fn five_wrong_logins_lock_the_username(pool: PgPool) {
        let (mut client, _pool) = start(pool).await;
        for _ in 0..5 {
            login(&mut client, "admin", "wrong").await.unwrap_err();
        }
        let err = login(&mut client, "admin", PASSWORD).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    /// The only check that the client address reaches the limiter through TLS and gRPC-web.
    #[sqlx::test]
    async fn twenty_failures_from_one_client_lock_every_username(pool: PgPool) {
        let (mut client, _pool) = start(pool).await;
        for user in ["a", "b", "c", "d", "e"] {
            for _ in 0..4 {
                login(&mut client, user, "wrong").await.unwrap_err();
            }
        }
        let err = login(&mut client, "admin", PASSWORD).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[sqlx::test]
    async fn login_then_set_up_environments_and_pairing_tokens(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();

        for name in ["a", "b", "c"] {
            client
                .create_environment(authed(
                    CreateEnvironmentRequest {
                        name: name.into(),
                        owner: String::new(),
                    },
                    &token,
                ))
                .await
                .unwrap();
        }
        let dup = client
            .create_environment(authed(
                CreateEnvironmentRequest {
                    name: "a".into(),
                    owner: String::new(),
                },
                &token,
            ))
            .await
            .unwrap_err();
        assert_eq!(dup.code(), tonic::Code::AlreadyExists);

        // Paging: 2 + 1, in creation order.
        let first = client
            .list_environments(authed(
                ListEnvironmentsRequest {
                    page_size: 2,
                    page_token: String::new(),
                },
                &token,
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            first
                .environments
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert!(!first.next_page_token.is_empty());
        let second = client
            .list_environments(authed(
                ListEnvironmentsRequest {
                    page_size: 2,
                    page_token: first.next_page_token,
                },
                &token,
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(second.environments.len(), 1);
        assert_eq!(second.environments[0].name, "c");
        assert!(second.next_page_token.is_empty());

        let env = first.environments[0].id.clone();
        let created = client
            .create_pairing_token(authed(
                CreatePairingTokenRequest {
                    environment_id: env.clone(),
                    ttl: None,
                },
                &token,
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(created.agent_address, "rmm.example:7443");
        assert_eq!(created.ca_fingerprint_sha256.len(), 64);
        let env_id: Uuid = env.parse().unwrap();
        assert_eq!(
            pairing::redeem(&pool, &created.secret).await.unwrap(),
            Some(env_id)
        );

        let tokens = client
            .list_pairing_tokens(authed(
                ListPairingTokensRequest {
                    environment_id: env.clone(),
                    page_size: 0,
                    page_token: String::new(),
                },
                &token,
            ))
            .await
            .unwrap()
            .into_inner()
            .pairing_tokens;
        assert_eq!(tokens.len(), 1);
        assert!(!tokens[0].revoked);

        let id = created.pairing_token.unwrap().id;
        client
            .revoke_pairing_token(authed(RevokePairingTokenRequest { id }, &token))
            .await
            .unwrap();
        assert_eq!(pairing::redeem(&pool, &created.secret).await.unwrap(), None);

        let missing = client
            .create_pairing_token(authed(
                CreatePairingTokenRequest {
                    environment_id: Uuid::now_v7().to_string(),
                    ttl: None,
                },
                &token,
            ))
            .await
            .unwrap_err();
        assert_eq!(missing.code(), tonic::Code::NotFound);
    }

    #[sqlx::test]
    async fn environment_owner_is_created_updated_cleared_and_validated(pool: PgPool) {
        let (mut client, _pool) = start(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();

        let create = |name: &str, owner: &str| {
            authed(
                CreateEnvironmentRequest {
                    name: name.into(),
                    owner: owner.into(),
                },
                &token,
            )
        };
        let update = |id: &str, owner: &str| {
            authed(
                UpdateEnvironmentRequest {
                    id: id.into(),
                    owner: owner.into(),
                },
                &token,
            )
        };

        let acme = client
            .create_environment(create("acme", "  Acme Corp  "))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(acme.owner, "Acme Corp");
        let bare = client
            .create_environment(create("bare", ""))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(bare.owner, "");

        let owners = |client: &mut OperatorServiceClient<_>| {
            let mut client = client.clone();
            let token = token.clone();
            async move {
                client
                    .list_environments(authed(ListEnvironmentsRequest::default(), &token))
                    .await
                    .unwrap()
                    .into_inner()
                    .environments
                    .into_iter()
                    .map(|e| (e.name, e.owner))
                    .collect::<Vec<_>>()
            }
        };
        assert_eq!(
            owners(&mut client).await,
            [
                ("acme".into(), "Acme Corp".into()),
                ("bare".into(), "".into())
            ]
        );

        let set = client
            .update_environment(update(&bare.id, "Beta"))
            .await
            .unwrap()
            .into_inner();
        assert_eq!((set.owner.as_str(), set.name.as_str()), ("Beta", "bare"));
        assert_eq!(owners(&mut client).await[1].1, "Beta");

        for blank in ["", "   "] {
            let cleared = client
                .update_environment(update(&bare.id, blank))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(cleared.owner, "");
        }
        assert_eq!(owners(&mut client).await[1].1, "");

        let long = "x".repeat(201);
        let ok = "x".repeat(200);
        let too_long = client
            .create_environment(create("long", &long))
            .await
            .unwrap_err();
        assert_eq!(too_long.code(), tonic::Code::InvalidArgument);
        let too_long = client
            .update_environment(update(&bare.id, &long))
            .await
            .unwrap_err();
        assert_eq!(too_long.code(), tonic::Code::InvalidArgument);
        client.create_environment(create("max", &ok)).await.unwrap();
        client
            .update_environment(update(&bare.id, &ok))
            .await
            .unwrap();

        for bad in ["a\nb", "a\x1bb"] {
            let e = client
                .update_environment(update(&bare.id, bad))
                .await
                .unwrap_err();
            assert_eq!(e.code(), tonic::Code::InvalidArgument);
            let e = client
                .create_environment(create("ctl", bad))
                .await
                .unwrap_err();
            assert_eq!(e.code(), tonic::Code::InvalidArgument);
        }

        let missing = client
            .update_environment(update(&Uuid::now_v7().to_string(), "x"))
            .await
            .unwrap_err();
        assert_eq!(missing.code(), tonic::Code::NotFound);
        let malformed = client
            .update_environment(update("nope", "x"))
            .await
            .unwrap_err();
        assert_eq!(malformed.code(), tonic::Code::InvalidArgument);

        let anon = client
            .update_environment(UpdateEnvironmentRequest {
                id: bare.id,
                owner: "x".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(anon.code(), tonic::Code::Unauthenticated);
    }

    #[sqlx::test]
    async fn sessions_are_required_checked_and_end_at_logout(pool: PgPool) {
        let (mut client, pool) = start(pool).await;

        let none = client
            .list_environments(ListEnvironmentsRequest::default())
            .await
            .unwrap_err();
        assert_eq!(none.code(), tonic::Code::Unauthenticated);

        // Unknown user and wrong password fail the same way.
        let unknown = login(&mut client, "nobody", PASSWORD).await.unwrap_err();
        let wrong = login(&mut client, "admin", "not the password")
            .await
            .unwrap_err();
        assert_eq!(unknown.code(), tonic::Code::Unauthenticated);
        assert_eq!(unknown.message(), wrong.message());

        // A new Operator can log in.
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        client
            .add_operator(authed(
                AddOperatorRequest {
                    username: "bob".into(),
                    password: PASSWORD.into(),
                    email: "bob@example.com".into(),
                },
                &token,
            ))
            .await
            .unwrap();
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();

        // Logout ends that session only.
        client.logout(authed(LogoutRequest {}, &bob)).await.unwrap();
        let after = client
            .list_environments(authed(ListEnvironmentsRequest::default(), &bob))
            .await
            .unwrap_err();
        assert_eq!(after.code(), tonic::Code::Unauthenticated);
        client
            .list_environments(authed(ListEnvironmentsRequest::default(), &token))
            .await
            .unwrap();

        // Expired sessions stop working.
        sqlx::query("UPDATE operator_sessions SET expires_at = now() - interval '1 second'")
            .execute(&pool)
            .await
            .unwrap();
        let expired = client
            .list_environments(authed(ListEnvironmentsRequest::default(), &token))
            .await
            .unwrap_err();
        assert_eq!(expired.code(), tonic::Code::Unauthenticated);
    }

    #[sqlx::test]
    async fn email_recipients_need_smtp_and_some_channel(pool: PgPool) {
        operators::add_operator(&pool, "admin", PASSWORD, "admin@example.com")
            .await
            .unwrap();
        operators::set_admin(&pool, "admin", "admin", true)
            .await
            .unwrap();
        let env = Uuid::now_v7();
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, 'lab')")
            .bind(env)
            .execute(&pool)
            .await
            .unwrap();
        let (token, _) = auth::login(&pool, &Default::default(), None, "admin", PASSWORD)
            .await
            .unwrap();
        let set = |dashboard, email| {
            authed(
                SetEnvironmentAlertSettingsRequest {
                    environment_id: env.to_string(),
                    offline_threshold_minutes: 15,
                    alert_recipients: vec![AlertRecipient {
                        username: "admin".into(),
                        dashboard,
                        email,
                    }],
                    ..Default::default()
                },
                &token,
            )
        };
        let api = |email_enabled| OperatorApi {
            pool: pool.clone(),
            sessions: Default::default(),
            agent_address: String::new(),
            ca_fingerprint: String::new(),
            email_enabled,
            webhook_allow_private: false,
            public_url: None,
            webhook_tls: webhooks::client_config(),
            releases: agent_updates::Releases::new("/nonexistent"),
            login_limiter: Default::default(),
        };

        let off = api(false);
        assert_eq!(
            code(off.set_environment_alert_settings(set(true, true)).await),
            tonic::Code::FailedPrecondition
        );
        assert_eq!(
            code(off.set_environment_alert_settings(set(false, false)).await),
            tonic::Code::InvalidArgument
        );
        let on = api(true);
        assert_eq!(
            code(on.set_environment_alert_settings(set(false, false)).await),
            tonic::Code::InvalidArgument
        );
        let saved = on
            .set_environment_alert_settings(set(false, true))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            (
                saved.alert_recipients[0].dashboard,
                saved.alert_recipients[0].email
            ),
            (false, true)
        );
        let who = on
            .who_am_i(authed(WhoAmIRequest {}, &token))
            .await
            .unwrap()
            .into_inner();
        assert!(who.email_enabled);
    }

    #[sqlx::test]
    async fn browser_cookie_is_set_on_grpc_web_login_and_only_counts_on_grpc_web(pool: PgPool) {
        operators::add_operator(&pool, "admin", PASSWORD, "admin@example.com")
            .await
            .unwrap();
        let api = OperatorApi {
            pool: pool.clone(),
            sessions: Default::default(),
            agent_address: String::new(),
            ca_fingerprint: String::new(),
            email_enabled: false,
            webhook_allow_private: false,
            public_url: None,
            webhook_tls: webhooks::client_config(),
            releases: agent_updates::Releases::new("/nonexistent"),
            login_limiter: Default::default(),
        };
        let marked = |web: bool, cookie: Option<&str>| {
            let mut req = Request::new(ListEnvironmentsRequest::default());
            req.extensions_mut().insert(auth::GrpcWeb(web));
            if let Some(c) = cookie {
                req.metadata_mut().insert("cookie", c.parse().unwrap());
            }
            req
        };

        let mut login = Request::new(LoginRequest {
            username: "admin".into(),
            password: PASSWORD.into(),
        });
        login.extensions_mut().insert(auth::GrpcWeb(true));
        let resp = api.login(login).await.unwrap();
        let set_cookie = resp
            .metadata()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(
            set_cookie.contains("HttpOnly")
                && set_cookie.contains("SameSite=Strict")
                && set_cookie.contains("Secure")
        );
        let cookie = set_cookie.split(';').next().unwrap().to_owned();

        assert!(api
            .list_environments(marked(true, Some(&cookie)))
            .await
            .is_ok());
        let plain = api
            .list_environments(marked(false, Some(&cookie)))
            .await
            .unwrap_err();
        assert_eq!(
            plain.code(),
            tonic::Code::Unauthenticated,
            "cookie ignored off grpc-web"
        );

        // The outer layer marks requests by their original content type.
        let req = |ct: &str| {
            tonic::codegen::http::Request::builder()
                .header("content-type", ct)
                .body(())
                .unwrap()
        };
        let mark = |r| {
            auth::mark_grpc_web(r)
                .extensions()
                .get::<auth::GrpcWeb>()
                .unwrap()
                .0
        };
        assert!(mark(req("application/grpc-web+proto")));
        assert!(mark(req("application/grpc-web-text")));
        assert!(!mark(req("application/grpc")));
        assert!(!mark(req("text/plain")));
    }

    // --- Endpoint, Monitoring and Command calls ---

    use valencermm_proto::agent::v1::{server_message, CheckUpdatesDone, ProcessList};
    use valencermm_proto::common::v1::{ProcessInfo, RebootRequired};

    async fn env_and_endpoints(pool: &PgPool, hostnames: &[&str]) -> Vec<Uuid> {
        let env = Uuid::now_v7();
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, 'lab')")
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        let mut ids = Vec::new();
        for h in hostnames {
            let id = Uuid::now_v7();
            sqlx::query("INSERT INTO endpoints (id, environment_id, hostname) VALUES ($1, $2, $3)")
                .bind(id)
                .bind(env)
                .bind(*h)
                .execute(pool)
                .await
                .unwrap();
            ids.push(id);
        }
        ids
    }

    /// Registers a fake live Session; returns what the Server sends to the "Agent".
    fn online(
        sessions: &Sessions,
        ep: Uuid,
    ) -> (
        tokio::sync::mpsc::Receiver<Result<valencermm_proto::agent::v1::ServerMessage, Status>>,
        crate::sessions::Registration,
    ) {
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let reg = sessions.register(ep, tx, 2);
        (rx, reg)
    }

    #[sqlx::test]
    async fn endpoints_list_get_revoke_and_delete(pool: PgPool) {
        let (mut client, pool, sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let eps = env_and_endpoints(&pool, &["a", "b", "c"]).await;
        let inv = Inventory {
            hostname: "a".into(),
            timezone: "UTC".into(),
            ..Default::default()
        };
        sqlx::query("INSERT INTO inventories (endpoint_id, collected_at, received_at, inventory) VALUES ($1, now(), now(), $2)")
            .bind(eps[0])
            .bind(inv.encode_to_vec())
            .execute(&pool)
            .await
            .unwrap();
        let (_rx, reg) = online(&sessions, eps[0]);

        let page = client
            .list_endpoints(authed(
                ListEndpointsRequest {
                    environment_id: None,
                    page_size: 2,
                    page_token: String::new(),
                    ..Default::default()
                },
                &token,
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            page.endpoints
                .iter()
                .map(|e| e.hostname.as_str())
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert!(page.endpoints[0].online && !page.endpoints[1].online);
        assert_eq!(
            page.endpoints[0].inventory.as_ref().unwrap().timezone,
            "UTC"
        );
        assert!(page.endpoints[1].inventory.is_none());
        assert!(!page.next_page_token.is_empty());

        let get = |id: Uuid| authed(GetEndpointRequest { id: id.to_string() }, &token);
        assert_eq!(
            client
                .get_endpoint(get(eps[2]))
                .await
                .unwrap()
                .into_inner()
                .hostname,
            "c"
        );

        // Revoke: marked, and the live Session is closed.
        client
            .revoke_endpoint(authed(
                RevokeEndpointRequest {
                    id: eps[0].to_string(),
                },
                &token,
            ))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), reg.close.notified())
            .await
            .unwrap();
        let revoked = client.get_endpoint(get(eps[0])).await.unwrap().into_inner();
        assert!(revoked.revoked && !revoked.online);

        // Delete: gone, but its Commands stay on record.
        sqlx::query("INSERT INTO commands (id, endpoint_id, endpoint_hostname, operator_username, interpreter, script, timeout_seconds, status) VALUES ($1, $2, 'b', 'admin', 1, 'true', 5, 2)")
            .bind(Uuid::now_v7())
            .bind(eps[1])
            .execute(&pool)
            .await
            .unwrap();
        client
            .delete_endpoint(authed(
                DeleteEndpointRequest {
                    id: eps[1].to_string(),
                },
                &token,
            ))
            .await
            .unwrap();
        assert_eq!(
            client.get_endpoint(get(eps[1])).await.unwrap_err().code(),
            tonic::Code::NotFound
        );
        let kept = client
            .list_commands(authed(
                ListCommandsRequest {
                    endpoint_id: Some(eps[1].to_string()),
                    page_size: 0,
                    page_token: String::new(),
                    batch_id: None,
                },
                &token,
            ))
            .await
            .unwrap()
            .into_inner()
            .commands;
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].endpoint_hostname, "b");
    }

    #[sqlx::test]
    async fn samples_come_raw_for_short_ranges_and_rolled_up_for_long_ones(pool: PgPool) {
        let (mut client, pool, _) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let ep = env_and_endpoints(&pool, &["a"]).await[0];
        for mins in [10, 20, 30] {
            sqlx::query("INSERT INTO samples (endpoint_id, collected_at, received_at, cpu_usage_percent, memory_used_bytes, memory_total_bytes, disks, interfaces) VALUES ($1, now() - make_interval(mins => $2), now(), 10, 100, 1000, '[{\"name\":\"/\",\"used_bytes\":7,\"read_bytes_per_sec\":5,\"write_bytes_per_sec\":6}]', '[{\"name\":\"eth0\",\"rx_bytes_per_sec\":1,\"tx_bytes_per_sec\":2,\"link_speed_bps\":null}]')")
                .bind(ep)
                .bind(mins)
                .execute(&pool)
                .await
                .unwrap();
        }
        sqlx::query("INSERT INTO sample_rollups (endpoint_id, bucket_start, cpu_usage_percent_avg, cpu_usage_percent_max, memory_used_bytes_avg, memory_used_bytes_max, disks, interfaces) VALUES ($1, now() - interval '3 days', 40, 90, 500, 600, '[{\"name\":\"/\",\"used_bytes_max\":9,\"read_bytes_per_sec_avg\":11,\"read_bytes_per_sec_max\":20,\"write_bytes_per_sec_avg\":12,\"write_bytes_per_sec_max\":30}]', '[]')")
            .bind(ep)
            .execute(&pool)
            .await
            .unwrap();
        let now = Utc::now();
        let range = |hours: i64, page_size: u32, page_token: String| {
            authed(
                ListSamplesRequest {
                    endpoint_id: ep.to_string(),
                    start: Some(ts(now - chrono::Duration::hours(hours))),
                    end: Some(ts(now)),
                    page_size,
                    page_token,
                },
                &token,
            )
        };

        let p1 = client
            .list_samples(range(1, 2, String::new()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(p1.samples.len(), 2);
        assert_eq!(p1.samples[0].disks[0].read_bytes_per_sec, 5);
        assert_eq!(p1.samples[0].interfaces[0].link_speed_bps, None);
        let p2 = client
            .list_samples(range(1, 2, p1.next_page_token))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(p2.samples.len(), 1);
        assert!(p2.next_page_token.is_empty());

        let week = client
            .list_samples(range(24 * 7, 0, String::new()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(week.samples.len(), 1, "a 7-day range reads the rollups");
        let s = &week.samples[0];
        assert_eq!(
            (
                s.cpu_usage_percent,
                s.memory_used_bytes,
                s.memory_total_bytes
            ),
            (40.0, 500, 1000)
        );
        assert_eq!(
            (s.disks[0].used_bytes, s.disks[0].read_bytes_per_sec),
            (9, 11)
        );

        let backwards = client
            .list_samples(range(-1, 0, String::new()))
            .await
            .unwrap_err();
        assert_eq!(backwards.code(), tonic::Code::InvalidArgument);
    }

    #[sqlx::test]
    async fn run_command_validates_dispatches_and_records(pool: PgPool) {
        let (mut client, pool, sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let ep = env_and_endpoints(&pool, &["a"]).await[0];
        let run = |script: String, timeout_seconds: u32, interpreter: Interpreter| {
            authed(
                RunCommandRequest {
                    endpoint_id: ep.to_string(),
                    interpreter: interpreter as i32,
                    script,
                    timeout_seconds,
                    ..Default::default()
                },
                &token,
            )
        };
        let code = |r: Result<Response<RunCommandResponse>, Status>| r.unwrap_err().code();
        assert_eq!(
            code(
                client
                    .run_command(run("x".repeat(64 * 1024 + 1), 0, Interpreter::Sh))
                    .await
            ),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            code(
                client
                    .run_command(run("true".into(), 3601, Interpreter::Sh))
                    .await
            ),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            code(
                client
                    .run_command(run("true".into(), 0, Interpreter::Unspecified))
                    .await
            ),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            code(
                client
                    .run_command(run("true".into(), 0, Interpreter::Sh))
                    .await
            ),
            tonic::Code::Unavailable,
            "Offline"
        );

        let (mut rx, _reg) = online(&sessions, ep);
        let id = client
            .run_command(run("echo hi".into(), 0, Interpreter::Sh))
            .await
            .unwrap()
            .into_inner()
            .command_id;
        let Some(server_message::Message::Command(cmd)) = rx.recv().await.unwrap().unwrap().message
        else {
            panic!("expected a Command");
        };
        assert_eq!(cmd.timeout_seconds, 300, "0 becomes the 5-minute default");
        let pending = client
            .get_command(authed(GetCommandRequest { id: id.clone() }, &token))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(pending.status, CommandStatus::Dispatched as i32);
        assert!(pending.result.is_none());

        // The "Agent" reports back.
        commands::record_result(
            &pool,
            ep,
            &CommandResult {
                id: id.clone(),
                exit_code: Some(0),
                stdout: b"hi\n".to_vec(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let done = client
            .get_command(authed(GetCommandRequest { id }, &token))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(done.status, CommandStatus::Completed as i32);
        assert_eq!(done.operator_username, "admin");
        let result = done.result.unwrap();
        assert_eq!(
            (result.exit_code, result.stdout.as_slice()),
            (Some(0), b"hi\n".as_slice())
        );
    }

    fn batch_req(env: Uuid, endpoint_ids: Vec<Uuid>, script: &str) -> RunCommandBatchRequest {
        RunCommandBatchRequest {
            environment_id: env.to_string(),
            endpoint_ids: endpoint_ids.iter().map(Uuid::to_string).collect(),
            interpreter: Interpreter::Sh as i32,
            script: script.into(),
            timeout_seconds: 0,
            ..Default::default()
        }
    }

    async fn env_of(pool: &PgPool, ep: Uuid) -> Uuid {
        sqlx::query_scalar("SELECT environment_id FROM endpoints WHERE id = $1")
            .bind(ep)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn command_count(pool: &PgPool) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM commands")
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn run_command_batch_skips_offline_and_revoked_and_lists_by_batch(pool: PgPool) {
        let (mut client, pool, sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let eps = env_and_endpoints(&pool, &["a", "b", "c", "d", "e"]).await;
        let env = env_of(&pool, eps[0]).await;
        let _live: Vec<_> = eps[..3].iter().map(|e| online(&sessions, *e)).collect();
        sqlx::query("UPDATE endpoints SET revoked_at = now() WHERE id = $1")
            .bind(eps[4])
            .execute(&pool)
            .await
            .unwrap();

        let resp = client
            .run_command_batch(authed(batch_req(env, vec![], "true"), &token))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resp.commands.len(), 3);
        assert_eq!(
            resp.commands
                .iter()
                .map(|c| c.endpoint_hostname.as_str())
                .collect::<Vec<_>>(),
            ["a", "b", "c"]
        );
        assert_eq!(resp.skipped.len(), 2);
        assert_eq!(resp.skipped[0].endpoint_id, eps[3].to_string());
        assert_eq!(resp.skipped[0].endpoint_hostname, "d");
        assert!(resp.skipped[0].reason.contains("Offline"));
        assert!(resp.skipped[1].reason.contains("Revoked"));
        let batch: Uuid = resp.batch_id.parse().unwrap();
        let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM commands WHERE batch_id = $1")
            .bind(batch)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!((stored, command_count(&pool).await), (3, 3));

        // A subset: only those Endpoints are considered, duplicates collapsed.
        let some = client
            .run_command_batch(authed(
                batch_req(env, vec![eps[0], eps[3], eps[0]], "true"),
                &token,
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!((some.commands.len(), some.skipped.len()), (1, 1));

        // Listing by batch id returns only that batch; a single Command has none.
        let list = |batch_id: Option<String>| {
            authed(
                ListCommandsRequest {
                    endpoint_id: None,
                    page_size: 0,
                    page_token: String::new(),
                    batch_id,
                },
                &token,
            )
        };
        let mine = client
            .list_commands(list(Some(resp.batch_id.clone())))
            .await
            .unwrap()
            .into_inner()
            .commands;
        assert_eq!(mine.len(), 3);
        assert!(mine.iter().all(|c| c.batch_id == resp.batch_id));
        assert_eq!(
            client
                .list_commands(list(None))
                .await
                .unwrap()
                .into_inner()
                .commands
                .len(),
            4
        );
        let bad = client
            .list_commands(list(Some("nope".into())))
            .await
            .unwrap_err();
        assert_eq!(bad.code(), tonic::Code::InvalidArgument);
        let single = client
            .run_command(authed(
                RunCommandRequest {
                    endpoint_id: eps[1].to_string(),
                    interpreter: Interpreter::Sh as i32,
                    script: "true".into(),
                    timeout_seconds: 0,
                    ..Default::default()
                },
                &token,
            ))
            .await
            .unwrap()
            .into_inner()
            .command_id;
        let single = client
            .get_command(authed(GetCommandRequest { id: single }, &token))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(single.batch_id, "");
    }

    #[sqlx::test]
    async fn run_command_batch_refuses_bad_requests_and_non_members(pool: PgPool) {
        let (mut client, pool, sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let eps = env_and_endpoints(&pool, &["a"]).await;
        let env = env_of(&pool, eps[0]).await;
        let other_env = Uuid::now_v7();
        let other = Uuid::now_v7();
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, 'other')")
            .bind(other_env)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO endpoints (id, environment_id, hostname) VALUES ($1, $2, 'x')")
            .bind(other)
            .bind(other_env)
            .execute(&pool)
            .await
            .unwrap();
        let _live = [online(&sessions, eps[0]), online(&sessions, other)];
        let code = |r: Result<Response<RunCommandBatchResponse>, Status>| r.unwrap_err().code();

        // Validation as in run_command.
        let mut bad_interpreter = batch_req(env, vec![], "true");
        bad_interpreter.interpreter = Interpreter::Unspecified as i32;
        let mut bad_timeout = batch_req(env, vec![], "true");
        bad_timeout.timeout_seconds = 3601;
        for req in [
            bad_interpreter,
            bad_timeout,
            batch_req(env, vec![], &"x".repeat(64 * 1024 + 1)),
        ] {
            assert_eq!(
                code(client.run_command_batch(authed(req, &token)).await),
                tonic::Code::InvalidArgument
            );
        }

        // An Endpoint of another Environment, or a malformed id, refuses everything.
        assert_eq!(
            code(
                client
                    .run_command_batch(authed(batch_req(env, vec![eps[0], other], "true"), &token))
                    .await
            ),
            tonic::Code::InvalidArgument
        );
        let mut malformed = batch_req(env, vec![], "true");
        malformed.endpoint_ids = vec!["nope".into()];
        assert_eq!(
            code(client.run_command_batch(authed(malformed, &token)).await),
            tonic::Code::InvalidArgument
        );
        assert_eq!(command_count(&pool).await, 0);

        // A non-member Operator is refused, and sees no batch.
        operators::add_operator(&pool, "bob", PASSWORD, "bob@example.com")
            .await
            .unwrap();
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();
        assert_eq!(
            code(
                client
                    .run_command_batch(authed(batch_req(env, vec![], "true"), &bob))
                    .await
            ),
            tonic::Code::PermissionDenied
        );
        assert_eq!(command_count(&pool).await, 0);
        let ok = client
            .run_command_batch(authed(batch_req(env, vec![], "true"), &token))
            .await
            .unwrap()
            .into_inner();
        let seen = client
            .list_commands(authed(
                ListCommandsRequest {
                    endpoint_id: None,
                    page_size: 0,
                    page_token: String::new(),
                    batch_id: Some(ok.batch_id),
                },
                &bob,
            ))
            .await
            .unwrap()
            .into_inner();
        assert!(seen.commands.is_empty());
    }

    async fn set_os_family(pool: &PgPool, ep: Uuid, family: &str) {
        let inv = Inventory {
            os: Some(valencermm_proto::common::v1::OsInfo {
                family: family.into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        sqlx::query("INSERT INTO inventories (endpoint_id, collected_at, received_at, inventory) VALUES ($1, now(), now(), $2)")
            .bind(ep)
            .bind(inv.encode_to_vec())
            .execute(pool)
            .await
            .unwrap();
    }

    #[sqlx::test]
    async fn update_installs_accept_every_reboot_policy_and_report_the_reboot_state(pool: PgPool) {
        let (mut client, pool, sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let ep = env_and_endpoints(&pool, &["web-01"]).await[0];
        set_os_family(&pool, ep, "linux").await;
        let (mut rx, _reg) = online(&sessions, ep);
        let install = |reboot: i32| {
            authed(
                InstallUpdatesRequest {
                    endpoint_id: ep.to_string(),
                    security_only: false,
                    reboot,
                },
                &token,
            )
        };
        let err = client.install_updates(install(99)).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let mut last = None;
        for policy in [RebootPolicy::IfRequired, RebootPolicy::Always] {
            let r = client
                .install_updates(install(policy as i32))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(r.reboot, policy as i32);
            let Some(server_message::Message::UpdateInstall(sent)) =
                rx.recv().await.unwrap().unwrap().message
            else {
                panic!("expected an UpdateInstallRequest");
            };
            assert_eq!(sent.reboot, policy as i32);
            // End it so the next request is not busy.
            sqlx::query("UPDATE update_installs SET status = $2 WHERE id = $1")
                .bind(r.id.parse::<Uuid>().unwrap())
                .bind(UpdateInstallStatus::Succeeded as i16)
                .execute(&pool)
                .await
                .unwrap();
            last = Some(r.id);
        }
        let id = last.unwrap();
        sqlx::query(
            "UPDATE update_installs SET reboot_state = $2, reboot_state_at = now(),
                 reboot_error = 'boom' WHERE id = $1",
        )
        .bind(id.parse::<Uuid>().unwrap())
        .bind(UpdateInstallRebootState::RebootFailed as i16)
        .execute(&pool)
        .await
        .unwrap();
        let got = client
            .get_update_install(authed(GetUpdateInstallRequest { id }, &token))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            got.reboot_state,
            UpdateInstallRebootState::RebootFailed as i32
        );
        assert!(got.reboot_state_at.is_some());
        assert_eq!(got.reboot_error, "boom");
    }

    #[sqlx::test]
    async fn update_installs_run_through_their_states(pool: PgPool) {
        use valencermm_proto::common::v1::{
            UpdateInstallOutcome, UpdateInstallOutcomeKind, UpdateResultStatus,
        };
        let (mut client, pool, sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let ep = env_and_endpoints(&pool, &["web-01"]).await[0];
        set_os_family(&pool, ep, "linux").await;
        let (mut rx, _reg) = online(&sessions, ep);
        let install = |security_only: bool| {
            authed(
                InstallUpdatesRequest {
                    endpoint_id: ep.to_string(),
                    security_only,
                    reboot: RebootPolicy::Never as i32,
                },
                &token,
            )
        };
        let get = |id: &str| authed(GetUpdateInstallRequest { id: id.into() }, &token);
        let outcome = |id: &str, results: Vec<UpdateResult>| UpdateInstallOutcome {
            id: id.into(),
            kind: UpdateInstallOutcomeKind::Finished as i32,
            results,
            ..Default::default()
        };
        let result =
            |package: &str, status: UpdateResultStatus, exit_code: Option<i32>| UpdateResult {
                package: package.into(),
                status: status as i32,
                exit_code,
            };

        let first = client
            .install_updates(install(true))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(first.status, UpdateInstallStatus::Requested as i32);
        assert_eq!(
            (
                first.operator_username.as_str(),
                first.endpoint_hostname.as_str(),
                first.selection,
                first.reboot
            ),
            (
                "admin",
                "web-01",
                UpdateSelection::Security as i32,
                RebootPolicy::Never as i32
            )
        );
        let Some(server_message::Message::UpdateInstall(sent)) =
            rx.recv().await.unwrap().unwrap().message
        else {
            panic!("expected an UpdateInstallRequest");
        };
        assert_eq!(sent.id, first.id);
        assert_eq!(sent.selection, UpdateSelection::Security as i32);

        // A second request while the first is Requested, then Running, is busy and not sent.
        for _ in 0..2 {
            let busy = client
                .install_updates(install(false))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(busy.status, UpdateInstallStatus::RejectedBusy as i32);
            assert!(rx.try_recv().is_err(), "nothing is sent");
            update_installs::record_started(&pool, ep, &first.id)
                .await
                .unwrap();
        }
        let running = client
            .get_update_install(get(&first.id))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(running.status, UpdateInstallStatus::Running as i32);
        assert!(running.started_at.is_some());

        update_installs::record_outcome(
            &pool,
            ep,
            &outcome(
                &first.id,
                vec![
                    result("openssl", UpdateResultStatus::Installed, None),
                    result("curl", UpdateResultStatus::NotPending, None),
                ],
            ),
        )
        .await
        .unwrap();
        let done = client
            .get_update_install(get(&first.id))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(done.status, UpdateInstallStatus::Succeeded as i32);
        assert_eq!(done.results.len(), 2);

        // Once the first has ended, a new request is accepted; a failed Update fails it.
        let second = client
            .install_updates(install(false))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(second.status, UpdateInstallStatus::Requested as i32);
        assert!(rx.recv().await.is_some());
        update_installs::record_outcome(
            &pool,
            ep,
            &outcome(
                &second.id,
                vec![
                    result("openssl", UpdateResultStatus::Installed, None),
                    result("kernel", UpdateResultStatus::Failed, Some(100)),
                ],
            ),
        )
        .await
        .unwrap();
        let failed = client
            .get_update_install(get(&second.id))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(failed.status, UpdateInstallStatus::Failed as i32);
        assert_eq!(
            failed.results[1],
            result("kernel", UpdateResultStatus::Failed, Some(100))
        );

        let list = client
            .list_update_installs(authed(
                ListUpdateInstallsRequest {
                    endpoint_id: Some(ep.to_string()),
                    page_size: 0,
                    page_token: String::new(),
                },
                &token,
            ))
            .await
            .unwrap()
            .into_inner()
            .update_installs;
        let ids: Vec<&str> = list.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids.len(), 4);
        assert_eq!(
            (ids[0], ids[3]),
            (second.id.as_str(), first.id.as_str()),
            "newest first"
        );
    }

    #[sqlx::test]
    async fn update_installs_are_refused_offline_or_unsupported(pool: PgPool) {
        let (mut client, pool, _sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let eps = env_and_endpoints(&pool, &["linux", "mac", "new", "win"]).await;
        set_os_family(&pool, eps[0], "linux").await;
        set_os_family(&pool, eps[1], "macos").await;
        set_os_family(&pool, eps[3], "windows").await;
        let install = |ep: Uuid, reboot: i32| {
            authed(
                InstallUpdatesRequest {
                    endpoint_id: ep.to_string(),
                    security_only: false,
                    reboot,
                },
                &token,
            )
        };
        let offline = client
            .install_updates(install(eps[0], 0))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(offline.status, UpdateInstallStatus::SkippedOffline as i32);
        assert_eq!(
            offline.reboot,
            RebootPolicy::Never as i32,
            "unspecified means never"
        );
        for ep in [eps[1], eps[2]] {
            assert_eq!(
                code(client.install_updates(install(ep, 0)).await),
                tonic::Code::FailedPrecondition,
                "macOS and an unknown OS are unsupported"
            );
        }
        assert_eq!(
            code(client.install_updates(install(eps[0], 99)).await),
            tonic::Code::InvalidArgument
        );
        let windows = client
            .install_updates(install(eps[3], 0))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(windows.status, UpdateInstallStatus::SkippedOffline as i32);
        let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM update_installs")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(stored, 2, "the Linux and Windows ones, Offline");

        // The partial unique index allows one unfinished Update Install per Endpoint.
        let unfinished = |status: i16| {
            sqlx::query(
                "INSERT INTO update_installs (id, endpoint_id, endpoint_hostname, operator_username,
                                              selection, reboot, status)
                 VALUES ($1, $2, 'linux', 'x', 1, 1, $3)",
            )
            .bind(Uuid::now_v7())
            .bind(eps[0])
            .bind(status)
            .execute(&pool)
        };
        unfinished(UpdateInstallStatus::Requested as i16)
            .await
            .unwrap();
        let err = unfinished(UpdateInstallStatus::Running as i16)
            .await
            .unwrap_err();
        assert!(err.as_database_error().unwrap().is_unique_violation());
    }

    #[sqlx::test]
    async fn process_list_is_live_and_errors_say_why(pool: PgPool) {
        let (mut client, pool, sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let ep = env_and_endpoints(&pool, &["a"]).await[0];
        let ask = |id: Uuid| {
            authed(
                GetProcessListRequest {
                    endpoint_id: id.to_string(),
                },
                &token,
            )
        };

        assert_eq!(
            client.get_process_list(ask(ep)).await.unwrap_err().code(),
            tonic::Code::Unavailable
        );
        assert_eq!(
            client
                .get_process_list(ask(Uuid::now_v7()))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::NotFound
        );

        let (mut rx, _reg) = online(&sessions, ep);
        let agent = {
            let sessions = sessions.clone();
            tokio::spawn(async move {
                let Some(server_message::Message::ProcessListRequest(req)) =
                    rx.recv().await.unwrap().unwrap().message
                else {
                    panic!("expected a ProcessListRequest");
                };
                sessions.complete_process_list(
                    ep,
                    ProcessList {
                        request_id: req.request_id,
                        processes: vec![ProcessInfo {
                            pid: 1,
                            name: "init".into(),
                            ..Default::default()
                        }],
                    },
                );
            })
        };
        let list = client.get_process_list(ask(ep)).await.unwrap().into_inner();
        agent.await.unwrap();
        assert_eq!(list.processes[0].name, "init");
        assert!(list.received_at.is_some());
    }

    #[sqlx::test]
    async fn check_updates_stores_the_new_list_and_errors_say_why(pool: PgPool) {
        let (mut client, pool, sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let ep = env_and_endpoints(&pool, &["a"]).await[0];
        let ask = || {
            authed(
                CheckUpdatesRequest {
                    endpoint_id: ep.to_string(),
                },
                &token,
            )
        };
        let pending =
            |keys: &[(&str, bool)], secs: i64| valencermm_proto::common::v1::PendingUpdates {
                known: true,
                updates: keys
                    .iter()
                    .map(|(k, sec)| valencermm_proto::common::v1::PendingUpdate {
                        install_key: k.to_string(),
                        title: k.to_string(),
                        security: Some(*sec),
                        ..Default::default()
                    })
                    .collect(),
                metadata_refreshed_at: Some(prost_types::Timestamp {
                    seconds: secs,
                    nanos: 0,
                }),
            };
        crate::ingest::pending_updates(&pool, ep, &pending(&[("old", false)], 1_000))
            .await
            .unwrap();

        // Offline: refused, and there is no session to send to.
        assert_eq!(
            client.check_updates(ask()).await.unwrap_err().code(),
            tonic::Code::Unavailable
        );

        // A failed check keeps the previous list and refresh time.
        let (rx, _reg) = online(&sessions, ep);
        type Rx =
            tokio::sync::mpsc::Receiver<Result<valencermm_proto::agent::v1::ServerMessage, Status>>;
        // Plays the Agent: takes the request, stores `list` as the Session would, then says Done.
        async fn agent(
            (sessions, pool, ep): (Arc<Sessions>, PgPool, Uuid),
            mut rx: Rx,
            ok: bool,
            list: Option<valencermm_proto::common::v1::PendingUpdates>,
        ) -> Rx {
            let Some(server_message::Message::CheckUpdatesRequest(req)) =
                rx.recv().await.unwrap().unwrap().message
            else {
                panic!("expected a CheckUpdatesRequest");
            };
            if let Some(list) = list {
                crate::ingest::pending_updates(&pool, ep, &list)
                    .await
                    .unwrap();
            }
            let request_id = req.request_id;
            sessions.complete_check_updates(ep, CheckUpdatesDone { request_id, ok });
            rx
        }
        let world = (sessions.clone(), pool.clone(), ep);
        let fake = tokio::spawn(agent(world.clone(), rx, false, None));
        let err = client.check_updates(ask()).await.unwrap_err();
        let rx = fake.await.unwrap();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        let kept: (i64, Option<DateTime<Utc>>) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM pending_updates), update_metadata_refreshed_at
             FROM endpoints WHERE id = $1",
        )
        .bind(ep)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(kept.0, 1);
        assert_eq!(kept.1.unwrap().timestamp(), 1_000);

        // A good check replaces both and returns the counts.
        let fake = tokio::spawn(agent(
            world,
            rx,
            true,
            Some(pending(&[("a", true), ("b", false), ("c", false)], 2_000)),
        ));
        let got = client.check_updates(ask()).await.unwrap().into_inner();
        fake.await.unwrap();
        assert_eq!((got.regular, got.security), (2, 1));
        assert_eq!(got.metadata_refreshed_at.unwrap().seconds, 2_000);
        let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM pending_updates")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(stored, 3);
        let commands: i64 = sqlx::query_scalar("SELECT count(*) FROM commands")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(commands, 0);
    }

    #[sqlx::test]
    async fn list_pending_updates_is_ordered_known_and_access_controlled(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        add_user(&mut client, &admin, "bob").await;
        add_user(&mut client, &admin, "eve").await;
        let (env, ep) = (Uuid::now_v7(), Uuid::now_v7());
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, 'lab')")
            .bind(env)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO endpoints (id, environment_id, hostname) VALUES ($1, $2, 'h')")
            .bind(ep)
            .bind(env)
            .execute(&pool)
            .await
            .unwrap();
        for (key, title, security) in [
            ("a", "Alpha", Some(false)),
            ("b", "Beta", Some(false)),
            ("z", "Zed", Some(true)),
            ("n", "Aardvark", None),
        ] {
            sqlx::query(
                "INSERT INTO pending_updates (endpoint_id, install_key, title, security, new_version)
                 VALUES ($1, $2, $3, $4, '2')",
            )
            .bind(ep)
            .bind(key)
            .bind(title)
            .bind(security)
            .execute(&pool)
            .await
            .unwrap();
        }
        client
            .add_environment_member(authed(
                EnvironmentMemberRequest {
                    environment_id: env.to_string(),
                    username: "bob".into(),
                },
                &admin,
            ))
            .await
            .unwrap();
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();
        let eve = login(&mut client, "eve", PASSWORD).await.unwrap();
        let ask = |id: Uuid, t: &str| {
            authed(
                ListPendingUpdatesRequest {
                    endpoint_id: id.to_string(),
                },
                t,
            )
        };

        // Unknown list: last known rows, security first, then by title.
        for token in [&admin, &bob] {
            let r = client
                .list_pending_updates(ask(ep, token))
                .await
                .unwrap()
                .into_inner();
            assert!(!r.known);
            assert!(r.refreshed_at.is_none());
            let titles: Vec<_> = r.updates.iter().map(|u| u.title.as_str()).collect();
            assert_eq!(titles, ["Zed", "Aardvark", "Alpha", "Beta"]);
            assert_eq!(r.updates[0].security, Some(true));
            assert_eq!(r.updates[1].security, None);
        }

        sqlx::query("UPDATE endpoints SET update_metadata_refreshed_at = '2026-01-02T03:04:05Z'")
            .execute(&pool)
            .await
            .unwrap();
        let r = client
            .list_pending_updates(ask(ep, &admin))
            .await
            .unwrap()
            .into_inner();
        assert!(r.known);
        assert_eq!(r.refreshed_at.unwrap().seconds, 1_767_323_045);

        let get_process_list_code = code(
            client
                .get_process_list(authed(
                    GetProcessListRequest {
                        endpoint_id: ep.to_string(),
                    },
                    &eve,
                ))
                .await,
        );
        assert_eq!(get_process_list_code, tonic::Code::PermissionDenied);
        assert_eq!(
            code(client.list_pending_updates(ask(ep, &eve)).await),
            get_process_list_code
        );
        assert_eq!(
            code(
                client
                    .list_pending_updates(ask(Uuid::now_v7(), &admin))
                    .await
            ),
            tonic::Code::NotFound
        );
    }

    #[sqlx::test]
    async fn list_installed_software_is_ordered_and_access_controlled(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        add_user(&mut client, &admin, "eve").await;
        let eve = login(&mut client, "eve", PASSWORD).await.unwrap();
        let (env, ep) = (Uuid::now_v7(), Uuid::now_v7());
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, 'lab')")
            .bind(env)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO endpoints (id, environment_id, hostname) VALUES ($1, $2, 'h')")
            .bind(ep)
            .bind(env)
            .execute(&pool)
            .await
            .unwrap();
        let ask = |id: Uuid, t: &str| {
            authed(
                ListInstalledSoftwareRequest {
                    endpoint_id: id.to_string(),
                },
                t,
            )
        };

        let r = client
            .list_installed_software(ask(ep, &admin))
            .await
            .unwrap()
            .into_inner();
        assert!(r.reported_at.is_none(), "never reported");
        assert!(r.items.is_empty());

        crate::ingest::installed_software(
            &pool,
            ep,
            &valencermm_proto::common::v1::InstalledSoftware {
                known: true,
                items: ["zsh", "Bash", "curl"]
                    .into_iter()
                    .map(|name| SoftwareItem {
                        name: name.into(),
                        version: "1".into(),
                        publisher: None,
                        architecture: Some("amd64".into()),
                    })
                    .collect(),
                collected_at: None,
            },
        )
        .await
        .unwrap();
        let r = client
            .list_installed_software(ask(ep, &admin))
            .await
            .unwrap()
            .into_inner();
        assert!(r.reported_at.is_some());
        let names: Vec<_> = r.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["Bash", "curl", "zsh"], "by name, ignoring case");
        assert_eq!(r.items[0].architecture.as_deref(), Some("amd64"));

        assert_eq!(
            code(client.list_installed_software(ask(ep, &eve)).await),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            code(
                client
                    .list_installed_software(ask(Uuid::now_v7(), &admin))
                    .await
            ),
            tonic::Code::NotFound
        );
    }

    #[sqlx::test]
    async fn group_installed_software_counts_distinct_endpoints_per_version(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        add_user(&mut client, &admin, "eve").await;
        let eve = login(&mut client, "eve", PASSWORD).await.unwrap();
        let eve_id: Uuid = sqlx::query_scalar("SELECT id FROM operators WHERE username = 'eve'")
            .fetch_one(&pool)
            .await
            .unwrap();
        let (lab, prod) = (Uuid::now_v7(), Uuid::now_v7());
        for (id, name) in [(lab, "lab"), (prod, "prod")] {
            sqlx::query("INSERT INTO environments (id, name) VALUES ($1, $2)")
                .bind(id)
                .bind(name)
                .execute(&pool)
                .await
                .unwrap();
        }
        sqlx::query(
            "INSERT INTO environment_members (environment_id, operator_id) VALUES ($1, $2)",
        )
        .bind(lab)
        .bind(eve_id)
        .execute(&pool)
        .await
        .unwrap();
        let seed =
            |env: Uuid, host: &'static str, items: &'static [(&'static str, &'static str)]| {
                let pool = pool.clone();
                async move {
                    let ep = Uuid::now_v7();
                    sqlx::query(
                        "INSERT INTO endpoints (id, environment_id, hostname) VALUES ($1, $2, $3)",
                    )
                    .bind(ep)
                    .bind(env)
                    .bind(host)
                    .execute(&pool)
                    .await
                    .unwrap();
                    crate::ingest::installed_software(
                        &pool,
                        ep,
                        &valencermm_proto::common::v1::InstalledSoftware {
                            known: true,
                            items: items
                                .iter()
                                .map(|(name, version)| SoftwareItem {
                                    name: (*name).into(),
                                    version: (*version).into(),
                                    publisher: Some("pub".into()),
                                    architecture: None,
                                })
                                .collect(),
                            collected_at: None,
                        },
                    )
                    .await
                    .unwrap();
                    ep
                }
            };
        // Listed twice at one version, and two packages at another: each counts the Endpoint once.
        seed(
            lab,
            "a",
            &[
                ("openssl", "3.0"),
                ("openssl", "3.0"),
                ("libssl3", "3.1"),
                ("curl", "8"),
            ],
        )
        .await;
        seed(lab, "a2", &[("openssl", "3.0"), ("libssl3", "3.0")]).await;
        seed(prod, "b", &[("OpenSSL", "3.0"), ("OpenSSL", "2.9")]).await;
        let gone = seed(prod, "gone", &[("openssl", "3.0")]).await;
        sqlx::query("DELETE FROM endpoints WHERE id = $1")
            .bind(gone)
            .execute(&pool)
            .await
            .unwrap();
        let group = |token: &str, name: &str, environment: &str| {
            let req = authed(
                GroupInstalledSoftwareByVersionRequest {
                    name: name.into(),
                    environment: environment.into(),
                },
                token,
            );
            let mut c = client.clone();
            async move {
                c.group_installed_software_by_version(req).await.map(|r| {
                    r.into_inner()
                        .versions
                        .into_iter()
                        .map(|v| (v.name, v.version, v.endpoint_count))
                        .collect::<Vec<_>>()
                })
            }
        };
        let owned = |v: &[(&str, &str, u32)]| -> Vec<(String, String, u32)> {
            v.iter()
                .map(|(a, b, c)| ((*a).to_string(), (*b).to_string(), *c))
                .collect()
        };

        assert_eq!(
            group(&admin, "SSL", "").await.unwrap(),
            owned(&[
                ("libssl3", "3.0", 1),
                ("libssl3", "3.1", 1),
                ("openssl", "3.0", 2),
                ("OpenSSL", "2.9", 1),
                ("OpenSSL", "3.0", 1),
            ])
        );
        assert_eq!(
            group(&admin, "ssl", "prod").await.unwrap(),
            owned(&[("OpenSSL", "2.9", 1), ("OpenSSL", "3.0", 1)])
        );
        assert_eq!(
            group(&admin, "ssl", &lab.to_string()).await.unwrap(),
            owned(&[
                ("libssl3", "3.0", 1),
                ("libssl3", "3.1", 1),
                ("openssl", "3.0", 2)
            ])
        );
        assert_eq!(
            group(&eve, "ssl", "").await.unwrap(),
            owned(&[
                ("libssl3", "3.0", 1),
                ("libssl3", "3.1", 1),
                ("openssl", "3.0", 2)
            ]),
            "only her Environment"
        );
        for name in ["", "  "] {
            assert_eq!(
                group(&admin, name, "").await.unwrap_err().code(),
                tonic::Code::InvalidArgument
            );
        }
        for (token, environment) in [(&admin, "nope"), (&eve, "prod")] {
            assert_eq!(
                group(token, "ssl", environment).await.unwrap_err().code(),
                tonic::Code::NotFound
            );
        }
    }

    #[sqlx::test]
    async fn search_installed_software_matches_across_endpoints_and_respects_access(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        add_user(&mut client, &admin, "eve").await;
        let eve = login(&mut client, "eve", PASSWORD).await.unwrap();
        let eve_id: Uuid = sqlx::query_scalar("SELECT id FROM operators WHERE username = 'eve'")
            .fetch_one(&pool)
            .await
            .unwrap();
        let (lab, prod) = (Uuid::now_v7(), Uuid::now_v7());
        for (id, name) in [(lab, "lab"), (prod, "prod")] {
            sqlx::query("INSERT INTO environments (id, name) VALUES ($1, $2)")
                .bind(id)
                .bind(name)
                .execute(&pool)
                .await
                .unwrap();
        }
        sqlx::query(
            "INSERT INTO environment_members (environment_id, operator_id) VALUES ($1, $2)",
        )
        .bind(lab)
        .bind(eve_id)
        .execute(&pool)
        .await
        .unwrap();
        let seed =
            |env: Uuid, host: &'static str, items: &'static [(&'static str, &'static str)]| {
                let pool = pool.clone();
                async move {
                    let ep = Uuid::now_v7();
                    sqlx::query(
                        "INSERT INTO endpoints (id, environment_id, hostname) VALUES ($1, $2, $3)",
                    )
                    .bind(ep)
                    .bind(env)
                    .bind(host)
                    .execute(&pool)
                    .await
                    .unwrap();
                    crate::ingest::installed_software(
                        &pool,
                        ep,
                        &valencermm_proto::common::v1::InstalledSoftware {
                            known: true,
                            items: items
                                .iter()
                                .map(|(name, version)| SoftwareItem {
                                    name: (*name).into(),
                                    version: (*version).into(),
                                    publisher: Some("pub".into()),
                                    architecture: None,
                                })
                                .collect(),
                            collected_at: None,
                        },
                    )
                    .await
                    .unwrap();
                    ep
                }
            };
        let a = seed(
            lab,
            "a",
            &[("openssl", "3.0"), ("libssl3", "3.1"), ("curl", "8")],
        )
        .await;
        seed(prod, "b", &[("OpenSSL", "3.0"), ("100%_pure", "1")]).await;
        // A deleted Endpoint takes its rows with it.
        let gone = seed(prod, "gone", &[("openssl", "3.0")]).await;
        sqlx::query("DELETE FROM endpoints WHERE id = $1")
            .bind(gone)
            .execute(&pool)
            .await
            .unwrap();
        let search =
            |token: &str, name: &str, version: &str, environment: &str, size: u32, page: &str| {
                authed(
                    SearchInstalledSoftwareRequest {
                        name: name.into(),
                        version: version.into(),
                        environment: environment.into(),
                        page_size: size,
                        page_token: page.into(),
                    },
                    token,
                )
            };
        let find = |token: &str, name: &str, version: &str, environment: &str| {
            let req = search(token, name, version, environment, 0, "");
            let mut c = client.clone();
            async move { c.search_installed_software(req).await }
        };

        let r = find(&admin, "SSL", "", "").await.unwrap().into_inner();
        let mut got: Vec<_> = r
            .matches
            .iter()
            .map(|m| (m.hostname.as_str(), m.name.as_str()))
            .collect();
        got.sort(); // row order follows the database collation
        assert_eq!(
            got,
            [("a", "libssl3"), ("a", "openssl"), ("b", "OpenSSL")],
            "no deleted Endpoint"
        );
        let m = &r.matches[0];
        assert_eq!(
            (
                m.endpoint_id.as_str(),
                m.environment.as_str(),
                m.version.as_str()
            ),
            (a.to_string().as_str(), "lab", "3.1")
        );
        assert_eq!(m.publisher.as_deref(), Some("pub"));

        let r = find(&admin, "ssl", "3.0", "prod")
            .await
            .unwrap()
            .into_inner();
        assert_eq!(r.matches.len(), 1);
        let r = find(&admin, "ssl", "", &lab.to_string())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(r.matches.len(), 2, "environment by id");
        let r = find(&admin, "%_", "", "").await.unwrap().into_inner();
        assert_eq!(r.matches.len(), 1, "wildcards are literal");
        assert!(
            find(&admin, "pure", "", "")
                .await
                .unwrap()
                .into_inner()
                .matches
                .len()
                == 1
        );
        assert!(find(&admin, "c_rl", "", "")
            .await
            .unwrap()
            .into_inner()
            .matches
            .is_empty());

        let r = find(&eve, "ssl", "", "").await.unwrap().into_inner();
        assert!(r.matches.iter().all(|m| m.environment == "lab") && r.matches.len() == 2);
        let denied = find(&eve, "ssl", "", "prod").await.unwrap_err();
        let missing = find(&eve, "ssl", "", "nope").await.unwrap_err();
        assert_eq!(denied.code(), tonic::Code::NotFound);
        assert_eq!(
            (denied.code(), denied.message()),
            (missing.code(), missing.message())
        );

        assert_eq!(
            find(&admin, "  ", "", "").await.unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            client
                .search_installed_software(search(&admin, "ssl", "", "", 0, "x"))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        let mut seen = Vec::new();
        let mut token = String::new();
        loop {
            let r = client
                .search_installed_software(search(&admin, "ssl", "", "", 1, &token))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(r.matches.len(), 1);
            seen.push((r.matches[0].hostname.clone(), r.matches[0].name.clone()));
            if r.next_page_token.is_empty() {
                break;
            }
            token = r.next_page_token;
        }
        assert_eq!(seen.len(), 3, "each row exactly once");
    }

    fn code<T>(r: Result<Response<T>, Status>) -> tonic::Code {
        r.map(drop).unwrap_err().code()
    }

    async fn add_user(client: &mut OperatorServiceClient<Channel>, admin: &str, name: &str) {
        client
            .add_operator(authed(
                AddOperatorRequest {
                    username: name.into(),
                    password: PASSWORD.into(),
                    email: format!("{name}@example.com"),
                },
                admin,
            ))
            .await
            .unwrap();
    }

    /// Calls every Environment-scoped RPC as `token` against `env`, on a fresh Endpoint of it;
    /// returns each RPC's name and whether it was refused with permission_denied.
    async fn denied_by_rpc(
        client: &mut OperatorServiceClient<Channel>,
        pool: &PgPool,
        token: &str,
        env: Uuid,
    ) -> Vec<(&'static str, bool)> {
        let ep = Uuid::now_v7();
        let (cmd, pt, ui) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        sqlx::query("INSERT INTO endpoints (id, environment_id, hostname) VALUES ($1, $2, 'h')")
            .bind(ep)
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO commands (id, endpoint_id, endpoint_hostname, operator_username,
                                   interpreter, script, timeout_seconds, status)
             VALUES ($1, $2, 'h', 'x', 1, 'true', 1, 0)",
        )
        .bind(cmd)
        .bind(ep)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO pairing_tokens (id, environment_id, secret_hash, expires_at)
             VALUES ($1, $2, $3, now() + interval '1 day')",
        )
        .bind(pt)
        .bind(env)
        .bind(pt.as_bytes().to_vec())
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO update_installs (id, endpoint_id, endpoint_hostname, operator_username,
                                          selection, reboot, status)
             VALUES ($1, $2, 'h', 'x', 1, 1, 3)",
        )
        .bind(ui)
        .bind(ep)
        .execute(pool)
        .await
        .unwrap();
        let (env, ep, cmd, pt, ui) = (
            env.to_string(),
            ep.to_string(),
            cmd.to_string(),
            pt.to_string(),
            ui.to_string(),
        );
        let denied = |r: Result<(), Status>| {
            r.err()
                .is_some_and(|e| e.code() == tonic::Code::PermissionDenied)
        };
        let now = chrono::Utc::now();
        let range = (Some(ts(now - chrono::Duration::hours(1))), Some(ts(now)));
        vec![
            (
                "create_pairing_token",
                denied(
                    client
                        .create_pairing_token(authed(
                            CreatePairingTokenRequest {
                                environment_id: env.clone(),
                                ttl: None,
                            },
                            token,
                        ))
                        .await
                        .map(drop),
                ),
            ),
            (
                "list_pairing_tokens",
                denied(
                    client
                        .list_pairing_tokens(authed(
                            ListPairingTokensRequest {
                                environment_id: env.clone(),
                                page_size: 0,
                                page_token: String::new(),
                            },
                            token,
                        ))
                        .await
                        .map(drop),
                ),
            ),
            (
                "revoke_pairing_token",
                denied(
                    client
                        .revoke_pairing_token(authed(RevokePairingTokenRequest { id: pt }, token))
                        .await
                        .map(drop),
                ),
            ),
            (
                "list_endpoints",
                denied(
                    client
                        .list_endpoints(authed(
                            ListEndpointsRequest {
                                environment_id: Some(env.clone()),
                                page_size: 0,
                                page_token: String::new(),
                                ..Default::default()
                            },
                            token,
                        ))
                        .await
                        .map(drop),
                ),
            ),
            (
                "get_endpoint",
                denied(
                    client
                        .get_endpoint(authed(GetEndpointRequest { id: ep.clone() }, token))
                        .await
                        .map(drop),
                ),
            ),
            (
                "list_samples",
                denied(
                    client
                        .list_samples(authed(
                            ListSamplesRequest {
                                endpoint_id: ep.clone(),
                                start: range.0,
                                end: range.1,
                                page_size: 0,
                                page_token: String::new(),
                            },
                            token,
                        ))
                        .await
                        .map(drop),
                ),
            ),
            (
                "get_process_list",
                denied(
                    client
                        .get_process_list(authed(
                            GetProcessListRequest {
                                endpoint_id: ep.clone(),
                            },
                            token,
                        ))
                        .await
                        .map(drop),
                ),
            ),
            (
                "check_updates",
                denied(
                    client
                        .check_updates(authed(
                            CheckUpdatesRequest {
                                endpoint_id: ep.clone(),
                            },
                            token,
                        ))
                        .await
                        .map(drop),
                ),
            ),
            (
                "run_command",
                denied(
                    client
                        .run_command(authed(
                            RunCommandRequest {
                                endpoint_id: ep.clone(),
                                interpreter: Interpreter::Sh as i32,
                                script: "true".into(),
                                timeout_seconds: 0,
                                ..Default::default()
                            },
                            token,
                        ))
                        .await
                        .map(drop),
                ),
            ),
            (
                "run_command_batch",
                denied(
                    client
                        .run_command_batch(authed(
                            RunCommandBatchRequest {
                                environment_id: env.clone(),
                                endpoint_ids: vec![],
                                interpreter: Interpreter::Sh as i32,
                                script: "true".into(),
                                timeout_seconds: 0,
                                ..Default::default()
                            },
                            token,
                        ))
                        .await
                        .map(drop),
                ),
            ),
            (
                "get_command",
                denied(
                    client
                        .get_command(authed(GetCommandRequest { id: cmd }, token))
                        .await
                        .map(drop),
                ),
            ),
            (
                "list_commands",
                denied(
                    client
                        .list_commands(authed(
                            ListCommandsRequest {
                                endpoint_id: Some(ep.clone()),
                                page_size: 0,
                                page_token: String::new(),
                                batch_id: None,
                            },
                            token,
                        ))
                        .await
                        .map(drop),
                ),
            ),
            (
                "install_updates",
                denied(
                    client
                        .install_updates(authed(
                            InstallUpdatesRequest {
                                endpoint_id: ep.clone(),
                                security_only: false,
                                reboot: 0,
                            },
                            token,
                        ))
                        .await
                        .map(drop),
                ),
            ),
            (
                "get_update_install",
                denied(
                    client
                        .get_update_install(authed(GetUpdateInstallRequest { id: ui }, token))
                        .await
                        .map(drop),
                ),
            ),
            (
                "list_update_installs",
                denied(
                    client
                        .list_update_installs(authed(
                            ListUpdateInstallsRequest {
                                endpoint_id: Some(ep.clone()),
                                page_size: 0,
                                page_token: String::new(),
                            },
                            token,
                        ))
                        .await
                        .map(drop),
                ),
            ),
            (
                "revoke_endpoint",
                denied(
                    client
                        .revoke_endpoint(authed(RevokeEndpointRequest { id: ep.clone() }, token))
                        .await
                        .map(drop),
                ),
            ),
            (
                "delete_endpoint",
                denied(
                    client
                        .delete_endpoint(authed(DeleteEndpointRequest { id: ep }, token))
                        .await
                        .map(drop),
                ),
            ),
        ]
    }

    #[sqlx::test]
    async fn environment_owner_follows_membership(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        add_user(&mut client, &admin, "bob").await;
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();
        let env = Uuid::now_v7();
        sqlx::query("INSERT INTO environments (id, name, owner) VALUES ($1, 'lab', 'Acme')")
            .bind(env)
            .execute(&pool)
            .await
            .unwrap();
        let update = |token: &str| {
            authed(
                UpdateEnvironmentRequest {
                    id: env.to_string(),
                    owner: "Beta".into(),
                },
                token,
            )
        };

        // A non-member neither sees nor sets the owner.
        let envs = client
            .list_environments(authed(ListEnvironmentsRequest::default(), &bob))
            .await
            .unwrap()
            .into_inner();
        assert!(envs.environments.is_empty());
        let e = client.update_environment(update(&bob)).await.unwrap_err();
        assert_eq!(e.code(), tonic::Code::PermissionDenied);

        client
            .add_environment_member(authed(
                EnvironmentMemberRequest {
                    environment_id: env.to_string(),
                    username: "bob".into(),
                },
                &admin,
            ))
            .await
            .unwrap();
        let set = client
            .update_environment(update(&bob))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(set.owner, "Beta");
        let envs = client
            .list_environments(authed(ListEnvironmentsRequest::default(), &bob))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(envs.environments[0].owner, "Beta");
    }

    #[sqlx::test]
    async fn environments_are_an_access_boundary(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        add_user(&mut client, &admin, "bob").await;
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();
        let (env, other) = (Uuid::now_v7(), Uuid::now_v7());
        for (id, name) in [(env, "lab"), (other, "other")] {
            sqlx::query("INSERT INTO environments (id, name) VALUES ($1, $2)")
                .bind(id)
                .bind(name)
                .execute(&pool)
                .await
                .unwrap();
        }
        let who = |c: &mut OperatorServiceClient<Channel>, t: String| {
            let mut c = c.clone();
            async move {
                c.who_am_i(authed(WhoAmIRequest {}, &t))
                    .await
                    .unwrap()
                    .into_inner()
            }
        };
        assert!(who(&mut client, admin.clone()).await.is_admin);
        assert!(!who(&mut client, bob.clone()).await.is_admin);

        // Only Admins create Operators and Environments.
        assert_eq!(
            code(
                client
                    .add_operator(authed(
                        AddOperatorRequest {
                            username: "eve".into(),
                            password: PASSWORD.into(),
                            email: "eve@example.com".into()
                        },
                        &bob
                    ))
                    .await
            ),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            code(
                client
                    .create_environment(authed(
                        CreateEnvironmentRequest {
                            name: "x".into(),
                            owner: String::new()
                        },
                        &bob
                    ))
                    .await
            ),
            tonic::Code::PermissionDenied
        );

        // Not a member: everything is denied. Admin: nothing is, without any membership.
        let denied = denied_by_rpc(&mut client, &pool, &bob, env).await;
        assert!(denied.iter().all(|(_, d)| *d), "{denied:?}");
        let denied = denied_by_rpc(&mut client, &pool, &admin, env).await;
        assert!(denied.iter().all(|(_, d)| !*d), "{denied:?}");

        let member = |e: Uuid| EnvironmentMemberRequest {
            environment_id: e.to_string(),
            username: "bob".into(),
        };
        for _ in 0..2 {
            client
                .add_environment_member(authed(member(env), &admin))
                .await
                .unwrap();
        }
        let denied = denied_by_rpc(&mut client, &pool, &bob, env).await;
        assert!(denied.iter().all(|(_, d)| !*d), "{denied:?}");
        // Another Environment stays closed, and lists show only what bob can reach.
        let denied = denied_by_rpc(&mut client, &pool, &bob, other).await;
        assert!(denied.iter().all(|(_, d)| *d), "{denied:?}");
        let envs = client
            .list_environments(authed(
                ListEnvironmentsRequest {
                    page_size: 0,
                    page_token: String::new(),
                },
                &bob,
            ))
            .await
            .unwrap()
            .into_inner()
            .environments;
        assert_eq!(
            envs.iter().map(|e| e.id.clone()).collect::<Vec<_>>(),
            [env.to_string()]
        );
        let list = |t: &str| {
            authed(
                ListEndpointsRequest {
                    environment_id: None,
                    page_size: 0,
                    page_token: String::new(),
                    ..Default::default()
                },
                t,
            )
        };
        let mine = client
            .list_endpoints(list(&bob))
            .await
            .unwrap()
            .into_inner()
            .endpoints;
        let all = client
            .list_endpoints(list(&admin))
            .await
            .unwrap()
            .into_inner()
            .endpoints;
        assert!(!mine.is_empty() && mine.len() < all.len());
        assert!(mine.iter().all(|e| e.environment_id == env.to_string()));
        let cmds = |t: &str| {
            authed(
                ListCommandsRequest {
                    endpoint_id: None,
                    page_size: 0,
                    page_token: String::new(),
                    batch_id: None,
                },
                t,
            )
        };
        let mine = client
            .list_commands(cmds(&bob))
            .await
            .unwrap()
            .into_inner()
            .commands;
        let all = client
            .list_commands(cmds(&admin))
            .await
            .unwrap()
            .into_inner()
            .commands;
        assert!(!mine.is_empty() && mine.len() < all.len());

        for _ in 0..2 {
            client
                .remove_environment_member(authed(member(env), &admin))
                .await
                .unwrap();
        }
        let denied = denied_by_rpc(&mut client, &pool, &bob, env).await;
        assert!(denied.iter().all(|(_, d)| *d), "{denied:?}");

        // Members can't manage membership; the sole Admin can't remove themselves.
        assert_eq!(
            code(
                client
                    .add_environment_member(authed(member(env), &bob))
                    .await
            ),
            tonic::Code::PermissionDenied
        );
        let set = |name: &str, is_admin: bool| SetAdminRequest {
            username: name.into(),
            is_admin,
        };
        assert_eq!(
            code(client.set_admin(authed(set("admin", false), &admin)).await),
            tonic::Code::FailedPrecondition
        );
        client
            .set_admin(authed(set("bob", true), &admin))
            .await
            .unwrap();
        client
            .set_admin(authed(set("admin", false), &admin))
            .await
            .unwrap();
        let ops = client
            .list_operators(authed(ListOperatorsRequest {}, &bob))
            .await
            .unwrap()
            .into_inner()
            .operators;
        assert_eq!(
            ops.iter()
                .map(|o| (o.username.as_str(), o.is_admin))
                .collect::<Vec<_>>(),
            [("admin", false), ("bob", true)]
        );
    }

    #[sqlx::test]
    async fn disable_and_enable_are_admin_only_and_guard_the_last_enabled_admin(pool: PgPool) {
        let (mut client, _pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        for name in ["bob", "carol"] {
            add_user(&mut client, &admin, name).await;
        }
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();
        let disable = |name: &str| DisableOperatorRequest {
            username: name.into(),
        };
        let enable = |name: &str| EnableOperatorRequest {
            username: name.into(),
        };
        let listed = |ops: Vec<OperatorInfo>| {
            ops.iter()
                .map(|o| (o.username.clone(), o.disabled))
                .collect::<Vec<_>>()
        };

        // Non-Admins are refused and nothing changes.
        assert_eq!(
            code(
                client
                    .disable_operator(authed(disable("carol"), &bob))
                    .await
            ),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            code(client.enable_operator(authed(enable("carol"), &bob)).await),
            tonic::Code::PermissionDenied
        );
        let list = |client: &mut OperatorServiceClient<Channel>, t: String| {
            let mut client = client.clone();
            async move {
                client
                    .list_operators(authed(ListOperatorsRequest {}, &t))
                    .await
                    .unwrap()
                    .into_inner()
                    .operators
            }
        };
        assert!(list(&mut client, admin.clone())
            .await
            .iter()
            .all(|o| !o.disabled));

        // Unknown username; repeats are fine.
        assert_eq!(
            code(
                client
                    .disable_operator(authed(disable("nobody"), &admin))
                    .await
            ),
            tonic::Code::NotFound
        );
        assert_eq!(
            code(
                client
                    .enable_operator(authed(enable("nobody"), &admin))
                    .await
            ),
            tonic::Code::NotFound
        );
        for _ in 0..2 {
            client
                .disable_operator(authed(disable("carol"), &admin))
                .await
                .unwrap();
        }
        assert_eq!(
            listed(list(&mut client, admin.clone()).await),
            [
                ("admin".into(), false),
                ("bob".into(), false),
                ("carol".into(), true)
            ]
        );
        for _ in 0..2 {
            client
                .enable_operator(authed(enable("carol"), &admin))
                .await
                .unwrap();
        }
        client
            .enable_operator(authed(enable("bob"), &admin))
            .await
            .unwrap();

        // The only enabled Admin can't be disabled, even when another Admin is itself disabled.
        let set = |name: &str| SetAdminRequest {
            username: name.into(),
            is_admin: true,
        };
        client.set_admin(authed(set("bob"), &admin)).await.unwrap();
        client
            .disable_operator(authed(disable("bob"), &admin))
            .await
            .unwrap();
        assert_eq!(
            code(
                client
                    .disable_operator(authed(disable("admin"), &admin))
                    .await
            ),
            tonic::Code::FailedPrecondition
        );
        // A disabled Admin doesn't count for set_admin either.
        assert_eq!(
            code(
                client
                    .set_admin(authed(
                        SetAdminRequest {
                            username: "admin".into(),
                            is_admin: false
                        },
                        &admin
                    ))
                    .await
            ),
            tonic::Code::FailedPrecondition
        );
        client
            .enable_operator(authed(enable("bob"), &admin))
            .await
            .unwrap();
        client
            .disable_operator(authed(disable("admin"), &admin))
            .await
            .unwrap();
        // The disabled Admin's own session has ended.
        assert_eq!(
            code(
                client
                    .list_operators(authed(ListOperatorsRequest {}, &admin))
                    .await
            ),
            tonic::Code::Unauthenticated
        );
    }

    #[sqlx::test]
    async fn change_password_checks_current_and_keeps_calling_session(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let t1 = login(&mut client, "admin", PASSWORD).await.unwrap();
        let t2 = login(&mut client, "admin", PASSWORD).await.unwrap();
        let change = |cur: &str, new: &str| ChangePasswordRequest {
            current_password: cur.into(),
            new_password: new.into(),
        };
        let stored = || async {
            sqlx::query_scalar::<_, String>(
                "SELECT password_hash FROM operators WHERE username = 'admin'",
            )
            .fetch_one(&pool)
            .await
            .unwrap()
        };
        let before = stored().await;

        // Wrong current password, then a short new one: both refused, nothing changes.
        for req in [
            change("not the password", "a brand new password"),
            change(PASSWORD, "short"),
        ] {
            assert_eq!(
                code(client.change_password(authed(req, &t1)).await),
                tonic::Code::InvalidArgument
            );
        }
        assert_eq!(stored().await, before);
        login(&mut client, "admin", PASSWORD).await.unwrap();
        client
            .who_am_i(authed(WhoAmIRequest {}, &t2))
            .await
            .unwrap();

        client
            .change_password(authed(change(PASSWORD, "a brand new password"), &t1))
            .await
            .unwrap();
        let after = stored().await;
        assert!(after.starts_with("$argon2id$"));
        let parsed = PasswordHash::new(&after).unwrap();
        assert!(Argon2::default()
            .verify_password(b"a brand new password", &parsed)
            .is_ok());
        assert!(login(&mut client, "admin", PASSWORD).await.is_err());
        login(&mut client, "admin", "a brand new password")
            .await
            .unwrap();
        client
            .who_am_i(authed(WhoAmIRequest {}, &t1))
            .await
            .unwrap();
        assert_eq!(
            code(client.who_am_i(authed(WhoAmIRequest {}, &t2)).await),
            tonic::Code::Unauthenticated
        );
    }

    #[sqlx::test]
    async fn reset_password_is_admin_only_and_ends_sign_in_sessions(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        operators::add_operator(&pool, "bob", PASSWORD, "bob@example.com")
            .await
            .unwrap();
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        let bob1 = login(&mut client, "bob", PASSWORD).await.unwrap();
        let bob2 = login(&mut client, "bob", PASSWORD).await.unwrap();
        let reset = |name: &str, new: &str| ResetPasswordRequest {
            username: name.into(),
            new_password: new.into(),
        };

        for name in ["admin", "nobody"] {
            assert_eq!(
                code(
                    client
                        .reset_password(authed(reset(name, "a brand new password"), &bob1))
                        .await
                ),
                tonic::Code::PermissionDenied
            );
        }
        assert_eq!(
            code(
                client
                    .reset_password(authed(reset("nobody", "a brand new password"), &admin))
                    .await
            ),
            tonic::Code::NotFound
        );
        assert_eq!(
            code(
                client
                    .reset_password(authed(reset("bob", "short"), &admin))
                    .await
            ),
            tonic::Code::InvalidArgument
        );
        login(&mut client, "bob", PASSWORD).await.unwrap();
        client
            .who_am_i(authed(WhoAmIRequest {}, &bob1))
            .await
            .unwrap();

        client
            .reset_password(authed(reset("bob", "a brand new password"), &admin))
            .await
            .unwrap();
        for t in [&bob1, &bob2] {
            assert_eq!(
                code(client.who_am_i(authed(WhoAmIRequest {}, t)).await),
                tonic::Code::Unauthenticated
            );
        }
        assert!(login(&mut client, "bob", PASSWORD).await.is_err());
        login(&mut client, "bob", "a brand new password")
            .await
            .unwrap();
        client
            .who_am_i(authed(WhoAmIRequest {}, &admin))
            .await
            .unwrap();

        // An Admin resetting their own password ends the calling sign-in session too.
        client
            .reset_password(authed(reset("admin", "another new password"), &admin))
            .await
            .unwrap();
        assert_eq!(
            code(client.who_am_i(authed(WhoAmIRequest {}, &admin)).await),
            tonic::Code::Unauthenticated
        );
    }

    async fn operator_id(pool: &PgPool, name: &str) -> Uuid {
        sqlx::query_scalar("SELECT id FROM operators WHERE username = $1")
            .bind(name)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn alert_settings_are_validated_and_access_controlled(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        for u in ["bob", "carol"] {
            add_user(&mut client, &admin, u).await;
        }
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();
        let carol = login(&mut client, "carol", PASSWORD).await.unwrap();
        let ep = env_and_endpoints(&pool, &["h"]).await[0];
        let env: Uuid = sqlx::query_scalar("SELECT environment_id FROM endpoints WHERE id = $1")
            .bind(ep)
            .fetch_one(&pool)
            .await
            .unwrap();
        client
            .add_environment_member(authed(
                EnvironmentMemberRequest {
                    environment_id: env.to_string(),
                    username: "bob".into(),
                },
                &admin,
            ))
            .await
            .unwrap();
        let env_settings = |token: &str, minutes: u32, who: &[&str]| {
            authed(
                SetEnvironmentAlertSettingsRequest {
                    environment_id: env.to_string(),
                    offline_threshold_minutes: minutes,
                    alert_recipients: who
                        .iter()
                        .map(|s| AlertRecipient {
                            username: s.to_string(),
                            dashboard: true,
                            email: false,
                        })
                        .collect(),
                    ..Default::default()
                },
                token,
            )
        };

        // Resource thresholds: 50 to 99 percent or 0 (off); absent keeps the current value.
        let created = client
            .list_environments(authed(ListEnvironmentsRequest::default(), &admin))
            .await
            .unwrap()
            .into_inner()
            .environments;
        assert_eq!(
            (
                created[0].cpu_threshold_percent,
                created[0].memory_threshold_percent,
                created[0].disk_threshold_percent
            ),
            (90, 90, 90)
        );
        for bad in [1, 49, 100] {
            let mut req = env_settings(&admin, 15, &[]);
            req.get_mut().disk_threshold_percent = Some(bad);
            assert_eq!(
                code(client.set_environment_alert_settings(req).await),
                tonic::Code::InvalidArgument
            );
        }
        let mut req = env_settings(&admin, 15, &[]);
        req.get_mut().cpu_threshold_percent = Some(0);
        req.get_mut().disk_threshold_percent = Some(80);
        let set = client
            .set_environment_alert_settings(req)
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            (
                set.cpu_threshold_percent,
                set.memory_threshold_percent,
                set.disk_threshold_percent
            ),
            (0, 90, 80)
        );
        let set = client
            .set_environment_alert_settings(env_settings(&admin, 15, &[]))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            (set.cpu_threshold_percent, set.disk_threshold_percent),
            (0, 80)
        );

        // Watched services: validated, deduplicated; absent keeps the list, empty clears it.
        let watch = |names: &[&str]| {
            let mut req = env_settings(&admin, 15, &[]);
            req.get_mut().watched_services = Some(WatchedServices {
                names: names.iter().map(|s| s.to_string()).collect(),
            });
            req
        };
        for bad in ["a b", "x;y", "-x", &"a".repeat(257)] {
            let err = client
                .set_environment_alert_settings(watch(&["ok", bad]))
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
            assert!(err.message().contains(bad), "{}", err.message());
        }
        let many: Vec<String> = (0..51).map(|i| format!("s{i}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(
            code(client.set_environment_alert_settings(watch(&many)).await),
            tonic::Code::InvalidArgument
        );
        let set = client
            .set_environment_alert_settings(watch(&["nginx", "sshd.service", "nginx"]))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(set.watched_services, ["nginx", "sshd.service"]);
        let set = client
            .set_environment_alert_settings(env_settings(&admin, 15, &[]))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(set.watched_services, ["nginx", "sshd.service"]);
        let listed = client
            .list_environments(authed(ListEnvironmentsRequest::default(), &admin))
            .await
            .unwrap()
            .into_inner()
            .environments;
        assert_eq!(listed[0].watched_services, ["nginx", "sshd.service"]);
        let set = client
            .set_environment_alert_settings(watch(&[]))
            .await
            .unwrap()
            .into_inner();
        assert!(set.watched_services.is_empty());

        // Thresholds: 5 and 43200 minutes are the limits.
        for minutes in [4, 43_201] {
            assert_eq!(
                code(
                    client
                        .set_environment_alert_settings(env_settings(&admin, minutes, &[]))
                        .await
                ),
                tonic::Code::InvalidArgument
            );
        }
        for minutes in [5, 43_200] {
            client
                .set_environment_alert_settings(env_settings(&admin, minutes, &[]))
                .await
                .unwrap();
        }
        // Only Admins; recipients must be known and have access.
        assert_eq!(
            code(
                client
                    .set_environment_alert_settings(env_settings(&bob, 15, &[]))
                    .await
            ),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            code(
                client
                    .set_environment_alert_settings(env_settings(&admin, 15, &["carol"]))
                    .await
            ),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            code(
                client
                    .set_environment_alert_settings(env_settings(&admin, 15, &["nobody"]))
                    .await
            ),
            tonic::Code::NotFound
        );
        let set = client
            .set_environment_alert_settings(env_settings(&admin, 20, &["bob", "admin"]))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            (
                set.offline_threshold_minutes,
                set.alert_recipients
                    .iter()
                    .map(|r| (r.username.as_str(), r.dashboard, r.email))
                    .collect::<Vec<_>>()
            ),
            (20, vec![("admin", true, false), ("bob", true, false)])
        );
        // A failed replace leaves the list untouched.
        client
            .set_environment_alert_settings(env_settings(&admin, 15, &["bob", "carol"]))
            .await
            .unwrap_err();
        let listed = client
            .list_environments(authed(ListEnvironmentsRequest::default(), &admin))
            .await
            .unwrap()
            .into_inner()
            .environments;
        assert_eq!(listed[0].alert_recipients.len(), 2);
        assert_eq!(listed[0].offline_threshold_minutes, 20);

        // Endpoints: any Operator with access, not others.
        let ep_settings = |token: &str, enabled: bool, minutes: Option<u32>| {
            authed(
                SetEndpointAlertSettingsRequest {
                    endpoint_id: ep.to_string(),
                    alerts_enabled: enabled,
                    offline_threshold_minutes: minutes,
                    ..Default::default()
                },
                token,
            )
        };
        assert_eq!(
            code(
                client
                    .set_endpoint_alert_settings(ep_settings(&carol, true, None))
                    .await
            ),
            tonic::Code::PermissionDenied
        );
        for minutes in [4, 43_201] {
            assert_eq!(
                code(
                    client
                        .set_endpoint_alert_settings(ep_settings(&bob, true, Some(minutes)))
                        .await
                ),
                tonic::Code::InvalidArgument
            );
        }
        let e = client
            .set_endpoint_alert_settings(ep_settings(&bob, false, Some(5)))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            (e.alerts_enabled, e.offline_threshold_minutes, e.alert_open),
            (false, Some(5), false)
        );
        let e = client
            .set_endpoint_alert_settings(ep_settings(&bob, true, None))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            (e.alerts_enabled, e.offline_threshold_minutes),
            (true, None)
        );

        // Resource threshold overrides: 0 or 50..=99 each; absent clears.
        let resource = |cpu, memory, disk| {
            authed(
                SetEndpointAlertSettingsRequest {
                    endpoint_id: ep.to_string(),
                    alerts_enabled: true,
                    cpu_threshold_percent: cpu,
                    memory_threshold_percent: memory,
                    disk_threshold_percent: disk,
                    ..Default::default()
                },
                &bob,
            )
        };
        for bad in [1, 49, 100] {
            for req in [
                resource(Some(bad), None, None),
                resource(None, Some(bad), None),
                resource(None, None, Some(bad)),
            ] {
                assert_eq!(
                    code(client.set_endpoint_alert_settings(req).await),
                    tonic::Code::InvalidArgument
                );
            }
        }
        for ok in [0, 50, 99] {
            let e = client
                .set_endpoint_alert_settings(resource(Some(ok), Some(ok), Some(ok)))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(
                (
                    e.cpu_threshold_percent,
                    e.memory_threshold_percent,
                    e.disk_threshold_percent
                ),
                (Some(ok), Some(ok), Some(ok))
            );
        }
        let e = client
            .set_endpoint_alert_settings(resource(None, None, None))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            (
                e.cpu_threshold_percent,
                e.memory_threshold_percent,
                e.disk_threshold_percent
            ),
            (None, None, None)
        );
        let stored: (Option<i32>, Option<i32>, Option<i32>) = sqlx::query_as(
            "SELECT cpu_threshold_percent, memory_threshold_percent, disk_threshold_percent
             FROM endpoints WHERE id = $1",
        )
        .bind(ep)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(stored, (None, None, None));
        for bad in [49, 100] {
            for col in ["cpu", "memory", "disk"] {
                sqlx::query(&format!(
                    "UPDATE endpoints SET {col}_threshold_percent = {bad} WHERE id = $1"
                ))
                .bind(ep)
                .execute(&pool)
                .await
                .unwrap_err();
            }
        }

        // Watched services: members only, validated, replaced as a whole.
        let watch = |token: &str, add: &[&str], exclude: &[&str]| {
            authed(
                SetEndpointWatchedServicesRequest {
                    endpoint_id: ep.to_string(),
                    add: add.iter().map(|s| s.to_string()).collect(),
                    exclude: exclude.iter().map(|s| s.to_string()).collect(),
                },
                token,
            )
        };
        assert_eq!(
            code(
                client
                    .set_endpoint_watched_services(watch(&carol, &["redis"], &[]))
                    .await
            ),
            tonic::Code::PermissionDenied
        );
        for (add, exclude) in [(&["bad name"][..], &[][..]), (&[][..], &["-x"][..])] {
            assert_eq!(
                code(
                    client
                        .set_endpoint_watched_services(watch(&bob, add, exclude))
                        .await
                ),
                tonic::Code::InvalidArgument
            );
        }
        let many: Vec<String> = (0..1000).map(|i| format!("svc{i}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(
            code(
                client
                    .set_endpoint_watched_services(watch(&bob, &many, &[]))
                    .await
            ),
            tonic::Code::InvalidArgument
        );
        let get = |token: &str| authed(GetEndpointRequest { id: ep.to_string() }, token);
        let e = client.get_endpoint(get(&bob)).await.unwrap().into_inner();
        assert!(e.watched_services_add.is_empty() && e.watched_services_exclude.is_empty());
        let e = client
            .set_endpoint_watched_services(watch(&bob, &["redis"], &["sshd.service"]))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(e.watched_services_add, ["redis"]);
        let e = client.get_endpoint(get(&bob)).await.unwrap().into_inner();
        assert_eq!(e.watched_services_add, ["redis"]);
        assert_eq!(e.watched_services_exclude, ["sshd.service"]);
        assert_eq!(e.watched_services, ["redis"]);
    }

    #[sqlx::test]
    async fn notifications_are_per_operator_newest_first_and_follow_access(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        add_user(&mut client, &admin, "bob").await;
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();
        let ep = env_and_endpoints(&pool, &["h"]).await[0];
        let env: Uuid = sqlx::query_scalar("SELECT environment_id FROM endpoints WHERE id = $1")
            .bind(ep)
            .fetch_one(&pool)
            .await
            .unwrap();
        let (admin_id, bob_id) = (
            operator_id(&pool, "admin").await,
            operator_id(&pool, "bob").await,
        );
        sqlx::query(
            "INSERT INTO environment_members (environment_id, operator_id) VALUES ($1, $2)",
        )
        .bind(env)
        .bind(bob_id)
        .execute(&pool)
        .await
        .unwrap();
        let mut ids = Vec::new();
        for (owner, kind) in [(bob_id, 1), (admin_id, 1), (bob_id, 2)] {
            let id = Uuid::now_v7();
            sqlx::query(
                "INSERT INTO notifications (id, operator_id, environment_id, hostname, kind,
                                            last_seen_at, offline_seconds, environment_name)
                 VALUES ($1, $2, $3, 'h', $4, now(), CASE WHEN $4 = 2 THEN 90 END, 'e')",
            )
            .bind(id)
            .bind(owner)
            .bind(env)
            .bind(kind as i16)
            .execute(&pool)
            .await
            .unwrap();
            ids.push(id);
        }
        let list = |mut c: OperatorServiceClient<Channel>, token: String| async move {
            c.list_notifications(authed(ListNotificationsRequest::default(), &token))
                .await
                .unwrap()
                .into_inner()
                .notifications
        };

        let mine = list(client.clone(), bob.clone()).await;
        assert_eq!(
            mine.iter().map(|n| n.id.clone()).collect::<Vec<_>>(),
            vec![ids[2].to_string(), ids[0].to_string()]
        );
        assert_eq!(
            mine[0].offline_duration.as_ref().map(|d| d.seconds),
            Some(90)
        );
        assert_eq!(mine[1].offline_duration, None);
        assert!(mine[0].read_at.is_none());

        // Marking is limited to the caller's own Notifications.
        let mark = |id: Uuid, token: &str| {
            authed(MarkNotificationReadRequest { id: id.to_string() }, token)
        };
        assert_eq!(
            code(client.mark_notification_read(mark(ids[1], &bob)).await),
            tonic::Code::NotFound
        );
        client
            .mark_notification_read(mark(ids[0], &bob))
            .await
            .unwrap();
        assert!(list(client.clone(), bob.clone()).await[1].read_at.is_some());
        client
            .mark_all_notifications_read(authed(MarkAllNotificationsReadRequest {}, &bob))
            .await
            .unwrap();
        assert!(list(client.clone(), bob.clone())
            .await
            .iter()
            .all(|n| n.read_at.is_some()));
        assert!(list(client.clone(), admin.clone()).await[0]
            .read_at
            .is_none());

        // Paging, then losing access to the Environment hides them, but keeps the rows.
        let page = client
            .list_notifications(authed(
                ListNotificationsRequest {
                    page_size: 1,
                    page_token: String::new(),
                },
                &bob,
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            (page.notifications.len(), page.next_page_token.is_empty()),
            (1, false)
        );
        sqlx::query("DELETE FROM environment_members WHERE operator_id = $1")
            .bind(bob_id)
            .execute(&pool)
            .await
            .unwrap();
        assert!(list(client.clone(), bob.clone()).await.is_empty());
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM notifications WHERE operator_id = $1"
            )
            .bind(bob_id)
            .fetch_one(&pool)
            .await
            .unwrap(),
            2
        );
    }

    #[sqlx::test]
    async fn operator_emails(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        add_user(&mut client, &admin, "bob").await;
        add_user(&mut client, &admin, "carol").await;
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();
        let set = |name: &str, email: &str| SetOperatorEmailRequest {
            username: name.into(),
            email: email.into(),
        };
        let email_of = |name: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, Option<String>>(
                    "SELECT email FROM operators WHERE username = $1",
                )
                .bind(name)
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };

        // Add Operator validates the address.
        let add = |email: &str| AddOperatorRequest {
            username: "dave".into(),
            password: PASSWORD.into(),
            email: email.into(),
        };
        let err = client
            .add_operator(authed(add("a@b"), &admin))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("email"));
        assert_eq!(
            code(
                client
                    .add_operator(authed(add("Bob@EXAMPLE.com"), &admin))
                    .await
            ),
            tonic::Code::AlreadyExists
        );

        // Own address: allowed; someone else's: denied and unchanged.
        client
            .set_operator_email(authed(set("bob", "new@example.com"), &bob))
            .await
            .unwrap();
        assert_eq!(email_of("bob").await.as_deref(), Some("new@example.com"));
        assert_eq!(
            code(
                client
                    .set_operator_email(authed(set("carol", "x@example.com"), &bob))
                    .await
            ),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            email_of("carol").await.as_deref(),
            Some("carol@example.com")
        );

        // An Admin may change anyone's; unknown names are NOT_FOUND.
        client
            .set_operator_email(authed(set("carol", "c2@example.com"), &admin))
            .await
            .unwrap();
        assert_eq!(email_of("carol").await.as_deref(), Some("c2@example.com"));
        assert_eq!(
            code(
                client
                    .set_operator_email(authed(set("nobody", "x@example.com"), &admin))
                    .await
            ),
            tonic::Code::NotFound
        );
        assert_eq!(
            code(
                client
                    .set_operator_email(authed(set("carol", "NEW@example.com"), &admin))
                    .await
            ),
            tonic::Code::AlreadyExists
        );

        // Lists and WhoAmI show emails; a null one is unset.
        sqlx::query("UPDATE operators SET email = NULL WHERE username = 'admin'")
            .execute(&pool)
            .await
            .unwrap();
        let ops = client
            .list_operators(authed(ListOperatorsRequest {}, &admin))
            .await
            .unwrap()
            .into_inner()
            .operators;
        assert_eq!(
            ops.iter()
                .map(|o| (o.username.as_str(), o.email.as_deref()))
                .collect::<Vec<_>>(),
            [
                ("admin", None),
                ("bob", Some("new@example.com")),
                ("carol", Some("c2@example.com"))
            ]
        );
        let me = client
            .who_am_i(authed(WhoAmIRequest {}, &bob))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(me.email.as_deref(), Some("new@example.com"));
    }

    async fn insert_alert(pool: &PgPool, endpoint: Uuid) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query("INSERT INTO alerts (id, endpoint_id, last_seen_at) VALUES ($1, $2, now())")
            .bind(id)
            .bind(endpoint)
            .execute(pool)
            .await
            .unwrap();
        id
    }

    #[sqlx::test]
    async fn alerts_filter_by_kind_and_allow_one_open_per_kind(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        let ep = env_and_endpoints(&pool, &["h"]).await[0];
        let first = insert_alert(&pool, ep).await;
        // The kind defaults to offline, and a second open Alert of a kind is refused.
        let kind: i16 = sqlx::query_scalar("SELECT kind FROM alerts WHERE id = $1")
            .bind(first)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(kind, 1);
        let insert = |kind: i16| {
            sqlx::query(
                "INSERT INTO alerts (id, endpoint_id, last_seen_at, kind) VALUES ($1, $2, now(), $3)",
            )
            .bind(Uuid::now_v7())
            .bind(ep)
            .bind(kind)
            .execute(&pool)
        };
        match insert(1).await {
            Err(sqlx::Error::Database(e)) => assert!(e.is_unique_violation()),
            r => panic!("expected a unique violation, got {r:?}"),
        }
        insert(2).await.unwrap();
        sqlx::query("UPDATE alerts SET resolved_at = now() WHERE id = $1")
            .bind(first)
            .execute(&pool)
            .await
            .unwrap();
        insert(1).await.unwrap();

        let kinds = |kind: Option<AlertKind>| {
            let mut c = client.clone();
            let admin = admin.clone();
            async move {
                let mut k: Vec<i32> = c
                    .list_alerts(authed(
                        ListAlertsRequest {
                            kind: kind.map(|k| k as i32),
                            ..Default::default()
                        },
                        &admin,
                    ))
                    .await
                    .unwrap()
                    .into_inner()
                    .alerts
                    .into_iter()
                    .map(|a| a.kind)
                    .collect();
                k.sort();
                k
            }
        };
        assert_eq!(kinds(None).await, [1, 2]);
        assert_eq!(kinds(Some(AlertKind::Offline)).await, [1]);
        assert_eq!(kinds(Some(AlertKind::Behind)).await, [2]);
        assert!(kinds(Some(AlertKind::NotBackAfterReboot)).await.is_empty());
    }

    #[sqlx::test]
    async fn alerts_follow_access_and_can_be_snoozed_resolved_and_annotated(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        for u in ["bob", "carol"] {
            add_user(&mut client, &admin, u).await;
        }
        let (bob, carol) = (
            login(&mut client, "bob", PASSWORD).await.unwrap(),
            login(&mut client, "carol", PASSWORD).await.unwrap(),
        );
        let ep = env_and_endpoints(&pool, &["h"]).await[0];
        let env: Uuid = sqlx::query_scalar("SELECT environment_id FROM endpoints WHERE id = $1")
            .bind(ep)
            .fetch_one(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO environment_members (environment_id, operator_id) VALUES ($1, $2)",
        )
        .bind(env)
        .bind(operator_id(&pool, "bob").await)
        .execute(&pool)
        .await
        .unwrap();
        let alert_id = insert_alert(&pool, ep).await;
        let id = alert_id.to_string();
        let count = |mut c: OperatorServiceClient<Channel>, token: String| async move {
            c.count_unhandled_alerts(authed(CountUnhandledAlertsRequest {}, &token))
                .await
                .unwrap()
                .into_inner()
                .count
        };
        let list = |mut c: OperatorServiceClient<Channel>, token: String, snoozed: bool| async move {
            c.list_alerts(authed(
                ListAlertsRequest {
                    include_snoozed: snoozed,
                    ..Default::default()
                },
                &token,
            ))
            .await
            .unwrap()
            .into_inner()
            .alerts
        };
        let by_id = |token: &str| authed(AlertIdRequest { id: id.clone() }, token);
        let action = |text: &str, token: &str| {
            authed(
                AddAlertActionRequest {
                    id: id.clone(),
                    text: text.into(),
                },
                token,
            )
        };

        // Access: a non-member sees nothing and gets NOT_FOUND; a member or Admin sees it.
        assert_eq!(count(client.clone(), carol.clone()).await, 0);
        assert!(list(client.clone(), carol.clone(), true).await.is_empty());
        assert_eq!(
            code(client.resolve_alert(by_id(&carol)).await),
            tonic::Code::NotFound
        );
        assert_eq!(
            code(client.snooze_alert(by_id(&carol)).await),
            tonic::Code::NotFound
        );
        assert_eq!(
            code(client.add_alert_action(action("x", &carol)).await),
            tonic::Code::NotFound
        );
        for token in [&bob, &admin] {
            assert_eq!(count(client.clone(), token.clone()).await, 1);
        }
        let a = list(client.clone(), bob.clone(), false).await.remove(0);
        assert_eq!(
            (a.environment_name.as_str(), a.severity, a.kind),
            (
                "lab",
                AlertSeverity::Warning as i32,
                AlertKind::Offline as i32
            )
        );
        assert!(a.message.starts_with("h has been offline since"));

        // Notes: validated, trimmed; the latest is the last action.
        for bad in ["", "  ", "a\nb", &"x".repeat(201)] {
            assert_eq!(
                code(client.add_alert_action(action(bad, &bob)).await),
                tonic::Code::InvalidArgument
            );
        }
        client
            .add_alert_action(action(" first ", &bob))
            .await
            .unwrap();
        let a = client
            .add_alert_action(action(&"x".repeat(200), &admin))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(a.last_action, Some("x".repeat(200)));

        // Snoozed: out of the count and default list until it lapses.
        let a = client.snooze_alert(by_id(&bob)).await.unwrap().into_inner();
        assert!(a.snoozed_until.is_some());
        assert_eq!(count(client.clone(), bob.clone()).await, 0);
        assert!(list(client.clone(), bob.clone(), false).await.is_empty());
        assert_eq!(list(client.clone(), bob.clone(), true).await.len(), 1);
        sqlx::query("UPDATE alerts SET snoozed_until = now() - interval '1 second'")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(count(client.clone(), bob.clone()).await, 1);
        assert_eq!(list(client.clone(), bob.clone(), false).await.len(), 1);

        // Resolved by hand: gone from the count; notes still allowed; no second resolve or snooze.
        let a = client
            .resolve_alert(by_id(&bob))
            .await
            .unwrap()
            .into_inner();
        assert!(a.resolved_at.is_some());
        assert_eq!(count(client.clone(), bob.clone()).await, 0);
        assert!(list(client.clone(), bob.clone(), true).await.is_empty());
        assert_eq!(
            code(client.resolve_alert(by_id(&bob)).await),
            tonic::Code::FailedPrecondition
        );
        assert_eq!(
            code(client.snooze_alert(by_id(&bob)).await),
            tonic::Code::FailedPrecondition
        );
        client.add_alert_action(action("done", &bob)).await.unwrap();
        let resolved = client
            .list_alerts(authed(
                ListAlertsRequest {
                    include_resolved: true,
                    ..Default::default()
                },
                &bob,
            ))
            .await
            .unwrap()
            .into_inner()
            .alerts;
        assert_eq!(resolved[0].last_action.as_deref(), Some("done"));
    }

    #[sqlx::test]
    async fn update_policy_is_stored_validated_audited_and_access_controlled(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        for u in ["bob", "carol"] {
            add_user(&mut client, &admin, u).await;
        }
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();
        let carol = login(&mut client, "carol", PASSWORD).await.unwrap();
        let ep = env_and_endpoints(&pool, &["h"]).await[0];
        let env: Uuid = sqlx::query_scalar("SELECT environment_id FROM endpoints WHERE id = $1")
            .bind(ep)
            .fetch_one(&pool)
            .await
            .unwrap();
        client
            .add_environment_member(authed(
                EnvironmentMemberRequest {
                    environment_id: env.to_string(),
                    username: "bob".into(),
                },
                &admin,
            ))
            .await
            .unwrap();
        let get = |token: &str, id: Uuid| {
            authed(
                GetUpdatePolicyRequest {
                    environment_id: id.to_string(),
                },
                token,
            )
        };
        let good = UpdatePolicy {
            enabled: true,
            days: vec![1, 3, 5],
            start_time: "02:30".into(),
            length_hours: 4,
            selection: UpdateSelection::Security.into(),
            reboot: UpdateRebootPolicy::Never.into(),
            timezone: "Europe/Berlin".into(),
            behind_days: 30,
            behind_windows: 3,
            stale_days: 10,
        };
        let set = |token: &str, id: Uuid, policy: UpdatePolicy| {
            authed(
                SetUpdatePolicyRequest {
                    environment_id: id.to_string(),
                    policy: Some(policy),
                },
                token,
            )
        };

        // Never configured: the defaults.
        let p = client
            .get_update_policy(get(&bob, env))
            .await
            .unwrap()
            .into_inner();
        assert!(!p.enabled && p.days.is_empty());
        assert_eq!(p.selection, UpdateSelection::All as i32);
        assert_eq!(p.reboot, UpdateRebootPolicy::IfRequired as i32);
        assert_eq!(p.timezone, "UTC");
        assert!((1..=8).contains(&p.length_hours));
        assert_eq!((p.behind_days, p.behind_windows, p.stale_days), (14, 2, 7));

        // Rejections store nothing.
        let with = |f: &dyn Fn(&mut UpdatePolicy)| {
            let mut p = good.clone();
            f(&mut p);
            p
        };
        for bad in [
            with(&|p| p.length_hours = 0),
            with(&|p| p.length_hours = 9),
            with(&|p| p.start_time = "25:00".into()),
            with(&|p| p.days.clear()),
            with(&|p| p.days = vec![1, 1]),
            with(&|p| p.days = vec![8]),
            with(&|p| p.timezone = "Mars/Base".into()),
            with(&|p| p.selection = 0),
            with(&|p| p.reboot = 0),
            with(&|p| p.behind_days = 0),
            with(&|p| p.behind_windows = 0),
            with(&|p| p.stale_days = 0),
            with(&|p| p.stale_days = 3651),
        ] {
            assert_eq!(
                code(client.set_update_policy(set(&bob, env, bad)).await),
                tonic::Code::InvalidArgument
            );
        }
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM update_policies")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows, 0);

        // A member sets and reads it back, then disables it keeping the days.
        let got = client
            .set_update_policy(set(&bob, env, good.clone()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(got, good);
        assert_eq!(
            client
                .get_update_policy(get(&bob, env))
                .await
                .unwrap()
                .into_inner(),
            good
        );
        let off = with(&|p| p.enabled = false);
        client
            .set_update_policy(set(&bob, env, off.clone()))
            .await
            .unwrap();
        assert_eq!(
            client
                .get_update_policy(get(&admin, env))
                .await
                .unwrap()
                .into_inner(),
            off
        );

        // Each change is audited.
        let audit: Vec<(String, Uuid, serde_json::Value, serde_json::Value)> = sqlx::query_as(
            "SELECT actor, environment_id, detail->'old', detail->'new'
             FROM audit_log WHERE action = 'set_update_policy' ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(audit.len(), 2);
        assert_eq!((audit[0].0.as_str(), audit[0].1), ("bob", env));
        assert_eq!(audit[0].2["enabled"], false);
        assert_eq!(audit[0].3["start_time"], "02:30");
        assert_eq!(audit[0].2["behind_days"], 14);
        assert_eq!(audit[0].3["behind_days"], 30);
        assert_eq!(audit[0].3["behind_windows"], 3);
        assert_eq!(audit[0].3["stale_days"], 10);
        assert_eq!(audit[1].2["enabled"], true);
        assert_eq!(audit[1].3["enabled"], false);

        // Access control.
        assert_eq!(
            code(client.get_update_policy(get(&carol, env)).await),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            code(
                client
                    .set_update_policy(set(&carol, env, good.clone()))
                    .await
            ),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            code(client.get_update_policy(get(&admin, Uuid::now_v7())).await),
            tonic::Code::NotFound
        );
        assert_eq!(
            code(
                client
                    .set_update_policy(set(&admin, Uuid::now_v7(), good))
                    .await
            ),
            tonic::Code::NotFound
        );

        // The policy goes with the Environment; the audit stays.
        sqlx::query("DELETE FROM endpoints WHERE id = $1")
            .bind(ep)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM environments WHERE id = $1")
            .bind(env)
            .execute(&pool)
            .await
            .unwrap();
        let (policies, audits): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM update_policies), (SELECT count(*) FROM audit_log WHERE action = 'set_update_policy')",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!((policies, audits), (0, 2));
    }

    // --- Holds ---

    #[allow(clippy::too_many_arguments)]
    async fn add_hold(
        client: &mut OperatorServiceClient<Channel>,
        token: &str,
        env: Option<Uuid>,
        ep: Option<Uuid>,
        os: HoldOs,
        pattern: &str,
        note: &str,
        expires_in: Option<i64>,
    ) -> Result<Response<Hold>, Status> {
        client
            .create_hold(authed(
                CreateHoldRequest {
                    environment_id: env.map(|e| e.to_string()),
                    endpoint_id: ep.map(|e| e.to_string()),
                    os: os as i32,
                    r#match: pattern.into(),
                    note: note.into(),
                    expires_at: expires_in.map(|s| ts(Utc::now() + chrono::Duration::seconds(s))),
                },
                token,
            ))
            .await
    }

    async fn holds_of(
        client: &mut OperatorServiceClient<Channel>,
        token: &str,
        env: Option<Uuid>,
        ep: Option<Uuid>,
        include_ended: bool,
    ) -> Result<Vec<Hold>, Status> {
        Ok(client
            .list_holds(authed(
                ListHoldsRequest {
                    environment_id: env.map(|e| e.to_string()),
                    endpoint_id: ep.map(|e| e.to_string()),
                    include_ended,
                },
                token,
            ))
            .await?
            .into_inner()
            .holds)
    }

    #[sqlx::test]
    async fn holds_validate_inherit_expire_remove_and_are_access_controlled(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        add_user(&mut client, &admin, "bob").await;
        let eps = env_and_endpoints(&pool, &["a", "b"]).await;
        let (a, b) = (eps[0], eps[1]);
        let env: Uuid = sqlx::query_scalar("SELECT environment_id FROM endpoints WHERE id = $1")
            .bind(a)
            .fetch_one(&pool)
            .await
            .unwrap();
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();

        // Non-members are denied create, list and remove.
        assert_eq!(
            code(
                add_hold(
                    &mut client,
                    &bob,
                    Some(env),
                    None,
                    HoldOs::Apt,
                    "x",
                    "n",
                    None
                )
                .await
            ),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            code(
                holds_of(&mut client, &bob, Some(env), None, false)
                    .await
                    .map(Response::new)
            ),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            code(
                holds_of(&mut client, &bob, None, Some(a), false)
                    .await
                    .map(Response::new)
            ),
            tonic::Code::PermissionDenied
        );

        // Validation.
        let bad = |os, m: &'static str, n: &'static str, exp, env, ep| (os, m, n, exp, env, ep);
        for (os, m, n, exp, e, ep) in [
            bad(HoldOs::Apt, "  ", "n", None, Some(env), None),
            bad(HoldOs::Windows, "5034441", "n", None, Some(env), None),
            bad(HoldOs::Windows, "KB", "n", None, Some(env), None),
            bad(HoldOs::Apt, "x", "", None, Some(env), None),
            bad(HoldOs::Apt, "x", "a\nb", None, Some(env), None),
            bad(HoldOs::Apt, "x", "n", Some(-60), Some(env), None),
            bad(HoldOs::Apt, "x", "n", None, Some(env), Some(a)),
            bad(HoldOs::Apt, "x", "n", None, None, None),
        ] {
            assert_eq!(
                code(add_hold(&mut client, &admin, e, ep, os, m, n, exp).await),
                tonic::Code::InvalidArgument,
                "{m:?} {n:?}"
            );
        }

        // Inheritance: an Endpoint sees the Environment's Holds and its own, not a sibling's.
        let e_hold = add_hold(
            &mut client,
            &admin,
            Some(env),
            None,
            HoldOs::Apt,
            " open* ",
            " pin ",
            None,
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(
            (e_hold.r#match.as_str(), e_hold.note.as_str()),
            ("open*", "pin")
        );
        assert_eq!(e_hold.created_by, "admin");
        let a_hold = add_hold(
            &mut client,
            &admin,
            None,
            Some(a),
            HoldOs::Windows,
            "kb12",
            "n",
            Some(3600),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(a_hold.r#match, "KB12");
        let on_a = holds_of(&mut client, &admin, None, Some(a), false)
            .await
            .unwrap();
        assert_eq!(
            on_a.iter()
                .map(|h| h.endpoint_id.is_some())
                .collect::<Vec<_>>(),
            [false, true]
        );
        let on_b = holds_of(&mut client, &admin, None, Some(b), false)
            .await
            .unwrap();
        assert_eq!(on_b.len(), 1);
        assert!(on_b[0].endpoint_id.is_none());
        assert_eq!(
            holds_of(&mut client, &admin, Some(env), None, false)
                .await
                .unwrap()
                .len(),
            1
        );

        // Expired Holds drop out of the default list.
        sqlx::query("UPDATE holds SET expires_at = now() - interval '1 minute' WHERE id = $1")
            .bind(a_hold.id.parse::<Uuid>().unwrap())
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            holds_of(&mut client, &admin, None, Some(a), false)
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            holds_of(&mut client, &admin, None, Some(a), true)
                .await
                .unwrap()
                .len(),
            2
        );

        // Removing keeps the row, is idempotent, and is refused to non-members.
        let remove = |t: &str, id: &str| authed(RemoveHoldRequest { id: id.into() }, t);
        assert_eq!(
            code(client.remove_hold(remove(&bob, &e_hold.id)).await),
            tonic::Code::NotFound
        );
        assert_eq!(
            code(
                client
                    .remove_hold(remove(&admin, &Uuid::now_v7().to_string()))
                    .await
            ),
            tonic::Code::NotFound
        );
        let removed = client
            .remove_hold(remove(&admin, &e_hold.id))
            .await
            .unwrap()
            .into_inner();
        assert!(removed.ended_at.is_some());
        let again = client
            .remove_hold(remove(&admin, &e_hold.id))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(again.ended_at, removed.ended_at);
        let ended: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT ended_at FROM holds WHERE id = $1")
                .bind(e_hold.id.parse::<Uuid>().unwrap())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(ended.is_some());
        assert!(holds_of(&mut client, &admin, Some(env), None, false)
            .await
            .unwrap()
            .is_empty());
    }

    #[sqlx::test]
    async fn pending_updates_carry_the_matching_hold(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        let eps = env_and_endpoints(&pool, &["a"]).await;
        let ep = eps[0];
        let env: Uuid = sqlx::query_scalar("SELECT environment_id FROM endpoints WHERE id = $1")
            .bind(ep)
            .fetch_one(&pool)
            .await
            .unwrap();
        for key in ["openssl", "curl"] {
            sqlx::query(
                "INSERT INTO pending_updates (endpoint_id, install_key, title, new_version)
                 VALUES ($1, $2, $2, '2')",
            )
            .bind(ep)
            .bind(key)
            .execute(&pool)
            .await
            .unwrap();
        }
        add_hold(
            &mut client,
            &admin,
            Some(env),
            None,
            HoldOs::Apt,
            "open*",
            "pinned",
            None,
        )
        .await
        .unwrap();
        let ask = |t: &str| {
            authed(
                ListPendingUpdatesRequest {
                    endpoint_id: ep.to_string(),
                },
                t,
            )
        };
        let updates = client
            .list_pending_updates(ask(&admin))
            .await
            .unwrap()
            .into_inner()
            .updates;
        let held: Vec<_> = updates
            .iter()
            .map(|u| (u.title.as_str(), u.hold.as_ref().map(|h| h.note.as_str())))
            .collect();
        assert_eq!(held, [("curl", None), ("openssl", Some("pinned"))]);
    }

    async fn states(
        client: &mut OperatorServiceClient<tonic::transport::Channel>,
        token: &str,
    ) -> std::collections::HashMap<String, Option<i32>> {
        let req = authed(ListEndpointsRequest::default(), token);
        let endpoints = client
            .list_endpoints(req)
            .await
            .unwrap()
            .into_inner()
            .endpoints;
        endpoints
            .into_iter()
            .map(|e| (e.hostname, e.compliance.map(|c| c.state)))
            .collect()
    }

    #[sqlx::test]
    async fn list_endpoints_filters_by_compliance_state(pool: PgPool) {
        let (mut client, pool, _sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let names: Vec<String> = (0..11).map(|i| format!("h{i:02}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let eps = env_and_endpoints(&pool, &names).await;
        // Behind: 0, 2, 4, 6, 8, 9 (revoked), 10 (macOS). Compliant: 1, 3, 5. Unknown: 7.
        for (i, ep) in eps.iter().enumerate() {
            set_os_family(&pool, *ep, if i == 10 { "macos" } else { "linux" }).await;
            let behind = i % 2 == 0 || i >= 9;
            if i != 7 {
                sqlx::query(
                    "UPDATE endpoints SET update_metadata_refreshed_at = now(),
                         behind_since = CASE WHEN $2 THEN now() - interval '15 days' END
                     WHERE id = $1",
                )
                .bind(ep)
                .bind(behind)
                .execute(&pool)
                .await
                .unwrap();
            }
            if behind {
                sqlx::query(
                    "INSERT INTO pending_updates (endpoint_id, install_key, title, security, new_version)
                     VALUES ($1, 'curl', 'curl', true, '2')",
                )
                .bind(ep)
                .execute(&pool)
                .await
                .unwrap();
            }
            if i < 3 {
                sqlx::query("INSERT INTO endpoint_tags (endpoint_id, tag) VALUES ($1, 'db')")
                    .bind(ep)
                    .execute(&pool)
                    .await
                    .unwrap();
            }
        }
        sqlx::query("UPDATE endpoints SET revoked_at = now() WHERE id = $1")
            .bind(eps[9])
            .execute(&pool)
            .await
            .unwrap();

        let list = |req: ListEndpointsRequest| {
            let mut client = client.clone();
            let token = token.clone();
            async move {
                let mut all = Vec::new();
                let mut req = req;
                loop {
                    let r = client
                        .list_endpoints(authed(req.clone(), &token))
                        .await?
                        .into_inner();
                    if !r.next_page_token.is_empty() {
                        assert_eq!(r.endpoints.len() as u32, req.page_size);
                    }
                    all.extend(r.endpoints);
                    if r.next_page_token.is_empty() {
                        return Ok::<_, Status>(all);
                    }
                    req.page_token = r.next_page_token;
                }
            }
        };
        let unfiltered = list(ListEndpointsRequest::default()).await.unwrap();
        let by_state = |state: ComplianceState| -> Vec<Endpoint> {
            unfiltered
                .iter()
                .filter(|e| e.compliance.as_ref().map(|c| c.state) == Some(state as i32))
                .cloned()
                .collect()
        };
        for (state, count) in [
            (ComplianceState::Compliant, 3),
            (ComplianceState::Behind, 5),
            (ComplianceState::Unknown, 1),
        ] {
            let want = by_state(state);
            assert_eq!(want.len(), count);
            // Whole-message equality covers the Compliance state and reasons.
            let got = list(ListEndpointsRequest {
                compliance_state: Some(state as i32),
                ..Default::default()
            })
            .await
            .unwrap();
            assert_eq!(got, want);
            // Walking pages of 2 gives the same set, in order.
            let paged = list(ListEndpointsRequest {
                page_size: 2,
                compliance_state: Some(state as i32),
                ..Default::default()
            })
            .await
            .unwrap();
            assert_eq!(paged, want);
        }

        // Combined with a Tag: only the intersection.
        let got = list(ListEndpointsRequest {
            tag: Some("db".into()),
            compliance_state: Some(ComplianceState::Behind as i32),
            ..Default::default()
        })
        .await
        .unwrap();
        let hosts: Vec<_> = got.iter().map(|e| e.hostname.as_str()).collect();
        assert_eq!(hosts, ["h00", "h02"]);

        // UNSPECIFIED is no filter; an unknown number is rejected.
        let got = list(ListEndpointsRequest {
            compliance_state: Some(ComplianceState::Unspecified as i32),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(got, unfiltered);
        let err = list(ListEndpointsRequest {
            compliance_state: Some(99),
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[sqlx::test]
    async fn endpoints_carry_compliance_from_stored_data_and_the_policy(pool: PgPool) {
        let (mut client, pool, _sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let eps = env_and_endpoints(&pool, &["linux", "mac", "revoked", "new"]).await;
        set_os_family(&pool, eps[0], "linux").await;
        set_os_family(&pool, eps[1], "macos").await;
        sqlx::query("UPDATE endpoints SET revoked_at = now() WHERE id = $1")
            .bind(eps[2])
            .execute(&pool)
            .await
            .unwrap();
        // A security Update pending for 15 days; the list itself is fresh.
        sqlx::query(
            "UPDATE endpoints SET update_metadata_refreshed_at = now(),
                 behind_since = now() - interval '15 days' WHERE id = ANY($1)",
        )
        .bind(&eps[..3])
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO pending_updates (endpoint_id, install_key, title, security, new_version)
             VALUES ($1, 'curl', 'curl', true, '2')",
        )
        .bind(eps[0])
        .execute(&pool)
        .await
        .unwrap();
        let got = states(&mut client, &token).await;
        assert_eq!(got["linux"], Some(ComplianceState::Behind as i32));
        assert_eq!(got["mac"], None);
        assert_eq!(got["revoked"], None);
        assert_eq!(got["new"], Some(ComplianceState::Unknown as i32));

        // Raising the threshold applies on the next read.
        let env: Uuid = sqlx::query_scalar("SELECT environment_id FROM endpoints WHERE id = $1")
            .bind(eps[0])
            .fetch_one(&pool)
            .await
            .unwrap();
        let mut policy = client
            .get_update_policy(authed(
                GetUpdatePolicyRequest {
                    environment_id: env.to_string(),
                },
                &token,
            ))
            .await
            .unwrap()
            .into_inner();
        policy.days = vec![1];
        policy.behind_days = 30;
        client
            .set_update_policy(authed(
                SetUpdatePolicyRequest {
                    environment_id: env.to_string(),
                    policy: Some(policy),
                },
                &token,
            ))
            .await
            .unwrap();
        assert_eq!(
            states(&mut client, &token).await["linux"],
            Some(ComplianceState::Compliant as i32)
        );
        let one = client
            .get_endpoint(authed(
                GetEndpointRequest {
                    id: eps[0].to_string(),
                },
                &token,
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(one.compliance.unwrap().behind_days, 30);
    }

    #[sqlx::test]
    async fn endpoints_carry_the_reboot_signal_when_set(pool: PgPool) {
        let (mut client, pool, _sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let eps = env_and_endpoints(&pool, &["a"]).await;
        let req = || {
            authed(
                GetEndpointRequest {
                    id: eps[0].to_string(),
                },
                &token,
            )
        };
        let e = client.get_endpoint(req()).await.unwrap().into_inner();
        assert_eq!((e.reboot_required, e.reboot_required_since), (None, None));
        sqlx::query(
            "UPDATE endpoints SET reboot_required = 1, reboot_required_since = now() WHERE id = $1",
        )
        .bind(eps[0])
        .execute(&pool)
        .await
        .unwrap();
        let e = client.get_endpoint(req()).await.unwrap().into_inner();
        assert_eq!(e.reboot_required, Some(RebootRequired::Yes as i32));
        assert!(e.reboot_required_since.is_some());
    }

    async fn set_policy(pool: &PgPool, ep: Uuid, enabled: bool, days: &str, start: &str, tz: &str) {
        sqlx::query(
            "INSERT INTO update_policies (environment_id, enabled, days, start_time, length_hours,
                                          selection, reboot, timezone)
             SELECT environment_id, $2, $3::text::smallint[], $4::text::time, 2, 2, 1, $5
             FROM endpoints WHERE id = $1
             ON CONFLICT (environment_id) DO NOTHING",
        )
        .bind(ep)
        .bind(enabled)
        .bind(days)
        .bind(start)
        .bind(tz)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn set_timezone(pool: &PgPool, ep: Uuid, family: &str, tz: &str) {
        let inv = Inventory {
            timezone: tz.into(),
            os: Some(valencermm_proto::common::v1::OsInfo {
                family: family.into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        sqlx::query("INSERT INTO inventories (endpoint_id, collected_at, received_at, inventory) VALUES ($1, now(), now(), $2)")
            .bind(ep)
            .bind(inv.encode_to_vec())
            .execute(pool)
            .await
            .unwrap();
    }

    async fn scheduled(
        client: &mut OperatorServiceClient<tonic::transport::Channel>,
        token: &str,
        ep: Uuid,
    ) -> Option<ScheduledPatching> {
        let req = GetEndpointRequest { id: ep.to_string() };
        client
            .get_endpoint(authed(req, token))
            .await
            .unwrap()
            .into_inner()
            .scheduled_patching
    }

    fn instant(t: &Option<ScheduledWindow>) -> DateTime<Utc> {
        let s = t.as_ref().unwrap().start.as_ref().unwrap();
        DateTime::from_timestamp(s.seconds, s.nanos as u32).unwrap()
    }

    #[sqlx::test]
    async fn next_window_uses_the_endpoint_timezone_or_the_fallback(pool: PgPool) {
        let (mut client, pool, _sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let eps = env_and_endpoints(&pool, &["nz", "none"]).await;
        set_policy(&pool, eps[0], true, "{2}", "02:00", "UTC").await;
        set_timezone(&pool, eps[0], "linux", "Pacific/Auckland").await;
        set_timezone(&pool, eps[1], "linux", "").await;
        let policy = load_update_policy(&pool, {
            sqlx::query_scalar("SELECT environment_id FROM endpoints WHERE id = $1")
                .bind(eps[0])
                .fetch_one(&pool)
                .await
                .unwrap()
        })
        .await
        .unwrap();
        let nz = scheduled(&mut client, &token, eps[0]).await.unwrap();
        let utc = scheduled(&mut client, &token, eps[1]).await.unwrap();
        let now = Utc::now();
        let want = |tz| update_window::next_window(&policy, tz, now).unwrap().start;
        assert_eq!(nz.timezone, "Pacific/Auckland");
        assert_eq!(utc.timezone, "UTC");
        assert_eq!(instant(&nz.next_window), want(Some("Pacific/Auckland")));
        assert_eq!(instant(&utc.next_window), want(None));
        assert_ne!(instant(&nz.next_window), instant(&utc.next_window));
        assert!(nz.policy_enabled && nz.current_window.is_none() && nz.last_run.is_none());
    }

    #[sqlx::test]
    async fn an_open_window_is_current_and_the_next_follows(pool: PgPool) {
        let (mut client, pool, _sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let eps = env_and_endpoints(&pool, &["a"]).await;
        let start = (Utc::now() - chrono::Duration::minutes(30)).format("%H:%M");
        set_policy(
            &pool,
            eps[0],
            true,
            "{1,2,3,4,5,6,7}",
            &start.to_string(),
            "UTC",
        )
        .await;
        let sp = scheduled(&mut client, &token, eps[0]).await.unwrap();
        let current = sp.current_window.unwrap();
        let end = current.end.unwrap().seconds;
        assert!(
            current.start.unwrap().seconds < Utc::now().timestamp() && end > Utc::now().timestamp()
        );
        assert!(instant(&sp.next_window).timestamp() >= end);
    }

    #[sqlx::test]
    async fn last_run_is_the_latest_with_its_install_status(pool: PgPool) {
        let (mut client, pool, _sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        // (run state, install status): one Endpoint each.
        let cases: [(i16, Option<UpdateInstallStatus>); 8] = [
            (1, None),
            (3, None),
            (4, None),
            (2, Some(UpdateInstallStatus::Succeeded)),
            (2, Some(UpdateInstallStatus::Failed)),
            (2, Some(UpdateInstallStatus::Interrupted)),
            (2, Some(UpdateInstallStatus::Requested)),
            (2, Some(UpdateInstallStatus::Running)),
        ];
        let names: Vec<String> = (0..cases.len()).map(|i| format!("h{i}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let eps = env_and_endpoints(&pool, &names).await;
        set_policy(&pool, eps[0], true, "{2}", "02:00", "UTC").await;
        for (ep, (state, status)) in eps.iter().zip(cases) {
            let install = Uuid::now_v7();
            if let Some(status) = status {
                sqlx::query("INSERT INTO update_installs (id, endpoint_id, endpoint_hostname, operator_username, selection, reboot, status) VALUES ($1, $2, 'a', 'policy', 1, 1, $3)")
                    .bind(install)
                    .bind(ep)
                    .bind(status as i16)
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            sqlx::query("INSERT INTO update_policy_runs (endpoint_id, window_start, window_end, state, selection, reboot, update_install_id) VALUES ($1, now() - interval '2 days', now() - interval '47 hours', 3, 1, 1, NULL), ($1, now() - interval '1 day', now() - interval '23 hours', $2, 1, 1, $3)")
                .bind(ep)
                .bind(state)
                .bind(status.map(|_| install))
                .execute(&pool)
                .await
                .unwrap();
            let run = scheduled(&mut client, &token, *ep)
                .await
                .unwrap()
                .last_run
                .unwrap();
            assert_eq!(run.state, state as i32);
            assert_eq!(run.install_status, status.map(|s| s as i32));
            let start = run.window_start.unwrap().seconds;
            let ago = Utc::now().timestamp() - start;
            assert!((86_000..87_000).contains(&ago), "the later run wins");
        }
    }

    #[sqlx::test]
    async fn scheduled_patching_is_absent_when_untracked_and_empty_when_off(pool: PgPool) {
        let (mut client, pool, _sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let eps = env_and_endpoints(&pool, &["mac", "revoked", "off"]).await;
        set_policy(&pool, eps[0], false, "{2}", "02:00", "UTC").await;
        set_timezone(&pool, eps[0], "macos", "UTC").await;
        sqlx::query("UPDATE endpoints SET revoked_at = now() WHERE id = $1")
            .bind(eps[1])
            .execute(&pool)
            .await
            .unwrap();
        assert!(scheduled(&mut client, &token, eps[0]).await.is_none());
        assert!(scheduled(&mut client, &token, eps[1]).await.is_none());
        let sp = scheduled(&mut client, &token, eps[2]).await.unwrap();
        assert!(!sp.policy_enabled);
        assert!(sp.current_window.is_none() && sp.next_window.is_none() && sp.last_run.is_none());
    }

    async fn policy_status(
        client: &mut OperatorServiceClient<tonic::transport::Channel>,
        pool: &PgPool,
        token: &str,
        ep: Uuid,
    ) -> UpdatePolicyStatus {
        let env: Uuid = sqlx::query_scalar("SELECT environment_id FROM endpoints WHERE id = $1")
            .bind(ep)
            .fetch_one(pool)
            .await
            .unwrap();
        let req = GetUpdatePolicyRequest {
            environment_id: env.to_string(),
        };
        client
            .get_update_policy_status(authed(req, token))
            .await
            .unwrap()
            .into_inner()
    }

    fn counts(r: &WindowRollup) -> [u32; 6] {
        [
            r.succeeded,
            r.failed,
            r.interrupted,
            r.missed,
            r.missed_busy,
            r.in_progress,
        ]
    }

    async fn add_rollup(pool: &PgPool, ep: Uuid, date: &str, start: &str, succeeded: i32) {
        sqlx::query(
            "INSERT INTO update_window_rollups
                 (environment_id, local_date, start_time, succeeded, failed, interrupted, missed,
                  missed_busy, in_progress, closed_at)
             SELECT environment_id, $2::text::date, $3::text::time, $4, 0, 0, 0, 0, 0, now()
             FROM endpoints WHERE id = $1",
        )
        .bind(ep)
        .bind(date)
        .bind(start)
        .bind(succeeded)
        .execute(pool)
        .await
        .unwrap();
    }

    #[sqlx::test]
    async fn policy_status_reports_the_latest_closed_rollup_and_the_next_window(pool: PgPool) {
        let (mut client, pool, _sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let eps = env_and_endpoints(&pool, &["a"]).await;
        set_policy(&pool, eps[0], true, "{1,2,3,4,5,6,7}", "02:00", "UTC").await;
        let st = policy_status(&mut client, &pool, &token, eps[0]).await;
        assert!(st.enabled && st.last_closed.is_none() && st.in_progress.is_none());
        assert_eq!(st.next_window.unwrap().start_time, "02:00");
        add_rollup(&pool, eps[0], "2026-03-02", "02:00", 5).await;
        add_rollup(&pool, eps[0], "2026-03-09", "02:00", 7).await;
        add_rollup(&pool, eps[0], "2026-03-05", "02:00", 9).await;
        let last = policy_status(&mut client, &pool, &token, eps[0])
            .await
            .last_closed
            .unwrap();
        assert_eq!(last.key.clone().unwrap().local_date, "2026-03-09");
        assert_eq!(counts(&last), [7, 0, 0, 0, 0, 0]);
    }

    #[sqlx::test]
    async fn policy_status_counts_the_newest_unclosed_window_as_in_progress(pool: PgPool) {
        let (mut client, pool, _sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let eps = env_and_endpoints(&pool, &["a", "b", "c", "old"]).await;
        set_policy(&pool, eps[0], true, "{2}", "02:00", "UTC").await;
        let install = |status: UpdateInstallStatus, ep: Uuid| {
            let pool = pool.clone();
            async move {
                let id = Uuid::now_v7();
                sqlx::query("INSERT INTO update_installs (id, endpoint_id, endpoint_hostname, operator_username, selection, reboot, status) VALUES ($1, $2, 'a', 'policy', 1, 1, $3)")
                    .bind(id)
                    .bind(ep)
                    .bind(status as i16)
                    .execute(&pool)
                    .await
                    .unwrap();
                id
            }
        };
        // (endpoint, key date, state, install)
        let ok = install(UpdateInstallStatus::Succeeded, eps[0]).await;
        let running = install(UpdateInstallStatus::Running, eps[1]).await;
        let rows = [
            (eps[0], "2026-03-10", 2, Some(ok)),
            (eps[1], "2026-03-10", 2, Some(running)),
            (eps[2], "2026-03-10", 3, None),
            // An older key without a rollup row loses to the newer one.
            (eps[3], "2026-03-03", 3, None),
        ];
        for (ep, date, state, install) in rows {
            sqlx::query("INSERT INTO update_policy_runs (endpoint_id, window_start, window_end, state, selection, reboot, update_install_id, rollup_local_date, rollup_start_time) VALUES ($1, now(), now(), $2, 1, 1, $3, $4::text::date, '02:00')")
                .bind(ep)
                .bind(state)
                .bind(install)
                .bind(date)
                .execute(&pool)
                .await
                .unwrap();
        }
        let st = policy_status(&mut client, &pool, &token, eps[0]).await;
        let w = st.in_progress.unwrap();
        assert_eq!(w.key.clone().unwrap().local_date, "2026-03-10");
        assert_eq!(counts(&w), [1, 0, 0, 1, 0, 1]);
        // Once that key is closed, the older one shows.
        add_rollup(&pool, eps[0], "2026-03-10", "02:00", 1).await;
        let st = policy_status(&mut client, &pool, &token, eps[0]).await;
        assert_eq!(
            st.in_progress.unwrap().key.unwrap().local_date,
            "2026-03-03"
        );
    }

    #[sqlx::test]
    async fn policy_status_next_window_is_the_earliest_across_timezones(pool: PgPool) {
        let (mut client, pool, _sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let eps = env_and_endpoints(&pool, &["nz", "hi", "mac"]).await;
        set_policy(&pool, eps[0], true, "{1,2,3,4,5,6,7}", "02:00", "UTC").await;
        set_timezone(&pool, eps[0], "linux", "Pacific/Auckland").await;
        set_timezone(&pool, eps[1], "linux", "Pacific/Honolulu").await;
        // Would be the earliest, but macOS Endpoints are not tracked.
        set_timezone(&pool, eps[2], "macos", "Pacific/Kiritimati").await;
        let policy = UpdatePolicy {
            enabled: true,
            days: (1..=7).collect(),
            start_time: "02:00".into(),
            timezone: "UTC".into(),
            length_hours: 2,
            ..Default::default()
        };
        let now = Utc::now();
        let expected = ["Pacific/Auckland", "Pacific/Honolulu"]
            .map(|z| {
                let w = update_window::next_window(&policy, Some(z), now).unwrap();
                (
                    w.start,
                    w.start.with_timezone(&z.parse::<chrono_tz::Tz>().unwrap()),
                )
            })
            .into_iter()
            .min()
            .unwrap()
            .1
            .format("%Y-%m-%d")
            .to_string();
        let key = policy_status(&mut client, &pool, &token, eps[0])
            .await
            .next_window
            .unwrap();
        assert_eq!((key.local_date, key.start_time), (expected, "02:00".into()));
    }

    #[sqlx::test]
    async fn policy_status_off_has_no_next_window_but_keeps_rollups(pool: PgPool) {
        let (mut client, pool, _sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let eps = env_and_endpoints(&pool, &["a"]).await;
        set_policy(&pool, eps[0], false, "{2}", "02:00", "UTC").await;
        add_rollup(&pool, eps[0], "2026-03-10", "02:00", 3).await;
        let st = policy_status(&mut client, &pool, &token, eps[0]).await;
        assert!(!st.enabled && st.next_window.is_none());
        assert_eq!(counts(&st.last_closed.unwrap()), [3, 0, 0, 0, 0, 0]);
    }

    #[sqlx::test]
    async fn policy_status_checks_the_environment(pool: PgPool) {
        let (mut client, _pool, _sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let req = GetUpdatePolicyRequest {
            environment_id: Uuid::now_v7().to_string(),
        };
        let err = client
            .get_update_policy_status(authed(req, &token))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    async fn audit_rows(
        pool: &PgPool,
    ) -> Vec<(String, String, Option<Uuid>, String, serde_json::Value)> {
        sqlx::query_as(
            "SELECT actor, action, environment_id, target_name, detail FROM audit_log ORDER BY id",
        )
        .fetch_all(pool)
        .await
        .unwrap()
    }

    fn audit_page(
        env: Option<Uuid>,
        page_size: u32,
        page_token: &str,
        token: &str,
    ) -> Request<ListAuditLogRequest> {
        authed(
            ListAuditLogRequest {
                environment_id: env.map(|e| e.to_string()),
                page_size,
                page_token: page_token.into(),
            },
            token,
        )
    }

    #[sqlx::test]
    async fn audit_entries_follow_each_successful_action_and_never_a_failed_one(pool: PgPool) {
        let (mut client, pool, sessions) = start_with_sessions(pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let eps = env_and_endpoints(&pool, &["a", "b"]).await;
        let (a, b) = (eps[0], eps[1]);
        let env: Uuid = sqlx::query_scalar("SELECT environment_id FROM endpoints WHERE id = $1")
            .bind(a)
            .fetch_one(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM audit_log")
            .execute(&pool)
            .await
            .unwrap();
        let run = |ep: Uuid| {
            authed(
                RunCommandRequest {
                    endpoint_id: ep.to_string(),
                    interpreter: Interpreter::Sh as i32,
                    script: "echo \u{e9}".repeat(300),
                    timeout_seconds: 0,
                    ..Default::default()
                },
                &token,
            )
        };
        let pairing = |ttl: i64| {
            authed(
                CreatePairingTokenRequest {
                    environment_id: env.to_string(),
                    ttl: Some(prost_types::Duration {
                        seconds: ttl,
                        nanos: 0,
                    }),
                },
                &token,
            )
        };
        let unknown = Uuid::now_v7().to_string();

        // Failures: Offline Endpoint, bad ttl, unknown Endpoint, Hold, Pairing Token.
        assert_eq!(
            code(client.run_command(run(a)).await),
            tonic::Code::Unavailable
        );
        assert!(client.create_pairing_token(pairing(-1)).await.is_err());
        assert!(client
            .revoke_endpoint(authed(
                RevokeEndpointRequest {
                    id: unknown.clone()
                },
                &token
            ))
            .await
            .is_err());
        assert!(client
            .delete_endpoint(authed(
                DeleteEndpointRequest {
                    id: unknown.clone()
                },
                &token
            ))
            .await
            .is_err());
        assert!(add_hold(
            &mut client,
            &token,
            Some(env),
            None,
            HoldOs::Apt,
            " ",
            "n",
            None
        )
        .await
        .is_err());
        assert!(client
            .remove_hold(authed(
                RemoveHoldRequest {
                    id: unknown.clone()
                },
                &token
            ))
            .await
            .is_err());
        assert!(client
            .revoke_pairing_token(authed(
                RevokePairingTokenRequest {
                    id: unknown.clone()
                },
                &token
            ))
            .await
            .is_err());
        assert!(audit_rows(&pool).await.is_empty());

        // Successes: one entry each.
        let (_rx, _reg) = online(&sessions, a);
        let command_id = client
            .run_command(run(a))
            .await
            .unwrap()
            .into_inner()
            .command_id;
        let hold = add_hold(
            &mut client,
            &token,
            None,
            Some(a),
            HoldOs::Apt,
            "curl",
            "n",
            None,
        )
        .await
        .unwrap()
        .into_inner();
        let created = client
            .create_pairing_token(pairing(3600))
            .await
            .unwrap()
            .into_inner();
        let token_id = created.pairing_token.unwrap().id;
        for _ in 0..2 {
            // Revoking again is a no-op that still succeeds, so it still counts.
            client
                .remove_hold(authed(
                    RemoveHoldRequest {
                        id: hold.id.clone(),
                    },
                    &token,
                ))
                .await
                .unwrap();
        }
        client
            .revoke_pairing_token(authed(
                RevokePairingTokenRequest {
                    id: token_id.clone(),
                },
                &token,
            ))
            .await
            .unwrap();
        client
            .revoke_endpoint(authed(RevokeEndpointRequest { id: a.to_string() }, &token))
            .await
            .unwrap();
        client
            .delete_endpoint(authed(DeleteEndpointRequest { id: b.to_string() }, &token))
            .await
            .unwrap();

        let rows = audit_rows(&pool).await;
        let actions: Vec<&str> = rows.iter().map(|r| r.1.as_str()).collect();
        assert_eq!(
            actions,
            [
                "run_command",
                "create_hold",
                "create_pairing_token",
                "remove_hold",
                "remove_hold",
                "revoke_pairing_token",
                "revoke_endpoint",
                "delete_endpoint"
            ]
        );
        assert!(rows.iter().all(|r| r.0 == "admin" && r.2 == Some(env)));
        assert_eq!(rows[0].3, "a");
        assert_eq!(rows[0].4["command_id"], command_id);
        assert_eq!(rows[0].4["script"].as_str().unwrap().chars().count(), 1024);
        assert_eq!(rows[1].3, "curl");
        assert_eq!(rows[1].4["endpoint_id"], a.to_string());
        assert_eq!(rows[2].3, "");
        assert!(rows[2].4["expires_at"].is_string());
        assert!(!rows[2].4.to_string().contains(&created.secret));
        assert!(rows[2].4.get("secret").is_none());
        assert_eq!(rows[7].3, "b");

        // A failed Command send leaves neither Command nor entry.
        let before = audit_rows(&pool).await.len();
        drop(_rx);
        assert!(client.run_command(run(a)).await.is_err());
        assert_eq!(audit_rows(&pool).await.len(), before);
    }

    #[sqlx::test]
    async fn audit_log_is_newest_first_paged_and_access_controlled(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        for u in ["bob", "carol"] {
            add_user(&mut client, &admin, u).await;
        }
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();
        let carol = login(&mut client, "carol", PASSWORD).await.unwrap();
        let ep = env_and_endpoints(&pool, &["a"]).await[0];
        let env_a: Uuid = sqlx::query_scalar("SELECT environment_id FROM endpoints WHERE id = $1")
            .bind(ep)
            .fetch_one(&pool)
            .await
            .unwrap();
        let env_b = Uuid::now_v7();
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, 'other')")
            .bind(env_b)
            .execute(&pool)
            .await
            .unwrap();
        client
            .add_environment_member(authed(
                EnvironmentMemberRequest {
                    environment_id: env_a.to_string(),
                    username: "bob".into(),
                },
                &admin,
            ))
            .await
            .unwrap();
        sqlx::query("DELETE FROM audit_log")
            .execute(&pool)
            .await
            .unwrap();
        let entry = |env: Option<Uuid>, name: &'static str| {
            let pool = pool.clone();
            async move {
                crate::audit::record(
                    &pool,
                    crate::audit::Entry {
                        actor: "x",
                        action: crate::audit::CREATE_HOLD,
                        environment_id: env,
                        target_id: None,
                        target_name: name,
                        detail: serde_json::json!({}),
                    },
                )
                .await
                .unwrap();
            }
        };
        for (env, name) in [
            (Some(env_a), "1"),
            (Some(env_b), "2"),
            (None, "3"),
            (Some(env_a), "4"),
        ] {
            entry(env, name).await;
        }
        let names = |r: Response<ListAuditLogResponse>| -> Vec<String> {
            r.into_inner()
                .entries
                .into_iter()
                .map(|e| e.target_name)
                .collect()
        };

        // Admins see everything, newest first, in pages.
        let first = client
            .list_audit_log(audit_page(None, 3, "", &admin))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            first
                .entries
                .iter()
                .map(|e| e.target_name.as_str())
                .collect::<Vec<_>>(),
            ["4", "3", "2"]
        );
        assert!(!first.next_page_token.is_empty());
        let second = client
            .list_audit_log(audit_page(None, 3, &first.next_page_token, &admin))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(second.entries.len(), 1);
        assert!(second.next_page_token.is_empty());
        assert_eq!(
            names(
                client
                    .list_audit_log(audit_page(Some(env_a), 0, "", &admin))
                    .await
                    .unwrap()
            ),
            ["4", "1"]
        );

        // A member sees only their Environment's entries, never the unscoped ones.
        assert_eq!(
            names(
                client
                    .list_audit_log(audit_page(None, 0, "", &bob))
                    .await
                    .unwrap()
            ),
            ["4", "1"]
        );
        assert_eq!(
            code(
                client
                    .list_audit_log(audit_page(Some(env_b), 0, "", &bob))
                    .await
            ),
            tonic::Code::PermissionDenied
        );
        // A non-member sees nothing.
        assert!(names(
            client
                .list_audit_log(audit_page(None, 0, "", &carol))
                .await
                .unwrap()
        )
        .is_empty());
    }

    async fn audit_count(pool: &PgPool) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM audit_log")
            .fetch_one(pool)
            .await
            .unwrap()
    }

    /// The entries of one action, oldest first: actor, Environment, target id, target name, detail.
    async fn audit_of(
        pool: &PgPool,
        action: &str,
    ) -> Vec<(
        String,
        Option<Uuid>,
        Option<Uuid>,
        String,
        serde_json::Value,
    )> {
        sqlx::query_as(
            "SELECT actor, environment_id, target_id, target_name, detail
             FROM audit_log WHERE action = $1 ORDER BY id",
        )
        .bind(action)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    #[sqlx::test]
    async fn environment_member_policy_and_alert_actions_are_audited(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        add_user(&mut client, &admin, "bob").await;
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();

        // create_environment, update_environment
        let before = audit_count(&pool).await;
        assert!(client
            .create_environment(authed(
                CreateEnvironmentRequest {
                    name: " ".into(),
                    owner: String::new()
                },
                &admin
            ))
            .await
            .is_err());
        assert_eq!(audit_count(&pool).await, before);
        let env: Uuid = client
            .create_environment(authed(
                CreateEnvironmentRequest {
                    name: "lab".into(),
                    owner: "Acme".into(),
                },
                &admin,
            ))
            .await
            .unwrap()
            .into_inner()
            .id
            .parse()
            .unwrap();
        assert_eq!(audit_count(&pool).await, before + 1);
        let rows = audit_of(&pool, "create_environment").await;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].0.as_str(), rows[0].1, rows[0].2, rows[0].3.as_str()),
            ("admin", Some(env), Some(env), "lab")
        );
        assert_eq!(rows[0].4, json!({ "name": "lab", "owner": "Acme" }));
        let update = |id: String, token: &str| {
            authed(
                UpdateEnvironmentRequest {
                    id,
                    owner: "Beta".into(),
                },
                token,
            )
        };
        let before = audit_count(&pool).await;
        assert!(client
            .update_environment(update(Uuid::now_v7().to_string(), &admin))
            .await
            .is_err());
        assert!(client
            .update_environment(update(env.to_string(), &bob))
            .await
            .is_err());
        assert_eq!(audit_count(&pool).await, before);
        client
            .update_environment(update(env.to_string(), &admin))
            .await
            .unwrap();
        let rows = audit_of(&pool, "update_environment").await;
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].0.as_str(), rows[0].1), ("admin", Some(env)));
        assert_eq!(
            rows[0].4,
            json!({ "old_owner": "Acme", "new_owner": "Beta" })
        );

        // add_environment_member, remove_environment_member
        let member = |username: &str, env: Uuid| EnvironmentMemberRequest {
            environment_id: env.to_string(),
            username: username.into(),
        };
        let before = audit_count(&pool).await;
        assert!(client
            .add_environment_member(authed(member("nobody", env), &admin))
            .await
            .is_err());
        assert!(client
            .add_environment_member(authed(member("bob", env), &bob))
            .await
            .is_err());
        assert!(client
            .remove_environment_member(authed(member("nobody", env), &admin))
            .await
            .is_err());
        assert_eq!(audit_count(&pool).await, before);
        let bob_id: Uuid = sqlx::query_scalar("SELECT id FROM operators WHERE username = 'bob'")
            .fetch_one(&pool)
            .await
            .unwrap();
        for (action, remove) in [
            ("add_environment_member", false),
            ("remove_environment_member", true),
        ] {
            let req = authed(member("bob", env), &admin);
            if remove {
                client.remove_environment_member(req).await.unwrap();
            } else {
                client.add_environment_member(req).await.unwrap();
            }
            let rows = audit_of(&pool, action).await;
            assert_eq!(rows.len(), 1);
            assert_eq!(
                (rows[0].0.as_str(), rows[0].1, rows[0].2, rows[0].3.as_str()),
                ("admin", Some(env), Some(bob_id), "bob")
            );
            assert_eq!(
                rows[0].4,
                json!({ "username": "bob", "environment": "lab" })
            );
        }

        // set_environment_alert_settings
        let settings = |token: &str, minutes: u32| {
            authed(
                SetEnvironmentAlertSettingsRequest {
                    environment_id: env.to_string(),
                    offline_threshold_minutes: minutes,
                    cpu_threshold_percent: Some(80),
                    ..Default::default()
                },
                token,
            )
        };
        let before = audit_count(&pool).await;
        assert!(client
            .set_environment_alert_settings(settings(&admin, 1))
            .await
            .is_err());
        assert!(client
            .set_environment_alert_settings(settings(&bob, 30))
            .await
            .is_err());
        assert_eq!(audit_count(&pool).await, before);
        client
            .set_environment_alert_settings(settings(&admin, 30))
            .await
            .unwrap();
        let rows = audit_of(&pool, "set_environment_alert_settings").await;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].0.as_str(), rows[0].1, rows[0].3.as_str()),
            ("admin", Some(env), "lab")
        );
        assert_eq!(rows[0].4["offline_threshold_minutes"], 30);
        assert_eq!(rows[0].4["cpu_threshold_percent"], 80);

        // set_endpoint_alert_settings
        let ep = Uuid::now_v7();
        sqlx::query("INSERT INTO endpoints (id, environment_id, hostname) VALUES ($1, $2, 'h')")
            .bind(ep)
            .bind(env)
            .execute(&pool)
            .await
            .unwrap();
        let ep_settings = |id: Uuid, token: &str| {
            authed(
                SetEndpointAlertSettingsRequest {
                    endpoint_id: id.to_string(),
                    alerts_enabled: false,
                    offline_threshold_minutes: Some(60),
                    cpu_threshold_percent: Some(80),
                    memory_threshold_percent: Some(0),
                    ..Default::default()
                },
                token,
            )
        };
        let before = audit_count(&pool).await;
        assert!(client
            .set_endpoint_alert_settings(ep_settings(Uuid::now_v7(), &admin))
            .await
            .is_err());
        assert_eq!(audit_count(&pool).await, before);
        client
            .set_endpoint_alert_settings(ep_settings(ep, &admin))
            .await
            .unwrap();
        let rows = audit_of(&pool, "set_endpoint_alert_settings").await;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].0.as_str(), rows[0].1, rows[0].2, rows[0].3.as_str()),
            ("admin", Some(env), Some(ep), "h")
        );
        assert_eq!(
            rows[0].4,
            json!({
                "alerts_enabled": false,
                "offline_threshold_minutes": 60,
                "cpu_threshold_percent": 80,
                "memory_threshold_percent": 0,
                "disk_threshold_percent": null,
            })
        );

        // set_update_policy: a failure writes nothing; a success is listed for a member.
        client
            .add_environment_member(authed(member("bob", env), &admin))
            .await
            .unwrap();
        let good = UpdatePolicy {
            enabled: true,
            days: vec![1],
            start_time: "02:30".into(),
            length_hours: 4,
            selection: UpdateSelection::Security.into(),
            reboot: UpdateRebootPolicy::Never.into(),
            timezone: "UTC".into(),
            behind_days: 30,
            behind_windows: 3,
            stale_days: 10,
        };
        let set = |policy: UpdatePolicy| {
            authed(
                SetUpdatePolicyRequest {
                    environment_id: env.to_string(),
                    policy: Some(policy),
                },
                &bob,
            )
        };
        let before = audit_count(&pool).await;
        let bad = UpdatePolicy {
            start_time: "nope".into(),
            ..good.clone()
        };
        assert!(client.set_update_policy(set(bad)).await.is_err());
        assert_eq!(audit_count(&pool).await, before);
        client.set_update_policy(set(good.clone())).await.unwrap();
        let rows = audit_of(&pool, "set_update_policy").await;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].0.as_str(), rows[0].1, rows[0].3.as_str()),
            ("bob", Some(env), "lab")
        );
        assert_eq!(rows[0].4["old"]["enabled"], false);
        assert_eq!(rows[0].4["new"]["start_time"], "02:30");
        let listed = client
            .list_audit_log(audit_page(Some(env), 0, "", &bob))
            .await
            .unwrap()
            .into_inner();
        assert!(listed
            .entries
            .iter()
            .any(|e| e.action == "set_update_policy"));
        assert!(!sqlx::query_scalar::<_, bool>(
            "SELECT to_regclass('update_policy_audit') IS NOT NULL"
        )
        .fetch_one(&pool)
        .await
        .unwrap());

        // resolve_alert, snooze_alert
        let alert = insert_alert(&pool, ep).await;
        let by_id = |id: Uuid, token: &str| authed(AlertIdRequest { id: id.to_string() }, token);
        let before = audit_count(&pool).await;
        assert!(client
            .snooze_alert(by_id(Uuid::now_v7(), &admin))
            .await
            .is_err());
        assert!(client
            .resolve_alert(by_id(Uuid::now_v7(), &admin))
            .await
            .is_err());
        assert_eq!(audit_count(&pool).await, before);
        client.snooze_alert(by_id(alert, &bob)).await.unwrap();
        let rows = audit_of(&pool, "snooze_alert").await;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].0.as_str(), rows[0].1, rows[0].2, rows[0].3.as_str()),
            ("bob", Some(env), Some(alert), "h")
        );
        assert_eq!(rows[0].4["alert_id"], alert.to_string());
        assert!(rows[0].4["snoozed_until"].is_string());
        client.resolve_alert(by_id(alert, &bob)).await.unwrap();
        let rows = audit_of(&pool, "resolve_alert").await;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].0.as_str(), rows[0].1, rows[0].2),
            ("bob", Some(env), Some(alert))
        );
        assert_eq!(rows[0].4, json!({ "alert_id": alert.to_string() }));
        // Resolving again fails and writes nothing.
        let before = audit_count(&pool).await;
        assert!(client.resolve_alert(by_id(alert, &bob)).await.is_err());
        assert_eq!(audit_count(&pool).await, before);
    }

    #[sqlx::test]
    async fn operator_password_admin_and_login_actions_are_audited_without_secrets(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        // A failed login writes nothing; a successful one writes one entry without an Environment.
        assert!(login(&mut client, "admin", "wrong").await.is_err());
        assert_eq!(audit_count(&pool).await, 0);
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        let rows = audit_of(&pool, "login").await;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].0.as_str(), rows[0].1, rows[0].3.as_str()),
            ("admin", None, "admin")
        );
        assert_eq!(audit_count(&pool).await, 1);

        // add_operator
        let add = |name: &str, password: &str| {
            authed(
                AddOperatorRequest {
                    username: name.into(),
                    password: password.into(),
                    email: format!("{name}@example.com"),
                },
                &admin,
            )
        };
        assert!(client.add_operator(add("bob", "short")).await.is_err());
        assert!(client.add_operator(add("admin", PASSWORD)).await.is_err());
        assert_eq!(audit_count(&pool).await, 1);
        client
            .add_operator(add("bob", "bobs first password"))
            .await
            .unwrap();
        let rows = audit_of(&pool, "add_operator").await;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].0.as_str(), rows[0].1, rows[0].3.as_str()),
            ("admin", None, "bob")
        );
        assert_eq!(rows[0].4, json!({ "email": "bob@example.com" }));
        let bob = login(&mut client, "bob", "bobs first password")
            .await
            .unwrap();

        // set_admin
        let set_admin = |name: &str, is_admin: bool, token: &str| {
            authed(
                SetAdminRequest {
                    username: name.into(),
                    is_admin,
                },
                token,
            )
        };
        let before = audit_count(&pool).await;
        assert!(client
            .set_admin(set_admin("nobody", true, &admin))
            .await
            .is_err());
        assert!(client
            .set_admin(set_admin("bob", true, &bob))
            .await
            .is_err());
        assert!(client
            .set_admin(set_admin("admin", false, &admin))
            .await
            .is_err());
        assert_eq!(audit_count(&pool).await, before);
        client
            .set_admin(set_admin("bob", true, &admin))
            .await
            .unwrap();
        let rows = audit_of(&pool, "set_admin").await;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].0.as_str(), rows[0].1, rows[0].3.as_str()),
            ("admin", None, "bob")
        );
        assert_eq!(rows[0].4, json!({ "is_admin": true }));

        // change_password
        let change = |current: &str, new: &str| {
            authed(
                ChangePasswordRequest {
                    current_password: current.into(),
                    new_password: new.into(),
                },
                &bob,
            )
        };
        let before = audit_count(&pool).await;
        assert!(client
            .change_password(change("not the password", "bobs second password"))
            .await
            .is_err());
        assert!(client
            .change_password(change("bobs first password", "short"))
            .await
            .is_err());
        assert_eq!(audit_count(&pool).await, before);
        client
            .change_password(change("bobs first password", "bobs second password"))
            .await
            .unwrap();
        let rows = audit_of(&pool, "change_password").await;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].0.as_str(), rows[0].1, rows[0].3.as_str()),
            ("bob", None, "bob")
        );

        // reset_password
        let reset = |name: &str, token: &str| {
            authed(
                ResetPasswordRequest {
                    username: name.into(),
                    new_password: "bobs reset password".into(),
                },
                token,
            )
        };
        add_user(&mut client, &admin, "carol").await;
        let carol = login(&mut client, "carol", PASSWORD).await.unwrap();
        let before = audit_count(&pool).await;
        assert!(client
            .reset_password(reset("nobody", &admin))
            .await
            .is_err());
        assert!(client.reset_password(reset("bob", &carol)).await.is_err());
        assert_eq!(audit_count(&pool).await, before);
        client.reset_password(reset("bob", &admin)).await.unwrap();
        let rows = audit_of(&pool, "reset_password").await;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].0.as_str(), rows[0].1, rows[0].3.as_str()),
            ("admin", None, "bob")
        );

        // No entry holds a password, a hash or a session token.
        let token = login(&mut client, "bob", "bobs reset password")
            .await
            .unwrap();
        let all: String = sqlx::query_scalar(
            "SELECT coalesce(string_agg(target_name || detail::text, ' '), '') FROM audit_log",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let hashes: Vec<String> = sqlx::query_scalar("SELECT password_hash FROM operators")
            .fetch_all(&pool)
            .await
            .unwrap();
        let secrets = [
            PASSWORD,
            "bobs first password",
            "bobs second password",
            "bobs reset password",
            &token,
            &admin,
            &bob,
        ];
        for secret in secrets.into_iter().chain(hashes.iter().map(String::as_str)) {
            assert!(!all.contains(secret), "{secret} leaked into the audit log");
        }
    }

    #[sqlx::test]
    async fn entries_without_an_environment_are_admin_only_in_the_audit_log(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        add_user(&mut client, &admin, "bob").await;
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();
        client
            .change_password(authed(
                ChangePasswordRequest {
                    current_password: PASSWORD.into(),
                    new_password: "bobs second password".into(),
                },
                &bob,
            ))
            .await
            .unwrap();
        assert!(audit_of(&pool, "login").await.len() >= 2);
        let seen = |r: Response<ListAuditLogResponse>| {
            r.into_inner()
                .entries
                .into_iter()
                .map(|e| e.action)
                .collect::<Vec<_>>()
        };
        let admin_sees = seen(
            client
                .list_audit_log(audit_page(None, 0, "", &admin))
                .await
                .unwrap(),
        );
        assert!(admin_sees.contains(&"login".to_string()));
        assert!(admin_sees.contains(&"change_password".to_string()));
        assert!(seen(
            client
                .list_audit_log(audit_page(None, 0, "", &bob))
                .await
                .unwrap()
        )
        .is_empty());
    }

    #[sqlx::test]
    async fn migration_0037_folds_update_policy_audit_into_audit_log(pool: PgPool) {
        sqlx::query(
            "CREATE TABLE update_policy_audit (
                 id bigserial PRIMARY KEY, environment_id uuid NOT NULL, operator_username text NOT NULL,
                 changed_at timestamptz NOT NULL DEFAULT now(), old_policy jsonb NOT NULL, new_policy jsonb NOT NULL)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let (kept, gone) = (Uuid::now_v7(), Uuid::now_v7());
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, 'kept')")
            .bind(kept)
            .execute(&pool)
            .await
            .unwrap();
        let at = DateTime::parse_from_rfc3339("2026-01-02T03:04:05.678Z")
            .unwrap()
            .with_timezone(&Utc);
        for (env, who, n) in [(kept, "bob", 1), (gone, "carol", 2)] {
            sqlx::query(
                "INSERT INTO update_policy_audit (environment_id, operator_username, changed_at, old_policy, new_policy)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(env)
            .bind(who)
            .bind(at)
            .bind(json!({ "n": n }))
            .bind(json!({ "n": n + 10 }))
            .execute(&pool)
            .await
            .unwrap();
        }
        sqlx::raw_sql(include_str!(
            "../migrations/0037_fold_update_policy_audit.sql"
        ))
        .execute(&pool)
        .await
        .unwrap();
        type Row = (
            Uuid,
            DateTime<Utc>,
            String,
            Option<Uuid>,
            Option<Uuid>,
            String,
            serde_json::Value,
        );
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT id, at, actor, environment_id, target_id, target_name, detail
                 FROM audit_log WHERE action = 'set_update_policy' ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0.get_version_num(), 7);
        assert_eq!(
            (
                rows[0].1,
                rows[0].2.as_str(),
                rows[0].3,
                rows[0].4,
                rows[0].5.as_str()
            ),
            (at, "bob", Some(kept), Some(kept), "kept")
        );
        assert_eq!(rows[0].6, json!({ "old": { "n": 1 }, "new": { "n": 11 } }));
        assert_eq!(
            (rows[1].2.as_str(), rows[1].3, rows[1].5.as_str()),
            ("carol", Some(gone), "")
        );
        let present: bool =
            sqlx::query_scalar("SELECT to_regclass('update_policy_audit') IS NOT NULL")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(!present);
    }

    #[sqlx::test]
    async fn endpoint_tags_add_remove_limit_access_and_cascade(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        add_user(&mut client, &admin, "bob").await;
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();
        let ep = env_and_endpoints(&pool, &["a"]).await[0];
        let add = |token: &str, tag: &str| {
            authed(
                AddEndpointTagRequest {
                    endpoint_id: ep.to_string(),
                    tag: tag.into(),
                },
                token,
            )
        };

        // Bob is not a member of the Environment.
        let e = client.add_endpoint_tag(add(&bob, "db")).await.unwrap_err();
        assert_eq!(e.code(), tonic::Code::PermissionDenied);

        client.add_endpoint_tag(add(&admin, " db ")).await.unwrap();
        let e = client
            .add_endpoint_tag(add(&admin, "db"))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(e.tags, ["db"]);
        let e = client
            .add_endpoint_tag(add(&admin, "a\nb"))
            .await
            .unwrap_err();
        assert_eq!(e.code(), tonic::Code::InvalidArgument);

        for i in 1..20 {
            client
                .add_endpoint_tag(add(&admin, &format!("t{i:02}")))
                .await
                .unwrap();
        }
        let e = client
            .add_endpoint_tag(add(&admin, "t20"))
            .await
            .unwrap_err();
        assert_eq!(e.code(), tonic::Code::InvalidArgument);
        // An existing tag still succeeds at the limit.
        let e = client
            .add_endpoint_tag(add(&admin, "db"))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(e.tags.len(), 20);
        assert_eq!(e.tags[0], "db");

        let remove = |tag: &str| {
            authed(
                RemoveEndpointTagRequest {
                    endpoint_id: ep.to_string(),
                    tag: tag.into(),
                },
                &admin,
            )
        };
        client.remove_endpoint_tag(remove("absent")).await.unwrap();
        let e = client
            .remove_endpoint_tag(remove(" t01 "))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(e.tags.len(), 19);
        let listed = client
            .list_endpoints(authed(ListEndpointsRequest::default(), &admin))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(listed.endpoints[0].tags.len(), 19);

        sqlx::query("DELETE FROM endpoints WHERE id = $1")
            .bind(ep)
            .execute(&pool)
            .await
            .unwrap();
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM endpoint_tags")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(left, 0);
    }

    #[sqlx::test]
    async fn list_endpoints_filters_and_paging(pool: PgPool) {
        let (mut client, pool, sessions) = start_with_sessions(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        add_user(&mut client, &admin, "bob").await;
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();
        // Hostnames sort in creation order; linux and windows interleave.
        let names = [
            "web-01", "web-02", "db_1", "web-03", "50%-off", "web-04", "web-05", "web-06",
        ];
        let eps = env_and_endpoints(&pool, &names).await;
        for (i, ep) in eps.iter().enumerate() {
            let family = if i % 2 == 0 { "Linux" } else { "windows" };
            let inv = Inventory {
                os: Some(valencermm_proto::common::v1::OsInfo {
                    family: family.into(),
                    ..Default::default()
                }),
                ..Default::default()
            };
            // The newest Inventory counts: the first one is the other family.
            for inv in [Inventory::default(), inv] {
                sqlx::query("INSERT INTO inventories (endpoint_id, collected_at, received_at, inventory) VALUES ($1, now(), now(), $2)")
                    .bind(ep)
                    .bind(inv.encode_to_vec())
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            if i % 3 == 0 {
                sqlx::query("INSERT INTO endpoint_tags (endpoint_id, tag) VALUES ($1, 'db')")
                    .bind(ep)
                    .execute(&pool)
                    .await
                    .unwrap();
            }
        }
        // Inventory-less Endpoint in another Environment.
        let other = Uuid::now_v7();
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, 'other')")
            .bind(other)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO endpoints (id, environment_id, hostname) VALUES ($1, $2, 'web-x')",
        )
        .bind(Uuid::now_v7())
        .bind(other)
        .execute(&pool)
        .await
        .unwrap();
        let _online = [0, 1, 5].map(|i| online(&sessions, eps[i]));

        // Every page of a filter, with page_size 2.
        let list = |token: &str, req: ListEndpointsRequest| {
            let mut client = client.clone();
            let token = token.to_owned();
            async move {
                let mut hosts = Vec::new();
                let mut req = ListEndpointsRequest {
                    page_size: 2,
                    ..req
                };
                loop {
                    let r = client
                        .list_endpoints(authed(req.clone(), &token))
                        .await
                        .unwrap()
                        .into_inner();
                    hosts.extend(r.endpoints.into_iter().map(|e| e.hostname));
                    if r.next_page_token.is_empty() {
                        return hosts;
                    }
                    req.page_token = r.next_page_token;
                }
            }
        };
        let f = ListEndpointsRequest::default;
        assert_eq!(
            list(
                &admin,
                ListEndpointsRequest {
                    hostname_contains: Some("WEB".into()),
                    ..f()
                }
            )
            .await,
            ["web-01", "web-02", "web-03", "web-04", "web-05", "web-06", "web-x"]
        );
        assert_eq!(
            list(
                &admin,
                ListEndpointsRequest {
                    hostname_contains: Some("%".into()),
                    ..f()
                }
            )
            .await,
            ["50%-off"]
        );
        assert_eq!(
            list(
                &admin,
                ListEndpointsRequest {
                    hostname_contains: Some("_".into()),
                    ..f()
                }
            )
            .await,
            ["db_1"]
        );
        assert_eq!(
            list(
                &admin,
                ListEndpointsRequest {
                    tag: Some("db".into()),
                    ..f()
                }
            )
            .await,
            ["web-01", "web-03", "web-05"]
        );
        assert_eq!(
            list(
                &admin,
                ListEndpointsRequest {
                    online: Some(true),
                    ..f()
                }
            )
            .await,
            ["web-01", "web-02", "web-04"]
        );
        assert_eq!(
            list(
                &admin,
                ListEndpointsRequest {
                    online: Some(false),
                    ..f()
                }
            )
            .await
            .len(),
            6
        );
        // Linux: even indexes; paged with Windows rows between them.
        assert_eq!(
            list(
                &admin,
                ListEndpointsRequest {
                    os_family: Some("linux".into()),
                    ..f()
                }
            )
            .await,
            ["web-01", "db_1", "50%-off", "web-05"]
        );
        // AND of filters, and with the Environment.
        assert_eq!(
            list(
                &admin,
                ListEndpointsRequest {
                    hostname_contains: Some("web".into()),
                    os_family: Some("windows".into()),
                    tag: Some("db".into()),
                    ..f()
                }
            )
            .await,
            ["web-03"]
        );
        assert_eq!(
            list(
                &admin,
                ListEndpointsRequest {
                    environment_id: Some(other.to_string()),
                    hostname_contains: Some("web".into()),
                    ..f()
                }
            )
            .await,
            ["web-x"]
        );
        // A non-member sees nothing, whatever the filter.
        assert!(list(
            &bob,
            ListEndpointsRequest {
                hostname_contains: Some("web".into()),
                ..f()
            }
        )
        .await
        .is_empty());
    }

    #[sqlx::test]
    async fn delete_environment_needs_an_empty_environment_and_the_name(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        add_user(&mut client, &admin, "bob").await;
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();
        let id = |name: &str| {
            let mut client = client.clone();
            let (name, admin) = (name.to_owned(), admin.clone());
            async move {
                client
                    .create_environment(authed(
                        CreateEnvironmentRequest {
                            name,
                            owner: String::new(),
                        },
                        &admin,
                    ))
                    .await
                    .unwrap()
                    .into_inner()
                    .id
            }
        };
        let (full, empty) = (id("full").await, id("empty").await);
        let delete = |id: &str, confirm: &str, token: &str| {
            authed(
                DeleteEnvironmentRequest {
                    id: id.into(),
                    confirm_name: confirm.into(),
                },
                token,
            )
        };
        let full_id: Uuid = full.parse().unwrap();
        let empty_id: Uuid = empty.parse().unwrap();
        // A revoked Endpoint still blocks the delete.
        sqlx::query(
            "INSERT INTO endpoints (id, environment_id, hostname, revoked_at)
             VALUES ($1, $2, 'h', now())",
        )
        .bind(Uuid::now_v7())
        .bind(full_id)
        .execute(&pool)
        .await
        .unwrap();
        let err = client
            .delete_environment(delete(&full, "full", &admin))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(err.message().contains('1'));

        let token = client
            .create_pairing_token(authed(
                CreatePairingTokenRequest {
                    environment_id: empty.clone(),
                    ttl: None,
                },
                &admin,
            ))
            .await
            .unwrap()
            .into_inner();
        let operator: Uuid = sqlx::query_scalar("SELECT id FROM operators WHERE username = 'bob'")
            .fetch_one(&pool)
            .await
            .unwrap();
        for sql in [
            "INSERT INTO holds (id, environment_id, os, match_pattern, note, created_by)
             VALUES (gen_random_uuid(), $1, 1, 'x', 'n', 'admin')",
            "INSERT INTO update_policies (environment_id) VALUES ($1)",
            "INSERT INTO update_window_rollups
             VALUES ($1, current_date, '00:00', 0, 0, 0, 0, 0, 0, now())",
        ] {
            sqlx::query(sql)
                .bind(empty_id)
                .execute(&pool)
                .await
                .unwrap();
        }
        for sql in [
            "INSERT INTO environment_members (environment_id, operator_id) VALUES ($1, $2)",
            "INSERT INTO environment_alert_recipients (environment_id, operator_id) VALUES ($1, $2)",
        ] {
            sqlx::query(sql)
                .bind(empty_id)
                .bind(operator)
                .execute(&pool)
                .await
                .unwrap();
        }
        sqlx::query(
            "INSERT INTO notifications (id, operator_id, environment_id, hostname, kind,
                                        last_seen_at, environment_name)
             VALUES ($1, $2, $3, 'h', 1, now(), 'empty')",
        )
        .bind(Uuid::now_v7())
        .bind(operator)
        .bind(empty_id)
        .execute(&pool)
        .await
        .unwrap();

        assert_eq!(
            code(
                client
                    .delete_environment(delete(&empty, "empty", &bob))
                    .await
            ),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            code(
                client
                    .delete_environment(delete(&empty, "Empty", &admin))
                    .await
            ),
            tonic::Code::InvalidArgument
        );
        let unknown = Uuid::now_v7().to_string();
        assert_eq!(
            code(
                client
                    .delete_environment(delete(&unknown, "x", &admin))
                    .await
            ),
            tonic::Code::NotFound
        );
        let count = |sql: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>(sql)
                    .bind(empty_id)
                    .fetch_one(&pool)
                    .await
                    .unwrap()
            }
        };
        assert_eq!(
            count("SELECT count(*) FROM environments WHERE id = $1").await,
            1
        );

        client
            .delete_environment(delete(&empty, "empty", &admin))
            .await
            .unwrap();
        for sql in [
            "SELECT count(*) FROM environments WHERE id = $1",
            "SELECT count(*) FROM pairing_tokens WHERE environment_id = $1",
            "SELECT count(*) FROM environment_members WHERE environment_id = $1",
            "SELECT count(*) FROM environment_alert_recipients WHERE environment_id = $1",
            "SELECT count(*) FROM holds WHERE environment_id = $1",
            "SELECT count(*) FROM update_policies WHERE environment_id = $1",
            "SELECT count(*) FROM update_window_rollups WHERE environment_id = $1",
        ] {
            assert_eq!(count(sql).await, 0, "{sql}");
        }
        assert_eq!(pairing::redeem(&pool, &token.secret).await.unwrap(), None);
        assert_eq!(
            count("SELECT count(*) FROM audit_log WHERE action = 'delete_environment' AND environment_id = $1")
                .await,
            1
        );
        // The Notification survives with the Environment's name; Admins still see it.
        let (admin_id,): (Uuid,) =
            sqlx::query_as("SELECT id FROM operators WHERE username = 'admin'")
                .fetch_one(&pool)
                .await
                .unwrap();
        sqlx::query("UPDATE notifications SET operator_id = $1")
            .bind(admin_id)
            .execute(&pool)
            .await
            .unwrap();
        let listed = client
            .list_notifications(authed(ListNotificationsRequest::default(), &admin))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(listed.notifications.len(), 1);
        assert_eq!(listed.notifications[0].environment_name, "empty");
    }

    fn add_webhook_req(env: Uuid, url: &str, format: &str) -> AddEnvironmentWebhookRequest {
        AddEnvironmentWebhookRequest {
            environment_id: env.to_string(),
            url: url.into(),
            format: format.into(),
        }
    }

    #[sqlx::test]
    async fn webhook_add_needs_an_admin_and_a_public_url(pool: PgPool) {
        let mock = webhooks::tests::Mock::start(200).await;
        let (mut client, pool, _) = start_webhooks(pool, None, mock.config.clone(), true).await;
        let env = webhooks::tests::environment(&pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        let e = client
            .add_environment_webhook(authed(add_webhook_req(env, &mock.url(), "json"), &admin))
            .await
            .unwrap_err();
        assert_eq!(e.code(), tonic::Code::FailedPrecondition);
        assert!(e.message().contains("--public-url"));

        operators::add_operator(&pool, "bob", PASSWORD, "bob@example.com")
            .await
            .unwrap();
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();
        let e = client
            .add_environment_webhook(authed(add_webhook_req(env, &mock.url(), "json"), &bob))
            .await
            .unwrap_err();
        assert_eq!(e.code(), tonic::Code::PermissionDenied);
        let e = client
            .list_environment_webhooks(authed(
                ListEnvironmentWebhooksRequest {
                    environment_id: env.to_string(),
                },
                &bob,
            ))
            .await
            .unwrap_err();
        assert_eq!(e.code(), tonic::Code::PermissionDenied);
    }

    #[sqlx::test]
    async fn webhook_add_list_remove_never_reveal_the_url_or_secret(pool: PgPool) {
        let mock = webhooks::tests::Mock::start(200).await;
        let (mut client, pool, _) = start_webhooks(
            pool,
            Some("https://rmm.example.com"),
            mock.config.clone(),
            true,
        )
        .await;
        let env = webhooks::tests::environment(&pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        let added = client
            .add_environment_webhook(authed(add_webhook_req(env, &mock.url(), "json"), &admin))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(added.host, "127.0.0.1");
        assert_eq!(added.secret.len(), 64);

        let listed = client
            .list_environment_webhooks(authed(
                ListEnvironmentWebhooksRequest {
                    environment_id: env.to_string(),
                },
                &admin,
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(listed.webhooks.len(), 1);
        assert_eq!(listed.webhooks[0].id, added.id);
        assert_eq!(listed.webhooks[0].secret, "");
        let shown = format!("{listed:?}");
        assert!(!shown.contains("s3cret-path") && !shown.contains(&added.secret));

        // A signed json post verifies with the secret that add returned.
        let id: Uuid = added.id.parse().unwrap();
        sqlx::query(
            "INSERT INTO webhook_outbox (id, webhook_id, body) VALUES ($1, $2, '{\"a\":1}')",
        )
        .bind(Uuid::now_v7())
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
        webhooks::send_due(&pool, &mock.config, true).await.unwrap();
        {
            let seen = mock.seen.lock().unwrap();
            let sent = seen.last().unwrap();
            let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(
                added.secret.as_bytes(),
            )
            .unwrap();
            hmac::Mac::update(&mut mac, sent.body.as_bytes());
            assert_eq!(
                sent.headers["x-valencermm-signature"],
                format!(
                    "sha256={}",
                    hex::encode(hmac::Mac::finalize(mac).into_bytes())
                )
            );
        }

        // test: success, then a failing receiver gives only the kind.
        let test_req = || {
            authed(
                EnvironmentWebhookRequest {
                    environment_id: env.to_string(),
                    id: added.id.clone(),
                },
                &admin,
            )
        };
        client.test_environment_webhook(test_req()).await.unwrap();
        mock.set_status(500);
        let e = client
            .test_environment_webhook(test_req())
            .await
            .unwrap_err();
        assert!(e.message().contains("HTTP 500") && !e.message().contains("s3cret-path"));

        client
            .remove_environment_webhook(authed(
                EnvironmentWebhookRequest {
                    environment_id: env.to_string(),
                    id: added.id.clone(),
                },
                &admin,
            ))
            .await
            .unwrap();
        let e = client
            .remove_environment_webhook(authed(
                EnvironmentWebhookRequest {
                    environment_id: env.to_string(),
                    id: added.id.clone(),
                },
                &admin,
            ))
            .await
            .unwrap_err();
        assert_eq!(e.code(), tonic::Code::NotFound);

        let audit: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT action, target_name, detail::text, actor FROM audit_log WHERE action LIKE '%_webhook' ORDER BY action",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            audit.iter().map(|a| a.0.as_str()).collect::<Vec<_>>(),
            ["add_webhook", "remove_webhook"]
        );
        for (_, target, detail, _) in &audit {
            assert_eq!(target, "127.0.0.1");
            assert!(detail.contains("json"));
        }
        let all: String =
            sqlx::query_scalar("SELECT string_agg(audit_log::text, ' ') FROM audit_log")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(!all.contains("s3cret-path") && !all.contains(&added.secret));
    }

    #[sqlx::test]
    async fn webhook_add_refuses_a_private_address_without_naming_it(pool: PgPool) {
        let (mut client, pool, _) = start_webhooks(
            pool,
            Some("https://rmm.example.com"),
            webhooks::client_config(),
            false,
        )
        .await;
        let env = webhooks::tests::environment(&pool).await;
        let token = login(&mut client, "admin", PASSWORD).await.unwrap();
        let e = client
            .add_environment_webhook(authed(
                add_webhook_req(env, "https://10.0.0.1/s3cret-path", "slack"),
                &token,
            ))
            .await
            .unwrap_err();
        assert_eq!(e.code(), tonic::Code::InvalidArgument);
        assert!(!e.message().contains("s3cret-path") && !e.message().contains("10.0.0.1"));
    }

    fn script_req(name: &str, interpreter: Interpreter, body: &str, timeout: u32) -> ScriptRequest {
        ScriptRequest {
            name: name.into(),
            interpreter: interpreter as i32,
            body: body.into(),
            timeout_seconds: timeout,
        }
    }

    fn name_req(name: &str) -> GetScriptRequest {
        GetScriptRequest { name: name.into() }
    }

    fn run_script_req(ep: Uuid, name: &str, timeout: u32) -> RunCommandRequest {
        RunCommandRequest {
            endpoint_id: ep.to_string(),
            script_name: name.into(),
            timeout_seconds: timeout,
            ..Default::default()
        }
    }

    #[sqlx::test]
    async fn scripts_are_admin_writes_open_reads_with_validation(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        operators::add_operator(&pool, "bob", PASSWORD, "bob@example.com")
            .await
            .unwrap();
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();
        let sh = Interpreter::Sh;

        let made = client
            .create_script(authed(script_req("disk", sh, "df -h", 0), &admin))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            (made.timeout_seconds, made.created_by.as_str()),
            (300, "admin")
        );

        // Every Operator reads; only Admins write.
        let listed = client
            .list_scripts(authed(ListScriptsRequest {}, &bob))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(listed.scripts.len(), 1);
        let got = client
            .get_script(authed(name_req("disk"), &bob))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(got.body, "df -h");
        let denied = |c: tonic::Code| assert_eq!(c, tonic::Code::PermissionDenied);
        denied(
            client
                .create_script(authed(script_req("x", sh, "true", 0), &bob))
                .await
                .unwrap_err()
                .code(),
        );
        denied(
            client
                .update_script(authed(script_req("disk", sh, "true", 0), &bob))
                .await
                .unwrap_err()
                .code(),
        );
        denied(
            client
                .delete_script(authed(name_req("disk"), &bob))
                .await
                .unwrap_err()
                .code(),
        );

        let code = |r: Result<Response<Script>, Status>| r.unwrap_err().code();
        assert_eq!(
            code(
                client
                    .create_script(authed(script_req("disk", sh, "x", 0), &admin))
                    .await
            ),
            tonic::Code::AlreadyExists
        );
        for name in ["", &"n".repeat(65)] {
            assert_eq!(
                code(
                    client
                        .create_script(authed(script_req(name, sh, "x", 0), &admin))
                        .await
                ),
                tonic::Code::InvalidArgument
            );
        }
        assert_eq!(
            code(client.get_script(authed(name_req("nope"), &admin)).await),
            tonic::Code::NotFound
        );
        assert_eq!(
            code(
                client
                    .update_script(authed(script_req("nope", sh, "x", 0), &admin))
                    .await
            ),
            tonic::Code::NotFound
        );
        assert_eq!(
            client
                .delete_script(authed(name_req("nope"), &admin))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::NotFound
        );

        // Invalid settings are refused on create and on update.
        let big = "x".repeat(64 * 1024 + 1);
        let bad = [
            script_req("n", sh, &big, 0),
            script_req("n", sh, "x", 3601),
            script_req("n", Interpreter::Unspecified, "x", 0),
        ];
        for req in bad {
            let mut update = req.clone();
            update.name = "disk".into();
            assert_eq!(
                code(client.create_script(authed(req, &admin)).await),
                tonic::Code::InvalidArgument
            );
            assert_eq!(
                code(client.update_script(authed(update, &admin)).await),
                tonic::Code::InvalidArgument
            );
        }

        // Update changes the settings, not the name or creator.
        client
            .create_script(authed(script_req("other", sh, "x", 5), &admin))
            .await
            .unwrap();
        let up = client
            .update_script(authed(
                script_req("disk", Interpreter::Bash, "ls", 60),
                &admin,
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            (
                up.name.as_str(),
                up.interpreter,
                up.body.as_str(),
                up.timeout_seconds
            ),
            ("disk", Interpreter::Bash as i32, "ls", 60)
        );
        assert_eq!(up.created_by, "admin");
        assert_eq!(up.created_at, made.created_at);
    }

    #[sqlx::test]
    async fn script_runs_record_the_name_and_survive_deletion(pool: PgPool) {
        let (mut client, pool, sessions) = start_with_sessions(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        let eps = env_and_endpoints(&pool, &["a", "b", "c", "d"]).await;
        let env = env_of(&pool, eps[0]).await;
        let (mut rx, _reg) = online(&sessions, eps[0]);
        let _live: Vec<_> = eps[1..3].iter().map(|e| online(&sessions, *e)).collect();
        sqlx::query("UPDATE endpoints SET revoked_at = now() WHERE id = $1")
            .bind(eps[2])
            .execute(&pool)
            .await
            .unwrap();
        client
            .create_script(authed(
                script_req("disk", Interpreter::Bash, "df -h", 90),
                &admin,
            ))
            .await
            .unwrap();

        // Validation: both, neither, unknown.
        let code = |e: Status| e.code();
        let both = RunCommandRequest {
            interpreter: Interpreter::Sh as i32,
            script: "true".into(),
            ..run_script_req(eps[0], "disk", 0)
        };
        let neither = RunCommandRequest {
            endpoint_id: eps[0].to_string(),
            ..Default::default()
        };
        for req in [both, neither, run_script_req(eps[0], "ghost", 0)] {
            let want = if req.script_name == "ghost" {
                tonic::Code::NotFound
            } else {
                tonic::Code::InvalidArgument
            };
            assert_eq!(
                code(client.run_command(authed(req, &admin)).await.unwrap_err()),
                want
            );
        }
        let mut b_both = batch_req(env, vec![], "true");
        b_both.script_name = "disk".into();
        let mut b_neither = batch_req(env, vec![], "");
        b_neither.interpreter = 0;
        let mut b_ghost = batch_req(env, vec![], "");
        b_ghost.interpreter = 0;
        b_ghost.script_name = "ghost".into();
        for (req, want) in [
            (b_both, tonic::Code::InvalidArgument),
            (b_neither, tonic::Code::InvalidArgument),
            (b_ghost, tonic::Code::NotFound),
        ] {
            assert_eq!(
                code(
                    client
                        .run_command_batch(authed(req, &admin))
                        .await
                        .unwrap_err()
                ),
                want
            );
        }
        assert_eq!(command_count(&pool).await, 0);

        // A single run uses the Script's settings; an inline run has no name.
        let id = client
            .run_command(authed(run_script_req(eps[0], "disk", 0), &admin))
            .await
            .unwrap()
            .into_inner()
            .command_id;
        let Some(server_message::Message::Command(cmd)) = rx.recv().await.unwrap().unwrap().message
        else {
            panic!("expected a Command");
        };
        assert_eq!(
            (cmd.interpreter, cmd.script.as_str(), cmd.timeout_seconds),
            (Interpreter::Bash as i32, "df -h", 90)
        );
        let id2 = client
            .run_command(authed(run_script_req(eps[0], "disk", 10), &admin))
            .await
            .unwrap()
            .into_inner()
            .command_id;
        let Some(server_message::Message::Command(cmd)) = rx.recv().await.unwrap().unwrap().message
        else {
            panic!("expected a Command");
        };
        assert_eq!(cmd.timeout_seconds, 10, "the request timeout overrides");
        let inline = client
            .run_command(authed(
                RunCommandRequest {
                    endpoint_id: eps[0].to_string(),
                    interpreter: Interpreter::Sh as i32,
                    script: "true".into(),
                    ..Default::default()
                },
                &admin,
            ))
            .await
            .unwrap()
            .into_inner()
            .command_id;
        let get = |id: String| GetCommandRequest { id };
        let got = client
            .get_command(authed(get(id.clone()), &admin))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(got.script_name, "disk");
        let got = client
            .get_command(authed(get(inline), &admin))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(got.script_name, "");

        // A batch records the name on every Command and skips as before.
        let mut breq = batch_req(env, vec![], "");
        breq.interpreter = 0;
        breq.script_name = "disk".into();
        let resp = client
            .run_command_batch(authed(breq.clone(), &admin))
            .await
            .unwrap()
            .into_inner();
        assert_eq!((resp.commands.len(), resp.skipped.len()), (2, 2));
        let batch_names: Vec<String> =
            sqlx::query_scalar("SELECT script_name FROM commands WHERE batch_id = $1::uuid")
                .bind(&resp.batch_id)
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(batch_names, ["disk", "disk"]);
        operators::add_operator(&pool, "bob", PASSWORD, "bob@example.com")
            .await
            .unwrap();
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();
        assert!(client.run_command_batch(authed(breq, &bob)).await.is_err());

        // The run audit entry carries the Script name.
        let audit = audit_rows(&pool).await;
        let run_entry = audit.iter().find(|r| r.1 == audit::RUN_COMMAND).unwrap();
        assert_eq!(run_entry.4["script_name"], "disk");

        // Deleting the Script leaves the Commands alone.
        let before = client
            .get_command(authed(get(id2.clone()), &admin))
            .await
            .unwrap()
            .into_inner();
        client
            .delete_script(authed(name_req("disk"), &admin))
            .await
            .unwrap();
        let after = client
            .get_command(authed(get(id2), &admin))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(after, before);
        assert_eq!(after.script_name, "disk");
        let listed = client
            .list_commands(authed(
                ListCommandsRequest {
                    endpoint_id: Some(eps[0].to_string()),
                    ..Default::default()
                },
                &admin,
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            listed
                .commands
                .iter()
                .filter(|c| c.script_name == "disk")
                .count(),
            3
        );
    }

    #[sqlx::test]
    async fn script_changes_are_audited_for_admins_only(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        operators::add_operator(&pool, "bob", PASSWORD, "bob@example.com")
            .await
            .unwrap();
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();
        // Sign-ins are audited too; this test is about Script changes only.
        let script_rows = || async {
            let mut rows = audit_rows(&pool).await;
            rows.retain(|r| r.1 != audit::LOGIN);
            rows
        };
        let sh = Interpreter::Sh;
        client
            .create_script(authed(script_req("disk", sh, "secret-ish body", 0), &admin))
            .await
            .unwrap();
        // Failed calls leave nothing.
        assert!(client
            .create_script(authed(script_req("disk", sh, "x", 0), &admin))
            .await
            .is_err());
        assert!(client
            .create_script(authed(script_req("y", sh, "x", 0), &bob))
            .await
            .is_err());
        assert_eq!(script_rows().await.len(), 1);
        client
            .update_script(authed(
                script_req("disk", Interpreter::Bash, "b", 0),
                &admin,
            ))
            .await
            .unwrap();
        client
            .delete_script(authed(name_req("disk"), &admin))
            .await
            .unwrap();

        let rows = script_rows().await;
        let actions: Vec<_> = rows.iter().map(|r| r.1.as_str()).collect();
        assert_eq!(
            actions,
            [
                audit::CREATE_SCRIPT,
                audit::UPDATE_SCRIPT,
                audit::DELETE_SCRIPT
            ]
        );
        for r in &rows {
            assert_eq!((r.0.as_str(), r.2, r.3.as_str()), ("admin", None, "disk"));
            assert_eq!(r.4["name"], "disk");
            assert!(r.4["interpreter"].is_string());
            assert!(!r.4.to_string().contains("body"));
        }
        let seen = |token: &str| {
            let mut client = client.clone();
            let req = audit_page(None, 0, "", token);
            async move {
                client
                    .list_audit_log(req)
                    .await
                    .unwrap()
                    .into_inner()
                    .entries
                    .iter()
                    .filter(|e| e.action != audit::LOGIN)
                    .count()
            }
        };
        assert_eq!(seen(&admin).await, 3);
        assert_eq!(seen(&bob).await, 0);
    }

    #[sqlx::test]
    async fn operator_disable_enable_are_audited_only_when_state_changes(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        add_user(&mut client, &admin, "bob").await;
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();
        let bob_id: Uuid = sqlx::query_scalar("SELECT id FROM operators WHERE username = 'bob'")
            .fetch_one(&pool)
            .await
            .unwrap();
        let dis = |name: &str, t: &str| {
            authed(
                DisableOperatorRequest {
                    username: name.into(),
                },
                t,
            )
        };
        let en = |name: &str, t: &str| {
            authed(
                EnableOperatorRequest {
                    username: name.into(),
                },
                t,
            )
        };
        let before = audit_count(&pool).await;
        // Refused: unknown username, last enabled Admin, non-Admin caller.
        assert!(client
            .disable_operator(dis("nobody", &admin))
            .await
            .is_err());
        assert!(client.enable_operator(en("nobody", &admin)).await.is_err());
        assert!(client.disable_operator(dis("admin", &admin)).await.is_err());
        assert!(client.disable_operator(dis("bob", &bob)).await.is_err());
        assert!(client.enable_operator(en("bob", &bob)).await.is_err());
        // No-op: enabling an enabled Operator.
        client.enable_operator(en("bob", &admin)).await.unwrap();
        assert_eq!(audit_count(&pool).await, before);

        client.disable_operator(dis("bob", &admin)).await.unwrap();
        // No-op: disabling a disabled Operator.
        client.disable_operator(dis("bob", &admin)).await.unwrap();
        assert_eq!(
            audit_of(&pool, audit::DISABLE_OPERATOR).await,
            [(
                "admin".to_string(),
                None,
                Some(bob_id),
                "bob".to_string(),
                serde_json::json!({})
            )]
        );
        client.enable_operator(en("bob", &admin)).await.unwrap();
        assert_eq!(
            audit_of(&pool, audit::ENABLE_OPERATOR).await,
            [(
                "admin".to_string(),
                None,
                Some(bob_id),
                "bob".to_string(),
                serde_json::json!({})
            )]
        );
        assert_eq!(audit_count(&pool).await, before + 2);

        // Operator entries have no Environment: only Admins list them.
        let listed = |entries: Vec<AuditEntry>| {
            entries
                .iter()
                .filter(|e| e.action == audit::DISABLE_OPERATOR)
                .count()
        };
        let all = client
            .list_audit_log(audit_page(None, 50, "", &admin))
            .await
            .unwrap()
            .into_inner()
            .entries;
        assert_eq!(listed(all), 1);
        // Disabling ended bob's session.
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();
        let all = client
            .list_audit_log(audit_page(None, 50, "", &bob))
            .await
            .unwrap()
            .into_inner()
            .entries;
        assert_eq!(listed(all), 0);
        let details: String = sqlx::query_scalar(
            "SELECT string_agg(detail::text, '') FROM audit_log WHERE action IN ($1, $2)",
        )
        .bind(audit::DISABLE_OPERATOR)
        .bind(audit::ENABLE_OPERATOR)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(!details.contains(PASSWORD) && !details.contains("password"));
    }

    #[sqlx::test]
    async fn endpoint_tag_and_watched_services_changes_are_audited(pool: PgPool) {
        let (mut client, pool) = start(pool).await;
        let admin = login(&mut client, "admin", PASSWORD).await.unwrap();
        for u in ["bob", "carol"] {
            add_user(&mut client, &admin, u).await;
        }
        let bob = login(&mut client, "bob", PASSWORD).await.unwrap();
        let carol = login(&mut client, "carol", PASSWORD).await.unwrap();
        let ep = env_and_endpoints(&pool, &["a"]).await[0];
        let env: Uuid = sqlx::query_scalar("SELECT environment_id FROM endpoints WHERE id = $1")
            .bind(ep)
            .fetch_one(&pool)
            .await
            .unwrap();
        client
            .add_environment_member(authed(
                EnvironmentMemberRequest {
                    environment_id: env.to_string(),
                    username: "bob".into(),
                },
                &admin,
            ))
            .await
            .unwrap();
        let add = |t: &str, tag: &str| {
            authed(
                AddEndpointTagRequest {
                    endpoint_id: ep.to_string(),
                    tag: tag.into(),
                },
                t,
            )
        };
        let rem = |t: &str, tag: &str| {
            authed(
                RemoveEndpointTagRequest {
                    endpoint_id: ep.to_string(),
                    tag: tag.into(),
                },
                t,
            )
        };
        let watch = |t: &str, add: &[&str], exclude: &[&str]| {
            authed(
                SetEndpointWatchedServicesRequest {
                    endpoint_id: ep.to_string(),
                    add: add.iter().map(|s| s.to_string()).collect(),
                    exclude: exclude.iter().map(|s| s.to_string()).collect(),
                },
                t,
            )
        };
        let entry = |detail: serde_json::Value| {
            (
                "bob".to_string(),
                Some(env),
                Some(ep),
                "a".to_string(),
                detail,
            )
        };

        // Refused calls: no access, invalid tag/names, tag limit.
        let before = audit_count(&pool).await;
        assert!(client.add_endpoint_tag(add(&carol, "db")).await.is_err());
        assert!(client.remove_endpoint_tag(rem(&carol, "db")).await.is_err());
        assert!(client
            .set_endpoint_watched_services(watch(&carol, &["redis"], &[]))
            .await
            .is_err());
        assert!(client.add_endpoint_tag(add(&bob, "  ")).await.is_err());
        assert!(client
            .set_endpoint_watched_services(watch(&bob, &[""], &[]))
            .await
            .is_err());
        // Removing an absent tag is a no-op.
        client.remove_endpoint_tag(rem(&bob, "db")).await.unwrap();
        assert_eq!(audit_count(&pool).await, before);

        client.add_endpoint_tag(add(&bob, " db ")).await.unwrap();
        // Adding an existing tag is a no-op.
        client.add_endpoint_tag(add(&bob, "db")).await.unwrap();
        assert_eq!(
            audit_of(&pool, audit::ADD_ENDPOINT_TAG).await,
            [entry(serde_json::json!({"tag": "db"}))]
        );
        client.remove_endpoint_tag(rem(&bob, " db ")).await.unwrap();
        assert_eq!(
            audit_of(&pool, audit::REMOVE_ENDPOINT_TAG).await,
            [entry(serde_json::json!({"tag": "db"}))]
        );

        // The 20-tag limit writes nothing.
        for i in 0..20 {
            client
                .add_endpoint_tag(add(&bob, &format!("t{i}")))
                .await
                .unwrap();
        }
        let before = audit_count(&pool).await;
        assert!(client.add_endpoint_tag(add(&bob, "extra")).await.is_err());
        assert_eq!(audit_count(&pool).await, before);

        // Watched services: one entry per successful call, even when unchanged.
        client
            .set_endpoint_watched_services(watch(&bob, &["redis"], &["cron"]))
            .await
            .unwrap();
        client
            .set_endpoint_watched_services(watch(&bob, &["redis"], &["cron"]))
            .await
            .unwrap();
        let calls = audit_of(&pool, audit::SET_ENDPOINT_WATCHED_SERVICES).await;
        let want = entry(serde_json::json!({"add": ["redis"], "exclude": ["cron"]}));
        assert_eq!(calls, [want.clone(), want]);

        // Visibility: a member and an Admin see the Endpoint entries; a non-member does not.
        let count = |entries: Vec<AuditEntry>| {
            entries
                .iter()
                .filter(|e| e.action == audit::SET_ENDPOINT_WATCHED_SERVICES)
                .count()
        };
        for (token, n) in [(&bob, 2), (&admin, 2), (&carol, 0)] {
            let entries = client
                .list_audit_log(audit_page(None, 100, "", token))
                .await
                .unwrap()
                .into_inner()
                .entries;
            assert_eq!(count(entries), n);
        }
        let details: String =
            sqlx::query_scalar("SELECT string_agg(detail::text, '') FROM audit_log")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(!details.contains(PASSWORD) && !details.contains("password"));
    }
}
