//! Agent updates. The Server keeps Agent binaries in its Agent releases folder,
//! `<dir>/<version>/<target>/valencermm-agent` (`valencermm-agent.exe` for Windows targets), and
//! pushes one to an Online Agent. The Agent downloads it over its own mTLS port
//! (`DownloadAgent`), checks its size and SHA-256, swaps it in and restarts on it. The update
//! succeeds when the Endpoint says hello on the new version, and fails when the Agent reports
//! an error or does not come back on it within 30 minutes.

use std::cmp::Ordering;
use std::io::Read;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;
use valencermm_proto::agent::v1::{server_message, AgentUpdateRequest, ServerMessage};
use valencermm_proto::operator::v1::{AgentRelease, AgentUpdateStatus};

use crate::audit;
use crate::sessions::Sessions;

/// The first Agent protocol version that can update itself (and says its target in Hello).
pub const SELF_UPDATE_PROTOCOL_VERSION: u32 = 3;
/// A pending update whose Agent has not said hello on the new version by then has failed.
pub const PENDING_TIMEOUT_MINUTES: i64 = 30;

/// The Agent releases folder.
#[derive(Clone, Debug)]
pub struct Releases {
    dir: PathBuf,
}

impl Releases {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Every version with at least one binary, newest first, each with its targets sorted.
    /// A missing folder has none.
    pub fn list(&self) -> Vec<AgentRelease> {
        let mut releases: Vec<AgentRelease> = subdirs(&self.dir)
            .into_iter()
            .map(|version| {
                let mut targets: Vec<String> = subdirs(&self.dir.join(&version))
                    .into_iter()
                    .filter(|t| self.binary(&version, t).is_some())
                    .collect();
                targets.sort();
                AgentRelease { version, targets }
            })
            .filter(|r| !r.targets.is_empty())
            .collect();
        releases.sort_by(|a, b| compare_versions(&b.version, &a.version));
        releases
    }

    /// The binary for `version` and `target`, if the folder has one. Both come from Operators
    /// and Agents, so each must be a plain name: never a path that leaves the folder.
    pub fn binary(&self, version: &str, target: &str) -> Option<PathBuf> {
        if !plain_name(version) || !plain_name(target) {
            return None;
        }
        let path = self
            .dir
            .join(version)
            .join(target)
            .join(binary_name(target));
        path.is_file().then_some(path)
    }
}

/// The Agent binary's file name for a Rust target triple.
pub fn binary_name(target: &str) -> &'static str {
    if target.contains("windows") {
        "valencermm-agent.exe"
    } else {
        "valencermm-agent"
    }
}

/// Letters, digits, `.`, `_`, `+` and `-`, not starting with `.`.
fn plain_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('.')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

fn subdirs(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| plain_name(n))
        .collect()
}

/// Dotted numeric parts compare as numbers (0.10.0 is after 0.9.1); a pre-release suffix
/// (`-rc.1`) comes before the release; anything else falls back to text order.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let split = |v: &str| {
        let (core, pre) = v.split_once('-').map_or((v, None), |(c, p)| (c, Some(p)));
        let nums: Option<Vec<u64>> = core.split('.').map(|p| p.parse().ok()).collect();
        (nums, pre.map(str::to_owned))
    };
    match (split(a), split(b)) {
        ((Some(x), xp), (Some(y), yp)) => x.cmp(&y).then_with(|| match (xp, yp) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(p), Some(q)) => p.cmp(&q),
        }),
        _ => a.cmp(b),
    }
}

/// The file's size and lowercase hex SHA-256.
pub fn digest(path: &Path) -> std::io::Result<(u64, String)> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        hasher.update(&buf[..n]);
    }
    Ok((size, hex::encode(hasher.finalize())))
}

#[derive(Debug, thiserror::Error)]
pub enum RequestError {
    #[error("no such Endpoint")]
    NotFound,
    /// The Endpoint can't take this update; the message says why.
    #[error("{0}")]
    Skipped(String),
    #[error("no Agent release {0}")]
    NoSuchRelease(String),
    #[error("cannot read the Agent binary: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

/// Records an Agent update and sends it to the Endpoint's live Session. Never queued: an
/// Offline Endpoint is skipped, as are Revoked ones, Agents too old to update themselves,
/// Agents already on `version`, targets the release has no binary for, and Endpoints with an
/// update still pending.
pub async fn request(
    pool: &PgPool,
    sessions: &Sessions,
    releases: &Releases,
    operator_username: &str,
    endpoint_id: Uuid,
    version: &str,
) -> Result<Uuid, RequestError> {
    if !releases.list().iter().any(|r| r.version == version) {
        return Err(RequestError::NoSuchRelease(version.into()));
    }
    let (environment_id, hostname, revoked, from_version, target): (
        Uuid,
        String,
        bool,
        String,
        String,
    ) = sqlx::query_as(
        "SELECT environment_id, hostname, revoked_at IS NOT NULL, agent_version, agent_target
             FROM endpoints WHERE id = $1",
    )
    .bind(endpoint_id)
    .fetch_optional(pool)
    .await?
    .ok_or(RequestError::NotFound)?;
    let skip = |why: &str| Err(RequestError::Skipped(why.into()));
    if revoked {
        return skip("the Endpoint is Revoked");
    }
    let Some(protocol) = sessions.protocol_version(endpoint_id) else {
        return skip("the Endpoint is Offline");
    };
    if protocol < SELF_UPDATE_PROTOCOL_VERSION || target.is_empty() {
        return skip("this Agent is too old to update itself; update it by hand once");
    }
    if from_version == version {
        return skip(&format!("the Agent is already on {version}"));
    }
    let Some(path) = releases.binary(version, &target) else {
        return skip(&format!("release {version} has no binary for {target}"));
    };
    let (size, sha256) = tokio::task::spawn_blocking(move || digest(&path))
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))??;

    let id = Uuid::now_v7();
    let mut tx = pool.begin().await?;
    let inserted = sqlx::query(
        "INSERT INTO agent_updates
             (id, endpoint_id, endpoint_hostname, operator_username, from_version, version,
              target, status)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(endpoint_id)
    .bind(&hostname)
    .bind(operator_username)
    .bind(&from_version)
    .bind(version)
    .bind(&target)
    .bind(AgentUpdateStatus::Pending as i16)
    .execute(&mut *tx)
    .await?;
    if inserted.rows_affected() == 0 {
        return skip("an Agent update is already pending");
    }
    audit::record(
        &mut *tx,
        audit::Entry {
            actor: operator_username,
            action: audit::UPDATE_AGENT,
            environment_id: Some(environment_id),
            target_id: Some(endpoint_id),
            target_name: &hostname,
            detail: json!({ "agent_update_id": id.to_string(), "version": version }),
        },
    )
    .await?;
    tx.commit().await?;
    let msg = ServerMessage {
        message: Some(server_message::Message::AgentUpdate(AgentUpdateRequest {
            id: id.to_string(),
            version: version.into(),
            size,
            sha256,
        })),
    };
    let sent = match sessions.sender(endpoint_id) {
        Some(outbound) => outbound.send(Ok(msg)).await.is_ok(),
        None => false,
    };
    if !sent {
        fail(pool, endpoint_id, id, "the Endpoint went Offline").await?;
    }
    Ok(id)
}

/// The Agent said hello: remember its version and target, and a pending update to that
/// version has succeeded.
pub async fn hello(
    pool: &PgPool,
    endpoint_id: Uuid,
    version: &str,
    target: &str,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE endpoints SET agent_version = $2, agent_target = $3 WHERE id = $1")
        .bind(endpoint_id)
        .bind(version)
        .bind(target)
        .execute(pool)
        .await?;
    sqlx::query(
        "UPDATE agent_updates SET status = $3, finished_at = now()
         WHERE endpoint_id = $1 AND status = $4 AND version = $2",
    )
    .bind(endpoint_id)
    .bind(version)
    .bind(AgentUpdateStatus::Succeeded as i16)
    .bind(AgentUpdateStatus::Pending as i16)
    .execute(pool)
    .await?;
    Ok(())
}

/// The Agent reported that it could not update itself. Only a pending update of this
/// Endpoint's changes.
pub async fn fail(pool: &PgPool, endpoint_id: Uuid, id: Uuid, error: &str) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE agent_updates SET status = $4, error = $3, finished_at = now()
         WHERE id = $1 AND endpoint_id = $2 AND status = $5",
    )
    .bind(id)
    .bind(endpoint_id)
    .bind(error)
    .bind(AgentUpdateStatus::Failed as i16)
    .bind(AgentUpdateStatus::Pending as i16)
    .execute(pool)
    .await?;
    Ok(())
}

/// Fails the updates still pending `PENDING_TIMEOUT_MINUTES` after they were sent.
pub async fn time_out(pool: &PgPool, now: DateTime<Utc>) -> sqlx::Result<u64> {
    let r = sqlx::query(
        "UPDATE agent_updates SET status = $1, finished_at = $3,
             error = 'the Agent did not come back on the new version within 30 minutes'
         WHERE status = $2 AND created_at < $3 - make_interval(mins => $4)",
    )
    .bind(AgentUpdateStatus::Failed as i16)
    .bind(AgentUpdateStatus::Pending as i16)
    .bind(now)
    .bind(PENDING_TIMEOUT_MINUTES as i32)
    .execute(pool)
    .await?;
    Ok(r.rows_affected())
}

/// The binary a pending update of this Endpoint downloads, or None.
pub async fn download_path(
    pool: &PgPool,
    releases: &Releases,
    endpoint_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<PathBuf>> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT version, target FROM agent_updates
         WHERE id = $1 AND endpoint_id = $2 AND status = $3",
    )
    .bind(id)
    .bind(endpoint_id)
    .bind(AgentUpdateStatus::Pending as i16)
    .fetch_optional(pool)
    .await?;
    Ok(row.and_then(|(version, target)| releases.binary(&version, &target)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(dir: &Path, version: &str, target: &str) {
        let d = dir.join(version).join(target);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(binary_name(target)), version).unwrap();
    }

    #[test]
    fn lists_versions_newest_first_with_their_targets() {
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), "0.9.1", "x86_64-unknown-linux-gnu");
        put(dir.path(), "0.10.0", "x86_64-unknown-linux-gnu");
        put(dir.path(), "0.10.0", "x86_64-pc-windows-msvc");
        put(dir.path(), "0.10.0-rc.1", "x86_64-unknown-linux-gnu");
        // A target folder without the right binary name, and an empty version, don't count.
        std::fs::create_dir_all(dir.path().join("0.10.0/aarch64-apple-darwin")).unwrap();
        std::fs::create_dir_all(dir.path().join("1.0.0")).unwrap();
        let wrong = dir.path().join("0.9.1/x86_64-pc-windows-msvc");
        std::fs::create_dir_all(&wrong).unwrap();
        std::fs::write(wrong.join("valencermm-agent"), "x").unwrap();

        let got: Vec<(String, Vec<String>)> = Releases::new(dir.path())
            .list()
            .into_iter()
            .map(|r| (r.version, r.targets))
            .collect();
        assert_eq!(
            got,
            [
                (
                    "0.10.0".into(),
                    vec![
                        "x86_64-pc-windows-msvc".into(),
                        "x86_64-unknown-linux-gnu".into()
                    ]
                ),
                (
                    "0.10.0-rc.1".into(),
                    vec!["x86_64-unknown-linux-gnu".into()]
                ),
                ("0.9.1".into(), vec!["x86_64-unknown-linux-gnu".into()]),
            ]
        );
    }

    #[test]
    fn a_missing_folder_has_no_releases() {
        assert!(Releases::new("/nonexistent/valencermm").list().is_empty());
    }

    #[test]
    fn names_never_leave_the_folder() {
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), "1.0.0", "x86_64-unknown-linux-gnu");
        let r = Releases::new(dir.path().join("1.0.0"));
        assert!(r.binary("..", "x86_64-unknown-linux-gnu").is_none());
        assert!(r.binary("../1.0.0", "x86_64-unknown-linux-gnu").is_none());
        assert!(r.binary("", "x").is_none());
        let r = Releases::new(dir.path());
        assert!(r.binary("1.0.0", "x86_64-unknown-linux-gnu").is_some());
        assert!(r
            .binary("1.0.0", "../1.0.0/x86_64-unknown-linux-gnu")
            .is_none());
    }

    #[test]
    fn digest_is_size_and_sha256() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        std::fs::write(&p, "abc").unwrap();
        assert_eq!(
            digest(&p).unwrap(),
            (
                3,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into()
            )
        );
    }

    const LINUX: &str = "x86_64-unknown-linux-gnu";

    async fn endpoint(pool: &PgPool, version: &str, target: &str) -> Uuid {
        let (env, ep) = (Uuid::now_v7(), Uuid::now_v7());
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, $2)")
            .bind(env)
            .bind(env.to_string())
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO endpoints (id, environment_id, hostname) VALUES ($1, $2, 'a')")
            .bind(ep)
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        hello(pool, ep, version, target).await.unwrap();
        ep
    }

    fn online(
        sessions: &Sessions,
        ep: Uuid,
        protocol: u32,
    ) -> tokio::sync::mpsc::Receiver<Result<ServerMessage, tonic::Status>> {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        std::mem::forget(sessions.register(ep, tx, protocol));
        rx
    }

    async fn status(pool: &PgPool, id: Uuid) -> (i16, String) {
        sqlx::query_as("SELECT status, error FROM agent_updates WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    fn skipped(r: Result<Uuid, RequestError>) -> String {
        match r {
            Err(RequestError::Skipped(why)) => why,
            other => panic!("expected a skip, got {other:?}"),
        }
    }

    #[sqlx::test]
    async fn sends_the_binary_digest_and_succeeds_on_hello_with_the_new_version(pool: PgPool) {
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), "0.4.0", LINUX);
        let releases = Releases::new(dir.path());
        let sessions = Sessions::default();
        let ep = endpoint(&pool, "0.3.0", LINUX).await;
        let mut rx = online(&sessions, ep, SELF_UPDATE_PROTOCOL_VERSION);

        let id = request(&pool, &sessions, &releases, "alice", ep, "0.4.0")
            .await
            .unwrap();
        let Some(server_message::Message::AgentUpdate(sent)) =
            rx.recv().await.unwrap().unwrap().message
        else {
            panic!("expected an AgentUpdateRequest");
        };
        let (size, sha256) = digest(&releases.binary("0.4.0", LINUX).unwrap()).unwrap();
        assert_eq!(
            sent,
            AgentUpdateRequest {
                id: id.to_string(),
                version: "0.4.0".into(),
                size,
                sha256
            }
        );
        assert_eq!(status(&pool, id).await.0, AgentUpdateStatus::Pending as i16);
        assert!(download_path(&pool, &releases, ep, id)
            .await
            .unwrap()
            .is_some());
        // Another Endpoint can't download it.
        assert!(download_path(&pool, &releases, Uuid::now_v7(), id)
            .await
            .unwrap()
            .is_none());
        // One pending at a time.
        assert_eq!(
            skipped(request(&pool, &sessions, &releases, "alice", ep, "0.4.0").await),
            "an Agent update is already pending"
        );

        // A hello on the old version leaves it pending; on the new one it succeeded.
        hello(&pool, ep, "0.3.0", LINUX).await.unwrap();
        assert_eq!(status(&pool, id).await.0, AgentUpdateStatus::Pending as i16);
        hello(&pool, ep, "0.4.0", LINUX).await.unwrap();
        assert_eq!(
            status(&pool, id).await.0,
            AgentUpdateStatus::Succeeded as i16
        );
        assert!(download_path(&pool, &releases, ep, id)
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            skipped(request(&pool, &sessions, &releases, "alice", ep, "0.4.0").await),
            "the Agent is already on 0.4.0"
        );
    }

    #[sqlx::test]
    async fn skips_say_why(pool: PgPool) {
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), "0.4.0", LINUX);
        let releases = Releases::new(dir.path());
        let sessions = Sessions::default();

        assert!(matches!(
            request(&pool, &sessions, &releases, "a", Uuid::now_v7(), "9.9.9").await,
            Err(RequestError::NoSuchRelease(_))
        ));
        assert!(matches!(
            request(&pool, &sessions, &releases, "a", Uuid::now_v7(), "0.4.0").await,
            Err(RequestError::NotFound)
        ));
        let ep = endpoint(&pool, "0.3.0", LINUX).await;
        assert_eq!(
            skipped(request(&pool, &sessions, &releases, "a", ep, "0.4.0").await),
            "the Endpoint is Offline"
        );
        let _rx = online(&sessions, ep, 2);
        assert_eq!(
            skipped(request(&pool, &sessions, &releases, "a", ep, "0.4.0").await),
            "this Agent is too old to update itself; update it by hand once"
        );
        let mac = endpoint(&pool, "0.3.0", "aarch64-apple-darwin").await;
        let _rx = online(&sessions, mac, SELF_UPDATE_PROTOCOL_VERSION);
        assert_eq!(
            skipped(request(&pool, &sessions, &releases, "a", mac, "0.4.0").await),
            "release 0.4.0 has no binary for aarch64-apple-darwin"
        );
        sqlx::query("UPDATE endpoints SET revoked_at = now() WHERE id = $1")
            .bind(mac)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            skipped(request(&pool, &sessions, &releases, "a", mac, "0.4.0").await),
            "the Endpoint is Revoked"
        );
    }

    #[sqlx::test]
    async fn fails_on_the_agents_error_or_after_30_minutes(pool: PgPool) {
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), "0.4.0", LINUX);
        let releases = Releases::new(dir.path());
        let sessions = Sessions::default();
        let ep = endpoint(&pool, "0.3.0", LINUX).await;
        let _rx = online(&sessions, ep, SELF_UPDATE_PROTOCOL_VERSION);

        let id = request(&pool, &sessions, &releases, "a", ep, "0.4.0")
            .await
            .unwrap();
        // Another Endpoint can't fail it.
        fail(&pool, Uuid::now_v7(), id, "x").await.unwrap();
        assert_eq!(status(&pool, id).await.0, AgentUpdateStatus::Pending as i16);
        fail(&pool, ep, id, "checksum mismatch").await.unwrap();
        assert_eq!(
            status(&pool, id).await,
            (AgentUpdateStatus::Failed as i16, "checksum mismatch".into())
        );

        let id = request(&pool, &sessions, &releases, "a", ep, "0.4.0")
            .await
            .unwrap();
        let now = Utc::now();
        assert_eq!(
            time_out(&pool, now + chrono::Duration::minutes(29))
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            time_out(&pool, now + chrono::Duration::minutes(31))
                .await
                .unwrap(),
            1
        );
        let (s, error) = status(&pool, id).await;
        assert_eq!(s, AgentUpdateStatus::Failed as i16);
        assert!(error.contains("30 minutes"), "{error}");
    }

    #[sqlx::test]
    async fn audit_entry_only_for_an_update_that_was_created(pool: PgPool) {
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), "0.4.0", LINUX);
        let releases = Releases::new(dir.path());
        let sessions = Sessions::default();
        let ep = endpoint(&pool, "0.3.0", LINUX).await;
        let count = || async {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_log")
                .fetch_one(&pool)
                .await
                .unwrap()
        };

        // Offline: skipped.
        skipped(request(&pool, &sessions, &releases, "alice", ep, "0.4.0").await);
        assert_eq!(count().await, 0);

        let _rx = online(&sessions, ep, SELF_UPDATE_PROTOCOL_VERSION);
        let id = request(&pool, &sessions, &releases, "alice", ep, "0.4.0")
            .await
            .unwrap();
        let (actor, action, detail): (String, String, serde_json::Value) =
            sqlx::query_as("SELECT actor, action, detail FROM audit_log")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!((actor.as_str(), action.as_str()), ("alice", "update_agent"));
        assert_eq!(detail["agent_update_id"], id.to_string());
        assert_eq!(detail["version"], "0.4.0");

        // Already pending: skipped, no second entry.
        skipped(request(&pool, &sessions, &releases, "alice", ep, "0.4.0").await);
        assert_eq!(count().await, 1);
    }
}
