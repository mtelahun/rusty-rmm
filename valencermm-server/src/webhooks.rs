//! Webhook Notifications: payloads, the SSRF guard, the HTTPS post, and the sender that drains
//! the `webhook_outbox` table. A webhook URL is a credential: it and the secret never reach a log
//! line, an audit entry or an error message. Only the id, the host and a `Failure` kind do.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use http_body_util::Full;
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde_json::json;
use sha2::Sha256;
use sqlx::PgPool;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::{Host, Position, Url};
use uuid::Uuid;

use crate::email::{self, Change};

const POLL: Duration = Duration::from_secs(15);
const BATCH: i64 = 20;
/// How long a claimed row stays hidden; longer than `BATCH` posts at the 5 s lookup timeout plus
/// the 30 s post timeout (20 × 35 s = 700 s, under 900 s).
const LEASE: Duration = Duration::from_secs(15 * 60);
/// The whole post, connect to response.
const TIMEOUT: Duration = Duration::from_secs(30);
/// The guard's name lookup, separate from the post so it also bounds add and test.
const DNS_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    Slack,
    Teams,
    Json,
}

impl Format {
    pub fn parse(s: &str) -> Option<Format> {
        match s {
            "slack" => Some(Format::Slack),
            "teams" => Some(Format::Teams),
            "json" => Some(Format::Json),
            _ => None,
        }
    }
}

/// Why a post failed. Its text is all that is ever logged or returned.
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    /// Not an https URL with a host.
    Url,
    /// The host resolves to nothing, or to a private address.
    AddressRefused,
    ConnectionFailed,
    Tls,
    Request,
    Timeout,
    Status(u16),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::Url => f.write_str("not an https URL"),
            Failure::AddressRefused => f.write_str("address refused"),
            Failure::ConnectionFailed => f.write_str("connection failed"),
            Failure::Tls => f.write_str("TLS error"),
            Failure::Request => f.write_str("request failed"),
            Failure::Timeout => f.write_str("timeout"),
            Failure::Status(s) => write!(f, "HTTP {s}"),
        }
    }
}

/// The TLS settings for posts: the public web roots, ring provider.
pub fn client_config() -> Arc<ClientConfig> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("ring supports the default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// The host of a webhook URL for messages; never the path or query.
pub fn host_of(url: &str) -> String {
    Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "?".to_string())
}

/// A URL the guard accepted, with the address to connect to.
pub struct Target {
    pub host: String,
    addr: SocketAddr,
    server_name: ServerName<'static>,
    host_header: String,
    path: String,
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let cgnat = v4.octets()[0] == 100 && v4.octets()[1] & 0xc0 == 64;
            v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || cgnat
        }
        IpAddr::V6(v6) => {
            // `::` and `::1` first: they would otherwise read as IPv4-compatible 0.0.0.0/0.0.0.1.
            if v6.is_unspecified() || v6.is_loopback() {
                return true;
            }
            let s = v6.segments();
            let v4 = |hi: u16, lo: u16| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
            // IPv4-mapped, IPv4-compatible, NAT64 /96 and 6to4 are judged by the IPv4 they embed.
            let embedded = match s {
                [0, 0, 0, 0, 0, 0xffff | 0, hi, lo] | [0x64, 0xff9b, 0, 0, 0, 0, hi, lo] => {
                    Some(v4(hi, lo))
                }
                [0x2002, hi, lo, ..] => Some(v4(hi, lo)),
                _ => None,
            };
            match embedded {
                Some(v4) => is_private(IpAddr::V4(v4)),
                None => {
                    s[..3] == [0x64, 0xff9b, 1]
                        || v6.is_unique_local()
                        || v6.is_unicast_link_local()
                        || v6.is_multicast()
                }
            }
        }
    }
}

/// A pending name lookup: host and port to addresses.
type Lookup = Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>>;
/// Name resolution for the guard; tests pass one that never answers.
type Resolve = fn(String, u16) -> Lookup;

fn lookup(host: String, port: u16) -> Lookup {
    Box::pin(async move { Ok(tokio::net::lookup_host((host, port)).await?.collect()) })
}

/// The SSRF guard: https only, and the host must resolve to public addresses (unless
/// `allow_private`). Returns the address that was checked, so the post never resolves again.
pub async fn guard(url: &str, allow_private: bool) -> Result<Target, Failure> {
    guard_with(url, allow_private, lookup).await
}

async fn guard_with(url: &str, allow_private: bool, resolve: Resolve) -> Result<Target, Failure> {
    let url = Url::parse(url).map_err(|_| Failure::Url)?;
    if url.scheme() != "https" {
        return Err(Failure::Url);
    }
    let port = url.port_or_known_default().ok_or(Failure::Url)?;
    let host = url.host().ok_or(Failure::Url)?;
    let addrs: Vec<SocketAddr> = match &host {
        Host::Ipv4(ip) => vec![SocketAddr::new((*ip).into(), port)],
        Host::Ipv6(ip) => vec![SocketAddr::new((*ip).into(), port)],
        Host::Domain(d) => tokio::time::timeout(DNS_TIMEOUT, resolve(d.to_string(), port))
            .await
            .map_err(|_| Failure::Timeout)?
            .map_err(|_| Failure::AddressRefused)?,
    };
    if addrs.is_empty() || (!allow_private && addrs.iter().any(|a| is_private(a.ip()))) {
        return Err(Failure::AddressRefused);
    }
    let host_str = url.host_str().ok_or(Failure::Url)?;
    let server_name = match &host {
        Host::Domain(d) => ServerName::try_from(d.to_string()).map_err(|_| Failure::Url)?,
        Host::Ipv4(ip) => ServerName::IpAddress(IpAddr::V4(*ip).into()),
        Host::Ipv6(ip) => ServerName::IpAddress(IpAddr::V6(*ip).into()),
    };
    Ok(Target {
        host: host_str.to_string(),
        addr: addrs[0],
        server_name,
        host_header: match url.port() {
            Some(p) => format!("{host_str}:{p}"),
            None => host_str.to_string(),
        },
        path: url[Position::BeforePath..Position::AfterQuery].to_string(),
    })
}

fn signature(secret: &str, body: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC takes any key");
    mac.update(body.as_bytes());
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// POSTs `body` to the target; only a 2xx counts. A `json` post is signed with `secret`.
pub async fn post(
    config: &Arc<ClientConfig>,
    target: &Target,
    format: Format,
    secret: &str,
    body: &str,
) -> Result<(), Failure> {
    let attempt = async {
        let tcp = TcpStream::connect(target.addr)
            .await
            .map_err(|_| Failure::ConnectionFailed)?;
        let tls = TlsConnector::from(config.clone())
            .connect(target.server_name.clone(), tcp)
            .await
            .map_err(|_| Failure::Tls)?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|_| Failure::Request)?;
        tokio::spawn(conn);
        let mut request = hyper::Request::post(&target.path)
            .header(hyper::header::HOST, &target.host_header)
            .header(hyper::header::CONTENT_TYPE, "application/json");
        if format == Format::Json {
            request = request.header("X-ValenceRMM-Signature", signature(secret, body));
        }
        let request = request
            .body(Full::new(Bytes::from(body.to_string())))
            .map_err(|_| Failure::Request)?;
        let status = sender
            .send_request(request)
            .await
            .map_err(|_| Failure::Request)?
            .status();
        if status.is_success() {
            Ok(())
        } else {
            Err(Failure::Status(status.as_u16()))
        }
    };
    tokio::time::timeout(TIMEOUT, attempt)
        .await
        .map_err(|_| Failure::Timeout)?
}

/// The guard, then the post.
pub async fn deliver(
    config: &Arc<ClientConfig>,
    allow_private: bool,
    url: &str,
    format: Format,
    secret: &str,
    body: &str,
) -> Result<(), Failure> {
    deliver_with(config, allow_private, url, format, secret, body, lookup).await
}

async fn deliver_with(
    config: &Arc<ClientConfig>,
    allow_private: bool,
    url: &str,
    format: Format,
    secret: &str,
    body: &str,
    resolve: Resolve,
) -> Result<(), Failure> {
    let target = guard_with(url, allow_private, resolve).await?;
    post(config, &target, format, secret, body).await
}

/// The JSON to post for a digest of `changes` in `environment`.
pub fn payload(format: Format, environment: &str, public_url: &str, changes: &[Change]) -> String {
    let (subject, body) = email::digest(environment, public_url, changes);
    match format {
        // Slack reads `<...>` as links and mentions; `&` first so the entities stay single.
        Format::Slack => json!({ "text": format!("{subject}\n\n{body}")
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;") }),
        Format::Teams => json!({ "text": format!("{subject}\n\n{body}") }),
        Format::Json => json!({
            "environment": environment,
            "subject": subject,
            "text": body,
            "changes": changes.iter().map(|c| json!({
                "endpoint_id": c.endpoint_id.to_string(),
                "hostname": c.hostname,
                "kind": email::KINDS.iter().find(|(k, _)| *k == c.kind).map_or("", |(_, t)| *t),
                "last_seen_at": c.last_seen_at.to_rfc3339(),
                "offline_seconds": c.offline_seconds,
                "detail": c.detail,
            })).collect::<Vec<_>>(),
        }),
    }
    .to_string()
}

/// Queues one post per webhook of each Environment that had changes (Environment to its name and
/// changes). Not fatal: the Alerts are already committed.
pub async fn queue(
    pool: &PgPool,
    changes: BTreeMap<Uuid, (String, Vec<Change>)>,
    public_url: &str,
) {
    for (environment_id, (name, changes)) in changes {
        let result: sqlx::Result<()> = async {
            let hooks: Vec<(Uuid, String)> = sqlx::query_as(
                "SELECT id, format FROM environment_webhooks WHERE environment_id = $1",
            )
            .bind(environment_id)
            .fetch_all(pool)
            .await?;
            for (id, format) in hooks {
                let Some(format) = Format::parse(&format) else {
                    continue;
                };
                sqlx::query(
                    "INSERT INTO webhook_outbox (id, webhook_id, body) VALUES ($1, $2, $3)",
                )
                .bind(Uuid::now_v7())
                .bind(id)
                .bind(payload(format, &name, public_url, &changes))
                .execute(pool)
                .await?;
            }
            Ok(())
        }
        .await;
        if let Err(e) = result {
            // shortcut: stderr until the Server adopts structured logging.
            eprintln!("webhook enqueue failed: {e}");
        }
    }
}

/// The wait after the `attempts`-th failure: 1, 5, then 25 minutes.
fn retry_delay(attempts: i32) -> Duration {
    Duration::from_secs(60 * 5u64.pow(attempts.clamp(1, 3) as u32 - 1))
}

type Due = (Uuid, Uuid, String, String, String, String, i32);

pub async fn send_due(
    pool: &PgPool,
    config: &Arc<ClientConfig>,
    allow_private: bool,
) -> sqlx::Result<()> {
    send_due_with(pool, config, allow_private, lookup).await
}

async fn send_due_with(
    pool: &PgPool,
    config: &Arc<ClientConfig>,
    allow_private: bool,
    resolve: Resolve,
) -> sqlx::Result<()> {
    let mut tx = pool.begin().await?;
    let due: Vec<Due> = sqlx::query_as(
        "SELECT b.id, w.id, w.url, w.format, w.secret, b.body, b.attempts
         FROM webhook_outbox b JOIN environment_webhooks w ON w.id = b.webhook_id
         WHERE b.next_attempt_at <= now()
         ORDER BY b.next_attempt_at LIMIT $1
         FOR UPDATE OF b SKIP LOCKED",
    )
    .bind(BATCH)
    .fetch_all(&mut *tx)
    .await?;
    let ids: Vec<Uuid> = due.iter().map(|row| row.0).collect();
    sqlx::query(
        "UPDATE webhook_outbox SET next_attempt_at = now() + make_interval(secs => $2)
         WHERE id = ANY($1)",
    )
    .bind(ids)
    .bind(LEASE.as_secs_f64())
    .execute(&mut *tx)
    .await?;
    // Posts run with no transaction open, and each outcome is recorded right away, so a
    // later failure can't undo the record of a post that was accepted.
    tx.commit().await?;
    for (id, webhook_id, url, format, secret, body, attempts) in due {
        let sent = match Format::parse(&format) {
            Some(format) => {
                deliver_with(config, allow_private, &url, format, &secret, &body, resolve).await
            }
            None => Err(Failure::Request),
        };
        let Err(failure) = sent else {
            sqlx::query("DELETE FROM webhook_outbox WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await?;
            continue;
        };
        let dropped = sqlx::query(
            "DELETE FROM webhook_outbox WHERE id = $1 AND now() >= created_at + interval '24 hours'",
        )
        .bind(id)
        .execute(pool)
        .await?
        .rows_affected();
        if dropped > 0 {
            eprintln!(
                "webhook {webhook_id} ({}) dropped after 24 hours: {failure}",
                host_of(&url)
            );
            continue;
        }
        sqlx::query(
            "UPDATE webhook_outbox SET attempts = attempts + 1,
                 next_attempt_at = now() + make_interval(secs => $2)
             WHERE id = $1",
        )
        .bind(id)
        .bind(retry_delay(attempts + 1).as_secs_f64())
        .execute(pool)
        .await?;
    }
    Ok(())
}

/// Runs forever: posts the queued webhooks, retrying failures with backoff.
pub async fn run(pool: PgPool, config: Arc<ClientConfig>, allow_private: bool) {
    let mut tick = tokio::time::interval(POLL);
    loop {
        tick.tick().await;
        if let Err(e) = send_due(&pool, &config, allow_private).await {
            // shortcut: stderr until the Server adopts structured logging.
            eprintln!("webhook job failed: {e}");
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU16, Ordering};
    use std::sync::Mutex;

    use rustls::pki_types::PrivateKeyDer;
    use rustls::ServerConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;

    use super::*;

    pub(crate) struct Request {
        pub path: String,
        pub headers: HashMap<String, String>,
        pub body: String,
    }

    /// A TLS receiver on 127.0.0.1 that records each request and answers with `status`.
    pub(crate) struct Mock {
        pub port: u16,
        pub config: Arc<ClientConfig>,
        pub status: Arc<AtomicU16>,
        pub seen: Arc<Mutex<Vec<Request>>>,
    }

    impl Mock {
        pub(crate) async fn start(status: u16) -> Mock {
            let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
            let der = cert.cert.der().clone();
            let key = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let server = ServerConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![der.clone()], key)
                .unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(der).unwrap();
            let config = Arc::new(
                ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let status = Arc::new(AtomicU16::new(status));
            let seen = Arc::new(Mutex::new(Vec::new()));
            let acceptor = TlsAcceptor::from(Arc::new(server));
            let (st, sn) = (status.clone(), seen.clone());
            tokio::spawn(async move {
                loop {
                    let (tcp, _) = listener.accept().await.unwrap();
                    let (acceptor, st, sn) = (acceptor.clone(), st.clone(), sn.clone());
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 4096];
                        let (head_len, length) = loop {
                            let n = tls.read(&mut chunk).await.unwrap();
                            buf.extend_from_slice(&chunk[..n]);
                            let text = String::from_utf8_lossy(&buf).to_string();
                            if let Some(i) = text.find("\r\n\r\n") {
                                let length = text[..i]
                                    .lines()
                                    .find_map(|l| {
                                        l.to_lowercase()
                                            .strip_prefix("content-length: ")
                                            .map(str::to_string)
                                    })
                                    .map_or(0, |v| v.trim().parse().unwrap());
                                break (i + 4, length);
                            }
                        };
                        while buf.len() < head_len + length {
                            let n = tls.read(&mut chunk).await.unwrap();
                            buf.extend_from_slice(&chunk[..n]);
                        }
                        let text = String::from_utf8_lossy(&buf).to_string();
                        let mut lines = text[..head_len].lines();
                        let path = lines.next().unwrap().split(' ').nth(1).unwrap().to_string();
                        let headers = lines
                            .filter_map(|l| l.split_once(": "))
                            .map(|(k, v)| (k.to_lowercase(), v.to_string()))
                            .collect();
                        sn.lock().unwrap().push(Request {
                            path,
                            headers,
                            body: text[head_len..].to_string(),
                        });
                        let code = st.load(Ordering::SeqCst);
                        let reply = format!(
                            "HTTP/1.1 {code} X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                        );
                        let _ = tls.write_all(reply.as_bytes()).await;
                        let _ = tls.shutdown().await;
                    });
                }
            });
            Mock {
                port,
                config,
                status,
                seen,
            }
        }

        pub(crate) fn url(&self) -> String {
            format!("https://127.0.0.1:{}/hook/s3cret-path?k=v", self.port)
        }

        pub(crate) fn set_status(&self, code: u16) {
            self.status.store(code, Ordering::SeqCst);
        }

        pub(crate) fn requests(&self) -> usize {
            self.seen.lock().unwrap().len()
        }
    }

    pub(crate) async fn environment(pool: &PgPool) -> Uuid {
        let env = Uuid::now_v7();
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, 'lab')")
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        env
    }

    async fn hook(pool: &PgPool, env: Uuid, url: &str, format: &str) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO environment_webhooks (id, environment_id, url, format, secret)
             VALUES ($1, $2, $3, $4, 'topsecret')",
        )
        .bind(id)
        .bind(env)
        .bind(url)
        .bind(format)
        .execute(pool)
        .await
        .unwrap();
        id
    }

    async fn queued(pool: &PgPool, webhook: Uuid, body: &str) {
        sqlx::query("INSERT INTO webhook_outbox (id, webhook_id, body) VALUES ($1, $2, $3)")
            .bind(Uuid::now_v7())
            .bind(webhook)
            .bind(body)
            .execute(pool)
            .await
            .unwrap();
    }

    async fn rows(pool: &PgPool) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM webhook_outbox")
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn webhook_posts_each_format_with_headers(pool: PgPool) {
        let mock = Mock::start(200).await;
        let env = environment(&pool).await;
        for format in ["slack", "teams", "json"] {
            let id = hook(&pool, env, &mock.url(), format).await;
            queued(&pool, id, r#"{"text":"hi"}"#).await;
        }
        send_due(&pool, &mock.config, true).await.unwrap();
        assert_eq!(rows(&pool).await, 0);
        let seen = mock.seen.lock().unwrap();
        assert_eq!(seen.len(), 3);
        let mut signed = 0;
        for r in seen.iter() {
            assert_eq!(r.path, "/hook/s3cret-path?k=v");
            assert_eq!(r.body, r#"{"text":"hi"}"#);
            assert_eq!(r.headers["content-type"], "application/json");
            assert_eq!(r.headers["host"], format!("127.0.0.1:{}", mock.port));
            if let Some(sig) = r.headers.get("x-valencermm-signature") {
                signed += 1;
                assert_eq!(*sig, signature("topsecret", &r.body));
                assert!(sig.starts_with("sha256="));
            }
        }
        assert_eq!(signed, 1, "only the json post is signed");
    }

    #[sqlx::test]
    async fn webhook_failure_is_retried_later_and_success_is_never_resent(pool: PgPool) {
        let mock = Mock::start(500).await;
        let env = environment(&pool).await;
        let id = hook(&pool, env, &mock.url(), "slack").await;
        queued(&pool, id, "{}").await;
        send_due(&pool, &mock.config, true).await.unwrap();
        let (attempts, later): (i32, bool) = sqlx::query_as(
            "SELECT attempts, next_attempt_at > now() + interval '30 seconds' FROM webhook_outbox",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!((attempts, later), (1, true));
        assert_eq!(mock.requests(), 1);

        mock.set_status(200);
        sqlx::query("UPDATE webhook_outbox SET next_attempt_at = now()")
            .execute(&pool)
            .await
            .unwrap();
        send_due(&pool, &mock.config, true).await.unwrap();
        assert_eq!((rows(&pool).await, mock.requests()), (0, 2));
        send_due(&pool, &mock.config, true).await.unwrap();
        assert_eq!(mock.requests(), 2);
    }

    #[sqlx::test]
    async fn webhook_row_older_than_24_hours_is_dropped_after_a_failure(pool: PgPool) {
        let mock = Mock::start(500).await;
        let env = environment(&pool).await;
        let id = hook(&pool, env, &mock.url(), "json").await;
        queued(&pool, id, "{}").await;
        sqlx::query("UPDATE webhook_outbox SET created_at = now() - interval '25 hours'")
            .execute(&pool)
            .await
            .unwrap();
        send_due(&pool, &mock.config, true).await.unwrap();
        assert_eq!((rows(&pool).await, mock.requests()), (0, 1));
    }

    #[sqlx::test]
    async fn webhook_refused_address_is_a_failure_that_keeps_the_row(pool: PgPool) {
        let mock = Mock::start(200).await;
        let env = environment(&pool).await;
        let id = hook(&pool, env, &mock.url(), "slack").await;
        queued(&pool, id, "{}").await;
        // The guard is on: loopback is refused, so nothing is posted.
        send_due(&pool, &mock.config, false).await.unwrap();
        assert_eq!((rows(&pool).await, mock.requests()), (1, 0));
    }

    #[test]
    fn webhook_retry_delay_is_1_5_then_25_minutes() {
        let minutes: Vec<u64> = (1..=5).map(|n| retry_delay(n).as_secs() / 60).collect();
        assert_eq!(minutes, [1, 5, 25, 25, 25]);
    }

    #[tokio::test]
    async fn webhook_guard_refuses_private_addresses_unless_allowed() {
        for url in [
            "https://127.0.0.1/hook",
            "https://10.0.0.1/hook",
            "https://172.16.0.1/hook",
            "https://192.168.1.1/hook",
            "https://169.254.169.254/latest",
            "https://0.0.0.0/hook",
            "https://[::1]/hook",
            "https://[::]/hook",
            "https://[fc00::1]/hook",
            "https://[fe80::1]/hook",
            "https://[::ffff:10.0.0.1]/hook",
            "https://localhost/hook",
            "https://100.64.0.1/hook",
            "https://100.127.255.254/hook",
            "https://224.0.0.1/hook",
            "https://239.255.255.250/hook",
            "https://[ff02::1]/hook",
            "https://[64:ff9b::a9fe:a9fe]/hook",
            "https://[64:ff9b::a00:1]/hook",
            "https://[64:ff9b:1::1]/hook",
            "https://[2002:a9fe:a9fe::1]/hook",
            "https://[2002:a00:1::1]/hook",
            "https://[::ffff:127.0.0.1]/hook",
            "https://[::a00:1]/hook",
        ] {
            assert_eq!(
                guard(url, false).await.err(),
                Some(Failure::AddressRefused),
                "{url}"
            );
            assert!(guard(url, true).await.is_ok(), "{url} with the flag");
        }
        for url in [
            "https://8.8.8.8/hook",
            "https://[64:ff9b::808:808]/hook",
            "https://[2002:808:808::1]/hook",
        ] {
            assert!(guard(url, false).await.is_ok(), "{url}");
        }
    }

    fn hung(_: String, _: u16) -> Lookup {
        Box::pin(std::future::pending())
    }

    #[tokio::test]
    async fn webhook_guard_times_out_a_hung_lookup() {
        let limit = DNS_TIMEOUT + Duration::from_secs(5);
        let guarded =
            tokio::time::timeout(limit, guard_with("https://hung.example/hook", false, hung))
                .await
                .expect("the guard has its own lookup limit");
        assert_eq!(guarded.err(), Some(Failure::Timeout));
    }

    #[sqlx::test]
    async fn webhook_hung_lookup_is_a_failure_that_keeps_the_row(pool: PgPool) {
        let env = environment(&pool).await;
        let id = hook(&pool, env, "https://hung.example/hook", "slack").await;
        queued(&pool, id, "{}").await;
        let limit = DNS_TIMEOUT + Duration::from_secs(10);
        tokio::time::timeout(limit, send_due_with(&pool, &client_config(), false, hung))
            .await
            .expect("send_due returns inside the lookup limit")
            .unwrap();
        let attempts: Vec<i32> = sqlx::query_scalar("SELECT attempts FROM webhook_outbox")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(attempts, [1]);
    }

    #[tokio::test]
    async fn webhook_guard_refuses_http_with_or_without_the_flag() {
        for allow in [false, true] {
            for url in [
                "http://127.0.0.1/hook",
                "http://example.com/",
                "ftp://x/",
                "nope",
            ] {
                assert_eq!(guard(url, allow).await.err(), Some(Failure::Url), "{url}");
            }
        }
    }

    #[tokio::test]
    async fn webhook_failure_text_has_no_url_path() {
        let mock = Mock::start(500).await;
        let url = mock.url();
        let failure = deliver(&mock.config, true, &url, Format::Slack, "s", "{}")
            .await
            .unwrap_err();
        assert_eq!(failure.to_string(), "HTTP 500");
        // Nothing listens on port 1.
        let failure = deliver(
            &mock.config,
            true,
            "https://127.0.0.1:1/hook/s3cret-path",
            Format::Slack,
            "s",
            "{}",
        )
        .await
        .unwrap_err();
        assert_eq!(failure.to_string(), "connection failed");
        assert!(!format!("{failure:?}").contains("s3cret-path"));
    }

    #[test]
    fn webhook_payloads_follow_the_format() {
        let change = Change {
            endpoint_id: Uuid::nil(),
            hostname: "web1".into(),
            kind: valencermm_proto::operator::v1::NotificationKind::WentOffline,
            last_seen_at: "2026-01-02T03:04:05Z".parse().unwrap(),
            offline_seconds: None,
            detail: None,
        };
        let url = "https://rmm.example.com";
        let (subject, body) = email::digest("lab", url, std::slice::from_ref(&change));
        for f in [Format::Slack, Format::Teams] {
            let v: serde_json::Value =
                serde_json::from_str(&payload(f, "lab", url, std::slice::from_ref(&change)))
                    .unwrap();
            assert_eq!(v, json!({ "text": format!("{subject}\n\n{body}") }));
        }
        let v: serde_json::Value =
            serde_json::from_str(&payload(Format::Json, "lab", url, &[change])).unwrap();
        assert_eq!(
            v,
            json!({
                "environment": "lab",
                "subject": subject,
                "text": body,
                "changes": [{
                    "endpoint_id": Uuid::nil().to_string(),
                    "hostname": "web1",
                    "kind": "went offline",
                    "last_seen_at": "2026-01-02T03:04:05+00:00",
                    "offline_seconds": null,
                    "detail": null,
                }],
            })
        );
    }

    #[test]
    fn webhook_slack_text_escapes_angle_brackets_and_ampersands() {
        let change = Change {
            endpoint_id: Uuid::nil(),
            hostname: "<!channel> & co".into(),
            kind: valencermm_proto::operator::v1::NotificationKind::WentOffline,
            last_seen_at: "2026-01-02T03:04:05Z".parse().unwrap(),
            offline_seconds: None,
            detail: None,
        };
        let url = "https://rmm.example.com";
        let changes = std::slice::from_ref(&change);
        let text = |f| serde_json::from_str::<serde_json::Value>(&payload(f, "lab", url, changes));
        let slack = text(Format::Slack).unwrap()["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(slack.contains("&lt;!channel&gt; &amp; co"), "{slack}");
        assert!(!slack.contains("<!channel>"));
        let (subject, body) = email::digest("lab", url, changes);
        assert_eq!(
            text(Format::Teams).unwrap()["text"],
            format!("{subject}\n\n{body}")
        );
        assert_eq!(
            text(Format::Json).unwrap()["changes"][0]["hostname"],
            "<!channel> & co"
        );
    }
}
