//! Tables for people, the same rows as JSON for scripts (`--json`).
use serde_json::{Map, Value};
use valencermm_proto::operator::v1::{
    Alert, Environment, InstalledSoftwareMatch, ListInstalledSoftwareResponse,
    ListPendingUpdatesResponse, Notification, VersionCount,
};

pub struct Table {
    pub headers: Vec<&'static str>,
    pub rows: Vec<Vec<String>>,
}

/// Drops control characters so stored text cannot drive the terminal.
pub fn safe(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

impl Table {
    pub fn new(headers: &[&'static str]) -> Self {
        Self {
            headers: headers.to_vec(),
            rows: Vec::new(),
        }
    }

    pub fn row(&mut self, cells: Vec<String>) {
        self.rows.push(cells);
    }

    pub fn render(&self, json: bool) -> String {
        if json {
            let rows: Vec<Value> = self.rows.iter().map(|r| object(&self.headers, r)).collect();
            return serde_json::to_string_pretty(&rows).expect("strings serialize");
        }
        let widths: Vec<usize> = (0..self.headers.len())
            .map(|i| {
                self.rows
                    .iter()
                    .map(|r| r[i].chars().count())
                    .chain([self.headers[i].len()])
                    .max()
                    .unwrap_or(0)
            })
            .collect();
        let line = |cells: Vec<&str>| {
            let padded: Vec<String> = cells
                .iter()
                .zip(&widths)
                .map(|(c, w)| format!("{c:<w$}"))
                .collect();
            padded.join("  ").trim_end().to_owned()
        };
        let mut out = vec![line(self.headers.clone())];
        out.extend(
            self.rows
                .iter()
                .map(|r| line(r.iter().map(String::as_str).collect())),
        );
        out.join("\n")
    }
}

/// One record as `field: value` lines, or a JSON object.
pub fn details(fields: &[(&'static str, String)], json: bool) -> String {
    if json {
        let (keys, values): (Vec<&str>, Vec<String>) = fields.iter().cloned().unzip();
        return serde_json::to_string_pretty(&object(&keys, &values)).expect("strings serialize");
    }
    let width = fields.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    fields
        .iter()
        .map(|(k, v)| format!("{k:<width$}  {v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// An Environment's watched services as details.
pub fn watched_services_details(e: &Environment, json: bool) -> String {
    details(
        &[
            ("name", e.name.clone()),
            ("watched services", e.watched_services.join(", ")),
        ],
        json,
    )
}

fn object(keys: &[&str], values: &[String]) -> Value {
    let map: Map<String, Value> = keys
        .iter()
        .zip(values)
        .map(|(k, v)| (k.replace(' ', "_"), Value::String(v.clone())))
        .collect();
    Value::Object(map)
}

pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

pub fn time(ts: Option<&prost_types::Timestamp>) -> String {
    ts.and_then(|t| chrono::DateTime::from_timestamp(t.seconds, t.nanos.max(0) as u32))
        .map(|t| t.format("%Y-%m-%d %H:%M:%SZ").to_string())
        .unwrap_or_else(|| "-".into())
}

/// The pending Updates as a refresh line and a table; JSON is the table rows alone.
pub fn render_updates(r: &ListPendingUpdatesResponse, json: bool) -> String {
    let dash = |s: Option<&String>| s.cloned().unwrap_or_else(|| "-".into());
    let mut t = Table::new(&[
        "title",
        "versions",
        "severity",
        "advisory",
        "first seen",
        "held",
    ]);
    for u in &r.updates {
        let security = if u.security == Some(true) {
            " (security)"
        } else {
            ""
        };
        t.row(vec![
            format!("{}{security}", u.title),
            format!(
                "{} -> {}",
                dash(u.installed_version.as_ref()),
                u.new_version
            ),
            dash(u.severity.as_ref()),
            dash(u.advisory_id.as_ref()),
            time(u.first_seen_at.as_ref()),
            u.hold.as_ref().map_or("-".into(), |h| {
                format!("held by {}: {}", safe(&h.r#match), safe(&h.note))
            }),
        ]);
    }
    if json {
        return t.render(true);
    }
    let refreshed = if r.known {
        format!("Update lists refreshed {}", time(r.refreshed_at.as_ref()))
    } else {
        "Update lists unknown".into()
    };
    if r.updates.is_empty() {
        return format!("{refreshed}\nNo pending Updates");
    }
    format!("{refreshed}\n{}", t.render(false))
}

/// An enum's proto name as lowercase words, e.g. `ALERT_KIND_HIGH_CPU` -> "high cpu".
fn enum_text(name: &str, prefix: &str) -> String {
    name.trim_start_matches(prefix)
        .to_lowercase()
        .replace('_', " ")
}

/// `resolved`, else `snoozed` while the snooze lies in the future, else `open`.
pub fn alert_state(a: &Alert, now: i64) -> &'static str {
    if a.resolved_at.is_some() {
        "resolved"
    } else if a.snoozed_until.as_ref().is_some_and(|t| t.seconds > now) {
        "snoozed"
    } else {
        "open"
    }
}

pub fn render_alerts(alerts: &[Alert], now: i64, json: bool) -> String {
    let mut t = Table::new(&[
        "id",
        "severity",
        "kind",
        "hostname",
        "environment",
        "message",
        "opened",
        "state",
    ]);
    for a in alerts {
        t.row(vec![
            a.id.clone(),
            enum_text(a.severity().as_str_name(), "ALERT_SEVERITY_"),
            enum_text(a.kind().as_str_name(), "ALERT_KIND_"),
            safe(&a.hostname),
            safe(&a.environment_name),
            safe(&a.message),
            time(a.opened_at.as_ref()),
            alert_state(a, now).into(),
        ]);
    }
    t.render(json)
}

/// One Alert as details, for the commands that change it.
pub fn alert_details(a: &Alert, now: i64, json: bool) -> String {
    let mut fields = vec![
        ("id", a.id.clone()),
        (
            "severity",
            enum_text(a.severity().as_str_name(), "ALERT_SEVERITY_"),
        ),
        ("kind", enum_text(a.kind().as_str_name(), "ALERT_KIND_")),
        ("hostname", safe(&a.hostname)),
        ("environment", safe(&a.environment_name)),
        ("message", safe(&a.message)),
        ("opened", time(a.opened_at.as_ref())),
        ("state", alert_state(a, now).into()),
    ];
    if a.snoozed_until.is_some() {
        fields.push(("snoozed until", time(a.snoozed_until.as_ref())));
    }
    if let Some(action) = &a.last_action {
        fields.push(("last action", safe(action)));
    }
    details(&fields, json)
}

/// Unread first (stable, so the Server's order holds within each group); `unread_only` drops the
/// read ones.
pub fn render_notifications(
    notifications: &[Notification],
    unread_only: bool,
    json: bool,
) -> String {
    let mut shown: Vec<&Notification> = notifications
        .iter()
        .filter(|n| !unread_only || n.read_at.is_none())
        .collect();
    shown.sort_by_key(|n| n.read_at.is_some());
    let mut t = Table::new(&[
        "id",
        "kind",
        "hostname",
        "environment",
        "time",
        "read",
        "detail",
    ]);
    for n in shown {
        t.row(vec![
            n.id.clone(),
            enum_text(n.kind().as_str_name(), "NOTIFICATION_KIND_"),
            safe(&n.hostname),
            safe(&n.environment_name),
            time(n.created_at.as_ref()),
            if n.read_at.is_some() {
                "read"
            } else {
                "unread"
            }
            .into(),
            safe(&n.detail),
        ]);
    }
    t.render(json)
}

/// Software search results, one row per package on an Endpoint.
pub fn render_software_matches(matches: &[InstalledSoftwareMatch], json: bool) -> String {
    let mut t = Table::new(&[
        "hostname",
        "endpoint id",
        "environment",
        "name",
        "version",
        "publisher",
    ]);
    for m in matches {
        t.row(vec![
            safe(&m.hostname),
            m.endpoint_id.clone(),
            safe(&m.environment),
            safe(&m.name),
            safe(&m.version),
            m.publisher.as_ref().map_or("-".into(), |p| safe(p)),
        ]);
    }
    t.render(json)
}

/// Software search results counted per package and version, in API order.
pub fn render_software_versions(versions: &[VersionCount], json: bool) -> String {
    let mut t = Table::new(&["package", "version", "endpoint count"]);
    for v in versions {
        t.row(vec![
            safe(&v.name),
            safe(&v.version),
            v.endpoint_count.to_string(),
        ]);
    }
    t.render(json)
}

/// The installed software whose name contains `name` (any case); a never-reported list says so.
pub fn render_software(
    r: &ListInstalledSoftwareResponse,
    name: Option<&str>,
    json: bool,
) -> String {
    let needle = name.map(str::to_lowercase);
    let dash = |s: Option<&String>| s.map_or("-".into(), |s| safe(s));
    let mut t = Table::new(&["name", "version", "publisher", "architecture"]);
    for i in r.items.iter().filter(|i| {
        needle
            .as_ref()
            .is_none_or(|n| i.name.to_lowercase().contains(n))
    }) {
        t.row(vec![
            safe(&i.name),
            safe(&i.version),
            dash(i.publisher.as_ref()),
            dash(i.architecture.as_ref()),
        ]);
    }
    let reported = r.reported_at.as_ref();
    if json {
        let items: Value = serde_json::from_str(&t.render(true)).expect("rendered JSON parses");
        let reported_at = reported.map(|_| time(reported));
        return serde_json::to_string_pretty(&serde_json::json!({
            "reported_at": reported_at,
            "items": items,
        }))
        .expect("strings serialize");
    }
    if reported.is_none() {
        return "The Agent has never reported a software list.".into();
    }
    format!(
        "Software list reported {}\n{}",
        time(reported),
        t.render(false)
    )
}
/// "YYYY-MM-DD" (the end of that day, UTC) or an RFC 3339 time.
pub fn parse_until(s: &str) -> anyhow::Result<chrono::DateTime<chrono::Utc>> {
    if let Ok(d) = chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        return Ok(d.and_hms_opt(23, 59, 59).expect("valid time").and_utc());
    }
    Ok(chrono::DateTime::parse_from_rfc3339(s)
        .map_err(|_| anyhow::anyhow!("invalid time {s:?}; use YYYY-MM-DD or RFC 3339"))?
        .to_utc())
}

/// "7d", "12h", "30m", "45s".
pub fn parse_duration(s: &str) -> anyhow::Result<chrono::Duration> {
    let (num, unit) = s.split_at(s.len().saturating_sub(1));
    let n: i64 = num
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid duration {s:?}; use e.g. 30m, 12h or 7d"))?;
    anyhow::ensure!(n > 0, "duration must be positive");
    Ok(match unit {
        "s" => chrono::Duration::seconds(n),
        "m" => chrono::Duration::minutes(n),
        "h" => chrono::Duration::hours(n),
        "d" => chrono::Duration::days(n),
        _ => anyhow::bail!("invalid duration {s:?}; use e.g. 30m, 12h or 7d"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use valencermm_proto::common::v1::SoftwareItem;
    use valencermm_proto::operator::v1::{AlertKind, AlertSeverity, NotificationKind};

    #[test]
    fn until_is_a_day_or_a_time() {
        assert_eq!(
            parse_until("2030-01-02").unwrap().to_rfc3339(),
            "2030-01-02T23:59:59+00:00"
        );
        assert_eq!(
            parse_until("2030-01-02T03:04:05+02:00")
                .unwrap()
                .to_rfc3339(),
            "2030-01-02T01:04:05+00:00"
        );
        assert!(parse_until("soon").is_err());
    }

    #[test]
    fn table_aligns_and_json_uses_the_headers() {
        let mut t = Table::new(&["name", "last seen"]);
        t.row(vec!["web-01".into(), "now".into()]);
        t.row(vec!["db".into(), "-".into()]);
        assert_eq!(t.render(false), "name    last seen\nweb-01  now\ndb      -");
        let json: Value = serde_json::from_str(&t.render(true)).unwrap();
        assert_eq!(json[0]["last_seen"], "now");
    }

    #[test]
    fn safe_drops_control_characters() {
        assert_eq!(safe("a\x1b[31mb"), "a[31mb");
        assert_eq!(safe("plain text"), "plain text");
    }

    #[test]
    fn held_by_text_has_no_escape() {
        let r = ListPendingUpdatesResponse {
            known: true,
            updates: vec![valencermm_proto::operator::v1::PendingUpdate {
                hold: Some(valencermm_proto::operator::v1::Hold {
                    r#match: "k\x1b*".into(),
                    note: "a\x1b[31mb".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(!render_updates(&r, false).contains('\x1b'));
        assert!(!render_updates(&r, true).contains("\\u001b"));
    }

    #[test]
    fn pending_updates_render_as_text_and_json() {
        use valencermm_proto::operator::v1::PendingUpdate;
        let at = |seconds| Some(prost_types::Timestamp { seconds, nanos: 0 });
        let mut r = ListPendingUpdatesResponse {
            refreshed_at: at(1_767_323_045),
            known: true,
            updates: vec![
                PendingUpdate {
                    title: "Kernel".into(),
                    installed_version: Some("1.0".into()),
                    new_version: "1.1".into(),
                    security: Some(true),
                    severity: Some("high".into()),
                    advisory_id: Some("KB1".into()),
                    first_seen_at: at(1_767_225_600),
                    hold: Some(valencermm_proto::operator::v1::Hold {
                        r#match: "kern*".into(),
                        note: "pinned".into(),
                        ..Default::default()
                    }),
                },
                PendingUpdate {
                    title: "Editor".into(),
                    new_version: "2".into(),
                    first_seen_at: at(1_767_225_600),
                    ..Default::default()
                },
            ],
        };
        assert_eq!(
            render_updates(&r, false),
            "Update lists refreshed 2026-01-02 03:04:05Z\n\
             title              versions    severity  advisory  first seen            held\n\
             Kernel (security)  1.0 -> 1.1  high      KB1       2026-01-01 00:00:00Z  held by kern*: pinned\n\
             Editor             - -> 2      -         -         2026-01-01 00:00:00Z  -"
        );
        let json: Value = serde_json::from_str(&render_updates(&r, true)).unwrap();
        assert_eq!(json[0]["title"], "Kernel (security)");
        assert_eq!(json[1]["versions"], "- -> 2");
        assert_eq!(json[1]["first_seen"], "2026-01-01 00:00:00Z");

        r.known = false;
        r.refreshed_at = None;
        assert!(render_updates(&r, false).starts_with("Update lists unknown\ntitle"));
        r.updates.clear();
        assert_eq!(
            render_updates(&r, false),
            "Update lists unknown\nNo pending Updates"
        );
        assert_eq!(render_updates(&r, true), "[]");
    }

    fn ts(seconds: i64) -> Option<prost_types::Timestamp> {
        Some(prost_types::Timestamp { seconds, nanos: 0 })
    }

    #[test]
    fn the_environment_output_shows_the_watch_list() {
        let e = Environment {
            name: "Home".into(),
            watched_services: vec!["nginx".into(), "sshd.service".into()],
            ..Default::default()
        };
        assert_eq!(
            watched_services_details(&e, false),
            "name              Home\nwatched services  nginx, sshd.service"
        );
        let j: Value = serde_json::from_str(&watched_services_details(&e, true)).unwrap();
        assert_eq!(j["watched_services"], "nginx, sshd.service");
    }

    #[test]
    fn alert_states_and_rendering() {
        let mut a = Alert {
            id: "a1".into(),
            hostname: "web1".into(),
            environment_name: "Home".into(),
            message: "Offline".into(),
            severity: AlertSeverity::Warning as i32,
            kind: AlertKind::HighCpu as i32,
            opened_at: ts(1_767_225_600),
            ..Default::default()
        };
        assert_eq!(alert_state(&a, 100), "open");
        a.snoozed_until = ts(200);
        assert_eq!(alert_state(&a, 100), "snoozed");
        assert_eq!(alert_state(&a, 300), "open");
        a.resolved_at = ts(50);
        assert_eq!(alert_state(&a, 100), "resolved");
        a.last_action = Some("on it".into());
        let d = alert_details(&a, 100, false);
        assert!(d.contains("state          resolved"));
        assert!(d.contains("snoozed until"));
        assert!(d.contains("last action    on it"));
        assert_eq!(
            render_alerts(std::slice::from_ref(&a), 100, false),
            "id  severity  kind      hostname  environment  message  opened                state\n\
             a1  warning   high cpu  web1      Home         Offline  2026-01-01 00:00:00Z  resolved"
        );
        let j: Value = serde_json::from_str(&render_alerts(&[a.clone()], 100, true)).unwrap();
        assert_eq!(j[0]["state"], "resolved");
        let j: Value = serde_json::from_str(&alert_details(&a, 100, true)).unwrap();
        assert_eq!(j["last_action"], "on it");
    }

    #[test]
    fn notifications_unread_first() {
        let n = |id: &str, read: bool| Notification {
            id: id.into(),
            environment_id: "e1".into(),
            environment_name: "Home".into(),
            kind: NotificationKind::HighCpu as i32,
            created_at: ts(0),
            read_at: if read { ts(1) } else { None },
            ..Default::default()
        };
        let all = [n("r1", true), n("u1", false), n("r2", true), n("u2", false)];
        let ids = |s: String| -> Vec<String> {
            let j: Value = serde_json::from_str(&s).unwrap();
            j.as_array()
                .unwrap()
                .iter()
                .map(|r| r["id"].as_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(
            ids(render_notifications(&all, false, true)),
            ["u1", "u2", "r1", "r2"]
        );
        assert_eq!(ids(render_notifications(&all, true, true)), ["u1", "u2"]);
        let t = render_notifications(&all[..1], false, false);
        assert!(t.contains("Home") && t.contains("high cpu") && t.contains("read"));
    }

    #[test]
    fn software_versions_table_and_json() {
        let v =
            [("openssl", "3.0", 2), ("libssl3", "3.1", 1)].map(|(name, version, n)| VersionCount {
                name: name.into(),
                version: version.into(),
                endpoint_count: n,
            });
        let t = render_software_versions(&v, false);
        let mut lines = t.lines();
        let head: Vec<_> = lines.next().unwrap().split_whitespace().collect();
        assert_eq!(head, ["package", "version", "endpoint", "count"]);
        assert!(lines.next().unwrap().starts_with("openssl"));
        let j: Value = serde_json::from_str(&render_software_versions(&v, true)).unwrap();
        assert_eq!(j[0]["package"], "openssl");
        assert_eq!(j[0]["version"], "3.0");
        assert_eq!(j[1]["endpoint_count"], "1");
    }

    #[test]
    fn software_filter_and_never_reported() {
        let item = |name: &str, publisher: Option<&str>| SoftwareItem {
            name: name.into(),
            version: "1".into(),
            publisher: publisher.map(Into::into),
            architecture: None,
        };
        let mut r = ListInstalledSoftwareResponse {
            reported_at: ts(1_767_225_600),
            items: vec![item("firefox", Some("Mozilla")), item("vim", None)],
        };
        let t = render_software(&r, Some("Fire"), false);
        assert!(t.starts_with("Software list reported 2026-01-01 00:00:00Z\nname"));
        assert!(t.contains("firefox  1        Mozilla    -") && !t.contains("vim"));
        assert!(render_software(&r, None, false).contains("vim"));
        let j: Value = serde_json::from_str(&render_software(&r, Some("FIRE"), true)).unwrap();
        assert_eq!(j["items"].as_array().unwrap().len(), 1);
        assert_eq!(j["items"][0]["publisher"], "Mozilla");
        r.reported_at = None;
        assert_eq!(
            render_software(&r, None, false),
            "The Agent has never reported a software list."
        );
        let j: Value = serde_json::from_str(&render_software(&r, None, true)).unwrap();
        assert!(j["reported_at"].is_null());
    }

    #[test]
    fn durations_and_sizes() {
        assert_eq!(parse_duration("7d").unwrap(), chrono::Duration::days(7));
        assert_eq!(
            parse_duration("90m").unwrap(),
            chrono::Duration::minutes(90)
        );
        assert!(parse_duration("7").is_err());
        assert!(parse_duration("0h").is_err());
        assert!(parse_duration("").is_err());
        assert_eq!(bytes(512), "512 B");
        assert_eq!(bytes(1536), "1.5 KiB");
        assert_eq!(bytes(16 * 1024 * 1024 * 1024), "16.0 GiB");
    }
}
