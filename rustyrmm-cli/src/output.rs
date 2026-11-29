//! Tables for people, the same rows as JSON for scripts (`--json`).

use rustyrmm_proto::operator::v1::ListPendingUpdatesResponse;
use serde_json::{Map, Value};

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
            updates: vec![rustyrmm_proto::operator::v1::PendingUpdate {
                hold: Some(rustyrmm_proto::operator::v1::Hold {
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
        use rustyrmm_proto::operator::v1::PendingUpdate;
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
                    hold: Some(rustyrmm_proto::operator::v1::Hold {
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
