//! Generated gRPC types and services for ValanceRMM. Sources live in `proto/`.

pub mod common {
    pub mod v1 {
        tonic::include_proto!("valancermm.common.v1");
    }
}

pub mod agent {
    pub mod v1 {
        tonic::include_proto!("valancermm.agent.v1");
    }
}

pub mod operator {
    pub mod v1 {
        tonic::include_proto!("valancermm.operator.v1");
    }
}

/// Most services one Environment may watch.
pub const MAX_WATCHED_SERVICES: usize = 50;

/// Why `name` cannot be a watched systemd unit, or None when it can: 1 to 256 characters of
/// `A-Z a-z 0-9 : _ . \ @ -`, not starting with `-` (it would read as an option).
pub fn service_name_error(name: &str) -> Option<&'static str> {
    if name.is_empty() || name.len() > 256 {
        Some("must be 1 to 256 characters")
    } else if name.starts_with('-') {
        Some("must not start with '-'")
    } else if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b":_.\\@-".contains(&b))
    {
        Some("may only contain letters, digits and : _ . \\ @ -")
    } else {
        None
    }
}

/// Validates a watch list and drops duplicates (keeping the first); the error names the bad entry.
pub fn clean_service_names(names: Vec<String>) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for name in names {
        if let Some(why) = service_name_error(&name) {
            return Err(format!("service name {name:?} {why}"));
        }
        if !out.contains(&name) {
            out.push(name);
        }
    }
    if out.len() > MAX_WATCHED_SERVICES {
        return Err(format!(
            "at most {MAX_WATCHED_SERVICES} services can be watched"
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::agent::v1::{agent_message, AgentMessage};
    use super::common::v1::{Sample, UpdateStatus};
    use super::{clean_service_names, service_name_error};
    use prost::Message;

    #[test]
    fn agent_message_round_trips_across_packages() {
        let msg = AgentMessage {
            message: Some(agent_message::Message::Sample(Sample {
                cpu_usage_percent: 12.5,
                memory_used_bytes: 1 << 30,
                ..Default::default()
            })),
        };
        let decoded = AgentMessage::decode(msg.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn unknown_update_count_is_absent_not_zero() {
        let status = UpdateStatus {
            regular: Some(3),
            security: None,
        };
        let decoded = UpdateStatus::decode(status.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded.security, None);
        assert_eq!(decoded.regular, Some(3));
    }

    #[test]
    fn service_names_are_checked_and_deduplicated() {
        for bad in ["", "a b", "-x", "x;y", "$(id)", &"a".repeat(257)] {
            assert!(service_name_error(bad).is_some(), "{bad:?}");
        }
        for ok in ["nginx", "nginx.service", "getty@tty1.service", "a\\x2d"] {
            assert_eq!(service_name_error(ok), None, "{ok:?}");
        }
        let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            clean_service_names(names(&["a", "b", "a"])),
            Ok(names(&["a", "b"]))
        );
        assert!(clean_service_names(names(&["a", "b c"]))
            .unwrap_err()
            .contains("b c"));
        let many: Vec<String> = (0..51).map(|i| format!("s{i}")).collect();
        assert!(clean_service_names(many).is_err());
    }
}
