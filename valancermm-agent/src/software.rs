//! Installed software: the packages (dpkg, rpm) or applications (Windows uninstall registry,
//! macOS Applications) on this Endpoint. Anything that fails stays unknown, never empty.
// Every OS's parser is compiled and unit-tested everywhere, but each OS calls only its own.
#![allow(dead_code)]

use std::time::SystemTime;

use valancermm_proto::common::v1::{InstalledSoftware, SoftwareItem};

use crate::updates::output;

/// Reads the installed software. A failed read gives `known: false`.
pub async fn collect() -> InstalledSoftware {
    match os_list().await {
        Some(mut items) => {
            items.sort_by(|a, b| {
                (&a.name, &a.version, &a.architecture).cmp(&(&b.name, &b.version, &b.architecture))
            });
            items.dedup();
            InstalledSoftware {
                known: true,
                items,
                collected_at: Some(prost_types::Timestamp::from(SystemTime::now())),
            }
        }
        None => InstalledSoftware::default(),
    }
}

#[cfg(target_os = "linux")]
async fn os_list() -> Option<Vec<SoftwareItem>> {
    // dpkg-query missing (None) means an rpm system; a failing dpkg-query must not fall through.
    match output("dpkg-query", &["-W", "-f", DPKG_FORMAT]).await {
        Some((0, out)) => return Some(parse_dpkg(&out)),
        Some(_) => return None,
        None => {}
    }
    match output("rpm", &["-qa", "--qf", RPM_FORMAT]).await {
        Some((0, out)) => Some(parse_rpm(&out)),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
async fn os_list() -> Option<Vec<SoftwareItem>> {
    let (0, out) = output("system_profiler", &["-json", "SPApplicationsDataType"]).await? else {
        return None;
    };
    parse_system_profiler(&out)
}

#[cfg(windows)]
async fn os_list() -> Option<Vec<SoftwareItem>> {
    let (0, out) = output(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", WINDOWS_SCRIPT],
    )
    .await?
    else {
        return None;
    };
    Some(parse_windows(&out))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
async fn os_list() -> Option<Vec<SoftwareItem>> {
    None
}

/// Status abbreviation (e.g. `ii `), name, version, architecture; one package per line.
const DPKG_FORMAT: &str = "${db:Status-Abbrev}\\t${Package}\\t${Version}\\t${Architecture}\\n";

/// Name, `[epoch:]version-release`, architecture, vendor; one package per line.
const RPM_FORMAT: &str =
    "%{NAME}\\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{VENDOR}\\n";

/// The machine-wide (64- and 32-bit) and loaded per-user uninstall keys, without system
/// components, child entries of another product, and Windows updates. One tab-separated
/// `name, version, publisher` line per entry, in UTF-8.
const WINDOWS_SCRIPT: &str = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
    $keys = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*', \
        'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*', \
        'Registry::HKEY_USERS\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'; \
    Get-ItemProperty -Path $keys -ErrorAction SilentlyContinue | \
    Where-Object { $_.DisplayName -and $_.SystemComponent -ne 1 -and -not $_.ParentKeyName -and -not $_.ReleaseType } | \
    ForEach-Object { \"$($_.DisplayName)`t$($_.DisplayVersion)`t$($_.Publisher)\" }";

fn some(s: &str) -> Option<String> {
    let s = s.trim();
    (!s.is_empty() && s != "(none)").then(|| s.to_string())
}

/// `dpkg-query` lines in [`DPKG_FORMAT`]. Only installed packages (current status `i`) count:
/// removed packages whose configuration files remain are listed too, as `rc`.
pub fn parse_dpkg(out: &str) -> Vec<SoftwareItem> {
    out.lines()
        .filter_map(|l| {
            let [status, name, version, arch] = l.split('\t').collect::<Vec<_>>()[..] else {
                return None;
            };
            (status.chars().nth(1) == Some('i')).then(|| SoftwareItem {
                name: name.to_string(),
                version: version.to_string(),
                publisher: None,
                architecture: some(arch),
            })
        })
        .collect()
}

/// `rpm -qa` lines in [`RPM_FORMAT`]. Imported signing keys show up as `gpg-pubkey`
/// pseudo-packages and are left out.
pub fn parse_rpm(out: &str) -> Vec<SoftwareItem> {
    out.lines()
        .filter_map(|l| {
            let [name, version, arch, vendor] = l.split('\t').collect::<Vec<_>>()[..] else {
                return None;
            };
            (name != "gpg-pubkey").then(|| SoftwareItem {
                name: name.to_string(),
                version: version.to_string(),
                publisher: some(vendor),
                architecture: some(arch),
            })
        })
        .collect()
}

/// The [`WINDOWS_SCRIPT`] lines: `name<TAB>version<TAB>publisher`.
pub fn parse_windows(out: &str) -> Vec<SoftwareItem> {
    out.lines()
        .filter_map(|l| {
            let [name, version, publisher] = l.split('\t').collect::<Vec<_>>()[..] else {
                return None;
            };
            Some(SoftwareItem {
                name: some(name)?,
                version: version.trim().to_string(),
                publisher: some(publisher),
                architecture: None,
            })
        })
        .collect()
}

/// `system_profiler -json SPApplicationsDataType`, leaving out the apps bundled inside other
/// apps and macOS's own internal ones. None if it isn't that JSON.
pub fn parse_system_profiler(out: &str) -> Option<Vec<SoftwareItem>> {
    let json: serde_json::Value = serde_json::from_str(out).ok()?;
    let apps = json.get("SPApplicationsDataType")?.as_array()?;
    let text = |app: &serde_json::Value, key: &str| {
        app.get(key)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    };
    Some(
        apps.iter()
            .filter(|app| {
                let path = text(app, "path");
                !path.contains(".app/")
                    && !path.starts_with("/System/Library/")
                    && !path.starts_with("/Library/Apple/")
            })
            .filter_map(|app| {
                let name = some(&text(app, "_name"))?;
                let signer = app
                    .get("signed_by")
                    .and_then(|s| s.get(0))
                    .and_then(|s| s.as_str())
                    .unwrap_or_default();
                let publisher = if text(app, "obtained_from") == "apple" {
                    Some("Apple".to_string())
                } else {
                    // "Developer ID Application: Example Inc. (TEAMID1234)" names the developer.
                    signer
                        .strip_prefix("Developer ID Application: ")
                        .map(|s| s.rsplit_once(" (").map_or(s, |(name, _)| name))
                        .and_then(some)
                };
                let architecture = match text(app, "arch_kind").as_str() {
                    "arch_arm_i64" => Some("universal".to_string()),
                    "arch_arm" => Some("arm64".to_string()),
                    "arch_i64" => Some("x86_64".to_string()),
                    _ => None,
                };
                Some(SoftwareItem {
                    name,
                    version: text(app, "version"),
                    publisher,
                    architecture,
                })
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(
        name: &str,
        version: &str,
        publisher: Option<&str>,
        arch: Option<&str>,
    ) -> SoftwareItem {
        SoftwareItem {
            name: name.into(),
            version: version.into(),
            publisher: publisher.map(Into::into),
            architecture: arch.map(Into::into),
        }
    }

    #[test]
    fn dpkg_lists_only_installed_packages() {
        let out = "ii \tcurl\t8.5.0-2ubuntu10.6\tamd64\n\
                   rc \told-kernel\t6.1\tamd64\n\
                   hi \tlibc6\t2.39-0ubuntu8\tamd64\n\
                   ii \tpython3-six\t1.16.0-4\tall\n\
                   garbage\n";
        assert_eq!(
            parse_dpkg(out),
            [
                item("curl", "8.5.0-2ubuntu10.6", None, Some("amd64")),
                item("libc6", "2.39-0ubuntu8", None, Some("amd64")),
                item("python3-six", "1.16.0-4", None, Some("all")),
            ]
        );
    }

    #[test]
    fn rpm_keeps_epochs_and_skips_signing_keys() {
        let out = "bash\t5.2.26-3.fc40\tx86_64\tFedora Project\n\
                   openssl\t1:3.2.2-3.fc40\tx86_64\tFedora Project\n\
                   gpg-pubkey\ta15b79cc-63d04c2c\t(none)\t(none)\n\
                   local-tool\t1.0-1\tnoarch\t(none)\n";
        assert_eq!(
            parse_rpm(out),
            [
                item(
                    "bash",
                    "5.2.26-3.fc40",
                    Some("Fedora Project"),
                    Some("x86_64")
                ),
                item(
                    "openssl",
                    "1:3.2.2-3.fc40",
                    Some("Fedora Project"),
                    Some("x86_64")
                ),
                item("local-tool", "1.0-1", None, Some("noarch")),
            ]
        );
    }

    #[test]
    fn windows_entries_need_a_name() {
        let out = "7-Zip 23.01 (x64)\t23.01\tIgor Pavlov\r\n\
                   Some Tool\t\t\r\n\
                   \t1.0\tNobody\r\n";
        assert_eq!(
            parse_windows(out),
            [
                item("7-Zip 23.01 (x64)", "23.01", Some("Igor Pavlov"), None),
                item("Some Tool", "", None, None),
            ]
        );
    }

    #[test]
    fn macos_apps_name_their_developer_and_skip_internal_ones() {
        let out = r#"{"SPApplicationsDataType": [
            {"_name": "Safari", "version": "18.1", "obtained_from": "apple",
             "path": "/Applications/Safari.app", "arch_kind": "arch_arm_i64"},
            {"_name": "Google Chrome", "version": "131.0", "obtained_from": "identified_developer",
             "signed_by": ["Developer ID Application: Google LLC (EQHXZ8M8AV)", "Developer ID Certification Authority"],
             "path": "/Applications/Google Chrome.app", "arch_kind": "arch_arm"},
            {"_name": "Homemade", "obtained_from": "unknown", "path": "/Users/me/Homemade.app"},
            {"_name": "Helper", "path": "/Applications/Google Chrome.app/Contents/Helper.app"},
            {"_name": "Ticket Viewer", "path": "/System/Library/CoreServices/Ticket Viewer.app"}
        ]}"#;
        assert_eq!(
            parse_system_profiler(out).unwrap(),
            [
                item("Safari", "18.1", Some("Apple"), Some("universal")),
                item("Google Chrome", "131.0", Some("Google LLC"), Some("arm64")),
                item("Homemade", "", None, None),
            ]
        );
        assert!(parse_system_profiler("not json").is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn lists_this_machines_software() {
        let software = collect().await;
        if software.known {
            let names: Vec<_> = software.items.iter().map(|i| &i.name).collect();
            assert!(names.windows(2).all(|w| w[0] <= w[1]), "sorted by name");
        }
    }
}
