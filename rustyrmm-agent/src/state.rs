//! The Agent's on-disk state after Pairing: Server details, key, certificate and the Server's CA.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Default state directory for the OS.
pub fn default_dir() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(r"C:\ProgramData\RustyRMM")
    } else if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/RustyRMM")
    } else {
        PathBuf::from("/var/lib/rustyrmm-agent")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// The Agent port as `host:port`.
    pub server: String,
    pub endpoint_id: String,
}

/// Everything `run` needs, loaded from the state directory.
pub struct Paired {
    pub dir: PathBuf,
    pub config: Config,
    pub key_pem: String,
    pub cert_pem: String,
    pub ca_pem: String,
}

const CONFIG: &str = "agent.json";
const KEY: &str = "agent.key";
const CERT: &str = "agent.crt";
const CA: &str = "ca.crt";

impl Paired {
    pub fn load(dir: &Path) -> anyhow::Result<Self> {
        let read = |name: &str| {
            fs::read_to_string(dir.join(name)).map_err(|e| {
                anyhow::anyhow!(
                    "cannot read {} ({e}); has this Endpoint been paired?",
                    dir.join(name).display()
                )
            })
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            config: serde_json::from_str(&read(CONFIG)?)?,
            key_pem: read(KEY)?,
            cert_pem: read(CERT)?,
            ca_pem: read(CA)?,
        })
    }

    /// Writes all state. The key is written first and only readable by its owner.
    pub fn save(&self) -> anyhow::Result<()> {
        fs::create_dir_all(&self.dir)?;
        write_private(&self.dir.join(KEY), self.key_pem.as_bytes())?;
        fs::write(self.dir.join(CA), &self.ca_pem)?;
        fs::write(
            self.dir.join(CONFIG),
            serde_json::to_string_pretty(&self.config)?,
        )?;
        self.save_cert(&self.cert_pem)
    }

    /// Replaces the certificate, e.g. after renewal. Atomic, so a crash never leaves it half-written.
    pub fn save_cert(&self, cert_pem: &str) -> anyhow::Result<()> {
        let tmp = self.dir.join(format!("{CERT}.tmp"));
        fs::write(&tmp, cert_pem)?;
        fs::rename(tmp, self.dir.join(CERT))?;
        Ok(())
    }
}

// Well-known SIDs (locale-independent): LocalSystem and Administrators.
pub const SYSTEM_SID: &str = "S-1-5-18";
pub const ADMINS_SID: &str = "S-1-5-32-544";

/// The commands that lock the state directory itself on Windows: Administrators owns it, and its
/// DACL is protected (nothing inherited from e.g. ProgramData) and grants only SYSTEM and
/// Administrators, inherited by everything in it.
pub fn lock_dir_commands(dir: &Path) -> Vec<(&'static str, Vec<String>)> {
    let path = dir.display().to_string();
    let sddl = format!("D:PAI(A;OICI;FA;;;{SYSTEM_SID})(A;OICI;FA;;;{ADMINS_SID})");
    // .NET rather than Get-Acl/Set-Acl: their module fails to load when pwsh 7 launched us.
    let script = format!(
        "$ErrorActionPreference = 'Stop'; $p = '{}'; \
         $a = [System.IO.Directory]::GetAccessControl($p, 'Access'); \
         $a.SetSecurityDescriptorSddlForm('{sddl}', 'Access'); [System.IO.Directory]::SetAccessControl($p, $a)",
        ps_escape(&path)
    );
    vec![
        set_owner(&path),
        (
            "powershell",
            vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                script,
            ],
        ),
    ]
}

/// The commands that reset one entry inside the locked state directory: Administrators owns it,
/// and it has no ACEs of its own, only those it inherits. `/L` acts on a link itself, never on
/// its target.
pub fn reset_entry_commands(entry: &Path) -> Vec<(&'static str, Vec<String>)> {
    let path = entry.display().to_string();
    vec![
        set_owner(&path),
        (
            "icacls",
            vec![path, "/reset".into(), "/L".into(), "/Q".into()],
        ),
    ]
}

fn set_owner(path: &str) -> (&'static str, Vec<String>) {
    let owner = format!("*{ADMINS_SID}");
    let args = [path, "/setowner", &owner, "/L", "/Q"];
    ("icacls", args.map(String::from).to_vec())
}

/// Escapes `s` for a single-quoted PowerShell string, which also ends at typographic quotes.
fn ps_escape(s: &str) -> String {
    s.chars()
        .flat_map(|c| match c {
            '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' => vec![c, c],
            _ => vec![c],
        })
        .collect()
}

/// Restricts `dir` (created if missing) and everything in it to SYSTEM and Administrators on
/// Windows, before it holds the key. Refuses links and junctions anywhere in it: a standard user
/// may have created `dir` and filled it. Does nothing elsewhere: files in it are written
/// owner-only on Unix.
pub fn restrict_dir(dir: &Path) -> anyhow::Result<()> {
    if !cfg!(windows) {
        return Ok(());
    }
    fs::create_dir_all(dir)?;
    // Held until `dir` is locked, so a user who owns it cannot swap it for a junction meanwhile.
    let pin = pin_dir(dir)?;
    refuse_links(dir, &pin.metadata()?)?;
    run_all(lock_dir_commands(dir))?;
    drop(pin);
    reset_entries(dir)
}

/// Resets each entry of the already-locked `dir`, then descends. Checking for links after the
/// reset means a user can no longer turn the entry into one.
fn reset_entries(dir: &Path) -> anyhow::Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        run_all(reset_entry_commands(&path))?;
        let meta = fs::symlink_metadata(&path)?;
        refuse_links(&path, &meta)?;
        if meta.is_dir() {
            reset_entries(&path)?;
        }
    }
    Ok(())
}

fn run_all(cmds: Vec<(&str, Vec<String>)>) -> anyhow::Result<()> {
    for (program, args) in cmds {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        crate::service::run_cmd(program, &args)?;
    }
    Ok(())
}

fn refuse_links(path: &Path, meta: &fs::Metadata) -> anyhow::Result<()> {
    anyhow::ensure!(
        !is_reparse_point(meta),
        "{} is a link or junction; remove it and try again",
        path.display()
    );
    Ok(())
}

#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    std::os::windows::fs::MetadataExt::file_attributes(meta) & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Opens `dir` itself (not a link's target) without delete sharing, so it cannot be renamed.
#[cfg(windows)]
fn pin_dir(dir: &Path) -> std::io::Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ_WRITE: u32 = 0x1 | 0x2;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir)
}

#[cfg(not(windows))]
fn pin_dir(dir: &Path) -> std::io::Result<fs::File> {
    fs::File::open(dir)
}

/// Writes a file readable only by its owner (root, as the Agent runs as a service). On Windows
/// the state directory was already restricted by `restrict_dir` before the key is written.
fn write_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    // A new file, not one a user created earlier and may still hold open.
    if let Err(e) = fs::remove_file(path) {
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(e);
        }
    }
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    opts.open(path)?.write_all(contents)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_and_reset_commands_set_the_owner_and_never_follow_links() {
        // A typographic quote also ends a PowerShell string, so it is doubled like `'`.
        let dir = Path::new("C:\\Data\\Rusty's \u{2019}RMM");
        let owner = |path: &str| {
            (
                "icacls",
                [path, "/setowner", "*S-1-5-32-544", "/L", "/Q"]
                    .map(String::from)
                    .to_vec(),
            )
        };
        let script = format!(
            "$ErrorActionPreference = 'Stop'; $p = '{}'; \
             $a = [System.IO.Directory]::GetAccessControl($p, 'Access'); \
             $a.SetSecurityDescriptorSddlForm('D:PAI(A;OICI;FA;;;S-1-5-18)(A;OICI;FA;;;S-1-5-32-544)', 'Access'); \
             [System.IO.Directory]::SetAccessControl($p, $a)",
            "C:\\Data\\Rusty''s \u{2019}\u{2019}RMM"
        );
        let dacl = (
            "powershell",
            ["-NoProfile", "-NonInteractive", "-Command", &script]
                .map(String::from)
                .to_vec(),
        );
        assert_eq!(
            lock_dir_commands(dir),
            vec![owner("C:\\Data\\Rusty's \u{2019}RMM"), dacl]
        );

        let entry = Path::new(r"C:\Data\RustyRMM\commands");
        let reset = (
            "icacls",
            [r"C:\Data\RustyRMM\commands", "/reset", "/L", "/Q"]
                .map(String::from)
                .to_vec(),
        );
        assert_eq!(
            reset_entry_commands(entry),
            vec![owner(r"C:\Data\RustyRMM\commands"), reset]
        );
    }

    #[test]
    #[cfg(not(windows))]
    fn restrict_dir_does_nothing_off_windows() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("state");
        restrict_dir(&missing).unwrap();
        assert!(!missing.exists());
    }

    #[cfg(windows)]
    fn sddl(path: &Path) -> String {
        let script = format!(
            "[System.IO.{}]::GetAccessControl('{}').Sddl",
            if path.is_dir() { "Directory" } else { "File" },
            path.display().to_string().replace('\'', "''")
        );
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    /// Asserts owner BA, a DACL that is protected only if `protected`, and SY/BA-only ACEs.
    #[cfg(windows)]
    fn assert_restricted(path: &Path, protected: bool) {
        let sddl = sddl(path);
        assert!(sddl.starts_with("O:BA"), "{}: {sddl}", path.display());
        let dacl = &sddl[sddl.find("D:").expect("no DACL") + 2..];
        let dacl = &dacl[..dacl.find("S:").unwrap_or(dacl.len())];
        let flags = &dacl[..dacl.find('(').unwrap_or(dacl.len())];
        assert_eq!(flags.contains('P'), protected, "{}: {sddl}", path.display());
        let aces: Vec<&str> = dacl.trim_matches(['(', ')']).split(")(").collect();
        assert!(!aces.is_empty(), "{}: {sddl}", path.display());
        for ace in aces {
            let sid = ace.rsplit(';').next().unwrap();
            assert!(sid == "SY" || sid == "BA", "{}: {sddl}", path.display());
        }
    }

    #[test]
    #[cfg(windows)]
    fn restrict_dir_locks_down_a_fresh_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("state");
        restrict_dir(&dir).unwrap();
        assert_restricted(&dir, true);
    }

    #[test]
    #[cfg(windows)]
    fn restrict_dir_locks_down_an_existing_directory_and_its_contents() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("state");
        let commands = dir.join("commands");
        fs::create_dir_all(&commands).unwrap();
        fs::write(dir.join("agent.key"), "key").unwrap();
        fs::write(commands.join("script.ps1"), "echo hi").unwrap();
        crate::service::run_cmd(
            "icacls",
            &[
                &dir.display().to_string(),
                "/grant",
                "*S-1-5-32-545:(OI)(CI)F",
            ],
        )
        .unwrap();

        restrict_dir(&dir).unwrap();

        assert_restricted(&dir, true);
        for child in [
            dir.join("agent.key"),
            commands.clone(),
            commands.join("script.ps1"),
        ] {
            assert_restricted(&child, false);
        }
    }

    /// A directory outside the state directory, with its own grants, that `restrict_dir` must
    /// never touch. Returns it and the SDDL of it and of a file in it.
    #[cfg(windows)]
    fn bystander(tmp: &Path) -> (PathBuf, Vec<(PathBuf, String)>) {
        let target = tmp.join("bystander");
        fs::create_dir(&target).unwrap();
        let file = target.join("data.txt");
        fs::write(&file, "data").unwrap();
        let grant = |path: &Path, perm: &str| {
            crate::service::run_cmd("icacls", &[&path.display().to_string(), "/grant", perm])
                .unwrap()
        };
        grant(&target, "*S-1-5-32-545:(OI)(CI)M");
        grant(&file, "*S-1-5-32-545:R");
        let sddls = [target.clone(), file]
            .into_iter()
            .map(|p| (p.clone(), sddl(&p)))
            .collect();
        (target, sddls)
    }

    #[test]
    #[cfg(windows)]
    fn restrict_dir_refuses_junctions_and_leaves_their_targets_alone() {
        // The state directory itself, a direct child, and one nested deeper.
        for link in ["", "commands", r"commands\nested"] {
            let tmp = tempfile::tempdir().unwrap();
            let (target, before) = bystander(tmp.path());
            let dir = tmp.path().join("state");
            let link = dir.join(link);
            fs::create_dir_all(link.parent().unwrap()).unwrap();
            if link != dir {
                fs::write(dir.join("agent.key"), "key").unwrap();
            }
            crate::service::run_cmd(
                "cmd",
                &[
                    "/C",
                    "mklink",
                    "/J",
                    &link.display().to_string(),
                    &target.display().to_string(),
                ],
            )
            .unwrap();

            let result = restrict_dir(&dir);

            for (path, sddl_before) in &before {
                assert_eq!(
                    &sddl(path),
                    sddl_before,
                    "{} via {}",
                    path.display(),
                    link.display()
                );
            }
            assert!(result.is_err(), "{} was accepted", link.display());
        }
    }

    #[test]
    #[cfg(windows)]
    fn a_pinned_directory_cannot_be_renamed() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("state");
        fs::create_dir(&dir).unwrap();
        let pin = pin_dir(&dir).unwrap();
        assert!(fs::rename(&dir, tmp.path().join("moved")).is_err());
        drop(pin);
        fs::rename(&dir, tmp.path().join("moved")).unwrap();
    }
}
