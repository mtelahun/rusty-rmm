//! The Agent's on-disk state after Pairing: Server details, key, certificate and the Server's CA.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Default state directory for the OS.
pub fn default_dir() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(r"C:\ProgramData\ValenceRMM")
    } else if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/ValenceRMM")
    } else {
        PathBuf::from("/var/lib/valencermm-agent")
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

/// The ACL file that `lock_dir_commands` restores onto the state directory `dir` (the format of
/// `icacls /save`): a protected DACL (nothing inherited from e.g. ProgramData) granting only
/// SYSTEM and Administrators, inherited by everything in it.
pub fn lock_dir_acl(dir: &Path) -> String {
    let name = dir.file_name().unwrap_or_default().to_string_lossy();
    format!("{name}\r\nD:PAI(A;OICI;FA;;;{SYSTEM_SID})(A;OICI;FA;;;{ADMINS_SID})\r\n")
}

/// The commands that lock the state directory itself on Windows: Administrators owns it, then
/// its DACL is replaced by the one in `acl_file`. `/L` acts on `dir` even if it has meanwhile
/// become a junction, never on its target.
pub fn lock_dir_commands(dir: &Path, acl_file: &Path) -> Vec<(&'static str, Vec<String>)> {
    let parent = dir.parent().unwrap_or(dir).display().to_string();
    let restore = [
        &parent,
        "/restore",
        &acl_file.display().to_string(),
        "/L",
        "/Q",
    ];
    vec![
        set_owner(&dir.display().to_string()),
        ("icacls", restore.map(String::from).to_vec()),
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

/// Restricts `dir` (created if missing) and everything in it to SYSTEM and Administrators on
/// Windows, before it holds the key. Refuses links and junctions anywhere in it: a standard user
/// may have created `dir` and filled it. Does nothing elsewhere: files in it are written
/// owner-only on Unix.
pub fn restrict_dir(dir: &Path) -> anyhow::Result<()> {
    if !cfg!(windows) {
        return Ok(());
    }
    fs::create_dir_all(dir)?;
    let dir = &std::path::absolute(dir)?;
    // Held while `dir` is locked, so it cannot be renamed. Its owner could still turn it into a
    // junction in place until the lock, so it is checked again, through the handle, after.
    let pin = pin_dir(dir)?;
    refuse_links(dir, &pin.metadata()?)?;
    lock_dir(dir)?;
    refuse_links(dir, &pin.metadata()?)?;
    drop(pin);
    reset_entries(dir)
}

fn lock_dir(dir: &Path) -> anyhow::Result<()> {
    anyhow::ensure!(
        dir.file_name().is_some(),
        "{} is not a subdirectory",
        dir.display()
    );
    // In the Administrator's own temp directory, which other users cannot write to.
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let acl_file =
        std::env::temp_dir().join(format!("valencermm-agent-{}-{seq}.acl", std::process::id()));
    let utf16: Vec<u8> = lock_dir_acl(dir)
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&acl_file)?
        .write_all(&utf16)?;
    let result = run_all(lock_dir_commands(dir, &acl_file));
    let _ = fs::remove_file(&acl_file);
    result
}

/// Resets each entry of the already-locked `dir`, then descends. Links are checked for after the
/// reset, once a user can no longer open the entry to turn it into one.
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
        // Built with `join` so `parent()` splits it on every OS.
        let parent = Path::new(r"C:\Data");
        let dir = parent.join("ValenceRMM");
        let owner = |path: &str| {
            (
                "icacls",
                [path, "/setowner", "*S-1-5-32-544", "/L", "/Q"]
                    .map(String::from)
                    .to_vec(),
            )
        };
        assert_eq!(
            lock_dir_acl(&dir),
            "ValenceRMM\r\nD:PAI(A;OICI;FA;;;S-1-5-18)(A;OICI;FA;;;S-1-5-32-544)\r\n"
        );
        let restore = (
            "icacls",
            [r"C:\Data", "/restore", r"C:\Temp\x.acl", "/L", "/Q"]
                .map(String::from)
                .to_vec(),
        );
        assert_eq!(
            lock_dir_commands(&dir, Path::new(r"C:\Temp\x.acl")),
            vec![owner(&dir.display().to_string()), restore]
        );

        let entry = Path::new(r"C:\Data\ValenceRMM\commands");
        let reset = (
            "icacls",
            [r"C:\Data\ValenceRMM\commands", "/reset", "/L", "/Q"]
                .map(String::from)
                .to_vec(),
        );
        assert_eq!(
            reset_entry_commands(entry),
            vec![owner(r"C:\Data\ValenceRMM\commands"), reset]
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
        use crate::system_tool::system_tool;
        let script = format!(
            "[System.IO.{}]::GetAccessControl('{}').Sddl",
            if path.is_dir() { "Directory" } else { "File" },
            path.display().to_string().replace('\'', "''")
        );
        let out = std::process::Command::new(system_tool("powershell"))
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

    /// The lock runs by path while the user may still turn `dir` into a junction in place, so it
    /// must not reach a junction's target. (`restrict_dir` then refuses it through the pin.)
    #[test]
    #[cfg(windows)]
    fn locking_a_junction_leaves_its_target_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let (target, before) = bystander(tmp.path());
        let link = tmp.path().join("state");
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

        let _ = lock_dir(&link);

        for (path, sddl_before) in &before {
            assert_eq!(&sddl(path), sddl_before, "{}", path.display());
        }
    }
}
