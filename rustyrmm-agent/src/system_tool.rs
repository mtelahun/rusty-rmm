//! Absolute paths for the system tools the Agent runs. A bare program name is searched for in
//! PATH, and on Windows in the Agent's own (user-writable) folder first, so a planted copy would
//! run as root or SYSTEM.
// Every OS's mapping is compiled and unit-tested everywhere, but each OS calls only its own.
#![allow(dead_code)]

#[cfg(not(windows))]
use std::path::Path;
use std::path::PathBuf;

/// Searched in order. `/usr/local/bin` is often user-writable on macOS (Homebrew).
const UNIX_DIRS: &[&str] = if cfg!(target_os = "macos") {
    &["/usr/sbin", "/usr/bin", "/sbin", "/bin"]
} else {
    &["/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/bin"]
};

/// The absolute path of system tool `name`, such as `sc` or `systemctl`. Never a bare name.
pub(crate) fn system_tool(name: &str) -> PathBuf {
    #[cfg(windows)]
    return PathBuf::from(windows_path(&system_dir(), name));
    #[cfg(not(windows))]
    return PathBuf::from(unix_path(UNIX_DIRS, name, |p| Path::new(p).exists()));
}

/// The first `<dir>/<name>` that exists, or `/usr/bin/<name>`, which then fails to spawn with
/// the same not-found error a bare name gave.
fn unix_path(dirs: &[&str], name: &str, exists: impl Fn(&str) -> bool) -> String {
    dirs.iter()
        .map(|dir| format!("{dir}/{name}"))
        .find(|p| exists(p))
        .unwrap_or_else(|| format!("/usr/bin/{name}"))
}

pub(crate) fn windows_path(system_dir: &str, name: &str) -> String {
    match name {
        "powershell" | "powershell.exe" => {
            format!(r"{system_dir}\WindowsPowerShell\v1.0\powershell.exe")
        }
        _ if name.ends_with(".exe") => format!(r"{system_dir}\{name}"),
        _ => format!(r"{system_dir}\{name}.exe"),
    }
}

/// The Windows system directory, such as `C:\Windows\System32`.
#[cfg(windows)]
fn system_dir() -> String {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }
    let mut buf = [0u16; 260];
    // SAFETY: the buffer is valid for buf.len() u16s, and the call writes at most that many.
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    assert!(
        len > 0 && len < buf.len(),
        "GetSystemDirectoryW failed: {}",
        std::io::Error::last_os_error()
    );
    String::from_utf16(&buf[..len]).expect("the system directory is valid UTF-16")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYS: &str = r"D:\Win\Sys32";

    #[test]
    fn system_tool_maps_windows_names_into_the_system_directory() {
        assert_eq!(windows_path(SYS, "sc"), r"D:\Win\Sys32\sc.exe");
        assert_eq!(windows_path(SYS, "sc.exe"), r"D:\Win\Sys32\sc.exe");
        let ps = r"D:\Win\Sys32\WindowsPowerShell\v1.0\powershell.exe";
        assert_eq!(windows_path(SYS, "powershell"), ps);
        assert_eq!(windows_path(SYS, "powershell.exe"), ps);
    }

    #[test]
    fn system_tool_searches_unix_directories_in_order() {
        let dirs = &["/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/bin"];
        let only = |found: &'static [&'static str]| move |p: &str| found.contains(&p);
        assert_eq!(
            unix_path(dirs, "ip", only(&["/sbin/ip", "/usr/bin/ip"])),
            "/usr/bin/ip"
        );
        assert_eq!(
            unix_path(dirs, "ip", only(&["/usr/sbin/ip", "/bin/ip"])),
            "/usr/sbin/ip"
        );
        assert_eq!(
            unix_path(dirs, "pwsh", only(&["/usr/local/bin/pwsh"])),
            "/usr/local/bin/pwsh"
        );
    }

    #[test]
    fn system_tool_falls_back_to_a_missing_usr_bin_path() {
        assert_eq!(unix_path(UNIX_DIRS, "nope", |_| false), "/usr/bin/nope");
    }

    #[test]
    fn system_tool_leaves_usr_local_bin_out_on_macos() {
        let last = if cfg!(target_os = "macos") {
            "/bin"
        } else {
            "/usr/local/bin"
        };
        assert_eq!(UNIX_DIRS.last(), Some(&last));
    }

    #[cfg(unix)]
    #[test]
    fn system_tool_finds_sh() {
        let sh = system_tool("sh");
        assert!(sh.is_absolute() && sh.exists(), "{}", sh.display());
    }

    #[cfg(windows)]
    #[test]
    fn system_tool_finds_cmd() {
        let cmd = system_tool("cmd");
        assert!(
            cmd.ends_with("cmd.exe") && cmd.exists(),
            "{}",
            cmd.display()
        );
    }
}
