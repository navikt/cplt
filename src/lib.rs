//! cplt — sandbox wrapper for AI coding agents.
//!
//! Runs AI agents (GitHub Copilot, OpenCode, Antigravity) inside a
//! deny-by-default OS sandbox (macOS Seatbelt, Linux Landlock+seccomp),
//! with a filtering CONNECT proxy for network control.

pub mod agent;
pub mod audit;
pub mod brief;
pub mod check;
pub mod clean_env;
pub mod config;
pub mod detect;
pub mod discover;
pub mod doctor;
pub mod gh_graphql;
pub mod gh_proxy;
pub mod git;
pub mod github_mcp;
pub mod gradle_init;
pub mod host_fix;
pub mod init;
pub mod launch_state;
pub mod link;
pub mod linked_hooks;
pub mod mcp_broker;
pub mod opencode_v2;
pub mod proxy;
pub mod repo_config;
pub mod sandbox;
pub mod scratch;
pub mod session_summary;
pub mod settings;
pub mod shim;
pub mod subscriptions;
pub mod supervisor;
pub mod token_inject;
pub mod trust;
pub mod ui;
pub mod untrusted;
pub mod update;
pub mod upstream;
pub mod worktree_broker;
#[cfg(target_os = "linux")]
pub mod worktree_ns;
pub mod worktrees;

/// Safety check: reject overly broad project roots.
///
/// Prevents accidental sandbox misconfiguration by blocking roots that
/// would grant access to the entire system, user home, or sensitive
/// system directories. Platform-specific entries are gated with `cfg`.
pub fn is_unsafe_root(path: &std::path::Path, home: &std::path::Path) -> bool {
    let p = path.to_string_lossy();

    // Common: filesystem root, home dir, and platform-shared temp/var roots
    if p == "/" || p.eq_ignore_ascii_case("/tmp") || p.eq_ignore_ascii_case("/var") || path == home
    {
        return true;
    }

    // macOS-specific unsafe roots (case-insensitive on default APFS)
    #[cfg(target_os = "macos")]
    {
        if [
            "/Users",
            "/private",
            "/private/tmp",
            "/private/var",
            "/Applications",
            "/System",
            "/Library",
        ]
        .iter()
        .any(|r| p.eq_ignore_ascii_case(r))
            || home.to_str().is_some_and(|h| p.eq_ignore_ascii_case(h))
        {
            return true;
        }
    }

    // Linux-specific unsafe roots
    #[cfg(target_os = "linux")]
    {
        if p == "/home"
            || p == "/var/tmp"
            || p == "/proc"
            || p == "/sys"
            || p == "/boot"
            || p == "/usr"
            || p == "/etc"
        {
            return true;
        }
    }

    false
}

/// Run `f` holding temp_env's reentrant lock in tests, so code that reads
/// XDG_CONFIG_HOME (the state root, #830) never sees a value another test
/// set mid-run. A plain call outside tests.
pub(crate) fn env_read_lock<R>(f: impl FnOnce() -> R) -> R {
    #[cfg(test)]
    return temp_env::with_vars(Vec::<(&str, Option<&str>)>::new(), f);
    #[cfg(not(test))]
    f()
}

/// Run `f` holding `temp_env`'s lock, with every XDG base variable unset.
///
/// `temp_env` mutates the real process environment, so a test that reads
/// `XDG_*`, `HOME` or `PATH` without holding its lock races every test in the
/// binary that sets them. Tests that only need `HOME` stable use this too:
/// unsetting XDG is harmless to them, and the lock is the point.
#[cfg(test)]
pub(crate) fn with_env_lock_no_xdg<R>(f: impl FnOnce() -> R) -> R {
    temp_env::with_vars_unset(
        [
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "XDG_CACHE_HOME",
            "XDG_RUNTIME_DIR",
            "OPENCODE_CONFIG_DIR",
        ],
        f,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn rejects_common_unsafe_roots() {
        let home = Path::new("/Users/test");
        assert!(is_unsafe_root(Path::new("/"), home));
        assert!(is_unsafe_root(Path::new("/tmp"), home));
        assert!(is_unsafe_root(Path::new("/var"), home));
        assert!(is_unsafe_root(home, home));
    }

    #[test]
    fn accepts_normal_project_dirs() {
        let home = Path::new("/Users/test");
        assert!(!is_unsafe_root(
            Path::new("/Users/test/projects/myapp"),
            home
        ));
        assert!(!is_unsafe_root(Path::new("/opt/work"), home));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn rejects_macos_unsafe_roots() {
        let home = Path::new("/Users/test");
        assert!(is_unsafe_root(Path::new("/Users"), home));
        assert!(is_unsafe_root(Path::new("/users"), home));
        assert!(is_unsafe_root(Path::new("/private"), home));
        assert!(is_unsafe_root(Path::new("/private/tmp"), home));
        assert!(is_unsafe_root(Path::new("/Applications"), home));
        assert!(is_unsafe_root(Path::new("/System"), home));
        assert!(is_unsafe_root(Path::new("/Library"), home));
        assert!(is_unsafe_root(Path::new("/users/TEST"), home));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rejects_linux_unsafe_roots() {
        let home = Path::new("/home/test");
        assert!(is_unsafe_root(Path::new("/home"), home));
        assert!(is_unsafe_root(Path::new("/proc"), home));
        assert!(is_unsafe_root(Path::new("/sys"), home));
        assert!(is_unsafe_root(Path::new("/boot"), home));
        assert!(is_unsafe_root(Path::new("/usr"), home));
        assert!(is_unsafe_root(Path::new("/etc"), home));
    }
}
