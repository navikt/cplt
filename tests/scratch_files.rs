//! What a launch does when the files cplt puts in the session scratch dir
//! cannot be written or executed.

mod common;

use common::{cplt_cmd_at, git_ok, sandbox_usable, temp_repo};
use std::path::Path;
use std::process::Output;

/// Without Bubblewrap a launch uses Landlock alone, which is enough here.
fn can_launch() -> bool {
    #[cfg(target_os = "linux")]
    if cplt::sandbox::available_abi_version().is_some() {
        return true;
    }
    sandbox_usable()
}

/// Launch a shell session that prints RAN, with new directories read-only:
/// `{scratch}/bin` can then be created but not written.
fn launch_with_read_only_dirs(flags: &[&str]) -> Output {
    let home = common::home_temp_dir(".cplt-scratch-files-");
    let repo = temp_repo("navikt/cplt");
    // Nothing answers a credential prompt for this remote, so there is a hint.
    assert!(git_ok(
        repo.path(),
        &[
            "config",
            "remote.origin.url",
            "https://github.com/navikt/cplt"
        ]
    ));
    let out = launch(home.path(), repo.path(), "umask 0200; exec \"$@\"", flags);
    // So the temp home can be deleted.
    let _ = cplt_cmd_at(Path::new("/bin/chmod"))
        .args(["-R", "u+rwx"])
        .arg(home.path())
        .output();
    out
}

fn launch(home: &Path, project: &Path, sh: &str, flags: &[&str]) -> Output {
    // Without a gh there is no gh guard to install.
    let gh = common::fake_agent("gh", "exit 0");
    let path = format!("{}:/usr/bin:/bin", gh.path().display());
    cplt_cmd_at(Path::new("/bin/sh"))
        .args(["-c", sh, "sh"])
        .arg(common::binary_path())
        .args(["--yes", "--no-validate", "--agent", "shell"])
        .args(flags)
        .args(["--", "-c", "echo RAN"])
        .current_dir(project)
        .env("HOME", home)
        .env("PATH", path)
        .env("SHELL", "/bin/sh")
        .env("NO_COLOR", "1")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_CACHE_HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_STATE_HOME")
        .output()
        .unwrap()
}

fn text(out: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn a_guard_that_cannot_be_written_stops_the_launch() {
    if !can_launch() {
        return;
    }
    for (flag, guard) in [("--no-git-guard", "gh"), ("--no-gh-guard", "git")] {
        let out = launch_with_read_only_dirs(&[flag]);
        let (stdout, stderr) = text(&out);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(!stdout.contains("RAN"), "{stderr}");
        assert!(
            stderr.contains(&format!("cannot write the {guard} guard wrapper")),
            "{stderr}"
        );
    }
}

#[test]
fn helpers_that_cannot_be_written_only_warn() {
    if !can_launch() {
        return;
    }
    let out = launch_with_read_only_dirs(&["--no-gh-guard", "--no-git-guard"]);
    let (stdout, stderr) = text(&out);
    assert!(stdout.contains("RAN"), "{stderr}");
    assert!(
        stderr.contains("hint for a failed git push will not be shown"),
        "{stderr}"
    );
    // The broker, and so its shims, are off by default on Linux.
    #[cfg(target_os = "macos")]
    assert!(
        stderr.contains("MCP login links will not open in the browser in this session"),
        "{stderr}"
    );
}

/// `/dev/shm` stands in for a home on a `noexec` filesystem; it is one in a
/// default container.
#[cfg(target_os = "linux")]
#[test]
fn a_noexec_home_warns_that_the_guards_do_not_work() {
    let mut fs: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c"/dev/shm".as_ptr(), &raw mut fs) };
    if !can_launch() || rc != 0 || fs.f_flag & libc::ST_NOEXEC == 0 {
        eprintln!("skipped: /dev/shm is not mounted noexec");
        return;
    }
    let home = tempfile::tempdir_in("/dev/shm").unwrap();
    let repo = temp_repo("navikt/cplt");
    let out = launch(home.path(), repo.path(), "exec \"$@\"", &["--quiet"]);
    let (stdout, stderr) = text(&out);
    assert!(stdout.contains("RAN"), "{stderr}");
    assert!(
        stderr.contains("guard does not work in this session"),
        "{stderr}"
    );
}
