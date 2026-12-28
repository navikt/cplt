#![cfg(any(target_os = "macos", target_os = "linux"))]

mod common;

use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

fn command(dir: &Path) -> Command {
    let mut cmd = common::cplt_cmd();
    cmd.current_dir(dir)
        .arg("--project-dir")
        .arg(dir)
        .env("SHELL", "/bin/sh")
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .stdin(Stdio::null());
    for (key, _) in std::env::vars_os() {
        if key.as_encoded_bytes().starts_with(b"XDG_") {
            cmd.env(&key, common::scratch_home().join(&key));
        }
    }
    cmd
}

fn handoff(cmd: &mut Command, fd: RawFd, sigchld: libc::sighandler_t) {
    cmd.arg(format!("--supervisor-fd={fd}"));
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0
                || libc::signal(libc::SIGCHLD, sigchld) == libc::SIG_ERR
                || libc::fcntl(fd, libc::F_SETFD, 0) < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

fn launch_options(cmd: &mut Command, bwrap: bool) {
    cmd.args([
        "--yes",
        "--quiet",
        "--no-proxy",
        "--no-gh-guard",
        "--no-git-guard",
        "--agent",
        "shell",
    ]);
    if cfg!(target_os = "linux") {
        cmd.arg(if bwrap {
            "--use-bubblewrap"
        } else {
            "--no-bubblewrap"
        });
    }
}

fn launch_args(cmd: &mut Command, exec: bool, script: &str, bwrap: bool) {
    launch_options(cmd, bwrap);
    if exec {
        cmd.args(["exec", "--", "/bin/sh", "-c", script]);
    } else {
        cmd.args(["--", "-c", script]);
    }
}

fn output_before_deadline(mut child: Child) -> Output {
    let deadline = Instant::now() + Duration::from_secs(20);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let status = child.wait().unwrap();
            panic!("cplt did not exit before the test deadline: {status}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    child.wait_with_output().unwrap()
}

fn ready(child: &mut Child) {
    let stdout = child.stdout.as_mut().unwrap();
    let mut pfd = libc::pollfd {
        fd: stdout.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let mut byte = [0u8];
    if unsafe { libc::poll(&raw mut pfd, 1, 15_000) } != 1
        || stdout.read_exact(&mut byte).is_err()
        || byte != [b'R']
    {
        let _ = child.stdin.take();
        let _ = child.kill();
        let status = child.wait().unwrap();
        let mut err = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut err)
            .unwrap();
        panic!("child did not reach its ready marker: {byte:?}, {status}\n{err}");
    }
}

fn summary(path: &Path, out: &Output, code: i32) -> serde_json::Value {
    assert_eq!(
        out.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bytes = std::fs::read(path)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["exit_code"], code, "{value}");
    value
}

fn already_closed_on_entry(exec: bool, separate_grant: bool) {
    let project = common::home_temp_dir("supervisor");
    let grant = common::home_temp_dir("supervisor-write-grant");
    let dir = if separate_grant { &grant } else { &project };
    let path = dir.path().join("summary.json");
    std::fs::write(&path, "keep").unwrap();
    let (reader, writer) = io::pipe().unwrap();
    drop(writer);
    let mut cmd = command(project.path());
    handoff(&mut cmd, reader.as_raw_fd(), libc::SIG_DFL);
    if separate_grant {
        cmd.arg("--allow-write").arg(grant.path());
    }
    launch_args(&mut cmd, exec, "exit 99", false);
    let out = cmd.env("CPLT_SESSION_SUMMARY", &path).output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(143),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read_to_string(path).unwrap(), "keep");
}

#[test]
fn agent_already_closed_on_entry_keeps_project_target() {
    already_closed_on_entry(false, false);
}

#[test]
fn exec_already_closed_on_entry_keeps_project_target() {
    already_closed_on_entry(true, false);
}

#[test]
fn agent_already_closed_on_entry_keeps_write_grant_target() {
    already_closed_on_entry(false, true);
}

#[test]
fn exec_already_closed_on_entry_keeps_write_grant_target() {
    already_closed_on_entry(true, true);
}

#[test]
#[cfg(debug_assertions)] // The managed-config account-home seam is debug-only.
fn supervised_exec_reports_resolved_summary_config() {
    let home = common::scratch_home();
    let project = common::home_temp_dir("supervisor");
    let outside = common::home_temp_dir("supervisor-summary");
    let path = outside.path().join("summary.json");
    let managed_dir = home.join(".config/cplt/managed.d");
    std::fs::create_dir_all(&managed_dir).unwrap();
    let managed = managed_dir.join("supervisor.toml");
    std::fs::write(
        &managed,
        "managed_by = \"supervisor-test\"\nschema = 1\n[allow]\ndomains = [\"managed.example\"]\n",
    )
    .unwrap();
    let (reader, _writer) = io::pipe().unwrap();
    let mut cmd = command(project.path());
    handoff(&mut cmd, reader.as_raw_fd(), libc::SIG_DFL);
    cmd.arg("--no-validate");
    launch_args(&mut cmd, true, "exit 7", false);
    let out = cmd
        .env("CPLT_TEST_ACCOUNT_HOME", home)
        .env("CPLT_MANAGED_CONFIG", managed)
        .env("CPLT_SESSION_SUMMARY", &path)
        .output()
        .unwrap();
    let value = summary(&path, &out, 7);
    assert_eq!(
        value["managed_layer_used"],
        true,
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        value["settings_in_effect"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("sandbox.validate")),
        "{value}"
    );
}

#[test]
fn summary_refuses_a_symlink_target() {
    use std::os::unix::fs::symlink;
    let project = common::home_temp_dir("supervisor");
    let output = common::home_temp_dir("supervisor-summary");
    let path = output.path().join("summary.json");
    let victim = output.path().join("victim");
    std::fs::write(&victim, "keep").unwrap();
    symlink(&victim, &path).unwrap();
    let (reader, _writer) = io::pipe().unwrap();
    let mut cmd = command(project.path());
    handoff(&mut cmd, reader.as_raw_fd(), libc::SIG_DFL);
    launch_args(&mut cmd, true, "exit 7", false);
    let out = cmd.env("CPLT_SESSION_SUMMARY", &path).output().unwrap();
    assert_eq!(out.status.code(), Some(7));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("the path exists and is not a regular file")
    );
    assert!(std::fs::symlink_metadata(&path).unwrap().is_symlink());
    assert_eq!(std::fs::read_to_string(victim).unwrap(), "keep");
}

#[test]
fn startup_refuses_autoreaped_children_before_reexec() {
    let dir = common::home_temp_dir("supervisor");
    let (reader, _writer) = io::pipe().unwrap();
    let mut cmd = command(dir.path());
    handoff(&mut cmd, reader.as_raw_fd(), libc::SIG_IGN);
    launch_args(&mut cmd, true, "exit 99", false);
    let out = cmd.env("CPLT_TEST_FAIL_REEXEC", "1").output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("SIGCHLD"), "{err}");
    assert!(
        !err.contains("failed self-exec") && !err.contains("CPLT_TEST_FAIL_REEXEC"),
        "{err}"
    );
}

#[test]
fn redirected_stdio_does_not_hide_a_controlling_terminal() {
    let dir = common::home_temp_dir("supervisor");
    let (reader, _writer) = io::pipe().unwrap();
    let fd = reader.as_raw_fd();
    let (mut master, mut slave) = (-1, -1);
    assert_eq!(
        unsafe {
            libc::openpty(
                &raw mut master,
                &raw mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        },
        0
    );
    let _master = unsafe { OwnedFd::from_raw_fd(master) };
    let _slave = unsafe { OwnedFd::from_raw_fd(slave) };
    let mut cmd = command(dir.path());
    handoff(&mut cmd, fd, libc::SIG_DFL);
    unsafe {
        cmd.pre_exec(move || {
            #[cfg(target_os = "macos")]
            let request = libc::TIOCSCTTY.into();
            #[cfg(target_os = "linux")]
            let request = libc::TIOCSCTTY;
            if libc::ioctl(slave, request, 0) == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        });
    }
    launch_args(&mut cmd, true, "exit 99", false);
    let out = cmd.output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("without a controlling terminal"), "{err}");
}

#[test]
fn closed_descriptor_is_not_reused_by_clean_env() {
    let dir = common::home_temp_dir("supervisor");
    let mut cmd = command(dir.path());
    cmd.arg("--supervisor-fd=3");
    unsafe {
        cmd.pre_exec(|| {
            libc::close(3);
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    launch_args(&mut cmd, true, "exit 99", false);
    let out = cmd.output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("open read-only pipe"), "{err}");
}

#[test]
fn invalid_and_nonlaunch_supervisor_arguments() {
    let dir = common::home_temp_dir("supervisor");
    let (reader, _writer) = io::pipe().unwrap();
    let flag = format!("--supervisor-fd={}", reader.as_raw_fd());
    for (args, expected) in [
        (vec!["--supervisor-fd=NaN"], "invalid value"),
        (vec!["--supervisor-fd=2"], "open read-only pipe"),
        (vec!["--supervisor-fd", "3"], "equal sign"),
        (vec![&flag, &flag], "cannot be used multiple times"),
        (vec![&flag, "--print-profile"], "only supported on launches"),
        (vec![&flag, "doctor"], "only supported on launches"),
        (vec![&flag, "--version"], "only supported on launches"),
    ] {
        let out = command(dir.path()).args(&args).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {err}");
        assert!(err.contains(expected), "{args:?}: {err}");
    }
}

#[test]
fn supervised_exec_requires_a_command_before_claiming_the_fd() {
    let dir = common::home_temp_dir("supervisor");
    let out = command(dir.path())
        .args(["--supervisor-fd=3", "exec"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("cplt exec: no command given"), "{err}");
}

#[test]
fn named_fifo_with_sole_writer() {
    use std::os::unix::ffi::OsStrExt;
    let dir = common::home_temp_dir("supervisor");
    let fifo = dir.path().join("caller.fifo");
    let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let open = |flags| {
        let fd = unsafe { libc::open(name.as_ptr(), flags | libc::O_CLOEXEC | libc::O_NONBLOCK) };
        assert!(fd >= 0, "{}", io::Error::last_os_error());
        unsafe { OwnedFd::from_raw_fd(fd) }
    };
    let reader = open(libc::O_RDONLY);
    let writer = open(libc::O_WRONLY);
    std::fs::remove_file(fifo).unwrap();
    drop(writer);
    let mut cmd = command(dir.path());
    handoff(&mut cmd, reader.as_raw_fd(), libc::SIG_DFL);
    launch_args(&mut cmd, false, "exit 99", false);
    let out = cmd.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(143),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn running_session(
    exec: bool,
    bwrap: bool,
    script: &str,
    signal: Option<i32>,
) -> serde_json::Value {
    let home = common::home_temp_dir("supervisor");
    let project = common::home_temp_dir("supervisor-project");
    let dir = project.path();
    let path = home.path().join("summary.json");
    let (reader, writer) = io::pipe().unwrap();
    let mut cmd = command(dir);
    handoff(&mut cmd, reader.as_raw_fd(), libc::SIG_DFL);
    launch_args(&mut cmd, exec, script, bwrap);
    let mut child = cmd
        .env("CPLT_SESSION_SUMMARY", &path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(reader);
    ready(&mut child);
    if let Some(sig) = signal {
        assert_eq!(unsafe { libc::kill(child.id() as i32, sig) }, 0);
    } else {
        drop(writer);
    }
    // Keep stdin open through termination: the fixture must not advance because
    // wait_with_output closed stdin. The pipe is only released during teardown.
    let out = output_before_deadline(child);
    let expected = if signal.is_some() { 7 } else { 143 };
    summary(&path, &out, expected)
}

#[test]
fn agent_reports_the_child_exit_separately() {
    let value = running_session(
        false,
        false,
        "trap 'exit 7' TERM; printf R; read -r line",
        None,
    );
    assert_eq!(value["stop_cause"], "supervisor-lost");
    assert_eq!(value["child_exit_code"], 7);
    assert!(value.get("child_signal").is_none());
}

#[test]
fn exec_reports_the_child_exit_separately() {
    let value = running_session(
        true,
        false,
        "trap 'exit 7' TERM; printf R; read -r line",
        None,
    );
    assert_eq!(value["stop_cause"], "supervisor-lost");
    assert_eq!(value["child_exit_code"], 7);
    assert!(value.get("child_signal").is_none());
}

#[test]
fn supervised_term_is_forwarded() {
    let value = running_session(
        true,
        false,
        "trap 'exit 7' TERM; printf R; read -r line",
        Some(libc::SIGTERM),
    );
    assert_eq!(value["stop_cause"], "term");
    assert_eq!(value["child_exit_code"], 7);
}

#[test]
fn supervised_hup_is_forwarded_unchanged() {
    let value = running_session(
        true,
        false,
        "trap 'exit 7' HUP; printf R; read -r line",
        Some(libc::SIGHUP),
    );
    assert_eq!(value["stop_cause"], "hup");
    assert_eq!(value["child_exit_code"], 7);
}

#[test]
fn supervised_term_resistance_escalates() {
    let value = running_session(true, false, "trap '' TERM; printf R; read -r line", None);
    assert_eq!(value["child_signal"], libc::SIGKILL);
    assert!(value.get("child_exit_code").is_none());
}

#[test]
fn flagless_term_resistance_does_not_escalate() {
    let dir = common::home_temp_dir("flagless");
    let mut cmd = command(dir.path());
    launch_args(
        &mut cmd,
        true,
        "trap 'printf T' TERM; printf R; until read -r line && [ \"$line\" = quit ]; do :; done; exit 7",
        false,
    );
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    ready(&mut child);
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
    let stdout = child.stdout.as_mut().unwrap();
    let fd = stdout.as_raw_fd();
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    assert_eq!(unsafe { libc::poll(&raw mut pfd, 1, 5000) }, 1);
    let mut byte = [0u8];
    stdout.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [b'T']);
    assert_eq!(
        unsafe { libc::poll(&raw mut pfd, 1, 2200) },
        0,
        "child must outlive supervised grace"
    );
    child.stdin.take().unwrap().write_all(b"quit\n").unwrap();
    let out = output_before_deadline(child);
    assert_eq!(
        out.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn supervised_failed_self_exec_still_observes_caller_loss() {
    if !cfg!(debug_assertions) {
        return;
    }
    let dir = common::home_temp_dir("supervisor");
    let (reader, writer) = io::pipe().unwrap();
    drop(writer);
    let mut cmd = command(dir.path());
    handoff(&mut cmd, reader.as_raw_fd(), libc::SIG_DFL);
    launch_args(&mut cmd, true, "exit 99", false);
    let out = cmd.env("CPLT_TEST_FAIL_REEXEC", "1").output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(143),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("CPLT_TEST_FAIL_REEXEC"));
}

#[test]
fn argument_after_dash_dash_is_not_claimed() {
    let dir = common::home_temp_dir("flagless");
    let mut cmd = command(dir.path());
    launch_args(&mut cmd, true, "test \"$0\" = --supervisor-fd=3", false);
    let out = cmd.arg("--supervisor-fd=3").output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn agent_receives_supervisor_flag_after_dash_dash() {
    let dir = common::home_temp_dir("flagless");
    let mut cmd = command(dir.path());
    launch_options(&mut cmd, false);
    let out = cmd
        .env("SHELL", "/bin/echo")
        .args(["--", "--supervisor-fd=3"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"--supervisor-fd=3\n");
}

#[test]
fn help_ignores_supervisor_spelling_after_dash_dash() {
    let dir = common::home_temp_dir("flagless");
    let out = command(dir.path())
        .args(["--help", "--", "--supervisor-fd=3"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("Usage:"));
}

#[test]
fn sandbox_write_grants_still_refuse_the_summary_target() {
    let dir = common::home_temp_dir("supervisor");
    let path = dir.path().join("summary.json");
    let (reader, _writer) = io::pipe().unwrap();
    let mut cmd = command(dir.path());
    handoff(&mut cmd, reader.as_raw_fd(), libc::SIG_DFL);
    launch_args(&mut cmd, true, "exit 7", false);
    let out = cmd.env("CPLT_SESSION_SUMMARY", &path).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(7), "{err}");
    assert!(
        !path.exists() && err.contains("which the sandbox can write"),
        "{err}"
    );
}

#[test]
fn caller_loss_releases_scratch_and_preserves_project_changes() {
    let dir = common::home_temp_dir("supervisor-cleanup");
    let (reader, writer) = io::pipe().unwrap();
    let mut cmd = command(dir.path());
    handoff(&mut cmd, reader.as_raw_fd(), libc::SIG_DFL);
    cmd.arg("--scratch-dir");
    launch_args(
        &mut cmd,
        true,
        r#"echo dirty > dirty; printf '%s\n' "$TMPDIR" > scratch-path; printf R; read -r line"#,
        false,
    );
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    ready(&mut child);
    let scratch_path = std::fs::read_to_string(dir.path().join("scratch-path")).unwrap();
    let scratch = Path::new(scratch_path.trim());
    assert!(
        scratch.starts_with(common::scratch_home()) && scratch.is_dir(),
        "the fixture must start with a live scratch directory"
    );
    drop(writer);
    assert_eq!(output_before_deadline(child).status.code(), Some(143));
    assert!(!scratch.exists());
    assert_eq!(
        std::fs::read_to_string(dir.path().join("dirty")).unwrap(),
        "dirty\n"
    );
}

/// A session can write in its own scratch dir, but not replace it, and not
/// touch another session's dir or the directory that holds them.
#[test]
fn a_session_cannot_change_the_scratch_base() {
    let dir = common::home_temp_dir("scratch-base");
    let base = cplt::scratch::ScratchDir::base(common::scratch_home());
    let peer = base.join("0123456789abcdef0123456789abcdef");
    std::fs::create_dir_all(&peer).unwrap();
    std::fs::set_permissions(&base, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let mut cmd = command(dir.path());
    launch_args(
        &mut cmd,
        true,
        r#"
t() { if "$@" 2>/dev/null; then echo "CHANGED: $*"; fi; }
base=${TMPDIR%/*}; peer=$base/0123456789abcdef0123456789abcdef
echo ok > "$TMPDIR/own" && echo "own write"
t mkdir "$peer/bin"
t ln -s /nonexistent "$peer/git"
t mv "$peer" "$TMPDIR/peer"
t rmdir "$peer"
t mkdir "$base/new"
t mv "$TMPDIR" "$base/moved"
t mv "$base" "$base.old"
echo done
"#,
        false,
    );
    let out = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let ctx = format!("{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
    assert!(
        stdout.contains("own write") && stdout.contains("done"),
        "{ctx}"
    );
    assert!(!stdout.contains("CHANGED"), "{ctx}");
    assert!(peer.is_dir(), "{ctx}");
}

/// Tools expect a writable `~/.cache`, and Landlock can only grant one that
/// exists, so a launch in a new home creates it.
#[cfg(target_os = "linux")]
#[test]
fn a_new_home_gets_a_writable_cache_dir() {
    let dir = common::home_temp_dir("new-home");
    let home = common::home_temp_dir("new-home-home");
    let mut cmd = command(dir.path());
    cmd.env("HOME", home.path());
    launch_args(&mut cmd, true, "echo ok > ~/.cache/probe", false);
    let out = cmd.output().unwrap();
    assert!(
        home.path().join(".cache/probe").is_file(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn check_supervisor_reader_identity(bwrap: bool) {
    use std::os::unix::fs::MetadataExt;
    let dir = common::home_temp_dir("supervisor");
    let (reader, _writer) = io::pipe().unwrap();
    let fd = reader.as_raw_fd();
    let meta = std::fs::File::from(reader.as_fd().try_clone_to_owned().unwrap())
        .metadata()
        .unwrap();
    // fstat the process's own descriptors: /proc is not readable under plain
    // Landlock, and an fd number can be reused without leaking the pipe.
    let script = format!(
        r#"
    my $limit = POSIX::sysconf(POSIX::_SC_OPEN_MAX());
    die "cannot determine fd limit: $!" unless $limit > 0;
    for my $fd (0 .. $limit - 1) {{
        my @st = POSIX::fstat($fd);
        if (!@st) {{
            die "fstat($fd): $!" if $fd == 0 || $! != EBADF;
            next;
        }}
        die "supervisor pipe inherited at fd $fd" if $st[0] == {} && $st[1] == {};
    }}
    exit 7;
"#,
        meta.dev(),
        meta.ino()
    );
    let mut cmd = command(dir.path());
    handoff(&mut cmd, fd, libc::SIG_DFL);
    launch_options(&mut cmd, bwrap);
    cmd.args([
        "exec",
        "--",
        "/usr/bin/perl",
        "-MPOSIX",
        "-MErrno=EBADF",
        "-e",
        &script,
    ]);
    let out = cmd.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn supervisor_reader_identity_is_absent_in_direct_agent() {
    check_supervisor_reader_identity(false);
}

#[cfg(target_os = "linux")]
#[test]
fn supervisor_reader_identity_is_absent_in_bubblewrap_agent() {
    require_sandbox!();
    check_supervisor_reader_identity(true);
}

#[cfg(target_os = "linux")]
#[test]
fn real_bubblewrap_reports_its_direct_supervisor() {
    require_sandbox!();
    let value = running_session(true, true, "printf R; read -r line", None);
    assert_eq!(value["child_status_source"], "bubblewrap-supervisor");
    assert_eq!(value["stop_cause"], "supervisor-lost");
    assert!(value.get("child_signal").is_some() || value.get("child_exit_code").is_some());
}
