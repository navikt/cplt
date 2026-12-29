//! TERM and HUP before an ordinary launch reaches its agent (#1338): cplt
//! cleans up and still ends by the signal.

#![cfg(any(target_os = "macos", target_os = "linux"))]

mod common;

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const SIGNALS: [i32; 2] = [libc::SIGTERM, libc::SIGHUP];
/// Marks that the agent ran; the project is writable inside the sandbox.
const AGENT: &str = ": > ran; exit 7";

struct Fixture {
    home: tempfile::TempDir,
    project: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let home = common::home_temp_dir("early-stop");
        let project = home.path().join("project");
        std::fs::create_dir(&project).unwrap();
        assert!(common::git_ok(&project, &["init", "-q"]));
        Self { home, project }
    }

    fn configure(&self, text: &str) {
        let dir = self.home.path().join(".config/cplt");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.toml"), text).unwrap();
    }

    fn command(&self, yes: bool) -> Command {
        let mut cmd = common::cplt_local(self.home.path(), &self.project);
        cmd.env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("SHELL", "/bin/sh")
            .args([
                "--no-validate",
                "--no-proxy",
                "--no-gh-guard",
                "--no-git-guard",
                "--no-quiet",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        // `cplt exec` does not ask unless told to.
        cmd.arg(if yes { "--yes" } else { "--no-yes" });
        if cfg!(target_os = "linux") {
            cmd.arg("--no-bubblewrap");
        }
        cmd
    }

    fn launch(&self, exec: bool, yes: bool) -> Command {
        let mut cmd = self.command(yes);
        if exec {
            cmd.args(["exec", "--", "/bin/sh", "-c", AGENT]);
        } else {
            cmd.args(["--agent", "shell", "--", "-c", AGENT]);
        }
        cmd
    }

    fn scratch_dirs(&self) -> usize {
        std::fs::read_dir(self.home.path().join(".cplt-scratch"))
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().is_dir())
            .count()
    }

    fn assert_stopped(&self, status: ExitStatus, sig: i32, stage: &str) {
        assert_eq!(status.signal(), Some(sig), "{stage}: {status}");
        assert_eq!(self.scratch_dirs(), 0, "{stage}: scratch left behind");
        assert!(!self.project.join("ran").exists(), "{stage}: agent ran");
    }
}

fn wait_until(what: &str, child: &mut Child, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        let status = child.try_wait().unwrap();
        if status.is_some() || Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("no {what}; cplt status: {status:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn wait_exit(child: &mut Child) -> ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("cplt did not stop");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn kill(child: &Child, sig: i32) {
    assert_eq!(unsafe { libc::kill(child.id() as i32, sig) }, 0);
}

/// Stops cplt while it prints the launch summary, after setup and before the
/// prompt. The configured names make the summary larger than a pipe, so cplt
/// is still writing it when the signal arrives.
fn stop_in_summary(f: &Fixture, exec: bool, yes: bool, sig: i32) -> ExitStatus {
    let names: Vec<_> = (0..4000)
        .map(|i| format!("\"CPLT_EARLY_STOP_TEST_{i}\""))
        .collect();
    f.configure(&format!(
        "[sandbox]\nbrief = true\nagents_md = true\npass_env = [{}]\n",
        names.join(",")
    ));
    let mut child = f.launch(exec, yes).stderr(Stdio::piped()).spawn().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let mut text = Vec::new();
    let mut byte = [0u8];
    while !text.ends_with(b"CPLT_EARLY_STOP_TEST_") {
        if stderr.read(&mut byte).unwrap() == 0 {
            let _ = child.wait();
            panic!("no summary: {}", String::from_utf8_lossy(&text));
        }
        text.push(byte[0]);
    }
    assert_eq!(f.scratch_dirs(), 1);
    kill(&child, sig);
    let drain = std::thread::spawn(move || io::copy(&mut stderr, &mut io::sink()));
    let status = wait_exit(&mut child);
    drain.join().unwrap().unwrap();
    status
}

#[test]
fn stop_before_the_prompt_cleans_up() {
    for exec in [false, true] {
        for sig in SIGNALS {
            let f = Fixture::new();
            let status = stop_in_summary(&f, exec, false, sig);
            f.assert_stopped(status, sig, &format!("exec={exec} signal={sig}"));
        }
    }
}

/// `--yes` skips the prompt, so nothing there notices the stop.
#[test]
fn stop_with_yes_does_not_write_the_project_brief() {
    for sig in SIGNALS {
        let f = Fixture::new();
        let status = stop_in_summary(&f, false, true, sig);
        f.assert_stopped(status, sig, &format!("signal={sig}"));
        assert!(!f.project.join("AGENTS.md").exists());
    }
    // Control: the same setting writes it when nothing stops the launch.
    if common::sandbox_usable() {
        let f = Fixture::new();
        f.configure("[sandbox]\nbrief = true\nagents_md = true\n");
        let out = f.launch(false, true).output().unwrap();
        assert_eq!(out.status.code(), Some(7), "{out:?}");
        assert!(f.project.join("AGENTS.md").exists());
    }
}

struct Prompt {
    child: Child,
    master: std::fs::File,
    text: String,
}

/// Launch on a terminal of its own and wait for the confirmation prompt.
fn at_prompt(f: &Fixture, exec: bool, ignore_hup: bool) -> Prompt {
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
    let master = unsafe { std::fs::File::from_raw_fd(master) };
    let slave = unsafe { OwnedFd::from_raw_fd(slave) };
    let tty = slave.as_raw_fd();
    unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    let mut cmd = f.launch(exec, false);
    cmd.stdin(slave.try_clone().unwrap())
        .stderr(slave.try_clone().unwrap());
    unsafe {
        cmd.pre_exec(move || {
            #[cfg(target_os = "macos")]
            let request = libc::TIOCSCTTY.into();
            #[cfg(target_os = "linux")]
            let request = libc::TIOCSCTTY;
            if libc::setsid() < 0
                || libc::ioctl(tty, request, 0) != 0
                || (ignore_hup && libc::signal(libc::SIGHUP, libc::SIG_IGN) == libc::SIG_ERR)
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = cmd.spawn().unwrap();
    drop(cmd);
    let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
    assert_eq!(
        unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
        0
    );
    let mut p = Prompt {
        child,
        master,
        text: String::new(),
    };
    let (child, master, text) = (&mut p.child, &mut p.master, &mut p.text);
    wait_until("confirmation prompt", child, || {
        read_some(master, text);
        text.contains("[y/N]")
    });
    assert_eq!(f.scratch_dirs(), 1);
    // Let cplt get from printing the prompt to reading the answer.
    std::thread::sleep(Duration::from_millis(200));
    p
}

fn read_some(master: &mut std::fs::File, text: &mut String) {
    let mut buf = [0u8; 4096];
    while let Ok(n @ 1..) = master.read(&mut buf) {
        text.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
}

impl Prompt {
    fn answer(&mut self, keys: &str) -> ExitStatus {
        self.master.write_all(keys.as_bytes()).unwrap();
        self.exit()
    }

    /// Reads the terminal meanwhile: macOS holds an exiting process until its
    /// terminal output is read.
    fn exit(&mut self) -> ExitStatus {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            read_some(&mut self.master, &mut self.text);
            if let Some(status) = self.child.try_wait().unwrap() {
                read_some(&mut self.master, &mut self.text);
                return status;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        panic!("cplt did not stop: {}", self.text);
    }
}

#[test]
fn stop_at_the_prompt_cleans_up() {
    for exec in [false, true] {
        for sig in SIGNALS {
            let f = Fixture::new();
            let mut p = at_prompt(&f, exec, false);
            kill(&p.child, sig);
            let status = p.exit();
            f.assert_stopped(status, sig, &format!("exec={exec} signal={sig}"));
        }
    }
}

#[test]
fn ignored_hup_stays_ignored_at_the_prompt() {
    let f = Fixture::new();
    let mut p = at_prompt(&f, false, true);
    kill(&p.child, libc::SIGHUP);
    std::thread::sleep(Duration::from_millis(500));
    assert!(p.child.try_wait().unwrap().is_none(), "HUP ended cplt");
    kill(&p.child, libc::SIGTERM);
    let status = p.exit();
    f.assert_stopped(status, libc::SIGTERM, "after ignored HUP");
}

#[test]
fn prompt_answers_and_ctrl_c_are_unchanged() {
    let f = Fixture::new();
    let status = at_prompt(&f, false, false).answer("\x03");
    assert_eq!(status.signal(), Some(libc::SIGINT), "{status}");

    let f = Fixture::new();
    let mut p = at_prompt(&f, false, false);
    let status = p.answer("n\n");
    assert_eq!(status.code(), Some(1), "{}", p.text);
    assert!(p.text.contains("Aborted by user"), "{}", p.text);
    assert_eq!(f.scratch_dirs(), 0);

    if common::sandbox_usable() {
        let f = Fixture::new();
        let mut p = at_prompt(&f, false, false);
        let status = p.answer("y\n");
        assert_eq!(status.code(), Some(7), "{}", p.text);
        assert!(f.project.join("ran").exists());
    }
}

/// Copilot's runtime check is the longest step between the answer and the
/// agent, and runs a child of its own.
#[test]
fn stop_between_the_prompt_and_the_agent_cleans_up() {
    for sig in SIGNALS {
        let f = Fixture::new();
        let marker = f.home.path().join("probe-pid");
        let fake = common::fake_agent(
            "copilot",
            &format!(
                // Ends with the fixture if cplt does not end it.
                "echo $$ > '{0}.new' && mv '{0}.new' '{0}'\nwhile [ -e '{0}' ]; do /bin/sleep 1; done\n",
                marker.display()
            ),
        );
        let mut cmd = f.command(true);
        let mut child = cmd
            .args(["--agent", "copilot"])
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", fake.path().display()),
            )
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        wait_until("runtime check", &mut child, || marker.exists());
        assert_eq!(f.scratch_dirs(), 1);
        let probe: i32 = std::fs::read_to_string(&marker)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        kill(&child, sig);
        let status = wait_exit(&mut child);
        f.assert_stopped(status, sig, &format!("signal={sig}"));
        assert_ne!(
            unsafe { libc::kill(probe, 0) },
            0,
            "the runtime check still runs"
        );
    }
}

/// `cleanup_stale_pnpm_shadows` takes this lock on every launch.
#[test]
fn stop_while_waiting_for_the_pnpm_shadow_lock_cleans_up() {
    for sig in SIGNALS {
        let f = Fixture::new();
        let base = f.home.path().join(".cplt-pnpm-shadow");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&base)
            .unwrap();
        let lock = std::fs::File::open(&base).unwrap();
        assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
        let mut child = f.launch(false, true).stderr(Stdio::null()).spawn().unwrap();
        wait_until("scratch directory", &mut child, || f.scratch_dirs() == 1);
        // Let cplt get from there to the lock.
        std::thread::sleep(Duration::from_millis(300));
        kill(&child, sig);
        let status = wait_exit(&mut child);
        f.assert_stopped(status, sig, &format!("signal={sig}"));
    }
}

/// A FIFO as config file: cplt reads it until the returned end is closed.
fn blocked_on_config(f: &Fixture) -> (Child, std::fs::File) {
    f.configure("");
    let path = f.home.path().join(".config/cplt/config.toml");
    std::fs::remove_file(&path).unwrap();
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let mut child = f.launch(false, true).stderr(Stdio::null()).spawn().unwrap();
    let mut writer = None;
    wait_until("config read", &mut child, || {
        writer = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)
            .ok();
        writer.is_some()
    });
    (child, writer.unwrap())
}

#[test]
fn second_stop_ends_a_blocked_setup_step() {
    for sig in SIGNALS {
        let f = Fixture::new();
        let (mut child, _writer) = blocked_on_config(&f);
        kill(&child, sig);
        std::thread::sleep(Duration::from_millis(1500));
        assert!(child.try_wait().unwrap().is_none(), "the first stop waits");
        let second = libc::SIGTERM + libc::SIGHUP - sig;
        kill(&child, second);
        assert_eq!(wait_exit(&mut child).signal(), Some(second));
    }
}

/// `timeout` and a closing terminal can send two stops at nearly the same time.
#[test]
fn repeated_stop_does_not_skip_the_cleanup() {
    for sig in SIGNALS {
        let f = Fixture::new();
        let (mut child, writer) = blocked_on_config(&f);
        kill(&child, sig);
        std::thread::sleep(Duration::from_millis(100));
        kill(&child, libc::SIGTERM + libc::SIGHUP - sig);
        std::thread::sleep(Duration::from_millis(100));
        // Not earlier: a stop can interrupt cplt's open, which then runs again.
        std::fs::remove_file(f.home.path().join(".config/cplt/config.toml")).unwrap();
        drop(writer);
        let status = wait_exit(&mut child);
        f.assert_stopped(status, sig, &format!("signal={sig}"));
    }
}

/// Once the agent runs, its status is cplt's status, also after a stop.
#[test]
fn stop_after_launch_keeps_the_exit_code() {
    require_sandbox!();
    for sig in SIGNALS {
        let f = Fixture::new();
        let mut cmd = f.command(true);
        let mut child = cmd
            .args([
                "exec",
                "--",
                "/bin/sh",
                "-c",
                ": > ran; while [ -e ran ]; do /bin/sleep 1; done",
            ])
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let ran = f.project.join("ran");
        wait_until("agent", &mut child, || ran.exists());
        kill(&child, sig);
        let status = wait_exit(&mut child);
        assert_eq!(status.code(), Some(128 + sig), "{status}");
        assert_eq!(f.scratch_dirs(), 0);
    }
}

/// The second stop that ends a blocked setup must not end a running agent.
#[test]
fn second_stop_after_launch_is_ignored() {
    require_sandbox!();
    let f = Fixture::new();
    let mut child = f
        .command(true)
        .args([
            "exec",
            "--",
            "/bin/sh",
            "-c",
            "trap ': > stopped' TERM; : > ran; while [ -e ran ]; do /bin/sleep 0.1; done; exit 7",
        ])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let (ran, stopped) = (f.project.join("ran"), f.project.join("stopped"));
    wait_until("agent", &mut child, || ran.exists());
    kill(&child, libc::SIGTERM);
    wait_until("forwarded stop", &mut child, || stopped.exists());
    std::thread::sleep(Duration::from_millis(1500));
    kill(&child, libc::SIGTERM);
    std::thread::sleep(Duration::from_millis(200));
    std::fs::remove_file(&ran).unwrap();
    assert_eq!(wait_exit(&mut child).code(), Some(7));
    assert_eq!(f.scratch_dirs(), 0);
}
