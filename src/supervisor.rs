//! Opt-in caller liveness. Only the synchronous owner of a child may signal it.

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, ExitStatus, Output};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicI32, Ordering::SeqCst};
use std::time::{Duration, Instant};

const LOST: i32 = 256;
const FAILED: i32 = 257;
const CAUSE: i32 = 511;
const ATTEMPT: i32 = 512;
const RETIRED: i32 = 1024;
const STATUS_INTERVAL_MS: i32 = 25;
const GRACE: Duration = Duration::from_secs(2);

static STATE: AtomicI32 = AtomicI32::new(0);
// The signal handler may run until process exit. Never recycle either endpoint.
static STOP: OnceLock<(UnixStream, UnixStream)> = OnceLock::new();
static WAKE: AtomicI32 = AtomicI32::new(-1);

pub fn active() -> bool {
    STOP.get().is_some()
}

fn stat(fd: RawFd) -> io::Result<libc::stat> {
    let mut st = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &raw mut st) } == 0 {
        Ok(st)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Check and seal a descriptor transferred by the caller, before allocating pipes.
pub fn validate_reader(fd: RawFd, env_fd: Option<RawFd>) -> io::Result<()> {
    let invalid = || {
        io::Error::other(
            "--supervisor-fd must name an open read-only pipe or FIFO above fd 2, distinct from the environment pipe",
        )
    };
    if env_fd == Some(fd) {
        return Err(io::Error::other(
            "--supervisor-fd must not reuse the environment pipe descriptor",
        ));
    }
    if fd < 3 {
        return Err(invalid());
    }
    let st = stat(fd).map_err(|_| invalid())?;
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    #[cfg(target_os = "linux")]
    let path_only = flags & libc::O_PATH != 0;
    #[cfg(target_os = "macos")]
    let path_only = false;
    if flags < 0
        || flags & libc::O_ACCMODE != libc::O_RDONLY
        || path_only
        || st.st_mode & libc::S_IFMT != libc::S_IFIFO
        || env_fd
            .and_then(|fd| stat(fd).ok())
            .is_some_and(|env| (env.st_dev, env.st_ino) == (st.st_dev, st.st_ino))
    {
        return Err(invalid());
    }
    set_inheritable(fd, false)
}

pub(crate) fn set_inheritable(fd: RawFd, inherit: bool) -> io::Result<()> {
    if unsafe {
        libc::fcntl(
            fd,
            libc::F_SETFD,
            if inherit { 0 } else { libc::FD_CLOEXEC },
        )
    } == 0
    {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn check_startup() -> io::Result<()> {
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), &raw mut action) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // Autoreap would allow PID reuse before the child owner can disarm signals.
    if action.sa_sigaction == libc::SIG_IGN || action.sa_flags & libc::SA_NOCLDWAIT != 0 {
        return Err(io::Error::other(
            "--supervisor-fd requires a waitable child (SIGCHLD must not be ignored or use SA_NOCLDWAIT)",
        ));
    }
    loop {
        let fd = unsafe {
            libc::open(
                c"/dev/tty".as_ptr(),
                libc::O_RDONLY | libc::O_NOCTTY | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if fd >= 0 {
            unsafe { libc::close(fd) };
            return Err(io::Error::other(
                "--supervisor-fd requires a session without a controlling terminal",
            ));
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => {}
            Some(libc::ENXIO) => return Ok(()),
            _ => {
                return Err(io::Error::other(format!(
                    "cannot verify absence of a controlling terminal: {err}"
                )));
            }
        }
    }
}

pub struct Watcher {
    shutdown: UnixStream,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Watcher {
    fn drop(&mut self) {
        let _ = self.shutdown.shutdown(std::net::Shutdown::Write);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Watcher {
    pub fn install() -> io::Result<()> {
        let (read, write) = UnixStream::pair()?;
        write.set_nonblocking(true)?;
        let fd = write.as_raw_fd();
        STOP.set((read, write))
            .map_err(|_| io::Error::other("supervision is already installed"))?;
        WAKE.store(fd, SeqCst);
        crate::sandbox::install_supervised_signal_forwarding()
    }

    pub fn start(reader: OwnedFd) -> io::Result<Option<Self>> {
        let fd = reader.as_raw_fd();
        nonblocking(fd)?;
        if !drain(fd) || cause() != 0 {
            return Ok(None);
        }
        let (shutdown, wake) = UnixStream::pair()?;
        let thread = std::thread::Builder::new().spawn(move || {
            let mut fds = [
                pollfd(wake.as_raw_fd(), libc::POLLIN),
                pollfd(fd, libc::POLLIN),
            ];
            loop {
                match poll(&mut fds, -1) {
                    Ok(_) if fds[0].revents != 0 => break,
                    Ok(_) => {
                        if !drain(reader.as_raw_fd()) {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        watcher_failed(e);
                        break;
                    }
                }
            }
        })?;
        Ok(Some(Self {
            shutdown,
            thread: Some(thread),
        }))
    }
}

fn watcher_failed(e: io::Error) {
    record(FAILED);
    crate::ui::error(&format!("Error watching --supervisor-fd: {e}"));
}

/// A continuously writing caller must not starve shutdown, including at startup.
fn drain(fd: RawFd) -> bool {
    drain_with(fd, || record(LOST))
}

fn drain_with(fd: RawFd, eof: impl FnOnce()) -> bool {
    let mut buf = [0u8; 4096];
    for _ in 0..16 {
        match unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) } {
            0 => {
                eof();
                return false;
            }
            n if n > 0 => {}
            _ => {
                let err = io::Error::last_os_error();
                match err.kind() {
                    io::ErrorKind::Interrupted => {}
                    io::ErrorKind::WouldBlock => return true,
                    _ => {
                        watcher_failed(err);
                        return false;
                    }
                }
            }
        }
    }
    true
}

pub(crate) extern "C" fn record_signal(signal: i32) {
    record(signal);
}

fn record(cause: i32) {
    if STATE
        .fetch_update(SeqCst, SeqCst, |state| {
            (state & (RETIRED | CAUSE) == 0).then_some(state | cause)
        })
        .is_ok()
    {
        // Only the winning stop writes. A successful byte stays queued; EINTR
        // must not leave a setup wait asleep. Preserve the interrupted errno.
        unsafe {
            #[cfg(target_os = "macos")]
            let errno = libc::__error();
            #[cfg(target_os = "linux")]
            let errno = libc::__errno_location();
            let saved = *errno;
            let byte = 1u8;
            while libc::write(WAKE.load(SeqCst), (&raw const byte).cast(), 1) < 0
                && *errno == libc::EINTR
            {}
            *errno = saved;
        }
    }
}

fn cause() -> i32 {
    STATE.load(SeqCst) & CAUSE
}

pub(crate) fn caller_lost() -> bool {
    cause() == LOST
}

pub(crate) fn authorize<T>(attempt: impl FnOnce() -> T) -> Option<T> {
    STATE.compare_exchange(0, ATTEMPT, SeqCst, SeqCst).ok()?;
    let result = attempt();
    STATE.fetch_and(!ATTEMPT, SeqCst);
    Some(result)
}

/// Authorize one setup spawn against the same stop state as the agent spawn.
/// The caller owns waiting for the child and must not treat it as the agent.
pub fn spawn_setup_child(cmd: &mut std::process::Command) -> io::Result<Child> {
    if active() {
        authorize(|| cmd.spawn()).ok_or_else(cancelled)?
    } else {
        cmd.spawn()
    }
}

fn cancelled() -> io::Error {
    io::Error::other(if active() {
        "supervised launch cancelled"
    } else {
        "launch cancelled"
    })
}

pub fn stop_exit_code() -> Option<u8> {
    match cause() {
        0 => None,
        LOST => Some(143),
        FAILED => Some(1),
        sig => Some((128 + sig) as u8),
    }
}

/// Err once a stop has cancelled the launch, supervised or not.
pub fn checkpoint() -> io::Result<()> {
    if crate::sandbox::stop_exit_code().is_none() {
        Ok(())
    } else {
        Err(cancelled())
    }
}

pub fn finish() -> (Option<u8>, Option<&'static str>) {
    STATE.fetch_or(RETIRED, SeqCst);
    let reason = match cause() {
        LOST => Some("supervisor-lost"),
        FAILED => Some("supervisor-error"),
        libc::SIGTERM => Some("term"),
        libc::SIGHUP => Some("hup"),
        _ => None,
    };
    (stop_exit_code(), reason)
}

fn stop_fd() -> RawFd {
    STOP.get().map_or(-1, |(read, _)| read.as_raw_fd())
}

fn pollfd(fd: RawFd, events: i16) -> libc::pollfd {
    libc::pollfd {
        fd,
        events,
        revents: 0,
    }
}

fn poll(fds: &mut [libc::pollfd], ms: i32) -> io::Result<i32> {
    #[cfg(test)]
    test_hooks::on_poll(fds);
    let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n)
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn poll_setup(fd: RawFd, events: i16, ms: i32) -> io::Result<i32> {
    checkpoint()?;
    let result = poll(
        &mut [pollfd(stop_fd(), libc::POLLIN), pollfd(fd, events)],
        ms,
    );
    checkpoint()?;
    result
}

/// Use nonblocking reads when a setup child can leave a pipe open in a descendant.
pub fn nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn exited(pid: i32) -> io::Result<bool> {
    loop {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &raw mut info,
                libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
            )
        } == 0
        {
            return Ok(unsafe { info.si_pid() } != 0);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// `WNOWAIT` reserves the child's PID until the sole signal owner retires it.
pub(crate) fn wait(
    mut child: Child,
    final_target: bool,
    failed_setup: bool,
) -> io::Result<ExitStatus> {
    let pid = child.id() as i32;
    let mut deadline = None;
    let mut killed = false;
    loop {
        let now = Instant::now();
        match exited(pid) {
            Ok(true) => {
                if final_target {
                    STATE.fetch_or(RETIRED, SeqCst);
                    #[cfg(test)]
                    test_hooks::before_reap();
                }
                return child.wait();
            }
            Err(e) => {
                record(FAILED);
                if final_target {
                    STATE.fetch_or(RETIRED, SeqCst);
                }
                return Err(e);
            }
            Ok(false) => {}
        }
        let stop = cause();
        if stop != 0 && deadline.is_none() && !killed {
            deadline = Some(Instant::now() + GRACE);
            let sig = if stop == LOST || stop == FAILED {
                libc::SIGTERM
            } else {
                stop
            };
            signal_owned_child(pid, sig);
        } else if !killed && deadline.is_some_and(|d| now >= d) {
            // `exited` just checked the waitable PID without reaping it.
            signal_owned_child(pid, libc::SIGKILL);
            killed = true;
        } else if stop == 0 && failed_setup && !killed {
            // A failed setup may already need disposal. Order that decision
            // against a stop, so a stop that won still gets its grace period.
            killed = authorize(|| signal_owned_child(pid, libc::SIGKILL)).is_some();
        }
        let ms = deadline
            .filter(|_| !killed)
            .map_or(STATUS_INTERVAL_MS, |d| {
                (d.saturating_duration_since(Instant::now()).as_millis() as i32)
                    .clamp(1, STATUS_INTERVAL_MS)
            });
        let _ = poll(
            &mut [child_wait_fd(stop_fd(), deadline.is_some() || killed)],
            ms,
        );
    }
}

fn signal_owned_child(pid: i32, sig: i32) {
    #[cfg(test)]
    test_hooks::SIGNALS.with(|signals| signals.borrow_mut().push(sig));
    if unsafe { libc::kill(pid, sig) } != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            crate::ui::warn(&format!(
                "Could not send signal {sig} to the sandbox child: {err}"
            ));
        }
    }
}

fn child_wait_fd(stop: RawFd, stop_sent: bool) -> libc::pollfd {
    // The stop fd stays readable forever. Once latched it cannot wake us
    // with new information; parking on it during grace would busy-loop.
    pollfd(if stop_sent { -1 } else { stop }, libc::POLLIN)
}

pub(crate) fn status_code(status: ExitStatus) -> u8 {
    status
        .code()
        .unwrap_or_else(|| status.signal().map_or(1, |s| 128 + s)) as u8
}

/// Capture a startup helper without waiting indefinitely on its pipes or exit.
/// Only this caller owns the probe; a lost wait is never followed by a kill.
pub(crate) fn helper_output(mut child: Child, mut input: &[u8]) -> io::Result<Output> {
    let mut stdin = child.stdin.take();
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let mut out = Output {
        status: ExitStatus::from_raw(0),
        stdout: Vec::new(),
        stderr: Vec::new(),
    };
    let mut wait_owned = true;
    let result = (|| {
        for fd in [
            stdin.as_ref().map(AsRawFd::as_raw_fd),
            stdout.as_ref().map(AsRawFd::as_raw_fd),
            stderr.as_ref().map(AsRawFd::as_raw_fd),
        ]
        .into_iter()
        .flatten()
        {
            nonblocking(fd)?;
        }
        loop {
            checkpoint()?;
            if input.is_empty() {
                stdin.take();
            }
            if stdin.is_none() && stdout.is_none() && stderr.is_none() {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        out.status = status;
                        return Ok(out);
                    }
                    Ok(None) => {}
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        wait_owned = false;
                        return Err(e);
                    }
                }
            }
            let mut fds = [
                pollfd(stop_fd(), libc::POLLIN),
                pollfd(stdin.as_ref().map_or(-1, AsRawFd::as_raw_fd), libc::POLLOUT),
                pollfd(stdout.as_ref().map_or(-1, AsRawFd::as_raw_fd), libc::POLLIN),
                pollfd(stderr.as_ref().map_or(-1, AsRawFd::as_raw_fd), libc::POLLIN),
            ];
            let ms = if fds[1..].iter().any(|fd| fd.fd >= 0) {
                -1
            } else {
                STATUS_INTERVAL_MS
            };
            match poll(&mut fds, ms) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => {
                    result?;
                }
            }
            checkpoint()?;
            if fds[1].revents != 0
                && let Some(pipe) = &mut stdin
            {
                match pipe.write(input) {
                    Ok(n) => input = &input[n..],
                    Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                        stdin.take();
                    }
                    Err(e) if retry_io(&e) => {}
                    Err(e) => return Err(e),
                }
            }
            if fds[2].revents != 0 {
                capture(&mut stdout, &mut out.stdout)?;
            }
            if fds[3].revents != 0 {
                capture(&mut stderr, &mut out.stderr)?;
            }
        }
    })();
    drop((stdin, stdout, stderr));
    if result.is_err()
        && wait_owned
        && let Ok(done) = exited(child.id() as i32)
    {
        if !done {
            let _ = child.kill();
        }
        child.wait()?;
    }
    result
}

fn retry_io(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
    )
}

fn capture(pipe: &mut Option<impl Read>, output: &mut Vec<u8>) -> io::Result<()> {
    let mut buf = [0; 8192];
    if let Some(reader) = pipe {
        match reader.read(&mut buf) {
            Ok(0) => {
                pipe.take();
            }
            Ok(n) => output.extend_from_slice(&buf[..n]),
            Err(e) if retry_io(&e) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod test_hooks {
    use super::*;
    use std::cell::RefCell;

    type PollHook = Box<dyn FnMut(&[libc::pollfd])>;

    thread_local! {
        pub(super) static SIGNALS: RefCell<Vec<i32>> = const { RefCell::new(Vec::new()) };
        pub(super) static REAP: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
        pub(crate) static POLL: RefCell<Option<PollHook>> = const { RefCell::new(None) };
    }

    pub(super) fn on_poll(fds: &[libc::pollfd]) {
        POLL.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook(fds);
            }
        });
    }

    pub(super) fn before_reap() {
        REAP.with(|hook| {
            if let Some(hook) = hook.take() {
                hook();
            }
        });
    }

    pub(crate) fn lose_caller() {
        record(LOST);
    }

    #[allow(clippy::disallowed_methods)] // Re-exec the test binary to isolate signals and state.
    pub(crate) fn isolated(name: &str, test: impl FnOnce()) {
        const CASE: &str = "CPLT_SUPERVISOR_UNIT_TEST";
        if std::env::var(CASE).as_deref() == Ok(name) {
            unsafe { libc::alarm(12) };
            Watcher::install().unwrap();
            test();
            return;
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CASE, name)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_STATE_HOME")
            .env_remove("XDG_CACHE_HOME")
            .output()
            .unwrap();
        assert!(
            out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
            "{name}: {}\n{}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::test_hooks::*;
    use super::*;
    use std::os::fd::FromRawFd;
    use std::process::Stdio;

    #[test]
    #[allow(clippy::disallowed_methods)] // The fixture deliberately names an absent test executable.
    fn caller_loss_refuses_setup_spawn() {
        isolated("supervisor::tests::caller_loss_refuses_setup_spawn", || {
            let dir = tempfile::tempdir().unwrap();
            let mut cmd = std::process::Command::new(dir.path().join("absent"));
            lose_caller();
            let error = spawn_setup_child(&mut cmd).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Other);
        });
    }

    #[test]
    fn claim_rejects_the_pipe_write_end() {
        let (_read, write) = io::pipe().unwrap();
        assert!(validate_reader(write.as_raw_fd(), None).is_err());
    }

    #[test]
    fn claim_rejects_a_read_only_regular_file() {
        let file = std::fs::File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
        assert!(validate_reader(file.as_raw_fd(), None).is_err());
    }

    #[test]
    fn claim_rejects_the_environment_pipe_itself() {
        let (read, _write) = io::pipe().unwrap();
        let fd = read.as_raw_fd();
        assert_eq!(
            validate_reader(fd, Some(fd)).unwrap_err().to_string(),
            "--supervisor-fd must not reuse the environment pipe descriptor"
        );
    }

    #[test]
    fn claim_rejects_an_environment_pipe_alias() {
        let (read, _write) = io::pipe().unwrap();
        let alias = read.try_clone().unwrap();
        assert_ne!(read.as_raw_fd(), alias.as_raw_fd());
        validate_reader(read.as_raw_fd(), None).unwrap();
        assert!(validate_reader(read.as_raw_fd(), Some(alias.as_raw_fd())).is_err());
    }

    fn open_fifo(flags: libc::c_int) -> OwnedFd {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let name = std::ffi::CString::new(dir.path().join("fifo").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let fd = unsafe { libc::open(name.as_ptr(), flags | libc::O_CLOEXEC | libc::O_NONBLOCK) };
        assert!(fd >= 0, "{}", io::Error::last_os_error());
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    #[test]
    fn claim_rejects_a_read_write_fifo() {
        let fd = open_fifo(libc::O_RDWR);
        assert!(validate_reader(fd.as_raw_fd(), None).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn claim_rejects_a_path_only_fifo() {
        let fd = open_fifo(libc::O_PATH);
        assert!(validate_reader(fd.as_raw_fd(), None).is_err());
    }

    #[test]
    fn a_perpetually_readable_descriptor_does_not_starve_shutdown() {
        isolated(
            "supervisor::tests::a_perpetually_readable_descriptor_does_not_starve_shutdown",
            || {
                let data = std::fs::File::open("/dev/zero").unwrap();
                assert!(drain(data.as_raw_fd()), "bytes must not count as EOF");
                assert_eq!(stop_exit_code(), None);
            },
        );
    }

    #[test]
    fn watcher_failure_records_a_failed_stop() {
        isolated(
            "supervisor::tests::watcher_failure_records_a_failed_stop",
            || {
                assert!(!drain(-1));
                assert_eq!(finish(), (Some(1), Some("supervisor-error")));
            },
        );
    }

    #[test]
    fn watcher_joins_while_the_writer_is_alive_and_flooding() {
        isolated(
            "supervisor::tests::watcher_joins_while_the_writer_is_alive_and_flooding",
            || {
                let (read, mut write) = io::pipe().unwrap();
                let _read_guard = read.try_clone().unwrap();
                nonblocking(write.as_raw_fd()).unwrap();
                let watcher = Watcher::start(read.into()).unwrap().unwrap();
                let (sent, received) = std::sync::mpsc::channel();
                let keep_writing = std::sync::atomic::AtomicBool::new(true);
                std::thread::scope(|scope| {
                    scope.spawn(|| {
                        write.write_all(&[0; 512]).unwrap();
                        sent.send(()).unwrap();
                        while keep_writing.load(SeqCst) {
                            let _ = write.write(&[0; 4096]);
                        }
                    });
                    received.recv().unwrap();
                    drop(watcher);
                    keep_writing.store(false, SeqCst);
                });
                assert_eq!(finish(), (None, None));
            },
        );
    }

    #[test]
    fn inherited_ignores_remain_ignored_in_supervised_mode() {
        isolated(
            "supervisor::tests::inherited_ignores_remain_ignored_in_supervised_mode",
            || {
                unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
                crate::sandbox::install_supervised_signal_forwarding().unwrap();
                let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
                assert_eq!(
                    unsafe { libc::sigaction(libc::SIGHUP, std::ptr::null(), &raw mut action) },
                    0
                );
                assert_eq!(action.sa_sigaction, libc::SIG_IGN);
            },
        );
    }

    #[test]
    fn exec_helpers_do_not_inherit_the_supervisor_pipe() {
        use std::os::unix::process::CommandExt;
        let (read, _write) = io::pipe().unwrap();
        let fd = read.as_raw_fd();
        let identity = stat(fd).unwrap();
        let mut cmd = crate::clean_env::helper_command(std::env::current_exe().unwrap());
        // Reproduce the inherited, unsealed descriptor cplt receives from a caller.
        cmd.args(["--exact", "supervisor::tests::exec_fd_fixture", "--ignored"])
            .env(
                "CPLT_UNIT_PIPE",
                format!("{fd}:{}:{}", identity.st_dev, identity.st_ino),
            );
        // Seal only in the forked process, where there is no fd-reuse race.
        unsafe {
            cmd.pre_exec(move || {
                set_inheritable(fd, true)?;
                validate_reader(fd, None)
            });
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    #[test]
    #[ignore = "subprocess fixture"]
    fn exec_fd_fixture() {
        let coords = std::env::var("CPLT_UNIT_PIPE").unwrap();
        let mut parts = coords.split(':');
        let fd: i32 = parts.next().unwrap().parse().unwrap();
        let dev = parts.next().unwrap().parse().unwrap();
        let ino = parts.next().unwrap().parse().unwrap();
        assert!(
            !stat(fd).is_ok_and(|st| (st.st_dev, st.st_ino) == (dev, ino)
                && unsafe { libc::fcntl(fd, libc::F_GETFL) } & libc::O_ACCMODE == libc::O_RDONLY)
        );
    }

    #[test]
    fn latched_stop_fd_is_not_polled_during_grace() {
        assert_eq!(child_wait_fd(10, false).fd, 10);
        assert_eq!(child_wait_fd(10, true).fd, -1);
    }

    #[test]
    fn authorization_can_win_after_eof_but_before_recording() {
        isolated(
            "supervisor::tests::authorization_can_win_after_eof_but_before_recording",
            || {
                let (read, writer) = io::pipe().unwrap();
                drop(writer);
                let (seen, observed) = std::sync::mpsc::channel();
                let (resume, proceed) = std::sync::mpsc::channel();
                let watcher = std::thread::spawn(move || {
                    assert!(!drain_with(read.as_raw_fd(), || {
                        seen.send(()).unwrap();
                        proceed.recv().unwrap();
                        lose_caller();
                    }));
                });
                observed.recv().unwrap();
                let mut fd = pollfd(stop_fd(), libc::POLLIN);
                assert_eq!(poll(std::slice::from_mut(&mut fd), 0).unwrap(), 0);
                let child = authorize(|| {
                    resume.send(()).unwrap();
                    watcher.join().unwrap();
                    crate::clean_env::helper_command("/bin/sh")
                        .args(["-c", "read -r line"])
                        .stdin(Stdio::piped())
                        .spawn()
                        .unwrap()
                })
                .unwrap();
                let status = wait(child, true, false).unwrap();
                assert_eq!(status.signal(), Some(libc::SIGTERM));
                SIGNALS.with(|s| assert_eq!(*s.borrow(), [libc::SIGTERM]));
                assert_eq!(stop_exit_code(), Some(143));
            },
        );
    }

    #[test]
    fn recorded_stop_prevents_the_next_attempt_even_after_spawn_failure() {
        isolated(
            "supervisor::tests::recorded_stop_prevents_the_next_attempt_even_after_spawn_failure",
            || {
                let first = authorize(|| {
                    lose_caller();
                    crate::clean_env::helper_command("/dev/null/cplt").spawn()
                })
                .unwrap();
                assert!(first.is_err());
                assert_eq!(authorize(|| 7), None);
            },
        );
    }

    #[test]
    fn first_stop_wins_across_signals_and_eof() {
        isolated(
            "supervisor::tests::first_stop_wins_across_signals_and_eof",
            || {
                let child = crate::clean_env::helper_command("/bin/sh")
                    .args(["-c", "read -r line"])
                    .stdin(Stdio::piped())
                    .spawn()
                    .unwrap();
                record_signal(libc::SIGHUP);
                lose_caller();
                record_signal(libc::SIGTERM);
                let status = wait(child, true, false).unwrap();
                assert_eq!(status.signal(), Some(libc::SIGHUP));
                SIGNALS.with(|s| assert_eq!(*s.borrow(), [libc::SIGHUP]));
                assert_eq!(finish(), (Some(129), Some("hup")));
            },
        );
    }

    #[test]
    fn retirement_precedes_reap_and_rejects_a_late_stop() {
        isolated(
            "supervisor::tests::retirement_precedes_reap_and_rejects_a_late_stop",
            || {
                let child = crate::clean_env::helper_command("/bin/sh")
                    .args(["-c", "exit 7"])
                    .spawn()
                    .unwrap();
                let pid = child.id() as i32;
                REAP.with(|hook| {
                    hook.replace(Some(Box::new(move || {
                        assert!(exited(pid).unwrap());
                        lose_caller();
                    })))
                });
                assert_eq!(wait(child, true, false).unwrap().code(), Some(7));
                assert_eq!(finish(), (None, None));
                SIGNALS.with(|s| assert!(s.borrow().is_empty()));
            },
        );
    }

    #[test]
    fn losing_wait_ownership_never_signals_the_pid() {
        isolated(
            "supervisor::tests::losing_wait_ownership_never_signals_the_pid",
            || {
                let mut child = crate::clean_env::helper_command("/usr/bin/true")
                    .spawn()
                    .unwrap();
                child.wait().unwrap();
                lose_caller();
                assert_eq!(
                    wait(child, true, false).unwrap_err().raw_os_error(),
                    Some(libc::ECHILD)
                );
                SIGNALS.with(|s| assert!(s.borrow().is_empty()));
            },
        );
    }

    fn cancelled_helper(mode: &str) {
        use std::io::BufRead;
        let mut cmd = crate::clean_env::helper_command("/bin/sh");
        let script = match mode {
            "capture" => "echo ready; read -r line",
            "exit" => "echo ready; exec 1>&- 2>&-; while :; do :; done",
            "stdin" => "echo ready; while :; do :; done",
            _ => unreachable!(),
        };
        let mut child = cmd
            .args(["-c", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let mut stdout = std::io::BufReader::new(child.stdout.take().unwrap());
        assert_eq!(stdout.read_line(&mut String::new()).unwrap(), 6);
        let _keep_stdout = stdout;
        let mut stdin = None;
        let input = if mode == "stdin" {
            let fd = child.stdin.as_ref().unwrap().as_raw_fd();
            nonblocking(fd).unwrap();
            // Fill with single-byte writes so even the last byte cannot fit.
            let pipe = child.stdin.as_mut().unwrap();
            while pipe.write(&[0]).is_ok() {}
            vec![1]
        } else {
            // Keep the capture fixture blocked even though helper_output has no input.
            stdin = child.stdin.take();
            Vec::new()
        };
        POLL.with(|hook| {
            hook.replace(Some(Box::new(|fds| {
                assert_eq!(fds[0].fd, stop_fd());
                lose_caller();
            })))
        });
        assert!(helper_output(child, &input).is_err());
        drop(stdin);
        assert_eq!(exited(pid).unwrap_err().raw_os_error(), Some(libc::ECHILD));
    }

    #[test]
    fn preflight_capture_is_interruptible_and_reaped() {
        isolated(
            "supervisor::tests::preflight_capture_is_interruptible_and_reaped",
            || cancelled_helper("capture"),
        );
    }

    #[test]
    fn preflight_exit_is_interruptible_and_reaped() {
        isolated(
            "supervisor::tests::preflight_exit_is_interruptible_and_reaped",
            || cancelled_helper("exit"),
        );
    }

    #[test]
    fn namespace_helper_stdin_is_interruptible_and_reaped() {
        isolated(
            "supervisor::tests::namespace_helper_stdin_is_interruptible_and_reaped",
            || cancelled_helper("stdin"),
        );
    }
}
