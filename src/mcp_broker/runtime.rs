//! The host side: socket, connections and the server child.

use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;

use super::egress::egress_tunnel;
use super::policy::{Action, Pending, auth_error, error_line, on_client, on_server};
use super::shim::{CHILD_EGRESS_SOCKET, RELAY_ENV};
use super::spec::Spec;
use super::{CALL_TIMEOUT, DENIED, KILL_GRACE, MAX_MESSAGE, SPAWNS_PER_MINUTE};

/// Where broker lines go: cplt's terminal output and the `--proxy-log` file.
#[derive(Clone)]
pub struct Log {
    pub level: crate::proxy::ProxyLogLevel,
    pub file: Option<PathBuf>,
}

/// DENIED, failed egress dials, auth and other failures reach the terminal at every level (D12);
/// the rest only at `--proxy-log-level all`.
pub(super) fn to_terminal(level: crate::proxy::ProxyLogLevel, text: &str) -> bool {
    text.contains("DENIED")
        || text.contains("connect failed")
        || text.starts_with("FAIL")
        || text.starts_with("stopped")
        || level == crate::proxy::ProxyLogLevel::All
}

impl Log {
    /// Every line reaches the log file; see [`to_terminal`] for the terminal.
    pub(crate) fn line(&self, id: &str, text: &str) {
        let id = id.escape_debug().to_string();
        let text = text.escape_debug().to_string();
        if to_terminal(self.level, &text) {
            eprintln!(
                "{}[mcp:{id}]{} {} {text}",
                crate::ui::color(crate::ui::YELLOW),
                crate::ui::color(crate::ui::RESET),
                crate::proxy::chrono_now()
            );
        }
        if let Some(path) = &self.file
            && let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
        {
            let _ = writeln!(f, "{} [mcp:{id}] {text}", crate::proxy::iso_now());
        }
    }
}

#[cfg(test)]
type TeardownHook = Box<dyn FnOnce(&Server) + Send>;

pub(crate) struct Server {
    spec: Spec,
    /// The live child, if a client is connected. One per server.
    child: Mutex<Option<Arc<Mutex<Child>>>>,
    spawns: Mutex<VecDeque<Instant>>,
    /// This server's own CONNECT proxy, allowing only its `egressHosts`;
    /// `None` when it has none, so there is nothing to listen for.
    egress_port: Option<u16>,
    /// Linux: the same proxy as a unix socket, bound into the child's
    /// network namespace, where host loopback is out of reach (#849).
    egress_socket: Option<PathBuf>,
    /// Linux, `keychain` mechanisms: where this server's xdg-dbus-proxy
    /// listens, in the broker's 0700 socket dir.
    bus_socket: PathBuf,
    /// Runs in connection teardown between the kill and the slot clear.
    #[cfg(test)]
    teardown_hook: Mutex<Option<TeardownHook>>,
}

pub(crate) struct Shared {
    servers: BTreeMap<String, Server>,
    home: PathBuf,
    log: Log,
    stop: AtomicBool,
    /// Hosts `open_url` may open; empty means the op is off.
    open_hosts: Vec<String>,
    open_limiter: super::open_url::Limiter,
    /// Every `open_url` decision, for the post-session report.
    open_records: Mutex<Vec<String>>,
    /// Set by [`Broker::disable_open_url`].
    open_off: AtomicBool,
    /// Open connections (socket clients and egress tunnels together).
    open: Arc<AtomicUsize>,
    /// Live macOS children's temp dirs, by path: dropped when the child
    /// exits, and all at once when the broker drops.
    tmps: ChildTmps,
}

type ChildTmps = Arc<Mutex<BTreeMap<PathBuf, tempfile::TempDir>>>;

/// Connections served at once; past this an accepted one is closed at once,
/// before any thread is spawned. Each holds a thread until it ends, and a
/// stalled handshake ends after its 10 s read timeout.
pub(crate) const MAX_CONNECTIONS: usize = 32;

/// A connection slot, released on drop.
pub(crate) struct Permit(Arc<AtomicUsize>);

impl Permit {
    #[allow(deprecated)] // `try_update` is not in the pinned 1.94 toolchain
    pub(crate) fn take(open: &Arc<AtomicUsize>) -> Option<Self> {
        open.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < MAX_CONNECTIONS).then_some(n + 1)
        })
        .ok()
        .map(|_| Self(Arc::clone(open)))
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

const OAUTH_PORT_RETRY_INTERVAL: Duration = Duration::from_millis(250);

/// Bind `127.0.0.1:<port>` exclusively without `SO_REUSEPORT` (#1017).
///
/// `std::net::TcpListener::bind` sets `SO_REUSEADDR` (for `TIME_WAIT`) and never
/// sets `SO_REUSEPORT`, so no second process can co-bind `127.0.0.1:<port>` to
/// intercept OAuth callbacks.
fn bind_exclusive_loopback(port: u16) -> std::io::Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port))
}

fn is_recoverable_bind_error(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{AddrInUse, Interrupted, TimedOut, WouldBlock};
    matches!(e.kind(), AddrInUse | Interrupted | WouldBlock | TimedOut)
}

struct OAuthPortState {
    listener: Mutex<Option<TcpListener>>,
    stop: Mutex<bool>,
    wake: Condvar,
}

/// Reserves the fixed OAuth loopback callback port for the host broker (#1017).
///
/// Claims `127.0.0.1:<port>` at session start when free; if another holder owns
/// it, retries in the background and claims it as soon as it is released.
struct OAuthPortGuard {
    state: Arc<OAuthPortState>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl OAuthPortGuard {
    fn start(port: u16) -> Self {
        Self::start_with(port, OAUTH_PORT_RETRY_INTERVAL, bind_exclusive_loopback)
    }

    #[cfg(test)]
    fn start_with_interval(port: u16, retry_interval: Duration) -> Self {
        Self::start_with(port, retry_interval, bind_exclusive_loopback)
    }

    fn start_with(
        port: u16,
        retry_interval: Duration,
        bind: fn(u16) -> std::io::Result<TcpListener>,
    ) -> Self {
        let initial = bind(port);
        let needs_retry = matches!(&initial, Err(e) if is_recoverable_bind_error(e));
        if let Err(e) = &initial {
            eprintln!("cplt: OAuth callback port {port} not claimed at start: {e}");
        }
        let state = Arc::new(OAuthPortState {
            listener: Mutex::new(initial.ok()),
            stop: Mutex::new(false),
            wake: Condvar::new(),
        });
        let thread = needs_retry.then(|| {
            let s = Arc::clone(&state);
            std::thread::spawn(move || {
                let mut stopped = s
                    .stop
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while !*stopped {
                    let (guard, _) = s
                        .wake
                        .wait_timeout(stopped, retry_interval)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    stopped = guard;
                    if *stopped {
                        break;
                    }
                    drop(stopped);
                    match bind(port) {
                        Ok(l) => {
                            *s.listener
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(l);
                            return;
                        }
                        Err(e) if is_recoverable_bind_error(&e) => {}
                        Err(e) => {
                            // Stays unclaimed: the sandbox treats it as held
                            // by someone else and keeps the bind restriction.
                            eprintln!("cplt: OAuth callback port {port} claim failed: {e}");
                            return;
                        }
                    }
                    stopped = s
                        .stop
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            })
        });
        Self { state, thread }
    }

    fn is_claimed(&self) -> bool {
        self.state
            .listener
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }
}

impl Drop for OAuthPortGuard {
    fn drop(&mut self) {
        *self
            .state
            .stop
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        self.state.wake.notify_all();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The running broker. Dropping it stops every child and removes the socket.
pub struct Broker {
    socket: PathBuf,
    #[cfg(target_os = "macos")]
    _dir: crate::scratch::SessionSocketDir,
    #[cfg(not(target_os = "macos"))]
    _dir: SocketDir,
    shared: Arc<Shared>,
    thread: Option<std::thread::JoinHandle<()>>,
    oauth_guard: Option<OAuthPortGuard>,
}

/// Whether any brokered spec authenticates with OAuth. None does yet; the
/// OAuth mechanism (cplt#910) flips this.
fn specs_use_oauth(_specs: &[Spec]) -> bool {
    // Debug-build test hook so integration tests can exercise the restricted
    // sandbox before OAuth specs exist; ignored in release builds.
    cfg!(debug_assertions) && std::env::var("CPLT_TEST_OAUTH_PORT_GUARD").as_deref() == Ok("1")
}

/// Seatbelt denies explicit binds of the OAuth port, but the kernel can still
/// hand it to a `bind(0)` once its holder releases it. Without the broker
/// holding the port at launch, macOS cannot keep it from the agent, so the
/// OAuth remotes are dropped for this session (#1017).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn refuse_oauth_remotes_unless_claimed(specs: Vec<Spec>, claimed: bool) -> Vec<Spec> {
    if claimed {
        return specs;
    }
    specs
        .into_iter()
        .filter(|s| {
            let oauth = s.remote.is_some();
            if oauth {
                crate::ui::warn(&format!(
                    "MCP OAuth: port {} is held by another process, so {} is off for this session.",
                    super::OAUTH_CALLBACK_PORT,
                    s.id
                ));
            }
            !oauth
        })
        .collect()
}

impl Shared {
    /// macOS serves the op in every broker session (#1091), so a refused
    /// host gets the fix line instead of a silent failure. Linux has no host
    /// opener; its shim only prints, and only takes over when some host is
    /// allowed, so `xdg-open` keeps working as before otherwise.
    fn open_url_enabled(&self) -> bool {
        (super::open_url::HOST_OPENER || !self.open_hosts.is_empty())
            && !self.open_off.load(Ordering::Acquire)
    }
}

impl Broker {
    /// The socket path an inspect-only run (`--print-profile`) plans with in
    /// place of [`Self::start`], which binds, sweeps and creates dirs (#1220).
    /// The name is a placeholder; a real session dir is random anyway.
    #[must_use]
    pub fn planned_socket() -> PathBuf {
        #[cfg(target_os = "macos")]
        let dir = Path::new(crate::sandbox::PLAYWRIGHT_SOCKET_ROOT).join(format!(
            "{}inspect-only",
            crate::sandbox::PLAYWRIGHT_SOCKET_DIR_PREFIX
        ));
        #[cfg(not(target_os = "macos"))]
        let dir = Path::new("/tmp").join("cplt-mcp-inspect-only");
        dir.join("m")
    }

    /// Bind the socket and serve `specs`. The child's egress goes through the
    /// proxy on `proxy_port`, whose allowlist already holds the specs' hosts.
    /// `open_domains`: the session's `proxy.allow_private_domains`, which
    /// `open_url` may open with their subdomains (#1091).
    pub fn start(
        specs: Vec<Spec>,
        home: &Path,
        log: Log,
        open_domains: &[String],
    ) -> Result<Self, String> {
        // No brokered mechanism uses OAuth yet (#1017): reserve the callback port
        // only once one does, so existing sessions keep binding freely.
        let oauth_guard =
            specs_use_oauth(&specs).then(|| OAuthPortGuard::start(super::OAUTH_CALLBACK_PORT));
        #[cfg(target_os = "macos")]
        let specs = refuse_oauth_remotes_unless_claimed(
            specs,
            oauth_guard.as_ref().is_none_or(OAuthPortGuard::is_claimed),
        );
        use std::os::unix::fs::PermissionsExt;
        #[cfg(target_os = "macos")]
        let dir = crate::scratch::SessionSocketDir::create()?;
        #[cfg(not(target_os = "macos"))]
        let dir = SocketDir::create()?;
        let socket = dir.path().join("m");
        let listener = std::os::unix::net::UnixListener::bind(&socket)
            .map_err(|e| format!("cannot bind {}: {e}", socket.display()))?;
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("cannot restrict {}: {e}", socket.display()))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("cannot poll {}: {e}", socket.display()))?;
        let mut egress = Vec::new();
        let mut egress_unix = Vec::new();
        let mut servers = BTreeMap::new();
        for (n, spec) in specs.into_iter().enumerate() {
            let egress_port = if spec.egress_hosts.is_empty() {
                None
            } else {
                let l = std::net::TcpListener::bind("127.0.0.1:0")
                    .and_then(|l| l.set_nonblocking(true).map(|()| l))
                    .map_err(|e| format!("cannot start the egress proxy: {e}"))?;
                let port = l.local_addr().map_err(|e| e.to_string())?.port();
                egress.push((spec.id.clone(), l));
                Some(port)
            };
            let egress_socket = match egress_port {
                Some(port) if cfg!(target_os = "linux") => {
                    let path = dir.path().join(format!("e{n}"));
                    let l = std::os::unix::net::UnixListener::bind(&path)
                        .and_then(|l| l.set_nonblocking(true).map(|()| l))
                        .map_err(|e| format!("cannot bind {}: {e}", path.display()))?;
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                        .map_err(|e| format!("cannot restrict {}: {e}", path.display()))?;
                    egress_unix.push((l, port));
                    Some(path)
                }
                _ => None,
            };
            let server = Server {
                spec,
                child: Mutex::new(None),
                spawns: Mutex::new(VecDeque::new()),
                egress_port,
                egress_socket,
                bus_socket: dir.path().join(format!("b{n}")),
                #[cfg(test)]
                teardown_hook: Mutex::new(None),
            };
            servers.insert(server.spec.id.clone(), server);
        }
        let mut open_hosts = super::open_url::allowed_hosts(servers.values().map(|s| &s.spec));
        // Linux: only alongside an OAuth host, so a session without one keeps
        // the real `xdg-open` exactly as before (#1091).
        if super::open_url::HOST_OPENER || !open_hosts.is_empty() {
            open_hosts.extend(super::open_url::private_domain_entries(open_domains));
        }
        // A crashed broker's children left their temp dirs behind (#1072).
        #[cfg(target_os = "macos")]
        sweep_child_temp_dirs(home);
        let shared = Arc::new(Shared {
            servers,
            open_hosts,
            open_limiter: super::open_url::Limiter::default(),
            open_records: Mutex::new(Vec::new()),
            open_off: AtomicBool::new(false),
            home: home.to_path_buf(),
            log,
            stop: AtomicBool::new(false),
            open: Arc::new(AtomicUsize::new(0)),
            tmps: ChildTmps::default(),
        });
        for (id, l) in egress {
            let s = Arc::clone(&shared);
            std::thread::spawn(move || {
                let Some(server) = s.servers.get(&id) else {
                    return;
                };
                while !s.stop.load(Ordering::Acquire) {
                    match l.accept() {
                        Ok((stream, _)) => {
                            let Some(permit) = Permit::take(&s.open) else {
                                continue;
                            };
                            let hosts = server.spec.egress_hosts.clone();
                            let (log, id) = (s.log.clone(), id.clone());
                            std::thread::spawn(move || {
                                let _permit = permit;
                                egress_tunnel(stream, &hosts, &log, &id);
                            });
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(50)),
                    }
                }
            });
        }
        // The host end of the Linux child's egress hop: each connection on
        // the unix socket goes on to the TCP proxy above, which decides.
        // It takes a permit here and another at the TCP proxy, so a Linux
        // child's tunnel counts twice against MAX_CONNECTIONS: at most 16
        // of them at once. Deliberate: the hop's own thread needs a bound
        // before it connects, and sharing one permit across the two
        // listeners would need a handshake between them.
        for (l, port) in egress_unix {
            let s = Arc::clone(&shared);
            std::thread::spawn(move || {
                while !s.stop.load(Ordering::Acquire) {
                    match l.accept() {
                        Ok((stream, _)) => {
                            let Some(permit) = Permit::take(&s.open) else {
                                continue;
                            };
                            std::thread::spawn(move || {
                                let _permit = permit;
                                let _ = stream.set_nonblocking(false);
                                if let Ok(up) = std::net::TcpStream::connect(("127.0.0.1", port)) {
                                    super::shim::pipe(up, stream);
                                }
                            });
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(50)),
                    }
                }
            });
        }
        let s = Arc::clone(&shared);
        let thread = std::thread::spawn(move || {
            while !s.stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let Some(permit) = Permit::take(&s.open) else {
                            continue;
                        };
                        let s = Arc::clone(&s);
                        std::thread::spawn(move || {
                            let _permit = permit;
                            serve(&s, stream);
                        });
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(50)),
                }
            }
        });
        Ok(Self {
            socket,
            _dir: dir,
            shared,
            thread: Some(thread),
            oauth_guard,
        })
    }

    /// The socket path the sandbox profile grants connect to.
    /// Whether `open_url` is served: some served spec runs OAuth (#1020) and
    /// the launcher has not turned it off. The shims go in only when it is.
    #[must_use]
    pub fn open_url_enabled(&self) -> bool {
        self.shared.open_url_enabled()
    }

    /// Hosts the `open_url` shims may open (macOS) or print (Linux).
    #[must_use]
    pub fn open_url_hosts(&self) -> &[String] {
        &self.shared.open_hosts
    }

    /// Every `open_url` decision this session (host and reason, no query).
    #[must_use]
    pub fn open_url_records(&self) -> Vec<String> {
        // A client can disconnect while its opener runs; wait for the record.
        self.shared
            .open_limiter
            .drain(std::time::Duration::from_secs(5));
        self.shared
            .open_records
            .lock()
            .map(|r| r.clone())
            .unwrap_or_default()
    }

    /// Turn `open_url` off for this session.
    pub fn disable_open_url(&self) {
        self.shared.open_off.store(true, Ordering::Release);
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Whether this broker guards the fixed OAuth loopback callback port (#1017).
    ///
    /// Only sessions with an OAuth-using brokered server reserve the port.
    /// True even when the bind failed for good: the sandbox must then treat the
    /// port as unclaimed, not drop the restriction.
    pub fn holds_oauth_port(&self) -> bool {
        self.oauth_guard.is_some()
    }

    /// Whether the guard already holds the OAuth port (not still retrying).
    pub fn oauth_port_claimed(&self) -> bool {
        self.oauth_guard
            .as_ref()
            .is_some_and(OAuthPortGuard::is_claimed)
    }

    pub fn specs(&self) -> impl Iterator<Item = &Spec> {
        self.shared.servers.values().map(|s| &s.spec)
    }

    /// Run `args` with server `id`'s program, in the server's own sandbox
    /// and environment, egress through its proxy: the credential probe.
    /// stdin is closed at once; stdout and stderr are not read.
    pub(crate) fn spawn_probe(&self, id: &str, args: &[&str]) -> std::io::Result<Child> {
        let server = self
            .shared
            .servers
            .get(id)
            .ok_or_else(|| std::io::Error::other("no such server"))?;
        let mut child = spawn_child_with(&self.shared, server, Some(args))?;
        drop(child.stdin.take());
        if let Some(mut out) = child.stdout.take() {
            std::thread::spawn(move || std::io::copy(&mut out, &mut std::io::sink()));
        }
        Ok(child)
    }
}

/// Linux (#834): a private 0700 dir under `/tmp` for the one socket.
/// Bubblewrap binds the socket itself past its private `/tmp`. Not in the
/// runtime dir: with the broker on, bubblewrap hides the runtime dirs whole
/// (the bus lives there), and a user `--deny-path` cannot mask `/tmp`.
/// Removed on drop.
#[cfg(not(target_os = "macos"))]
struct SocketDir {
    path: PathBuf,
    device: u64,
    inode: u64,
}

#[cfg(not(target_os = "macos"))]
impl SocketDir {
    fn create() -> Result<Self, String> {
        const LABEL: &str = "MCP broker socket dir";
        let path = Path::new("/tmp").join(format!(
            "cplt-mcp-{}",
            crate::scratch::generate_session_id()?
        ));
        crate::scratch::create_secure_dir(&path, LABEL)?;
        let (device, inode) =
            crate::scratch::secure_dir_identity(&path, LABEL).inspect_err(|_| {
                let _ = std::fs::remove_dir(&path);
            })?;
        Ok(Self {
            path,
            device,
            inode,
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

/// Removed only if it is still the directory `create` made (device and
/// inode, no symlink), as for the Playwright socket dir.
#[cfg(not(target_os = "macos"))]
impl Drop for SocketDir {
    fn drop(&mut self) {
        crate::scratch::remove_owned_dir(
            &self.path,
            self.device,
            self.inode,
            "MCP broker socket dir",
        );
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        for server in self.shared.servers.values() {
            let child = server.child.lock().ok().and_then(|mut c| c.take());
            if let Some(child) = child {
                kill(&child);
            }
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let _ = std::fs::remove_file(&self.socket);
        // Children are reaped above; their temp dirs go now, not whenever
        // the exit watchers run.
        if let Ok(mut t) = self.shared.tmps.lock() {
            t.clear();
        }
    }
}

/// SIGTERM, a short grace, SIGKILL, then reap.
pub(crate) fn kill(child: &Mutex<Child>) {
    let Ok(mut child) = child.lock() else { return };
    // Reaped (or unknown): its pid may belong to someone else now.
    if !matches!(child.try_wait(), Ok(None)) {
        return;
    }
    if let Ok(pid) = i32::try_from(child.id()) {
        // SAFETY: kill(2) on our own child, which try_wait just saw unreaped
        // and which nothing else reaps (we hold its lock).
        unsafe { libc::kill(pid, libc::SIGTERM) };
    }
    let start = Instant::now();
    while start.elapsed() < KILL_GRACE {
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    // Still unreaped under our lock, so the pid is still ours.
    let _ = child.kill();
    let _ = child.wait();
}

pub(crate) fn read_line(r: &mut impl BufRead, limit: u64) -> Option<String> {
    let mut buf = Vec::new();
    let n = r.take(limit + 1).read_until(b'\n', &mut buf).ok()?;
    if n == 0 || buf.len() as u64 > limit {
        return None;
    }
    String::from_utf8(buf)
        .ok()
        .map(|s| s.trim_end_matches(['\n', '\r']).to_string())
}

pub(crate) fn write_line(w: &Mutex<impl Write>, line: &str) -> bool {
    let Ok(mut w) = w.lock() else { return false };
    w.write_all(line.as_bytes())
        .and_then(|()| w.write_all(b"\n"))
        .and_then(|()| w.flush())
        .is_ok()
}

pub(crate) fn spawn_child(shared: &Shared, server: &Server) -> std::io::Result<Child> {
    spawn_child_with(shared, server, None)
}

/// [`spawn_child`] with `args` in place of the spec's own arguments: the
/// credential probe, run in the same sandbox as the server.
fn spawn_child_with(
    shared: &Shared,
    server: &Server,
    args: Option<&[&str]>,
) -> std::io::Result<Child> {
    let spec = &server.spec;
    // No egress hosts, no listener: port 0 cannot be connected to, so every
    // proxied request fails at once instead of going out direct.
    let proxy = format!("http://127.0.0.1:{}", server.egress_port.unwrap_or(0));
    let (mut cmd, setup) = child_command(shared, server, args)?;
    host_env(&mut cmd, &shared.home, spec.credential.keychain);
    for k in &setup.unset {
        cmd.env_remove(k);
    }
    for (k, v) in &setup.env {
        cmd.env(k, v);
    }
    cmd.env("HTTPS_PROXY", &proxy)
        .env("HTTP_PROXY", &proxy)
        .env("https_proxy", &proxy)
        .env("http_proxy", &proxy)
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        // Never the agent-writable project: `python3 -m x` imports from cwd.
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let tmp = setup.tmp;
    // The bus proxy's sync pipe now lives in bwrap alone.
    drop(setup.sync);
    #[cfg(target_os = "macos")]
    if let Some(tmp) = tmp {
        remove_tmp_on_exit(child.id(), tmp, &shared.tmps);
    }
    #[cfg(not(target_os = "macos"))]
    drop(tmp);
    if let Some(err) = child.stderr.take() {
        let (log, id) = (shared.log.clone(), spec.id.clone());
        std::thread::spawn(move || log_stderr(BufReader::new(err), &log, &id));
    }
    Ok(child)
}

/// Lines of a child's stderr logged per child, and bytes per line.
const STDERR_CAP: usize = 64;
const STDERR_LINE: u64 = 512;

/// The child's stderr to the broker log, line by line, each line redacted,
/// until [`STDERR_CAP`] lines; the rest is drained unlogged so the child
/// never blocks on a full pipe.
fn log_stderr(mut r: impl BufRead, log: &Log, id: &str) {
    let mut logged = 0;
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match r.by_ref().take(STDERR_LINE).read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        // Longer than the cap: drop the whole line, never log it in pieces
        // (a token cut at the seam would pass redaction as two short runs).
        let overlong = buf.len() as u64 == STDERR_LINE && buf.last() != Some(&b'\n');
        if overlong {
            let mut tail = Vec::new();
            while let Ok(n) = r.by_ref().take(STDERR_LINE).read_until(b'\n', &mut tail) {
                if n == 0 || tail.last() == Some(&b'\n') {
                    break;
                }
                tail.clear();
            }
        }
        if logged >= STDERR_CAP {
            continue;
        }
        logged += 1;
        if overlong {
            log.line(id, "stderr: [line over 512 bytes dropped]");
        } else {
            let line = redact(String::from_utf8_lossy(&buf).trim_end());
            log.line(id, &format!("stderr: {line}"));
        }
        if logged >= STDERR_CAP {
            log.line(id, "stderr: (cap reached, rest not logged)");
        }
    }
}

/// Mask anything token-shaped: a run of 20 or more token characters (JWTs,
/// API keys, hex digests, base64) becomes `[redacted]`.
fn redact(line: &str) -> String {
    let tok = |c: char| c.is_ascii_alphanumeric() || "-_.=+/".contains(c);
    let mut out = String::new();
    let mut run = String::new();
    for c in line.chars().chain(std::iter::once(' ')) {
        if tok(c) {
            run.push(c);
            continue;
        }
        out.push_str(if run.len() >= 20 { "[redacted]" } else { &run });
        run.clear();
        out.push(c);
    }
    out.pop();
    out
}

/// `path` with its nearest existing ancestor canonicalized and the missing
/// tail appended, so a grant on a not-yet-created dir under a symlinked
/// parent still names the path Seatbelt will see.
fn resolve_existing_prefix(path: &Path) -> PathBuf {
    let mut tail = Vec::new();
    let mut cur = path;
    loop {
        if let Ok(real) = crate::config::canonicalize_strict(cur) {
            return tail.iter().rev().fold(real, |p, c| p.join(c));
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) => {
                tail.push(name.to_owned());
                cur = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// The server's command. On macOS it runs under `sandbox-exec` with
/// [`crate::sandbox::mcp_child_profile`]: TCP only to its egress proxy,
/// writes only to its credential's `write_dirs` and its temp dir (#849).
/// On Linux it runs under bwrap with its own network namespace, see
/// [`linux_child_command`]. Nowhere does it run unsandboxed.
#[allow(clippy::disallowed_methods)] // resolved in the trusted dirs at load; sandbox-exec is fixed
fn child_command(
    shared: &Shared,
    server: &Server,
    args: Option<&[&str]>,
) -> std::io::Result<(Command, ChildSetup)> {
    let (spec, home, egress) = (&server.spec, shared.home.as_path(), server.egress_port);
    let args: Vec<String> = match args {
        Some(a) => a.iter().map(|a| (*a).to_string()).collect(),
        None => spec.command[1..].to_vec(),
    };
    if cfg!(target_os = "linux") {
        return linux_child_command(shared, server, &args);
    }
    if !cfg!(target_os = "macos") {
        return Err(std::io::Error::other(
            "no sandbox for the MCP server child on this OS",
        ));
    }
    let tmp = child_temp_dir(home)?;
    let mut dirs = vec![tmp.path().to_path_buf()];
    dirs.extend(spec.credential.write_dirs.iter().map(|d| home.join(d)));
    // Seatbelt matches resolved paths (/var is /private/var). A dir that does
    // not exist yet (a fresh login creates it) resolves through its parents.
    let dirs: Vec<_> = dirs
        .into_iter()
        .map(|d| resolve_existing_prefix(&d))
        .collect();
    let profile = crate::sandbox::mcp_child_profile(home, &dirs, spec.credential.keychain, egress)
        .map_err(std::io::Error::other)?;
    let mut cmd = Command::new("/usr/bin/sandbox-exec");
    cmd.arg("-p")
        .arg(profile)
        .arg("--")
        .arg(&spec.program)
        .args(&args);
    let setup = ChildSetup {
        env: vec![("TMPDIR", tmp.path().as_os_str().to_owned())],
        tmp: Some(tmp),
        ..ChildSetup::default()
    };
    Ok((cmd, setup))
}

/// `~/.config/cplt/mcp-tmp`, created 0700 if missing and then checked
/// without following links: a real directory, ours, mode 0700, whose
/// canonical path is the canonical cplt state dir plus `mcp-tmp`. Anything
/// else (a planted symlink, a FIFO, a foreign or loose dir) is refused, so
/// a child's temp files never land somewhere another party can reach.
fn child_temp_base(home: &Path) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let state = home.join(crate::sandbox::CPLT_STATE_DIR);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&state)?;
    // A linked state dir (dotfile managers) is fine when its target is a
    // directory of ours no one else can write; launch validation has already
    // refused one inside a tree the agent can write. Canonical: Seatbelt
    // matches resolved paths (a symlinked HOME). The resolved dir is opened
    // once without following links and both checks read that one handle, so
    // a link swapped between them cannot pass.
    let real = state.canonicalize()?;
    if std::fs::symlink_metadata(&state)?.file_type().is_symlink() {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let m = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&real)?
            .metadata()?;
        // SAFETY: getuid(2) cannot fail.
        if !m.is_dir() || m.uid() != unsafe { libc::getuid() } || m.mode() & 0o022 != 0 {
            return Err(std::io::Error::other(format!(
                "{} links to a directory that is not yours or that others can write; \
                 point it at a directory you own without group or other write permission \
                 (mode & 0022 must be zero), or replace the link",
                state.display()
            )));
        }
    }
    let base = real.join("mcp-tmp");
    match std::fs::DirBuilder::new().mode(0o700).create(&base) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    check_private_dir(&base)?;
    Ok(base)
}

/// Refuse unless `dir` itself (not a link target) is a directory owned by
/// this uid with mode 0700.
fn check_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(dir)?;
    // SAFETY: getuid(2) cannot fail.
    let uid = unsafe { libc::getuid() };
    if !m.file_type().is_dir() || m.uid() != uid || m.mode() & 0o777 != 0o700 {
        return Err(std::io::Error::other(format!(
            "refusing MCP server temp dir {}: not a 0700 directory owned by you; remove it and retry",
            dir.display()
        )));
    }
    Ok(())
}

/// The macOS child's own temp dir (#1058): 0700, `child-<broker pid>-`
/// plus a random tail, under cplt's legacy state dir, which every agent
/// profile denies with no override, so the child shares no temp files with
/// the agent (whose grants cover `/private/tmp` and `/private/var/folders`).
/// Removed when the child exits ([`remove_tmp_on_exit`]) or the broker drops,
/// or by the next broker's [`sweep_child_temp_dirs`] after a crash.
fn child_temp_dir(home: &Path) -> std::io::Result<tempfile::TempDir> {
    let dir = tempfile::Builder::new()
        .prefix(&format!("child-{}-", std::process::id()))
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir_in(child_temp_base(home)?)?;
    check_private_dir(dir.path())?;
    Ok(dir)
}

/// Remove `child-<pid>-*` dirs whose broker pid is gone (a crash left
/// them). Best effort: only real directories are removed, a symlink entry
/// is left alone.
#[cfg(target_os = "macos")]
fn sweep_child_temp_dirs(home: &Path) {
    let Ok(base) = child_temp_base(home) else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(&base) else {
        return;
    };
    let me = std::process::id();
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(pid) = name
            .to_str()
            .and_then(|n| n.strip_prefix("child-"))
            .and_then(|n| n.split('-').next())
            .and_then(|p| p.parse::<i32>().ok())
        else {
            continue;
        };
        // SAFETY: signal 0 only checks existence. shortcut: a reused pid
        // keeps a dir until that pid is gone too.
        let gone = unsafe { libc::kill(pid, 0) } != 0
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
        let stale = pid as u32 != me && gone;
        if stale && e.file_type().is_ok_and(|t| t.is_dir()) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// Drop `tmp` once process `pid` (our unreaped child) has exited, without
/// reaping it: kqueue `NOTE_EXIT`. Not on stderr EOF, since a server can
/// close stderr and keep serving.
#[cfg(target_os = "macos")]
fn remove_tmp_on_exit(pid: u32, tmp: tempfile::TempDir, tmps: &ChildTmps) {
    let key = tmp.path().to_path_buf();
    let Ok(mut held) = tmps.lock() else { return };
    held.insert(key.clone(), tmp);
    drop(held);
    let tmps = tmps.clone();
    std::thread::spawn(move || {
        // SAFETY: plain kqueue/kevent calls on a local fd and event.
        unsafe {
            let kq = libc::kqueue();
            if kq < 0 {
                // Kept until broker drop rather than removed under a live child.
                return;
            }
            let mut ev: libc::kevent = std::mem::zeroed();
            ev.ident = pid as libc::uintptr_t;
            ev.filter = libc::EVFILT_PROC;
            ev.flags = libc::EV_ADD | libc::EV_ONESHOT;
            ev.fflags = libc::NOTE_EXIT;
            let mut out: libc::kevent = std::mem::zeroed();
            // ESRCH on register: already exited. Otherwise block until exit.
            let exited = loop {
                let n = libc::kevent(kq, &raw const ev, 1, &raw mut out, 1, std::ptr::null());
                let errno = std::io::Error::last_os_error().raw_os_error();
                if n >= 0 || errno != Some(libc::EINTR) {
                    break watcher_saw_exit(n, errno, &out);
                }
            };
            libc::close(kq);
            // Any other watcher error: the child may still run, so the dir
            // stays for broker drop, as when kqueue() fails.
            if !exited {
                return;
            }
        }
        if let Ok(mut t) = tmps.lock() {
            t.remove(&key);
        }
    });
}

/// Whether a `kevent` result proves the child gone: `NOTE_EXIT`, or ESRCH
/// (already exited) as errno or as an `EV_ERROR` event.
#[cfg(target_os = "macos")]
fn watcher_saw_exit(n: i32, errno: Option<i32>, out: &libc::kevent) -> bool {
    if n < 0 {
        return errno == Some(libc::ESRCH);
    }
    if n == 0 {
        return false;
    }
    if out.flags & libc::EV_ERROR != 0 {
        return out.data == libc::ESRCH as isize;
    }
    out.fflags & libc::NOTE_EXIT != 0
}

/// What the child's command needs past [`host_env`], and what must live
/// until it is spawned.
#[derive(Default)]
struct ChildSetup {
    env: Vec<(&'static str, std::ffi::OsString)>,
    unset: Vec<&'static str>,
    /// The read end of the bus proxy's `--fd` pipe, handed to bwrap as its
    /// `--sync-fd`: the proxy exits when bwrap, and so the child, is gone.
    sync: Option<std::io::PipeReader>,
    /// The macOS child's private temp dir, kept until the child exits.
    tmp: Option<tempfile::TempDir>,
}

/// Where the filtered session bus appears inside the Linux child.
const CHILD_BUS_SOCKET: &str = "/run/cplt-bus";

/// The Linux child (#849): `bwrap <`[`child_bwrap_args`]`> -- <this
/// binary>` with [`RELAY_ENV`] naming the port and the server's argv, so
/// it starts as the egress relay, which runs the server. Fails, never
/// falls back, when bwrap is missing; when bwrap cannot build the
/// namespaces it exits before the server starts.
#[allow(clippy::disallowed_methods)] // bwrap from the trusted dirs; cplt is this binary
fn linux_child_command(
    shared: &Shared,
    server: &Server,
    args: &[String],
) -> std::io::Result<(Command, ChildSetup)> {
    let spec = &server.spec;
    #[cfg(target_os = "linux")]
    let bwrap = crate::sandbox::bubblewrap_probe::check_availability();
    #[cfg(not(target_os = "linux"))]
    let bwrap: Option<PathBuf> = None;
    let bwrap = bwrap.ok_or_else(|| {
        std::io::Error::other("bwrap not found; the MCP server child does not run unsandboxed")
    })?;
    let cplt = std::env::current_exe()?;
    let disable_userns = disables_userns(&bwrap);
    let config_home = super::xdg_dir("XDG_CONFIG_HOME", &shared.home, ".config");
    let write_dirs: Vec<PathBuf> = spec
        .credential
        .linux_write_dirs
        .iter()
        .map(|d| config_home.join(d))
        .collect();
    // bwrap cannot bind a missing source; a first login creates it anyway.
    for d in &write_dirs {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(d)?;
    }
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let mut setup = ChildSetup::default();
    let bus = child_bus(
        shared,
        server,
        runtime.as_deref(),
        crate::git::trusted_binary("xdg-dbus-proxy"),
        &mut setup,
    );
    let mut argv = vec![spec.program.to_string_lossy().into_owned()];
    argv.extend(args.iter().cloned());
    let relay = serde_json::json!([server.egress_port.unwrap_or(0), argv]).to_string();
    setup.env.extend([
        (RELAY_ENV, relay.into()),
        // The private /tmp is the only temp dir it can write.
        ("TMPDIR", "/tmp".into()),
        ("XDG_CONFIG_HOME", config_home.clone().into_os_string()),
    ]);
    let current_system = std::fs::read_link("/run/current-system").ok();
    let mut cmd = Command::new(bwrap);
    // An empty HOME, bar the mechanism's grants. One under the private /tmp
    // or /run is empty already; `/` (or a relative HOME) cannot be hidden.
    let home = shared.home.as_path();
    if !home.is_absolute() || home.parent().is_none() {
        return Err(std::io::Error::other(format!(
            "HOME {} cannot be hidden from the MCP server child",
            home.display()
        )));
    }
    // HOME, then the config and data dirs nais may be pointed at outside it:
    // each hidden unless /tmp, /run or an earlier one covers it already.
    let data_home = spec
        .credential
        .keychain
        .then(|| super::xdg_dir("XDG_DATA_HOME", home, ".local/share"));
    let hide = hidden_dirs(home, &config_home, data_home.as_deref());
    let read_paths: Vec<PathBuf> = spec
        .credential
        .linux_read_paths
        .iter()
        .map(|p| home.join(p))
        .collect();
    let nix_sockets: Vec<PathBuf> = NIX_SOCKET_DIRS
        .iter()
        .map(PathBuf::from)
        .filter(|d| d.is_dir())
        .collect();
    cmd.args(child_bwrap_args(&ChildMounts {
        hide: &hide,
        write_dirs: &write_dirs,
        read_paths: &read_paths,
        relay_exe: Some(&cplt),
        disable_userns,
        runtime_dir: runtime.as_deref(),
        current_system: current_system.as_deref(),
        nix_sockets: &nix_sockets,
        bus,
        egress_socket: server.egress_socket.as_deref(),
    }));
    if let Some(sync) = &setup.sync {
        use std::os::fd::AsRawFd;
        use std::os::unix::process::CommandExt;
        let fd = sync.as_raw_fd();
        cmd.args(["--sync-fd", "3"]);
        // SAFETY: only dup2/fcntl, async-signal-safe, between fork and exec.
        unsafe {
            cmd.pre_exec(move || {
                let r = if fd == 3 {
                    libc::fcntl(3, libc::F_SETFD, 0)
                } else {
                    libc::dup2(fd, 3)
                };
                if r < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    cmd.arg("--").arg(CHILD_RELAY_EXE);
    Ok((cmd, setup))
}

/// The filtered session bus for a `keychain` mechanism: where it listens,
/// with `setup` pointing the child at it; else `None`, with the bus address
/// unset. Never the host bus itself: no `proxy` (xdg-dbus-proxy from the
/// trusted dirs), or one that does not start, is no bus.
fn child_bus<'a>(
    shared: &Shared,
    server: &'a Server,
    runtime: Option<&Path>,
    proxy: Option<PathBuf>,
    setup: &mut ChildSetup,
) -> Option<&'a Path> {
    let spec = &server.spec;
    let mut bus = None;
    if spec.credential.keychain {
        let addr = std::env::var("DBUS_SESSION_BUS_ADDRESS").ok();
        match pick_session_bus(addr.as_deref(), runtime, is_socket) {
            None => shared.log.line(
                &spec.id,
                "FAIL no session bus on the host, so no keychain login for the server",
            ),
            Some(real) => match start_bus_proxy(proxy, &real, &server.bus_socket) {
                Ok(sync) => {
                    setup.sync = Some(sync);
                    bus = Some(server.bus_socket.as_path());
                }
                Err(e) => shared.log.line(
                    &spec.id,
                    &format!("FAIL no session bus for the server, so no keychain login: {e}"),
                ),
            },
        }
    }
    if bus.is_some() {
        let addr = format!("unix:path={CHILD_BUS_SOCKET}");
        setup.env.push(("DBUS_SESSION_BUS_ADDRESS", addr.into()));
    } else {
        setup.unset.push("DBUS_SESSION_BUS_ADDRESS");
    }
    bus
}

fn is_socket(p: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(p).is_ok_and(|m| m.file_type().is_socket())
}

/// The host's session bus socket: the first `unix:path=` in `addr` that is
/// a socket, or with no address set, `$XDG_RUNTIME_DIR/bus`. An abstract
/// or TCP bus lives in the host's network namespace and is out of reach.
fn pick_session_bus(
    addr: Option<&str>,
    runtime_dir: Option<&Path>,
    is_socket: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    match addr {
        Some(a) => crate::sandbox::parse_dbus_address(a)
            .paths
            .into_iter()
            .find(|p| is_socket(p)),
        None => runtime_dir.map(|d| d.join("bus")).filter(|p| is_socket(p)),
    }
}

/// The D-Bus spelling of `unix:path=<path>`: bytes outside the safe set
/// as `%XX`.
fn dbus_path_address(path: &Path) -> String {
    use std::fmt::Write as _;
    use std::os::unix::ffi::OsStrExt;
    let mut out = String::from("unix:path=");
    for &b in path.as_os_str().as_bytes() {
        if b.is_ascii_alphanumeric() || b"-_/.\\*".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02x}");
        }
    }
    out
}

/// What the filtered bus lets the child talk to: the Secret Service only.
/// go-keyring makes every call there (open session, search, unlock, the
/// prompt objects and their signals, get secret). xdg-dbus-proxy itself
/// always passes the bus driver's `Hello`, `AddMatch` and the like.
const BUS_TALK: &[&str] = &["--talk=org.freedesktop.secrets"];

/// Start xdg-dbus-proxy (from the trusted dirs, never `PATH`) on `socket`,
/// filtering the host bus at `real` to [`BUS_TALK`], as Flatpak does. Its
/// `--fd` is the write end of a pipe: it writes one byte when it listens,
/// and exits once the read end, returned here, is closed.
#[allow(clippy::disallowed_methods)] // from crate::git::trusted_binary
fn start_bus_proxy(
    proxy: Option<PathBuf>,
    real: &Path,
    socket: &Path,
) -> std::io::Result<std::io::PipeReader> {
    let proxy = proxy.ok_or_else(|| {
        std::io::Error::other("xdg-dbus-proxy is not installed in the trusted dirs")
    })?;
    let _ = std::fs::remove_file(socket);
    let (mut ready, w) = std::io::pipe()?;
    let mut child = Command::new(proxy)
        .arg(dbus_path_address(real))
        .arg(socket)
        .arg("--filter")
        .args(BUS_TALK)
        .arg("--fd=1")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(w)
        .stderr(Stdio::null())
        .spawn()?;
    let ok = read_ready_byte(&mut ready, BUS_READY_TIMEOUT);
    if ok.is_err() {
        // A wedged proxy (or session bus) must not hold the server slot or
        // outlast `cplt mcp status`'s probe timeout (#1060).
        let _ = child.kill();
    }
    // Reaped whenever it exits, with the child or on its own.
    std::thread::spawn(move || child.wait());
    ok?;
    Ok(ready)
}

/// How long xdg-dbus-proxy gets to say it listens. `cplt mcp status` waits
/// this before its own `mcp_broker::PROBE_TIMEOUT` (10 s) starts, so the two
/// add up: at most 2 s + 10 s.
const BUS_READY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Read the one readiness byte from `r`, giving up after `timeout`.
fn read_ready_byte(
    r: &mut std::io::PipeReader,
    timeout: std::time::Duration,
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let mut pfd = libc::pollfd {
        fd: r.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let ms = libc::c_int::try_from(left.as_millis()).unwrap_or(libc::c_int::MAX);
        // SAFETY: one valid pollfd for the duration of the call.
        match unsafe { libc::poll(&raw mut pfd, 1, ms) } {
            0 => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("xdg-dbus-proxy was not ready within {}s", timeout.as_secs()),
                ));
            }
            n if n < 0 => {
                let e = std::io::Error::last_os_error();
                if e.kind() != std::io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
            _ => break,
        }
    }
    r.read_exact(&mut [0u8])
        .map_err(|_| std::io::Error::other("xdg-dbus-proxy exited before it was ready"))
}

/// bwrap's arguments for the Linux child, before `--`: every namespace
/// bwrap has, the network one included, so the only way out is the egress
/// socket. The host root read-only; private `/tmp` and `/run` (hiding the
/// host's sockets there, the system bus and docker's among them) and, if
/// it lives elsewhere, a private runtime dir; then writable `write_dirs`,
/// the session bus socket alone, and the egress socket.
/// What [`child_bwrap_args`] mounts, found on the host by
/// [`linux_child_command`].
#[derive(Default)]
struct ChildMounts<'a> {
    /// Dirs that get an empty tmpfs, remounted read-only once the grants
    /// are bound: `HOME`, and the XDG config and data dirs outside it.
    hide: &'a [PathBuf],
    write_dirs: &'a [PathBuf],
    /// Bound back read-only under the empty `HOME`.
    read_paths: &'a [PathBuf],
    runtime_dir: Option<&'a Path>,
    current_system: Option<&'a Path>,
    /// The Nix daemon's socket dirs that exist on this host.
    nix_sockets: &'a [PathBuf],
    bus: Option<&'a Path>,
    egress_socket: Option<&'a Path>,
    /// This binary, bound in at [`CHILD_RELAY_EXE`]: it may live in `HOME`.
    relay_exe: Option<&'a Path>,
    /// bwrap 0.8+: `--disable-userns`, no nested user namespaces.
    disable_userns: bool,
}

/// Whether this host's bwrap has `--disable-userns` (0.8+), from
/// `bwrap --version`; `None` without a trusted bwrap. Ubuntu 22.04 ships
/// 0.6: there the child runs without it, and `cplt doctor` warns.
pub fn bwrap_disables_userns() -> Option<bool> {
    #[cfg(target_os = "linux")]
    let bwrap = crate::sandbox::bubblewrap_probe::check_availability();
    #[cfg(not(target_os = "linux"))]
    let bwrap: Option<PathBuf> = None;
    bwrap.map(|b| disables_userns(&b))
}

#[allow(clippy::disallowed_methods)] // bwrap from the trusted dirs
fn disables_userns(bwrap: &Path) -> bool {
    static ANSWER: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ANSWER.get_or_init(|| {
        Command::new(bwrap)
            .arg("--version")
            .env_clear()
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()
            .is_some_and(|o| version_has_disable_userns(&String::from_utf8_lossy(&o.stdout)))
    })
}

/// `bubblewrap 0.9.0` and later than 0.8: true. The version is the first
/// word shaped `N.N`, so a distro suffix after it does not count.
fn version_has_disable_userns(out: &str) -> bool {
    let version = out.split_whitespace().find_map(|w| {
        let mut n = w.split('.');
        let major = n.next()?.parse::<u32>().ok()?;
        let minor: String = n.next()?.chars().take_while(char::is_ascii_digit).collect();
        Some((major, minor.parse::<u32>().ok()?))
    });
    version.is_some_and(|v| v >= (0, 8))
}

/// What gets an empty tmpfs in the Linux child: `home`, `config_home` and
/// `data_home` (the dirs `host_env_pairs` hands over), less those under
/// `/tmp`, `/run` or one already in the list.
fn hidden_dirs(home: &Path, config_home: &Path, data_home: Option<&Path>) -> Vec<PathBuf> {
    let mut hide: Vec<PathBuf> = Vec::new();
    for d in [Some(home), Some(config_home), data_home]
        .into_iter()
        .flatten()
    {
        let covered =
            d.starts_with("/tmp") || d.starts_with("/run") || hide.iter().any(|h| d.starts_with(h));
        if !covered {
            hide.push(d.to_path_buf());
        }
    }
    hide
}

/// Where the relay (this binary) appears inside the Linux child.
const CHILD_RELAY_EXE: &str = "/run/cplt-relay";

/// The Nix daemon's socket dirs. Reaching the daemon builds as a trusted
/// user (root on the host) or fetches through fixed-output derivations,
/// past the egress proxy.
const NIX_SOCKET_DIRS: &[&str] = &["/nix/var/nix/daemon-socket", "/nix/var/nix/gc-socket"];

fn child_bwrap_args(m: &ChildMounts) -> Vec<std::ffi::OsString> {
    let ChildMounts {
        hide,
        write_dirs,
        read_paths,
        runtime_dir,
        current_system,
        nix_sockets,
        bus,
        egress_socket,
        relay_exe,
        disable_userns,
    } = *m;
    let mut a: Vec<std::ffi::OsString> = [
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup",
        "--unshare-net",
        "--die-with-parent",
        "--new-session",
        "--ro-bind",
        "/",
        "/",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/run",
    ]
    .into_iter()
    .map(Into::into)
    .collect();
    if disable_userns {
        a.push("--disable-userns".into());
    }
    // NixOS: the system profile (and the trusted /run/current-system/sw/bin)
    // is a link into the read-only store; keep it under the private /run.
    if let Some(target) = current_system {
        a.extend([
            "--symlink".into(),
            target.into(),
            "/run/current-system".into(),
        ]);
    }
    if let Some(rt) = runtime_dir.filter(|d| !d.starts_with("/run") && !d.starts_with("/tmp")) {
        a.extend(["--tmpfs".into(), rt.into()]);
    }
    for d in nix_sockets {
        a.extend(["--tmpfs".into(), d.into()]);
    }
    for h in hide {
        a.extend(["--tmpfs".into(), h.into()]);
    }
    let mut bind = |flag: &str, src: &Path, dst: &Path| {
        a.extend([flag.into(), src.into(), dst.into()]);
    };
    for d in write_dirs {
        bind("--bind", d, d);
    }
    for p in read_paths {
        bind("--ro-bind-try", p, p);
    }
    for h in hide {
        // The empty dir itself read-only, as the rest of the root is.
        a.extend(["--remount-ro".into(), h.into()]);
    }
    let mut bind = |flag: &str, src: &Path, dst: &Path| {
        a.extend([flag.into(), src.into(), dst.into()]);
    };
    if let Some(exe) = relay_exe {
        bind("--ro-bind", exe, Path::new(CHILD_RELAY_EXE));
    }
    if let Some(bus) = bus {
        bind("--ro-bind", bus, Path::new(CHILD_BUS_SOCKET));
    }
    if let Some(sock) = egress_socket {
        bind("--ro-bind", sock, Path::new(CHILD_EGRESS_SOCKET));
    }
    a
}

/// The host child's environment, also the credential probe's, so the two
/// never disagree. Cleared, then: HOME, the trusted PATH, LANG, and
/// on Linux, for a `keychain` mechanism only, the session bus
/// (`DBUS_SESSION_BUS_ADDRESS`, `XDG_RUNTIME_DIR`), which go-keyring needs
/// to reach the Secret Service on the host, and
/// `XDG_CONFIG_HOME`/`XDG_DATA_HOME`, where nais (`os.UserConfigDir`) keeps
/// its login. The child runs on the host, not in the sandbox.
pub(crate) fn host_env(cmd: &mut Command, home: &Path, keychain: bool) {
    cmd.env_clear();
    for (k, v) in host_env_pairs(home, keychain, &|k| std::env::var_os(k)) {
        cmd.env(k, v);
    }
}

fn host_env_pairs(
    home: &Path,
    keychain: bool,
    get: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> Vec<(&'static str, std::ffi::OsString)> {
    let mut env = vec![
        ("HOME", home.as_os_str().to_owned()),
        ("PATH", crate::git::TRUSTED_BIN_DIRS.join(":").into()),
    ];
    let mut keep = vec!["LANG"];
    if cfg!(target_os = "linux") {
        keep.extend(["XDG_CONFIG_HOME", "XDG_DATA_HOME"]);
        if keychain {
            keep.extend(["DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"]);
        }
    }
    env.extend(keep.into_iter().filter_map(|k| get(k).map(|v| (k, v))));
    env
}

/// One client connection: the id line, then JSON-RPC lines both ways until
/// either side ends. The child lives exactly as long as the connection: an
/// MCP stdio session cannot be resumed, so the client reconnects and
/// re-initializes against a fresh child.
pub(crate) fn serve(shared: &Shared, stream: UnixStream) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let Ok(read_half) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(read_half);
    let client = Arc::new(Mutex::new(stream));
    let refuse = |msg: &str| {
        write_line(
            &client,
            &error_line(&Value::Null, DENIED, &format!("cplt: {msg}")),
        );
    };
    let Some(id) = read_line(&mut reader, 512) else {
        return;
    };
    // macOS only: no host opener on Linux (owner decision 2026-11-17).
    if super::open_url::HOST_OPENER && id == super::open_url::OP_LINE && shared.open_url_enabled() {
        if let Ok(mut w) = client.lock() {
            super::open_url::serve(
                &mut reader,
                &mut *w,
                &shared.open_hosts,
                &shared.open_limiter,
                &shared.home,
                &shared.log,
                &shared.open_records,
            );
        }
        return;
    }
    let Some(server) = shared.servers.get(&id) else {
        refuse("no brokered MCP server with that id");
        return;
    };
    let spec = &server.spec;
    if let Ok(s) = client.lock() {
        let _ = s.set_read_timeout(None);
    }
    let child = {
        let Ok(mut slot) = server.child.lock() else {
            return;
        };
        // Under the slot lock: Drop sets `stop` before scanning the slots,
        // so either it sees this child or no child is started.
        if shared.stop.load(Ordering::Acquire) {
            return;
        }
        if slot.is_some() {
            // ponytail: one client per server; multiplexing needs id rewriting.
            refuse("this MCP server already has a client in this session");
            return;
        }
        let Ok(mut spawns) = server.spawns.lock() else {
            return;
        };
        while spawns
            .front()
            .is_some_and(|t| t.elapsed() > Duration::from_secs(60))
        {
            spawns.pop_front();
        }
        if spawns.len() >= SPAWNS_PER_MINUTE {
            shared.log.line(
                &spec.id,
                &format!(
                    "stopped after {SPAWNS_PER_MINUTE} restarts in a minute; see the proxy log"
                ),
            );
            refuse("server stopped after too many restarts");
            return;
        }
        spawns.push_back(Instant::now());
        match spawn_child(shared, server) {
            Ok(c) => {
                shared.log.line(&spec.id, "started");
                let c = Arc::new(Mutex::new(c));
                *slot = Some(Arc::clone(&c));
                c
            }
            Err(e) => {
                shared
                    .log
                    .line(&spec.id, &format!("FAIL cannot start: {e}"));
                refuse("cannot start the server");
                return;
            }
        }
    };
    let (stdin, stdout) = {
        let Ok(mut c) = child.lock() else { return };
        (c.stdin.take(), c.stdout.take())
    };
    let (Some(stdin), Some(stdout)) = (stdin, stdout) else {
        return;
    };
    let stdin: Arc<Mutex<ChildStdin>> = Arc::new(Mutex::new(stdin));
    let pending = Arc::new(Mutex::new(Pending::default()));

    // Server → client. On child exit, close the client's socket.
    let out = {
        let (client, stdin, pending) = (
            Arc::clone(&client),
            Arc::clone(&stdin),
            Arc::clone(&pending),
        );
        let spec = spec.clone();
        let log = shared.log.clone();
        std::thread::spawn(move || {
            let mut r = BufReader::new(stdout);
            while let Some(line) = read_line(&mut r, MAX_MESSAGE) {
                if auth_error(&line) {
                    let fix = spec
                        .login
                        .as_deref()
                        .map(|l| format!(" Fix: {l}"))
                        .unwrap_or_default();
                    log.line(&spec.id, &format!("FAIL not logged in on the host.{fix}"));
                }
                let action = match pending.lock() {
                    Ok(mut p) => {
                        let a = on_server(&line, &spec, "", &mut p);
                        if let Some(text) = p.1.take() {
                            log.line(&spec.id, &text);
                        }
                        a
                    }
                    Err(_) => break,
                };
                match action {
                    Action::Forward(l) => {
                        if !write_line(&client, &l) {
                            break;
                        }
                    }
                    Action::Reply(l, _) => {
                        write_line(&stdin, &l);
                    }
                    Action::Drop => {}
                }
            }
            if let Ok(c) = client.lock() {
                let _ = c.shutdown(std::net::Shutdown::Both);
            }
        })
    };

    // Deadline: about ten times a second, time out requests past
    // CALL_TIMEOUT. Written under the pending lock, so a reused id never
    // gets the stale error.
    let done = Arc::new(AtomicBool::new(false));
    // Cancels go through a bounded channel to a writer thread: a child that
    // stops reading stdin must not stall the ticker (the timeout replies
    // still go out). The writer unblocks when the child is killed.
    let (cancel_tx, cancel_rx) = std::sync::mpsc::sync_channel::<String>(64);
    let canceller = {
        let stdin = Arc::clone(&stdin);
        std::thread::spawn(move || {
            while let Ok(c) = cancel_rx.recv() {
                if !write_line(&stdin, &c) {
                    break;
                }
            }
        })
    };
    let ticker = {
        let (client, pending, done) =
            (Arc::clone(&client), Arc::clone(&pending), Arc::clone(&done));
        let (log, id) = (shared.log.clone(), spec.id.clone());
        std::thread::spawn(move || {
            while !done.load(Ordering::Acquire) {
                let Ok(mut p) = pending.lock() else { break };
                for (error, cancel, _) in p.evict(CALL_TIMEOUT) {
                    log.line(&id, "FAIL request timed out");
                    write_line(&client, &error);
                    // Best effort: a full queue means the child is stuck.
                    let _ = cancel_tx.try_send(cancel);
                }
                drop(p);
                if done.load(Ordering::Acquire) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        })
    };

    // Client → server.
    while let Some(line) = read_line(&mut reader, MAX_MESSAGE) {
        let action = match pending.lock() {
            Ok(mut p) => {
                let a = on_client(&line, spec, "", &mut p);
                if let Some(text) = p.1.take() {
                    shared.log.line(&spec.id, &text);
                }
                a
            }
            Err(_) => break,
        };
        match action {
            Action::Forward(l) => {
                if !write_line(&stdin, &l) {
                    break;
                }
            }
            Action::Reply(l, log) => {
                if let Some(text) = log {
                    shared.log.line(&spec.id, &text);
                }
                if !write_line(&client, &l) {
                    break;
                }
            }
            Action::Drop => {}
        }
    }
    // Client gone (or the socket was closed): end the child.
    done.store(true, Ordering::Release);
    drop(stdin);
    // Kill before freeing the slot: a broker shutdown in between must still
    // find the child, and its temp dir must outlive it.
    kill(&child);
    #[cfg(test)]
    if let Some(hook) = server.teardown_hook.lock().unwrap().take() {
        hook(server);
    }
    if let Ok(mut slot) = server.child.lock()
        && slot.as_ref().is_some_and(|c| Arc::ptr_eq(c, &child))
    {
        *slot = None;
    }
    let _ = out.join();
    let _ = ticker.join();
    let _ = canceller.join();
}

#[cfg(test)]
// Most of these need the macOS-only runtime.
mod tests {
    /// #1060: a proxy that never writes its ready byte fails in bounded time.
    #[test]
    fn bus_proxy_that_never_gets_ready_times_out() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("xdg-dbus-proxy");
        std::fs::write(&fake, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let start = std::time::Instant::now();
        let err =
            super::start_bus_proxy(Some(fake), dir.path(), &dir.path().join("s")).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "{err}");
        assert!(start.elapsed() < crate::discover::PROBE_TIMEOUT);
    }

    /// A signal landing during the wait (EINTR) does not end it.
    #[test]
    fn read_ready_byte_survives_eintr() {
        use std::io::Write;
        extern "C" fn noop(_: libc::c_int) {}
        // SAFETY: a no-op handler, so SIGUSR1 interrupts poll instead of
        // killing the test process.
        unsafe { libc::signal(libc::SIGUSR1, noop as *const () as libc::sighandler_t) };
        let (mut r, mut w) = std::io::pipe().unwrap();
        // SAFETY: the calling thread's own handle.
        let me = unsafe { libc::pthread_self() } as usize;
        let t = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            // SAFETY: `me` is blocked in read_ready_byte below until `w` writes.
            unsafe { libc::pthread_kill(me as libc::pthread_t, libc::SIGUSR1) };
            std::thread::sleep(std::time::Duration::from_millis(100));
            w.write_all(b"x").unwrap();
        });
        super::read_ready_byte(&mut r, std::time::Duration::from_secs(5)).unwrap();
        t.join().unwrap();
    }

    /// #1060: the wedged proxy is killed on timeout, not left running.
    #[test]
    fn bus_proxy_is_killed_on_timeout() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("xdg-dbus-proxy");
        let pidfile = dir.path().join("pid");
        std::fs::write(
            &fake,
            format!(
                "#!/bin/sh\necho $$ > '{}'\nexec sleep 30\n",
                pidfile.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        super::start_bus_proxy(Some(fake), dir.path(), &dir.path().join("s")).unwrap_err();
        let pid: libc::pid_t = std::fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // The reaper thread waits on it; give it a moment.
        let gone = (0..50).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            // SAFETY: signal 0 only checks that the pid exists.
            (unsafe { libc::kill(pid, 0) }) != 0
        });
        assert!(gone, "proxy {pid} still running after the timeout");
    }

    #[test]
    fn read_ready_byte_returns_once_written_and_times_out_when_not() {
        use std::io::Write;
        let (mut r, mut w) = std::io::pipe().unwrap();
        let t = std::time::Duration::from_millis(100);
        assert_eq!(
            super::read_ready_byte(&mut r, t).unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
        w.write_all(b"x").unwrap();
        super::read_ready_byte(&mut r, t).unwrap();
        drop(w);
        assert!(super::read_ready_byte(&mut r, t).is_err());
    }

    use super::*;
    use crate::mcp_broker::test_util::*;

    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use serde_json::Value;

    /// As `tests/common::sandbox_usable`: false where sandbox-exec cannot
    /// apply a profile (inside cplt's own sandbox), unless CI requires it.
    #[cfg(target_os = "macos")]
    #[allow(clippy::disallowed_methods)] // fixed /usr/bin path
    fn sandbox_usable() -> bool {
        let ok = Command::new("/usr/bin/sandbox-exec")
            .args(["-p", "(version 1)(allow default)", "/usr/bin/true"])
            .output()
            .is_ok_and(|o| o.status.success());
        assert!(
            ok || std::env::var("CPLT_TEST_REQUIRE_SANDBOX").as_deref() != Ok("1"),
            "sandbox required by CPLT_TEST_REQUIRE_SANDBOX but unavailable"
        );
        ok
    }

    #[test]
    fn resolve_existing_prefix_keeps_the_missing_tail() {
        let tmp = std::env::temp_dir();
        let real = tmp.canonicalize().unwrap();
        let p = tmp.join("cplt-849-missing/a/b");
        assert_eq!(
            resolve_existing_prefix(&p),
            real.join("cplt-849-missing/a/b")
        );
        let link = real.join(format!("cplt-849-link-{}", std::process::id()));
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let got = resolve_existing_prefix(&link.join("nais"));
        let _ = std::fs::remove_file(&link);
        assert_eq!(got, real.join("nais"));
    }

    fn strings(a: Vec<std::ffi::OsString>) -> Vec<String> {
        a.into_iter().map(|a| a.into_string().unwrap()).collect()
    }

    /// #849: the Linux child's namespace. Every namespace, the network one
    /// included; the host root read-only with private /tmp and /run, and
    /// only then the write dirs, the filtered bus and the egress socket, so
    /// no tmpfs hides them.
    #[test]
    fn child_bwrap_args_isolate_the_network_and_bind_only_the_grants() {
        let args = strings(child_bwrap_args(&ChildMounts {
            hide: &[PathBuf::from("/home/u")],
            write_dirs: &[PathBuf::from("/home/u/.config/nais")],
            read_paths: &[PathBuf::from("/home/u/.netrc")],
            relay_exe: Some(Path::new("/home/u/.local/bin/cplt")),
            runtime_dir: Some(Path::new("/run/user/1000")),
            bus: Some(Path::new("/tmp/cplt-mcp-x/b0")),
            egress_socket: Some(Path::new("/tmp/cplt-mcp-x/e0")),
            ..ChildMounts::default()
        }));
        let s = args.join(" ");
        for ns in ["user", "pid", "ipc", "uts", "cgroup", "net"] {
            assert!(args.contains(&format!("--unshare-{ns}")), "{s}");
        }
        assert!(args.contains(&"--die-with-parent".into()), "{s}");
        let tail = "--ro-bind / / --proc /proc --dev /dev --tmpfs /tmp --tmpfs /run \
                    --tmpfs /home/u \
                    --bind /home/u/.config/nais /home/u/.config/nais \
                    --ro-bind-try /home/u/.netrc /home/u/.netrc \
                    --remount-ro /home/u \
                    --ro-bind /home/u/.local/bin/cplt /run/cplt-relay \
                    --ro-bind /tmp/cplt-mcp-x/b0 /run/cplt-bus \
                    --ro-bind /tmp/cplt-mcp-x/e0 /tmp/cplt-egress.sock";
        assert!(s.ends_with(tail), "{s}");
        let writable: Vec<_> = args
            .windows(2)
            .filter(|w| w[0] == "--bind")
            .map(|w| w[1].as_str())
            .collect();
        assert_eq!(writable, ["/home/u/.config/nais"], "{s}");

        // No egress, no bus: neither socket is bound. A runtime dir outside
        // /run gets its own tmpfs.
        let bare = strings(child_bwrap_args(&ChildMounts {
            runtime_dir: Some(Path::new("/var/rt")),
            ..ChildMounts::default()
        }));
        assert!(bare.contains(&"--unshare-net".into()));
        assert!(
            bare.ends_with(&["--tmpfs".into(), "/var/rt".into()]),
            "{bare:?}"
        );
        assert!(
            !bare
                .iter()
                .any(|a| a == "--bind" || a == CHILD_EGRESS_SOCKET || a == CHILD_BUS_SOCKET)
        );
    }

    /// #849: a keychain server whose host has a session bus but no
    /// xdg-dbus-proxy gets no bus at all, never the host's own.
    #[test]
    fn no_dbus_proxy_no_bus() {
        let b = cat_broker();
        let server = &b.shared.servers["io.github.nais/nais-mcp"];
        assert!(server.spec.credential.keychain);
        let dir = tempfile::tempdir().unwrap();
        let host_bus = dir.path().join("bus");
        let _l = std::os::unix::net::UnixListener::bind(&host_bus).unwrap();
        let addr = format!("unix:path={}", host_bus.display());
        let mut setup = ChildSetup::default();
        let bus = temp_env::with_var("DBUS_SESSION_BUS_ADDRESS", Some(&addr), || {
            child_bus(&b.shared, server, None, None, &mut setup)
        });
        assert_eq!(bus, None);
        assert_eq!(setup.unset, ["DBUS_SESSION_BUS_ADDRESS"]);
        assert!(setup.env.is_empty() && setup.sync.is_none());
        assert!(!server.bus_socket.exists());
        // bwrap then binds no bus socket.
        let s = strings(child_bwrap_args(&ChildMounts {
            bus,
            ..ChildMounts::default()
        }));
        assert!(!s.iter().any(|a| a == CHILD_BUS_SOCKET), "{s:?}");
    }

    #[test]
    fn disable_userns_from_bwrap_0_8() {
        for (out, want) in [
            ("bubblewrap 0.6.1\n", false),
            ("bubblewrap 0.8.0\n", true),
            ("bubblewrap 0.11.0", true),
            ("bubblewrap 1.0", true),
            ("bubblewrap 0.9.0 (distro)", true),
            ("bubblewrap 0.6.1 (Ubuntu 1.2)", false),
            ("", false),
        ] {
            assert_eq!(version_has_disable_userns(out), want, "{out:?}");
        }
        let on = strings(child_bwrap_args(&ChildMounts {
            disable_userns: true,
            ..ChildMounts::default()
        }));
        let at = |a: &[String], f: &str| a.iter().position(|x| x == f);
        // After --unshare-user, which it needs.
        assert!(
            at(&on, "--disable-userns") > at(&on, "--unshare-user"),
            "{on:?}"
        );
        let off = strings(child_bwrap_args(&ChildMounts::default()));
        assert!(at(&off, "--disable-userns").is_none());
    }

    /// NixOS: the daemon's socket dirs get a tmpfs each, so the child
    /// cannot ask the daemon to build (as root) or fetch (past the proxy).
    #[test]
    fn child_bwrap_args_hide_the_nix_daemon() {
        let dirs: Vec<PathBuf> = NIX_SOCKET_DIRS.iter().map(PathBuf::from).collect();
        let s = strings(child_bwrap_args(&ChildMounts {
            nix_sockets: &dirs,
            ..ChildMounts::default()
        }))
        .join(" ");
        assert!(
            s.contains("--tmpfs /nix/var/nix/daemon-socket --tmpfs /nix/var/nix/gc-socket"),
            "{s}"
        );
        // After the root bind, or the root would cover it again.
        assert!(
            s.find("--ro-bind / /") < s.find("--tmpfs /nix/var/nix/daemon-socket"),
            "{s}"
        );
    }

    /// Config and data dirs outside HOME are hidden like HOME, before the
    /// grant in them is bound, and remounted read-only after it.
    #[test]
    fn xdg_dirs_outside_home_are_hidden_too() {
        let h = |c: &str, d: Option<&str>| {
            hidden_dirs(Path::new("/home/u"), Path::new(c), d.map(Path::new))
        };
        assert_eq!(h("/home/u/.config", None), [PathBuf::from("/home/u")]);
        assert_eq!(
            h("/srv/cfg", Some("/srv/data")),
            ["/home/u", "/srv/cfg", "/srv/data"].map(PathBuf::from)
        );
        assert_eq!(h("/tmp/cfg", Some("/run/d")), [PathBuf::from("/home/u")]);
        let hide = h("/srv/cfg", None);
        let s = strings(child_bwrap_args(&ChildMounts {
            hide: &hide,
            write_dirs: &[PathBuf::from("/srv/cfg/nais")],
            ..ChildMounts::default()
        }))
        .join(" ");
        assert!(
            s.contains(
                "--tmpfs /home/u --tmpfs /srv/cfg --bind /srv/cfg/nais /srv/cfg/nais \
                 --remount-ro /home/u --remount-ro /srv/cfg"
            ),
            "{s}"
        );
    }

    /// NixOS: a program under /run/current-system/sw/bin (a trusted dir)
    /// still resolves after the private /run, through the restored link.
    #[test]
    fn child_bwrap_args_keep_nixos_current_system() {
        let store = Path::new("/nix/store/abc-nixos-system");
        let args = strings(child_bwrap_args(&ChildMounts {
            current_system: Some(store),
            ..ChildMounts::default()
        }));
        let s = args.join(" ");
        assert!(
            s.contains("--tmpfs /run --symlink /nix/store/abc-nixos-system /run/current-system"),
            "{s}"
        );
        let program = Path::new("/run/current-system/sw/bin/nais");
        let rest = program.strip_prefix("/run/current-system").unwrap();
        assert_eq!(
            store.join(rest),
            Path::new("/nix/store/abc-nixos-system/sw/bin/nais")
        );
    }

    #[test]
    fn pick_session_bus_takes_an_existing_socket_only() {
        let sock = |p: &Path| p == Path::new("/run/user/1000/bus") || p == Path::new("/x y/bus");
        let rt = Some(Path::new("/run/user/1000"));
        assert_eq!(
            pick_session_bus(Some("unix:path=/run/user/1000/bus,guid=abc"), None, sock),
            Some(PathBuf::from("/run/user/1000/bus"))
        );
        // Escaped, and a later entry when the first is not a socket.
        assert_eq!(
            pick_session_bus(Some("unix:path=/gone;unix:path=/x%20y/bus"), None, sock),
            Some(PathBuf::from("/x y/bus"))
        );
        assert_eq!(
            pick_session_bus(Some("unix:abstract=/tmp/dbus-x"), rt, sock),
            None
        );
        assert_eq!(
            pick_session_bus(Some("tcp:host=localhost,port=1"), rt, sock),
            None
        );
        // Unset: the runtime dir's bus, if it is there.
        assert_eq!(
            pick_session_bus(None, rt, sock),
            Some(PathBuf::from("/run/user/1000/bus"))
        );
        assert_eq!(
            pick_session_bus(None, Some(Path::new("/var/rt")), sock),
            None
        );
        assert_eq!(pick_session_bus(None, None, sock), None);
    }

    #[test]
    fn dbus_path_address_escapes() {
        assert_eq!(
            dbus_path_address(Path::new("/run/user/1000/bus")),
            "unix:path=/run/user/1000/bus"
        );
        assert_eq!(
            dbus_path_address(Path::new("/x y,z")),
            "unix:path=/x%20y%2cz"
        );
    }

    #[test]
    fn redact_masks_token_shaped_runs_only() {
        assert_eq!(
            redact("error: token eyJhbGciOiJIUzI1NiJ9.e30.abc expired"),
            "error: token [redacted] expired"
        );
        assert_eq!(
            redact("dial tcp: connect refused"),
            "dial tcp: connect refused"
        );
    }

    #[test]
    fn stderr_is_capped_and_redacted() {
        let file = std::env::temp_dir().join(format!("cplt-849-stderr-{}.log", std::process::id()));
        let log = Log {
            level: crate::proxy::ProxyLogLevel::default(),
            file: Some(file.clone()),
        };
        let mut input = String::from("secret ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaa\n");
        // A token across the 512-byte cut must not leak its tail.
        input.push_str(&"y ".repeat(250));
        input.push_str(" ghp_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n");
        input.push_str(&"x \n".repeat(20_000));
        log_stderr(std::io::Cursor::new(input), &log, "t");
        let out = std::fs::read_to_string(&file).unwrap();
        let _ = std::fs::remove_file(&file);
        assert!(
            !out.contains("ghp_") && !out.contains("bbbb") && !out.contains("y y"),
            "{out}"
        );
        assert!(out.contains("[line over 512 bytes dropped]"), "{out}");
        assert!(out.contains("cap reached"));
        assert_eq!(out.lines().count(), STDERR_CAP + 1);
    }

    /// A throwaway login keychain in its own HOME. `security create-keychain`
    /// adds the keychain to the search list of the caller's HOME, so with the
    /// real one a killed test leaves a dead entry behind for every later lookup.
    #[cfg(target_os = "macos")]
    struct TempKeychain {
        home: PathBuf,
        path: String,
    }

    #[cfg(target_os = "macos")]
    #[allow(clippy::disallowed_methods)] // fixed /usr/bin paths
    impl TempKeychain {
        /// `None` when `security` cannot be started.
        fn new(tag: &str) -> Option<Self> {
            let home = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("cplt-{tag}-kc-{}", std::process::id()));
            let dir = home.join("Library/Keychains");
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("login.keychain-db").to_str().unwrap().to_string();
            let tmp = Self { home, path };
            let made = Command::new("/usr/bin/security")
                .args(["create-keychain", "-p", "test", &tmp.path])
                .env("HOME", &tmp.home)
                .output()
                .ok()?;
            // Read with the caller's HOME: the list a leak would end up in.
            let list = Command::new("/usr/bin/security")
                .args(["list-keychains", "-d", "user"])
                .output()
                .unwrap();
            let leaked = String::from_utf8_lossy(&list.stdout).contains(&tmp.path);
            if leaked {
                let _ = Command::new("/usr/bin/security")
                    .args(["delete-keychain", &tmp.path])
                    .output();
            }
            assert!(made.status.success(), "create-keychain failed");
            assert!(list.status.success(), "list-keychains failed");
            assert!(!leaked, "temp keychain is in the caller's search list");
            Some(tmp)
        }

        fn security(&self, args: &[&str]) -> std::process::Output {
            Command::new("/usr/bin/security")
                .args(args)
                .env("HOME", &self.home)
                .output()
                .unwrap()
        }
    }

    #[cfg(target_os = "macos")]
    impl Drop for TempKeychain {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.home);
        }
    }

    /// #849 refresh bug: Security.framework rewrites a file keychain in the
    /// caller (temp sibling, then rename). keychain=true must allow it, and
    /// keychain=false is the control. Only an explicit temp keychain is used.
    #[cfg(target_os = "macos")]
    #[test]
    #[allow(clippy::disallowed_methods)] // fixed /usr/bin paths
    fn child_profile_keychain_write_needs_the_keychain_grant() {
        if !sandbox_usable() {
            return;
        }
        let Some(tmp) = TempKeychain::new("849") else {
            return;
        };
        let (home, kc) = (&tmp.home, tmp.path.as_str());
        let add = |keychain: bool, acct: &str, drop: Option<&str>| {
            let profile = crate::sandbox::mcp_child_profile(home, &[], keychain, None).unwrap();
            let profile = match drop {
                Some(rule) => {
                    assert!(profile.contains(rule), "{rule} not in profile");
                    profile.replace(rule, "")
                }
                None => profile,
            };
            Command::new("/usr/bin/sandbox-exec")
                .args(["-p", &profile, "--", "/usr/bin/security"])
                .args([
                    "add-generic-password",
                    "-U",
                    "-a",
                    acct,
                    "-s",
                    "cplt-test",
                    "-w",
                    "x",
                    kc,
                ])
                .env("HOME", home)
                .output()
                .unwrap()
                .status
                .success()
        };
        let denied = !add(false, "t0", None);
        let allowed = add(true, "t1", None);
        assert!(denied, "control: keychain=false still wrote the keychain");
        assert!(allowed, "keychain=true could not write the keychain");
        // #911: the measured Mach list is load-bearing. Drop any one name
        // and the same write fails.
        for name in crate::sandbox::MCP_CHILD_MACH_SERVICES {
            let rule = format!("(allow mach-lookup (global-name \"{name}\"))\n");
            assert!(!add(true, "t2", Some(&rule)), "write passed without {name}");
        }
    }

    /// #1050: a child without the keychain grant (credential `none`) must
    /// not read a keychain item: no SecurityServer lookup, no keychain
    /// change notification. keychain=true is the control. Temp keychain only.
    #[cfg(target_os = "macos")]
    #[test]
    #[allow(clippy::disallowed_methods)] // fixed /usr/bin paths
    fn child_profile_keychain_read_needs_the_keychain_grant() {
        if !sandbox_usable() {
            return;
        }
        let Some(tmp) = TempKeychain::new("1050") else {
            return;
        };
        let (home, kc) = (&tmp.home, tmp.path.as_str());
        let added = tmp.security(&[
            "add-generic-password",
            "-a",
            "a",
            "-s",
            "cplt-1050",
            "-w",
            "secret",
            "-A",
            kc,
        ]);
        assert!(added.status.success(), "add-generic-password failed");
        let read = |keychain: bool| {
            let profile = crate::sandbox::mcp_child_profile(home, &[], keychain, None).unwrap();
            let out = Command::new("/usr/bin/sandbox-exec")
                .args(["-p", &profile, "--", "/usr/bin/security"])
                .args(["find-generic-password", "-s", "cplt-1050", "-w", kc])
                .env("HOME", home)
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).contains("secret")
        };
        assert!(read(true), "control: keychain=true could not read the item");
        assert!(!read(false), "keychain=false read a keychain item");
    }

    /// The kernel, not the profile text: the child cannot look up
    /// nsurlsessiond, which would fetch URLs past the egress rule. It is
    /// not on the measured Mach list (#911); the control adds a blanket allow.
    #[cfg(target_os = "macos")]
    #[test]
    #[allow(clippy::disallowed_methods)] // fixed /usr/bin paths
    fn child_profile_denies_nsurlsessiond_lookup() {
        if !sandbox_usable() {
            return;
        }
        // The real interpreter, not the /usr/bin stub (see below).
        let out = Command::new("/usr/bin/python3")
            .args(["-c", "import sys; print(sys.executable)"])
            // The stub caches under $HOME/Library/Caches (#1273).
            .env("HOME", std::env::temp_dir())
            .output()
            .unwrap();
        let py_bin = String::from_utf8(out.stdout).unwrap().trim().to_string();
        let probe = "import ctypes,sys;l=ctypes.CDLL('/usr/lib/libSystem.B.dylib');\
            p=ctypes.c_uint();sys.exit(l.bootstrap_look_up(\
            ctypes.c_uint.in_dll(l,'bootstrap_port'),b'com.apple.nsurlsessiond',ctypes.byref(p)) != 0)";
        let home = std::env::temp_dir().canonicalize().unwrap();
        let profile = crate::sandbox::mcp_child_profile(&home, &[], false, None).unwrap();
        let reach = |profile: &str| {
            Command::new("/usr/bin/sandbox-exec")
                .args(["-p", profile, "--", &py_bin, "-I", "-c", probe])
                .status()
                .unwrap()
                .success()
        };
        // Control: the blanket allow #911 replaced.
        let control = format!("{profile}(allow mach-lookup)\n");
        assert!(reach(&control), "control: nsurlsessiond unreachable");
        assert!(!reach(&profile), "child looked up nsurlsessiond");
    }

    /// The kernel, not the profile text: inside the child profile a TCP
    /// connect reaches only the egress port, not another local port and not
    /// a remote host.
    #[cfg(target_os = "macos")]
    #[test]
    #[allow(clippy::disallowed_methods)] // fixed /usr/bin paths
    fn child_profile_allows_only_the_egress_port() {
        if !sandbox_usable() {
            return;
        }
        let allowed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = |l: &std::net::TcpListener| l.local_addr().unwrap().port();
        let home = std::env::temp_dir().canonicalize().unwrap();
        // Written with the /var spelling: child_command canonicalizes, so
        // the test must too, or a /private/var mismatch would pass silently.
        let wdir = home.join(format!("cplt-849-wd-{}", std::process::id()));
        std::fs::create_dir_all(&wdir).unwrap();
        let profile = crate::sandbox::mcp_child_profile(
            &home,
            &[wdir.canonicalize().unwrap()],
            false,
            Some(port(&allowed)),
        )
        .unwrap();
        let run = |args: &[&str]| {
            Command::new("/usr/bin/sandbox-exec")
                .args(["-p", &profile, "--"])
                .args(args)
                .env("HOME", &home)
                .output()
                .unwrap()
                .status
                .success()
        };
        let nc = |host: &str, p: u16| run(&["/usr/bin/nc", "-z", "-G", "2", host, &p.to_string()]);
        assert!(nc("127.0.0.1", port(&allowed)), "egress port refused");
        assert!(!nc("127.0.0.1", port(&other)), "another local port reached");
        assert!(!nc("1.1.1.1", 443), "a remote host reached");
        // A unix socket under ~/.gradle (a daemon's) and a listener: denied.
        // `home` is the profile's HOME, so this is the path the agent
        // profile's Gradle rule would have opened.
        let sock_dir = home.join(".gradle");
        std::fs::create_dir_all(&sock_dir).unwrap();
        let sock = sock_dir.join(format!("cplt-849-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        // The real interpreter, not the /usr/bin stub, which runs xcodebuild
        // and fails inside a sandbox on CI runners (as in tests/mcp_broker.rs).
        let out = Command::new("/usr/bin/python3")
            .args(["-c", "import sys; print(sys.executable)"])
            // The stub caches under $HOME/Library/Caches (#1273).
            .env("HOME", std::env::temp_dir())
            .output()
            .unwrap();
        let py_bin = String::from_utf8(out.stdout).unwrap().trim().to_string();
        let py_bin = py_bin.as_str();
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let s = format!(
            "import socket;socket.socket(socket.AF_UNIX).connect({:?})",
            sock.display().to_string()
        );
        let host = |a: &[&str]| {
            // python's xcrun stub caches under $HOME/Library/Caches (#1273).
            let mut c = Command::new(a[0]);
            c.args(&a[1..]).env("HOME", &home);
            c.status().unwrap().success()
        };
        assert!(
            host(&[py_bin, "-c", &s]),
            "control: socket unreachable on the host"
        );
        assert!(!run(&[py_bin, "-c", &s]), "reached a ~/.gradle socket");
        drop(listener);
        let _ = std::fs::remove_file(&sock);
        let py = "import socket;s=socket.socket();s.bind(('127.0.0.1',0));s.listen()";
        assert!(host(&[py_bin, "-c", py]), "control: bind fails on the host");
        assert!(!run(&[py_bin, "-c", py]), "bound a listener");
        // Writes: inside a write_dir yes, elsewhere no.
        let inside = wdir.join("ok");
        assert!(
            run(&["/usr/bin/touch", &inside.display().to_string()]),
            "write_dir not writable"
        );
        let _ = std::fs::remove_dir_all(&wdir);
        let st = Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &profile, "--", "/usr/bin/touch"])
            .arg(home.join(format!("cplt-849-w-{}", std::process::id())))
            .status()
            .unwrap();
        assert!(!st.success(), "wrote outside write_dirs");
    }

    #[test]
    fn the_host_child_keeps_the_bus_and_xdg_dirs_on_linux_only() {
        let get = |k: &str| {
            matches!(
                k,
                "DBUS_SESSION_BUS_ADDRESS"
                    | "XDG_RUNTIME_DIR"
                    | "XDG_CONFIG_HOME"
                    | "XDG_DATA_HOME"
                    | "LANG"
                    | "SECRET"
            )
            .then(|| std::ffi::OsString::from(format!("v-{k}")))
        };
        let env = host_env_pairs(Path::new("/home/u"), true, &get);
        let names: Vec<&str> = env.iter().map(|(k, _)| *k).collect();
        assert!(
            names.contains(&"HOME") && names.contains(&"LANG"),
            "{names:?}"
        );
        assert!(
            !names.contains(&"SECRET"),
            "nothing else from cplt's env: {names:?}"
        );
        for k in [
            "DBUS_SESSION_BUS_ADDRESS",
            "XDG_RUNTIME_DIR",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
        ] {
            assert_eq!(
                names.contains(&k),
                cfg!(target_os = "linux"),
                "{k}: {names:?}"
            );
        }
        // The session bus only for a mechanism that reads the keychain.
        let bare = host_env_pairs(Path::new("/home/u"), false, &get);
        assert!(
            !bare
                .iter()
                .any(|(k, _)| matches!(*k, "DBUS_SESSION_BUS_ADDRESS" | "XDG_RUNTIME_DIR")),
            "{bare:?}"
        );
    }

    #[test]
    fn failures_reach_the_terminal_at_every_level() {
        use crate::proxy::ProxyLogLevel::{All, Blocked, None as Silent};
        for level in [Silent, Blocked, All] {
            assert!(to_terminal(level, "tools/call → DENIED tool"));
            assert!(to_terminal(
                level,
                "egress → connect failed example.com (timed out)"
            ));
            assert!(to_terminal(level, "egress → DENIED example.com"));
            assert!(to_terminal(level, "FAIL not logged in on the host."));
            assert!(to_terminal(level, "stopped after 3 restarts in a minute"));
        }
        assert!(!to_terminal(Silent, "started"));
        assert!(!to_terminal(Blocked, "started"));
        assert!(to_terminal(All, "started"));
    }

    #[test]
    fn kill_terminates_and_never_signals_a_reaped_child() {
        #[allow(clippy::disallowed_methods)]
        let c = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let c = Mutex::new(c);
        let start = Instant::now();
        kill(&c);
        assert!(start.elapsed() < KILL_GRACE + Duration::from_secs(1));
        assert!(matches!(c.lock().unwrap().try_wait(), Ok(Some(_))));
        kill(&c); // already reaped: returns at once, no signal
        // SIGTERM ignored: SIGKILL after the grace.
        #[allow(clippy::disallowed_methods)]
        let mut c = Command::new("/bin/sh")
            .args(["-c", "trap '' TERM; echo ready; exec sleep 30"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        // Readiness, not a sleep: the trap is set once "ready" is printed.
        let mut l = String::new();
        BufReader::new(c.stdout.take().unwrap())
            .read_line(&mut l)
            .unwrap();
        assert_eq!(l, "ready\n");
        let c = Mutex::new(c);
        kill(&c);
        assert!(matches!(c.lock().unwrap().try_wait(), Ok(Some(_))));
    }

    fn cat_broker() -> Broker {
        let mut spec = check(base()).unwrap();
        spec.command = vec!["cat".into()];
        spec.program = "/bin/cat".into();
        Broker::start(
            vec![spec],
            Path::new("/tmp"),
            Log {
                level: crate::proxy::ProxyLogLevel::None,
                file: None,
            },
            &[],
        )
        .unwrap()
    }

    /// #1091: on macOS every broker serves `open_url`; a host outside
    /// `allow_private_domains` is refused with the fix, and nothing opens.
    #[test]
    #[cfg(target_os = "macos")]
    fn open_url_refuses_an_unlisted_host_with_the_fix() {
        let b = cat_broker();
        assert!(b.open_url_enabled());
        let mut s = UnixStream::connect(b.socket()).unwrap();
        write!(
            s,
            "{}\nhttps://evil.local/\n",
            super::super::open_url::OP_LINE
        )
        .unwrap();
        let mut answer = String::new();
        BufReader::new(s).read_line(&mut answer).unwrap();
        assert!(
            answer.contains("cplt config set proxy.allow_private_domains evil.local"),
            "{answer}"
        );
    }

    /// #910: no oauth-remote spec and no private domain: on Linux the op line
    /// is answered as an unknown id and the launcher installs no shims. On
    /// macOS the op is served (#1091) and refuses the host.
    #[test]
    #[cfg(not(target_os = "macos"))]
    fn open_url_is_off_without_an_oauth_spec() {
        let b = cat_broker();
        assert!(!b.open_url_enabled());
        let mut s = UnixStream::connect(b.socket()).unwrap();
        write!(
            s,
            "{}\nhttps://fgw.example/\n",
            super::super::open_url::OP_LINE
        )
        .unwrap();
        let mut answer = String::new();
        BufReader::new(s).read_line(&mut answer).unwrap();
        assert!(
            !answer.starts_with("denied") && !answer.starts_with("ok"),
            "{answer}"
        );
    }

    /// Copilot review on #1124: on Linux, `allow_private_domains` alone must
    /// not turn on the print-only shim; the real `xdg-open` stays.
    #[test]
    fn private_domains_alone_enable_the_opener_only_on_macos() {
        let mut spec = check(base()).unwrap();
        spec.command = vec!["cat".into()];
        spec.program = "/bin/cat".into();
        let b = Broker::start(
            vec![spec],
            Path::new("/tmp"),
            Log {
                level: crate::proxy::ProxyLogLevel::None,
                file: None,
            },
            &["intern.example".into()],
        )
        .unwrap();
        let host_opener = super::super::open_url::HOST_OPENER;
        assert_eq!(b.open_url_enabled(), host_opener);
        assert_eq!(b.open_url_hosts().is_empty(), !host_opener);
    }

    /// #930: the macOS probe's command is the child's: sandbox-exec with
    /// `mcp_child_profile` for this server and its egress port, the probe
    /// args in place of the server's.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_macos_probe_runs_under_the_child_profile() {
        let b = cat_broker();
        let server = b.shared.servers.values().next().unwrap();
        let (cmd, setup) = child_command(&b.shared, server, Some(&["-n", "x"])).unwrap();
        // #1058: its own 0700 temp dir, not the agent's, removed on drop.
        let tmp = setup.tmp.as_ref().unwrap().path().to_path_buf();
        assert_eq!(setup.env, [("TMPDIR", tmp.clone().into_os_string())]);
        let shared_tmp = std::env::temp_dir().canonicalize().unwrap();
        assert!(!tmp.starts_with(&shared_tmp), "{}", tmp.display());
        assert!(
            tmp.starts_with(
                b.shared
                    .home
                    .canonicalize()
                    .unwrap()
                    .join(".config/cplt/mcp-tmp")
            )
        );
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&tmp).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(cmd.get_program(), "/usr/bin/sandbox-exec");
        let args: Vec<_> = cmd.get_args().map(|a| a.to_str().unwrap()).collect();
        let profile = crate::sandbox::mcp_child_profile(
            &b.shared.home,
            &[tmp.clone()]
                .into_iter()
                .chain(
                    server
                        .spec
                        .credential
                        .write_dirs
                        .iter()
                        .map(|d| b.shared.home.join(d)),
                )
                .map(|d| resolve_existing_prefix(&d))
                .collect::<Vec<_>>(),
            server.spec.credential.keychain,
            server.egress_port,
        )
        .unwrap();
        assert_eq!(args, ["-p", profile.as_str(), "--", "/bin/cat", "-n", "x"]);
        assert!(
            !profile.contains(&*shared_tmp.to_string_lossy()),
            "{profile}"
        );
        drop(setup);
        assert!(!tmp.exists(), "temp dir left behind");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn child_temp_base_refuses_a_symlink_a_fifo_and_a_loose_dir() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let state = home.path().join(crate::sandbox::CPLT_STATE_DIR);
        std::fs::create_dir_all(&state).unwrap();
        let base = state.join("mcp-tmp");
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::set_permissions(elsewhere.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), &base).unwrap();
        assert!(child_temp_dir(home.path()).is_err(), "symlink followed");
        assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
        std::fs::remove_file(&base).unwrap();
        let c = std::ffi::CString::new(base.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: mkfifo on a path we own.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(child_temp_dir(home.path()).is_err(), "FIFO accepted");
        std::fs::remove_file(&base).unwrap();
        std::fs::create_dir(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(child_temp_dir(home.path()).is_err(), "0755 dir accepted");
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(child_temp_dir(home.path()).is_ok());
        // Each child dir gets the same check.
        let link = home.path().join("link");
        std::os::unix::fs::symlink(elsewhere.path(), &link).unwrap();
        assert!(check_private_dir(&link).is_err());
        // A symlinked state dir is refused before anything is created through it.
        let home2 = tempfile::tempdir().unwrap();
        let config = home2.path().join(".config");
        std::fs::create_dir(&config).unwrap();
        let target = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(
            target.path(),
            home2.path().join(crate::sandbox::CPLT_STATE_DIR),
        )
        .unwrap();
        // A linked state dir to a private dir of ours is supported.
        assert!(
            child_temp_dir(home2.path()).is_ok(),
            "linked private state dir"
        );
        // One others can write is refused, and nothing is created through it.
        std::fs::remove_dir_all(target.path().join("mcp-tmp")).unwrap();
        std::fs::set_permissions(target.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let err = child_temp_dir(home2.path()).unwrap_err().to_string();
        assert!(err.contains("mode & 0022 must be zero"), "{err}");
        assert_eq!(std::fs::read_dir(target.path()).unwrap().count(), 0);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn sweep_removes_only_dead_brokers_temp_dirs() {
        let home = tempfile::tempdir().unwrap();
        let base = child_temp_base(home.path()).unwrap();
        #[allow(clippy::disallowed_methods)] // fixed absolute path
        let mut dead = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let dead_pid = dead.id();
        dead.wait().unwrap();
        let stale = base.join(format!("child-{dead_pid}-x"));
        let mine = base.join(format!("child-{}-y", std::process::id()));
        let live = base.join("child-1-z");
        for d in [&stale, &mine, &live] {
            std::fs::create_dir(d).unwrap();
            std::fs::write(d.join("f"), "").unwrap();
        }
        sweep_child_temp_dirs(home.path());
        assert!(!stale.exists(), "dead broker's dir kept");
        assert!(mine.exists() && live.exists(), "live broker's dir removed");
    }

    /// #1072: a server that closes stderr and keeps serving keeps its
    /// TMPDIR until it exits.
    #[cfg(target_os = "macos")]
    #[test]
    fn child_temp_dir_outlives_stderr_and_goes_at_exit() {
        let b = sh_broker("exit 0");
        let id = b.shared.servers.keys().next().unwrap().clone();
        let child = b
            .spawn_probe(&id, &["-c", "exec 2>&-; exec /bin/sleep 30"])
            .unwrap();
        let tmp = b.shared.tmps.lock().unwrap().keys().next().unwrap().clone();
        std::thread::sleep(Duration::from_millis(500));
        assert!(tmp.exists(), "temp dir removed while the child runs");
        let child = Mutex::new(child);
        kill(&child);
        let start = Instant::now();
        while tmp.exists() {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "temp dir left after exit"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Only NOTE_EXIT or ESRCH frees the temp dir; other watcher errors
    /// keep it for broker drop.
    #[cfg(target_os = "macos")]
    #[test]
    fn watcher_errors_keep_the_temp_dir() {
        // SAFETY: an all-zero kevent is a valid value.
        let ev = |flags: u16, fflags: u32, data: isize| {
            let mut e: libc::kevent = unsafe { std::mem::zeroed() };
            e.flags = flags;
            e.fflags = fflags;
            e.data = data;
            e
        };
        let none = ev(0, 0, 0);
        assert!(watcher_saw_exit(1, None, &ev(0, libc::NOTE_EXIT, 0)));
        assert!(watcher_saw_exit(
            1,
            None,
            &ev(libc::EV_ERROR, 0, libc::ESRCH as isize)
        ));
        assert!(watcher_saw_exit(-1, Some(libc::ESRCH), &none));
        assert!(!watcher_saw_exit(
            1,
            None,
            &ev(libc::EV_ERROR, 0, libc::EBADF as isize)
        ));
        assert!(!watcher_saw_exit(-1, Some(libc::EBADF), &none));
        assert!(!watcher_saw_exit(-1, Some(libc::ENOMEM), &none));
        assert!(!watcher_saw_exit(0, None, &none));
    }

    /// A shutdown racing connection teardown still finds the child: it stays
    /// in the slot until killed and reaped.
    #[test]
    fn teardown_kills_before_freeing_the_slot() {
        let b = cat_broker();
        let server = &b.shared.servers["io.github.nais/nais-mcp"];
        let (tx, rx) = std::sync::mpsc::channel();
        *server.teardown_hook.lock().unwrap() = Some(Box::new(move |s: &Server| {
            let slot = s.child.lock().unwrap().clone();
            let gone = slot.map(|c| !matches!(c.lock().unwrap().try_wait(), Ok(None)));
            tx.send(gone).unwrap();
        }));
        let (mut a, mut ra) = connect(&b);
        writeln!(a, r#"{{"jsonrpc":"2.0","id":1,"method":"ping"}}"#).unwrap();
        let mut l = String::new();
        ra.read_line(&mut l).unwrap();
        drop((a, ra));
        let seen = rx.recv_timeout(Duration::from_secs(30)).unwrap();
        assert_eq!(seen, Some(true), "slot freed before the child was gone");
        wait_free(&b);
    }

    fn connect(b: &Broker) -> (UnixStream, BufReader<UnixStream>) {
        let mut s = UnixStream::connect(b.socket()).unwrap();
        writeln!(s, "io.github.nais/nais-mcp").unwrap();
        // A hang bound, not a latency check: under the full suite a spawn can
        // stall for seconds.
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let r = BufReader::new(s.try_clone().unwrap());
        (s, r)
    }

    fn wait_free(b: &Broker) {
        let server = &b.shared.servers["io.github.nais/nais-mcp"];
        let start = Instant::now();
        while server.child.lock().unwrap().is_some() {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "child slot never freed"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_second_client_is_refused() {
        let b = cat_broker();
        let (mut a, mut ra) = connect(&b);
        // A round trip proves the child is up and bound to `a`.
        writeln!(a, r#"{{"jsonrpc":"2.0","id":1,"method":"ping"}}"#).unwrap();
        let mut l = String::new();
        ra.read_line(&mut l).unwrap();
        let (_b2, mut rb) = connect(&b);
        let mut l = String::new();
        rb.read_line(&mut l).unwrap();
        assert!(l.contains("already has a client"), "{l}");
    }

    #[test]
    fn the_restart_budget_stops_respawns() {
        let b = cat_broker();
        for _ in 0..SPAWNS_PER_MINUTE {
            let (mut a, mut ra) = connect(&b);
            writeln!(a, r#"{{"jsonrpc":"2.0","id":1,"method":"ping"}}"#).unwrap();
            let mut l = String::new();
            ra.read_line(&mut l).unwrap();
            drop((a, ra));
            wait_free(&b);
        }
        let (_a, mut ra) = connect(&b);
        let mut l = String::new();
        ra.read_line(&mut l).unwrap();
        assert!(l.contains("too many restarts"), "{l}");
    }

    #[test]
    fn connection_permits_are_bounded() {
        let open = Arc::new(AtomicUsize::new(0));
        let held: Vec<Permit> = (0..MAX_CONNECTIONS)
            .map(|_| Permit::take(&open).unwrap())
            .collect();
        assert!(Permit::take(&open).is_none());
        drop(held);
        assert!(Permit::take(&open).is_some());
    }

    fn sh_broker(script: &str) -> Broker {
        sh_broker_with(script, true)
    }

    fn sh_broker_with(script: &str, egress: bool) -> Broker {
        let mut spec = check(base()).unwrap();
        if !egress {
            spec.egress_hosts.clear();
        }
        spec.command = vec!["sh".into(), "-c".into(), script.into()];
        spec.program = "/bin/sh".into();
        Broker::start(
            vec![spec],
            Path::new("/tmp"),
            Log {
                level: crate::proxy::ProxyLogLevel::None,
                file: None,
            },
            &[],
        )
        .unwrap()
    }

    #[test]
    fn the_child_runs_in_root_with_a_cleared_env() {
        let b = sh_broker(
            r#"read l; printf '{"jsonrpc":"2.0","id":1,"result":{"cwd":"%s","pp":"%s"}}\n' "$PWD" "${PYTHONPATH:-none}"; cat >/dev/null"#,
        );
        let (mut a, mut ra) = connect(&b);
        writeln!(a, r#"{{"jsonrpc":"2.0","id":1,"method":"ping"}}"#).unwrap();
        let mut l = String::new();
        ra.read_line(&mut l).unwrap();
        let v: Value = serde_json::from_str(&l).unwrap();
        assert_eq!(v["result"]["cwd"], "/", "{l}");
        assert_eq!(v["result"]["pp"], "none", "{l}");
    }

    #[test]
    fn a_child_that_stops_reading_stdin_does_not_stall_timeouts() {
        let b = sh_broker("sleep 60");
        let (mut a, mut ra) = connect(&b);
        let req = |id: u32, pad: usize| {
            format!(
                r#"{{"jsonrpc":"2.0","id":{id},"method":"ping","params":{{"p":"{}"}}}}"#,
                "x".repeat(pad)
            )
        };
        // Two small requests, then one that fills the pipe and blocks the
        // client-to-server thread in write.
        writeln!(a, "{}", req(1, 0)).unwrap();
        writeln!(a, "{}", req(2, 0)).unwrap();
        writeln!(a, "{}", req(3, 3 * 1024 * 1024)).unwrap();
        let mut ids = Vec::new();
        for _ in 0..3 {
            let mut l = String::new();
            ra.read_line(&mut l).unwrap();
            let v: Value = serde_json::from_str(&l).unwrap();
            assert!(
                v["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("timed out"),
                "{l}"
            );
            ids.push(v["id"].as_u64().unwrap());
        }
        ids.sort_unstable();
        assert_eq!(ids, [1, 2, 3]);
    }

    #[test]
    fn no_child_after_stop() {
        let b = cat_broker();
        b.shared.stop.store(true, Ordering::Release);
        // The accept loop may already be gone (connect or write then fails)
        // or may still accept: either way no child may start.
        if let Ok(mut s) = UnixStream::connect(b.socket()) {
            let _ = writeln!(s, "io.github.nais/nais-mcp");
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut l = String::new();
            let _ = BufReader::new(s).read_line(&mut l);
            assert!(l.is_empty(), "closed without serving: {l}");
        }
        assert!(
            b.shared.servers["io.github.nais/nais-mcp"]
                .child
                .lock()
                .unwrap()
                .is_none()
        );
    }

    /// #849: a keychain server's bus is xdg-dbus-proxy, filtered to the
    /// Secret Service. Runs where the host has a session bus, dbus-send and
    /// xdg-dbus-proxy (CI: the mcp-broker-e2e job, under dbus-run-session).
    #[test]
    #[cfg(target_os = "linux")]
    #[allow(clippy::disallowed_methods)] // /bin/sh, absolute
    fn keychain_child_reaches_only_the_secret_service() {
        let required = std::env::var("CPLT_TEST_REQUIRE_SESSION_BUS").as_deref() == Ok("1");
        let addr = std::env::var("DBUS_SESSION_BUS_ADDRESS").ok();
        let rt = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
        let ready = pick_session_bus(addr.as_deref(), rt.as_deref(), is_socket).is_some()
            && crate::git::trusted_binary("xdg-dbus-proxy").is_some()
            && crate::git::trusted_binary("dbus-send").is_some();
        assert!(
            ready || !required,
            "no session bus, xdg-dbus-proxy or dbus-send"
        );
        if !ready {
            return;
        }
        let send = "dbus-send --session --print-reply";
        let ping = "/ org.freedesktop.DBus.Peer.Ping";
        let start = "--dest=org.freedesktop.DBus / org.freedesktop.DBus.StartServiceByName \
                     string:org.freedesktop.systemd1 uint32:0";
        // The proxy refuses with a bare error name; the real bus answers
        // for itself (no service file, or a failed activation on a host
        // that can activate systemd). The host's own answer is the control.
        let refused = "ServiceUnknown: org.freedesktop.DBus.Error.ServiceUnknown";
        let host = Command::new("/bin/sh")
            .args([
                "-c",
                &format!("{send} --dest=org.freedesktop.systemd1 {ping} 2>&1"),
            ])
            .output()
            .unwrap();
        let host = String::from_utf8_lossy(&host.stdout);
        assert!(
            host.starts_with("Error ") && !host.contains(refused),
            "control: {host}"
        );
        let q = |cmd: &str| format!(r#"$({cmd} 2>&1 | tr -d '"\\\n')"#);
        let b = sh_broker(&format!(
            r#"read l; printf '{{"jsonrpc":"2.0","id":1,"result":{{"addr":"%s","secrets":"%s","systemd":"%s","start":"%s"}}}}\n' "$DBUS_SESSION_BUS_ADDRESS" "{}" "{}" "{}"; cat >/dev/null"#,
            q(&format!("{send} --dest=org.freedesktop.secrets {ping}")),
            q(&format!("{send} --dest=org.freedesktop.systemd1 {ping}")),
            q(&format!("{send} {start}")),
        ));
        let (mut a, mut ra) = connect(&b);
        writeln!(a, r#"{{"jsonrpc":"2.0","id":1,"method":"ping"}}"#).unwrap();
        let mut l = String::new();
        ra.read_line(&mut l).unwrap();
        let v: Value = serde_json::from_str(&l).unwrap_or_else(|e| panic!("{e}: {l}"));
        let r = &v["result"];
        assert_eq!(r["addr"], "unix:path=/run/cplt-bus", "{l}");
        // The Secret Service request reaches the real bus.
        let secrets = r["secrets"].as_str().unwrap();
        assert!(!secrets.contains(refused), "{l}");
        // systemd and activation of anything else are refused by the proxy.
        for k in ["systemd", "start"] {
            let got = r[k].as_str().unwrap();
            assert!(got.contains(refused), "{k}: {l}");
        }
        // The proxy lives as long as the child.
        let bus = b.shared.servers["io.github.nais/nais-mcp"]
            .bus_socket
            .clone();
        assert!(UnixStream::connect(&bus).is_ok(), "proxy not up");
        drop((a, ra));
        wait_free(&b);
        let start = Instant::now();
        while UnixStream::connect(&bus).is_ok() {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "proxy outlived the child"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn no_egress_hosts_no_listener() {
        let script = r#"read l; printf '{"jsonrpc":"2.0","id":1,"result":{"p":"%s"}}\n' "$HTTPS_PROXY"; cat >/dev/null"#;
        for (egress, port0) in [(false, true), (true, false)] {
            let b = sh_broker_with(script, egress);
            let server = &b.shared.servers["io.github.nais/nais-mcp"];
            assert_eq!(server.egress_port.is_none(), port0);
            let (mut a, mut ra) = connect(&b);
            writeln!(a, r#"{{"jsonrpc":"2.0","id":1,"method":"ping"}}"#).unwrap();
            let mut l = String::new();
            ra.read_line(&mut l).unwrap();
            assert_eq!(l.contains("127.0.0.1:0\""), port0, "{l}");
        }
    }

    #[test]
    fn oauth_port_guard_binds_without_so_reuseport() {
        use std::os::fd::AsRawFd;
        let l = bind_exclusive_loopback(0).expect("bind ephemeral loopback");
        let port = l.local_addr().unwrap().port();
        let mut reuseport: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: valid socket fd and properly sized output buffer.
        let rc = unsafe {
            libc::getsockopt(
                l.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                (&raw mut reuseport).cast(),
                &raw mut len,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(reuseport, 0, "SO_REUSEPORT must never be set on the broker");
        let err = bind_exclusive_loopback(port).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
    }

    #[test]
    fn oauth_port_guard_stays_unclaimed_on_permanent_failure() {
        let guard = OAuthPortGuard::start_with(1, Duration::from_millis(10), |_| {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        });
        assert!(guard.thread.is_none(), "no retry on a permanent error");
        assert!(!guard.is_claimed());
        // holds_oauth_port is `oauth_guard.is_some()`, so the sandbox keeps the
        // restriction and treats the port as unclaimed (fail closed).
        let mut b = cat_broker();
        b.oauth_guard = Some(guard);
        assert!(b.holds_oauth_port());
        assert!(!b.oauth_port_claimed());
    }

    #[test]
    fn unclaimed_oauth_port_refuses_oauth_remotes() {
        let mut local = check(base()).unwrap();
        local.id = "io.example/local".into();
        let mut remote = local.clone();
        remote.id = "io.example/remote".into();
        remote.remote = Some("https://fgw.example/mcp".into());
        let ids = |v: Vec<Spec>| v.into_iter().map(|s| s.id).collect::<Vec<_>>();
        let both = vec![local.clone(), remote.clone()];
        assert_eq!(
            ids(refuse_oauth_remotes_unless_claimed(both.clone(), true)),
            ["io.example/local", "io.example/remote"]
        );
        assert_eq!(
            ids(refuse_oauth_remotes_unless_claimed(both, false)),
            ["io.example/local"]
        );
    }

    #[test]
    fn oauth_port_guard_retries_until_prior_holder_releases() {
        let holder = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = holder.local_addr().unwrap().port();

        let guard = OAuthPortGuard::start_with_interval(port, Duration::from_millis(10));
        assert!(
            !guard.is_claimed(),
            "port is still held by initial holder at session start"
        );

        drop(holder);

        let start = Instant::now();
        while !guard.is_claimed() {
            assert!(
                start.elapsed() < Duration::from_secs(2),
                "broker did not claim port {port} after prior holder released it"
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        let err = bind_exclusive_loopback(port).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);

        // Rebinding the port here would race other tests binding port 0, which
        // can be handed this ephemeral port once released. Prove the release
        // directly: dropping the guard must drop the state that owns the listener.
        let state = Arc::downgrade(&guard.state);
        drop(guard);
        assert!(
            state.upgrade().is_none(),
            "guard drop must close the listener on port {port}"
        );
    }

    #[test]
    fn oauth_port_guard_drop_stops_retry_promptly() {
        let holder = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = holder.local_addr().unwrap().port();
        let guard = OAuthPortGuard::start_with_interval(port, Duration::from_secs(30));
        assert!(!guard.is_claimed());
        let start = Instant::now();
        drop(guard);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "drop must wake the retry thread immediately"
        );
    }
}
