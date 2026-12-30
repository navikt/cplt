//! HTTP CONNECT proxy with domain filtering.
//!
//! Intercepts outbound HTTPS connections from the sandboxed agent,
//! enforcing blocked/allowed domain lists and private IP restrictions.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use crate::ui;

#[path = "proxy_domains.rs"]
pub mod domains;

pub use domains::{
    DomainPolicy, PolicySpec, blocklist, builtin_blocklist, missing_allowlist_error,
    parse_lines_file,
};

/// Controls how much the proxy logs to stderr.
/// The audit log file (if configured) always records everything regardless of this level.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ProxyLogLevel {
    /// No proxy output to stderr (default).
    #[default]
    None,
    /// Only log errors (DNS failures, connect failures, internal errors).
    Error,
    /// Log errors and blocked connections.
    Blocked,
    /// Log everything including successful connections.
    All,
}

impl ProxyLogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Error => "error",
            Self::Blocked => "blocked",
            Self::All => "all",
        }
    }

    /// Whether this status should be logged at the given level.
    pub(crate) fn should_log(self, status: &str) -> bool {
        match self {
            Self::None => false,
            Self::Error => is_error_status(status),
            Self::Blocked => is_error_status(status) || is_blocked_status(status),
            Self::All => true,
        }
    }
}

impl std::str::FromStr for ProxyLogLevel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "none" | "off" => Ok(Self::None),
            "error" | "errors" => Ok(Self::Error),
            "blocked" => Ok(Self::Blocked),
            "all" | "verbose" => Ok(Self::All),
            _ => Err(format!(
                "invalid proxy log level '{s}': expected none, error, blocked, or all"
            )),
        }
    }
}

fn is_error_status(status: &str) -> bool {
    status.starts_with("DNS-FAIL")
        || status.starts_with("CONNECT-FAIL")
        || status.starts_with("FAIL")
        || status == "LIMIT"
}

fn is_blocked_status(status: &str) -> bool {
    status.starts_with("BLOCKED")
}

const MAX_CONNECTIONS: usize = 64;
/// Overall deadline for connecting to one target, across all its addresses.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Per-address cap while another resolved address is still left to try, so one
/// dead address (broken IPv6, a dead anycast node) costs 2 s, not the whole
/// deadline. 2 s still covers a far-away handshake plus the first SYN
/// retransmit (1 s on Linux and macOS). The last address gets whatever remains
/// of [`CONNECT_TIMEOUT`].
const CONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum number of normalized host records retained in one proxy snapshot.
pub const OBSERVED_HOST_LIMIT: usize = 1_024;

/// Maximum UTF-8 byte length of one normalized host key retained in a snapshot.
pub const OBSERVED_HOST_KEY_BYTE_LIMIT: usize = 1_024;

/// Idle ceiling for an established CONNECT tunnel.
///
/// `proxy.timeout` bounds the request/header phase, where a stalled peer is a
/// real failure. Inside a tunnel it is only a liveness poll: a tunnel is
/// legitimately idle for long stretches — a streaming API response with long
/// server think-time, a pooled keep-alive connection between requests — and
/// tearing it down at `proxy.timeout` drops live sessions (Claude Code shows
/// this as a request timeout). Only this ceiling closes an idle tunnel.
// ponytail: fixed ceiling, make it configurable if anyone needs longer.
const RELAY_IDLE_TIMEOUT: Duration = Duration::from_hours(1);

/// Fallback read-poll interval when `proxy.timeout` is 0, which the OS rejects.
const DEFAULT_PROXY_TIMEOUT: Duration = Duration::from_mins(1);

/// DNS resolver override used in tests to inject fake DNS responses.
/// Receives (hostname, port) and returns a resolved `SocketAddr`, or `None`
/// to simulate a DNS failure. Never used in production builds.
#[cfg(test)]
pub type ResolverFn = Arc<dyn Fn(&str, u16) -> Option<std::net::SocketAddr> + Send + Sync>;

/// A parsed upstream (corporate) HTTP proxy that cplt forwards CONNECT tunnels
/// through instead of connecting to targets directly.
///
/// When configured, the CONNECT handler establishes the tunnel by connecting to
/// this proxy and issuing a nested `CONNECT host:port` for the real target — but
/// only *after* every one of cplt's hostname-based policy checks has passed. The
/// upstream proxy must never receive a request that cplt's policy would block.
#[derive(Clone, PartialEq, Eq)]
pub struct UpstreamProxy {
    /// Host of the upstream proxy (no scheme, no port).
    pub host: String,
    /// Port of the upstream proxy.
    pub port: u16,
    /// Pre-computed `Proxy-Authorization: Basic <base64>` credential, i.e. the
    /// base64 of `user:pass` taken from the URL userinfo. `None` when the URL
    /// carried no credentials. Held here so the secret is parsed once at
    /// startup rather than reconstructed per connection.
    pub proxy_authorization: Option<String>,
}

/// Manual `Debug` that never prints the credential.
///
/// SECURITY: `proxy_authorization` holds base64(`user:pass`). A derived `Debug`
/// would splice that secret into any `{:?}` log line or panic message, so it is
/// rendered only as a presence marker (`Some("<redacted>")` / `None`). Host and
/// port carry no secret and are printed to keep the value useful for
/// diagnostics.
impl std::fmt::Debug for UpstreamProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamProxy")
            .field("host", &self.host)
            .field("port", &self.port)
            .field(
                "proxy_authorization",
                &self.proxy_authorization.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl UpstreamProxy {
    /// Parse an upstream-proxy URL such as `http://host:8080` or
    /// `http://user:pass@host:8080`. Also accepts a bare `host:8080` (no
    /// scheme). Only the `http` scheme is supported — an `https` upstream would
    /// require TLS to the proxy itself, which cplt does not implement; such a
    /// URL is rejected rather than silently downgraded. A port is mandatory so
    /// the destination is never ambiguous.
    ///
    /// The security value of this feature depends on cplt filtering *before*
    /// forwarding, so parsing is strict: a malformed value fails config loading
    /// (fail-closed) instead of being ignored.
    pub fn parse(url: &str) -> Result<Self, String> {
        let raw = url.trim();
        if raw.is_empty() {
            return Err("upstream proxy URL must not be empty".to_string());
        }

        // Strip and validate the scheme. Bare host:port (no scheme) is allowed.
        let without_scheme = if let Some(rest) = raw.strip_prefix("http://") {
            rest
        } else if raw.contains("://") {
            let scheme = raw.split("://").next().unwrap_or("");
            return Err(format!(
                "unsupported upstream proxy scheme '{scheme}': only http:// (or a bare host:port) is supported"
            ));
        } else {
            raw
        };

        // A trailing path (e.g. `host:8080/foo`) is meaningless for a CONNECT
        // proxy — reject it so typos surface instead of being silently dropped.
        let authority = without_scheme.trim_end_matches('/');
        if authority.contains('/') {
            return Err(format!(
                "upstream proxy URL must be host:port with no path: '{url}'"
            ));
        }

        // Split optional userinfo (user:pass@) from the host:port authority.
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((u, hp)) => (Some(u), hp),
            None => (None, authority),
        };

        // Split host from port. IPv6 literals contain multiple ':' and so must
        // be bracketed (`[::1]:3128`) to be unambiguous — the brackets are
        // stripped from the stored host but restored when forming a socket
        // address (see `socket_addr`). An UNbracketed value with more than one
        // ':' is an ambiguous IPv6 literal (e.g. `::1:3128`): rather than
        // mis-splitting on the last ':' and silently connecting somewhere
        // unintended, reject it as a config error (fail-closed).
        let (host, port_str) = if let Some(rest) = hostport.strip_prefix('[') {
            let (h, after) = rest
                .split_once(']')
                .ok_or_else(|| format!("upstream proxy URL has an unclosed '[' in '{url}'"))?;
            let port_str = after.strip_prefix(':').ok_or_else(|| {
                format!(
                    "bracketed IPv6 upstream proxy must include a port, e.g. http://[::1]:3128: '{url}'"
                )
            })?;
            (h, port_str)
        } else if hostport.matches(':').count() > 1 {
            return Err(format!(
                "ambiguous IPv6 upstream proxy address '{hostport}' must be bracketed, e.g. http://[::1]:3128: '{url}'"
            ));
        } else {
            hostport.rsplit_once(':').ok_or_else(|| {
                format!("upstream proxy URL must include a port, e.g. http://host:8080: '{url}'")
            })?
        };
        if host.is_empty() {
            return Err(format!("upstream proxy URL is missing a host: '{url}'"));
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| format!("invalid upstream proxy port '{port_str}' in '{url}'"))?;
        if port == 0 {
            return Err(format!("upstream proxy port must not be 0 in '{url}'"));
        }

        let proxy_authorization = match userinfo {
            Some(ui) if !ui.is_empty() => Some(base64_encode(ui.as_bytes())),
            _ => None,
        };

        Ok(Self {
            host: host.to_string(),
            port,
            proxy_authorization,
        })
    }

    /// Build the CONNECT request cplt sends to the upstream proxy to open a
    /// tunnel to `host:port`. Includes a `Host` header and, when credentials
    /// were supplied, a `Proxy-Authorization: Basic` header.
    fn connect_request(&self, host: &str, port: u16) -> String {
        // An IPv6 literal needs brackets in an authority; the live path already has them.
        let host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        let mut req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
        if let Some(ref auth) = self.proxy_authorization {
            req.push_str("Proxy-Authorization: Basic ");
            req.push_str(auth);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");
        req
    }

    /// The `host:port` string used to open the TCP connection to the upstream
    /// proxy. An IPv6 literal host (stored without brackets) is wrapped back in
    /// brackets so the result is a valid socket address (`[::1]:3128`); names
    /// and IPv4 addresses are used verbatim.
    pub(crate) fn socket_addr(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Minimal standard base64 encoder (RFC 4648) for building the
/// `Proxy-Authorization: Basic` credential. Kept local to avoid adding a
/// dependency for this single, small use.
fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Redact the userinfo credentials from an upstream-proxy URL so it is safe to
/// print in `cplt config show`/`explain` or any log line.
///
/// - `http://user:pass@host:8080` → `http://user:***@host:8080` (username kept,
///   password hidden)
/// - `http://token@host:8080` → `http://***@host:8080` (a lone userinfo could
///   itself be a bearer-style secret, so it is hidden whole)
/// - `http://host:8080` and bare `host:8080` → returned unchanged (no secret)
///
/// SECURITY: this is display-only. The real `Proxy-Authorization: Basic` header
/// sent to the upstream is derived from the untouched URL in
/// [`UpstreamProxy::parse`] and is never affected by this function — only what
/// humans see is redacted, so credentials cannot leak into terminals, logs, or
/// CI artifacts while the tunnel still authenticates correctly.
pub fn redact_upstream_url(url: &str) -> String {
    // Only the authority is touched; preserve any `scheme://` prefix verbatim.
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (Some(s), r),
        None => (None, url),
    };

    // Userinfo is everything before the last '@' in the authority, matching the
    // split UpstreamProxy::parse performs. No '@' means there is nothing secret.
    let redacted_rest = match rest.rsplit_once('@') {
        Some((userinfo, hostport)) => {
            let masked = match userinfo.split_once(':') {
                Some((user, _pass)) => format!("{user}:***"),
                None => "***".to_string(),
            };
            format!("{masked}@{hostport}")
        }
        None => rest.to_string(),
    };

    match scheme {
        Some(s) => format!("{s}://{redacted_rest}"),
        None => redacted_rest,
    }
}

/// Verdict recorded for an observed CONNECT target: whether cplt's policy
/// permitted the connection (`Allowed`) or refused it (`Blocked`). A DNS or
/// transport failure on an otherwise-permitted target still counts as
/// `Allowed` — the point of observation is what the agent was *allowed to
/// attempt*, not whether the far end happened to answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainVerdict {
    /// Policy permitted the CONNECT (CONNECTED, or an allowed attempt that then
    /// failed DNS/transport).
    Allowed,
    /// Policy refused the CONNECT (any `BLOCKED*` status).
    Blocked,
}

impl DomainVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Blocked => "blocked",
        }
    }
}

/// One host the proxy observed a CONNECT for, with its verdict and how many
/// CONNECTs targeted it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedDomain {
    /// Normalized host (lowercase, trailing dot stripped).
    pub host: String,
    /// Whether the connection was allowed or blocked by policy.
    pub verdict: DomainVerdict,
    /// Number of CONNECTs seen for this host this session.
    pub count: u64,
}

/// Internal per-host accumulator behind the collector's `BTreeMap`.
struct DomainObservation {
    verdict: DomainVerdict,
    count: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionStatus {
    Closed,
    Open,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotCompletion {
    Settled,
    DeadlineExceeded {
        pending_clients: usize,
        admission: AdmissionStatus,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotFailure {
    CollectorPoisoned,
    AcceptThreadPanicked,
    HandlerAccountingFailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotAvailability {
    Available,
    Failed(SnapshotFailure),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SnapshotIntegrity {
    pub collector_poisoned: bool,
    pub handler_accounting_failed: bool,
}

/// Immutable proxy evidence captured at one cutoff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxySnapshot {
    pub availability: SnapshotAvailability,
    pub collection_started_at: Instant,
    /// The actual accept-loop stop time. `None` means admission did not stop
    /// before the snapshot cutoff.
    pub admission_closed_at: Option<Instant>,
    pub cutoff_at: Instant,
    pub completion: SnapshotCompletion,
    pub recorded_attempts: u64,
    pub unretained_observations: u64,
    pub domains: Vec<ObservedDomain>,
    pub integrity: SnapshotIntegrity,
    pub retained_host_limit: usize,
    pub host_key_byte_limit: usize,
}

struct CollectorState {
    domains: BTreeMap<String, DomainObservation>,
    recorded_attempts: u64,
    unretained_observations: u64,
    pending_clients: usize,
    admission_closed_at: Option<Instant>,
    frozen: bool,
    collector_poisoned: bool,
    accept_thread_panicked: bool,
    handler_accounting_failed: bool,
}

impl CollectorState {
    fn new() -> Self {
        Self {
            domains: BTreeMap::new(),
            recorded_attempts: 0,
            unretained_observations: 0,
            pending_clients: 0,
            admission_closed_at: None,
            frozen: false,
            collector_poisoned: false,
            accept_thread_panicked: false,
            handler_accounting_failed: false,
        }
    }

    fn record(&mut self, host: &str, verdict: DomainVerdict) {
        if self.frozen {
            return;
        }

        self.recorded_attempts = self.recorded_attempts.saturating_add(1);
        if host.contains('@') {
            self.unretained_observations = self.unretained_observations.saturating_add(1);
            return;
        }
        let key = normalize_hostname(host);
        if let Some(entry) = self.domains.get_mut(&key) {
            entry.count = entry.count.saturating_add(1);
            if verdict == DomainVerdict::Blocked {
                entry.verdict = DomainVerdict::Blocked;
            }
            return;
        }

        if key.is_empty()
            || key.len() > OBSERVED_HOST_KEY_BYTE_LIMIT
            || self.domains.len() >= OBSERVED_HOST_LIMIT
        {
            self.unretained_observations = self.unretained_observations.saturating_add(1);
            return;
        }

        self.domains
            .insert(key, DomainObservation { verdict, count: 1 });
    }
}

/// One bounded collector shared by the accept loop, connection workers, and handle.
struct DomainCollector {
    state: Mutex<CollectorState>,
    wake_tx: mpsc::SyncSender<()>,
}

impl DomainCollector {
    fn new() -> (Arc<Self>, mpsc::Receiver<()>) {
        let (wake_tx, wake_rx) = mpsc::sync_channel(1);
        (
            Arc::new(Self {
                state: Mutex::new(CollectorState::new()),
                wake_tx,
            }),
            wake_rx,
        )
    }

    fn notify(&self) {
        let _ = self.wake_tx.try_send(());
    }

    fn lock_recovering(&self) -> std::sync::MutexGuard<'_, CollectorState> {
        match self.state.lock() {
            Ok(state) => state,
            Err(error) => {
                let mut state = error.into_inner();
                state.collector_poisoned = true;
                state
            }
        }
    }

    fn admit(self: &Arc<Self>) -> Option<ClassificationGuard> {
        let mut state = self.lock_recovering();
        if state.frozen || state.admission_closed_at.is_some() {
            return None;
        }
        let Some(pending) = state.pending_clients.checked_add(1) else {
            state.handler_accounting_failed = true;
            return None;
        };
        state.pending_clients = pending;
        Some(ClassificationGuard {
            collector: self.clone(),
            completed: false,
        })
    }

    fn close_admission(&self, at: Instant, accept_thread_panicked: bool) {
        let mut state = self.lock_recovering();
        state.admission_closed_at.get_or_insert(at);
        state.accept_thread_panicked |= accept_thread_panicked;
        drop(state);
        self.notify();
    }

    #[cfg(test)]
    fn mark_handler_accounting_failed(&self) {
        let mut state = self.lock_recovering();
        state.handler_accounting_failed = true;
        drop(state);
        self.notify();
    }

    #[cfg(test)]
    fn record_without_admission(&self, host: &str, verdict: DomainVerdict) {
        self.lock_recovering().record(host, verdict);
        self.notify();
    }
}

struct ClassificationGuard {
    collector: Arc<DomainCollector>,
    completed: bool,
}

impl ClassificationGuard {
    fn complete(&mut self, observation: Option<(&str, DomainVerdict)>) {
        self.complete_with_integrity(observation, false);
    }

    fn complete_with_integrity(
        &mut self,
        observation: Option<(&str, DomainVerdict)>,
        handler_accounting_failed: bool,
    ) {
        debug_assert!(
            !self.completed,
            "CONNECT classification guard completed more than once"
        );
        if self.completed {
            return;
        }

        let mut state = self.collector.lock_recovering();
        if let Some((host, verdict)) = observation {
            state.record(host, verdict);
        }
        state.handler_accounting_failed |= handler_accounting_failed;
        if state.pending_clients == 0 {
            state.handler_accounting_failed = true;
        } else {
            state.pending_clients -= 1;
        }
        self.completed = true;
        drop(state);
        self.collector.notify();
    }
}

impl Drop for ClassificationGuard {
    fn drop(&mut self) {
        // Every successful handler path explicitly completes classification.
        // An unfinished guard indicates lost evidence, even without a panic.
        if !self.completed {
            self.complete_with_integrity(None, true);
        }
    }
}

/// Shared proxy state holding cached domain lists and config paths.
/// Wrapped in `Arc` and shared across connection threads.
pub struct ProxyState {
    /// The effective domain + port policy: what the blocklist, allowlist and
    /// private-domain waiver list say right now, including their TTL refresh
    /// and provenance rules. See [`domains::DomainPolicy`].
    policy: DomainPolicy,

    // Audit log
    log_file: Option<PathBuf>,
    // Verbosity level for stderr output
    log_level: ProxyLogLevel,
    // Timeout for connection reads/writes
    timeout: std::time::Duration,

    // Optional upstream (corporate) proxy. When set, CONNECT tunnels are
    // forwarded through it instead of connecting to targets directly — but only
    // after all policy checks pass. When None, behavior is a direct connect.
    upstream: Option<UpstreamProxy>,

    // Hosts that BYPASS `upstream` and are connected to directly (NO_PROXY).
    // Normalized (lowercase, no leading/trailing dots) at config-merge time.
    // A no-op when `upstream` is None: the list is only consulted inside the
    // upstream-forward branch of handle_connect. Consulted with `is_domain_match`
    // (exact + subdomain), like the other domain lists.
    upstream_no_proxy: Vec<String>,

    // Bounded CONNECT collector shared with the final snapshot handle. It keeps
    // aggregate totals even when a host record exceeds a retention limit.
    domain_collector: Arc<DomainCollector>,

    // Set by `ProxyHandle::shutdown`; the GitHub MCP endpoint starts no curl
    // after it, so none outlives the proxy.
    shutdown: Arc<std::sync::atomic::AtomicBool>,

    // Test-only: injectable DNS resolver to simulate fake DNS responses.
    #[cfg(test)]
    resolver: Option<ResolverFn>,
}

impl ProxyState {
    /// Record a CONNECT verdict for `host` in the observation collector.
    ///
    /// The host is normalized (lowercase, trailing dot stripped) before keying
    /// so `API.Example.com`, `api.example.com`, and `api.example.com.` collapse
    /// to a single entry. `Blocked` is sticky: once a host is seen blocked it
    /// stays blocked even if a later attempt is allowed, so the observed list
    /// always surfaces anything policy refused.
    #[cfg(test)]
    fn record_observation(&self, host: &str, verdict: DomainVerdict) {
        self.domain_collector
            .record_without_admission(host, verdict);
    }

    /// The effective private-domain waiver list right now (TTL-refreshed).
    fn get_private_domains(&self) -> Vec<String> {
        self.policy.private_domains(Instant::now())
    }

    /// Snapshot the effective CONNECT policy for static classification.
    ///
    /// Reads the current (cache-refreshed) allowlist and blocklist so
    /// [`classify_connect`] sees exactly what the live gates would see.
    fn net_policy(&self) -> NetPolicy {
        self.policy.net_policy(Instant::now())
    }
}

pub struct ProxyHandle {
    shutdown_flag: Arc<std::sync::atomic::AtomicBool>,
    /// Actual port the proxy is listening on. With a configured port of 0,
    /// the OS assigns an ephemeral port; this field reflects the real value.
    pub port: u16,
    /// Shared observation collector (see [`ProxyState::domain_collector`]).
    /// The finalizer moves its retained records into one immutable snapshot.
    domain_collector: Arc<DomainCollector>,
    collection_started_at: Instant,
    accept_done_rx: mpsc::Receiver<AcceptLoopOutcome>,
    classification_wake_rx: mpsc::Receiver<()>,
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        // Supervised setup can cancel before the audited session takes ownership.
        if crate::supervisor::active() {
            self.shutdown();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AcceptLoopOutcome {
    Closed(Instant),
    Panicked(Instant),
}

impl ProxyHandle {
    pub fn shutdown(&self) {
        // The accept loop blocks in accept(); one connection of our own wakes
        // it to see the flag. Only the first call connects: once the loop has
        // stopped the port is closed and may belong to someone else. A failed
        // connect needs no retry: the only way it fails while the listener is
        // open is a full backlog, and then accept() returns without our help.
        if !self
            .shutdown_flag
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            let _ = TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], self.port)),
                Duration::from_secs(1),
            );
            // After the flag: a curl spawned from here on sees it and dies
            // itself. Only once, like the wake-up: the port may be reused.
            crate::mcp_broker::remote::kill_children(&self.shutdown_flag);
        }
    }

    /// Test reader for the live collector before snapshot finalization.
    #[cfg(test)]
    pub fn observed_domains(&self) -> Vec<ObservedDomain> {
        let state = self.domain_collector.lock_recovering();
        state
            .domains
            .iter()
            .map(|(host, obs)| ObservedDomain {
                host: host.clone(),
                verdict: obs.verdict,
                count: obs.count,
            })
            .collect()
    }

    /// Stop admission and freeze one immutable snapshot within `budget`.
    ///
    /// The budget covers both accept-loop shutdown and pending CONNECT
    /// classification. Established relay lifetime is deliberately excluded.
    pub fn finalize_snapshot(self, budget: Duration) -> ProxySnapshot {
        self.shutdown();
        let deadline = Instant::now()
            .checked_add(budget)
            .unwrap_or_else(Instant::now);

        let accept_outcome = if budget.is_zero() {
            self.accept_done_rx.try_recv().ok()
        } else {
            let remaining = deadline.saturating_duration_since(Instant::now());
            self.accept_done_rx.recv_timeout(remaining).ok()
        };
        match accept_outcome {
            Some(AcceptLoopOutcome::Closed(at)) => {
                self.domain_collector.close_admission(at, false);
            }
            Some(AcceptLoopOutcome::Panicked(at)) => {
                self.domain_collector.close_admission(at, true);
            }
            None => {}
        }

        loop {
            let mut state = self.domain_collector.lock_recovering();
            let cutoff_at = Instant::now();
            let deadline_reached = cutoff_at >= deadline;
            let settled = state.admission_closed_at.is_some() && state.pending_clients == 0;
            if settled || deadline_reached {
                return freeze_snapshot(&mut state, self.collection_started_at, cutoff_at);
            }
            drop(state);

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                continue;
            }
            let _ = self.classification_wake_rx.recv_timeout(remaining);
        }
    }
}

fn snapshot_failure(state: &CollectorState) -> Option<SnapshotFailure> {
    if state.collector_poisoned {
        Some(SnapshotFailure::CollectorPoisoned)
    } else if state.accept_thread_panicked {
        Some(SnapshotFailure::AcceptThreadPanicked)
    } else if state.handler_accounting_failed {
        Some(SnapshotFailure::HandlerAccountingFailed)
    } else {
        None
    }
}

fn snapshot_completion(state: &CollectorState) -> SnapshotCompletion {
    if state.admission_closed_at.is_some() && state.pending_clients == 0 {
        SnapshotCompletion::Settled
    } else {
        SnapshotCompletion::DeadlineExceeded {
            pending_clients: state.pending_clients,
            admission: if state.admission_closed_at.is_some() {
                AdmissionStatus::Closed
            } else {
                AdmissionStatus::Open
            },
        }
    }
}

fn freeze_snapshot(
    state: &mut CollectorState,
    collection_started_at: Instant,
    cutoff_at: Instant,
) -> ProxySnapshot {
    state.frozen = true;
    let availability = snapshot_failure(state).map_or(
        SnapshotAvailability::Available,
        SnapshotAvailability::Failed,
    );
    let completion = snapshot_completion(state);
    let integrity = SnapshotIntegrity {
        collector_poisoned: state.collector_poisoned,
        handler_accounting_failed: state.handler_accounting_failed,
    };
    let domains = std::mem::take(&mut state.domains)
        .into_iter()
        .map(|(host, observation)| ObservedDomain {
            host,
            verdict: observation.verdict,
            count: observation.count,
        })
        .collect();
    ProxySnapshot {
        availability,
        collection_started_at,
        admission_closed_at: state.admission_closed_at,
        cutoff_at,
        completion,
        recorded_attempts: state.recorded_attempts,
        unretained_observations: state.unretained_observations,
        domains,
        integrity,
        retained_host_limit: OBSERVED_HOST_LIMIT,
        host_key_byte_limit: OBSERVED_HOST_KEY_BYTE_LIMIT,
    }
}

/// Bundled proxy startup options.
pub struct ProxyOptions {
    pub port: u16,
    /// The user's `proxy.blocked_domains` file, added to the built-in list.
    /// `None` = no user file; the built-in list still applies.
    pub blocked_file: Option<PathBuf>,
    /// Domains from cached blocklist subscriptions (issue #144, Phase 1), frozen
    /// at startup. Empty = no subscriptions. UNIONed with the built-in list and
    /// `blocked_file` to form the effective blocklist. Tighten-only.
    pub subscription_blocklist: Vec<String>,
    pub allowed_ports: Vec<u16>,
    /// Specific localhost ports explicitly opened by `--allow-localhost`.
    /// The proxy bypasses its private-IP block for CONNECT to these ports.
    pub allow_localhost_ports: Vec<u16>,
    /// Whether all localhost ports are open (`--allow-localhost-any`).
    pub allow_localhost_any: bool,
    /// Path to an allowlist file (one domain per line). When set, only
    /// matching domains pass. The file is re-read every RELOAD_TTL seconds.
    pub allowed_domains_file: Option<PathBuf>,
    /// Initial allowed domains from CLI/config (used for startup validation).
    /// After startup, the file is the source of truth for dynamic reload.
    pub allowed_domains_initial: Vec<String>,
    /// `allow.domains` plus trust-approved `[propose.allow] domains` (#482).
    /// Widens an allowlist already in force; never activates one.
    pub extra_allowed_domains: Vec<String>,
    /// Agent built-in default allowlist (issue #52). Empty = feature off
    /// (unchanged allow-all). When set, it is merged with `allowed_domains_file`
    /// to form the effective, fail-closed allowlist. Frozen at startup.
    pub default_allowlist: Vec<String>,
    /// Domains allowed to resolve to private IPs — CLI portion (immutable).
    pub cli_private_domains: Vec<String>,
    /// Domains allowed to resolve to private IPs — the portion that came from
    /// `config_file`'s own `proxy.allow_private_domains`. Only these follow its
    /// 5-second reload, so editing that file still adds and revokes them.
    pub config_private_domains: Vec<String>,
    /// Domains allowed to resolve to private IPs — the trust-approved
    /// `[propose.proxy] allow_private_domains` entries from the repo
    /// `.cplt.toml` (`Resolved::repo_private_domains`). Frozen for the session
    /// like the CLI ones: their source is read once (git HEAD + trust store),
    /// so the config-file reload must not be able to drop them (#186).
    pub repo_private_domains: Vec<String>,
    /// Path to TOML config file for dynamic reload of private_domains.
    pub config_file: Option<PathBuf>,
    /// Path to append audit log lines. None = no file logging.
    pub log_file: Option<PathBuf>,
    /// Verbosity level for proxy stderr output.
    pub log_level: ProxyLogLevel,
    /// Timeout for proxy connections.
    pub timeout: std::time::Duration,
    /// Optional upstream (corporate) proxy to forward CONNECT tunnels through.
    /// When `None`, cplt connects to targets directly (unchanged behavior).
    pub upstream: Option<UpstreamProxy>,
    /// Normalized hosts that bypass `upstream` and are connected to directly
    /// (NO_PROXY semantics). No-op when `upstream` is `None`.
    pub upstream_no_proxy: Vec<String>,

    /// Test-only: injectable DNS resolver. Pass a closure to override DNS
    /// resolution in proxy tests (e.g. to simulate DNS rebinding).
    #[cfg(test)]
    pub resolver: Option<ResolverFn>,
}

/// Start the proxy on a background thread. Returns a handle for shutdown.
///
/// `allowed_ports` controls which remote ports CONNECT tunnels can reach.
/// Port 443 is always allowed. Additional ports come from `--allow-port`.
pub fn start(opts: ProxyOptions) -> Result<ProxyHandle, String> {
    // Compute the effective policy FIRST — it validates the blocklist and
    // allowlist files and can fail, and it needs no socket. Only then bind.
    let policy = DomainPolicy::build(
        PolicySpec {
            blocked_file: opts.blocked_file,
            subscription_blocklist: opts.subscription_blocklist,
            allowed_domains_file: opts.allowed_domains_file,
            allowed_domains_initial: opts.allowed_domains_initial,
            extra_allowed_domains: opts.extra_allowed_domains,
            default_allowlist: opts.default_allowlist,
            cli_private_domains: opts.cli_private_domains,
            config_private_domains: opts.config_private_domains,
            repo_private_domains: opts.repo_private_domains,
            config_file: opts.config_file,
            allowed_ports: opts.allowed_ports,
            allow_localhost_ports: opts.allow_localhost_ports,
            allow_localhost_any: opts.allow_localhost_any,
        },
        Instant::now(),
    )?;

    // Validate log file is writable at startup
    if let Some(ref log_path) = opts.log_file {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)
            .map_err(|e| format!("Cannot open proxy log file {}: {e}", log_path.display()))?;
    }

    let (listeners, actual_port) = bind_listeners(opts.port)?;

    // Observation collector, shared between the connection threads (via state)
    // and the returned handle so one final snapshot can freeze the session.
    let collection_started_at = Instant::now();
    let (domain_collector, classification_wake_rx) = DomainCollector::new();

    let shutdown_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let state = Arc::new(ProxyState {
        policy,
        log_file: opts.log_file,
        log_level: opts.log_level,
        timeout: opts.timeout,
        upstream: opts.upstream,
        upstream_no_proxy: opts.upstream_no_proxy,
        domain_collector: domain_collector.clone(),
        shutdown: shutdown_flag.clone(),
        #[cfg(test)]
        resolver: opts.resolver,
    });

    let flag = shutdown_flag.clone();
    let active_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accept_collector = domain_collector.clone();
    let (accept_done_tx, accept_done_rx) = mpsc::sync_channel(1);

    std::thread::Builder::new()
        .name("proxy-accept".into())
        .spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                accept_loop(listeners, flag, state, active_count);
            }));
            let closed_at = Instant::now();
            let panicked = outcome.is_err();
            // Publish both facts under the collector lock before the completion
            // message. A zero-budget finalizer cannot observe a healthy close
            // between these two state changes.
            accept_collector.close_admission(closed_at, panicked);
            let outcome = if panicked {
                AcceptLoopOutcome::Panicked(closed_at)
            } else {
                AcceptLoopOutcome::Closed(closed_at)
            };
            let _ = accept_done_tx.send(outcome);
        })
        .map_err(|e| format!("spawn proxy thread: {e}"))?;

    Ok(ProxyHandle {
        shutdown_flag,
        port: actual_port,
        domain_collector,
        collection_started_at,
        accept_done_rx,
        classification_wake_rx,
    })
}

/// Bind `127.0.0.1` and `[::1]` on the same port (#763).
///
/// gRPC C-core on macOS dials from a dual-stack `AF_INET6` socket, which
/// reaches Seatbelt as `::ffff:127.0.0.1` when the target is `127.0.0.1` and is
/// denied by `localhost:{port}`. Listening on `[::1]:{actual_port}` as well
/// gives C-core a pure IPv6 loopback endpoint that Seatbelt's `localhost:{port}`
/// rule matches.
///
/// With `port == 0`, the kernel picks an ephemeral port on `127.0.0.1` first; if
/// another local process happens to hold `[::1]` on that port (`AddrInUse`), we
/// drop the IPv4 listener and try a fresh ephemeral port rather than leaving
/// `[::1]:{actual_port}` pointed at someone else's listener. On non-macOS hosts
/// where IPv6 loopback is disabled (`EAFNOSUPPORT` / `EADDRNOTAVAIL`), the IPv4
/// listener alone is returned.
fn bind_listeners(port: u16) -> Result<(Vec<TcpListener>, u16), String> {
    let attempts = if port == 0 { 16 } else { 1 };
    for attempt in 0..attempts {
        let addr = format!("127.0.0.1:{port}");
        let v4 = TcpListener::bind(&addr).map_err(|e| format!("Cannot bind to {addr}: {e}"))?;
        let actual_port = v4
            .local_addr()
            .map_err(|e| format!("Cannot get proxy listen address: {e}"))?
            .port();
        match TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, actual_port)) {
            Ok(v6) => return Ok((vec![v4, v6], actual_port)),
            Err(e)
                if port == 0
                    && e.kind() == std::io::ErrorKind::AddrInUse
                    && attempt + 1 < attempts => {}
            Err(e) => {
                if cfg!(target_os = "macos") || e.kind() == std::io::ErrorKind::AddrInUse {
                    return Err(format!("Cannot bind to [::1]:{actual_port}: {e}"));
                }
                return Ok((vec![v4], actual_port));
            }
        }
    }
    unreachable!("loop either returns or errors on the final attempt")
}

fn accept_loop(
    listeners: Vec<TcpListener>,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    state: Arc<ProxyState>,
    active_count: Arc<std::sync::atomic::AtomicUsize>,
) {
    use std::os::fd::AsRawFd;

    for l in &listeners {
        let _ = l.set_nonblocking(true);
    }
    let mut pfds: Vec<libc::pollfd> = listeners
        .iter()
        .map(|l| libc::pollfd {
            fd: l.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let nfds = libc::nfds_t::try_from(pfds.len()).unwrap_or(0);

    // Poll both listeners (`127.0.0.1` and `[::1]`). `ProxyHandle::shutdown`
    // sets the flag and connects once to `127.0.0.1`, waking `poll()` so the
    // loop exits without a second thread or a timeout spin.
    loop {
        if shutdown.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        for pfd in &mut pfds {
            pfd.revents = 0;
        }
        // SAFETY: `pfds` is a valid slice of pollfds whose fds live in `listeners`
        // for the duration of this function.
        let ready = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, -1) };
        if ready < 0 {
            continue;
        }
        if shutdown.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }

        for (listener, pfd) in listeners.iter().zip(&pfds) {
            if pfd.revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP) == 0 {
                continue;
            }
            loop {
                if shutdown.load(std::sync::atomic::Ordering::SeqCst) {
                    return;
                }
                let (stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                };
                if shutdown.load(std::sync::atomic::Ordering::SeqCst) {
                    return;
                }

                // BSD/macOS accepted sockets inherit O_NONBLOCK from the listener;
                // connection handlers expect blocking I/O with read/write timeouts.
                let _ = stream.set_nonblocking(false);
                stream.set_nodelay(true).ok();

                // Connection limit
                let count = active_count.load(std::sync::atomic::Ordering::SeqCst);
                if count >= MAX_CONNECTIONS {
                    log_connection(&state, None, "REJECT", "connection limit", "LIMIT");
                    drop(stream);
                    continue;
                }

                let Some(classification) = state.domain_collector.admit() else {
                    drop(stream);
                    continue;
                };

                active_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let conn_state = state.clone();
                let counter = active_count.clone();

                if let Err(e) =
                    std::thread::Builder::new()
                        .name("proxy-conn".into())
                        .spawn(move || {
                            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                handle_connection(stream, &conn_state, classification);
                            }));
                            counter.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                        })
                {
                    active_count.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    // On spawn failure, dropping the unstarted guard marks failure and
                    // decrements pending in one collector transaction. Admission stays
                    // open until this accept-loop iteration finishes.
                    log_connection(
                        &state,
                        None,
                        "INTERNAL",
                        "thread-spawn",
                        &format!("FAIL:{e}"),
                    );
                }
            }
        }
    }
}

fn handle_connection(
    mut client: TcpStream,
    state: &ProxyState,
    mut classification: ClassificationGuard,
) {
    // The OS rejects a zero socket timeout, which would leave the socket
    // fully blocking; substitute the default, as `relay_with_ceiling` does.
    let timeout = if state.timeout.is_zero() {
        DEFAULT_PROXY_TIMEOUT
    } else {
        state.timeout
    };
    client.set_read_timeout(Some(timeout)).ok();
    client.set_write_timeout(Some(timeout)).ok();

    let head = match read_request_head(&mut client, timeout) {
        Ok(head) => head,
        Err(HeadError::Closed) => {
            classification.complete(None);
            return;
        }
        Err(e) => {
            // Log a fixed reason, never the partial head: it is agent-controlled
            // and may carry CONNECT userinfo.
            let (status, response): (&str, &[u8]) = match e {
                HeadError::TooLarge => (
                    "FAIL:request-head-too-large",
                    b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n",
                ),
                _ => (
                    "FAIL:request-head-timeout",
                    b"HTTP/1.1 408 Request Timeout\r\n\r\n",
                ),
            };
            classification.complete(None);
            log_connection(state, None, "REJECT", "request-head", status);
            reject(&mut client, response);
            return;
        }
    };
    client.set_read_timeout(Some(timeout)).ok();

    let request = String::from_utf8_lossy(&head);
    let first_line = request.lines().next().unwrap_or("");

    // Parse method and target
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 2 {
        classification.complete(None);
        return;
    }

    let method = parts[0];
    let target = parts[1];

    if method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(client, target, state, &mut classification);
    } else if let Some(endpoint) = crate::mcp_broker::remote::endpoint_for(target) {
        // OpenCode's GitHub MCP entry (#797): served on this port so the
        // sandbox needs no new one. The head was read under this proxy's size
        // cap and deadline, and the connection counts against its limit.
        // The token leaves only for the endpoint's pinned upstream, under the
        // same domain policy and upstream proxy as a CONNECT to it: the request
        // path is agent-chosen, so skipping the gates would bypass the user's
        // blocklist and allowlist for this host.
        let (host, port) = endpoint.authority();
        let target = format!("{host}:{port}");
        let verdict = classify_connect(&state.net_policy(), &host, port);
        if verdict != NetVerdict::Allowed {
            log_connection(
                state,
                Some(&mut classification),
                "CONNECT",
                &target,
                verdict.status(),
            );
            reject(&mut client, blocked_body(verdict));
            return;
        }
        let via = state
            .upstream
            .as_ref()
            .filter(|_| !host_matches_no_proxy(&host, &state.upstream_no_proxy));
        let route = match via {
            Some(u) => format!("CONNECTED (github-mcp via {})", u.socket_addr()),
            None => "CONNECTED (github-mcp)".to_string(),
        };
        log_connection(state, Some(&mut classification), "CONNECT", &target, &route);
        let log = crate::mcp_broker::remote::Log {
            level: state.log_level,
            file: state.log_file.clone(),
        };
        endpoint.serve(client, &head, &log, via, timeout, &state.shutdown);
    } else {
        // For non-CONNECT, send a simple error — the sandbox should force
        // CONNECT via proxy env vars for HTTPS traffic
        classification.complete(None);
        // Any request form can carry the MCP endpoint's secret path
        // (origin-form `/<secret>`, absolute-form `http://host/<secret>`);
        // never write an unsupported target to a log.
        log_connection(state, None, method, "<redacted>", "UNSUPPORTED");
        reject(&mut client, b"HTTP/1.1 405 Method Not Allowed\r\n\r\n");
    }
}

/// A malformed CONNECT target with a path, query or fragment may carry the
/// MCP endpoint's secret path anywhere, even before or inside apparent
/// userinfo; redact the whole target. Other malformed targets stay in the log
/// (escaped) as evidence.
fn bad_connect_target(target: &str) -> &str {
    if target.contains(['/', '\\', '?', '#']) {
        // The `@` keeps it out of retained host evidence, like other userinfo.
        "***@<redacted>"
    } else {
        target
    }
}

/// The 403 body for a host outside the allowlist, with the next step.
const ALLOWLIST_BLOCK_BODY: &[u8] = b"HTTP/1.1 403 Forbidden\r\n\r\nDomain not in allowlist. The allowlist is the agent's defaults (when enabled) plus allow.domains and the file named by proxy.allowed_domains; a preset, a tool or a wrapper's managed config may have set these, not you.\r\nInspect them with `cplt config get proxy.allowed_domains` and `cplt config get allow.domains`, which also lists managed entries tagged [managed:<name>].\r\nTo allow the host, add it to that file (re-read live) or run `cplt config set allow.domains HOST` and restart cplt.\r\n";

#[cfg(test)]
#[test]
fn allowlist_block_body_names_the_managed_source() {
    let body = std::str::from_utf8(ALLOWLIST_BLOCK_BODY).unwrap();
    assert!(body.contains("managed config") && body.contains("[managed:<name>]"));
}

/// The 403 body for a refused GitHub MCP request: the allowlist hint where it
/// applies, as `handle_connect` gives it.
fn blocked_body(verdict: NetVerdict) -> &'static [u8] {
    match verdict {
        NetVerdict::BlockedAllowlist => ALLOWLIST_BLOCK_BODY,
        _ => b"HTTP/1.1 403 Forbidden\r\n\r\nBlocked by cplt\r\n",
    }
}

/// Cap on a client request head (request line + headers). A CONNECT head is a
/// few hundred bytes; 8 KiB matches the old single-read buffer.
const MAX_REQUEST_HEAD: usize = 8192;

pub(crate) enum HeadError {
    /// EOF or a read error before the head was complete.
    Closed,
    TooLarge,
    TimedOut,
}

/// Read the client's request head up to and including the blank line that
/// ends it. A client may split the head across any number of TCP segments.
///
/// Reads one byte at a time so nothing past the head is consumed: bytes a
/// client sends right after a CONNECT head (a pipelined TLS ClientHello) stay
/// in the socket for the relay. The whole head must arrive within `timeout`,
/// not just each segment, so a client trickling bytes cannot hold a
/// connection slot open.
pub(crate) fn read_request_head(
    client: &mut TcpStream,
    timeout: Duration,
) -> Result<Vec<u8>, HeadError> {
    // `proxy.timeout` is an unbounded number of seconds; a huge one would
    // overflow `Instant` and panic.
    let now = Instant::now();
    let deadline = now
        .checked_add(timeout)
        .unwrap_or_else(|| now + DEFAULT_PROXY_TIMEOUT);
    let mut head = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    // Same terminator rule as `consume_until_header_end`: CR is ignored, so
    // both CRLFCRLF and bare LFLF end the head.
    let mut newlines = 0usize;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(HeadError::TimedOut);
        }
        client.set_read_timeout(Some(remaining)).ok();
        match client.read(&mut byte) {
            Ok(0) => return Err(HeadError::Closed),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(HeadError::TimedOut);
            }
            Err(_) => return Err(HeadError::Closed),
        }
        if head.len() == MAX_REQUEST_HEAD {
            return Err(HeadError::TooLarge);
        }
        head.push(byte[0]);
        match byte[0] {
            b'\n' => {
                newlines += 1;
                if newlines == 2 {
                    return Ok(head);
                }
            }
            b'\r' => {}
            _ => newlines = 0,
        }
    }
}

/// Send an error response and close without a reset.
///
/// The proxy stops reading at the end of the request head, so a client that
/// pipelined bytes after it (a TLS ClientHello after CONNECT) may still have
/// data unread. Closing a socket with unread data makes the kernel send RST,
/// which can destroy the response before the client reads it. So half-close,
/// then read and discard briefly, bounded in bytes and time so a client that
/// keeps sending cannot hold the slot.
fn reject(client: &mut TcpStream, response: &[u8]) {
    const DRAIN_MAX: usize = 64 * 1024;
    const DRAIN_TIME: Duration = Duration::from_millis(250);
    let _ = client.write_all(response);
    let _ = client.shutdown(std::net::Shutdown::Write);
    let deadline = Instant::now() + DRAIN_TIME;
    let mut buf = [0u8; 4096];
    let mut drained = 0;
    while drained < DRAIN_MAX {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || client.set_read_timeout(Some(remaining)).is_err() {
            break;
        }
        match client.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => drained += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
}

/// Resolve `host:port` to a socket address using the same local DNS path the
/// direct-connect flow uses, honoring the test-only injected resolver.
///
/// Returns `None` when the name does not resolve locally. Callers distinguish
/// two meanings of `None`: on the direct path it is a hard DNS failure (502);
/// on the upstream-forward path it means "this host is only resolvable by the
/// corporate proxy" (split-horizon DNS) and the tunnel is forwarded anyway.
/// Centralizing resolution here keeps the resolved-IP SSRF guard identical for
/// both paths.
#[cfg_attr(not(test), allow(unused_variables))] // `state` only used by the test resolver
fn resolve_locally(state: &ProxyState, host: &str, port: u16) -> Vec<std::net::SocketAddr> {
    #[cfg(test)]
    {
        // In tests, an injected resolver can fake DNS responses (e.g. to
        // simulate DNS rebinding where evil.example.com → 169.254.169.254).
        if let Some(ref resolver) = state.resolver {
            return resolver(host, port).into_iter().collect();
        }
    }
    let _ = state;
    resolve_socket_addrs(host, port)
}

/// Resolve `host:port` to every socket address the system resolver returns, in
/// its order. Empty when the name does not resolve.
///
/// This is the real DNS path the live proxy uses ([`resolve_locally`], modulo
/// the test-injected resolver) and the exact resolver `cplt check net` reuses so
/// the diagnostic's post-DNS SSRF guard sees the same addresses the live proxy
/// would resolve — never duplicating resolution logic.
#[must_use]
pub fn resolve_socket_addrs(host: &str, port: u16) -> Vec<std::net::SocketAddr> {
    format!("{host}:{port}")
        .to_socket_addrs()
        .map(Iterator::collect)
        .unwrap_or_default()
}

/// Order addresses the way RFC 8305 §4 does: alternate address families,
/// starting with the family of the resolver's first answer.
fn interleave_families(addrs: &[std::net::SocketAddr]) -> Vec<std::net::SocketAddr> {
    let first_v6 = addrs.first().is_some_and(std::net::SocketAddr::is_ipv6);
    let (primary, secondary): (Vec<std::net::SocketAddr>, Vec<_>) =
        addrs.iter().copied().partition(|a| a.is_ipv6() == first_v6);
    let (mut p, mut s) = (primary.into_iter(), secondary.into_iter());
    let mut out = Vec::with_capacity(addrs.len());
    loop {
        match (p.next(), s.next()) {
            (None, None) => return out,
            (x, y) => out.extend(x.into_iter().chain(y)),
        }
    }
}

/// The timeout for one connect attempt with `left` of the deadline remaining
/// and `remaining` addresses still to try, this one included. The last gets the
/// whole rest; the others get an even share, capped, so a long list of dead
/// addresses cannot use up the deadline before a live one at the end.
fn attempt_timeout(left: Duration, remaining: usize) -> Duration {
    match u32::try_from(remaining) {
        Ok(0 | 1) => left,
        Ok(n) => (left / n).min(CONNECT_ATTEMPT_TIMEOUT),
        Err(_) => Duration::ZERO,
    }
}

/// Connect to the first reachable address, trying them in RFC 8305 order.
///
/// Each attempt but the last gets an even share of what is left, capped at
/// [`CONNECT_ATTEMPT_TIMEOUT`] (see [`attempt_timeout`]); all of them share one
/// [`CONNECT_TIMEOUT`] deadline, so a single-address host keeps the old 10 s
/// budget. `Ok` carries the stream, the address that answered and
/// the failures before it (empty when the first try worked); `Err` carries every
/// failure. Callers must have policy-checked every address in `addrs`.
///
/// ponytail: sequential, not raced with a 250 ms stagger as full happy eyeballs
/// does; a dead first address costs up to 2 s. Race them if that shows up.
fn connect_any(
    addrs: &[std::net::SocketAddr],
) -> Result<(TcpStream, std::net::SocketAddr, String), (String, DialFailure)> {
    connect_any_within(addrs, CONNECT_TIMEOUT)
}

/// [`connect_any`] with its own deadline; `cplt doctor` and `cplt check net`
/// probe with a shorter one. The error carries the class of the last failure.
fn connect_any_within(
    addrs: &[std::net::SocketAddr],
    budget: Duration,
) -> Result<(TcpStream, std::net::SocketAddr, String), (String, DialFailure)> {
    let deadline = Instant::now() + budget;
    let mut class = DialFailure::Timeout;
    let ordered = interleave_families(addrs);
    let mut failures = Vec::new();
    for (i, addr) in ordered.iter().enumerate() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            failures.push(format!("{addr}: not tried, deadline passed"));
            break;
        }
        match TcpStream::connect_timeout(addr, attempt_timeout(left, ordered.len() - i)) {
            Ok(stream) => return Ok((stream, *addr, failures.join("; "))),
            Err(e) => {
                class = DialFailure::classify(e.kind());
                failures.push(format!("{addr}: {e}"));
            }
        }
    }
    Err((failures.join("; "), class))
}

/// Why an upstream dial failed, coarse enough to name the likely fix. This is
/// never a cplt policy verdict: every address dialled already passed policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialFailure {
    Timeout,
    Refused,
    Reset,
    /// EPERM/EACCES on connect: a local firewall or packet filter said no.
    Denied,
    NoRoute,
    Other,
}

impl DialFailure {
    #[must_use]
    pub fn classify(kind: std::io::ErrorKind) -> Self {
        use std::io::ErrorKind as K;
        match kind {
            K::TimedOut | K::WouldBlock => Self::Timeout,
            K::ConnectionRefused => Self::Refused,
            K::ConnectionReset | K::ConnectionAborted => Self::Reset,
            K::PermissionDenied => Self::Denied,
            K::HostUnreachable | K::NetworkUnreachable | K::NetworkDown | K::AddrNotAvailable => {
                Self::NoRoute
            }
            _ => Self::Other,
        }
    }

    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Timeout => "connection timed out",
            Self::Refused => "connection refused",
            Self::Reset => "connection reset",
            Self::Denied => "connect denied by the local system",
            Self::NoRoute => "no route to host",
            Self::Other => "connect failed",
        }
    }
}

/// Shown only in doctor's BLOCKING finding, never in the notice or 502 body:
/// an agent can trigger those and would relay the flags.
/// The flags that launch without the proxy when `proxy.forced` and
/// `proxy.inject_github_token` are on (the generated default).
pub const NO_PROXY_STOPGAP: &str = "--no-proxy --no-proxy-forced --no-inject-github-token";

/// The one line shown when the proxy cannot dial a host its policy allows.
/// `host` can be agent-controlled, so it is escaped; so is the binary path.
#[must_use]
pub fn dial_failure_hint(host: &str, class: DialFailure) -> String {
    let exe = std::env::current_exe().map_or_else(
        |_| "the cplt binary".to_string(),
        |p| p.display().to_string().escape_default().to_string(),
    );
    format!(
        "[cplt] the proxy could not reach {} ({}); this is not a cplt policy block. \
         If other hosts fail too, a local firewall (e.g. Little Snitch) may block {exe}: \
         allow it there, then run `cplt doctor` to confirm.",
        host.escape_default(),
        class.label()
    )
}

/// Suppresses the terminal notice; set from `--quiet` / `sandbox.quiet`.
static DIAL_NOTICE_QUIET: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Silence the dial-failure terminal notice (the 502 body still explains).
pub fn set_dial_notice_quiet(quiet: bool) {
    DIAL_NOTICE_QUIET.store(quiet, std::sync::atomic::Ordering::Relaxed);
}

/// Most dial-failure notices one session prints.
const DIAL_NOTICE_CAP: usize = 3;

/// Whether to print the notice for (`class`, `host`): once per pair, at most
/// [`DIAL_NOTICE_CAP`] per session. Per pair, so one dead allowed host
/// repeated cannot use up the notices; but up to three distinct dead allowed
/// hosts can, and a later real failure then shows only in its 502 body.
fn dial_notice_due(
    seen: &std::sync::Mutex<std::collections::HashSet<String>>,
    class: DialFailure,
    host: &str,
) -> bool {
    let mut seen = seen
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    seen.len() < DIAL_NOTICE_CAP && seen.insert(format!("{class:?}\0{host}"))
}

/// The 502 for a failed upstream dial, with [`dial_failure_hint`] as its body
/// so curl -v and gh show the cause. Prints the hint to the terminal once
/// per (class, host), capped per session, unless quiet.
fn dial_failure_response(host: &str, class: DialFailure) -> Vec<u8> {
    let hint = dial_failure_hint(host, class);
    static SEEN: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    if !DIAL_NOTICE_QUIET.load(std::sync::atomic::Ordering::Relaxed)
        && dial_notice_due(SEEN.get_or_init(Default::default), class, host)
    {
        eprintln!("{hint}");
    }
    format!(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{hint}\n",
        hint.len() + 1
    )
    .into_bytes()
}

/// Dial `host:port` the way the live proxy would, for `cplt doctor` and
/// `cplt check net`. `Err` is the hint and whether the failure was
/// network-level (timeout, refused, reset, denied, no route), the only kind
/// doctor treats as a firewall problem.
///
/// It takes the live proxy's own route: the loopback carve-out and `no_proxy`
/// (`proxy.upstream_no_proxy` merged with ambient `NO_PROXY`) go direct, and
/// [`classify_resolved`] decides which addresses may be dialled, so the probe
/// never reaches an address the proxy would refuse. Through an upstream it
/// sends the real (authenticated, if configured) CONNECT and needs a 2xx.
pub fn probe_dial(
    policy: &NetPolicy,
    host: &str,
    port: u16,
    upstream: Option<&UpstreamProxy>,
    no_proxy: &[String],
    budget: Duration,
) -> Result<std::net::SocketAddr, (String, bool)> {
    let deadline = Instant::now() + budget;
    let host = normalize_hostname(host);
    if !connect_host_valid(&host) {
        return Err((
            format!("{} is not a valid CONNECT target", host.escape_default()),
            false,
        ));
    }
    let localhost_opt_in =
        policy.allow_localhost_any || policy.allow_localhost_ports.contains(&port);
    let localhost_allowed = localhost_connect_allowed(&host, localhost_opt_in);
    let upstream =
        upstream.filter(|_| !localhost_allowed && !host_matches_no_proxy(&host, no_proxy));
    let Some(resolved) = resolve_within(&host, port, deadline) else {
        return Err((
            format!("resolving {} timed out", host.escape_default()),
            false,
        ));
    };
    let route = classify_resolved(
        &resolved,
        upstream.is_some(),
        localhost_allowed,
        localhost_opt_in,
        !resolved.is_empty() && is_domain_match(&host, &policy.private_domains),
    );
    let shown = host.escape_default();
    match (route, upstream) {
        (ConnectRoute::Refuse(Refusal::DnsFail), _) => {
            Err((format!("{shown} did not resolve here"), false))
        }
        (ConnectRoute::Refuse(r), _) => Err((
            format!(
                "the proxy refuses {shown} after DNS ({}), so it was not dialled",
                r.status()
            ),
            false,
        )),
        (ConnectRoute::Direct(addrs), _) => connect_any_within(&addrs, time_left(deadline))
            .map(|(_, addr, _)| addr)
            .map_err(|(_, class)| (probe_hint(&host, class), class != DialFailure::Other)),
        (ConnectRoute::Upstream, Some(u)) => probe_upstream(&host, port, u, deadline),
        // classify_resolved returns Upstream only when asked to.
        (ConnectRoute::Upstream, None) => Err((format!("{shown} has no route"), false)),
    }
}

fn time_left(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

/// Run `f` on a thread and wait until `deadline`; `None` when it has not
/// finished (the thread is left to end on its own).
fn run_until<T: Send + 'static>(
    deadline: Instant,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(time_left(deadline)).ok()
}

/// [`resolve_socket_addrs`] bounded by `deadline`, so a stalled resolver cannot
/// outlast the probe budget.
fn resolve_within(host: &str, port: u16, deadline: Instant) -> Option<Vec<std::net::SocketAddr>> {
    let host = host.to_string();
    run_until(deadline, move || resolve_socket_addrs(&host, port))
}

/// The hosts doctor probes reachability with: `api.github.com` when the
/// pre-DNS policy permits it, then up to three concrete allowlisted hosts
/// that it permits. Wildcard entries are skipped: they name no host to dial.
/// `Err(reason)` when none qualify, so the caller skips the probe instead of
/// dialling something the user's policy excludes.
pub fn probe_targets(policy: &NetPolicy) -> Result<Vec<String>, String> {
    let verdict = classify_connect(policy, "api.github.com", 443);
    let mut hosts = Vec::new();
    if verdict.is_allowed() {
        hosts.push("api.github.com".to_string());
    }
    hosts.extend(
        policy
            .allowed_domains
            .iter()
            .filter(|d| !d.contains('*') && !d.starts_with('.') && d.contains('.'))
            .filter(|d| *d != "api.github.com" && classify_connect(policy, d, 443).is_allowed())
            .take(3)
            .cloned(),
    );
    if hosts.is_empty() {
        return Err(format!(
            "api.github.com is {} by the proxy policy and no allowlisted host is probeable",
            verdict.status()
        ));
    }
    Ok(hosts)
}

/// [`dial_failure_hint`] without the advice to run doctor: the caller is
/// doctor or check.
fn probe_hint(host: &str, class: DialFailure) -> String {
    dial_failure_hint(host, class).replace(
        "allow it there, then run `cplt doctor` to confirm.",
        "allow it there.",
    )
}

/// The upstream leg of [`probe_dial`]: dial the upstream, send the CONNECT the
/// live proxy would send and require a 2xx, all before `deadline`.
fn probe_upstream(
    host: &str,
    port: u16,
    upstream: &UpstreamProxy,
    deadline: Instant,
) -> Result<std::net::SocketAddr, (String, bool)> {
    let proxy = upstream.host.escape_default();
    let target = host.escape_default();
    let Some(addrs) = resolve_within(&upstream.host, upstream.port, deadline) else {
        return Err((
            format!("resolving the upstream proxy {proxy} timed out"),
            false,
        ));
    };
    if addrs.is_empty() {
        return Err((
            format!("the upstream proxy {proxy} did not resolve here"),
            false,
        ));
    }
    let (mut stream, addr, _) =
        connect_any_within(&addrs, time_left(deadline)).map_err(|(_, class)| {
            (
                probe_hint(&upstream.host, class),
                class != DialFailure::Other,
            )
        })?;
    let left = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(1));
    stream.set_read_timeout(Some(left)).ok();
    stream.set_write_timeout(Some(left)).ok();
    let status = stream
        .write_all(upstream.connect_request(host, port).as_bytes())
        .and_then(|()| read_upstream_connect_status(&mut stream, Some(deadline)));
    // The upstream answered TCP, so what follows is not a firewall block.
    match status {
        Ok(Some(c)) if (200..300).contains(&c) => Ok(addr),
        Ok(Some(407)) => Err(format!(
            "the upstream proxy {proxy} wants credentials (407) for {target}: \
             put user:pass in proxy.upstream (http://user:pass@host:port)"
        )),
        Ok(Some(c)) => Err(format!(
            "the upstream proxy {proxy} refused CONNECT {target}:{port} with status {c}"
        )),
        Ok(None) => Err(format!(
            "the upstream proxy {proxy} sent no HTTP status for CONNECT {target}:{port}"
        )),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            Err(format!(
                "the upstream proxy {proxy} did not answer CONNECT {target}:{port} before the probe deadline"
            ))
        }
        Err(e) => Err(format!(
            "the upstream proxy {proxy} failed CONNECT {target}:{port}: {}",
            e.to_string().escape_default()
        )),
    }
    .map_err(|m| (m, false))
}

/// The verdict of the proxy's pre-DNS CONNECT policy gates.
///
/// This is the static portion of the CONNECT decision — the checks that depend
/// only on the target host/port and the configured policy, not on DNS
/// resolution. It is the single source of truth shared by the live proxy
/// ([`handle_connect`]) and the `cplt check net` diagnostic ([`classify_connect`]).
///
/// [`NetVerdict::Allowed`] means "no static gate blocks this" — the live path
/// then proceeds to DNS resolution and the resolved-IP SSRF guard, which can
/// still block a name that resolves to a private address. The diagnostic treats
/// `Allowed` as "cplt is not blocking this by policy".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetVerdict {
    /// No static policy gate blocks the target (would proceed to DNS/connect).
    Allowed,
    /// The target port is not in the allowed-ports set.
    BlockedPort,
    /// A fail-closed allowlist is active and the host is not in it.
    BlockedAllowlist,
    /// The host matches the blocklist.
    Blocked,
    /// The host is a known-private/loopback/link-local target (SSRF guard).
    BlockedPrivate,
}

impl NetVerdict {
    /// The `BLOCKED-*` status string used in the proxy audit log for this verdict.
    /// `Allowed` maps to `ALLOWED` (the target would be permitted by policy).
    #[must_use]
    pub fn status(self) -> &'static str {
        match self {
            NetVerdict::Allowed => "ALLOWED",
            NetVerdict::BlockedPort => "BLOCKED-PORT",
            NetVerdict::BlockedAllowlist => "BLOCKED-ALLOWLIST",
            NetVerdict::Blocked => "BLOCKED",
            NetVerdict::BlockedPrivate => "BLOCKED-PRIVATE",
        }
    }

    /// Whether this verdict permits the connection (no static gate blocked it).
    #[must_use]
    pub fn is_allowed(self) -> bool {
        matches!(self, NetVerdict::Allowed)
    }
}

/// A snapshot of the proxy's effective CONNECT policy for static classification.
///
/// Built either from a live [`ProxyState`] (via [`ProxyState::net_policy`]) or
/// directly from resolved config by the `cplt check` command. The field values
/// mean exactly what they mean inside [`handle_connect`]: `allowed_ports`
/// already includes 443, and `allowed_domains` is the *effective* (merged)
/// allowlist.
///
/// Whether the allowlist *enforces* is `allowlist_active`, NOT
/// `!allowed_domains.is_empty()`. The two differ in the case that matters: an
/// allowlist the user configured that resolves to zero domains (an empty or
/// all-comment file). Reading emptiness as "no allowlist" made that case
/// allow-all — a restriction accepted and silently dropped, which is the
/// failure mode `AGENTS.md` calls out as the one that gets people hurt.
#[derive(Debug, Clone, Default)]
pub struct NetPolicy {
    pub allowed_ports: Vec<u16>,
    pub allowed_domains: Vec<String>,
    /// Whether a domain allowlist is configured at all: the agent's built-in
    /// default allowlist (`proxy.default_allowlist`) or an explicit
    /// `allowed_domains` file. `false` is the unconfigured default, which is
    /// allow-all. `true` with an empty `allowed_domains` denies every domain.
    pub allowlist_active: bool,
    pub blocked_domains: Vec<String>,
    pub allow_localhost_ports: Vec<u16>,
    pub allow_localhost_any: bool,
    /// Hosts explicitly trusted to resolve to private IPs
    /// (`allow_private_domains`). Consulted by the post-DNS resolved-IP guard
    /// (`resolved_ip_is_blocked`), not by the pre-DNS [`classify_connect`] gates.
    /// Mirrors `ProxyState::get_private_domains` so `cplt check net` applies the
    /// same waiver the live proxy does.
    pub private_domains: Vec<String>,
}

/// `localhost`, `*.localhost`, or a loopback IP literal (brackets allowed).
/// Expects a host already passed through [`normalize_hostname`].
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h == "localhost"
        || h.ends_with(".localhost")
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

/// Whether `host` is spelled as loopback (see [`is_loopback_host`]) and the
/// user opted into localhost for this port: the localhost carve-out. The
/// answer it resolves to must then be loopback too (see [`classify_resolved`]).
#[must_use]
pub fn localhost_connect_allowed(host: &str, localhost_opt_in: bool) -> bool {
    is_loopback_host(host) && localhost_opt_in
}

/// Classify a CONNECT target against the static (pre-DNS) proxy policy gates.
///
/// This is the exact gate order [`handle_connect`] enforces before it resolves
/// DNS — port policy, fail-closed allowlist, blocklist, then the
/// private-hostname SSRF guard — reusing the same matchers ([`is_domain_match`],
/// [`is_blocked_in_list`], [`is_private_hostname`]). Factoring it here keeps the
/// live path and the diagnostic from drifting apart.
#[must_use]
pub fn classify_connect(policy: &NetPolicy, host: &str, port: u16) -> NetVerdict {
    let host = normalize_hostname(host);

    let localhost_opt_in =
        policy.allow_localhost_any || policy.allow_localhost_ports.contains(&port);
    let localhost_connect_allowed = localhost_connect_allowed(&host, localhost_opt_in);

    if !localhost_connect_allowed && !policy.allowed_ports.contains(&port) {
        return NetVerdict::BlockedPort;
    }
    // The intent bit, not the list length, decides enforcement: an enabled
    // allowlist with zero entries denies everything. `!allowed_domains
    // .is_empty()` is ORed in purely as a fail-closed backstop, so a caller
    // that forgets to set `allowlist_active` still enforces the list it built
    // rather than silently allowing all.
    if !localhost_connect_allowed
        && (policy.allowlist_active || !policy.allowed_domains.is_empty())
        && !is_domain_match(&host, &policy.allowed_domains)
    {
        return NetVerdict::BlockedAllowlist;
    }
    if is_blocked_in_list(&host, &policy.blocked_domains) {
        return NetVerdict::Blocked;
    }
    if !localhost_connect_allowed && is_private_hostname(&host) {
        return NetVerdict::BlockedPrivate;
    }
    NetVerdict::Allowed
}

/// Apply the resolved-IP SSRF / DNS-rebinding guard.
///
/// Returns `true` when the target must be BLOCKED: it resolves to a
/// private/link-local IP that is neither loopback nor covered by an
/// `allow_private_domains` entry. This is the exact policy the direct-connect
/// path enforces inline; the upstream-forward path reuses it so both modes
/// treat a resolvable host identically.
/// The host check shared by the live CONNECT path and [`probe_dial`]: no
/// userinfo, path, fragment or control characters (CRLF would inject headers
/// into the upstream CONNECT).
fn connect_host_valid(host: &str) -> bool {
    !host.is_empty()
        && !host.contains(['@', '/', '\\', '?', '#'])
        && !host.chars().any(char::is_control)
}

fn handle_connect(
    mut client: TcpStream,
    target: &str,
    state: &ProxyState,
    classification: &mut ClassificationGuard,
) {
    // Parse host:port, rejecting unbracketed IPv6 literals, non-numeric/zero
    // ports, userinfo (`@`), path/fragment characters, and control characters
    // before any DNS lookup or upstream proxy forwarding.
    let (raw_host, port) = match target.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port)
                if port > 0 && (!h.contains(':') || (h.starts_with('[') && h.ends_with(']'))) =>
            {
                (h, port)
            }
            _ => {
                log_connection(
                    state,
                    Some(classification),
                    "CONNECT",
                    bad_connect_target(target),
                    "BLOCKED",
                );
                reject(&mut client, b"HTTP/1.1 400 Bad Request\r\n\r\n");
                return;
            }
        },
        None => (target, 443),
    };

    // Normalize hostname: lowercase, strip trailing dot (valid DNS but
    // would bypass exact-match rules otherwise).
    let host = normalize_hostname(raw_host);
    if !connect_host_valid(&host) {
        log_connection(
            state,
            Some(classification),
            "CONNECT",
            bad_connect_target(target),
            "BLOCKED",
        );
        reject(&mut client, b"HTTP/1.1 400 Bad Request\r\n\r\n");
        return;
    }

    // Compute localhost bypass before the port check: --allow-localhost <PORT> must
    // also exempt that port from the general port policy (which only lists remote ports
    // like 443/80). Without this, allow_localhost_ports would be silently ignored —
    // the port check would fire first and return 403 before the localhost logic ran.
    // Config-level localhost opt-in for this connection, independent of how the
    // hostname is spelled: the user either allowed all localhost ports
    // (`--allow-localhost-any`) or explicitly allow-listed this port
    // (`--allow-localhost <PORT>`). This is the sole gate for a target that
    // *resolves* to loopback — see the `resolved_ip_is_blocked` call below.
    let localhost_opt_in =
        state.policy.allow_localhost_any || state.policy.allow_localhost_ports.contains(&port);

    let localhost_connect_allowed = localhost_connect_allowed(&host, localhost_opt_in);

    // Apply the static (pre-DNS) policy gates — port policy, fail-closed
    // allowlist, blocklist, then the private-hostname SSRF guard — in that
    // order. The decision logic lives in `classify_connect` so the live proxy
    // and the `cplt check net` diagnostic can never drift apart; here we map
    // each verdict to its audit-log status and 403 response, sent through
    // `reject` so the client reads it before the close. `localhost_connect_allowed` is
    // recomputed identically inside `classify_connect`; it is retained here
    // because the post-DNS section below still consults it.
    //
    // Every arm routes through `log_connection(state, ...)`, which is the single
    // choke point that also records the observation into `domain_collector`
    // (issue #143). So the merged path yields the SAME verdict `classify_connect`
    // computes AND records each CONNECT verdict — a blocked verdict is logged and
    // recorded here, an `Allowed` verdict falls through to be recorded downstream
    // when the connection reaches CONNECTED / a post-DNS block.
    let snapshot = state.net_policy();
    match classify_connect(&snapshot, &host, port) {
        NetVerdict::BlockedPort => {
            log_connection(
                state,
                Some(classification),
                "CONNECT",
                target,
                "BLOCKED-PORT",
            );
            reject(
                &mut client,
                b"HTTP/1.1 403 Forbidden\r\n\r\nPort not allowed\r\n",
            );
            return;
        }
        NetVerdict::BlockedAllowlist => {
            log_connection(
                state,
                Some(classification),
                "CONNECT",
                target,
                "BLOCKED-ALLOWLIST",
            );
            reject(&mut client, ALLOWLIST_BLOCK_BODY);
            return;
        }
        NetVerdict::Blocked => {
            log_connection(state, Some(classification), "CONNECT", target, "BLOCKED");
            reject(
                &mut client,
                b"HTTP/1.1 403 Forbidden\r\n\r\nBlocked by cplt\r\n",
            );
            return;
        }
        NetVerdict::BlockedPrivate => {
            log_connection(
                state,
                Some(classification),
                "CONNECT",
                target,
                "BLOCKED-PRIVATE",
            );
            reject(&mut client, b"HTTP/1.1 403 Forbidden\r\n\r\nPrivate target blocked by cplt. For a trusted internal host, add its DNS name to proxy.allow_private_domains (or pass --allow-private-domain). An IP-literal target cannot be allowed: give the host a name.\r\n");
            return;
        }
        NetVerdict::Allowed => {}
    }

    // ── Resolve, then classify, then act ─────────────────────────────────
    //
    // Everything below is decided by `classify_resolved` from the DNS answer;
    // this function only carries out the verdict. The resolved-IP SSRF guard
    // used to be written twice — once in the upstream-forward branch, once in
    // the direct branch — and now exists once inside that classifier.
    //
    // Upstream eligibility is decided here because it is a property of this
    // connection, not of DNS. The branch sits AFTER every hostname gate above,
    // so the upstream proxy can NEVER receive a CONNECT cplt's policy would
    // block. Two targets are ineligible and fall through to a direct connect:
    //
    // - a loopback carve-out (`--allow-localhost`): forwarding `127.0.0.1` to
    //   the corporate proxy would resolve loopback on the UPSTREAM's side,
    //   reaching a service on the proxy host rather than the user's machine;
    // - a `NO_PROXY` host (`upstream_no_proxy`), exactly as NO_PROXY makes a
    //   host bypass a corporate proxy. Security is preserved for free: every
    //   hostname gate above already ran and the post-DNS guard below still
    //   applies, so such a host is fully policy-checked — it is just connected
    //   DIRECTLY by cplt, which runs OUTSIDE the sandbox. That also makes it
    //   work under `proxy.forced`, where the agent cannot reach the network.
    let via_upstream = !localhost_connect_allowed
        && state.upstream.is_some()
        && !host_matches_no_proxy(&host, &state.upstream_no_proxy);

    let resolved = resolve_locally(state, &host, port);
    let route = classify_resolved(
        &resolved,
        via_upstream,
        localhost_connect_allowed,
        localhost_opt_in,
        // Only consulted when there is an address to check, so an unresolvable
        // host costs no policy read (and no possible TTL-expiry file re-read).
        !resolved.is_empty() && is_domain_match(&host, &state.get_private_domains()),
    );

    match route {
        ConnectRoute::Refuse(refusal) => {
            log_connection(
                state,
                Some(classification),
                "CONNECT",
                target,
                refusal.status(),
            );
            if refusal == Refusal::ResolvedPrivate
                && state.log_level.should_log(refusal.status())
                && first_hint_for(&host)
            {
                eprintln!("{}", private_resolved_hint(&host, &resolved));
            }
            reject(&mut client, refusal.response());
        }
        ConnectRoute::Upstream => {
            // `via_upstream` is only true when `state.upstream` is `Some`.
            if let Some(upstream) = state.upstream.as_ref() {
                connect_via_upstream(client, &host, port, target, upstream, state, classification);
            }
        }
        ConnectRoute::Direct(addrs) => {
            let skipped: Vec<_> = resolved.iter().filter(|a| !addrs.contains(a)).collect();
            connect_direct(
                client,
                &addrs,
                &skipped,
                (&host, port),
                target,
                state,
                classification,
            );
        }
    }
}

/// Connect straight to one of the already-resolved, already-approved addresses
/// and splice bytes between it and the client.
///
/// Precondition: every cplt policy check has passed — the pre-DNS gates in
/// [`classify_connect`] and the post-DNS gates in [`classify_resolved`], which
/// checked every address in `addrs`. This function filters nothing; `skipped`
/// is the part of the DNS answer the guard dropped, only for the log line. It connects
/// to the resolved addresses rather than the hostname so DNS is never consulted
/// a second time (no TOCTOU between the checked answer and the connection).
fn connect_direct(
    mut client: TcpStream,
    addrs: &[std::net::SocketAddr],
    skipped: &[&std::net::SocketAddr],
    (host, port): (&str, u16),
    target: &str,
    state: &ProxyState,
    classification: &mut ClassificationGuard,
) {
    let (remote, status) = match connect_any(addrs) {
        Ok((s, _, failed)) if failed.is_empty() && skipped.is_empty() => {
            s.set_nodelay(true).ok();
            (s, "CONNECTED".to_string())
        }
        // A fallback happened or the guard dropped part of the answer: say which
        // address answered, why earlier ones did not and what was skipped, so a
        // broken IPv6 route, a dead node or a mixed answer shows in the audit.
        Ok((s, addr, failed)) => {
            s.set_nodelay(true).ok();
            let after = if failed.is_empty() {
                String::new()
            } else {
                format!(" after {failed}")
            };
            let skip = if skipped.is_empty() {
                String::new()
            } else {
                let list: Vec<_> = skipped.iter().map(ToString::to_string).collect();
                format!("; skipped blocked {}", list.join(", "))
            };
            (s, format!("CONNECTED (via {addr}{after}{skip})"))
        }
        Err((e, class)) => {
            log_connection(
                state,
                Some(classification),
                "CONNECT",
                target,
                &format!("CONNECT-FAIL:{e}"),
            );
            reject(&mut client, &dial_failure_response(host, class));
            return;
        }
    };

    // Log after TCP connect succeeds — this is the audit-relevant event.
    log_connection(state, Some(classification), "CONNECT", target, &status);

    // Send 200 to client
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }

    // Bidirectional relay
    relay_or_intercept(client, remote, host, port, state.timeout);
}

/// Forward a CONNECT tunnel through the configured upstream (corporate) proxy.
///
/// Precondition: every cplt policy check (port, allowlist, blocklist,
/// private-hostname) has already passed in `handle_connect`. This function must
/// only ever be reached for a target cplt's policy permits — it performs no
/// filtering of its own; it just relays the already-approved target to the
/// upstream and splices bytes.
fn connect_via_upstream(
    mut client: TcpStream,
    host: &str,
    port: u16,
    target: &str,
    upstream: &UpstreamProxy,
    state: &ProxyState,
    classification: &mut ClassificationGuard,
) {
    // Connect to the upstream proxy itself (not the target).
    // No private-IP guard here: the upstream is user-configured and usually
    // an internal host by design.
    let upstream_addrs: Vec<_> = upstream
        .socket_addr()
        .to_socket_addrs()
        .map(Iterator::collect)
        .unwrap_or_default();
    if upstream_addrs.is_empty() {
        log_connection(
            state,
            Some(classification),
            "CONNECT",
            target,
            "CONNECT-FAIL:upstream-dns",
        );
        reject(&mut client, b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
        return;
    }
    let (mut remote, status) = match connect_any(&upstream_addrs) {
        Ok((s, _, failed)) if failed.is_empty() => {
            s.set_nodelay(true).ok();
            (s, "CONNECTED".to_string())
        }
        // Fell back to a later address of the upstream proxy itself.
        Ok((s, addr, failed)) => {
            s.set_nodelay(true).ok();
            (s, format!("CONNECTED (upstream via {addr} after {failed})"))
        }
        Err((e, class)) => {
            log_connection(
                state,
                Some(classification),
                "CONNECT",
                target,
                &format!("CONNECT-FAIL:upstream:{e}"),
            );
            reject(&mut client, &dial_failure_response(&upstream.host, class));
            return;
        }
    };
    remote.set_read_timeout(Some(state.timeout)).ok();
    remote.set_write_timeout(Some(state.timeout)).ok();

    // Ask the upstream to open a tunnel to the real target.
    let request = upstream.connect_request(host, port);
    if remote.write_all(request.as_bytes()).is_err() {
        log_connection(
            state,
            Some(classification),
            "CONNECT",
            target,
            "CONNECT-FAIL:upstream-write",
        );
        reject(&mut client, b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
        return;
    }

    // Read the upstream's CONNECT response. Anything other than 2xx means the
    // upstream refused — fail the client's CONNECT cleanly instead of splicing.
    match read_upstream_connect_status(&mut remote, None) {
        Ok(Some(c)) if (200..300).contains(&c) => {}
        Ok(_) => {
            log_connection(
                state,
                Some(classification),
                "CONNECT",
                target,
                "CONNECT-FAIL:upstream-refused",
            );
            reject(&mut client, b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return;
        }
        Err(_) => {
            log_connection(
                state,
                Some(classification),
                "CONNECT",
                target,
                "CONNECT-FAIL:upstream-read",
            );
            reject(&mut client, b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return;
        }
    }

    // Log as CONNECTED — identical audit/stats semantics to a direct connect,
    // so the allowed connection is recorded the same way whether or not an
    // upstream is in use.
    log_connection(state, Some(classification), "CONNECT", target, &status);

    // Tell the client its tunnel is established, then splice bytes as usual.
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }

    relay_or_intercept(client, remote, host, port, state.timeout);
}

/// Splice an approved tunnel, or, for a GitHub host while token injection is
/// on (#820), terminate it and put the real token back. Called only after
/// every policy gate passed: interception changes what is relayed, never
/// what is allowed.
fn relay_or_intercept(
    client: TcpStream,
    remote: TcpStream,
    host: &str,
    port: u16,
    timeout: Duration,
) {
    if crate::token_inject::active() && crate::token_inject::intercepts(host, port) {
        crate::token_inject::serve(client, remote, host, timeout);
    } else {
        relay(client, remote, timeout);
    }
}

/// Read and interpret the upstream proxy's response to our CONNECT request.
///
/// Returns `Ok(Some(code))` with the status code (2xx: tunnel established, the
/// rest of the header consumed), `Ok(None)` for an unparseable status line, or
/// `Err` on an I/O/protocol error. Reads
/// byte-by-byte only up to the end of the status line, so the tunnelled TLS
/// bytes that may follow the header block are not consumed here — the relay
/// loop reads them from the same socket afterward.
fn read_upstream_connect_status(
    remote: &mut TcpStream,
    deadline: Option<Instant>,
) -> std::io::Result<Option<u16>> {
    // Read the first line (HTTP status line), terminated by \n. Cap the length
    // to avoid an unbounded read from a hostile/broken upstream.
    let mut line = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        arm_deadline(remote, deadline)?;
        if remote.read(&mut byte)? == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "upstream closed before sending a CONNECT response",
            ));
        }
        if byte[0] == b'\n' {
            break;
        }
        if byte[0] != b'\r' {
            line.push(byte[0]);
        }
        if line.len() > 8192 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "upstream CONNECT status line too long",
            ));
        }
    }

    let status_line = String::from_utf8_lossy(&line);
    // Expected form: "HTTP/1.1 200 Connection established".
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok());
    if matches!(code, Some(c) if (200..300).contains(&c)) {
        // Consume the remaining response headers up to the blank line so the
        // relay starts cleanly at the tunnelled payload. A well-behaved proxy
        // sends CRLFCRLF right after the status line for a 200.
        consume_until_header_end(remote, deadline)?;
    }
    Ok(code)
}

/// Bound the next read by the time left to an absolute `deadline`, so a
/// slow-drip peer cannot stretch a per-read timeout into an unbounded
/// exchange. `None` leaves the socket's own timeout alone (the live proxy).
fn arm_deadline(remote: &TcpStream, deadline: Option<Instant>) -> std::io::Result<()> {
    let Some(d) = deadline else { return Ok(()) };
    let left = d.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(std::io::ErrorKind::TimedOut.into());
    }
    remote.set_read_timeout(Some(left))
}

/// Consume bytes from `remote` until the end of the HTTP header block
/// (`\r\n\r\n`). Used after a successful upstream CONNECT so the relay begins at
/// the tunnelled data rather than mid-header.
fn consume_until_header_end(
    remote: &mut TcpStream,
    deadline: Option<Instant>,
) -> std::io::Result<()> {
    // We already consumed the status line's trailing \n, so we are sitting at a
    // line boundary — start the newline counter at 1. If the very next line is
    // empty (the common `200\r\n\r\n` case with no extra headers), the next \n
    // takes us to 2 and ends the block. Any header byte resets the counter.
    // `usize`, not `u8`: a hostile/broken upstream that streams a long run of
    // newline-ish bytes must never overflow this counter (panic in debug, wrap
    // in release). The `total` cap below independently bounds the loop so the
    // read can never be unbounded regardless of the byte pattern.
    let mut byte = [0u8; 1];
    let mut consecutive_newlines = 1usize;
    let mut total = 0usize;
    loop {
        arm_deadline(remote, deadline)?;
        if remote.read(&mut byte)? == 0 {
            return Ok(());
        }
        match byte[0] {
            b'\n' => {
                consecutive_newlines += 1;
                if consecutive_newlines >= 2 {
                    return Ok(());
                }
            }
            b'\r' => { /* ignore, wait for the \n */ }
            _ => consecutive_newlines = 0,
        }
        total += 1;
        if total > 65536 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "upstream CONNECT headers too long",
            ));
        }
    }
}

pub(crate) fn relay(client: TcpStream, remote: TcpStream, timeout: Duration) {
    relay_with_ceiling(client, remote, timeout, RELAY_IDLE_TIMEOUT);
}

fn relay_with_ceiling(client: TcpStream, remote: TcpStream, timeout: Duration, ceiling: Duration) {
    let Ok(client_read) = client.try_clone() else {
        return;
    };
    let Ok(remote_write) = remote.try_clone() else {
        return;
    };
    let remote_read = remote;
    let client_write = client;

    // Reads poll at `timeout`; idleness is bounded by `ceiling`. A zero
    // timeout is rejected by the OS, which would leave the socket fully
    // blocking and the ceiling never evaluated — substitute the default.
    let poll = if timeout.is_zero() {
        DEFAULT_PROXY_TIMEOUT
    } else {
        timeout
    };
    client_read.set_read_timeout(Some(poll)).ok();
    remote_read.set_read_timeout(Some(poll)).ok();
    // Writes poll at the same interval, so a peer that stops reading is bounded
    // by `ceiling` too — otherwise a pump parked in a write would never reach
    // the ceiling check and would pin its connection slot forever. `write_all`
    // cannot be used with a write timeout (it reports the error without saying
    // how much it wrote, silently truncating a TLS record); `write_bounded`
    // tracks the offset itself, so a timeout costs a retry, not a frame.
    client_write.set_write_timeout(Some(poll)).ok();
    remote_write.set_write_timeout(Some(poll)).ok();

    // One clock for the whole tunnel, not one per direction. A long download
    // or SSE stream leaves the request direction idle from its first byte;
    // per-direction clocks would half-close that pump mid-stream and send a
    // FIN into a live connection.
    let last_activity = Arc::new(Mutex::new(Instant::now()));
    let a = Arc::clone(&last_activity);

    let t1 = std::thread::spawn(move || pump(client_read, remote_write, &a, ceiling));
    let t2 = std::thread::spawn(move || pump(remote_read, client_write, &last_activity, ceiling));

    t1.join().ok();
    t2.join().ok();
}

/// Copy one direction of a tunnel until EOF, error, or RELAY_IDLE_TIMEOUT.
///
/// Read timeouts are not fatal — they only mark elapsed idle time. Uses Write
/// shutdown (TCP half-close) so the other direction can finish delivering
/// in-flight data; shutdown(Both) would kill the read half of the shared
/// socket, breaking the other relay thread.
fn pump(mut from: TcpStream, mut to: TcpStream, last_activity: &Mutex<Instant>, ceiling: Duration) {
    let mut buf = [0u8; 8192];
    loop {
        match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                touch(last_activity);
                if !write_bounded(&mut to, &buf[..n], last_activity, ceiling) {
                    break;
                }
            }
            Err(e) if is_timeout(&e) => {
                if idle_for(last_activity) >= ceiling {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    to.shutdown(std::net::Shutdown::Write).ok();
}

/// Write every byte of `buf`, retrying on write timeouts until the tunnel has
/// been idle for `ceiling`. Returns false when the write cannot complete.
///
/// This exists instead of `write_all` because the tunnel sockets carry a write
/// timeout. `write_all` returns a timeout error without reporting how many
/// bytes it managed to write, so the caller cannot resume — the remainder is
/// dropped and the TLS record is truncated. Tracking the offset here makes a
/// timeout a retry rather than data loss. A partial `write` is reported as
/// `Ok(n)`, so no byte is lost on the boundary either.
///
/// The ceiling is measured against the tunnel-wide clock, not this
/// direction's, so a pump stalled in a write is not reaped while the opposite
/// direction keeps the tunnel busy — a peer that stops reading but keeps
/// sending holds its slot. That is the deliberate cost of the shared clock:
/// a per-direction clock reaps this case but half-closes any one-directional
/// stream mid-flight, which is the worse failure and the one this module was
/// changed to remove.
// ponytail: narrow enough to live with; needs a real watchdog to close, not a
// second clock.
fn write_bounded(
    to: &mut TcpStream,
    buf: &[u8],
    last_activity: &Mutex<Instant>,
    ceiling: Duration,
) -> bool {
    let mut off = 0;
    while off < buf.len() {
        match to.write(&buf[off..]) {
            Ok(0) => return false,
            Ok(n) => {
                off += n;
                touch(last_activity);
            }
            Err(e) if is_timeout(&e) => {
                if idle_for(last_activity) >= ceiling {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
    true
}

fn touch(last_activity: &Mutex<Instant>) {
    if let Ok(mut t) = last_activity.lock() {
        *t = Instant::now();
    }
}

fn idle_for(last_activity: &Mutex<Instant>) -> Duration {
    last_activity.lock().map_or(Duration::ZERO, |t| t.elapsed())
}

/// Errors that mean "nothing to read right now", not "this tunnel is dead".
///
/// `WouldBlock` / `TimedOut` are the read-timeout expiring. `Interrupted`
/// (EINTR) is a signal arriving mid-read — std does not retry it for
/// `TcpStream::read`, and treating it as fatal would kill a live tunnel.
fn is_timeout(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::Interrupted
    )
}

/// Check if a hostname matches any entry in a pre-parsed blocklist.
pub(crate) fn is_blocked_in_list(hostname: &str, blocked_domains: &[String]) -> bool {
    let host = normalize_hostname(hostname);
    for pattern in blocked_domains {
        if host == *pattern || host.ends_with(&format!(".{pattern}")) {
            return true;
        }
    }
    false
}

pub fn is_blocked_in_content(hostname: &str, contents: &str) -> bool {
    let host = normalize_hostname(hostname);
    for line in contents.lines() {
        let pattern = line.trim().to_lowercase();
        if pattern.is_empty() || pattern.starts_with('#') {
            continue;
        }
        let pattern = pattern.trim_end_matches('.');
        if host == pattern || host.ends_with(&format!(".{pattern}")) {
            return true;
        }
    }
    false
}

/// Normalize a hostname (or a domain *pattern*) for consistent matching:
/// trim, lowercase, strip trailing dot — the same rule `parse_lines_file`
/// applies to file-sourced lists. Patterns must be normalized at ingest,
/// because [`is_domain_match`] normalizes only the hostname side.
pub fn normalize_hostname(host: &str) -> String {
    host.trim().to_lowercase().trim_end_matches('.').to_string()
}

/// Check if a hostname matches any entry in a domain list.
/// Matching is exact or subdomain: `example.com` matches `example.com`
/// and `sub.example.com`. Case-insensitive, trailing dots stripped.
pub fn is_domain_match(hostname: &str, domains: &[String]) -> bool {
    let host = normalize_hostname(hostname);
    for pattern in domains {
        if host == *pattern || host.ends_with(&format!(".{pattern}")) {
            return true;
        }
    }
    false
}

/// Whether `host` must BYPASS the upstream (corporate) proxy and be connected
/// to DIRECTLY by cplt, i.e. it matches the `upstream_no_proxy` list.
///
/// SECURITY: matching here does NOT bypass any filtering. Every hostname policy
/// gate (allowlist, blocklist, port policy, private-hostname) has already run in
/// `handle_connect` before this is consulted, and the direct-connect path this
/// host falls through to re-applies the resolved-IP SSRF guard
/// (`resolved_ip_is_blocked`). A no-proxy host is therefore fully policy-checked;
/// it is merely connected directly by cplt (which runs outside the sandbox)
/// rather than forwarded to the corporate proxy — so it also works under
/// `proxy.forced`. Matching reuses `is_domain_match` for consistency with cplt's
/// other domain lists (exact host + subdomain suffix).
fn host_matches_no_proxy(host: &str, no_proxy: &[String]) -> bool {
    is_domain_match(host, no_proxy)
}

/// Normalize a single NO_PROXY-style entry so `is_domain_match` handles it
/// consistently with cplt's other domain lists: trim, lowercase, and strip
/// leading AND trailing dots (`.example.com.` → `example.com`).
///
/// The trailing dot matters: the CONNECT host is normalized via
/// `normalize_hostname`, which strips a trailing dot, so an FQDN entry like
/// `example.com.` would otherwise never match `example.com`. Stripping it here
/// mirrors `parse_domain_file` / `is_blocked_in_content` (`trim_end_matches('.')`).
///
/// Returns `None` for entries that must be ignored:
/// - empty (blank field from a trailing comma or stray whitespace), and
/// - a bare `*` — in NO_PROXY this means "bypass the proxy for everything". cplt
///   deliberately does NOT honor a blanket wildcard here: silently sending ALL
///   traffic direct would disable the corporate proxy wholesale (and any egress
///   policy tied to it), so the wildcard is dropped. List real hosts instead.
pub fn normalize_no_proxy_entry(raw: &str) -> Option<String> {
    let s = raw
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .trim()
        .to_ascii_lowercase();
    if s.is_empty() || s == "*" {
        None
    } else {
        Some(s)
    }
}

/// Parse a `NO_PROXY`/`no_proxy` environment value into normalized no-proxy
/// entries. The value is comma- and/or whitespace-separated (both conventions
/// appear in the wild). Entries are normalized via [`normalize_no_proxy_entry`];
/// empty entries and a bare `*` are dropped.
pub fn parse_no_proxy_list(raw: &str) -> Vec<String> {
    raw.split([',', ' ', '\t', '\n', '\r'])
        .filter_map(normalize_no_proxy_entry)
        .collect()
}

/// Parse a domain list file into normalized entries.
/// Returns an error if the file cannot be read (fail-closed for allowlists).
pub fn parse_domain_file(path: &std::path::Path) -> Result<Vec<String>, String> {
    let contents = std::fs::read_to_string(path)
        .map_err(|e| format!("Cannot read domain file {}: {e}", path.display()))?;
    Ok(contents
        .lines()
        .map(|l| {
            let mut s = l.trim().to_lowercase();
            // Strip scheme if user pasted a URL
            if let Some(rest) = s.strip_prefix("https://") {
                s = rest.to_string();
            } else if let Some(rest) = s.strip_prefix("http://") {
                s = rest.to_string();
            }
            // Strip path/query if present
            if let Some(idx) = s.find('/') {
                s.truncate(idx);
            }
            // Strip port if present (search from end to avoid breaking IPv6 like [::1]:8080)
            if let Some(idx) = s.rfind(':')
                && s[idx + 1..].chars().all(|c| c.is_ascii_digit())
                && (s.chars().filter(|&c| c == ':').count() == 1 || s[..idx].ends_with(']'))
            {
                s.truncate(idx);
            }
            s.trim_end_matches('.').to_string()
        })
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect())
}

/// Check if a resolved IP address is private/reserved (post-DNS resolution).
/// This is the primary defense against DNS rebinding attacks.
pub fn is_private_ip(ip: &std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => is_private_v4(&v4),
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()                 // ::1
                || v6.is_unspecified()       // ::
                || is_ula(&v6)               // fc00::/7 (private v6)
                || is_link_local_v6(&v6)     // fe80::/10
                || (v6.segments()[0] & 0xffc0) == 0xfec0 // fec0::/10 site-local (deprecated)
                || v6.is_multicast()         // ff00::/8
                || embedded_v4(&v6).is_some_and(|v4| is_private_v4(&v4))
                || isatap_v4(&v6).is_some_and(|v4| is_private_v4(&v4))
                || local_nat64_hides_private_v4(&v6)
                || teredo_v4(&v6).is_some_and(|(srv, cli)| is_private_v4(&srv) || is_private_v4(&cli))
        }
    }
}

fn is_private_v4(v4: &std::net::Ipv4Addr) -> bool {
    v4.is_loopback()                // 127.0.0.0/8
        || v4.is_private()           // 10/8, 172.16/12, 192.168/16
        || v4.is_link_local()        // 169.254.0.0/16
        || v4.octets()[0] == 0       // 0.0.0.0/8 "this network"
        || v4.is_broadcast()         // 255.255.255.255
        || v4.is_multicast()         // 224.0.0.0/4
        || is_cgnat(v4)              // 100.64.0.0/10 (Tailscale, VPN)
        || is_benchmarking(v4)       // 198.18.0.0/15
        || is_reserved_v4(v4)        // 240.0.0.0/4
        || is_protocol_assign(v4) // 192.0.0.0/24
}

/// Teredo `2001:0::/32` (RFC 4380): server IPv4 in bits 32-63, client IPv4
/// in the last 32 bits, XORed with all ones.
fn teredo_v4(v6: &std::net::Ipv6Addr) -> Option<(std::net::Ipv4Addr, std::net::Ipv4Addr)> {
    let b = u128::from(*v6);
    ((b >> 96) == 0x2001_0000).then(|| {
        (
            std::net::Ipv4Addr::from((b >> 64) as u32),
            std::net::Ipv4Addr::from(!(b as u32)),
        )
    })
}

/// IPv4 address carried inside an IPv6 transition form, so the IPv4 check also
/// applies to it: NAT64 (RFC 6052/8215), 6to4 (RFC 3056), IPv4-compatible `::a.b.c.d` (RFC 4291)
/// and IPv4-translated `::ffff:0:a.b.c.d` (RFC 2765).
fn embedded_v4(v6: &std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    use std::net::Ipv4Addr;
    let s = v6.segments();
    let v4 = |hi: u16, lo: u16| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
    match s {
        [0x64, 0xff9b, 0, 0, 0, 0, hi, lo] => Some(v4(hi, lo)),
        [0x64, 0xff9b, 1, ..] => Some(v4(s[6], s[7])),
        [0x2002, hi, lo, ..] => Some(v4(hi, lo)),
        [0, 0, 0, 0, 0 | 0xffff, 0, hi, lo] => Some(v4(hi, lo)),
        _ => None,
    }
}

/// ISATAP (RFC 5214 §6.1): any prefix, then the interface identifier
/// `[02]00:5efe:a.b.c.d`. The u and g bits may be set or not. Not an arm of
/// [`embedded_v4`]: the prefix can itself carry an address, as in 6to4.
fn isatap_v4(v6: &std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let s = v6.segments();
    (s[4] & !0x0300 == 0 && s[5] == 0x5efe)
        .then(|| std::net::Ipv4Addr::from(u128::from(*v6) as u32))
}

/// Whether the local-use NAT64 prefix `64:ff9b:1::/48` (RFC 8215) carries a
/// private IPv4 address in the /48, /56 or /64 layout of RFC 6052 §2.2, which
/// skip byte 8. [`embedded_v4`] reads the /96 layout.
///
/// The address does not say which layout its network uses, so any private
/// reading counts, with two exceptions that keep /96 prefixes working:
/// - Bytes 8 to 11 all zero is a zero-filled /96, whatever its subnet bits. A
///   shorter layout has that only for `x.y.0.0`, and with the zero suffix RFC
///   6052 asks for, the /96 reading `0.0.0.0` still refuses it.
/// - A reading in `0/8` or `240/4`: no translator sends there, and it is what
///   checksum-neutral prefix bits look like (RFC 8215 §6).
fn local_nat64_hides_private_v4(v6: &std::net::Ipv6Addr) -> bool {
    let o = v6.octets();
    v6.segments()[..3] == [0x64, 0xff9b, 1]
        && o[8..12] != [0; 4]
        && [
            [o[6], o[7], o[9], o[10]],
            [o[7], o[9], o[10], o[11]],
            [o[9], o[10], o[11], o[12]],
        ]
        .into_iter()
        .any(|r| (1..240).contains(&r[0]) && is_private_v4(&r.into()))
}

/// Decide whether a target's *resolved* IP must be blocked as a private-network
/// SSRF risk, given whether the host is an approved private domain and whether
/// the user opted into localhost access for this connection.
///
/// Semantics:
/// - A non-loopback private/reserved IP (RFC1918, CGNAT, link-local, cloud IMDS,
///   ULA, ...) is ALWAYS blocked here unless the host is an approved private
///   domain (`allow_private_domains`). The localhost opt-in never opens these.
/// - A loopback IP is blocked UNLESS the user opted into localhost access for this
///   connection (`localhost_allowed`, i.e. `--allow-localhost-any` OR the target
///   port is in the allow-listed localhost ports). This is the *config-level*
///   opt-in — it does not depend on whether the hostname literally spells
///   "localhost".
///
/// Security: a hostname that resolves to loopback (`lvh.me`, `127.0.0.1.nip.io`,
/// or alternate encodings such as `2130706433`, `0x7f000001`, `127.1`) must NOT
/// be silently exempted just because the final IP is loopback. Reaching loopback
/// services is only permitted when localhost access was explicitly requested;
/// otherwise a crafted DNS name defeats the no-localhost default — and under
/// `--proxy-forced`, where this proxy is the sole egress gate, it would tunnel to
/// arbitrary loopback services. Conversely, keying the loopback waiver on the
/// config opt-in (rather than the literal hostname) honors an explicit opt-in
/// consistently for loopback-aliasing names, without ever loosening the block on
/// non-loopback private IPs. `is_private_hostname` only catches the literal
/// `localhost` pre-DNS, so this resolved-IP check is the real gate for the rest.
pub fn resolved_ip_is_blocked(
    ip: &std::net::IpAddr,
    host_is_private_domain: bool,
    localhost_allowed: bool,
) -> bool {
    if !is_private_ip(ip) {
        return false;
    }
    // Explicitly-approved corporate/internal domains may resolve to private IPs.
    if host_is_private_domain {
        return false;
    }
    // Loopback is reachable only when localhost access was explicitly allowed;
    // every other private/reserved IP is always blocked here.
    !(ip.to_canonical().is_loopback() && localhost_allowed)
}

/// Why a CONNECT was refused after DNS answered.
///
/// Each variant carries the audit-log status and the exact 403/502 the client
/// sees, so the decision and its wire effect cannot drift apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The host does not resolve locally and there is no upstream to defer to.
    DnsFail,
    /// A target permitted ONLY by the `--allow-localhost` carve-out resolved to
    /// something other than loopback. The carve-out already bypassed the port
    /// policy and the private-hostname block, so without this it would tunnel to
    /// an arbitrary port on an arbitrary host. `ResolvedPrivate` only catches
    /// the *private* case; this also closes the *public* non-loopback one.
    ResolvedNonLoopback,
    /// The host resolved to a private/link-local IP that is neither loopback the
    /// user opted into nor covered by `allow_private_domains` — the DNS-rebinding
    /// and cloud-metadata (169.254.169.254) guard.
    ResolvedPrivate,
}

impl Refusal {
    /// Audit-log status string.
    #[must_use]
    pub(crate) fn status(self) -> &'static str {
        match self {
            Refusal::DnsFail => "DNS-FAIL",
            Refusal::ResolvedNonLoopback | Refusal::ResolvedPrivate => "BLOCKED-PRIVATE-RESOLVED",
        }
    }

    /// The exact bytes written back to the client.
    #[must_use]
    pub(crate) fn response(self) -> &'static [u8] {
        match self {
            Refusal::DnsFail => b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
            Refusal::ResolvedNonLoopback => {
                b"HTTP/1.1 403 Forbidden\r\n\r\nResolved to non-loopback IP\r\n"
            }
            Refusal::ResolvedPrivate => b"HTTP/1.1 403 Forbidden\r\n\r\nResolved to a private IP, blocked by cplt. For a trusted internal host, add it to proxy.allow_private_domains (or pass --allow-private-domain).\r\n",
        }
    }
}

/// A syntactically valid DNS name: dotted, labels 1-63 of `[a-z0-9-]` not
/// starting or ending with `-`, first char alphanumeric, total <= 253. Rules out
/// option-shaped input such as `--unset` before it reaches a pasted command.
fn is_plain_dns_name(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && !is_ip_alias(host)
        && host.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// The terminal line printed after a `BLOCKED-PRIVATE-RESOLVED` verdict. A hint
/// only, it grants nothing. `host` is agent-controlled, and the waiver also
/// lifts loopback and link-local (cloud metadata), so a paste-ready command is
/// shown only for a valid DNS name whose every resolved address is RFC 1918 /
/// unique-local; that address is named so the user sees what they are allowing.
pub(crate) fn private_resolved_hint(host: &str, resolved: &[std::net::SocketAddr]) -> String {
    use std::net::IpAddr;
    let generic = "[proxy] Resolved to a private IP. For a trusted internal host, add its DNS name to proxy.allow_private_domains (or pass --allow-private-domain). A config change applies within a few seconds when this session reads a config file, otherwise on the next launch.".to_string();
    let ordinary = |ip: IpAddr| match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    };
    if !is_plain_dns_name(host) || resolved.is_empty() || !resolved.iter().all(|a| ordinary(a.ip()))
    {
        return generic;
    }
    let ip = resolved[0].ip().to_canonical();
    format!(
        "[proxy] {host} resolved to private address {ip}. If it is a trusted internal host, allow it (and its subdomains, and any address it resolves to) with:\n  cplt config set proxy.allow_private_domains {host}\n(applies within a few seconds when this session reads a config file, otherwise on the next launch). Or for the next run only:\n  cplt --allow-private-domain {host}"
    )
}

/// True the first time `host` is hinted in this process, so a retry loop does
/// not flood the terminal.
fn first_hint_for(host: &str) -> bool {
    static SEEN: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    first_hint_in(SEEN.get_or_init(Default::default), host)
}

/// [`first_hint_for`] over an explicit cache, so tests do not share state.
fn first_hint_in(cache: &std::sync::Mutex<std::collections::HashSet<String>>, host: &str) -> bool {
    let mut seen = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if seen.contains(host) {
        return false;
    }
    // Bounded: past the cap, start over rather than going silent for new hosts.
    if seen.len() >= 1024 {
        seen.clear();
    }
    seen.insert(host.to_string())
}

/// What to do with a CONNECT target once DNS has answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectRoute {
    /// Forward the tunnel through the configured upstream proxy.
    Upstream,
    /// Connect directly to one of these resolved addresses, all of which passed
    /// the guard (never re-resolving).
    Direct(Vec<std::net::SocketAddr>),
    /// Refuse the tunnel.
    Refuse(Refusal),
}

/// Classify a CONNECT target against the post-DNS policy gates.
///
/// The pre-DNS half is [`classify_connect`]; this is its counterpart, and the
/// two together are the whole decision. Being a pure function of the DNS answer
/// means the resolved-IP SSRF block exists ONCE for both the upstream-forward
/// and direct-connect paths, which previously carried a copy each.
///
/// Precondition: every pre-DNS gate has already passed — this never *widens*
/// what [`classify_connect`] permitted, it only narrows it further.
///
/// - `via_upstream`: an upstream proxy is configured AND this target is
///   eligible to be forwarded to it (not a loopback carve-out, not `NO_PROXY`).
/// - `localhost_connect_allowed`: the target is spelled as loopback and the user
///   opted into localhost for this port.
/// - `localhost_opt_in`: the user opted into localhost for this port, however
///   the target is spelled — the sole gate for a target that *resolves* to
///   loopback.
/// - `host_is_private_domain`: the host matches `allow_private_domains`.
///
/// Unresolvable hosts: on the upstream path a name only the corporate proxy can
/// resolve (split-horizon DNS) yields no local IP to check, so it is forwarded
/// unchecked — that is the purpose of upstream mode, and the hostname
/// allow/block/port gates above still constrain it. On the direct path there is
/// no upstream to defer to, so it is a hard error.
#[must_use]
pub fn classify_resolved(
    resolved: &[std::net::SocketAddr],
    via_upstream: bool,
    localhost_connect_allowed: bool,
    localhost_opt_in: bool,
    host_is_private_domain: bool,
) -> ConnectRoute {
    if resolved.is_empty() {
        return if via_upstream {
            ConnectRoute::Upstream
        } else {
            ConnectRoute::Refuse(Refusal::DnsFail)
        };
    }

    // EVERY address is checked; the ones that fail are dropped and only the
    // rest are ever connected to. The connect falls back through the list, so a
    // blocked address left in it would be reached as soon as the ones before it
    // fail — and whoever controls the DNS answer can make them fail. The answer
    // is refused only when nothing passes.
    let mut first_refusal = None;
    let mut allowed = Vec::with_capacity(resolved.len());
    for addr in resolved {
        // The resolved IP, not the hostname, decides. `*.localhost` is supposed
        // to resolve to 127.0.0.1, but a compromised resolver or /etc/hosts entry
        // could point `evil.localhost` at 169.254.169.254 or an internal host;
        // matching on the name alone would bypass this entirely. Conversely a
        // loopback-resolving target is exempt only when the user opted in
        // (`localhost_opt_in`), NOT because the name literally spells
        // "localhost" — so a loopback-aliasing name (`lvh.me`,
        // `127.0.0.1.nip.io`) works with an opt-in and is blocked without.
        let refusal = if localhost_connect_allowed && !addr.ip().to_canonical().is_loopback() {
            Some(Refusal::ResolvedNonLoopback)
        } else if resolved_ip_is_blocked(&addr.ip(), host_is_private_domain, localhost_opt_in) {
            Some(Refusal::ResolvedPrivate)
        } else {
            None
        };
        match refusal {
            Some(r) => {
                first_refusal.get_or_insert(r);
            }
            None => allowed.push(*addr),
        }
    }
    if allowed.is_empty() {
        return ConnectRoute::Refuse(first_refusal.unwrap_or(Refusal::ResolvedPrivate));
    }

    // A name that resolves only to loopback (`127.0.0.1.nip.io`, `lvh.me`) is a
    // local target like the literal carve-out: forwarding it would make the
    // upstream resolve the name on ITS host and reach a service there, not on
    // the user's machine. So it is connected directly, never forwarded — but
    // only when the user opted into localhost. A private-domain name whose
    // local answer is loopback, without that opt-in, keeps going upstream.
    // On the upstream path, any blocked address in a mixed answer must refuse the
    // whole CONNECT because the upstream proxy receives the hostname, not `allowed`.
    if via_upstream
        && !(localhost_opt_in && allowed.iter().all(|a| a.ip().to_canonical().is_loopback()))
    {
        if let Some(refusal) = first_refusal {
            ConnectRoute::Refuse(refusal)
        } else {
            ConnectRoute::Upstream
        }
    } else {
        ConnectRoute::Direct(allowed)
    }
}

/// A name whose last label starts with a digit (`10.1`, `0x0a.1.2.3`, `012.1`,
/// `167772161`). The resolver's inet_aton fallback reads it as an IPv4 address,
/// so it is an IP literal in disguise, never a DNS name. Trailing dot ignored.
/// Any `:` marks an IPv6 literal (`fd00::1`, `[::1]`, `fe80::1%lo0`): no DNS
/// name contains one, and the proxy blocks IP targets before DNS (#1113).
pub fn is_ip_alias(host: &str) -> bool {
    host.contains(':')
        || host
            .trim_end_matches('.')
            .rsplit('.')
            .next()
            .is_some_and(|l| l.starts_with(|c: char| c.is_ascii_digit()))
}

/// The one line every `allow_private_domains` entry point prints when it drops
/// an IP alias, so config, `.cplt.toml` and live reload say the same thing.
pub fn ip_alias_ignored_msg(entry: &str) -> String {
    format!(
        "proxy.allow_private_domains entry {entry:?} is an IP address, not a DNS name, and is ignored. Give the host a DNS name and allow that."
    )
}

/// Check hostname patterns that are known to be private (pre-DNS fast path).
pub fn is_private_hostname(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    // Check if it's an IP literal first
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return is_private_ip(&ip);
    }
    // An inet_aton alias may resolve to any private address and cannot be
    // allowed by name, so treat it as a private IP literal before DNS (#1102).
    if is_ip_alias(h) {
        return true;
    }
    h == "localhost" || h.ends_with(".localhost") || h.ends_with(".local")
}

// CGNAT range (RFC 6598) — used by Tailscale, WireGuard, carrier NAT
fn is_cgnat(ip: &std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0xC0) == 64 // 100.64.0.0/10
}

// Benchmarking range (RFC 2544)
fn is_benchmarking(ip: &std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 198 && (o[1] & 0xFE) == 18 // 198.18.0.0/15
}

// Reserved/future use (RFC 1112)
fn is_reserved_v4(ip: &std::net::Ipv4Addr) -> bool {
    ip.octets()[0] >= 240 // 240.0.0.0/4
}

// IETF protocol assignments (RFC 6890)
fn is_protocol_assign(ip: &std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 192 && o[1] == 0 && o[2] == 0 // 192.0.0.0/24
}

// IPv6 Unique Local Address (RFC 4193)
fn is_ula(ip: &std::net::Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xFE00) == 0xFC00 // fc00::/7
}

// IPv6 link-local (RFC 4291)
fn is_link_local_v6(ip: &std::net::Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xFFC0) == 0xFE80 // fe80::/10
}

fn log_connection(
    state: &ProxyState,
    classification: Option<&mut ClassificationGuard>,
    method: &str,
    target: &str,
    status: &str,
) {
    let log_file = state.log_file.as_deref();
    let level = state.log_level;

    // CONNECT userinfo is malformed for this proxy and can contain a password.
    // Redact it before any terminal, file, or collector sink sees the target.
    let redacted_target = method.eq_ignore_ascii_case("CONNECT").then(|| {
        target.rsplit_once('@').map_or_else(
            || target.to_string(),
            |(_, authority)| format!("***@{authority}"),
        )
    });
    let target = redacted_target.as_deref().unwrap_or(target);

    // SECURITY: `method` and `target` are agent-controlled. Both are sliced
    // straight out of the CONNECT request line in `handle_connection`, and this
    // function is the ONE sink they reach: the stderr verdict line below, the
    // `--proxy-log` audit file, and the retained host evidence used by
    // `--observe-domains-out`. Escaping here therefore covers all three.
    //
    // `lines()` + `split_whitespace()` upstream already make CR/LF (and every
    // other whitespace class, incl. VT/FF/NEL/U+2028) unforgeable, so the
    // space-delimited audit format cannot be forged. ESC (0x1b) is NOT
    // whitespace and survived untouched: a target of "\x1b[2K\r" let the agent
    // ERASE or overwrite the very BLOCKED lines the user is watching, and
    // landed raw in the audit file for `cat` to re-emit.
    //
    // Escape rather than strip: the audit log must show that something odd was
    // attempted, not silently swallow it. `escape_debug` leaves printable
    // Unicode alone (IDN hostnames, punycode and UTF-8 alike) while covering
    // C0/C1, DEL, bidi overrides and zero-width formatters — a wider net than
    // "strip C0 controls" for one stdlib call, and lossless.
    let (method, target, status) = (
        method.escape_debug().to_string(),
        target.escape_debug().to_string(),
        status.escape_debug().to_string(),
    );
    let (method, target, status) = (method.as_str(), target.as_str(), status.as_str());

    // Record the observation for every CONNECT verdict, regardless of the stderr
    // log level or whether a --proxy-log file is set. This is the single choke
    // point every verdict flows through, so the collector counts each committed
    // proxy CONNECT verdict. Host retention is bounded, and records have proxy
    // client attribution only. REJECT / INTERNAL / non-CONNECT lines are skipped.
    if method.eq_ignore_ascii_case("CONNECT") {
        let host = target.rsplit_once(':').map_or(target, |(h, _)| h);
        crate::session_summary::record_net(status, host);
        let verdict = if status.starts_with("BLOCKED") {
            DomainVerdict::Blocked
        } else {
            DomainVerdict::Allowed
        };
        if let Some(classification) = classification {
            classification.complete(Some((host, verdict)));
        } else {
            debug_assert!(false, "CONNECT logging requires classification accounting");
        }
    }

    if level.should_log(status) {
        let color = match status {
            "BLOCKED" | "BLOCKED-PRIVATE" | "BLOCKED-PORT" | "BLOCKED-ALLOWLIST" | "LIMIT" => {
                ui::color(ui::RED)
            }
            s if s.starts_with("CONNECTED") => ui::color(ui::GREEN),
            _ => ui::color(ui::YELLOW),
        };
        let timestamp = chrono_now();
        eprintln!(
            "{color}[proxy]{} {timestamp} {method} {target} → {status}",
            ui::color(ui::RESET)
        );
    }

    // Append to audit log file (reopen per-write for rotation compatibility)
    if let Some(path) = log_file
        && let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
    {
        let iso = iso_now();
        let _ = writeln!(f, "{iso} {method} {target} {status}");
    }
}

pub(crate) fn chrono_now() -> String {
    use std::time::SystemTime;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs();
    let hours = (secs % 86400) / 3600;
    let mins = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{hours:02}:{mins:02}:{s:02}")
}

pub(crate) fn iso_now() -> String {
    use std::time::SystemTime;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs();
    let days = secs / 86400;
    let rem = secs % 86400;
    // Approximate date calculation (sufficient for log timestamps)
    let (y, m, d) = days_to_ymd(days);
    let h = rem / 3600;
    let mi = (rem % 3600) / 60;
    let s = rem % 60;
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

fn days_to_ymd(days: u64) -> (u64, u64, u64) {
    // Civil calendar from day count (algorithm from Howard Hinnant)
    let z = days as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y } as u64;
    (y, m, d)
}

use std::net::ToSocketAddrs;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // ── classify_connect: the shared static gate order ──

    fn np(allowed: &[&str], blocked: &[&str], ports: &[u16]) -> NetPolicy {
        NetPolicy {
            allowed_ports: ports.to_vec(),
            allowed_domains: allowed.iter().map(|s| (*s).to_string()).collect(),
            blocked_domains: blocked.iter().map(|s| (*s).to_string()).collect(),
            allow_localhost_ports: Vec::new(),
            allow_localhost_any: false,
            ..Default::default()
        }
    }

    #[test]
    fn classify_gate_order_matches_live_proxy() {
        // Port is checked first.
        assert_eq!(
            classify_connect(&np(&[], &[], &[443]), "github.com", 22),
            NetVerdict::BlockedPort
        );
        // Then the fail-closed allowlist.
        assert_eq!(
            classify_connect(&np(&["github.com"], &[], &[443]), "evil.example", 443),
            NetVerdict::BlockedAllowlist
        );
        // Empty allowlist = allow-all.
        assert_eq!(
            classify_connect(&np(&[], &[], &[443]), "anything.example", 443),
            NetVerdict::Allowed
        );
        // Blocklist applies even when the allowlist would pass.
        assert_eq!(
            classify_connect(
                &np(&["evil.example"], &["evil.example"], &[443]),
                "evil.example",
                443
            ),
            NetVerdict::Blocked
        );
        // Private/link-local SSRF guard (cloud metadata).
        assert_eq!(
            classify_connect(&np(&[], &[], &[443]), "169.254.169.254", 443),
            NetVerdict::BlockedPrivate
        );
    }

    #[test]
    fn private_resolved_hint_names_host_ip_and_exact_fix() {
        let ip = ["10.1.2.3:443".parse().unwrap()];
        let hint = private_resolved_hint("svc.intern.example.com", &ip);
        assert!(
            hint.contains("cplt config set proxy.allow_private_domains svc.intern.example.com")
        );
        assert!(hint.contains("cplt --allow-private-domain svc.intern.example.com"));
        assert!(hint.contains("10.1.2.3"));
        assert!(hint.contains("next launch"));
        // Each command is alone on its own line, so it pastes cleanly.
        let lines: Vec<&str> = hint.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"cplt config set proxy.allow_private_domains svc.intern.example.com")
        );
        assert!(lines.contains(&"cplt --allow-private-domain svc.intern.example.com"));
        let odd = private_resolved_hint("evil.com;rm -rf ~", &ip);
        assert!(!odd.contains("rm -rf"));
        assert!(!odd.contains("cplt config set"));
    }

    #[test]
    fn private_resolved_hint_rejects_option_shaped_and_malformed_hosts() {
        let ip = ["10.1.2.3:443".parse().unwrap()];
        for bad in [
            "--unset",
            "-x.example",
            ".example",
            "--inherit-env.evil.com",
            "nodot",
            "a..b",
            "x-.example",
            &format!("{}.example", "a".repeat(64)),
        ] {
            assert!(
                !private_resolved_hint(bad, &ip).contains("cplt config set"),
                "{bad}"
            );
        }
    }

    #[test]
    fn private_resolved_hint_gives_no_command_for_loopback_or_link_local() {
        for a in [
            "127.0.0.1:443",
            "169.254.169.254:443",
            "[::1]:443",
            "[fe80::1]:443",
        ] {
            let r = [a.parse().unwrap()];
            let h = private_resolved_hint("svc.intern.example.com", &r);
            assert!(!h.contains("cplt config set"), "{a}");
        }
        // One bad address among good ones is enough to withhold the command.
        let mixed = [
            "10.0.0.1:443".parse().unwrap(),
            "169.254.169.254:443".parse().unwrap(),
        ];
        assert!(!private_resolved_hint("svc.example.com", &mixed).contains("cplt config set"));
    }

    #[test]
    fn private_hint_prints_once_per_host() {
        let c = std::sync::Mutex::default();
        assert!(first_hint_in(&c, "dedupe-test.example.com"));
        assert!(!first_hint_in(&c, "dedupe-test.example.com"));
    }

    #[test]
    fn private_hint_cap_evicts_instead_of_going_silent() {
        let c = std::sync::Mutex::default();
        for i in 0..1100 {
            first_hint_in(&c, &format!("flood-{i}.example.com"));
        }
        assert!(first_hint_in(&c, "after-the-cap.example.com"));
    }

    #[test]
    fn inet_aton_style_names_get_generic_advice() {
        let ip = ["10.1.2.3:443".parse().unwrap()];
        for bad in ["10.1", "0x0a.1.2.3", "svc.0x7f", "a.1"] {
            assert!(
                !private_resolved_hint(bad, &ip).contains("cplt config set"),
                "{bad}"
            );
        }
    }

    /// An IP-literal target cannot be rescued by `allow_private_domains`, and the
    /// documentation says so (`docs/known-impacts.md`, "Internal Maven/Gradle
    /// repositories on private IPs"). This pins the reason: the private check for
    /// a literal is the PRE-DNS gate in `classify_connect`, which never consults
    /// the private-domain list — that list is only read by the post-DNS guard in
    /// `classify_resolved`. A repository URL written as `https://10.20.30.40/...`
    /// therefore has no remedy short of giving the host a DNS name.
    #[test]
    fn ip_literal_stays_private_blocked_even_when_listed_as_a_private_domain() {
        let mut policy = np(&[], &[], &[443]);
        policy.private_domains = vec!["10.20.30.40".to_string()];
        assert_eq!(
            classify_connect(&policy, "10.20.30.40", 443),
            NetVerdict::BlockedPrivate,
            "listing the literal must not open it — the pre-DNS gate fires first"
        );
        // A NAMED host is not decided here at all: the pre-DNS gate passes it and
        // the post-DNS guard, which does honour the list, gets the final say.
        assert_eq!(
            classify_connect(&policy, "nexus.intern.example.com", 443),
            NetVerdict::Allowed
        );
    }

    #[test]
    fn classify_localhost_opt_in_bypasses_gates() {
        let mut policy = np(&["github.com"], &[], &[443]);
        // Without opt-in, localhost:3000 fails the port gate.
        assert_eq!(
            classify_connect(&policy, "localhost", 3000),
            NetVerdict::BlockedPort
        );
        // Opting the port in exempts it from port, allowlist, and SSRF gates.
        policy.allow_localhost_ports = vec![3000];
        assert_eq!(
            classify_connect(&policy, "localhost", 3000),
            NetVerdict::Allowed
        );
    }

    #[test]
    fn check_allowlist_parser_matches_live_enforcement() {
        // FIX 1: `cplt check` must build its allowlist through the SAME parser the
        // live cache uses (`parse_lines_file`), not `parse_domain_file`. A
        // non-canonical entry like `github.com:443` is a divergence point:
        //   - `parse_lines_file` (live + check now)  → stores "github.com:443"
        //   - `parse_domain_file` (check, the bug)   → strips port to "github.com"
        // With the port-stripping parser, check reported ALLOWED for `github.com`
        // while the live proxy (matching the verbatim "github.com:443") returns
        // BLOCKED-ALLOWLIST — a dangerous false ALLOWED. Prove the two parsers
        // diverge and that the shared `parse_lines_file` path now agrees with live.
        let dir = test_dir("allowlist-parity");
        let path = dir.join("allowed_domains.txt");
        std::fs::write(&path, "github.com:443\n").unwrap();

        // The parser the live allowlist cache feeds (and now `build_net_policy`).
        let live_list = parse_lines_file(&path).unwrap();
        assert_eq!(live_list, vec!["github.com:443"]);
        // The over-normalizing parser the check path used to use.
        let stripped_list = parse_domain_file(&path).unwrap();
        assert_eq!(stripped_list, vec!["github.com"]);

        // Same host, same gate logic — the verdict now agrees with live: BLOCKED.
        let live_policy = np(&["github.com:443"], &[], &[443]);
        assert_eq!(
            classify_connect(&live_policy, "github.com", 443),
            NetVerdict::BlockedAllowlist,
            "the live/check-parity allowlist blocks a host it does not verbatim match"
        );
        // The old stripped list would have wrongly reported ALLOWED — the bug.
        let stripped_policy = np(&["github.com"], &[], &[443]);
        assert_eq!(
            classify_connect(&stripped_policy, "github.com", 443),
            NetVerdict::Allowed,
            "the over-normalized allowlist produced the false ALLOWED this fix removes"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn net_verdict_status_strings() {
        assert_eq!(NetVerdict::Allowed.status(), "ALLOWED");
        assert_eq!(NetVerdict::BlockedPort.status(), "BLOCKED-PORT");
        assert_eq!(NetVerdict::BlockedAllowlist.status(), "BLOCKED-ALLOWLIST");
        assert_eq!(NetVerdict::Blocked.status(), "BLOCKED");
        assert_eq!(NetVerdict::BlockedPrivate.status(), "BLOCKED-PRIVATE");
    }

    /// Create a unique temp directory for test isolation.
    fn test_dir(name: &str) -> PathBuf {
        let dir = tempfile::env::temp_dir()
            .join(format!("cplt-test-proxy-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn resolved_loopback_blocked_unless_localhost_allowed() {
        // A target that resolves to loopback (e.g. lvh.me, 127.0.0.1.nip.io,
        // 2130706433, 0x7f000001, 127.1) must be BLOCKED when localhost access
        // was not explicitly allowed, and ALLOWED when it was. No real DNS is
        // needed — the decision is a pure function of the resolved IP.
        let loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();

        // Not allowed, not a private domain → blocked.
        assert!(
            resolved_ip_is_blocked(&loopback, false, false),
            "loopback-resolving target must be blocked when localhost not allowed"
        );

        // Localhost explicitly allowed → permitted.
        assert!(
            !resolved_ip_is_blocked(&loopback, false, true),
            "loopback must be reachable when localhost access is allowed"
        );

        // Approved private domain → permitted even without localhost flag.
        assert!(
            !resolved_ip_is_blocked(&loopback, true, false),
            "approved private domain resolving to loopback is permitted"
        );

        // IPv6 loopback behaves the same.
        let loopback_v6: std::net::IpAddr = "::1".parse().unwrap();
        assert!(resolved_ip_is_blocked(&loopback_v6, false, false));
        assert!(!resolved_ip_is_blocked(&loopback_v6, false, true));
    }

    #[test]
    fn resolved_non_loopback_private_always_blocked() {
        // Non-loopback private/reserved IPs are blocked regardless of the
        // localhost flag — the carve-out is loopback-only.
        let imds: std::net::IpAddr = "169.254.169.254".parse().unwrap(); // cloud IMDS
        let rfc1918: std::net::IpAddr = "10.0.0.5".parse().unwrap();
        for allowed in [false, true] {
            assert!(
                resolved_ip_is_blocked(&imds, false, allowed),
                "link-local IMDS must be blocked even with localhost allowed"
            );
            assert!(
                resolved_ip_is_blocked(&rfc1918, false, allowed),
                "RFC1918 private IP must be blocked even with localhost allowed"
            );
        }
        // But an approved private domain may reach a private (non-loopback) IP.
        assert!(!resolved_ip_is_blocked(&rfc1918, true, false));

        // Public IPs are never blocked by this gate.
        let public: std::net::IpAddr = "93.184.216.34".parse().unwrap();
        assert!(!resolved_ip_is_blocked(&public, false, false));
    }

    // ── Post-DNS classification (`classify_resolved`) ───────────────────

    fn addr(ip: &str) -> std::net::SocketAddr {
        std::net::SocketAddr::new(ip.parse().unwrap(), 443)
    }

    #[test]
    fn resolved_public_ip_connects_directly() {
        let a = addr("93.184.216.34");
        assert_eq!(
            classify_resolved(&[a], false, false, false, false),
            ConnectRoute::Direct(vec![a])
        );
    }

    #[test]
    fn resolved_private_ip_is_blocked_on_both_paths() {
        // The rebinding / cloud-metadata guard is the SAME decision whether the
        // tunnel would be forwarded upstream or connected directly — the block
        // that used to be duplicated in both branches.
        for via_upstream in [false, true] {
            assert_eq!(
                classify_resolved(
                    &[addr("169.254.169.254")],
                    via_upstream,
                    false,
                    false,
                    false
                ),
                ConnectRoute::Refuse(Refusal::ResolvedPrivate),
                "via_upstream={via_upstream}: metadata IP must never be reached"
            );
            assert_eq!(
                classify_resolved(&[addr("10.0.0.5")], via_upstream, false, false, false),
                ConnectRoute::Refuse(Refusal::ResolvedPrivate),
                "via_upstream={via_upstream}: private IP must never be reached"
            );
        }
    }

    #[test]
    fn allow_private_domain_waives_the_resolved_ip_block_on_both_paths() {
        for via_upstream in [false, true] {
            let route = classify_resolved(&[addr("10.0.0.5")], via_upstream, false, false, true);
            let expected = if via_upstream {
                ConnectRoute::Upstream
            } else {
                ConnectRoute::Direct(vec![addr("10.0.0.5")])
            };
            assert_eq!(route, expected, "via_upstream={via_upstream}");
        }
    }

    #[test]
    fn localhost_carve_out_requires_a_loopback_answer() {
        // Permitted only because it is spelled as loopback, but DNS says
        // otherwise: refuse before the private-IP guard even runs, so a PUBLIC
        // non-loopback answer is caught too.
        assert_eq!(
            classify_resolved(&[addr("93.184.216.34")], false, true, true, false),
            ConnectRoute::Refuse(Refusal::ResolvedNonLoopback)
        );
        assert_eq!(
            classify_resolved(&[addr("169.254.169.254")], false, true, true, false),
            ConnectRoute::Refuse(Refusal::ResolvedNonLoopback)
        );
        let lo = addr("127.0.0.1");
        assert_eq!(
            classify_resolved(&[lo], false, true, true, false),
            ConnectRoute::Direct(vec![lo])
        );
    }

    #[test]
    fn loopback_needs_an_opt_in_however_the_name_is_spelled() {
        let lo = addr("127.0.0.1");
        // A loopback-aliasing name (`lvh.me`) with no opt-in stays blocked.
        assert_eq!(
            classify_resolved(&[lo], false, false, false, false),
            ConnectRoute::Refuse(Refusal::ResolvedPrivate)
        );
        // With the opt-in it is reachable even though the name is not "localhost".
        assert_eq!(
            classify_resolved(&[lo], false, false, true, false),
            ConnectRoute::Direct(vec![lo])
        );
    }

    #[test]
    fn loopback_alias_connects_directly_even_with_an_upstream() {
        // A name that resolves only to loopback is local, so it is never
        // forwarded: the upstream would resolve it on its own host.
        let lo = addr("127.0.0.1");
        let lo6: std::net::SocketAddr = "[::1]:443".parse().unwrap();
        assert_eq!(
            classify_resolved(&[lo, lo6], true, false, true, false),
            ConnectRoute::Direct(vec![lo, lo6])
        );
        // A mixed answer still has a non-loopback address, so it is forwarded.
        let public = addr("93.184.216.34");
        assert_eq!(
            classify_resolved(&[lo, public], true, false, true, false),
            ConnectRoute::Upstream
        );
        // Without the opt-in the loopback address is blocked, so upstream mode
        // refuses the mixed answer rather than forwarding the hostname.
        assert_eq!(
            classify_resolved(&[lo, public], true, false, false, false),
            ConnectRoute::Refuse(Refusal::ResolvedPrivate)
        );
        // A private-domain name whose local answer is loopback is not a local
        // target without the localhost opt-in, so it is still forwarded.
        assert_eq!(
            classify_resolved(&[lo], true, false, false, true),
            ConnectRoute::Upstream
        );
    }

    #[test]
    fn unresolvable_host_fails_direct_but_forwards_upstream() {
        // Split-horizon DNS: only the corporate proxy can resolve the name, so
        // there is no local IP to check and forwarding it is the point of
        // upstream mode. With no upstream there is nothing to defer to.
        assert_eq!(
            classify_resolved(&[], true, false, false, false),
            ConnectRoute::Upstream
        );
        assert_eq!(
            classify_resolved(&[], false, false, false, false),
            ConnectRoute::Refuse(Refusal::DnsFail)
        );
    }

    #[test]
    fn blocked_addresses_are_dropped_from_a_mixed_answer() {
        // Direct mode connects only to addresses that pass the guard, whereas
        // upstream mode forwards the hostname and must refuse any mixed answer
        // containing a blocked address.
        let public = addr("93.184.216.34");
        let ula: std::net::SocketAddr = "[fd00::1]:443".parse().unwrap();
        for via_upstream in [false, true] {
            for (answer, kept) in [
                (vec![public, addr("169.254.169.254")], vec![public]),
                (vec![addr("10.0.0.5"), public], vec![public]),
                (vec![public, public, ula], vec![public, public]),
            ] {
                let expected = if via_upstream {
                    ConnectRoute::Refuse(Refusal::ResolvedPrivate)
                } else {
                    ConnectRoute::Direct(kept)
                };
                assert_eq!(
                    classify_resolved(&answer, via_upstream, false, false, false),
                    expected,
                    "via_upstream={via_upstream} answer={answer:?}"
                );
            }
            // Nothing passes: refused.
            for answer in [vec![addr("10.0.0.5")], vec![ula, addr("169.254.169.254")]] {
                assert_eq!(
                    classify_resolved(&answer, via_upstream, false, false, false),
                    ConnectRoute::Refuse(Refusal::ResolvedPrivate),
                    "via_upstream={via_upstream} answer={answer:?}"
                );
            }
        }
        // The localhost carve-out keeps only the loopback addresses.
        let lo = addr("127.0.0.1");
        assert_eq!(
            classify_resolved(&[lo, public], false, true, true, false),
            ConnectRoute::Direct(vec![lo])
        );
        // An all-public answer keeps every address, in order, or forwards upstream.
        let other = addr("93.184.216.35");
        assert_eq!(
            classify_resolved(&[public, other], false, false, false, false),
            ConnectRoute::Direct(vec![public, other])
        );
        assert_eq!(
            classify_resolved(&[public, other], true, false, false, false),
            ConnectRoute::Upstream
        );
    }

    #[test]
    fn special_purpose_ranges_are_private() {
        for ip in [
            "0.1.2.3",                   // 0.0.0.0/8
            "224.0.0.1",                 // multicast
            "239.255.255.250",           // multicast
            "fec0::1",                   // site-local
            "ff02::1",                   // v6 multicast
            "64:ff9b::a9fe:a9fe",        // NAT64 -> 169.254.169.254
            "64:ff9b::7f00:1",           // NAT64 -> 127.0.0.1
            "64:ff9b:1::a00:1",          // local-use NAT64 -> 10.0.0.1
            "2002:7f00:1::",             // 6to4 -> 127.0.0.1
            "2002:a9fe:a9fe::1",         // 6to4 -> 169.254.169.254
            "2001:0:a00:1::",            // Teredo server 10.0.0.1
            "2001:0:808:808::80ff:fffe", // Teredo client 127.0.0.1 (XOR)
            "::a9fe:a9fe",               // IPv4-compatible -> 169.254.169.254
            "::ffff:0:10.0.0.1",         // IPv4-translated
            "::ffff:0:169.254.169.254",
            "::ffff:0:127.0.0.1",
            "2001:db8::5efe:10.0.0.1", // ISATAP
            "2001:db8:1:2:200:5efe:169.254.169.254",
            "2001:db8:1:2:300:5efe:127.0.0.1",
            "2002:808:808::5efe:10.0.0.1", // ISATAP under a public 6to4 prefix
            // Local-use NAT64 in the /48, /56 and /64 layouts. The last 32
            // bits are public, so only the layout read here can refuse them.
            "64:ff9b:1:a00:0:100:808:808",    // /48 -> 10.0.0.1
            "64:ff9b:1:a9fe:a9:fe00:808:808", // /48 -> 169.254.169.254
            "64:ff9b:1:7f:0:1:808:808",       // /56 -> 127.0.0.1
            "64:ff9b:1:a9:fe:a9fe:808:808",   // /56 -> 169.254.169.254
            "64:ff9b:1:0:a:0:108:808",        // /64 -> 10.0.0.1
            "64:ff9b:1:0:c0:a801:508:808",    // /64 -> 192.168.1.5
            "64:ff9b:1:a::10.0.0.1",          // zero-filled /96
            "64:ff9b:1:a00::10.0.0.1",
            "64:ff9b:1:a01::", // /48 -> 10.1.0.0, zero suffix
        ] {
            assert!(is_private_ip(&ip.parse().unwrap()), "{ip} must be private");
        }
    }

    #[test]
    fn public_addresses_in_transition_forms_stay_public() {
        for ip in [
            "8.8.8.8",
            "64:ff9b::808:808",
            "2002:808:808::1",
            "2001:0:808:808::f7f7:f7f7",
            "2606:4700::1111",
            "::ffff:0:8.8.8.8",
            "2001:db8::5efe:8.8.8.8",
            "2001:db8:1:2:200:5efe:8.8.8.8",
            // Local-use NAT64 /96 prefixes: the plain one and the
            // checksum-neutral ones listed in RFC 8215 section 6.
            "64:ff9b:1::8.8.8.8",
            "64:ff9b:1:a::8.8.8.8", // subnet bits that look like 10.x
            "64:ff9b:1:a00::8.8.8.8",
            "64:ff9b:1:fffe::8.8.8.8",
            "64:ff9b:1:fffd:1::8.8.8.8",
            "64:ff9b:1:fffc:2::8.8.8.8",
            "64:ff9b:1:abcd:0:5431:8.8.8.8",
            "64:ff9b:1:808:8:800:808:808", // public in every layout
            // Ordinary addresses with the same bits in other places.
            "2001:4860:4860::8888",
            "2001:db8:0:5efe::a00:1",
            "2001:db8::1:5efe:a00:1",
            "2001:db8::400:5efe:a00:1",
            "2001:db8::5eff:a00:1",
            "2001:db8::ffff:0:a00:1",
            "64:ff9b:2:a00:0:100::",
            "64:ff9c:1:a00:0:100::",
        ] {
            assert!(
                !is_private_ip(&ip.parse().unwrap()),
                "{ip} must stay public"
            );
        }
    }

    #[test]
    fn v4_mapped_ipv6_canonicalized_across_all_guards() {
        assert!(is_loopback_host("[::ffff:127.0.0.1]"));
        assert!(is_private_ip(&"::ffff:198.18.0.1".parse().unwrap()));
        assert!(is_private_ip(&"::ffff:240.0.0.1".parse().unwrap()));
        assert!(is_private_ip(&"::ffff:100.64.0.1".parse().unwrap()));
        assert!(resolved_ip_is_blocked(
            &"::ffff:127.0.0.1".parse().unwrap(),
            false,
            false,
        ));
        assert!(!resolved_ip_is_blocked(
            &"::ffff:127.0.0.1".parse().unwrap(),
            false,
            true,
        ));
    }

    #[test]
    fn the_last_attempt_gets_the_rest_of_the_deadline() {
        let s = Duration::from_secs;
        // The last address gets whatever is left.
        assert_eq!(attempt_timeout(s(10), 1), s(10));
        assert_eq!(attempt_timeout(s(6), 1), s(6));
        // Earlier ones are capped...
        assert_eq!(attempt_timeout(s(10), 2), CONNECT_ATTEMPT_TIMEOUT);
        // ...and share the rest evenly, so every address gets a turn.
        assert_eq!(attempt_timeout(s(10), 10), s(1));
        assert_eq!(attempt_timeout(s(1), 2), Duration::from_millis(500));
        // All dead: the attempts together never overrun the deadline.
        let mut left = CONNECT_TIMEOUT;
        for remaining in (1..=7).rev() {
            left -= attempt_timeout(left, remaining);
        }
        assert_eq!(left, Duration::ZERO);
        assert!(CONNECT_ATTEMPT_TIMEOUT < CONNECT_TIMEOUT);
    }

    #[test]
    fn addresses_are_tried_alternating_families() {
        let v6 = |s: &str| -> std::net::SocketAddr { format!("[{s}]:443").parse().unwrap() };
        let (a6, b6) = (v6("2001:db8::1"), v6("2001:db8::2"));
        let (a4, b4) = (addr("192.0.2.1"), addr("192.0.2.2"));
        assert_eq!(interleave_families(&[a6, b6, a4, b4]), [a6, a4, b6, b4]);
        assert_eq!(interleave_families(&[a4, b4, b6, a6]), [a4, b6, b4, a6]);
        assert_eq!(interleave_families(&[a6, b6]), [a6, b6]);
        assert!(interleave_families(&[]).is_empty());
    }

    #[test]
    fn connect_falls_back_to_the_next_address() {
        // Port 0 cannot be listened on, so the connect fails at once on any
        // host. A bind-and-release port could be handed out again to a
        // parallel test before this one connects.
        let live = TcpListener::bind("127.0.0.1:0").unwrap();
        let live_addr = live.local_addr().unwrap();
        let closed: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();

        let (_stream, used, failed) = connect_any(&[closed, live_addr]).unwrap();
        assert_eq!(used, live_addr);
        assert!(failed.contains(&closed.to_string()), "{failed}");

        let (err, _) = connect_any(&[closed, closed]).unwrap_err();
        assert_eq!(err.matches(&closed.to_string()).count(), 2, "{err}");
    }

    #[test]
    fn refusal_statuses_and_wire_effects() {
        assert_eq!(Refusal::DnsFail.status(), "DNS-FAIL");
        assert_eq!(
            Refusal::ResolvedPrivate.status(),
            "BLOCKED-PRIVATE-RESOLVED"
        );
        assert_eq!(
            Refusal::ResolvedNonLoopback.status(),
            "BLOCKED-PRIVATE-RESOLVED"
        );
        assert!(Refusal::DnsFail.response().starts_with(b"HTTP/1.1 502"));
        assert!(
            Refusal::ResolvedPrivate
                .response()
                .starts_with(b"HTTP/1.1 403")
        );
    }

    /// Skip guard for tests that make real TCP connections.
    /// These tests require localhost TCP access, which is blocked inside the cplt sandbox.
    macro_rules! require_localhost_tcp {
        () => {
            if std::env::var("__CPLT_WRAPPED").is_ok() {
                eprintln!("SKIPPED: proxy CONNECT tests require localhost TCP (blocked inside cplt sandbox)");
                return;
            }
        };
    }

    /// A minimal `ProxyState` for tests that exercise something other than
    /// policy (the observation collector). Policy itself is tested as a value
    /// in [`crate::proxy::domains`], with no `ProxyState` and no socket.
    fn bare_state() -> ProxyState {
        let (domain_collector, _) = DomainCollector::new();
        ProxyState {
            policy: DomainPolicy::build(PolicySpec::default(), Instant::now()).unwrap(),
            log_file: None,
            log_level: ProxyLogLevel::None,
            timeout: Duration::from_mins(1),
            upstream: None,
            upstream_no_proxy: Vec::new(),
            domain_collector,
            shutdown: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            resolver: None,
        }
    }

    fn closed_test_handle(
        collector: Arc<DomainCollector>,
        classification_wake_rx: mpsc::Receiver<()>,
    ) -> ProxyHandle {
        let closed_at = Instant::now();
        collector.close_admission(closed_at, false);
        let (accept_done_tx, accept_done_rx) = mpsc::sync_channel(1);
        accept_done_tx
            .send(AcceptLoopOutcome::Closed(closed_at))
            .unwrap();
        ProxyHandle {
            shutdown_flag: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            port: 0,
            domain_collector: collector,
            collection_started_at: Instant::now(),
            accept_done_rx,
            classification_wake_rx,
        }
    }

    #[test]
    fn is_blocked_in_list_matches_exact_and_subdomain() {
        let blocked = vec!["evil.com".to_string(), "bad.org".to_string()];
        assert!(is_blocked_in_list("evil.com", &blocked));
        assert!(is_blocked_in_list("sub.evil.com", &blocked));
        assert!(!is_blocked_in_list("notevil.com", &blocked));
        assert!(!is_blocked_in_list("good.com", &blocked));
    }

    #[test]
    fn collector_records_verdicts_dedups_and_normalizes() {
        // The observation collector must record both allowed and blocked hosts
        // with the right verdict, collapse case/trailing-dot variants of the
        // same host into one entry, and count repeat CONNECTs.
        let state = bare_state();
        state.record_observation("api.github.com", DomainVerdict::Allowed);
        // Same host, different spelling: uppercase + trailing dot must normalize
        // to the same key rather than creating a second entry.
        state.record_observation("API.GitHub.com.", DomainVerdict::Allowed);
        state.record_observation("evil.example", DomainVerdict::Blocked);

        let map = state.domain_collector.lock_recovering();
        assert_eq!(
            map.domains.len(),
            2,
            "case/trailing-dot variants must collapse to one host"
        );
        let gh = map
            .domains
            .get("api.github.com")
            .expect("host recorded normalized");
        assert_eq!(gh.verdict, DomainVerdict::Allowed);
        assert_eq!(gh.count, 2, "repeat CONNECTs must increment the count");
        assert_eq!(
            map.domains
                .get("evil.example")
                .expect("blocked host recorded")
                .verdict,
            DomainVerdict::Blocked
        );
    }

    #[test]
    fn collector_blocked_verdict_is_sticky() {
        // A host seen blocked once must stay Blocked in the observed set even if
        // a later attempt is allowed, so the list always flags what policy
        // refused.
        let state = bare_state();
        state.record_observation("x.example", DomainVerdict::Allowed);
        state.record_observation("x.example", DomainVerdict::Blocked);
        state.record_observation("x.example", DomainVerdict::Allowed);

        let map = state.domain_collector.lock_recovering();
        let entry = map.domains.get("x.example").expect("host recorded");
        assert_eq!(
            entry.verdict,
            DomainVerdict::Blocked,
            "blocked verdict must be sticky"
        );
        assert_eq!(entry.count, 3);
    }

    #[test]
    fn collector_bounds_hosts_and_keys_without_losing_total_attempts() {
        let (collector, wake_rx) = DomainCollector::new();
        collector.record_without_admission(
            &"k".repeat(OBSERVED_HOST_KEY_BYTE_LIMIT),
            DomainVerdict::Allowed,
        );
        for index in 0..(OBSERVED_HOST_LIMIT - 1) {
            collector
                .record_without_admission(&format!("host-{index}.example"), DomainVerdict::Allowed);
        }
        collector.record_without_admission("host-0.example", DomainVerdict::Blocked);
        collector.record_without_admission("overflow.example", DomainVerdict::Allowed);
        collector.record_without_admission(
            &"x".repeat(OBSERVED_HOST_KEY_BYTE_LIMIT + 1),
            DomainVerdict::Allowed,
        );

        let snapshot =
            closed_test_handle(collector, wake_rx).finalize_snapshot(Duration::from_millis(100));
        assert_eq!(snapshot.availability, SnapshotAvailability::Available);
        assert_eq!(snapshot.domains.len(), OBSERVED_HOST_LIMIT);
        assert_eq!(snapshot.recorded_attempts, 1_027);
        assert_eq!(snapshot.unretained_observations, 2);
        assert_eq!(snapshot.domains[0].verdict, DomainVerdict::Blocked);
        assert!(
            snapshot
                .domains
                .iter()
                .any(|domain| domain.host.len() == OBSERVED_HOST_KEY_BYTE_LIMIT)
        );
        let retained: u64 = snapshot.domains.iter().map(|domain| domain.count).sum();
        assert_eq!(retained + 2, 1_027);
    }

    #[test]
    fn finalizer_waits_for_pending_classification() {
        let (collector, wake_rx) = DomainCollector::new();
        let mut classification = collector.admit().unwrap();
        let handle = closed_test_handle(collector, wake_rx);
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let worker_barrier = barrier.clone();
        let worker = std::thread::spawn(move || {
            worker_barrier.wait();
            classification.complete(Some(("pending.example", DomainVerdict::Allowed)));
        });

        barrier.wait();
        let snapshot = handle.finalize_snapshot(Duration::from_millis(500));
        worker.join().unwrap();
        assert_eq!(snapshot.completion, SnapshotCompletion::Settled);
        assert_eq!(snapshot.recorded_attempts, 1);
        assert_eq!(snapshot.domains[0].host, "pending.example");
    }

    /// Waits that only bound a HANG, never a behaviour under test: long enough
    /// that a loaded CI runner cannot lose them, short enough to fail a wedged
    /// test instead of stalling the suite (#528).
    const LOADED_RUNNER_WAIT: Duration = Duration::from_secs(30);

    /// Block until the accept loop has published its admission boundary.
    fn wait_for_admission_boundary(collector: &DomainCollector) {
        let deadline = Instant::now() + LOADED_RUNNER_WAIT;
        while collector.lock_recovering().admission_closed_at.is_none() {
            assert!(
                Instant::now() < deadline,
                "accept loop did not publish its admission boundary"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn live_finalizer_waits_for_gated_resolver_classification() {
        require_localhost_tcp!();
        use std::io::{BufRead as _, BufReader, Write as _};

        let (resolver_entered_tx, resolver_entered_rx) = mpsc::channel();
        let (resolver_release_tx, resolver_release_rx) = mpsc::channel();
        let resolver_release_rx = Arc::new(Mutex::new(resolver_release_rx));
        let resolver: ResolverFn = Arc::new(move |_host: &str, _port: u16| {
            resolver_entered_tx.send(()).unwrap();
            resolver_release_rx
                .lock()
                .unwrap()
                .recv_timeout(LOADED_RUNNER_WAIT)
                .unwrap();
            None
        });
        let proxy = make_proxy_with_resolver(Vec::new(), false, Some(resolver));
        let proxy_port = proxy.port;
        let collector = proxy.domain_collector.clone();
        let client = std::thread::spawn(move || {
            let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            write!(
                stream,
                "CONNECT gated.example:443 HTTP/1.1\r\nHost: gated.example:443\r\n\r\n"
            )
            .unwrap();
            let mut status = String::new();
            let _ = BufReader::new(stream).read_line(&mut status);
        });
        resolver_entered_rx
            .recv_timeout(LOADED_RUNNER_WAIT)
            .unwrap();

        // The budget is not what this test is about: it asserts the finalizer
        // WAITS for a pending classification, which only a Settled snapshot
        // proves. A 500ms budget let a descheduled test thread miss the window
        // and read DeadlineExceeded (#528); `live_finalizer_bounds_a_stalled_resolver`
        // is the test that owns the bound.
        let (snapshot_tx, snapshot_rx) = mpsc::channel();
        let finalizer = std::thread::spawn(move || {
            snapshot_tx
                .send(proxy.finalize_snapshot(LOADED_RUNNER_WAIT))
                .unwrap();
        });
        wait_for_admission_boundary(&collector);
        assert!(
            snapshot_rx.try_recv().is_err(),
            "snapshot must wait while CONNECT classification is pending"
        );

        resolver_release_tx.send(()).unwrap();
        let snapshot = snapshot_rx.recv_timeout(LOADED_RUNNER_WAIT).unwrap();
        finalizer.join().unwrap();
        client.join().unwrap();
        assert_eq!(snapshot.completion, SnapshotCompletion::Settled);
        assert_eq!(snapshot.recorded_attempts, 1);
        assert_eq!(snapshot.domains[0].host, "gated.example");
    }

    #[test]
    fn live_finalizer_bounds_a_stalled_resolver() {
        require_localhost_tcp!();
        use std::io::Write as _;

        let (resolver_entered_tx, resolver_entered_rx) = mpsc::channel();
        let (resolver_release_tx, resolver_release_rx) = mpsc::channel();
        let resolver_release_rx = Arc::new(Mutex::new(resolver_release_rx));
        let resolver: ResolverFn = Arc::new(move |_host: &str, _port: u16| {
            resolver_entered_tx.send(()).unwrap();
            resolver_release_rx
                .lock()
                .unwrap()
                .recv_timeout(LOADED_RUNNER_WAIT)
                .unwrap();
            None
        });
        let proxy = make_proxy_with_resolver(Vec::new(), false, Some(resolver));
        let proxy_port = proxy.port;
        let collector = proxy.domain_collector.clone();
        let client = std::thread::spawn(move || {
            let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
            write!(
                stream,
                "CONNECT stalled.example:443 HTTP/1.1\r\nHost: stalled.example:443\r\n\r\n"
            )
            .unwrap();
        });
        resolver_entered_rx
            .recv_timeout(LOADED_RUNNER_WAIT)
            .unwrap();

        // Close admission first and wait for the accept loop to publish it, on
        // its own generous clock. The accept loop polls its shutdown flag every
        // 50ms, so on a loaded runner it could miss the whole 100ms budget and
        // the snapshot read `admission: Open` (#528, CI run 34959497895). With
        // the boundary already published, the budget below is spent only on
        // the stalled classification, which is the thing being bounded.
        proxy.shutdown();
        wait_for_admission_boundary(&collector);

        // The bound IS the assertion here, so it stays; only the margin is
        // wide. The resolver stalls for LOADED_RUNNER_WAIT (30s), so a
        // finalizer that waited on it would blow through 10s, while a
        // descheduled thread returning late from a 100ms budget does not.
        let started = Instant::now();
        let snapshot = proxy.finalize_snapshot(Duration::from_millis(100));
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(
            snapshot.completion,
            SnapshotCompletion::DeadlineExceeded {
                pending_clients: 1,
                admission: AdmissionStatus::Closed,
            }
        );
        assert_eq!(snapshot.recorded_attempts, 0);

        resolver_release_tx.send(()).unwrap();
        client.join().unwrap();
        assert_eq!(snapshot.recorded_attempts, 0);
        assert!(snapshot.domains.is_empty());
    }

    #[test]
    fn live_snapshot_does_not_wait_for_established_relay() {
        require_localhost_tcp!();
        use std::io::{BufRead as _, BufReader, Write as _};

        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        origin.set_nonblocking(true).unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_port = origin_addr.port();
        let (origin_connected_tx, origin_connected_rx) = mpsc::channel();
        let (origin_release_tx, origin_release_rx) = mpsc::channel();
        let origin_worker = std::thread::spawn(move || {
            let deadline = Instant::now() + LOADED_RUNNER_WAIT;
            let _stream = loop {
                match origin.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            return Err("proxy did not connect to origin".to_string());
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => return Err(format!("origin accept failed: {error}")),
                }
            };
            origin_connected_tx
                .send(())
                .map_err(|error| format!("origin connect signal failed: {error}"))?;
            origin_release_rx
                .recv_timeout(LOADED_RUNNER_WAIT)
                .map_err(|error| format!("origin release signal failed: {error}"))?;
            Ok::<(), String>(())
        });
        let resolver: ResolverFn = Arc::new(move |_host: &str, _port: u16| Some(origin_addr));
        let proxy = make_proxy_with_resolver(vec![origin_port], false, Some(resolver));
        let mut client = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        client.set_read_timeout(Some(LOADED_RUNNER_WAIT)).unwrap();
        // One write: see `proxy_connect`.
        let request = format!(
            "CONNECT localhost:{origin_port} HTTP/1.1\r\nHost: localhost:{origin_port}\r\n\r\n"
        );
        client.write_all(request.as_bytes()).unwrap();
        let mut status = String::new();
        BufReader::new(client.try_clone().unwrap())
            .read_line(&mut status)
            .unwrap();
        let origin_connected = origin_connected_rx.recv_timeout(LOADED_RUNNER_WAIT);

        // Every wait in this test only guards against a hang, so each gets
        // LOADED_RUNNER_WAIT (#528); at 2s the origin's accept deadline was
        // losable, which read as a 502. The budget can be long too: the relay
        // stays open until after the snapshot, so a finalizer that waited on
        // it would still end in DeadlineExceeded, only later.
        let snapshot = proxy.finalize_snapshot(LOADED_RUNNER_WAIT);
        drop(client);
        let _ = origin_release_tx.send(());
        let origin_result = origin_worker.join();

        assert_eq!(status, "HTTP/1.1 200 Connection Established\r\n");
        origin_connected.expect("proxy did not signal an origin connection");
        origin_result
            .expect("origin worker panicked")
            .expect("origin worker failed");
        assert_eq!(snapshot.completion, SnapshotCompletion::Settled);
        assert_eq!(snapshot.recorded_attempts, 1);
        assert_eq!(snapshot.domains[0].host, "localhost");
    }

    #[test]
    fn classified_client_does_not_wait_for_open_relay_lifetime() {
        let (collector, wake_rx) = DomainCollector::new();
        let mut classification = collector.admit().unwrap();
        let handle = closed_test_handle(collector, wake_rx);
        let (classified_tx, classified_rx) = mpsc::channel();
        let (relay_close_tx, relay_close_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            classification.complete(Some(("relay.example", DomainVerdict::Allowed)));
            classified_tx.send(()).unwrap();
            relay_close_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        });
        classified_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let snapshot = handle.finalize_snapshot(Duration::from_millis(100));
        assert_eq!(snapshot.completion, SnapshotCompletion::Settled);
        assert_eq!(snapshot.recorded_attempts, 1);
        relay_close_tx.send(()).unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn late_record_cannot_change_frozen_snapshot() {
        let (collector, wake_rx) = DomainCollector::new();
        let mut classification = collector.admit().unwrap();
        let handle = closed_test_handle(collector, wake_rx);

        let snapshot = handle.finalize_snapshot(Duration::ZERO);
        assert_eq!(
            snapshot.completion,
            SnapshotCompletion::DeadlineExceeded {
                pending_clients: 1,
                admission: AdmissionStatus::Closed,
            }
        );
        assert_eq!(snapshot.recorded_attempts, 0);
        classification.complete(Some(("late.example", DomainVerdict::Blocked)));
        assert_eq!(snapshot.recorded_attempts, 0);
        assert!(snapshot.domains.is_empty());
    }

    #[test]
    fn uncompleted_guard_marks_failed_classification() {
        let (collector, wake_rx) = DomainCollector::new();
        let classification = collector.admit().unwrap();
        drop(classification);

        let snapshot =
            closed_test_handle(collector, wake_rx).finalize_snapshot(Duration::from_millis(100));
        assert_eq!(snapshot.completion, SnapshotCompletion::Settled);
        assert_eq!(
            snapshot.availability,
            SnapshotAvailability::Failed(SnapshotFailure::HandlerAccountingFailed)
        );
        assert_eq!(snapshot.recorded_attempts, 0);
    }

    #[test]
    fn unstarted_guard_marks_spawn_failure_in_its_drop_transaction() {
        let (collector, wake_rx) = DomainCollector::new();
        let classification = collector.admit().unwrap();
        drop(classification);

        let snapshot =
            closed_test_handle(collector, wake_rx).finalize_snapshot(Duration::from_millis(100));
        assert_eq!(snapshot.completion, SnapshotCompletion::Settled);
        assert_eq!(
            snapshot.availability,
            SnapshotAvailability::Failed(SnapshotFailure::HandlerAccountingFailed)
        );
    }

    #[test]
    fn panicking_guard_marks_failure_before_pending_reaches_zero() {
        let (collector, wake_rx) = DomainCollector::new();
        let classification = collector.admit().unwrap();
        let _ = std::thread::spawn(move || {
            let _classification = classification;
            panic!("panic before classification for test");
        })
        .join();

        let snapshot =
            closed_test_handle(collector, wake_rx).finalize_snapshot(Duration::from_millis(100));
        assert_eq!(snapshot.completion, SnapshotCompletion::Settled);
        assert_eq!(
            snapshot.availability,
            SnapshotAvailability::Failed(SnapshotFailure::HandlerAccountingFailed)
        );
    }

    #[test]
    fn accept_panic_is_published_with_admission_close() {
        let (collector, classification_wake_rx) = DomainCollector::new();
        let closed_at = Instant::now();
        collector.close_admission(closed_at, true);
        let (_, accept_done_rx) = mpsc::sync_channel(1);
        let handle = ProxyHandle {
            shutdown_flag: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            port: 0,
            domain_collector: collector,
            collection_started_at: Instant::now(),
            accept_done_rx,
            classification_wake_rx,
        };

        let snapshot = handle.finalize_snapshot(Duration::ZERO);
        assert_eq!(snapshot.admission_closed_at, Some(closed_at));
        assert_eq!(
            snapshot.availability,
            SnapshotAvailability::Failed(SnapshotFailure::AcceptThreadPanicked)
        );
    }

    #[test]
    fn poisoned_collector_returns_retained_evidence_as_failed() {
        let (collector, wake_rx) = DomainCollector::new();
        collector.record_without_admission("before-poison.example", DomainVerdict::Allowed);
        let poison_collector = collector.clone();
        let _ = std::thread::spawn(move || {
            let _state = poison_collector.state.lock().unwrap();
            panic!("poison collector for test");
        })
        .join();

        let snapshot =
            closed_test_handle(collector, wake_rx).finalize_snapshot(Duration::from_millis(100));
        assert_eq!(
            snapshot.availability,
            SnapshotAvailability::Failed(SnapshotFailure::CollectorPoisoned)
        );
        assert!(snapshot.integrity.collector_poisoned);
        assert_eq!(snapshot.recorded_attempts, 1);
        assert_eq!(snapshot.domains[0].host, "before-poison.example");
    }

    #[test]
    fn handler_accounting_failure_prevents_exact_claim() {
        let (collector, wake_rx) = DomainCollector::new();
        collector.mark_handler_accounting_failed();
        let snapshot =
            closed_test_handle(collector, wake_rx).finalize_snapshot(Duration::from_millis(100));
        assert_eq!(
            snapshot.availability,
            SnapshotAvailability::Failed(SnapshotFailure::HandlerAccountingFailed)
        );
        assert!(snapshot.integrity.handler_accounting_failed);
    }

    #[test]
    fn observed_domains_sorted_and_unique() {
        // observed_domains() returns hosts sorted and deduplicated (the BTreeMap
        // key ordering) with verdict + count, ready for a paste-able allowlist.
        let (collector, classification_wake_rx) = DomainCollector::new();
        {
            let mut state = collector.state.lock().unwrap();
            state.domains.insert(
                "b.example".to_string(),
                DomainObservation {
                    verdict: DomainVerdict::Allowed,
                    count: 3,
                },
            );
            state.domains.insert(
                "a.example".to_string(),
                DomainObservation {
                    verdict: DomainVerdict::Blocked,
                    count: 1,
                },
            );
        }
        let (_, accept_done_rx) = mpsc::sync_channel(1);
        let handle = ProxyHandle {
            shutdown_flag: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            port: 0,
            domain_collector: collector,
            collection_started_at: Instant::now(),
            accept_done_rx,
            classification_wake_rx,
        };
        let observed = handle.observed_domains();
        let hosts: Vec<&str> = observed.iter().map(|o| o.host.as_str()).collect();
        assert_eq!(hosts, vec!["a.example", "b.example"], "must be sorted");
        assert_eq!(observed[0].verdict, DomainVerdict::Blocked);
        assert_eq!(observed[1].count, 3);
    }

    /// Resolves every name to one public address, so a test that needs an allowed
    /// target does not depend on what the machine's DNS answers.
    fn public_resolver() -> ResolverFn {
        let public_ip: std::net::IpAddr = "93.184.216.34".parse().unwrap();
        Arc::new(move |_h: &str, p: u16| Some(std::net::SocketAddr::new(public_ip, p)))
    }

    /// Start a proxy with a default allowlist for end-to-end CONNECT tests.
    /// Traffic is forwarded to the (fake) `upstream`; a public-IP resolver is
    /// injected so the SSRF/resolved-IP guard passes deterministically for
    /// allowed domains without real DNS. Blocked domains never reach either.
    fn make_proxy_default_allowlist(
        default_allowlist: Vec<String>,
        allowed_domains_file: Option<PathBuf>,
        upstream: UpstreamProxy,
    ) -> ProxyHandle {
        start(ProxyOptions {
            port: 0,
            blocked_file: None,
            allowed_ports: vec![443, 80],
            allow_localhost_ports: Vec::new(),
            allow_localhost_any: false,
            allowed_domains_file,
            allowed_domains_initial: Vec::new(),
            extra_allowed_domains: Vec::new(),
            default_allowlist,
            subscription_blocklist: Vec::new(),
            cli_private_domains: Vec::new(),
            config_private_domains: Vec::new(),
            repo_private_domains: Vec::new(),
            config_file: None,
            log_file: None,
            log_level: ProxyLogLevel::None,
            timeout: Duration::from_secs(5),
            upstream: Some(upstream),
            upstream_no_proxy: Vec::new(),
            resolver: Some(public_resolver()),
        })
        .expect("proxy start failed")
    }

    fn copilot_defaults() -> Vec<String> {
        crate::agent::Agent::Copilot
            .default_allowed_domains()
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Assert a CONNECT to an ALLOWED host completes with a 200 tunnel through
    /// the (already running) fake origin/upstream. A real policy block (`403
    /// Forbidden`) fails immediately; only transient transport closes (`403 EOF`
    /// / `403 ECONNRESET` from `proxy_connect`, which contain no "Forbidden")
    /// are retried, since the fake-server handshake can flake under heavy
    /// parallel test load. `host` is the CONNECT host (":443" is appended).
    fn assert_connect_allowed(proxy_port: u16, host: &str) {
        for _ in 0..8 {
            let status = proxy_connect(proxy_port, &format!("{host}:443"));
            assert!(
                !status.contains("Forbidden"),
                "{host} must NOT be blocked by policy; got {status:?}"
            );
            if status.contains("200") {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("{host} must complete a 200 tunnel once allowed");
    }

    /// CONNECT to `host`, then wait for *this attempt's* observation.
    ///
    /// Two races, and the status of the connect distinguishes neither of them.
    /// `log_connection` records BEFORE the 403 is written to the client, so a
    /// `403 EOF` / `403 ECONNRESET` does not mean nothing was recorded — the
    /// proxy may have parsed, recorded, and then failed to write. Retrying on
    /// that basis is how `status` and `rec` end up describing different
    /// attempts.
    ///
    /// So it does not guess. `record_observation` increments a per-host count,
    /// so waiting for the count to exceed what it was before this connect is an
    /// exact test for "this attempt was recorded" — a record left by an earlier
    /// attempt cannot satisfy it. Only when an attempt leaves the count
    /// unchanged is another connect issued.
    fn connect_and_await_observed(proxy: &ProxyHandle, host: &str) -> (String, ObservedDomain) {
        let key = normalize_hostname(host);
        let count_for = |p: &ProxyHandle| {
            p.observed_domains()
                .into_iter()
                .find(|o| o.host == key)
                .map_or(0, |o| o.count)
        };

        // Sample only once the count has stopped moving. A record from the
        // previous attempt that lands between the sample and the next connect
        // would otherwise leave `before` stale-low, and that attempt's record
        // could then satisfy this attempt's wait — pairing one attempt's status
        // with another attempt's record, which is the whole thing being avoided.
        let settled_count = |p: &ProxyHandle| {
            let mut last = count_for(p);
            loop {
                std::thread::sleep(Duration::from_millis(50));
                let now = count_for(p);
                if now == last {
                    return now;
                }
                last = now;
            }
        };

        let overall = Instant::now() + Duration::from_secs(5);
        let mut first = true;
        loop {
            // The first attempt has no predecessor to settle after.
            let before = if first {
                count_for(proxy)
            } else {
                settled_count(proxy)
            };
            first = false;
            let status = proxy_connect(proxy.port, &format!("{host}:443"));

            let attempt = Instant::now() + Duration::from_millis(500);
            loop {
                if let Some(rec) = proxy
                    .observed_domains()
                    .into_iter()
                    .find(|o| o.host == key && o.count > before)
                {
                    return (status, rec);
                }
                if Instant::now() >= attempt {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            // `{status:?}` escapes the proxy's response line rather than
            // interpolating it raw (same reasoning as the escape_debug calls on
            // the production log path).
            assert!(
                Instant::now() < overall,
                "{host} was never recorded in the observed set (last status: {status:?})"
            );
        }
    }

    /// The accept loop blocks in accept(); `shutdown` must wake it at once,
    /// close the listening port and let the accept thread finish, with no
    /// polling interval to wait out. A second shutdown is a no-op.
    #[test]
    fn shutdown_kills_its_github_mcp_children() {
        let (_, accept_done_rx) = mpsc::sync_channel(1);
        let (collector, classification_wake_rx) = DomainCollector::new();
        let handle = ProxyHandle {
            shutdown_flag: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            port: 0,
            domain_collector: collector,
            collection_started_at: Instant::now(),
            accept_done_rx,
            classification_wake_rx,
        };
        #[allow(clippy::disallowed_methods)] // absolute path
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let key = Arc::as_ptr(&handle.shutdown_flag) as usize;
        crate::mcp_broker::remote::CHILDREN
            .lock()
            .unwrap()
            .push((key, child.id()));
        handle.shutdown();
        // SIGKILL ends it at once; a missed kill shows as sleep's clean exit.
        let killed = !child.wait().unwrap().success();
        crate::mcp_broker::remote::CHILDREN
            .lock()
            .unwrap()
            .retain(|&(o, _)| o != key);
        assert!(killed, "shutdown left the curl child running");
    }

    #[test]
    fn shutdown_wakes_the_blocked_accept_loop_and_closes_the_port() {
        require_localhost_tcp!();
        let up = spawn_fake_upstream();
        let upstream = UpstreamProxy::parse(&format!("http://127.0.0.1:{}", up.port)).unwrap();
        let proxy = make_proxy_default_allowlist(copilot_defaults(), None, upstream);
        let port = proxy.port;
        // Idle long enough that the accept thread is certainly blocked.
        std::thread::sleep(Duration::from_millis(100));

        let started = Instant::now();
        proxy.shutdown();
        proxy.shutdown();
        let outcome = proxy.accept_done_rx.recv_timeout(Duration::from_secs(5));
        up.shutdown.store(true, std::sync::atomic::Ordering::SeqCst);

        assert!(
            matches!(outcome, Ok(AcceptLoopOutcome::Closed(_))),
            "accept loop must end cleanly on shutdown; got {outcome:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "shutdown must not wait on a poll interval: {:?}",
            started.elapsed()
        );
        // The accept loop dropped the listener before it reported, but a
        // parallel test that forks (Command with pre_exec) can hold a copy of
        // the descriptor until its child execs and CLOEXEC closes it. A
        // connect in that window completes and is then reset. So wait for the
        // port to refuse, and require every connect that got through first to
        // be dead by then. A listener that stays open keeps them established
        // (and refuses only once its backlog is full), so it still fails.
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stray = Vec::new();
        while let Ok(conn) = TcpStream::connect_timeout(&addr, Duration::from_secs(1)) {
            stray.push(conn);
            assert!(
                Instant::now() < deadline,
                "the listener must be closed once the accept loop has ended"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            stray.iter().all(|c| c.peer_addr().is_err()),
            "the listener must be closed once the accept loop has ended; {} connect(s) stayed established",
            stray.len()
        );
        assert!(
            proxy.observed_domains().is_empty(),
            "the wake-up connection must never be admitted or recorded"
        );
    }

    #[test]
    fn proxy_default_allowlist_blocks_unknown_domain() {
        require_localhost_tcp!();
        let up = spawn_fake_upstream();
        let upstream = UpstreamProxy::parse(&format!("http://127.0.0.1:{}", up.port)).unwrap();
        let proxy = make_proxy_default_allowlist(copilot_defaults(), None, upstream);

        let status = proxy_connect(proxy.port, "evil.com:443");
        proxy.shutdown();
        std::thread::sleep(Duration::from_millis(50));
        let contacted = up.contacted.load(std::sync::atomic::Ordering::SeqCst);
        up.shutdown.store(true, std::sync::atomic::Ordering::SeqCst);

        assert!(
            status.contains("403"),
            "evil.com must be blocked (BLOCKED-ALLOWLIST) under the default allowlist; got {status:?}"
        );
        assert!(
            !contacted,
            "upstream must NOT be contacted for a blocked domain"
        );
    }

    #[test]
    fn proxy_default_allowlist_allows_agent_and_registry_domains() {
        require_localhost_tcp!();
        // Copilot infra, its subdomain form, and a package registry all pass
        // the allowlist gate and get forwarded to the fake upstream (200). One
        // proxy + one upstream serves every host to keep resource use low.
        let up = spawn_fake_upstream();
        let upstream = UpstreamProxy::parse(&format!("http://127.0.0.1:{}", up.port)).unwrap();
        let proxy = make_proxy_default_allowlist(copilot_defaults(), None, upstream);
        for host in [
            "github.com",
            "api.github.com",
            "api.githubcopilot.com",
            "registry.npmjs.org",
        ] {
            assert_connect_allowed(proxy.port, host);
        }
        proxy.shutdown();
        up.shutdown.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    #[test]
    fn proxy_default_allowlist_merges_user_domain_e2e() {
        require_localhost_tcp!();
        let dir = test_dir("default-allowlist-e2e-merge");
        let allowlist = dir.join("allowed.txt");
        std::fs::write(&allowlist, "extra.example.com\n").unwrap();

        // Small agent base + a user file: the user domain is merged and allowed.
        let up = spawn_fake_upstream();
        let upstream = UpstreamProxy::parse(&format!("http://127.0.0.1:{}", up.port)).unwrap();
        let proxy =
            make_proxy_default_allowlist(vec!["github.com".to_string()], Some(allowlist), upstream);
        assert_connect_allowed(proxy.port, "extra.example.com");
        proxy.shutdown();
        up.shutdown.store(true, std::sync::atomic::Ordering::SeqCst);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_allow_all_domains_disables_allowlist_e2e() {
        // `--allow-all-domains` => main.rs passes an empty default_allowlist and
        // no file. At the proxy that is allow-all: evil.com is permitted again.
        require_localhost_tcp!();
        let up = spawn_fake_upstream();
        let upstream = UpstreamProxy::parse(&format!("http://127.0.0.1:{}", up.port)).unwrap();
        let proxy = make_proxy_default_allowlist(Vec::new(), None, upstream);
        assert_connect_allowed(proxy.port, "evil.com");
        proxy.shutdown();
        up.shutdown.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    #[test]
    fn observe_allow_all_records_domain_that_would_be_blocked() {
        // The `--observe-domains` override forces the proxy into allow-all mode
        // (main.rs passes an empty allowlist). A host that WOULD be blocked under
        // a configured allowlist must instead be permitted AND recorded here, so
        // the observed set is not pre-filtered by domain policy. Retention
        // limits still apply.
        require_localhost_tcp!();
        let up = spawn_fake_upstream();
        let upstream = UpstreamProxy::parse(&format!("http://127.0.0.1:{}", up.port)).unwrap();
        // Allow-all: empty default allowlist + no file — exactly what observe forces.
        let proxy = make_proxy_default_allowlist(Vec::new(), None, upstream);

        let (status, rec) = connect_and_await_observed(&proxy, "would-be-blocked.example");
        proxy.shutdown();
        up.shutdown.store(true, std::sync::atomic::Ordering::SeqCst);

        assert!(
            !status.contains("Forbidden"),
            "allow-all (observe) must NOT block would-be-blocked.example; got {status:?}"
        );
        assert_eq!(
            rec.verdict,
            DomainVerdict::Allowed,
            "in allow-all mode the host is recorded as Allowed"
        );
    }

    #[test]
    fn observe_records_blocked_verdict_under_allowlist() {
        // Complementary to the allow-all case: when a real allowlist IS in force,
        // a refused host is still recorded — with a Blocked verdict.
        require_localhost_tcp!();
        let up = spawn_fake_upstream();
        let upstream = UpstreamProxy::parse(&format!("http://127.0.0.1:{}", up.port)).unwrap();
        let proxy = make_proxy_default_allowlist(copilot_defaults(), None, upstream);

        let (status, rec) = connect_and_await_observed(&proxy, "evil.com");
        proxy.shutdown();
        up.shutdown.store(true, std::sync::atomic::Ordering::SeqCst);

        assert!(
            status.contains("403"),
            "evil.com must be blocked under the allowlist; got {status:?}"
        );
        assert_eq!(rec.verdict, DomainVerdict::Blocked);
    }

    #[test]
    fn proxy_default_allowlist_allows_localhost_carveout_but_blocks_unknown() {
        // Combining fail-closed networking with a local dev-server carve-out
        // (`--default-allowlist --allow-localhost <PORT>`) must let the opted-in
        // localhost port through even though "localhost" is not in the agent
        // default allowlist, while a non-allowlisted public domain stays blocked.
        require_localhost_tcp!();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        // Accept the one localhost connection so the tunnel completes (200).
        let handle = std::thread::spawn(move || {
            listener.accept().ok();
        });

        // Pin resolution to IPv4 loopback so the tunnel reaches our listener and
        // the resolved-IP loopback check passes (localhost connects directly,
        // never via the upstream). evil.com never reaches resolution — it is
        // blocked at the allowlist gate first.
        let loopback_v4: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let resolver: ResolverFn =
            Arc::new(move |_host: &str, p: u16| Some(std::net::SocketAddr::new(loopback_v4, p)));
        let up = spawn_fake_upstream();
        let upstream = UpstreamProxy::parse(&format!("http://127.0.0.1:{}", up.port)).unwrap();
        let proxy = start(ProxyOptions {
            port: 0,
            blocked_file: None,
            allowed_ports: vec![443, 80],
            allow_localhost_ports: vec![port],
            allow_localhost_any: false,
            allowed_domains_file: None,
            allowed_domains_initial: Vec::new(),
            extra_allowed_domains: Vec::new(),
            default_allowlist: copilot_defaults(),
            subscription_blocklist: Vec::new(),
            cli_private_domains: Vec::new(),
            config_private_domains: Vec::new(),
            repo_private_domains: Vec::new(),
            config_file: None,
            log_file: None,
            log_level: ProxyLogLevel::None,
            timeout: Duration::from_secs(5),
            upstream: Some(upstream),
            upstream_no_proxy: Vec::new(),
            resolver: Some(resolver),
        })
        .expect("proxy start failed");

        let localhost_status = proxy_connect(proxy.port, &format!("localhost:{port}"));
        let evil_status = proxy_connect(proxy.port, "evil.com:443");

        proxy.shutdown();
        // Fallback connect so the accept thread unblocks if the proxy didn't reach it.
        let _ = std::net::TcpStream::connect(("127.0.0.1", port));
        handle.join().ok();
        up.shutdown.store(true, std::sync::atomic::Ordering::SeqCst);

        assert!(
            localhost_status.contains("200"),
            "CONNECT localhost:{port} must be ALLOWED under --default-allowlist \
             with --allow-localhost {port} (allowlist gate must not block the \
             localhost carve-out); got: {localhost_status}"
        );
        assert!(
            evil_status.contains("403"),
            "evil.com must stay BLOCKED (BLOCKED-ALLOWLIST) under the default \
             allowlist even when a localhost carve-out is active; got: {evil_status}"
        );
    }

    /// Helper: make a raw CONNECT request through the proxy and return the status line.
    fn proxy_connect(proxy_port: u16, target: &str) -> String {
        use std::io::{BufRead as _, BufReader, Write as _};
        let mut conn = std::net::TcpStream::connect(format!("127.0.0.1:{proxy_port}")).unwrap();
        // One write, not `write!`: that issues a write per format piece, and
        // the proxy reads the request line with a single `read`. A handler
        // that ran between pieces saw a bare "CONNECT " and dropped the
        // attempt unrecorded (#528).
        let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        let _ = conn.write_all(request.as_bytes());
        let mut reader = BufReader::new(conn);
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => "403 EOF".to_string(),
            Ok(_) => line.trim().to_string(),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                "403 ECONNRESET".to_string()
            }
            Err(e) => format!("ERROR: {e}"),
        }
    }

    /// Userinfo in a malformed CONNECT authority must not reach evidence sinks.
    #[test]
    fn malformed_connect_userinfo_is_omitted_and_redacted() {
        require_localhost_tcp!();

        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("proxy.log");
        let resolver: ResolverFn = Arc::new(|_host: &str, _port: u16| None);
        let proxy = start(ProxyOptions {
            port: 0,
            blocked_file: None,
            subscription_blocklist: Vec::new(),
            allowed_ports: vec![443],
            allow_localhost_ports: Vec::new(),
            allow_localhost_any: false,
            allowed_domains_file: None,
            allowed_domains_initial: Vec::new(),
            extra_allowed_domains: Vec::new(),
            default_allowlist: Vec::new(),
            cli_private_domains: Vec::new(),
            config_private_domains: Vec::new(),
            repo_private_domains: Vec::new(),
            config_file: None,
            log_file: Some(log.clone()),
            log_level: ProxyLogLevel::None,
            timeout: Duration::from_secs(2),
            upstream: None,
            upstream_no_proxy: Vec::new(),
            resolver: Some(resolver),
        })
        .unwrap();

        for target in [
            "user:secret@example.invalid:443",
            "alice:secret://user@example.invalid:443",
            "s3cret:x@example.invalid:443",
            // #1076: secret path before, after or around the last `@`.
            "host.example:443/@s3cretpath",
            "host.example:443\\s3cretpath@x",
            "/s3cretpath@host.example:443",
        ] {
            let _ = proxy_connect(proxy.port, target);
        }
        // The bound is not what this test checks, so the budget only guards
        // against a hang (#528).
        let snapshot = proxy.finalize_snapshot(LOADED_RUNNER_WAIT);
        let logged = std::fs::read_to_string(log).unwrap();

        assert_eq!(snapshot.recorded_attempts, 6);
        assert_eq!(snapshot.unretained_observations, 6);
        assert!(snapshot.domains.is_empty());
        assert!(!logged.contains("secret"));
        assert!(!logged.contains("s3cret"));
        assert!(!logged.contains("cretpath"));
        // The `://` target is redacted whole.
        assert_eq!(logged.matches("***@example.invalid:443").count(), 2);
        assert_eq!(logged.matches("***@<redacted>").count(), 4);
        assert!(!format!("{snapshot:?}").contains("secret"));
    }

    /// #797, across the real seam: a request to the secret path on the proxy
    /// port goes through the system curl to a fake upstream, which sees only
    /// what cplt allows; a wrong path stays the proxy's plain 405.
    #[test]
    fn github_mcp_endpoint_forwards_through_curl() {
        use std::io::BufRead;
        let up = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = up.local_addr().unwrap().port();
        let up_zero = up.try_clone().unwrap();
        let upstream = format!("http://127.0.0.1:{up_port}/mcp/readonly");
        assert!(
            crate::github_mcp::install_for_test(&upstream, "TOKEN", "s3cr3t").is_some(),
            "no curl in the trusted dirs: this test cannot run without it"
        );
        let (tx, rx) = mpsc::channel();
        let (go, wait) = mpsc::channel::<()>();
        std::thread::spawn(move || {
            let (mut s, _) = up.accept().unwrap();
            let mut r = std::io::BufReader::new(s.try_clone().unwrap());
            let mut req = String::new();
            loop {
                let mut l = String::new();
                r.read_line(&mut l).unwrap();
                req += &l;
                if l == "\r\n" {
                    break;
                }
            }
            let mut body = [0; 7];
            r.read_exact(&mut body).unwrap();
            tx.send((req, body)).unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n7\r\ndata:1\n\r\n").unwrap();
            s.flush().unwrap();
            // The second event waits until the client has the first, so a
            // proxy that buffered the stream would deadlock the read below.
            let _ = wait.recv();
            s.write_all(b"7\r\ndata:2\n\r\n0\r\n\r\n").unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        let p = head_test_proxy(up_port, Duration::from_secs(10), dir.path().join("log"));

        let mut bad = TcpStream::connect(("127.0.0.1", p.port)).unwrap();
        bad.write_all(b"GET /s3cr3u HTTP/1.1\r\n\r\n").unwrap();
        assert!(read_status_line(&mut bad).starts_with("HTTP/1.1 405"));
        let mut near = TcpStream::connect(("127.0.0.1", p.port)).unwrap();
        near.write_all(b"GET /s3cr3t?x=1 HTTP/1.1\r\n\r\n").unwrap();
        assert!(read_status_line(&mut near).starts_with("HTTP/1.1 405"));
        let logged = std::fs::read_to_string(dir.path().join("log")).unwrap_or_default();
        assert!(!logged.contains("s3cr3"), "secret path logged: {logged}");

        let mut c = TcpStream::connect(("127.0.0.1", p.port)).unwrap();
        c.write_all(
            b"POST /s3cr3t HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer agent\r\n\
              X-MCP-Lockdown: false\r\nAccept: text/event-stream\r\nContent-Length: 7\r\n\r\n{\"a\":1}",
        )
        .unwrap();
        let (req, body) = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let lower = req.to_lowercase();
        assert!(req.starts_with("POST /mcp/readonly HTTP/1.1"), "{req}");
        assert!(lower.contains("authorization: bearer token\r\n"), "{req}");
        assert!(!lower.contains("bearer agent"), "{req}");
        assert!(
            lower.contains("x-mcp-lockdown: true") && !lower.contains("lockdown: false"),
            "{req}"
        );
        assert!(lower.contains("x-mcp-readonly: true"), "{req}");
        assert!(lower.contains("accept: text/event-stream"), "{req}");
        assert_eq!(&body, b"{\"a\":1}");

        // The first event arrives before the upstream sends the second. A
        // buffering proxy fails here on the read timeout instead of hanging.
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut r = std::io::BufReader::new(c);
        let mut first = String::new();
        while !first.contains("data:1") {
            r.read_line(&mut first).unwrap();
        }
        go.send(()).unwrap();
        assert!(first.starts_with("HTTP/1.1 200"));
        assert!(!first.to_lowercase().contains("transfer-encoding"));
        let mut rest = String::new();
        r.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "data:2\n");

        // A CR inside a header value is refused before curl sees it.
        let mut cr = TcpStream::connect(("127.0.0.1", p.port)).unwrap();
        cr.write_all(b"GET /s3cr3t HTTP/1.1\r\nMcp-Session-Id: a\rurl = \"http://x\"\r\n\r\n")
            .unwrap();
        assert!(read_status_line(&mut cr).starts_with("HTTP/1.1 400"));
        // An oversized Content-Length is refused before any allocation.
        let mut big = TcpStream::connect(("127.0.0.1", p.port)).unwrap();
        big.write_all(b"POST /s3cr3t HTTP/1.1\r\nContent-Length: 9223372036854775807\r\n\r\n")
            .unwrap();
        assert!(read_status_line(&mut big).starts_with("HTTP/1.1 413"));
        p.shutdown();

        // The endpoint is process-global, so the routing cases share it here.
        let post = b"POST /s3cr3t HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}";

        // A blocklist naming the upstream host refuses before curl runs.
        let blocked = dir.path().join("blocked");
        std::fs::write(&blocked, "127.0.0.1\n").unwrap();
        let log = dir.path().join("log-blocked");
        let p = routed_test_proxy(
            up_port,
            Duration::from_secs(10),
            log.clone(),
            Some(blocked),
            None,
        );
        let mut c = TcpStream::connect(("127.0.0.1", p.port)).unwrap();
        c.write_all(post).unwrap();
        assert!(read_status_line(&mut c).starts_with("HTTP/1.1 403"));
        let logged = std::fs::read_to_string(&log).unwrap();
        assert!(
            logged.contains(&format!("CONNECT 127.0.0.1:{up_port} BLOCKED")),
            "{logged}"
        );
        p.shutdown();

        // proxy.upstream carries the request, as a tunnel to the pinned host.
        let corp = TcpListener::bind("127.0.0.1:0").unwrap();
        let corp_port = corp.local_addr().unwrap().port();
        let (ctx, crx) = mpsc::channel();
        std::thread::spawn(move || {
            let (s, _) = corp.accept().unwrap();
            let mut line = String::new();
            std::io::BufReader::new(&s).read_line(&mut line).unwrap();
            ctx.send(line).unwrap();
            let _ = (&s).write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n");
        });
        let via = UpstreamProxy::parse(&format!("http://127.0.0.1:{corp_port}")).unwrap();
        let p = routed_test_proxy(
            up_port,
            Duration::from_secs(10),
            dir.path().join("l2"),
            None,
            Some(via),
        );
        let mut c = TcpStream::connect(("127.0.0.1", p.port)).unwrap();
        c.write_all(post).unwrap();
        let line = crx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(
            line.starts_with(&format!("CONNECT 127.0.0.1:{up_port} ")),
            "{line}"
        );
        assert!(read_status_line(&mut c).starts_with("HTTP/1.1 502"));
        p.shutdown();

        // The ambient-proxy guarantee is covered without touching the process
        // env: see `mcp_broker::remote::tests::curl_runs_with_a_cleared_env_and_bounded_times`.

        // A body trickled in under the per-read timeout still meets one deadline.
        let p = head_test_proxy(up_port, Duration::from_secs(2), dir.path().join("l4"));
        let mut c = TcpStream::connect(("127.0.0.1", p.port)).unwrap();
        c.write_all(b"POST /s3cr3t HTTP/1.1\r\nContent-Length: 40\r\n\r\n")
            .unwrap();
        let mut w = c.try_clone().unwrap();
        std::thread::spawn(move || {
            for _ in 0..40 {
                std::thread::sleep(Duration::from_millis(300));
                if w.write_all(b" ").is_err() {
                    break;
                }
            }
        });
        c.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
        assert!(read_status_line(&mut c).starts_with("HTTP/1.1 400"));
        p.shutdown();

        // `--proxy-timeout 0` means the default, not an instant body deadline.
        std::thread::spawn(move || {
            let (s, _) = up_zero.accept().unwrap();
            let mut r = std::io::BufReader::new(&s);
            let mut l = String::new();
            while r.read_line(&mut l).unwrap() > 2 {
                l.clear();
            }
            let _ = (&s).write_all(b"HTTP/1.1 204 No Content\r\n\r\n");
        });
        let p = head_test_proxy(up_port, Duration::ZERO, dir.path().join("l5"));
        let mut c = TcpStream::connect(("127.0.0.1", p.port)).unwrap();
        c.write_all(post).unwrap();
        let status = read_status_line(&mut c);
        assert!(status.starts_with("HTTP/1.1 204"), "{status}");
        p.shutdown();
    }

    /// #820, through `relay_or_intercept`: with the injector installed, a
    /// GitHub CONNECT is terminated with a session leaf and any other host is
    /// relayed untouched.
    ///
    /// The injector is process-global and stays installed for the rest of
    /// this binary. That is safe only because no other lib test CONNECTs to a
    /// GitHub host on 443 or spawns a session through `apply_to_child`.
    #[test]
    fn connect_is_intercepted_for_github_and_relayed_otherwise() {
        require_localhost_tcp!();
        use std::io::BufRead;
        let scratch = tempfile::tempdir().unwrap();
        // `setup` reads the user CA variables: pin them under temp_env's lock.
        let ca_vars = [
            ("SSL_CERT_FILE", None::<&str>),
            ("GIT_SSL_CAINFO", None),
            ("NODE_EXTRA_CA_CERTS", None),
        ];
        temp_env::with_vars(ca_vars, || {
            if !crate::token_inject::active() {
                crate::token_inject::setup(scratch.path()).expect("injection setup");
            }
        });
        let session_ca = std::fs::read(scratch.path().join(crate::token_inject::NODE_BUNDLE))
            .expect("this test must be the one that set the injector up");

        // It speaks no TLS: only the injector can finish a handshake for
        // api.github.com, and a relayed tunnel hands it the bytes as sent.
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let resolver: ResolverFn = Arc::new(move |_h: &str, _p: u16| Some(origin_addr));
        // Loopback stands in for the public origin: opt into it.
        let p = make_proxy_with_resolver(vec![], true, Some(resolver));
        let connect = |target: &str| {
            let mut s = TcpStream::connect(("127.0.0.1", p.port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let target = format!("{target}:443");
            write!(s, "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").unwrap();
            let mut r = std::io::BufReader::new(s.try_clone().unwrap());
            let (mut line, mut blank) = (String::new(), String::new());
            r.read_line(&mut line).unwrap();
            r.read_line(&mut blank).unwrap();
            (line, s)
        };

        let (line, mut relayed) = connect("example.com");
        assert_eq!(line, "HTTP/1.1 200 Connection Established\r\n");
        let (mut upstream, _) = origin.accept().unwrap();
        upstream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        relayed.write_all(b"plain").unwrap();
        let mut got = [0u8; 5];
        upstream.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"plain", "a non-GitHub tunnel must be relayed as is");

        let mut roots = rustls::RootCertStore::empty();
        for der in rustls::pki_types::pem::PemObject::pem_slice_iter(&session_ca) {
            let der: rustls::pki_types::CertificateDer = der.unwrap();
            roots.add(der).unwrap();
        }
        let cfg = rustls::ClientConfig::builder_with_provider(crate::token_inject::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut tls =
            rustls::ClientConnection::new(Arc::new(cfg), "api.github.com".try_into().unwrap())
                .unwrap();
        let (line, mut tunnel) = connect("api.github.com");
        assert_eq!(line, "HTTP/1.1 200 Connection Established\r\n");
        while tls.is_handshaking() {
            tls.complete_io(&mut tunnel)
                .expect("no handshake with a session leaf: the tunnel was not intercepted");
        }
        p.shutdown();
    }

    /// Proxy that lets CONNECT reach `origin_port` on IPv4 loopback directly.
    fn head_test_proxy(origin_port: u16, timeout: Duration, log: PathBuf) -> ProxyHandle {
        routed_test_proxy(origin_port, timeout, log, None, None)
    }

    fn routed_test_proxy(
        origin_port: u16,
        timeout: Duration,
        log: PathBuf,
        blocked_file: Option<PathBuf>,
        upstream: Option<UpstreamProxy>,
    ) -> ProxyHandle {
        let loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let resolver: ResolverFn =
            Arc::new(move |_h: &str, p: u16| Some(std::net::SocketAddr::new(loopback, p)));
        start(ProxyOptions {
            port: 0,
            blocked_file,
            subscription_blocklist: Vec::new(),
            allowed_ports: vec![443],
            allow_localhost_ports: vec![origin_port],
            allow_localhost_any: false,
            allowed_domains_file: None,
            allowed_domains_initial: Vec::new(),
            extra_allowed_domains: Vec::new(),
            default_allowlist: Vec::new(),
            cli_private_domains: Vec::new(),
            config_private_domains: Vec::new(),
            repo_private_domains: Vec::new(),
            config_file: None,
            log_file: Some(log),
            log_level: ProxyLogLevel::None,
            timeout,
            upstream,
            upstream_no_proxy: Vec::new(),
            resolver: Some(resolver),
        })
        .expect("proxy start failed")
    }

    /// Read the proxy's reply up to the end of its status line.
    fn read_status_line(conn: &mut std::net::TcpStream) -> String {
        read_status_line_within(conn, Duration::from_secs(5))
    }

    /// [`read_status_line`] with the wait passed in. A read that ends before
    /// the newline says why, so a failure is not a bare `""`.
    fn read_status_line_within(conn: &mut std::net::TcpStream, wait: Duration) -> String {
        // `.ok()`: macOS refuses the option (EINVAL) once the peer has reset.
        conn.set_read_timeout(Some(wait)).ok();
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        let end = loop {
            match conn.read(&mut byte) {
                Ok(0) => break Some("EOF".to_string()),
                Ok(_) if byte[0] == b'\n' => break None,
                Ok(_) => line.push(byte[0]),
                // Linux never restarts a read on a socket with SO_RCVTIMEO.
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => break Some(e.to_string()),
            }
        };
        let line = String::from_utf8_lossy(&line).trim().to_string();
        match end {
            Some(why) if line.is_empty() => format!("<{why}>"),
            _ => line,
        }
    }

    /// A request head split across TCP segments must be reassembled, and bytes
    /// the client sends after the head must reach the origin, not be dropped.
    #[test]
    fn split_connect_head_is_reassembled_and_trailing_bytes_reach_origin() {
        require_localhost_tcp!();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let origin = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut got = [0u8; 11];
            s.read_exact(&mut got).map(|()| got.to_vec())
        });
        let dir = tempfile::tempdir().unwrap();
        let proxy = head_test_proxy(port, Duration::from_secs(5), dir.path().join("p.log"));

        let mut conn = std::net::TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        conn.set_nodelay(true).unwrap();
        let parts = [
            "CONNECT ".to_string(),
            format!("localhost:{port} HTTP/1.1\r\n"),
            // The early bytes ride in the same segment as the end of the head.
            "\r\nearly-bytes".to_string(),
        ];
        let (last, partial) = parts.split_last().unwrap();
        for part in partial {
            conn.write_all(part.as_bytes()).unwrap();
            // Nothing may come back for a partial head: a proxy that parsed
            // it early would answer or close here. The wait also lets each
            // part land as its own segment.
            conn.set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            let err = conn
                .read(&mut [0u8; 1])
                .expect_err("proxy answered a partial head");
            assert!(
                matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ),
                "proxy closed on a partial head: {err}"
            );
        }
        conn.write_all(last.as_bytes()).unwrap();
        let status = read_status_line(&mut conn);
        // Before joining: without a tunnel the origin never gets a connection.
        assert!(
            status.contains("200"),
            "split head must tunnel; got {status:?}"
        );
        let received = origin.join().unwrap();
        proxy.shutdown();
        assert_eq!(
            received.ok().as_deref(),
            Some(&b"early-bytes"[..]),
            "bytes after the head must reach the origin"
        );
    }

    #[test]
    fn oversized_request_head_is_rejected_with_431() {
        require_localhost_tcp!();
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("p.log");
        let proxy = head_test_proxy(9, Duration::from_secs(5), log.clone());

        let mut conn = std::net::TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        // Exactly one byte over the cap, so the proxy has read everything we
        // sent when it rejects (unread bytes would turn its close into a RST).
        let mut head = b"CONNECT ".to_vec();
        head.resize(MAX_REQUEST_HEAD + 1, b'a');
        conn.write_all(&head).unwrap();
        let status = read_status_line(&mut conn);
        proxy.shutdown();

        assert!(status.contains("431"), "got {status:?}");
        let logged = std::fs::read_to_string(log).unwrap();
        assert!(logged.contains("FAIL:request-head-too-large"), "{logged:?}");
    }

    /// A client that never finishes its head gets a 408 at the timeout, and
    /// the proxy serves another client while that one is still stalled.
    ///
    /// Takes the full head timeout (5 s) by design; it runs beside the rest
    /// of the suite, not in front of it.
    #[test]
    fn unfinished_request_head_times_out_with_408() {
        require_localhost_tcp!();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let origin = std::thread::spawn(move || listener.accept().is_ok());
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("p.log");
        // Wide enough that a loaded runner serves the second client long
        // before the stalled one's deadline, instead of racing it (#528).
        let head_timeout = Duration::from_secs(5);
        let proxy = head_test_proxy(port, head_timeout, log.clone());

        let mut slow = std::net::TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        slow.write_all(b"CONNECT localhost:").unwrap();
        let started = Instant::now();
        let next_status = proxy_connect(proxy.port, &format!("localhost:{port}"));
        assert!(next_status.contains("200"), "got {next_status:?}");
        assert!(
            started.elapsed() < head_timeout / 2,
            "second client waited for the stalled one"
        );
        // The ordering the test is about, checked rather than assumed: when
        // the 200 arrived, the stalled client had no reply and no close yet.
        slow.set_nonblocking(true).unwrap();
        let pending = slow.peek(&mut [0u8; 1]);
        slow.set_nonblocking(false).unwrap();
        assert!(
            pending
                .as_ref()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock),
            "stalled client was answered before the second one: {pending:?}"
        );
        // Only joined once the 200 proves the origin got its connection.
        assert!(origin.join().unwrap());
        let slow_status = read_status_line_within(&mut slow, head_timeout * 2);
        proxy.shutdown();

        assert!(slow_status.contains("408"), "got {slow_status:?}");
        let logged = std::fs::read_to_string(log).unwrap();
        assert!(logged.contains("FAIL:request-head-timeout"), "{logged:?}");
    }

    /// A huge `proxy.timeout` (unbounded seconds in config) must not overflow
    /// the head deadline and panic the handler.
    #[test]
    fn huge_timeout_does_not_panic_head_read() {
        require_localhost_tcp!();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let origin = std::thread::spawn(move || listener.accept().is_ok());
        let dir = tempfile::tempdir().unwrap();
        let proxy = head_test_proxy(
            port,
            Duration::from_secs(u64::MAX),
            dir.path().join("p.log"),
        );

        let status = proxy_connect(proxy.port, &format!("localhost:{port}"));
        assert!(status.contains("200"), "got {status:?}");
        assert!(origin.join().unwrap());
        proxy.shutdown();
    }

    /// A client that pipelines bytes after a CONNECT the proxy refuses must
    /// still read the whole 403, not lose it to a RST from closing a socket
    /// with unread data.
    #[test]
    fn rejected_connect_with_pipelined_bytes_reads_full_403() {
        require_localhost_tcp!();
        let dir = tempfile::tempdir().unwrap();
        let proxy = head_test_proxy(9, Duration::from_secs(5), dir.path().join("p.log"));

        let mut conn = std::net::TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        // Port 22 is not allowed. The trailing bytes stand in for a ClientHello.
        let mut request = b"CONNECT example.com:22 HTTP/1.1\r\n\r\n".to_vec();
        request.extend(std::iter::repeat_n(b'x', 16 * 1024));
        conn.write_all(&request).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut reply = Vec::new();
        let read = conn.read_to_end(&mut reply);
        proxy.shutdown();

        assert!(read.is_ok(), "reading the 403 failed: {read:?}");
        let reply = String::from_utf8_lossy(&reply);
        assert!(
            reply.starts_with("HTTP/1.1 403") && reply.ends_with("Port not allowed\r\n"),
            "got {reply:?}"
        );
    }

    /// A control character in the agent's request line must never reach a log
    /// sink verbatim.
    ///
    /// Drives the REAL path — raw request lines over TCP into a live proxy —
    /// and inspects both sinks `log_connection` feeds: the `--proxy-log` audit
    /// file and the retained host evidence behind `--observe-domains-out`. The
    /// stderr verdict line is formatted from the same two escaped locals, so
    /// the file assertion covers it too.
    ///
    /// Without the escaping, `\x1b[2K\r` in a CONNECT target reaches the
    /// user's terminal intact and erases the BLOCKED lines they are watching —
    /// including the one this very request produces.
    /// Unsupported requests and malformed CONNECT targets must never write a
    /// path to the audit log, whatever the request form.
    #[test]
    fn proxy_log_redacts_unsupported_and_bad_connect_paths() {
        require_localhost_tcp!();
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("proxy.log");
        let resolver: ResolverFn = Arc::new(|_h: &str, _p: u16| None);
        let proxy = start(ProxyOptions {
            port: 0,
            blocked_file: None,
            allowed_ports: vec![443, 80],
            allow_localhost_ports: Vec::new(),
            allow_localhost_any: false,
            allowed_domains_file: None,
            allowed_domains_initial: Vec::new(),
            extra_allowed_domains: Vec::new(),
            default_allowlist: Vec::new(),
            subscription_blocklist: Vec::new(),
            cli_private_domains: Vec::new(),
            config_private_domains: Vec::new(),
            repo_private_domains: Vec::new(),
            config_file: None,
            log_file: Some(log.clone()),
            log_level: ProxyLogLevel::All,
            timeout: Duration::from_secs(5),
            upstream: None,
            upstream_no_proxy: Vec::new(),
            resolver: Some(resolver),
        })
        .expect("proxy start failed");

        let lines = [
            "GET /s3cretpath?x=1 HTTP/1.1",
            "GET http://127.0.0.1:8080/s3cretpath?x=1 HTTP/1.1",
            "OPTIONS * HTTP/1.1",
            "CONNECT /s3cretpath HTTP/1.1",
            "CONNECT host.example:443/s3cretpath HTTP/1.1",
        ];
        for line in lines {
            let mut conn =
                std::net::TcpStream::connect(format!("127.0.0.1:{}", proxy.port)).unwrap();
            let _ = conn.write_all(format!("{line}\r\nHost: x\r\n\r\n").as_bytes());
            let mut drain = Vec::new();
            let _ = std::io::Read::read_to_end(&mut conn, &mut drain);
        }
        proxy.shutdown();

        let text = std::fs::read_to_string(&log).expect("audit log must exist");
        assert_eq!(text.lines().count(), lines.len(), "one line each: {text:?}");
        assert!(
            !text.contains("s3cretpath"),
            "path reached the log: {text:?}"
        );
    }

    #[test]
    fn proxy_log_sinks_escape_control_characters() {
        require_localhost_tcp!();
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("proxy.log");

        // Resolution always fails: the verdict is deterministic (still logged
        // AND recorded) and no lookup for a control-character host leaves the
        // machine.
        let resolver: ResolverFn = Arc::new(|_h: &str, _p: u16| None);
        let proxy = start(ProxyOptions {
            port: 0,
            blocked_file: None,
            allowed_ports: vec![443, 80],
            allow_localhost_ports: Vec::new(),
            allow_localhost_any: false,
            allowed_domains_file: None,
            allowed_domains_initial: Vec::new(),
            extra_allowed_domains: Vec::new(),
            default_allowlist: Vec::new(),
            subscription_blocklist: Vec::new(),
            cli_private_domains: Vec::new(),
            config_private_domains: Vec::new(),
            repo_private_domains: Vec::new(),
            config_file: None,
            log_file: Some(log.clone()),
            log_level: ProxyLogLevel::All,
            timeout: Duration::from_secs(5),
            upstream: None,
            upstream_no_proxy: Vec::new(),
            resolver: Some(resolver),
        })
        .expect("proxy start failed");

        // Raw request lines, exactly as a hostile agent would send them.
        let attacks = [
            // ESC and BEL inside the hostname — neither is whitespace, so both
            // survive `lines()` and `split_whitespace()` into `target`.
            "CONNECT evil\x1b[2K\x07.example:443 HTTP/1.1",
            // Line-erase payload: `split_whitespace()` leaves "\x1b[2K" as the
            // target and drops the rest of the line.
            "CONNECT \x1b[2K\rEVIL.example:443 HTTP/1.1",
            // The METHOD is agent-controlled too and is logged (UNSUPPORTED).
            "GE\x1bT http://evil.example/ HTTP/1.1",
        ];
        // Legitimate targets that must pass through the escaping VERBATIM. The
        // guard is only acceptable because it is lossless for real hostnames:
        // swapping `escape_debug` for `escape_default` would mangle the IDN
        // into "m\u{fc}nchen.de" in the terminal, in the audit file, and in
        // the --observe-domains-out allowlist, where it silently stops
        // matching anything. Punycode and the trailing dot are the other two
        // spellings a user can legitimately see.
        let legit = [
            "CONNECT münchen.de:443 HTTP/1.1",
            "CONNECT xn--mnchen-3ya.de:443 HTTP/1.1",
            "CONNECT example.com.:443 HTTP/1.1",
        ];
        for line in attacks.iter().chain(legit.iter()) {
            let mut conn =
                std::net::TcpStream::connect(format!("127.0.0.1:{}", proxy.port)).unwrap();
            // One write: see `proxy_connect`.
            let _ = conn.write_all(format!("{line}\r\nHost: x\r\n\r\n").as_bytes());
            let mut drain = Vec::new();
            let _ = std::io::Read::read_to_end(&mut conn, &mut drain);
        }

        let observed = proxy.observed_domains();
        proxy.shutdown();

        let bytes = std::fs::read(&log).expect("audit log must exist");
        let text = String::from_utf8(bytes.clone()).expect("audit log must stay UTF-8");
        assert_eq!(
            text.lines().count(),
            attacks.len() + legit.len(),
            "one audit line per request: {text:?}"
        );
        let raw: Vec<u8> = bytes
            .iter()
            .copied()
            .filter(|b| (*b < 0x20 && *b != b'\n') || *b == 0x7f)
            .collect();
        assert!(
            raw.is_empty(),
            "control characters reached the --proxy-log audit file: {raw:?} in {text:?}"
        );
        assert!(
            text.contains("\\u{1b}"),
            "the escape attempt must survive in the log as evidence, \
             not be silently stripped: {text:?}"
        );

        for o in &observed {
            assert!(
                !o.host.chars().any(char::is_control),
                "control characters reached the observed-domain set that \
                 --observe-domains-out writes as an allowlist: {:?}",
                o.host
            );
        }
        assert!(
            observed.iter().any(|o| o.host.contains("\\u{1b}")),
            "the hostile targets must still be recorded, escaped: {observed:?}"
        );

        // Lossless for legitimate hostnames: UTF-8 IDN, punycode and the
        // trailing-dot form all survive both sinks byte-for-byte (the observed
        // set additionally lowercases and strips the trailing dot, which is
        // `normalize_hostname`'s long-standing job, not the escaping's).
        for host in [
            "münchen.de:443",
            "xn--mnchen-3ya.de:443",
            "example.com.:443",
        ] {
            assert!(
                text.contains(host),
                "escaping must not touch a legitimate hostname: {host:?} missing from {text:?}"
            );
        }
        for host in ["münchen.de", "xn--mnchen-3ya.de", "example.com"] {
            assert!(
                observed.iter().any(|o| o.host == host),
                "escaping must not mangle a legitimate hostname in the \
                 --observe-domains-out set: {host:?} missing from {observed:?}"
            );
        }
    }

    fn make_proxy(allow_localhost_ports: Vec<u16>, allow_localhost_any: bool) -> ProxyHandle {
        make_proxy_with_resolver(allow_localhost_ports, allow_localhost_any, None)
    }

    /// Start a proxy with an optional injected DNS resolver.
    /// Pass `Some(f)` to override DNS resolution in tests (e.g. to simulate
    /// DNS rebinding where `evil.localhost` resolves to `169.254.169.254`).
    fn make_proxy_with_resolver(
        allow_localhost_ports: Vec<u16>,
        allow_localhost_any: bool,
        resolver: Option<ResolverFn>,
    ) -> ProxyHandle {
        let blocked = PathBuf::from("/dev/null");
        start(ProxyOptions {
            port: 0,
            blocked_file: Some(blocked),
            allowed_ports: vec![443, 80],
            allow_localhost_ports,
            allow_localhost_any,
            allowed_domains_file: None,
            allowed_domains_initial: Vec::new(),
            extra_allowed_domains: Vec::new(),
            default_allowlist: Vec::new(),
            subscription_blocklist: Vec::new(),
            cli_private_domains: Vec::new(),
            config_private_domains: Vec::new(),
            repo_private_domains: Vec::new(),
            config_file: None,
            log_file: None,
            log_level: ProxyLogLevel::None,
            timeout: Duration::from_mins(1),
            upstream: None,
            upstream_no_proxy: Vec::new(),
            resolver,
        })
        .expect("proxy start failed")
    }

    #[test]
    fn proxy_connect_localhost_blocked_without_allow() {
        require_localhost_tcp!();
        // Start a real listener so the proxy can actually resolve the target.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let proxy = make_proxy(vec![], false);
        let status = proxy_connect(proxy.port, &format!("localhost:{port}"));
        proxy.shutdown();
        drop(listener);

        assert!(
            status.contains("403"),
            "CONNECT to localhost should be blocked without --allow-localhost; got: {status:?}"
        );
    }

    #[test]
    fn proxy_connect_localhost_allowed_with_specific_port() {
        require_localhost_tcp!();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        // Accept the one connection so CONNECT doesn't hang waiting for TCP handshake.
        let handle = std::thread::spawn(move || {
            listener.accept().ok();
        });

        // Force IPv4 resolution: on macOS, `localhost` may resolve to ::1 first,
        // which fails to connect to our IPv4-only listener. The injected resolver
        // pins localhost → 127.0.0.1 so we test proxy allow-logic, not DNS order.
        let loopback_v4: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let resolver: ResolverFn =
            Arc::new(move |_host: &str, p: u16| Some(std::net::SocketAddr::new(loopback_v4, p)));
        let proxy = make_proxy_with_resolver(vec![port], false, Some(resolver));
        let status = proxy_connect(proxy.port, &format!("localhost:{port}"));
        proxy.shutdown();
        // Fallback connect so the accept thread unblocks if proxy didn't reach it.
        let _ = std::net::TcpStream::connect(("127.0.0.1", port));
        handle.join().ok();

        assert!(
            status.contains("200"),
            "CONNECT to localhost:{port} should succeed with --allow-localhost {port}; got: {status:?}"
        );
    }

    #[test]
    fn proxy_connect_localhost_other_port_still_blocked() {
        require_localhost_tcp!();
        let listener1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let allowed_port = listener1.local_addr().unwrap().port();
        let listener2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let blocked_port = listener2.local_addr().unwrap().port();

        let proxy = make_proxy(vec![allowed_port], false);
        let status = proxy_connect(proxy.port, &format!("localhost:{blocked_port}"));
        proxy.shutdown();
        drop(listener1);
        drop(listener2);

        assert!(
            status.contains("403"),
            "CONNECT to localhost:{blocked_port} should be blocked when only {allowed_port} is allowed; got: {status:?}"
        );
    }

    #[test]
    fn proxy_connect_localhost_any_opens_all_ports() {
        require_localhost_tcp!();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let handle = std::thread::spawn(move || {
            listener.accept().ok();
        });

        // Force IPv4 resolution (same macOS ::1-first issue as the test above).
        let loopback_v4: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let resolver: ResolverFn =
            Arc::new(move |_host: &str, p: u16| Some(std::net::SocketAddr::new(loopback_v4, p)));
        let proxy = make_proxy_with_resolver(vec![], true, Some(resolver));
        let status = proxy_connect(proxy.port, &format!("localhost:{port}"));
        proxy.shutdown();
        let _ = std::net::TcpStream::connect(("127.0.0.1", port));
        handle.join().ok();

        assert!(
            status.contains("200"),
            "CONNECT to localhost:{port} should succeed with --allow-localhost-any; got: {status:?}"
        );
    }

    /// Regression guard for the DNS rebinding fix:
    /// The post-DNS private-IP check must use `socket_addr.ip().is_loopback()`, NOT
    /// `localhost_connect_allowed` (which is derived from the hostname pre-DNS).
    ///
    /// Attack: `CONNECT evil.localhost:PORT` where `evil.localhost` resolves to
    /// `169.254.169.254` (cloud IMDS) or `10.x.x.x` (internal).  The hostname
    /// `*.localhost` would set `localhost_connect_allowed = true`, bypassing the
    /// guard entirely with the old condition `&& !localhost_connect_allowed`.
    ///
    /// With the fix (`&& !socket_addr.ip().is_loopback()`), the resolved IP is
    /// always verified — a private non-loopback IP is blocked regardless of hostname.
    ///
    /// We can't fake DNS in a unit test, but we can assert the IP-level invariants
    /// that the fix relies on.
    ///
    /// With the injectable resolver (`make_proxy_with_resolver`), we CAN now simulate
    /// the full DNS rebinding path: the proxy receives `CONNECT evil.localhost:8080`,
    /// the injected resolver returns `169.254.169.254`, and we verify the proxy blocks it.
    #[test]
    fn post_dns_check_uses_is_loopback_not_hostname_pattern() {
        // cloud IMDS and internal IPs are private but NOT loopback
        let imds: std::net::IpAddr = "169.254.169.254".parse().unwrap();
        let internal: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        let loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let loopback6: std::net::IpAddr = "::1".parse().unwrap();

        // All four are caught by is_private_ip (the outer condition)
        assert!(is_private_ip(&imds), "IMDS must be private");
        assert!(is_private_ip(&internal), "RFC1918 must be private");
        assert!(is_private_ip(&loopback), "loopback must be private");
        assert!(is_private_ip(&loopback6), "IPv6 loopback must be private");

        // Only true loopback passes is_loopback() — the guard the fix uses
        assert!(!imds.is_loopback(), "IMDS must not be loopback");
        assert!(!internal.is_loopback(), "RFC1918 must not be loopback");
        assert!(loopback.is_loopback(), "127.0.0.1 must be loopback");
        assert!(loopback6.is_loopback(), "::1 must be loopback");
    }

    /// Full proxy-level DNS rebinding test using the injectable resolver.
    ///
    /// This test WOULD HAVE FAILED with the old `&& !localhost_connect_allowed`
    /// condition and PASSES with the fixed `&& !socket_addr.ip().is_loopback()`.
    ///
    /// Scenario: agent sends `CONNECT evil.localhost:8080` to the proxy.
    /// The hostname matches `*.localhost`, so `localhost_connect_allowed = true`.
    /// The injected resolver returns `169.254.169.254` (cloud IMDS).
    /// The proxy must block this despite `localhost_connect_allowed` being set,
    /// because the resolved IP is not loopback.
    #[test]
    fn proxy_blocks_dns_rebinding_evil_localhost_to_imds() {
        require_localhost_tcp!();

        let imds_addr: std::net::IpAddr = "169.254.169.254".parse().unwrap();

        // Inject a resolver that maps evil.localhost → 169.254.169.254 (cloud IMDS)
        let resolver: ResolverFn = Arc::new(move |host: &str, port: u16| {
            if host == "evil.localhost" {
                Some(std::net::SocketAddr::new(imds_addr, port))
            } else {
                // Fall back to real resolution for other hosts
                format!("{host}:{port}")
                    .to_socket_addrs()
                    .ok()
                    .and_then(|mut a| a.next())
            }
        });

        // Port 8080 is explicitly "opened" via allow_localhost_ports.
        // With the old code, this would cause the proxy to forward CONNECT to IMDS.
        let proxy = make_proxy_with_resolver(vec![8080], false, Some(resolver));
        let status = proxy_connect(proxy.port, "evil.localhost:8080");
        proxy.shutdown();

        assert!(
            status.contains("403"),
            "DNS rebinding: evil.localhost:8080 resolves to 169.254.169.254 — must block even though port 8080 is in allow_localhost_ports; got: {status:?}"
        );
    }

    // #126 Tier 2: the old `allow_private_domains_bypasses_private_ip_check`
    // unit test re-implemented the guard's boolean expression with constants and
    // never drove `handle_connect`, so deleting the real SSRF/private-IP guard
    // left it green. These two tests exercise the ACTUAL guard end-to-end through
    // the proxy with an injected resolver that maps a public-looking hostname onto
    // a private (RFC1918) IP — DNS rebinding — proving the resolved-IP block fires
    // and that `allow_private_domains` (and only it) is what lifts the block.

    /// A domain that resolves to a private IP and is NOT allow-listed must be
    /// blocked with 403 "Resolved to private IP". Deleting the `is_private_ip`
    /// guard makes the proxy forward the CONNECT instead → this turns red.
    #[test]
    fn proxy_blocks_private_ip_resolution_when_not_allowlisted() {
        require_localhost_tcp!();

        let private_addr: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        // `corp.internal` is not an IP literal and not *.localhost/*.local, so it
        // passes the pre-DNS `is_private_hostname` fast path and reaches the
        // resolved-IP guard — the code under test.
        let resolver: ResolverFn = Arc::new(move |host: &str, port: u16| {
            if host == "corp.internal" {
                Some(std::net::SocketAddr::new(private_addr, port))
            } else {
                None
            }
        });

        let proxy = start(ProxyOptions {
            port: 0,
            blocked_file: None,
            allowed_ports: vec![443, 80],
            allow_localhost_ports: vec![],
            allow_localhost_any: false,
            allowed_domains_file: None,
            allowed_domains_initial: Vec::new(),
            extra_allowed_domains: Vec::new(),
            default_allowlist: Vec::new(),
            subscription_blocklist: Vec::new(),
            cli_private_domains: Vec::new(), // NOT allow-listed
            config_private_domains: Vec::new(),
            repo_private_domains: Vec::new(),
            config_file: None,
            log_file: None,
            log_level: ProxyLogLevel::None,
            timeout: Duration::from_mins(1),
            resolver: Some(resolver),
            upstream: None,
            upstream_no_proxy: Vec::new(),
        })
        .expect("proxy start failed");

        let status = proxy_connect(proxy.port, "corp.internal:443");
        proxy.shutdown();

        assert!(
            status.contains("403"),
            "corp.internal resolves to 10.0.0.1 (private) and is not allow-listed — \
             the resolved-IP guard must block it with 403; got: {status:?}"
        );
    }

    /// The same domain→private-IP mapping, but WITH the domain in
    /// `allow_private_domains`, must bypass the private-IP block. We resolve to a
    /// reserved/unroutable private IP so the (now-permitted) upstream connect
    /// fails fast with 502 rather than the 403 the guard would have produced —
    /// proving the allow-list, and only the allow-list, changed the decision.
    #[test]
    fn proxy_allowlist_bypasses_private_ip_block() {
        require_localhost_tcp!();

        // 0.0.0.0 is the unspecified address → is_private_ip() == true
        // (is_unspecified). We assert only that the block was LIFTED (no 403);
        // we deliberately do NOT assert the downstream connect outcome, because
        // it is environment-dependent: connect(0.0.0.0) is refused on macOS but
        // on Linux is treated as 127.0.0.1, which may connect successfully if a
        // loopback listener happens to be running (the linux CI job runs a
        // :443 listener for the proxy-forced enforcement test). The security
        // property under test — allow_private_domains flips the decision — is
        // proven by "not 403" here paired with the sibling test that returns 403
        // for the same IP without the allow-list.
        let private_addr: std::net::IpAddr = "0.0.0.0".parse().unwrap();
        let resolver: ResolverFn = Arc::new(move |host: &str, port: u16| {
            if host == "corp.internal" {
                Some(std::net::SocketAddr::new(private_addr, port))
            } else {
                None
            }
        });

        let proxy = start(ProxyOptions {
            port: 0,
            blocked_file: None,
            allowed_ports: vec![443, 80],
            allow_localhost_ports: vec![],
            allow_localhost_any: false,
            allowed_domains_file: None,
            allowed_domains_initial: Vec::new(),
            extra_allowed_domains: Vec::new(),
            default_allowlist: Vec::new(),
            subscription_blocklist: Vec::new(),
            cli_private_domains: vec!["corp.internal".to_string()], // allow-listed
            config_private_domains: Vec::new(),
            repo_private_domains: Vec::new(),
            config_file: None,
            log_file: None,
            log_level: ProxyLogLevel::None,
            timeout: Duration::from_mins(1),
            resolver: Some(resolver),
            upstream: None,
            upstream_no_proxy: Vec::new(),
        })
        .expect("proxy start failed");

        let status = proxy_connect(proxy.port, "corp.internal:443");
        proxy.shutdown();

        // The guard was bypassed: the proxy did NOT return the private-IP 403 and
        // proceeded past the block. (Sibling test proxy_blocks_private_ip_...
        // returns 403 for the same IP without the allow-list, so "not 403" is the
        // differential that proves the allow-list, and only the allow-list,
        // flipped the decision.)
        assert!(
            !status.contains("403"),
            "allow_private_domains must lift the private-IP block for corp.internal; got: {status:?}"
        );
    }

    /// Verify that legitimate localhost still works when --allow-localhost is set.
    /// This is the positive counterpart to proxy_blocks_dns_rebinding_evil_localhost_to_imds:
    /// real localhost resolves to 127.0.0.1, which is_loopback() = true → allowed.
    ///
    /// Uses an injected resolver to pin localhost → 127.0.0.1 so the test is stable
    /// on macOS where getaddrinfo("localhost") returns ::1 first.
    #[test]
    fn proxy_allows_real_localhost_with_allow_localhost() {
        require_localhost_tcp!();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let handle = std::thread::spawn(move || {
            listener.accept().ok();
        });

        let loopback_v4: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let resolver: ResolverFn =
            Arc::new(move |_host: &str, p: u16| Some(std::net::SocketAddr::new(loopback_v4, p)));
        let proxy = make_proxy_with_resolver(vec![port], false, Some(resolver));
        let status = proxy_connect(proxy.port, &format!("localhost:{port}"));
        proxy.shutdown();
        let _ = std::net::TcpStream::connect(("127.0.0.1", port));
        handle.join().ok();

        assert!(
            status.contains("200"),
            "localhost:{port} with allow_localhost must succeed (resolves to 127.0.0.1); got: {status:?}"
        );
    }

    /// Regression test for the *public-IP* DNS-rebinding variant of the localhost
    /// carve-out. The private-IP path is covered by the IMDS test above; this one
    /// pins `evil.localhost` to a public address (which `is_private_ip` does NOT
    /// catch) and asserts the loopback requirement still blocks it.
    #[test]
    fn proxy_blocks_localhost_carveout_to_public_ip() {
        require_localhost_tcp!();

        // 93.184.216.34 (example.com) — a routable public IP, not private/loopback.
        let public_addr: std::net::IpAddr = "93.184.216.34".parse().unwrap();
        let resolver: ResolverFn = Arc::new(move |host: &str, port: u16| {
            if host == "evil.localhost" {
                Some(std::net::SocketAddr::new(public_addr, port))
            } else {
                format!("{host}:{port}")
                    .to_socket_addrs()
                    .ok()
                    .and_then(|mut a| a.next())
            }
        });

        let proxy = make_proxy_with_resolver(vec![8080], false, Some(resolver));
        let status = proxy_connect(proxy.port, "evil.localhost:8080");
        proxy.shutdown();

        assert!(
            status.contains("403"),
            "carve-out: evil.localhost:8080 resolving to a public IP must be blocked (resolved IP is not loopback); got: {status:?}"
        );
    }

    /// Direct unit test of the `resolved_ip_is_blocked` contract after the
    /// localhost-opt-in change: the `localhost_allowed` argument is the
    /// config-level opt-in, and it waives ONLY loopback — never non-loopback
    /// private IPs like RFC1918.
    #[test]
    fn resolved_ip_is_blocked_waives_only_loopback_on_optin() {
        let loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let loopback6: std::net::IpAddr = "::1".parse().unwrap();
        let rfc1918: std::net::IpAddr = "10.0.0.5".parse().unwrap();
        let public: std::net::IpAddr = "93.184.216.34".parse().unwrap();

        // No opt-in: loopback stays blocked (the SSRF-fix default).
        assert!(resolved_ip_is_blocked(&loopback, false, false));
        assert!(resolved_ip_is_blocked(&loopback6, false, false));

        // Opt-in: loopback is waived (v4 and v6).
        assert!(!resolved_ip_is_blocked(&loopback, false, true));
        assert!(!resolved_ip_is_blocked(&loopback6, false, true));

        // Opt-in must NOT open non-loopback private IPs (RFC1918).
        assert!(resolved_ip_is_blocked(&rfc1918, false, true));
        assert!(resolved_ip_is_blocked(&rfc1918, false, false));

        // Approved private domain lifts the block for the non-loopback private IP.
        assert!(!resolved_ip_is_blocked(&rfc1918, true, false));

        // Public IPs are never private → never blocked here regardless of flags.
        assert!(!resolved_ip_is_blocked(&public, false, false));
    }

    /// The localhost opt-in must be honored for a loopback-ALIASING DNS name
    /// (e.g. `lvh.me`) that does NOT literally spell "localhost". Before the fix,
    /// `resolved_ip_is_blocked` was gated on the hostname-literal flag, so such a
    /// name resolving to 127.0.0.1 was over-blocked even with `--allow-localhost-any`.
    ///
    /// CONNECT `lvh.me:443` (443 is in the general allowed_ports, so it clears the
    /// port policy), resolver pins `lvh.me` → the loopback listener. With the fix
    /// (`localhost_opt_in` passed to `resolved_ip_is_blocked`) this is ALLOWED.
    #[test]
    fn proxy_allows_loopback_aliasing_name_with_localhost_optin() {
        require_localhost_tcp!();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listen_port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            listener.accept().ok();
        });

        let loopback_addr = std::net::SocketAddr::new("127.0.0.1".parse().unwrap(), listen_port);
        let resolver: ResolverFn = Arc::new(move |host: &str, _port: u16| {
            if host == "lvh.me" {
                Some(loopback_addr)
            } else {
                None
            }
        });

        // allow_localhost_any = true (config-level opt-in), no hostname literal.
        let proxy = make_proxy_with_resolver(vec![], true, Some(resolver));
        let status = proxy_connect(proxy.port, "lvh.me:443");
        proxy.shutdown();
        let _ = std::net::TcpStream::connect(("127.0.0.1", listen_port));
        handle.join().ok();

        assert!(
            status.contains("200"),
            "lvh.me:443 resolving to loopback must be ALLOWED with --allow-localhost-any \
             even though the name isn't literally 'localhost'; got: {status:?}"
        );
    }

    /// The no-opt-in default stays fail-closed regardless of the hostname: a
    /// loopback-aliasing name resolving to 127.0.0.1 is BLOCKED when the user did
    /// not opt into localhost. Preserves the loopback SSRF fix.
    #[test]
    fn proxy_blocks_loopback_aliasing_name_without_optin() {
        require_localhost_tcp!();

        let loopback_addr = std::net::SocketAddr::new("127.0.0.1".parse().unwrap(), 443);
        let resolver: ResolverFn = Arc::new(move |host: &str, _port: u16| {
            if host == "lvh.me" {
                Some(loopback_addr)
            } else {
                None
            }
        });

        // No localhost opt-in at all.
        let proxy = make_proxy_with_resolver(vec![], false, Some(resolver));
        let status = proxy_connect(proxy.port, "lvh.me:443");
        proxy.shutdown();

        assert!(
            status.contains("403"),
            "lvh.me:443 resolving to loopback must be BLOCKED without any localhost opt-in; got: {status:?}"
        );
    }

    /// The localhost opt-in must NOT open non-loopback private IPs (RFC1918):
    /// `--allow-localhost-any` waives loopback only, never 10.0.0.0/8 etc.
    /// `corp.internal` (not allow-listed) resolving to 10.0.0.5 must stay BLOCKED
    /// even with `allow_localhost_any = true`.
    #[test]
    fn proxy_localhost_optin_does_not_open_rfc1918() {
        require_localhost_tcp!();

        let private_addr = std::net::SocketAddr::new("10.0.0.5".parse().unwrap(), 443);
        let resolver: ResolverFn = Arc::new(move |host: &str, _port: u16| {
            if host == "corp.internal" {
                Some(private_addr)
            } else {
                None
            }
        });

        // Opt into localhost broadly — must not affect the RFC1918 block.
        let proxy = make_proxy_with_resolver(vec![], true, Some(resolver));
        let status = proxy_connect(proxy.port, "corp.internal:443");
        proxy.shutdown();

        assert!(
            status.contains("403"),
            "corp.internal → 10.0.0.5 (RFC1918, not allow-listed) must stay BLOCKED even with \
             --allow-localhost-any; localhost opt-in must not open private networks; got: {status:?}"
        );
    }

    // ── Upstream proxy chaining ──────────────────────────────────────────

    #[test]
    fn base64_encode_known_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"a"), "YQ==");
        assert_eq!(base64_encode(b"ab"), "YWI=");
        assert_eq!(base64_encode(b"abc"), "YWJj");
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
    }

    #[test]
    fn upstream_parse_host_and_port_with_scheme() {
        let up = UpstreamProxy::parse("http://corp-proxy.example.com:8080").unwrap();
        assert_eq!(up.host, "corp-proxy.example.com");
        assert_eq!(up.port, 8080);
        assert_eq!(up.proxy_authorization, None);
    }

    #[test]
    fn upstream_parse_host_and_port_without_scheme() {
        let up = UpstreamProxy::parse("corp-proxy.example.com:3128").unwrap();
        assert_eq!(up.host, "corp-proxy.example.com");
        assert_eq!(up.port, 3128);
        assert_eq!(up.proxy_authorization, None);
    }

    #[test]
    fn upstream_parse_with_userinfo_sets_basic_auth() {
        let up = UpstreamProxy::parse("http://user:pass@proxy.example.com:8080").unwrap();
        assert_eq!(up.host, "proxy.example.com");
        assert_eq!(up.port, 8080);
        // base64("user:pass") == "dXNlcjpwYXNz"
        assert_eq!(up.proxy_authorization.as_deref(), Some("dXNlcjpwYXNz"));
    }

    #[test]
    fn upstream_parse_rejects_https_scheme() {
        let err = UpstreamProxy::parse("https://proxy.example.com:8080").unwrap_err();
        assert!(err.contains("unsupported"), "got: {err}");
    }

    #[test]
    fn upstream_parse_rejects_missing_port() {
        assert!(UpstreamProxy::parse("http://proxy.example.com").is_err());
        assert!(UpstreamProxy::parse("proxy.example.com").is_err());
    }

    #[test]
    fn upstream_parse_rejects_path_and_empty_and_zero_port() {
        assert!(UpstreamProxy::parse("http://proxy.example.com:8080/foo").is_err());
        assert!(UpstreamProxy::parse("").is_err());
        assert!(UpstreamProxy::parse("http://proxy.example.com:0").is_err());
    }

    #[test]
    fn upstream_debug_redacts_credential() {
        let up = UpstreamProxy::parse("http://alice:s3cr3tpw@corp.example.com:8080").unwrap();
        let cred = up
            .proxy_authorization
            .clone()
            .expect("credential should be present");
        let shown = format!("{up:?}");
        // Neither the base64 credential nor the raw password may ever appear.
        assert!(
            !shown.contains(&cred),
            "Debug leaked the base64 credential: {shown}"
        );
        assert!(
            !shown.contains("s3cr3tpw"),
            "Debug leaked the raw password: {shown}"
        );
        // The host is safe and useful, and the secret is shown as a marker only.
        assert!(
            shown.contains("corp.example.com"),
            "Debug missing host: {shown}"
        );
        assert!(
            shown.contains("<redacted>"),
            "Debug should mark the secret: {shown}"
        );
        // With no credentials, the field is rendered as None.
        let noauth = UpstreamProxy::parse("http://corp.example.com:8080").unwrap();
        assert!(format!("{noauth:?}").contains("proxy_authorization: None"));
    }

    #[test]
    fn upstream_parse_bracketed_ipv6_strips_brackets_and_keeps_port() {
        let up = UpstreamProxy::parse("http://[::1]:3128").unwrap();
        assert_eq!(up.host, "::1");
        assert_eq!(up.port, 3128);
        // The upstream connect target must be a valid socket address, i.e. the
        // brackets are restored for the IPv6 literal.
        let addr = up.socket_addr();
        assert_eq!(addr, "[::1]:3128");
        assert!(
            addr.parse::<std::net::SocketAddr>().is_ok(),
            "connect target must be a valid socket addr: {addr}"
        );
    }

    #[test]
    fn upstream_parse_ipv4_host_and_port_unchanged() {
        let up = UpstreamProxy::parse("http://host:8080").unwrap();
        assert_eq!(up.host, "host");
        assert_eq!(up.port, 8080);
        assert_eq!(up.socket_addr(), "host:8080");
    }

    #[test]
    fn upstream_parse_rejects_unbracketed_ipv6() {
        // `::1:3128` is ambiguous (host vs. port) — must fail closed rather than
        // mis-split on the last ':'.
        assert!(UpstreamProxy::parse("http://::1:3128").is_err());
        assert!(UpstreamProxy::parse("::1:3128").is_err());
    }

    #[test]
    fn upstream_connect_request_has_correct_line_and_host() {
        let up = UpstreamProxy::parse("http://proxy.example.com:8080").unwrap();
        let req = up.connect_request("example.com", 443);
        assert_eq!(
            req,
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
        );
        // No credentials → no Proxy-Authorization header.
        assert!(!req.contains("Proxy-Authorization"));
    }

    #[test]
    fn upstream_connect_request_includes_proxy_authorization_when_userinfo() {
        let up = UpstreamProxy::parse("http://user:pass@proxy.example.com:8080").unwrap();
        let req = up.connect_request("example.com", 443);
        assert_eq!(
            req,
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\
             Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"
        );
    }

    #[test]
    fn consume_until_header_end_handles_many_blank_lines_without_panic() {
        use std::io::Write as _;
        require_localhost_tcp!();
        // A hostile/broken upstream sends thousands of blank lines. This must
        // not overflow the newline counter or panic; the header block ends at
        // the first blank line and the call returns cleanly.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let writer = std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.write_all("\r\n".repeat(10_000).as_bytes());
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
        });
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let res = consume_until_header_end(&mut client, None);
        assert!(res.is_ok(), "expected clean handling, got {res:?}");
        writer.join().ok();
    }

    #[test]
    fn consume_until_header_end_rejects_oversized_header_block() {
        use std::io::Write as _;
        require_localhost_tcp!();
        // An upstream that streams a header block with no terminating blank
        // line larger than the cap must be rejected (not read unbounded / hang).
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let writer = std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.write_all(&vec![b'A'; 70_000]);
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
        });
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let err = consume_until_header_end(&mut client, None)
            .expect_err("oversized header block should be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        writer.join().ok();
    }

    #[test]
    fn redact_upstream_url_masks_password_keeps_username_and_host() {
        let shown = redact_upstream_url("http://alice:s3cret@corp.example.com:8080");
        assert_eq!(shown, "http://alice:***@corp.example.com:8080");
        // The secret must never survive redaction; the host:port must.
        assert!(!shown.contains("s3cret"));
        assert!(shown.contains("corp.example.com:8080"));
    }

    #[test]
    fn redact_upstream_url_without_userinfo_is_unchanged() {
        assert_eq!(
            redact_upstream_url("http://corp.example.com:8080"),
            "http://corp.example.com:8080"
        );
        // Bare host:port (no scheme, no userinfo) is likewise untouched.
        assert_eq!(
            redact_upstream_url("corp.example.com:3128"),
            "corp.example.com:3128"
        );
    }

    #[test]
    fn redact_upstream_url_hides_lone_userinfo_token() {
        // A userinfo with no ':' could itself be a bearer-style token, so the
        // whole thing is hidden rather than shown as a bare "username".
        assert_eq!(
            redact_upstream_url("http://tok3n@corp.example.com:8080"),
            "http://***@corp.example.com:8080"
        );
        // Also handled without a scheme.
        assert_eq!(
            redact_upstream_url("tok3n@corp.example.com:8080"),
            "***@corp.example.com:8080"
        );
    }

    /// Build a proxy that forwards through `upstream`, optionally with a
    /// blocklist file. Timeout kept short so the tests fail fast rather than
    /// hang if something is wrong.
    pub(crate) fn make_proxy_with_upstream(
        upstream: UpstreamProxy,
        blocked_file: PathBuf,
    ) -> ProxyHandle {
        start(ProxyOptions {
            port: 0,
            blocked_file: Some(blocked_file),
            allowed_ports: vec![443, 80],
            allow_localhost_ports: Vec::new(),
            allow_localhost_any: false,
            allowed_domains_file: None,
            allowed_domains_initial: Vec::new(),
            extra_allowed_domains: Vec::new(),
            default_allowlist: Vec::new(),
            subscription_blocklist: Vec::new(),
            cli_private_domains: Vec::new(),
            config_private_domains: Vec::new(),
            repo_private_domains: Vec::new(),
            config_file: None,
            log_file: None,
            log_level: ProxyLogLevel::None,
            timeout: Duration::from_secs(5),
            upstream: Some(upstream),
            upstream_no_proxy: Vec::new(),
            resolver: Some(public_resolver()),
        })
        .expect("proxy start failed")
    }

    /// A minimal fake upstream CONNECT proxy. Accepts connections, records the
    /// CONNECT request line it received, replies `200`, and then echoes any
    /// tunnelled bytes back. `contacted` flips true the moment a connection is
    /// accepted — used to prove cplt does NOT reach the upstream for a blocked
    /// target.
    struct FakeUpstream {
        port: u16,
        contacted: Arc<std::sync::atomic::AtomicBool>,
        last_connect_line: Arc<Mutex<Option<String>>>,
        shutdown: Arc<std::sync::atomic::AtomicBool>,
    }

    fn spawn_fake_upstream() -> FakeUpstream {
        use std::io::{BufRead as _, BufReader, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).ok();
        let port = listener.local_addr().unwrap().port();
        let contacted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let last_connect_line = Arc::new(Mutex::new(None));
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let c = contacted.clone();
        let l = last_connect_line.clone();
        let s = shutdown.clone();
        std::thread::spawn(move || {
            loop {
                if s.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                let stream = match listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(_) => continue,
                };
                c.store(true, std::sync::atomic::Ordering::SeqCst);
                let l2 = l.clone();
                std::thread::spawn(move || {
                    stream.set_nonblocking(false).ok();
                    let mut writer = stream.try_clone().unwrap();
                    let mut reader = BufReader::new(stream);
                    // Read the request header block, capturing the first line.
                    let mut first_line = String::new();
                    reader.read_line(&mut first_line).ok();
                    *l2.lock().unwrap() = Some(first_line.trim_end().to_string());
                    // Drain the rest of the header block.
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line) {
                            Ok(0) => return,
                            Ok(_) if line == "\r\n" || line == "\n" => break,
                            Ok(_) => {}
                            Err(_) => return,
                        }
                    }
                    writer
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .ok();
                    // Echo tunnelled bytes back to the client.
                    let mut buf = [0u8; 1024];
                    loop {
                        match reader.get_mut().read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if writer.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        FakeUpstream {
            port,
            contacted,
            last_connect_line,
            shutdown,
        }
    }

    /// End-to-end: cplt forwards an allowed CONNECT through the upstream proxy,
    /// the upstream sees the *real target* (not the upstream address), and the
    /// tunnel carries bytes both ways.
    #[test]
    fn proxy_forwards_allowed_connect_through_upstream() {
        use std::io::{BufRead as _, BufReader, Read as _, Write as _};
        require_localhost_tcp!();

        let upstream_srv = spawn_fake_upstream();
        let upstream =
            UpstreamProxy::parse(&format!("http://127.0.0.1:{}", upstream_srv.port)).unwrap();
        let proxy = make_proxy_with_upstream(upstream, PathBuf::from("/dev/null"));

        // Open a raw CONNECT to cplt for an allowed public target.
        let mut conn = std::net::TcpStream::connect(format!("127.0.0.1:{}", proxy.port)).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(5))).ok();
        write!(
            conn,
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
        )
        .unwrap();

        let mut reader = BufReader::new(conn.try_clone().unwrap());
        let mut status = String::new();
        reader.read_line(&mut status).unwrap();
        assert!(
            status.contains("200"),
            "cplt should return 200 once upstream tunnel is up; got: {status:?}"
        );
        // Consume cplt's response header terminator (blank line).
        let mut blank = String::new();
        reader.read_line(&mut blank).ok();

        // The tunnel is live: send bytes, expect the fake upstream to echo them.
        conn.write_all(b"ping").unwrap();
        let mut echo = [0u8; 4];
        reader.get_mut().read_exact(&mut echo).unwrap();
        assert_eq!(
            &echo, b"ping",
            "tunnelled bytes should round-trip via upstream"
        );

        // The upstream must have been asked to reach the REAL target.
        let line = upstream_srv.last_connect_line.lock().unwrap().clone();
        assert_eq!(line.as_deref(), Some("CONNECT example.com:443 HTTP/1.1"));

        proxy.shutdown();
        upstream_srv
            .shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Security invariant: a blocklisted target is rejected by cplt BEFORE the
    /// upstream proxy is ever contacted. The upstream must never see a request
    /// cplt's policy would block.
    #[test]
    fn proxy_blocks_domain_before_contacting_upstream() {
        require_localhost_tcp!();

        let dir = test_dir("upstream-blocked");
        let blocked = dir.join("blocked.txt");
        std::fs::write(&blocked, "blocked.example.com\n").unwrap();

        let upstream_srv = spawn_fake_upstream();
        let upstream =
            UpstreamProxy::parse(&format!("http://127.0.0.1:{}", upstream_srv.port)).unwrap();
        let proxy = make_proxy_with_upstream(upstream, blocked);

        let status = proxy_connect(proxy.port, "blocked.example.com:443");
        assert!(
            status.contains("403"),
            "blocked domain must be rejected; got: {status:?}"
        );

        // Give any (erroneous) upstream connect a chance to land, then assert
        // the upstream was NEVER contacted for the blocked target.
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !upstream_srv
                .contacted
                .load(std::sync::atomic::Ordering::SeqCst),
            "upstream proxy must NOT be contacted for a blocked domain"
        );

        proxy.shutdown();
        upstream_srv
            .shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Flexible upstream-proxy builder for the policy-ordering tests: lets each
    /// test vary the allowed ports, allowlist file, private-domain allowlist,
    /// and injected resolver while forwarding through `upstream`.
    #[allow(clippy::too_many_arguments)]
    fn make_proxy_with_upstream_opts(
        upstream: UpstreamProxy,
        blocked_file: PathBuf,
        allowed_ports: Vec<u16>,
        allowed_domains_file: Option<PathBuf>,
        cli_private_domains: Vec<String>,
        resolver: Option<ResolverFn>,
    ) -> ProxyHandle {
        start(ProxyOptions {
            port: 0,
            blocked_file: Some(blocked_file),
            allowed_ports,
            allow_localhost_ports: Vec::new(),
            allow_localhost_any: false,
            allowed_domains_file,
            allowed_domains_initial: Vec::new(),
            extra_allowed_domains: Vec::new(),
            default_allowlist: Vec::new(),
            subscription_blocklist: Vec::new(),
            cli_private_domains,
            config_private_domains: Vec::new(),
            repo_private_domains: Vec::new(),
            config_file: None,
            log_file: None,
            log_level: ProxyLogLevel::None,
            timeout: Duration::from_secs(5),
            upstream: Some(upstream),
            upstream_no_proxy: Vec::new(),
            resolver,
        })
        .expect("proxy start failed")
    }

    /// How a broken fake upstream should misbehave after accepting a connection.
    #[derive(Clone, Copy)]
    enum BrokenUpstream {
        /// Reply with a non-2xx CONNECT status (upstream refuses the tunnel).
        Refuse403,
        /// Accept the connection then close immediately without any reply.
        CloseEarly,
    }

    /// Spawn a fake upstream that always fails the CONNECT — used to prove cplt
    /// surfaces a clean 502 (and does not hang) when the upstream refuses or
    /// disappears. Returns (port, shutdown flag).
    fn spawn_broken_upstream(mode: BrokenUpstream) -> (u16, Arc<std::sync::atomic::AtomicBool>) {
        use std::io::Write as _;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).ok();
        let port = listener.local_addr().unwrap().port();
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s = shutdown.clone();
        std::thread::spawn(move || {
            loop {
                if s.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                match listener.accept() {
                    Ok((mut stream, _)) => match mode {
                        BrokenUpstream::Refuse403 => {
                            stream.set_nonblocking(false).ok();
                            let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n");
                            // Drop the stream — tunnel never established.
                        }
                        BrokenUpstream::CloseEarly => {
                            // Drop immediately without replying.
                            drop(stream);
                        }
                    },
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => {}
                }
            }
        });
        (port, shutdown)
    }

    /// Security invariant (Finding 3a): a fail-closed allowlist rejects a target
    /// BEFORE the upstream proxy is contacted. The allowlist gate must run ahead
    /// of forwarding, exactly as the blocklist gate does.
    #[test]
    fn dial_failures_classify_and_name_the_fix() {
        use std::io::ErrorKind as K;
        assert_eq!(DialFailure::classify(K::TimedOut), DialFailure::Timeout);
        assert_eq!(
            DialFailure::classify(K::ConnectionRefused),
            DialFailure::Refused
        );
        assert_eq!(
            DialFailure::classify(K::ConnectionReset),
            DialFailure::Reset
        );
        assert_eq!(
            DialFailure::classify(K::PermissionDenied),
            DialFailure::Denied
        );
        assert_eq!(
            DialFailure::classify(K::HostUnreachable),
            DialFailure::NoRoute
        );
        assert_eq!(
            DialFailure::classify(K::NetworkUnreachable),
            DialFailure::NoRoute
        );
        assert_eq!(DialFailure::classify(K::Other), DialFailure::Other);

        let hint = dial_failure_hint("evil\n.example", DialFailure::Timeout);
        assert!(
            !hint.contains('\n'),
            "agent-controlled host must be escaped: {hint}"
        );
        for needle in [
            "connection timed out",
            "not a cplt policy block",
            "Little Snitch",
            "cplt doctor",
        ] {
            assert!(hint.contains(needle), "{needle}: {hint}");
        }
        assert!(
            !hint.contains("--no-proxy"),
            "the agent-visible hint must not name protection-disabling flags: {hint}"
        );
        let exe = std::env::current_exe().unwrap().display().to_string();
        assert!(hint.contains(&exe.escape_default().to_string()), "{hint}");

        let resp =
            String::from_utf8(dial_failure_response("h.example", DialFailure::Denied)).unwrap();
        let (head, body) = resp.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 502"));
        assert!(
            head.contains(&format!("Content-Length: {}", body.len())),
            "{resp}"
        );
        assert!(
            body.contains("connect denied by the local system"),
            "{body}"
        );
        // Once per (class, host), capped per session: a dead host repeated
        // cannot silence a later failure on another host.
        let seen = std::sync::Mutex::default();
        assert!(dial_notice_due(&seen, DialFailure::Denied, "dead.example"));
        assert!(!dial_notice_due(&seen, DialFailure::Denied, "dead.example"));
        assert!(dial_notice_due(&seen, DialFailure::Denied, "real.example"));
        assert!(dial_notice_due(&seen, DialFailure::Timeout, "real.example"));
        assert!(
            !dial_notice_due(&seen, DialFailure::Refused, "fourth.example"),
            "capped at DIAL_NOTICE_CAP per session"
        );
        assert!(hint.contains("If other hosts fail too"), "{hint}");
    }

    /// #1130: an allowed target whose dial fails gets a 502 that names the
    /// cause and the fix, and `probe_dial` (doctor, check net) reports the same.
    #[test]
    fn unreachable_upstream_gets_an_explained_502_and_probe_fails() {
        require_localhost_tcp!();
        let dead = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);
        let upstream = UpstreamProxy::parse(&format!("http://127.0.0.1:{dead_port}")).unwrap();

        // An IP literal resolves without DNS: the probe has no injected resolver.
        let err = probe_dial(
            &NetPolicy::default(),
            "203.0.113.7",
            443,
            Some(&upstream),
            &[],
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert!(err.1, "a refused dial is network-level");
        let err = err.0;
        assert!(
            err.contains("connection refused") && err.contains("Little Snitch"),
            "probe must name the refused dial and the firewall hint"
        );

        let proxy = make_proxy_with_upstream_opts(
            upstream,
            PathBuf::from("/dev/null"),
            vec![443],
            None,
            Vec::new(),
            Some(public_resolver()),
        );
        let resp = {
            use std::io::{Read as _, Write as _};
            let mut conn = std::net::TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
            let _ = write!(
                conn,
                "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
            );
            let mut resp = String::new();
            let _ = conn.read_to_string(&mut resp);
            resp
        };
        assert!(resp.starts_with("HTTP/1.1 502"), "expected a 502");
        assert!(
            resp.contains("could not reach 127.0.0.1"),
            "502 must name the upstream"
        );
        assert!(
            resp.contains("connection refused") && resp.contains("allow "),
            "502 must name the cause and the fix"
        );
    }

    /// One-shot fake upstream: answers the first CONNECT with `reply` and
    /// returns the request it read.
    fn canned_upstream(reply: &'static str) -> (UpstreamProxy, std::thread::JoinHandle<String>) {
        use std::io::{BufRead as _, BufReader, Write as _};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut req = String::new();
            while reader.read_line(&mut req).unwrap_or(0) > 2 {}
            let _ = (&stream).write_all(reply.as_bytes());
            req
        });
        let url = format!("http://user:pw@127.0.0.1:{port}");
        (UpstreamProxy::parse(&url).unwrap(), handle)
    }

    /// Review of #1132: through an upstream the probe sends the live proxy's
    /// authenticated CONNECT and needs a 2xx; 407 and other statuses are named
    /// apart and carry no firewall hint.
    #[test]
    fn probe_sends_real_connect_through_upstream() {
        require_localhost_tcp!();
        // #1179: an IP literal resolves without DNS, so a slow resolver on a
        // loaded runner cannot eat the budget before the upstream is dialled.
        let target = "203.0.113.7";
        let policy = NetPolicy::default();
        let probe = |u: &UpstreamProxy| {
            probe_dial(&policy, target, 443, Some(u), &[], Duration::from_secs(2))
        };

        let (u, h) = canned_upstream("HTTP/1.1 200 Connection established\r\n\r\n");
        assert!(probe(&u).is_ok(), "2xx from the upstream must pass");
        let req = h.join().unwrap();
        assert!(
            req.starts_with("CONNECT 203.0.113.7:443 "),
            "wrong CONNECT line"
        );
        assert!(
            req.contains("Proxy-Authorization: Basic "),
            "probe must authenticate like the live proxy"
        );

        let (u, _h) = canned_upstream("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
        let (err, net) = probe(&u).unwrap_err();
        assert!(!net, "a 407 is not network-level");
        assert!(err.contains("407"), "407 must be named");
        assert!(
            !err.contains("Little Snitch"),
            "407 is not a firewall problem"
        );

        let (u, _h) = canned_upstream("HTTP/1.1 403 Forbidden\r\n\r\n");
        let err = probe(&u).unwrap_err().0;
        assert!(err.contains("status 403"), "other statuses must be named");

        // Accepts but never answers: a timeout, not a pass.
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}", silent.local_addr().unwrap().port());
        let err = probe_dial(
            &policy,
            target,
            443,
            Some(&UpstreamProxy::parse(&url).unwrap()),
            &[],
            Duration::from_millis(500),
        )
        .unwrap_err()
        .0;
        assert!(
            err.contains("did not answer"),
            "silent upstream must time out"
        );
    }

    /// Review of #1132: the probe rejects what the live CONNECT path rejects.
    #[test]
    fn probe_rejects_crlf_host_before_resolving() {
        let err = probe_dial(
            &NetPolicy::default(),
            "a.example\r\nX-Evil: 1",
            443,
            None,
            &[],
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(!err.1, "a malformed target is not network-level");
        assert!(
            err.0.contains("not a valid CONNECT target"),
            "malformed host must be refused"
        );
    }

    /// Review of #1132: IPv6 literals get brackets in the upstream CONNECT.
    #[test]
    fn upstream_connect_request_brackets_ipv6() {
        let up = UpstreamProxy::parse("http://proxy.example.com:8080").unwrap();
        let req = up.connect_request("2606:4700:4700::1111", 443);
        assert!(
            req.starts_with("CONNECT [2606:4700:4700::1111]:443 HTTP/1.1\r\nHost: [2606:4700:4700::1111]:443\r\n"),
            "IPv6 authority must be bracketed"
        );
        assert!(
            up.connect_request("[::1]", 443)
                .starts_with("CONNECT [::1]:443 "),
            "already bracketed host must stay single-bracketed"
        );
    }

    /// Review of #1132: a stalled resolver cannot outlast the deadline.
    #[test]
    fn run_until_gives_up_at_the_deadline() {
        let start = Instant::now();
        let r = run_until(Instant::now() + Duration::from_millis(100), || {
            std::thread::sleep(Duration::from_secs(5));
        });
        assert!(r.is_none(), "a stalled task must yield None");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "must return at the deadline"
        );
        assert_eq!(
            run_until(Instant::now() + Duration::from_secs(2), || 7),
            Some(7)
        );
    }

    /// Review of #1132: a slow-drip upstream (one byte a second) must not keep
    /// the probe past its budget; the deadline covers the whole exchange.
    #[test]
    fn probe_upstream_slow_drip_is_bounded_by_budget() {
        require_localhost_tcp!();
        // #1179: IP literal, no DNS inside the budget; see the test above.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            for b in b"HTTP/1.1 200 OK\r\nX-Slow: 1\r\n\r\n" {
                if s.write_all(&[*b]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        });
        let u = UpstreamProxy::parse(&format!("http://127.0.0.1:{port}")).unwrap();
        let start = Instant::now();
        let err = probe_dial(
            &NetPolicy::default(),
            "203.0.113.7",
            443,
            Some(&u),
            &[],
            Duration::from_millis(1500),
        )
        .unwrap_err()
        .0;
        assert!(
            start.elapsed() < Duration::from_secs(6),
            "slow-drip upstream must be cut off at the budget, took {:?}",
            start.elapsed()
        );
        assert!(
            err.contains("did not answer"),
            "slow drip is a timeout: {err}"
        );
    }

    /// Review of #1132: doctor's probe targets obey the pre-DNS policy,
    /// skip wildcards and stop at api.github.com plus three hosts.
    #[test]
    fn probe_targets_respect_policy() {
        let open = NetPolicy {
            allowed_ports: vec![443],
            ..Default::default()
        };
        assert_eq!(probe_targets(&open).unwrap(), ["api.github.com"]);
        let blocked = NetPolicy {
            allowed_ports: vec![443],
            blocked_domains: vec!["api.github.com".into()],
            allowed_domains: [
                "*.wild.example",
                ".dot.example",
                "a.example",
                "b.example",
                "c.example",
                "d.example",
            ]
            .map(String::from)
            .to_vec(),
            ..Default::default()
        };
        assert_eq!(
            probe_targets(&blocked).unwrap(),
            ["a.example", "b.example", "c.example"],
            "wildcards skipped, capped at three"
        );
        let none = NetPolicy {
            allowed_ports: vec![443],
            allowlist_active: true,
            ..Default::default()
        };
        assert!(
            probe_targets(&none)
                .unwrap_err()
                .contains("BLOCKED-ALLOWLIST"),
            "no probeable host must skip with the reason"
        );
    }

    /// Review of #1132: the probe classifies the resolved address like the
    /// live proxy and never dials one it would refuse; the loopback carve-out
    /// and `no_proxy` skip the upstream as they do live.
    #[test]
    fn probe_follows_live_route_and_address_policy() {
        require_localhost_tcp!();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let dead = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_url = format!("http://127.0.0.1:{}", dead.local_addr().unwrap().port());
        drop(dead);
        let dead_upstream = UpstreamProxy::parse(&dead_url).unwrap();
        let budget = Duration::from_secs(2);

        // Loopback without an opt-in: refused after DNS, never dialled.
        let err = probe_dial(&NetPolicy::default(), "127.0.0.1", port, None, &[], budget)
            .unwrap_err()
            .0;
        assert!(err.contains("BLOCKED-PRIVATE"), "loopback must be refused");
        assert!(
            listener.accept().is_err(),
            "a refused address must not be dialled"
        );

        // With the opt-in it goes direct, past a dead upstream.
        let opt_in = NetPolicy {
            allow_localhost_ports: vec![port],
            ..Default::default()
        };
        assert!(
            probe_dial(
                &opt_in,
                "127.0.0.1",
                port,
                Some(&dead_upstream),
                &[],
                budget
            )
            .is_ok(),
            "loopback carve-out must bypass the upstream"
        );

        // A no_proxy host skips the upstream. The target is the listener's own
        // address, allowed as a private domain, so no DNS answer is involved.
        let policy = NetPolicy {
            private_domains: vec!["127.0.0.1".to_string()],
            ..Default::default()
        };
        let probe = |no_proxy: &[String]| {
            probe_dial(
                &policy,
                "127.0.0.1",
                port,
                Some(&dead_upstream),
                no_proxy,
                budget,
            )
        };
        assert!(
            probe(&["127.0.0.1".to_string()]).is_ok(),
            "no_proxy host must go direct"
        );
        assert!(
            probe(&[]).unwrap_err().0.contains("connection refused"),
            "other hosts use the upstream"
        );

        // A label over 63 bytes cannot go in a DNS query, so the lookup fails
        // on the machine itself.
        let err = probe_dial(
            &NetPolicy::default(),
            &"x".repeat(64),
            443,
            None,
            &[],
            budget,
        )
        .unwrap_err();
        assert!(err.0.contains("did not resolve"), "{}", err.0);
        assert!(!err.1, "DNS failure is not network-level");
    }

    #[test]
    fn proxy_allowlist_blocks_before_upstream() {
        require_localhost_tcp!();

        let dir = test_dir("upstream-allowlist");
        let allowlist = dir.join("allowed.txt");
        std::fs::write(&allowlist, "allowed.example.com\n").unwrap();

        let upstream_srv = spawn_fake_upstream();
        let upstream =
            UpstreamProxy::parse(&format!("http://127.0.0.1:{}", upstream_srv.port)).unwrap();
        let proxy = make_proxy_with_upstream_opts(
            upstream,
            PathBuf::from("/dev/null"),
            vec![443, 80],
            Some(allowlist),
            Vec::new(),
            None,
        );

        let status = proxy_connect(proxy.port, "notallowed.example.com:443");
        assert!(
            status.contains("403"),
            "domain not in allowlist must be rejected; got: {status:?}"
        );

        // The body must name where the list lives (#532): a bare "Domain not in
        // allowlist" sends people hunting when a preset or tool set the list.
        let body = {
            use std::io::{Read as _, Write as _};
            let mut conn =
                std::net::TcpStream::connect(format!("127.0.0.1:{}", proxy.port)).unwrap();
            let _ = write!(
                conn,
                "CONNECT notallowed.example.com:443 HTTP/1.1\r\nHost: notallowed.example.com:443\r\n\r\n"
            );
            let mut resp = String::new();
            let _ = conn.read_to_string(&mut resp);
            resp
        };
        for needle in [
            "proxy.allowed_domains",
            "allow.domains",
            "cplt config get proxy.allowed_domains",
        ] {
            assert!(
                body.contains(needle),
                "403 body must mention {needle:?}; got: {body:?}"
            );
        }

        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !upstream_srv
                .contacted
                .load(std::sync::atomic::Ordering::SeqCst),
            "upstream must NOT be contacted for a domain outside the allowlist"
        );

        proxy.shutdown();
        upstream_srv
            .shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Security invariant (Finding 3b): a disallowed port is rejected BEFORE the
    /// upstream proxy is contacted. The port gate must run ahead of forwarding.
    #[test]
    fn proxy_disallowed_port_blocks_before_upstream() {
        require_localhost_tcp!();

        let upstream_srv = spawn_fake_upstream();
        let upstream =
            UpstreamProxy::parse(&format!("http://127.0.0.1:{}", upstream_srv.port)).unwrap();
        // Only 443/80 allowed; 22 is not.
        let proxy = make_proxy_with_upstream_opts(
            upstream,
            PathBuf::from("/dev/null"),
            vec![443, 80],
            None,
            Vec::new(),
            None,
        );

        let status = proxy_connect(proxy.port, "example.com:22");
        assert!(
            status.contains("403"),
            "disallowed port must be rejected; got: {status:?}"
        );

        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !upstream_srv
                .contacted
                .load(std::sync::atomic::Ordering::SeqCst),
            "upstream must NOT be contacted for a disallowed port"
        );

        proxy.shutdown();
        upstream_srv
            .shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Robustness (Finding 3c): when the upstream refuses with a non-2xx status,
    /// cplt returns a clean 502 to the client instead of hanging or splicing.
    #[test]
    fn proxy_upstream_non_2xx_returns_502() {
        require_localhost_tcp!();

        let (up_port, up_shutdown) = spawn_broken_upstream(BrokenUpstream::Refuse403);
        let upstream = UpstreamProxy::parse(&format!("http://127.0.0.1:{up_port}")).unwrap();
        let proxy = make_proxy_with_upstream_opts(
            upstream,
            PathBuf::from("/dev/null"),
            vec![443, 80],
            None,
            Vec::new(),
            Some(public_resolver()),
        );

        let status = proxy_connect(proxy.port, "example.com:443");
        assert!(
            status.contains("502"),
            "upstream 403 refusal must surface as 502 to the client; got: {status:?}"
        );

        proxy.shutdown();
        up_shutdown.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Robustness (Finding 3c): when the upstream accepts then closes before
    /// replying, cplt returns a clean 502 instead of hanging.
    #[test]
    fn proxy_upstream_early_close_returns_502() {
        require_localhost_tcp!();

        let (up_port, up_shutdown) = spawn_broken_upstream(BrokenUpstream::CloseEarly);
        let upstream = UpstreamProxy::parse(&format!("http://127.0.0.1:{up_port}")).unwrap();
        let proxy = make_proxy_with_upstream_opts(
            upstream,
            PathBuf::from("/dev/null"),
            vec![443, 80],
            None,
            Vec::new(),
            Some(public_resolver()),
        );

        let status = proxy_connect(proxy.port, "example.com:443");
        assert!(
            status.contains("502"),
            "upstream closing early must surface as 502 to the client; got: {status:?}"
        );

        proxy.shutdown();
        up_shutdown.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Security invariant (Finding 3d / SSRF fix): a host that resolves locally
    /// to a private/link-local IP and is NOT in allow_private_domains is blocked
    /// BEFORE the upstream is contacted — the same resolved-IP guard the direct
    /// path applies. Simulates an attacker-registered public name whose A record
    /// points at the cloud metadata endpoint.
    #[test]
    fn proxy_private_resolved_ip_blocks_before_upstream() {
        require_localhost_tcp!();

        let imds_addr: std::net::IpAddr = "169.254.169.254".parse().unwrap();
        let resolver: ResolverFn = Arc::new(move |host: &str, port: u16| {
            if host == "evil.example.com" {
                Some(std::net::SocketAddr::new(imds_addr, port))
            } else {
                None
            }
        });

        let upstream_srv = spawn_fake_upstream();
        let upstream =
            UpstreamProxy::parse(&format!("http://127.0.0.1:{}", upstream_srv.port)).unwrap();
        let proxy = make_proxy_with_upstream_opts(
            upstream,
            PathBuf::from("/dev/null"),
            vec![443, 80],
            None,
            Vec::new(),
            Some(resolver),
        );

        let status = proxy_connect(proxy.port, "evil.example.com:443");
        assert!(
            status.contains("403"),
            "public name resolving to a private IP must be blocked; got: {status:?}"
        );

        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !upstream_srv
                .contacted
                .load(std::sync::atomic::Ordering::SeqCst),
            "upstream must NOT be contacted for a host that resolves to a private IP"
        );

        proxy.shutdown();
        upstream_srv
            .shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Positive counterpart to the SSRF fix: the legitimate corporate-internal
    /// case still works. A host that resolves to a private IP but IS listed in
    /// allow_private_domains is forwarded to the upstream, exactly as it would be
    /// permitted in direct mode.
    #[test]
    fn proxy_private_resolved_ip_forwarded_when_in_allow_private_domains() {
        require_localhost_tcp!();

        let internal_addr: std::net::IpAddr = "10.0.0.5".parse().unwrap();
        let resolver: ResolverFn = Arc::new(move |host: &str, port: u16| {
            if host == "intranet.corp.example" {
                Some(std::net::SocketAddr::new(internal_addr, port))
            } else {
                None
            }
        });

        let upstream_srv = spawn_fake_upstream();
        let upstream =
            UpstreamProxy::parse(&format!("http://127.0.0.1:{}", upstream_srv.port)).unwrap();
        let proxy = make_proxy_with_upstream_opts(
            upstream,
            PathBuf::from("/dev/null"),
            vec![443, 80],
            None,
            vec!["intranet.corp.example".to_string()],
            Some(resolver),
        );

        // Retry transport flakes: `assert_connect_allowed` still fails fast on a
        // real `403 Forbidden`, so the policy assertion keeps its teeth.
        assert_connect_allowed(proxy.port, "intranet.corp.example");

        std::thread::sleep(Duration::from_millis(100));
        assert!(
            upstream_srv
                .contacted
                .load(std::sync::atomic::Ordering::SeqCst),
            "upstream MUST be contacted for an allow_private_domains internal host"
        );
        let line = upstream_srv.last_connect_line.lock().unwrap().clone();
        assert_eq!(
            line.as_deref(),
            Some("CONNECT intranet.corp.example:443 HTTP/1.1")
        );

        proxy.shutdown();
        upstream_srv
            .shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    // ── upstream_no_proxy (NO_PROXY) carve-out ───────────────────────────

    /// `host_matches_no_proxy` reuses `is_domain_match`: an entry matches the
    /// exact host and all its subdomains, and an empty list matches nothing.
    #[test]
    fn no_proxy_matches_exact_and_subdomain() {
        let list = vec!["example.com".to_string()];
        assert!(host_matches_no_proxy("example.com", &list));
        assert!(host_matches_no_proxy("internal.example.com", &list));
        assert!(host_matches_no_proxy("a.b.example.com", &list));
        assert!(!host_matches_no_proxy("notexample.com", &list));
        assert!(!host_matches_no_proxy("example.com", &[]));
    }

    /// Entry normalization: trim, lowercase, strip leading AND trailing dots;
    /// empty and a bare `*` are dropped.
    #[test]
    fn no_proxy_entry_normalization() {
        assert_eq!(
            normalize_no_proxy_entry(".Example.COM"),
            Some("example.com".to_string())
        );
        assert_eq!(
            normalize_no_proxy_entry("  host.example  "),
            Some("host.example".to_string())
        );
        // FQDN with a trailing dot must normalize the same as without, so it
        // matches the CONNECT host (which normalize_hostname strips too).
        assert_eq!(
            normalize_no_proxy_entry("example.com."),
            Some("example.com".to_string())
        );
        assert_eq!(
            normalize_no_proxy_entry(".example.com."),
            Some("example.com".to_string())
        );
        assert_eq!(normalize_no_proxy_entry(""), None);
        assert_eq!(normalize_no_proxy_entry("   "), None);
        assert_eq!(normalize_no_proxy_entry("."), None);
        assert_eq!(normalize_no_proxy_entry("*"), None);
    }

    /// A trailing-dot FQDN entry (`example.com.`) matches the plain host
    /// `example.com`: the entry is normalized, then compared against the host
    /// which `is_domain_match` normalizes via `normalize_hostname`. Without the
    /// trailing-dot strip the corporate proxy would be used for a NO_PROXY host.
    #[test]
    fn no_proxy_trailing_dot_entry_matches_host() {
        let list = parse_no_proxy_list("example.com.");
        assert_eq!(list, vec!["example.com".to_string()]);
        assert!(host_matches_no_proxy("example.com", &list));
        assert!(host_matches_no_proxy("sub.example.com", &list));
    }

    /// A NO_PROXY env value is comma/whitespace-separated, normalized, with
    /// empties and the bare wildcard dropped.
    #[test]
    fn no_proxy_env_value_parsing() {
        let got = parse_no_proxy_list(".foo.com, bar.example\tBAZ.NET,,*");
        assert_eq!(
            got,
            vec![
                "foo.com".to_string(),
                "bar.example".to_string(),
                "baz.net".to_string(),
            ]
        );
    }

    /// A minimal fake DIRECT origin: a plain TCP listener that flips `contacted`
    /// on accept, proving cplt connected directly rather than via the upstream.
    struct FakeDirect {
        port: u16,
        contacted: Arc<std::sync::atomic::AtomicBool>,
        shutdown: Arc<std::sync::atomic::AtomicBool>,
    }

    fn spawn_fake_direct_target() -> FakeDirect {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).ok();
        let port = listener.local_addr().unwrap().port();
        let contacted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let c = contacted.clone();
        let s = shutdown.clone();
        std::thread::spawn(move || {
            loop {
                if s.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                match listener.accept() {
                    Ok((stream, _)) => {
                        c.store(true, std::sync::atomic::Ordering::SeqCst);
                        // Hold the stream briefly so cplt's relay setup succeeds.
                        std::thread::spawn(move || {
                            std::thread::sleep(Duration::from_millis(50));
                            drop(stream);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => {}
                }
            }
        });
        FakeDirect {
            port,
            contacted,
            shutdown,
        }
    }

    /// Build an upstream-forwarding proxy that also honors an `upstream_no_proxy`
    /// bypass list. Used by the NO_PROXY carve-out tests.
    fn make_proxy_with_no_proxy(
        upstream: UpstreamProxy,
        upstream_no_proxy: Vec<String>,
        blocked_file: PathBuf,
        cli_private_domains: Vec<String>,
        resolver: Option<ResolverFn>,
    ) -> ProxyHandle {
        start(ProxyOptions {
            port: 0,
            blocked_file: Some(blocked_file),
            allowed_ports: vec![443, 80],
            allow_localhost_ports: Vec::new(),
            allow_localhost_any: false,
            allowed_domains_file: None,
            allowed_domains_initial: Vec::new(),
            extra_allowed_domains: Vec::new(),
            default_allowlist: Vec::new(),
            subscription_blocklist: Vec::new(),
            cli_private_domains,
            config_private_domains: Vec::new(),
            repo_private_domains: Vec::new(),
            config_file: None,
            log_file: None,
            log_level: ProxyLogLevel::None,
            timeout: Duration::from_secs(5),
            upstream: Some(upstream),
            upstream_no_proxy,
            resolver,
        })
        .expect("proxy start failed")
    }

    /// Core behavior: a host in `upstream_no_proxy` takes the DIRECT path and the
    /// upstream is NEVER contacted for it, while a host NOT in the list is still
    /// forwarded to the upstream. Proves the bypass is scoped to the list.
    #[test]
    fn proxy_no_proxy_host_takes_direct_path_not_upstream() {
        require_localhost_tcp!();

        let upstream_srv = spawn_fake_upstream();
        let upstream =
            UpstreamProxy::parse(&format!("http://127.0.0.1:{}", upstream_srv.port)).unwrap();
        let direct = spawn_fake_direct_target();

        let direct_ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let direct_port = direct.port;
        let resolver: ResolverFn = Arc::new(move |host: &str, _port: u16| match host {
            // The no-proxy host resolves to our local fake origin (stands in for
            // an internal/public IP we cannot bind in a unit test).
            "internal.corp.example" => Some(std::net::SocketAddr::new(direct_ip, direct_port)),
            // The forwarded host is only resolvable by the (fake) upstream, so
            // local resolution returns None and cplt forwards it as-is.
            _ => None,
        });

        let proxy = make_proxy_with_no_proxy(
            upstream,
            vec!["internal.corp.example".to_string()],
            PathBuf::from("/dev/null"),
            // Trust the no-proxy host to resolve to loopback so the direct path's
            // resolved-IP guard permits our local fake origin.
            vec!["internal.corp.example".to_string()],
            Some(resolver),
        );

        // 1. No-proxy host → DIRECT path: 200, direct origin reached, upstream not.
        assert_connect_allowed(proxy.port, "internal.corp.example");
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            direct.contacted.load(std::sync::atomic::Ordering::SeqCst),
            "no-proxy host must reach the DIRECT origin"
        );
        assert!(
            !upstream_srv
                .contacted
                .load(std::sync::atomic::Ordering::SeqCst),
            "upstream must NOT be contacted for a no-proxy host"
        );

        // 2. A host NOT in the no-proxy list is still forwarded to the upstream.
        assert_connect_allowed(proxy.port, "external.example.net");
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            upstream_srv
                .contacted
                .load(std::sync::atomic::Ordering::SeqCst),
            "upstream MUST be contacted for a host outside the no-proxy list"
        );

        proxy.shutdown();
        upstream_srv
            .shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
        direct
            .shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Filtering precedence preserved: a no-proxy host that is BLOCKED by the
    /// blocklist is still rejected with 403, and the upstream is never contacted.
    /// The NO_PROXY carve-out only chooses direct-vs-upstream; it does NOT skip
    /// the allow/block/port/SSRF gates that run first.
    #[test]
    fn proxy_no_proxy_host_still_blocked_by_policy() {
        require_localhost_tcp!();

        let dir = test_dir("no-proxy-blocked");
        let blocked = dir.join("blocked.txt");
        std::fs::write(&blocked, "blocked.example.com\n").unwrap();

        let upstream_srv = spawn_fake_upstream();
        let upstream =
            UpstreamProxy::parse(&format!("http://127.0.0.1:{}", upstream_srv.port)).unwrap();
        // The blocked host is ALSO in the no-proxy list — policy must still win.
        let proxy = make_proxy_with_no_proxy(
            upstream,
            vec!["blocked.example.com".to_string()],
            blocked,
            Vec::new(),
            None,
        );

        let status = proxy_connect(proxy.port, "blocked.example.com:443");
        assert!(
            status.contains("403"),
            "a blocklisted no-proxy host must still be 403; got: {status:?}"
        );

        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !upstream_srv
                .contacted
                .load(std::sync::atomic::Ordering::SeqCst),
            "upstream must NOT be contacted for a blocked host"
        );

        proxy.shutdown();
        upstream_srv
            .shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Companion NEGATIVE test to `proxy_no_proxy_host_takes_direct_path_not_upstream`
    /// (which sets allow_private_domains): a no-proxy host that resolves to a
    /// PRIVATE IP but is NOT an allow_private_domains entry is BLOCKED with 403 by
    /// the direct path's resolved-IP SSRF guard, and the upstream is never used.
    ///
    /// This is the feature's central gotcha: NO_PROXY diverts an internal host to
    /// cplt's DIRECT path, which then applies the private-IP guard — so the same
    /// internal host must ALSO be in `proxy.allow_private_domains` to connect.
    #[test]
    fn proxy_no_proxy_host_private_ip_blocked_without_allow_private() {
        require_localhost_tcp!();

        let upstream_srv = spawn_fake_upstream();
        let upstream =
            UpstreamProxy::parse(&format!("http://127.0.0.1:{}", upstream_srv.port)).unwrap();

        // The no-proxy host resolves to an RFC1918 private IP.
        let private_ip: std::net::IpAddr = "10.1.2.3".parse().unwrap();
        let resolver: ResolverFn = Arc::new(move |host: &str, _port: u16| match host {
            "internal.corp.example" => Some(std::net::SocketAddr::new(private_ip, 443)),
            _ => None,
        });

        // NOTE: cli_private_domains is EMPTY — the host is NOT permitted to
        // resolve to a private IP.
        let proxy = make_proxy_with_no_proxy(
            upstream,
            vec!["internal.corp.example".to_string()],
            PathBuf::from("/dev/null"),
            Vec::new(),
            Some(resolver),
        );

        let status = proxy_connect(proxy.port, "internal.corp.example:443");
        assert!(
            status.contains("403"),
            "a no-proxy host resolving to a private IP without allow_private_domains \
             must be 403; got: {status:?}"
        );

        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !upstream_srv
                .contacted
                .load(std::sync::atomic::Ordering::SeqCst),
            "upstream must NOT be contacted for a no-proxy host"
        );

        proxy.shutdown();
        upstream_srv
            .shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// A peer that completes CONNECT and then stops reading must not pin the
    /// tunnel forever. The pump parks in a write, not a read, so the ceiling
    /// has to be evaluated on the write path too — otherwise the connection
    /// slot (MAX_CONNECTIONS is 64) is never released.
    #[test]
    fn stalled_reader_is_bounded_by_the_ceiling() {
        fn pair() -> (TcpStream, TcpStream) {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let a = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (b, _) = listener.accept().unwrap();
            (a, b)
        }
        let (client, proxy_client) = pair();
        let (proxy_remote, mut remote) = pair();

        let timeout = Duration::from_millis(20);
        let ceiling = Duration::from_millis(100);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            relay_with_ceiling(proxy_client, proxy_remote, timeout, ceiling);
            tx.send(()).ok();
        });

        // Remote floods; the client never reads, so both socket buffers fill
        // and the remote->client pump blocks in write.
        std::thread::spawn(move || {
            let blob = vec![0u8; 1 << 20];
            for _ in 0..8 {
                if remote.write_all(&blob).is_err() {
                    break;
                }
            }
        });

        assert!(
            rx.recv_timeout(Duration::from_secs(30)).is_ok(),
            "relay never returned: a stalled reader pinned the connection slot"
        );
        drop(client);
    }

    /// A tunnel streaming in ONE direction is not idle. The request direction
    /// of a long download or SSE stream goes quiet after its first byte; a
    /// per-direction idle clock would half-close that pump mid-stream and send
    /// a FIN into a live connection. Regression guard for the shared clock.
    #[test]
    fn one_way_traffic_keeps_the_quiet_direction_alive() {
        let ceiling = Duration::from_millis(500);
        // A thread stalled for a whole ceiling (a loaded CI runner) leaves the
        // tunnel genuinely idle, and the shared clock is right to reap it.
        // Such a run proves nothing either way, pass or fail, so run again.
        // A per-direction clock fails with every gap far below the ceiling
        // and is never excused.
        for attempt in 1..=3 {
            match one_way_run(ceiling) {
                (worst, outcome) if worst >= ceiling => {
                    eprintln!(
                        "attempt {attempt}: {outcome:?}; the test stalled {worst:?}, retrying"
                    );
                }
                (_, Ok(())) => return,
                (worst, Err(msg)) => {
                    panic!("{msg} (longest stretch without traffic {worst:?}, ceiling {ceiling:?})")
                }
            }
        }
        panic!("every attempt stalled past the ceiling; the runner is too loaded to judge");
    }

    /// Stream one way for twice the ceiling, then send one byte the quiet way.
    /// Also returns the longest stretch in which the test could not prove a
    /// byte crossed the tunnel: from a write to the next receipt.
    /// The relay's shared clock is touched between those two points, so it
    /// cannot legitimately idle out unless that stretch reached the ceiling.
    fn one_way_run(ceiling: Duration) -> (Duration, Result<(), String>) {
        fn pair() -> (TcpStream, TcpStream) {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let a = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (b, _) = listener.accept().unwrap();
            (a, b)
        }
        let (mut client, proxy_client) = pair();
        let (proxy_remote, mut remote) = pair();
        let long = Some(Duration::from_secs(10));
        client.set_read_timeout(long).unwrap();
        remote.set_read_timeout(long).unwrap();
        remote.set_write_timeout(long).unwrap();

        // The relay's clock starts after this, so measuring from here only
        // overstates a stretch.
        let mut last_write = Instant::now();
        let timeout = Duration::from_millis(20);
        std::thread::spawn(move || {
            relay_with_ceiling(proxy_client, proxy_remote, timeout, ceiling);
        });

        let mut worst = Duration::ZERO;
        let mut buf = [0u8; 4];
        let started = Instant::now();
        // Remote streams for well over the ceiling; the client never sends.
        while started.elapsed() < ceiling * 2 {
            let wrote = Instant::now();
            let r = remote
                .write_all(b"tick")
                .and_then(|()| client.read_exact(&mut buf));
            worst = worst.max(last_write.elapsed());
            last_write = wrote;
            if let Err(e) = r {
                return (worst, Err(format!("stream broke: {e}")));
            }
            assert_eq!(&buf, b"tick");
            std::thread::sleep(Duration::from_millis(25));
        }

        // The quiet direction must still carry a byte: it was never idle,
        // because the tunnel as a whole was not.
        let r = client
            .write_all(b"ping")
            .and_then(|()| remote.read_exact(&mut buf));
        worst = worst.max(last_write.elapsed());
        if let Err(e) = r {
            return (
                worst,
                Err(format!("quiet direction was closed mid-stream: {e}")),
            );
        }
        assert_eq!(&buf, b"ping", "quiet direction was closed mid-stream");
        (worst, Ok(()))
    }

    /// A CONNECT tunnel that sits idle longer than `proxy.timeout` must stay
    /// open — read timeouts are a liveness poll, not a teardown. Regression
    /// guard for agent sessions dropped mid-stream on long server think-time.
    #[test]
    fn relay_survives_idle_longer_than_timeout() {
        fn pair() -> (TcpStream, TcpStream) {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let a = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (b, _) = listener.accept().unwrap();
            (a, b)
        }
        let (mut client, proxy_client) = pair();
        let (proxy_remote, mut remote) = pair();

        let timeout = Duration::from_millis(50);
        std::thread::spawn(move || relay(proxy_client, proxy_remote, timeout));
        std::thread::sleep(timeout * 5);

        let long = Some(Duration::from_secs(5));
        client.set_read_timeout(long).unwrap();
        remote.set_read_timeout(long).unwrap();
        let mut buf = [0u8; 4];

        client.write_all(b"ping").unwrap();
        remote.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping", "tunnel must survive idle > proxy.timeout");

        remote.write_all(b"pong").unwrap();
        client.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"pong");
    }

    /// #763: `bind_listeners` binds both `127.0.0.1` and `[::1]` on the same
    /// port, and refuses a fixed port when `[::1]` is already held by another
    /// listener rather than silently leaving `[::1]:port` pointed elsewhere.
    #[test]
    fn bind_listeners_binds_ipv4_and_ipv6_loopback() {
        let (listeners, port) = bind_listeners(0).expect("ephemeral dual bind");
        assert!(port > 0);
        if let Ok(squatter) = TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)) {
            assert_eq!(listeners.len(), 2);
            let occupied_port = squatter.local_addr().unwrap().port();
            let err = bind_listeners(occupied_port).unwrap_err();
            assert!(err.contains("[::1]"), "got: {err}");
        }
    }
}
