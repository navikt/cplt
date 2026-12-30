//! Runtime environment discovery for cplt.
//!
//! Probes the local environment to determine:
//! - Which credential sources and native auth modules are present
//! - Where Copilot CLI is installed and what native modules it has
//! - Which developer tools are available
//! - Which sandbox-critical paths exist
//!
//! Checks are read-only and local (no network); subprocess probes are bounded.

use crate::sandbox::{DENIED_DOTFILES, DENIED_FILES};
use crate::ui;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

// ── Result types ────────────────────────────────────────────────

/// Overall discovery result from all probes.
#[derive(Debug)]
pub struct Discovery {
    pub auth: AuthDiscovery,
    pub copilot: CopilotDiscovery,
    pub agents: Vec<AgentInfo>,
    pub tools: ToolDiscovery,
    pub paths: PathDiscovery,
}

/// Discovered agent binary with version info.
#[derive(Debug)]
pub struct AgentInfo {
    pub name: &'static str,
    pub binary_name: &'static str,
    pub path: PathBuf,
    pub version: VersionProbe,
}

/// Outcome of one `<binary> --version` probe.
///
/// `Unknown` and `TimedOut` are deliberately distinct: "the binary answered but
/// said nothing we could parse" and "the binary never answered" are different
/// problems with different fixes, and doctor is the command people run when
/// something is already wrong (#298).
#[derive(Debug, PartialEq, Eq)]
pub enum VersionProbe {
    /// Parsed version string (e.g. `"1.0.21"`).
    Version(String),
    /// Ran to completion without yielding a version: spawn failed, non-zero
    /// exit, or output with no version-looking token.
    Unknown,
    /// Did not exit within [`PROBE_TIMEOUT`]. The child was killed and reaped.
    TimedOut,
}

#[derive(Debug)]
pub struct AuthDiscovery {
    /// Which env var tokens are set (name only, never the value).
    pub env_tokens: Vec<String>,
    /// Whether trusted gh returns a nonempty stored token for github.com.
    pub gh_cli_auth: bool,
    /// Whether hosts.yml exists in gh's effective config directory.
    pub gh_config_exists: bool,
    /// Whether `/usr/bin/security` exists and is executable.
    pub security_cli_exists: bool,
    /// Paths to discovered `keytar.node` files.
    pub keytar_nodes: Vec<PathBuf>,
}

#[derive(Debug)]
pub struct CopilotDiscovery {
    /// Resolved path to the `copilot` binary (after symlink resolution).
    pub binary_path: Option<PathBuf>,
    /// All discovered native `.node` modules with their names.
    pub native_modules: Vec<NativeModule>,
}

#[derive(Debug)]
pub struct NativeModule {
    pub name: String,
    pub path: PathBuf,
}

#[derive(Debug)]
pub struct ToolDiscovery {
    /// Discovered tools with their resolved paths.
    pub tools: Vec<ToolInfo>,
    /// Homebrew prefix (e.g. `/opt/homebrew` or `/usr/local`).
    pub homebrew_prefix: Option<PathBuf>,
    /// Which HOME_TOOL_DIRS actually exist on disk, at their effective paths
    /// (relocated tool homes such as `CARGO_HOME` already applied).
    pub existing_home_tool_dirs: Vec<ResolvedToolDir>,
    /// Writable APP_DIRS considered during discovery, including paths that may not yet exist.
    pub existing_app_dirs: Vec<String>,
}

#[derive(Debug)]
pub struct ToolInfo {
    pub name: String,
    pub path: PathBuf,
}

#[derive(Debug)]
pub struct PathDiscovery {
    /// Sensitive dotfile dirs that actually exist (will be denied).
    pub existing_denied_dirs: Vec<String>,
    /// Sensitive files that actually exist (will be denied).
    pub existing_denied_files: Vec<String>,
    /// Whether ~/.copilot exists.
    pub copilot_dir_exists: bool,
    /// Whether ~/Library/Keychains exists.
    pub keychains_dir_exists: bool,
    /// Whether the project dir is inside a git repo.
    pub is_git_repo: bool,
    /// Whether /private/var/db/mds exists (Security framework).
    pub security_db_exists: bool,
}

// ── Auth discovery ──────────────────────────────────────────────

const AUTH_ENV_VARS: &[&str] = &["COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"];

pub fn discover_auth(home_dir: &Path) -> AuthDiscovery {
    discover_auth_with(home_dir, stored_gh_token)
}

fn discover_auth_with(
    home_dir: &Path,
    stored_token: impl FnOnce() -> Option<String>,
) -> AuthDiscovery {
    let env_tokens: Vec<String> = AUTH_ENV_VARS
        .iter()
        .filter(|var| std::env::var(var).is_ok_and(|v| !v.trim().is_empty()))
        .map(std::string::ToString::to_string)
        .collect();

    let gh_cli_auth = stored_token().is_some();

    let gh_config_exists =
        gh_hosts_yml(home_dir).is_some_and(|p| std::fs::metadata(p).is_ok_and(|m| m.is_file()));

    // macOS Keychain CLI — not applicable on Linux.
    let security_cli_exists = probe_security_cli();

    let keytar_nodes = find_native_modules(home_dir, "keytar.node");

    AuthDiscovery {
        env_tokens,
        gh_cli_auth,
        gh_config_exists,
        security_cli_exists,
        keytar_nodes,
    }
}

/// [`stored_gh_token`] kept redacted, for the GitHub MCP endpoint (#797).
pub fn stored_gh_secret() -> Option<crate::agent::SecretToken> {
    stored_gh_credential().cloned()
}

/// gh's stored github.com token, using the same probe for diagnosis and launch.
/// A PATH lookup could execute an agent-planted binary outside the sandbox.
pub(crate) fn stored_gh_token() -> Option<String> {
    stored_gh_credential().map(|token| token.expose().to_string())
}

// One bounded probe per process, including failed retrievals. Keep the cached
// secret redacted and in memory so diagnostics cannot leak it or retry login.
fn stored_gh_credential() -> Option<&'static crate::agent::SecretToken> {
    static TOKEN: std::sync::OnceLock<Option<crate::agent::SecretToken>> =
        std::sync::OnceLock::new();
    TOKEN
        .get_or_init(|| {
            let home = PathBuf::from(std::env::var_os("HOME")?);
            let writable = GH_LOOKUP_WRITABLE.get().map_or(&[][..], Vec::as_slice);
            let dir = match gh_lookup_config_dir(&home, writable) {
                Ok(dir) => dir,
                Err(why) => {
                    crate::ui::warn(&format!("gh's stored token was not read: {why}"));
                    return None;
                }
            };
            let gh = crate::git::trusted_binary("gh")?;
            match gh_auth_token_in(&gh, PROBE_TIMEOUT, READ_GRACE, Some(&dir)) {
                Ok(token) => token.map(crate::agent::SecretToken::new),
                Err(why) => {
                    crate::ui::warn(&gh_lookup_failed_message(&why));
                    None
                }
            }
        })
        .as_ref()
}

/// Diagnostics reuse the launch probe without exposing the credential.
pub fn stored_gh_token_available() -> bool {
    stored_gh_credential().is_some()
}

/// Wrapper installation only discovers this PATH binary; it never executes it
/// in the parent. Trusted stored-token retrieval is a separate requirement.
pub fn gh_wrapper_available() -> bool {
    crate::sandbox::which_binary("gh").is_some()
}

/// Cache eligibility is shared with launch so advice cannot promise a channel
/// that deny.env or the existing credential would suppress. Retrieval and the
/// guard/scratch settings are separate prerequisites checked by the caller.
pub fn gh_token_cache_eligibility(
    agent: crate::agent::Agent,
    deny_env: &[String],
    substitute: Option<&crate::agent::KeychainSubstitute>,
    hosts_yml_exists: bool,
    child_gh_token: bool,
    linux: bool,
) -> (bool, bool) {
    use crate::agent::{Agent, KeychainSubstitute};
    if deny_env.iter().any(|d| d == "GH_TOKEN")
        || matches!(substitute, Some(KeychainSubstitute::GhToken { .. }))
    {
        return (false, false);
    }
    let kept = |vars: &[&str]| {
        vars.iter().any(|var| {
            !deny_env.iter().any(|d| d == var)
                && std::env::var(var).is_ok_and(|v| !v.trim().is_empty())
        })
    };
    // A SecretService substitute already hands Copilot its own login (#1051).
    let serve = agent == Agent::Copilot
        && !kept(AUTH_ENV_VARS)
        && !matches!(substitute, Some(KeychainSubstitute::SecretService(_)));
    let exec = hosts_yml_exists
        && !child_gh_token
        && (agent != Agent::Copilot
            || ((linux || substitute.is_some()) && !kept(&["GH_TOKEN", "GITHUB_TOKEN"])));
    (serve, exec)
}

/// Pin the host and discard exported tokens so discovery cannot mistake an
/// ambient credential or a GHES login for gh's stored github.com credential.
#[cfg(test)]
pub(crate) fn gh_auth_token(gh: &Path, timeout: Duration) -> Option<String> {
    gh_auth_token_in(gh, timeout, READ_GRACE, None)
        .ok()
        .flatten()
}

/// What a failed lookup tells the user (#1227): the session goes on without
/// gh's token, which they would otherwise only notice when gh fails inside.
pub(crate) fn gh_lookup_failed_message(why: &str) -> String {
    format!(
        "gh's stored token was not read: {why}. The session has no gh token. \
         Check that `gh auth token --hostname github.com` works outside cplt; \
         if gh is a wrapper (a mise shim, say), make the real gh binary first on PATH."
    )
}

/// gh's stderr is untrusted: one line, printable ASCII, capped. A line that
/// looks like it holds a token is withheld.
fn sanitized_stderr(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    // Filter first, so a dropped char cannot split a prefix past the check;
    // check the uncapped line, so a token cut by the cap is caught too.
    let filtered: String = line
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .collect();
    let longest_run = |f: fn(&char) -> bool| {
        filtered
            .split(|c: char| !f(&c))
            .map(str::len)
            .max()
            .unwrap_or(0)
    };
    if ["gho_", "ghp_", "ghu_", "ghs_", "ghr_", "github_pat_"]
        .iter()
        .any(|p| filtered.contains(p))
        || longest_run(char::is_ascii_hexdigit) >= 40
        || longest_run(char::is_ascii_alphanumeric) >= 30
    {
        return "(output withheld)".into();
    }
    let clean: String = filtered.chars().take(160).collect();
    if clean.is_empty() {
        "(no output)".into()
    } else {
        clean
    }
}

/// The session's agent-writable trees, set by the launch (and doctor) before
/// the first stored-token lookup. Unset means none are known: the lookup still
/// refuses a relative dir and a non-regular `hosts.yml`.
pub static GH_LOOKUP_WRITABLE: std::sync::OnceLock<Vec<PathBuf>> = std::sync::OnceLock::new();

/// gh's effective config dir, if cplt may let gh read its token from it (#1052).
/// `GH_CONFIG_DIR` and `XDG_CONFIG_HOME` are inherited: a relative value or a
/// dir the agent can write lets the agent choose whose token the host hands
/// back, and a FIFO `hosts.yml` stalls the launch. `Err` says why not.
pub(crate) fn gh_lookup_config_dir(home: &Path, writable: &[PathBuf]) -> Result<PathBuf, String> {
    let Some(dir) = crate::sandbox::gh_config_dir(home) else {
        return Err("GH_CONFIG_DIR or XDG_CONFIG_HOME is a relative path".into());
    };
    let writable_err = || {
        format!(
            "gh's config dir {} is writable from the sandbox",
            dir.display()
        )
    };
    let real = crate::sandbox::resolve_unwritable(&dir, writable).map_err(|()| writable_err())?;
    // The named and the resolved hosts.yml both count: a file-only grant
    // (`allow.write = [".../gh/hosts.yml"]`) passes the dir check.
    // gh reads config.yml too, so a FIFO there stalls the probe the same way.
    let names = ["hosts.yml", "config.yml"];
    for hosts in names.iter().flat_map(|n| [dir.join(n), real.join(n)]) {
        let Ok(target) = crate::sandbox::resolve_unwritable(&hosts, writable) else {
            return Err(format!(
                "{} is writable from the sandbox, or links through a path that is",
                hosts.display()
            ));
        };
        match std::fs::symlink_metadata(&target) {
            Err(_) => {}
            // A hard link from a writable tree shares the inode (#1080 review).
            Ok(m) if m.is_file() && std::os::unix::fs::MetadataExt::nlink(&m) == 1 => {}
            Ok(_) => return Err(format!("{} is not a regular file", hosts.display())),
        }
    }
    Ok(real)
}

/// `config_dir` pins gh to the dir that was checked, so the lookup reads it.
#[allow(clippy::disallowed_methods)] // resolved trusted path, or a fixture in tests
///
/// `Ok(None)`: gh has no github.com login. `Err`: the lookup failed, and why.
fn gh_auth_token_in(
    gh: &Path,
    timeout: Duration,
    grace: Duration,
    config_dir: Option<&Path>,
) -> Result<Option<String>, String> {
    // gh writes `$XDG_STATE_HOME/gh/device-id` on any run. A lookup is not a
    // reason to write the host (`--print-profile` writes nothing, #1220), so
    // gh gets a private state dir that is removed after the lookup.
    gh_auth_token_with_state(gh, timeout, grace, config_dir, tempfile::tempdir())
}

#[allow(clippy::disallowed_methods)] // resolved trusted path, or a fixture in tests
fn gh_auth_token_with_state(
    gh: &Path,
    timeout: Duration,
    grace: Duration,
    config_dir: Option<&Path>,
    state: std::io::Result<tempfile::TempDir>,
) -> Result<Option<String>, String> {
    let state =
        state.map_err(|e| format!("cannot create a private state dir for gh ({})", e.kind()))?;
    let probe = |no_refresh: bool| {
        let mut cmd = crate::clean_env::helper_command(gh);
        cmd.args(["auth", "token", "--hostname", "github.com"]);
        // gh v2.103.0 added both token auto-refresh and `--no-refresh`. A
        // refresh rewrites the keyring with a single-use refresh token, so a
        // lost race deletes the stored login (#1063, #1147).
        if no_refresh {
            cmd.arg("--no-refresh");
        }
        if let Some(dir) = config_dir {
            cmd.env("GH_CONFIG_DIR", dir);
        }
        cmd.env("XDG_STATE_HOME", state.path());
        for var in AUTH_ENV_VARS {
            cmd.env_remove(var);
        }
        bounded_run(cmd, timeout, grace, true).map_err(|error| match error {
            RunError::SpawnFailed => "could not start gh".to_string(),
            RunError::WaitFailed => "could not wait for gh to exit".to_string(),
            RunError::Timeout => format!("gh did not exit within {}s", timeout.as_secs_f32()),
            RunError::ReadMissed => "could not read gh's stdout after it exited".to_string(),
        })
    };
    // Retry without the flag only on gh's own unknown-flag error: that gh is
    // older than v2.103.0 and cannot refresh. Any other failure (a denied
    // Keychain read also exits 1) or a timeout hands over nothing.
    let failed = |stderr: &[u8]| -> Result<Option<String>, String> {
        // Not logged in is no failure: there is no token to miss.
        if String::from_utf8_lossy(stderr).contains("no oauth token") {
            return Ok(None);
        }
        Err(format!("gh failed: {}", sanitized_stderr(stderr)))
    };
    let (ok, mut buf, stderr) = probe(true)?;
    if !ok {
        if !rejects_no_refresh_flag(&stderr) {
            return failed(&stderr);
        }
        let (ok, retry, stderr) = probe(false)?;
        if !ok {
            return failed(&stderr);
        }
        buf = retry;
    }
    let token = String::from_utf8_lossy(&buf).trim().to_string();
    Ok((!token.is_empty()).then_some(token))
}

/// gh (cobra) prints exactly this as the first stderr line, then usage.
fn rejects_no_refresh_flag(stderr: &[u8]) -> bool {
    String::from_utf8_lossy(stderr)
        .lines()
        .next()
        .map(str::trim_end)
        == Some("unknown flag: --no-refresh")
}

/// Bound both the child and its stdout: a descendant can keep the pipe open
/// after gh exits. Null stdin prevents credential prompts from reading the TTY.
pub(crate) fn bounded_stdout(cmd: std::process::Command, timeout: Duration) -> Option<Vec<u8>> {
    let (ok, buf, _) = bounded_run(cmd, timeout, READ_GRACE, false).ok()?;
    ok.then_some(buf)
}

enum RunError {
    SpawnFailed,
    WaitFailed,
    Timeout,
    ReadMissed,
}

/// Like `bounded_stdout`, but returns the exit outcome and, when asked, up to
/// 16 KiB of stderr.
/// `grace` is how long the readers get after the child has exited.
fn bounded_run(
    mut cmd: std::process::Command,
    timeout: Duration,
    grace: Duration,
    capture_stderr: bool,
) -> Result<(bool, Vec<u8>, Vec<u8>), RunError> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(if capture_stderr {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .spawn()
        .map_err(|_| RunError::SpawnFailed)?;
    let mut stdout = child.stdout.take().ok_or(RunError::SpawnFailed)?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let result = stdout.read_to_end(&mut buf);
        let _ = tx.send(result.map(|_| buf));
    });
    let err_rx = child.stderr.take().map(|stderr| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut stderr = stderr;
            let _ = (&mut stderr).take(16 * 1024).read_to_end(&mut buf);
            // Drain the rest so a chatty child cannot block on a full pipe.
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
            let _ = tx.send(buf);
        });
        rx
    });
    let status = crate::audit::wait_timeout_result(&mut child, timeout)
        .map_err(|_| RunError::WaitFailed)?
        .ok_or(RunError::Timeout)?;
    let buf = rx
        .recv_timeout(grace)
        .map_err(|_| RunError::ReadMissed)?
        .map_err(|_| RunError::ReadMissed)?;
    let err = err_rx
        .map(|rx| rx.recv_timeout(grace).unwrap_or_default())
        .unwrap_or_default();
    Ok((status.success(), buf, err))
}

/// Match gh's config lookup; relative overrides cannot be granted by cplt.
pub(crate) fn gh_hosts_yml(home: &Path) -> Option<PathBuf> {
    crate::sandbox::gh_config_dir(home).map(|dir| dir.join("hosts.yml"))
}

impl AuthDiscovery {
    /// A credential source or native auth module was discovered, not validated.
    pub fn any_auth_available(&self) -> bool {
        !self.env_tokens.is_empty()
            || self.gh_cli_auth
            || self.security_cli_exists
            || !self.keytar_nodes.is_empty()
    }
}

// ── Copilot CLI discovery ───────────────────────────────────────

pub fn discover_copilot(home_dir: &Path) -> CopilotDiscovery {
    let binary_path = which_resolved("copilot");

    // Scan for all native modules across all versions
    let mut native_modules = Vec::new();
    for name in &[
        "keytar.node",
        "pty.node",
        "computer.node",
        "cli-native.node",
    ] {
        for path in find_native_modules(home_dir, name) {
            native_modules.push(NativeModule {
                name: name.to_string(),
                path,
            });
        }
    }
    // Deduplicate by name (keep the latest version path)
    native_modules.sort_by(|a, b| a.path.cmp(&b.path));
    let mut seen_names: std::collections::HashSet<String> = std::collections::HashSet::new();
    native_modules.retain(|m| {
        // Keep the last (highest version) of each name
        seen_names.insert(m.name.clone())
    });
    // We want the latest, so reverse-sort and re-dedup
    native_modules.sort_by(|a, b| b.path.cmp(&a.path));
    seen_names.clear();
    native_modules.retain(|m| seen_names.insert(m.name.clone()));

    CopilotDiscovery {
        binary_path,
        native_modules,
    }
}

// ── Agent discovery ─────────────────────────────────────────────

/// Agents to probe: (display_name, binary_names, version_flag)
const AGENTS_TO_CHECK: &[(&str, &[&str], &[&str])] = &[
    ("Copilot", &["copilot"], &["--version"]),
    ("OpenCode", &["opencode"], &["--version"]),
    ("Antigravity", &["antigravity", "agy"], &["--version"]),
    ("Claude", &["claude"], &["--version"]),
];

/// Per-probe budget for a `--version` call.
///
/// Per probe, not one budget for the whole sweep: a single wedged binary must
/// not hide the state of the others (#298). Five seconds matches
/// `audit::GIT_TIMEOUT` and leaves a Node-based CLI room for a cold start on a
/// loaded machine, while keeping doctor's worst case (every probed agent
/// wedged) in the tens of seconds rather than forever.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Run `<path> <args>` and parse a version out of its stdout, giving up after
/// [`PROBE_TIMEOUT`].
///
/// These are the only places discovery *executes* something off the user's
/// `PATH`, and an agent binary that never exits used to hang `cplt doctor`
/// forever with no output — `claude --version` does exactly that when invoked
/// from inside a Claude Code session (#298).
///
/// On timeout the child is killed **and reaped**: dropping a `Child` does not
/// kill it, so returning early without this leaves an orphan that outlives the
/// command. stdout is drained on a helper thread so a chatty binary cannot fill
/// the pipe buffer and deadlock while we poll, and stdin is `/dev/null` so a
/// probe can never sit waiting on the terminal.
///
/// The reader thread is received from with a timeout rather than joined: a
/// probe that forks something inheriting its stdout leaves the pipe open even
/// after the probe itself exits, and an unbounded join there would reintroduce
/// exactly the hang this function exists to remove. A detached reader blocked
/// on a pipe costs one thread in a process that exits moments later.
/// `pub`, not `pub(crate)`: the binary is a separate crate from the library,
/// so a crate-private item here is unreachable from `main.rs`, which uses this
/// to print agent versions.
pub fn probe_version(path: &Path, args: &[&str]) -> VersionProbe {
    probe_version_bounded(path, args, PROBE_TIMEOUT, READ_GRACE)
}

/// How long the reader may take to hand over stdout once the probe has exited.
const READ_GRACE: Duration = Duration::from_millis(500);

/// Copilot's cache and home variables. Its SEA loader reads them on every
/// start, `--version` included, to pick where it extracts its runtime and where
/// it looks for a newer one to run (`sandbox::copilot_pkg_dir`).
const COPILOT_CACHE_VARS: &[&str] = &[
    "COPILOT_PKG_CACHE_HOME",
    "COPILOT_CACHE_HOME",
    "COPILOT_HOME",
    "XDG_CACHE_HOME",
];

/// The probe's command, with [`COPILOT_CACHE_VARS`] removed.
///
/// SECURITY: a probe runs outside the sandbox, as the user, and a project can
/// set these through direnv or mise. `COPILOT_CACHE_HOME=<project>/.cache`
/// would have `copilot --version` run whatever runtime the agent planted
/// there. `prepare` refuses such a value for a launch, but `cplt doctor` and
/// the discovery report run without it, so the probe drops the variables and
/// Copilot uses its default cache, the one the sandbox write-denies. Every
/// agent gets the same treatment: a version string needs none of them.
#[allow(clippy::disallowed_methods)] // runs an already-resolved discovered path; trusting it is #248, not resolution
fn probe_command(path: &Path, args: &[&str]) -> std::process::Command {
    let mut cmd = crate::clean_env::helper_command(path);
    cmd.args(args);
    for var in COPILOT_CACHE_VARS {
        cmd.env_remove(var);
    }
    cmd
}

/// [`probe_version`] with its timeout passed in (#725 retries with a longer one).
pub(crate) fn probe_version_within(path: &Path, args: &[&str], timeout: Duration) -> VersionProbe {
    probe_version_bounded(path, args, timeout, READ_GRACE)
}

/// [`probe_version`] with both wall-clock budgets passed in, so a test that
/// is not about the bounds can give a loaded machine room (#528).
fn probe_version_bounded(
    path: &Path,
    args: &[&str],
    timeout: Duration,
    read_grace: Duration,
) -> VersionProbe {
    let buf = match run_probe(path, args, timeout, read_grace) {
        Ok(buf) => buf,
        Err(probe) => return probe,
    };
    parse_version(&buf).map_or(VersionProbe::Unknown, VersionProbe::Version)
}

/// Parse "GitHub Copilot CLI 1.0.21." → "1.0.21" and "opencode v2.0.24" →
/// "2.0.24" (#710): first token starting with a digit, after an optional `v`,
/// trailing period trimmed.
pub fn parse_version(out: &str) -> Option<String> {
    out.split_whitespace()
        .map(|w| w.strip_prefix('v').unwrap_or(w))
        .find(|w| w.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .map(|v| v.trim_end_matches('.').to_string())
}

/// The raw stdout of `<path> <args>`, under the same bounds as
/// [`probe_version`], with the timeout passed in. For callers that need the
/// shape of the output rather than the version in it: the PATH shim sync
/// tells Block's `goose` from pressly's migration tool this way (#514).
pub fn probe_output(path: &Path, args: &[&str], timeout: Duration) -> Option<String> {
    run_probe(path, args, timeout, READ_GRACE).ok()
}

/// Run the probe and return its stdout when it exited zero in time.
fn run_probe(
    path: &Path,
    args: &[&str],
    timeout: Duration,
    read_grace: Duration,
) -> Result<String, VersionProbe> {
    let Ok(mut child) = probe_command(path, args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return Err(VersionProbe::Unknown);
    };
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(VersionProbe::Unknown);
    };
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        let _ = tx.send(buf);
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            outcome => {
                let timed_out = matches!(outcome, Ok(None));
                let _ = child.kill();
                let _ = child.wait();
                return Err(if timed_out {
                    VersionProbe::TimedOut
                } else {
                    VersionProbe::Unknown
                });
            }
        }
    };

    // The child is gone, so unless it left something else holding the write end
    // of the pipe the reader has already seen EOF and sent.
    let Ok(buf) = rx.recv_timeout(read_grace) else {
        return Err(VersionProbe::Unknown);
    };
    if !status.success() {
        return Err(VersionProbe::Unknown);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Discover all available AI coding agents in PATH.
pub fn discover_agents() -> Vec<AgentInfo> {
    AGENTS_TO_CHECK
        .iter()
        .filter_map(|(name, binaries, version_args)| {
            let (binary_name, path) = binaries
                .iter()
                .find_map(|binary| real_agent_binary(binary).map(|path| (*binary, path)))?;
            let version = probe_version(&path, version_args);
            Some(AgentInfo {
                name,
                binary_name,
                path,
                version,
            })
        })
        .collect()
}

// ── Tool discovery ──────────────────────────────────────────────

pub const TOOLS_TO_CHECK: &[&str] = &[
    "gh", "git", "node", "npm", "cargo", "python3", "java", "go", "gradle", "yarn",
];

/// Tools whose Windows-side resolution under WSL is a hard failure, not a
/// warning.
///
/// These are the tools cplt itself and the agents depend on: a Windows `npm`
/// installs the win32 platform package into the Windows tree, which is exactly
/// how a user ended up with a Copilot CLI that could not start (#271). The
/// rest — build tools, language runtimes, the `app_dirs()` applications — are
/// only warned about: one does not start from a bubblewrap session, and runs
/// outside the sandbox without bubblewrap (#1349). Worth saying, but not a
/// broken install.
pub const WSL_CRITICAL_TOOLS: &[&str] = &["gh", "git", "node", "npm"];

use crate::sandbox::app_dirs;
use crate::sandbox::home_tool_dirs;
use crate::sandbox::{ResolvedToolDir, ToolRoot};

/// `tool_roots` relocates HOME_TOOL_DIRS trees named by env vars
/// (`CARGO_HOME`, `GOPATH`, ...); see `ToolRoot`.
pub fn discover_tools(home_dir: &Path, tool_roots: &[ToolRoot]) -> ToolDiscovery {
    let tools: Vec<ToolInfo> = TOOLS_TO_CHECK
        .iter()
        .chain(app_dirs().iter().map(|app_dir| &app_dir.application))
        .filter_map(|name| {
            which_resolved(name).map(|path| ToolInfo {
                name: name.to_string(),
                path,
            })
        })
        .collect();

    let homebrew_prefix = [
        "/opt/homebrew",
        "/usr/local/Homebrew",
        "/home/linuxbrew/.linuxbrew",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.exists());

    let existing_home_tool_dirs: Vec<ResolvedToolDir> = home_tool_dirs()
        .iter()
        .map(|d| d.resolve(home_dir, tool_roots))
        // Writable cache dirs are always included: tools create them on first use,
        // and the profile must permit the write that creates the directory.
        // Non-writable dirs (tool runtimes) are pruned to existing only.
        .filter(|d| d.dir.write || d.path.exists())
        // A symlinked tool dir is granted at its target; one pointing somewhere
        // no grant may reach is dropped, and said so, rather than failing later
        // as if the tool were broken.
        .filter(|d| match d.refused_target(home_dir) {
            Some(target) => {
                let (link, to) = (d.path.display(), target.display());
                let unnameable = cfg!(target_os = "macos")
                    && crate::sandbox::validate_sbpl_path(target).is_err();
                ui::warn(&if d.dir.write {
                    format!(
                        "Not granting {link}: it resolves through a symlink to {to}, and a \
                         writable tool dir is never granted through a symlink (a sandboxed \
                         session could have planted it). If you made the link, point the \
                         tool's *_HOME variable at {to}, or pass --allow-write {to}."
                    )
                } else if unnameable {
                    format!(
                        "Not granting {link}: it is a symlink to {to}, which the macOS sandbox \
                         profile cannot name. Re-point the symlink, or set the tool's *_HOME, \
                         to a path without ( ) \" ; or \\."
                    )
                } else {
                    format!(
                        "Not granting {link}: it is a symlink to {to}, which the sandbox never \
                         grants (a credential path, $HOME or a parent of it, or a system root)."
                    )
                });
                false
            }
            None => true,
        })
        .collect();
    let conflicts = crate::sandbox::exec_write_conflicts(&existing_home_tool_dirs);
    for &(x, w) in &conflicts {
        ui::warn(&format!(
            "Not granting {}: it resolves onto the same tree as the writable {}, and \
             one directory both writable and executable would let the agent drop and run a \
             binary. Point the two at separate directories.",
            existing_home_tool_dirs[x].path.display(),
            existing_home_tool_dirs[w].path.display(),
        ));
    }
    let existing_home_tool_dirs: Vec<ResolvedToolDir> = existing_home_tool_dirs
        .into_iter()
        .enumerate()
        .filter(|(i, _)| !conflicts.iter().any(|&(x, _)| x == *i))
        .map(|(_, d)| d)
        .collect();

    // Writable app dirs are always included in this list because they potentially could be created on first use.
    // On Linux, Landlock does not support adding access to non-existent paths, so even if included here,
    // a non-existent path would still not be added to the created policy.
    // See the relevant policy implementation for more details.
    // non-writable dirs are pruned to paths that already exist on disk.
    let existing_app_dirs: Vec<String> = app_dirs()
        .iter()
        .flat_map(|app_dir| {
            let write_set: std::collections::HashSet<_> =
                app_dir.write_paths(home_dir).into_iter().collect();
            app_dir.all_paths(home_dir).into_iter().filter(move |p| {
                if !write_set.contains(p) {
                    return p.exists();
                }
                let refused = crate::sandbox::refused_writable_app_root(home_dir, p);
                if let Some(target) = &refused {
                    ui::warn(&crate::sandbox::app_root_warning(p, target));
                }
                refused.is_none()
            })
        })
        .map(|p| p.to_string_lossy().to_string())
        .collect();

    ToolDiscovery {
        tools,
        homebrew_prefix,
        existing_home_tool_dirs,
        existing_app_dirs,
    }
}

// ── Path discovery ──────────────────────────────────────────────

pub fn discover_paths(home_dir: &Path, project_dir: &Path) -> PathDiscovery {
    let existing_denied_dirs: Vec<String> = DENIED_DOTFILES
        .iter()
        .filter(|d| home_dir.join(d).exists())
        .map(std::string::ToString::to_string)
        .collect();

    let existing_denied_files: Vec<String> = DENIED_FILES
        .iter()
        .filter(|f| home_dir.join(f).exists())
        .map(std::string::ToString::to_string)
        .collect();

    let copilot_dir_exists = home_dir.join(".copilot").exists();

    // macOS-only: Keychain and Security framework database.
    let keychains_dir_exists = probe_keychains_dir(home_dir);

    let is_git_repo = crate::git::output(project_dir, &["rev-parse", "--git-dir"])
        .is_some_and(|o| o.status.success());

    let security_db_exists = probe_security_db();

    PathDiscovery {
        existing_denied_dirs,
        existing_denied_files,
        copilot_dir_exists,
        keychains_dir_exists,
        is_git_repo,
        security_db_exists,
    }
}

// ── Full discovery ──────────────────────────────────────────────

/// Run all discovery probes and return a complete report.
pub fn discover_all(home_dir: &Path, project_dir: &Path) -> Discovery {
    Discovery {
        auth: discover_auth(home_dir),
        copilot: discover_copilot(home_dir),
        agents: discover_agents(),
        tools: discover_tools(home_dir, &[]),
        paths: discover_paths(home_dir, project_dir),
    }
}

// ── Reporting ───────────────────────────────────────────────────

/// The lines doctor prints for the discovered tools, and whether they leave the
/// critical checks passing.
///
/// Split out of `print_report` so a test can assert on what doctor actually
/// emits for a Windows-side tool, not merely on the predicate in isolation.
///
/// Under WSL, interop appends the Windows `PATH` after the distro's, so a tool
/// only resolves to `/mnt/<drive>/…` when no Linux-side install exists. Such a
/// binary cannot run in the Linux namespace and cannot be sandboxed by
/// Landlock, so printing an unconditional green tick for it was how doctor
/// concluded "all critical checks passed" for a setup that could not work
/// (#271). Same predicate, and the same reasoning, as the agents loop above.
fn tool_lines(tools: &[ToolInfo], wsl: bool, home: &Path) -> (Vec<String>, bool) {
    let mut critical_ok = true;
    let lines = tools
        .iter()
        .map(|tool| {
            // A mise shim canonicalizes to mise itself, which is not where
            // the tool lives; resolving the real one would mean running mise.
            if tool.name != "mise" && tool.path.file_name().is_some_and(|f| f == "mise") {
                return format!(
                    "  {}\u{2713}{} {}: via mise",
                    ui::stdout_color(ui::GREEN),
                    ui::stdout_color(ui::RESET),
                    tool.name,
                );
            }
            if !crate::agent::is_wsl_interop_binary(&tool.path, wsl) {
                return format!(
                    "  {}\u{2713}{} {}: {}",
                    ui::stdout_color(ui::GREEN),
                    ui::stdout_color(ui::RESET),
                    tool.name,
                    crate::doctor::tilde(&tool.path, home)
                );
            }
            if WSL_CRITICAL_TOOLS.contains(&tool.name.as_str()) {
                critical_ok = false;
                format!(
                    "  {}\u{2717}{} {}: {} is a Windows install reached through WSL interop \
                     and cannot run in the Linux sandbox. Install {} inside the WSL distro.",
                    ui::stdout_color(ui::RED),
                    ui::stdout_color(ui::RESET),
                    tool.name,
                    crate::doctor::tilde(&tool.path, home),
                    tool.name
                )
            } else {
                format!(
                    "  {}\u{26a0}{} {}: {} is a Windows install reached through WSL interop; \
                     it does not start from a bubblewrap session, and without bubblewrap it runs \
                     outside the sandbox.",
                    ui::stdout_color(ui::YELLOW),
                    ui::stdout_color(ui::RESET),
                    tool.name,
                    crate::doctor::tilde(&tool.path, home)
                )
            }
        })
        .collect();
    (lines, critical_ok)
}

impl Discovery {
    /// Print the full inventory (`cplt doctor --verbose`). Returns true if
    /// nothing it prints is a hard failure; the verdict itself is doctor's.
    pub fn print_report(&self, home: &Path, agent: crate::agent::Agent) -> bool {
        let mut critical_ok = true;
        // The token variables, gh login and keytar are how Copilot signs in;
        // for any other agent they are noise dressed as warnings.
        let copilot = agent == crate::agent::Agent::Copilot;

        // Auth section
        println!(
            "{}{}[doctor]{} {}Auth{}",
            ui::stdout_color(ui::BOLD),
            ui::stdout_color(ui::BLUE),
            ui::stdout_color(ui::RESET),
            ui::stdout_color(ui::BOLD),
            ui::stdout_color(ui::RESET)
        );
        if !copilot {
            // Nothing Copilot-specific to show.
        } else if self.auth.env_tokens.is_empty() {
            println!(
                "  {}ℹ{} No env token set (COPILOT_GITHUB_TOKEN, GH_TOKEN, GITHUB_TOKEN)",
                ui::stdout_color(ui::BLUE),
                ui::stdout_color(ui::RESET)
            );
        } else {
            for var in &self.auth.env_tokens {
                println!(
                    "  {}✓{} Env token: {var} is set",
                    ui::stdout_color(ui::GREEN),
                    ui::stdout_color(ui::RESET)
                );
            }
        }
        if !copilot {
        } else if self.auth.gh_cli_auth {
            println!(
                "  {}✓{} gh CLI: stored github.com token found (validity not checked)",
                ui::stdout_color(ui::GREEN),
                ui::stdout_color(ui::RESET)
            );
        } else if self.auth.gh_config_exists {
            println!(
                "  {}⚠{} gh CLI: hosts.yml exists in the effective config directory, but no stored github.com token was retrieved",
                ui::stdout_color(ui::YELLOW),
                ui::stdout_color(ui::RESET)
            );
        } else {
            println!(
                "  {}⚠{} gh CLI: no hosts.yml found in the effective config directory",
                ui::stdout_color(ui::YELLOW),
                ui::stdout_color(ui::RESET)
            );
        }
        print_keychain_status(self.auth.security_cli_exists);
        // Current Copilot builds sign in without keytar, so its absence is
        // not a problem; its presence is only a hint at an older install.
        if copilot && !self.auth.keytar_nodes.is_empty() {
            println!(
                "  {}✓{} keytar.node: found (an older Copilot's keyring module)",
                ui::stdout_color(ui::GREEN),
                ui::stdout_color(ui::RESET)
            );
        }
        if copilot && !self.auth.any_auth_available() {
            println!(
                "  {}✗{} No env token, stored gh token or native auth module discovered; Copilot login is not verified",
                ui::stdout_color(ui::RED),
                ui::stdout_color(ui::RESET)
            );
            critical_ok = false;
        }
        println!();

        // Agents section
        println!(
            "{}{}[doctor]{} {}Agents{}",
            ui::stdout_color(ui::BOLD),
            ui::stdout_color(ui::BLUE),
            ui::stdout_color(ui::RESET),
            ui::stdout_color(ui::BOLD),
            ui::stdout_color(ui::RESET)
        );
        if self.agents.is_empty() {
            println!(
                "  {}✗{} No supported agents found in PATH",
                ui::stdout_color(ui::RED),
                ui::stdout_color(ui::RESET)
            );
            critical_ok = false;
        } else {
            let wsl = cfg!(target_os = "linux") && crate::agent::is_wsl();
            for agent in &self.agents {
                // A Windows-side install reached through WSL interop cannot run
                // in the Linux sandbox, so reporting it as present is what let
                // doctor say "all critical checks passed" for a setup that
                // cannot start (#188). Gated on an actual WSL signal: on a plain
                // Linux box /mnt/c is an ordinary mount and an agent there is
                // fine. WSL appends the Windows PATH after the distro's, so
                // `which` only lands here when no Linux-side install exists.
                if crate::agent::is_wsl_interop_binary(&agent.path, wsl) {
                    println!(
                        "  {}✗{} {} ({}): {} is a Windows install reached through WSL \
                         interop and cannot run in the Linux sandbox. Install Node and {} \
                         inside the WSL distro.",
                        ui::stdout_color(ui::RED),
                        ui::stdout_color(ui::RESET),
                        agent.name,
                        agent.binary_name,
                        crate::doctor::tilde(&agent.path, home),
                        agent.binary_name
                    );
                    critical_ok = false;
                    continue;
                }
                match agent.version {
                    VersionProbe::Version(ref ver) => println!(
                        "  {}✓{} {} ({}) v{ver}: {}",
                        ui::stdout_color(ui::GREEN),
                        ui::stdout_color(ui::RESET),
                        agent.name,
                        agent.binary_name,
                        crate::doctor::tilde(&agent.path, home)
                    ),
                    VersionProbe::Unknown => println!(
                        "  {}✓{} {} ({}): {}",
                        ui::stdout_color(ui::GREEN),
                        ui::stdout_color(ui::RESET),
                        agent.name,
                        agent.binary_name,
                        crate::doctor::tilde(&agent.path, home)
                    ),
                    // Reported, not omitted: the binary is installed, so
                    // "not detected" would be a lie, and a silently missing
                    // row sends the user looking for an install that is
                    // already there (#298).
                    VersionProbe::TimedOut => println!(
                        "  {}⚠{} {} ({}): {} — version probe did not answer within \
                         {}s and was killed; the binary is installed but may be wedged",
                        ui::stdout_color(ui::YELLOW),
                        ui::stdout_color(ui::RESET),
                        agent.name,
                        agent.binary_name,
                        crate::doctor::tilde(&agent.path, home),
                        PROBE_TIMEOUT.as_secs()
                    ),
                }
            }
        }
        if !self.copilot.native_modules.is_empty() {
            let names: Vec<&str> = self
                .copilot
                .native_modules
                .iter()
                .map(|m| m.name.as_str())
                .collect();
            println!(
                "  {}✓{} Copilot native modules: {}",
                ui::stdout_color(ui::GREEN),
                ui::stdout_color(ui::RESET),
                names.join(", ")
            );
        }
        println!();

        // Tools section
        println!(
            "{}{}[doctor]{} {}Tools{}",
            ui::stdout_color(ui::BOLD),
            ui::stdout_color(ui::BLUE),
            ui::stdout_color(ui::RESET),
            ui::stdout_color(ui::BOLD),
            ui::stdout_color(ui::RESET)
        );
        let (tool_lines, tools_ok) = tool_lines(
            &self.tools.tools,
            cfg!(target_os = "linux") && crate::agent::is_wsl(),
            home,
        );
        for line in &tool_lines {
            println!("{line}");
        }
        critical_ok &= tools_ok;
        let missing: Vec<&&str> = TOOLS_TO_CHECK
            .iter()
            .filter(|name| !self.tools.tools.iter().any(|t| t.name == **name))
            .collect();
        for name in &missing {
            println!(
                "  {}⚠{} {name}: not found",
                ui::stdout_color(ui::YELLOW),
                ui::stdout_color(ui::RESET)
            );
        }
        if let Some(ref prefix) = self.tools.homebrew_prefix {
            println!(
                "  {}✓{} Homebrew: {}",
                ui::stdout_color(ui::GREEN),
                ui::stdout_color(ui::RESET),
                crate::doctor::tilde(prefix, home)
            );
        }
        if !self.tools.existing_home_tool_dirs.is_empty() {
            let joined: Vec<String> = self
                .tools
                .existing_home_tool_dirs
                .iter()
                .map(|d| crate::doctor::tilde(&d.path, home))
                .collect();
            println!(
                "  {}✓{} Tool dirs: {}",
                ui::stdout_color(ui::GREEN),
                ui::stdout_color(ui::RESET),
                joined.join(", ")
            );
        }
        let missing_dirs: Vec<&str> = home_tool_dirs()
            .iter()
            .map(|d| d.path)
            .filter(|p| {
                !self
                    .tools
                    .existing_home_tool_dirs
                    .iter()
                    .any(|e| e.dir.path == *p)
            })
            .collect();
        if !missing_dirs.is_empty() {
            let joined: Vec<String> = missing_dirs.iter().map(|d| format!("~/{d}")).collect();
            println!(
                "  {}⚠{} Not found (skippable): {}",
                ui::stdout_color(ui::YELLOW),
                ui::stdout_color(ui::RESET),
                joined.join(", ")
            );
        }
        println!();

        // Paths section
        println!(
            "{}{}[doctor]{} {}Sandbox paths{}",
            ui::stdout_color(ui::BOLD),
            ui::stdout_color(ui::BLUE),
            ui::stdout_color(ui::RESET),
            ui::stdout_color(ui::BOLD),
            ui::stdout_color(ui::RESET)
        );
        if self.paths.is_git_repo {
            println!(
                "  {}✓{} Project: inside a git repository",
                ui::stdout_color(ui::GREEN),
                ui::stdout_color(ui::RESET)
            );
        } else {
            println!(
                "  {}⚠{} Project: not a git repo (using cwd)",
                ui::stdout_color(ui::YELLOW),
                ui::stdout_color(ui::RESET)
            );
        }
        if self.paths.copilot_dir_exists {
            println!(
                "  {}✓{} ~/.copilot exists",
                ui::stdout_color(ui::GREEN),
                ui::stdout_color(ui::RESET)
            );
        } else {
            println!(
                "  {}✗{} ~/.copilot not found, Copilot CLI may not be installed",
                ui::stdout_color(ui::RED),
                ui::stdout_color(ui::RESET)
            );
            critical_ok = false;
        }
        print_macos_path_status(
            self.paths.keychains_dir_exists,
            self.paths.security_db_exists,
        );

        let n_denied =
            self.paths.existing_denied_dirs.len() + self.paths.existing_denied_files.len();
        if n_denied > 0 {
            let dirs: Vec<String> = self
                .paths
                .existing_denied_dirs
                .iter()
                .map(|d| format!("~/{d}"))
                .collect();
            let files: Vec<String> = self
                .paths
                .existing_denied_files
                .iter()
                .map(|f| format!("~/{f}"))
                .collect();
            let all: Vec<&str> = dirs
                .iter()
                .chain(files.iter())
                .map(std::string::String::as_str)
                .collect();
            println!(
                "  {}✓{} Protected ({n_denied} found): {}",
                ui::stdout_color(ui::GREEN),
                ui::stdout_color(ui::RESET),
                all.join(", ")
            );
        }
        println!();

        // Sandbox mechanism section
        println!(
            "{}{}[doctor]{} {}Sandbox mechanism{}",
            ui::stdout_color(ui::BOLD),
            ui::stdout_color(ui::BLUE),
            ui::stdout_color(ui::RESET),
            ui::stdout_color(ui::BOLD),
            ui::stdout_color(ui::RESET)
        );
        if !print_sandbox_mechanism_status() {
            critical_ok = false;
        }
        // Both platforms withhold the numbered terminal devices, so a tool
        // that allocates its own PTY fails with an error that never names cplt
        // (`forkpty(3) failed`, "no more ptys").
        println!(
            "  {}ℹ{} PTY allocation (openpty/forkpty, pexpect, node-pty, script, tmux) is blocked \
             by the default policy; granting /dev allows it, at the cost described at:",
            ui::stdout_color(ui::BLUE),
            ui::stdout_color(ui::RESET)
        );
        println!(
            "      https://github.com/navikt/cplt/blob/main/docs/known-impacts.md\
             #terminal-devices-and-allocating-a-pty"
        );
        println!();

        critical_ok
    }
}

// ── Platform-specific probes ────────────────────────────────────
//
// Named functions keep cfg blocks out of the discovery logic above.

/// Check if macOS Keychain CLI exists. Always false on other platforms.
fn probe_security_cli() -> bool {
    #[cfg(target_os = "macos")]
    {
        Path::new("/usr/bin/security").exists()
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Check if macOS Keychain directory exists. Always false on other platforms.
fn probe_keychains_dir(home_dir: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        home_dir.join("Library/Keychains").exists()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = home_dir;
        false
    }
}

/// Check if macOS Security framework database exists. Always false on other platforms.
fn probe_security_db() -> bool {
    #[cfg(target_os = "macos")]
    {
        Path::new("/private/var/db/mds").exists()
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Print Keychain CLI status in doctor output (macOS only, no-op on Linux).
fn print_keychain_status(security_cli_exists: bool) {
    #[cfg(target_os = "macos")]
    if security_cli_exists {
        println!(
            "  {}✓{} Keychain CLI: /usr/bin/security exists (agent login not checked)",
            ui::stdout_color(ui::GREEN),
            ui::stdout_color(ui::RESET)
        );
    } else {
        println!(
            "  {}⚠{} Keychain CLI: /usr/bin/security not found",
            ui::stdout_color(ui::YELLOW),
            ui::stdout_color(ui::RESET)
        );
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = security_cli_exists;
    }
}

/// Print macOS-specific path status (keychains, security db). No-op on Linux.
fn print_macos_path_status(keychains_dir_exists: bool, security_db_exists: bool) {
    #[cfg(target_os = "macos")]
    {
        if keychains_dir_exists {
            println!(
                "  {}✓{} ~/Library/Keychains exists",
                ui::stdout_color(ui::GREEN),
                ui::stdout_color(ui::RESET)
            );
        } else {
            println!(
                "  {}⚠{} ~/Library/Keychains not found",
                ui::stdout_color(ui::YELLOW),
                ui::stdout_color(ui::RESET)
            );
        }
        if security_db_exists {
            println!(
                "  {}✓{} /private/var/db/mds exists (Security framework)",
                ui::stdout_color(ui::GREEN),
                ui::stdout_color(ui::RESET)
            );
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (keychains_dir_exists, security_db_exists);
    }
}

/// Print sandbox mechanism status and return true if mechanism is available.
fn print_sandbox_mechanism_status() -> bool {
    #[cfg(target_os = "macos")]
    {
        let sandbox_exec_exists = Path::new("/usr/bin/sandbox-exec").exists();
        if sandbox_exec_exists {
            println!(
                "  {}✓{} Seatbelt: /usr/bin/sandbox-exec available",
                ui::stdout_color(ui::GREEN),
                ui::stdout_color(ui::RESET)
            );
        } else {
            println!(
                "  {}✗{} Seatbelt: /usr/bin/sandbox-exec not found",
                ui::stdout_color(ui::RED),
                ui::stdout_color(ui::RESET)
            );
        }
        sandbox_exec_exists
    }
    #[cfg(target_os = "linux")]
    {
        use crate::sandbox::landlock_mod::check_availability;
        use landlock::ABI;

        let ok = if let Ok(abi_version) = check_availability() {
            println!(
                "  {}✓{} Landlock: ABI v{abi_version}",
                ui::stdout_color(ui::GREEN),
                ui::stdout_color(ui::RESET)
            );
            if abi_version < ABI::V4 {
                println!(
                    "  {}⚠{} Landlock ABI < v4: TCP port filtering unavailable (kernel < 6.7)",
                    ui::stdout_color(ui::YELLOW),
                    ui::stdout_color(ui::RESET)
                );
                println!("      Network security provided by proxy only.");
            }
            if abi_version < ABI::V9 {
                println!(
                    "  {}⚠{} Landlock ABI < v9: UNIX-socket connect() unavailable (kernel < 7.1)",
                    ui::stdout_color(ui::YELLOW),
                    ui::stdout_color(ui::RESET)
                );
                println!(
                    "      Known escape sockets (D-Bus, systemd, WSL interop, container daemons)"
                );
                println!(
                    "      are only masked when Bubblewrap is active; otherwise unrestricted."
                );
            }
            true
        } else {
            println!(
                "  {}✗{} Landlock: not available",
                ui::stdout_color(ui::RED),
                ui::stdout_color(ui::RESET)
            );
            println!("      Requires Linux 5.13+ with Landlock enabled.");
            println!("      Check: cat /sys/kernel/security/lsm (should include 'landlock')");
            false
        };
        // The kernel release, read rather than spawned. This branch is
        // Linux-only, so `/proc/sys/kernel/osrelease` holds exactly what
        // `uname -r` prints — and a spawn here was a bare-name PATH lookup in
        // the unsandboxed parent, which is the class #239 closes. No spawn
        // beats a trusted spawn.
        if let Ok(kernel) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
            println!(
                "  {}✓{} Kernel: {}",
                ui::stdout_color(ui::GREEN),
                ui::stdout_color(ui::RESET),
                kernel.trim()
            );
        }
        println!(
            "  {}✓{} seccomp: available (built-in on modern kernels)",
            ui::stdout_color(ui::GREEN),
            ui::stdout_color(ui::RESET)
        );
        ok
    }
}

// ── Helpers ─────────────────────────────────────────────────────

/// Find the Copilot CLI package root from the resolved binary path.
///
/// Walks up at most 4 ancestor directories looking for a `package.json`
/// whose `"name"` field is `"@github/copilot"`. This handles any npm-like
/// package manager (npm, pnpm, yarn, bun) and any install prefix (`n`,
/// `nvm`, `volta`, `fnm`, `mise`, custom `--prefix`, etc.).
///
/// Returns `None` when:
/// - the binary is standalone (no `package.json` ancestor) — e.g. Homebrew cask
/// - the nearest `package.json` belongs to a different package
/// - the path would resolve to an unsafe root (`/`, `$HOME`, `/tmp`)
pub fn copilot_pkg_dir(copilot_bin: &Path, home_dir: &Path) -> Option<PathBuf> {
    let mut dir = copilot_bin.parent()?;
    for _ in 0..4 {
        let pkg_json = dir.join("package.json");
        if pkg_json.is_file() && is_copilot_package(&pkg_json) {
            // Reject overly broad directories
            if crate::is_unsafe_root(dir, home_dir) {
                return None;
            }
            return Some(dir.to_path_buf());
        }
        dir = dir.parent()?;
    }
    None
}

/// Find the Copilot CLI SEA extraction cache directory on Linux.
///
/// Copilot CLI ships as a SEA (Single Executable Application) binary that extracts
/// its Node.js runtime to a platform-specific cache directory on first run.
/// On Linux this is `~/.cache/copilot/pkg/linux-{arch}/`.
///
/// Returns `Some(path)` if the directory exists or can reasonably be created
/// (parent exists). The sandbox needs read+exec access to this directory for
/// Copilot's re-exec mechanism to work.
pub fn copilot_sea_cache_dir(home_dir: &Path) -> Option<PathBuf> {
    let pkg_base = home_dir.join(".cache/copilot/pkg");

    // Return the path if it exists OR if the parent (.cache/copilot) exists
    // so that pre-flight extraction can create it.
    if pkg_base.exists() || pkg_base.parent().is_some_and(Path::exists) {
        Some(pkg_base)
    } else {
        None
    }
}

/// Check if a `package.json` file belongs to `@github/copilot`.
fn is_copilot_package(pkg_json: &Path) -> bool {
    let Ok(contents) = std::fs::read_to_string(pkg_json) else {
        return false;
    };
    // Fast-path: skip JSON parsing if the package name isn't mentioned at all
    if !contents.contains("@github/copilot") {
        return false;
    }
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&contents) else {
        return false;
    };
    v.get("name").and_then(|n| n.as_str()) == Some("@github/copilot")
}

/// Discover the global git hooks directory from `core.hooksPath`.
///
/// Runs `git config --global core.hooksPath`, expands `~`, canonicalizes,
/// and validates the result. Returns `None` when:
/// - `core.hooksPath` is not set or the directory doesn't exist
/// - the path resolves to an unsafe root
/// - the path is not under `$HOME` (prevents arbitrary filesystem reads)
/// - the path is too shallow under `$HOME` (must be ≥3 components deep,
///   e.g. `~/.config/git/hooks` OK, `~/hooks` rejected as too broad)
pub fn git_hooks_path(home_dir: &Path) -> Option<PathBuf> {
    // `Path::new(".")` — this query is about the USER's global config, not any
    // particular repository, so it intentionally runs in the process cwd.
    // `crate::git::command` does not blank global config (see its `harden`
    // docs); doing so would break exactly this detection.
    let output = crate::git::output(Path::new("."), &["config", "--global", "core.hooksPath"])?;
    if !output.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if raw.is_empty() {
        return None;
    }
    // Expand ~ to home dir
    let expanded = if let Some(rest) = raw.strip_prefix("~/") {
        home_dir.join(rest)
    } else {
        PathBuf::from(&raw)
    };
    // Canonicalize to resolve symlinks
    let resolved = std::fs::canonicalize(&expanded).unwrap_or(expanded);
    // Safety: reject unsafe roots
    if crate::is_unsafe_root(&resolved, home_dir) {
        return None;
    }
    // Must be under $HOME — prevents punching read holes in arbitrary fs paths
    let suffix = resolved.strip_prefix(home_dir).ok()?;
    // Must be ≥3 components deep under $HOME to prevent overly broad reads.
    // e.g. ~/.config/git/hooks (3 components) is OK,
    //      ~/hooks (1 component) is too broad.
    if suffix.components().count() < 3 {
        return None;
    }
    if resolved.is_dir() {
        Some(resolved)
    } else {
        None
    }
}

/// The hooks directory each root's repository configures with `core.hooksPath`
/// (husky's `.husky/_`, a committed `.githooks`), resolved to an absolute path.
///
/// Git runs hooks from that directory instead of `<gitdir>/hooks`, so the
/// `.git/hooks` write deny protects nothing while it is set: the directory
/// gets the same deny. Every non-command scope counts (system, global, local,
/// worktree, and their includes); the last one wins, as in git. The `-c
/// core.hooksPath=/dev/null` the hardened invoker adds is the `command` scope
/// and is skipped. A relative value is relative to the worktree top level.
///
/// The flag says the nested-repository walk stopped at its directory cap, so
/// a repository below it may not have been probed; the caller warns.
/// The second list names each root whose config could not be read in time;
/// the caller warns with it rather than launching unannounced.
///
/// The repositories above a root count too, whether or not the root has its
/// own. Those only ever warn: a launch must not depend on them.
pub fn repo_hooks_dirs(roots: &[PathBuf]) -> (Vec<PathBuf>, Vec<String>, bool) {
    let mut dirs = Vec::new();
    let mut problems = Vec::new();
    let top: Vec<&Path> = roots.iter().map(PathBuf::as_path).collect();
    // Submodules and repositories below a root carry their own config.
    let (nested, truncated) =
        crate::sandbox::repo_walk(&top, 3, crate::sandbox::has_dot_git_or_is_bare, None);
    let mut all: Vec<PathBuf> = roots.to_vec();
    all.extend(nested.into_iter().filter(|n| !roots.contains(n)));
    // Linux refuses a linked hooks directory itself (`symlinked_overlays`).
    let follow_links = cfg!(target_os = "macos");
    if follow_links {
        for (hooks, git_dir) in linked_git_hooks(&all) {
            let mut within = top.clone();
            within.push(&git_dir);
            push_linked_hooks(&mut dirs, &hooks, &within);
        }
    }
    for root in all.iter().filter(|r| r.is_dir()) {
        let (configured, unread) = configured_hooks_dirs(root);
        problems.extend(unread);
        for dir in configured {
            // Both spellings: the configured path, so a symlink on it cannot be
            // swapped, and the directory it resolves to.
            let lexical = lexical_normalize(&dir);
            let resolved = crate::config::canonicalize_deepest(&lexical);
            for d in [lexical, resolved] {
                if !dirs.contains(&d) {
                    dirs.push(d);
                }
            }
            if follow_links {
                push_linked_hooks(&mut dirs, &dir, &top);
            }
        }
    }
    for root in surrounding_repositories(&all) {
        let (configured, unread) = configured_hooks_dirs(root);
        for problem in unread {
            crate::ui::warn(&format!(
                "could not read core.hooksPath in {problem}, so the hooks directory that \
                 surrounding repository uses is not write-protected this session"
            ));
        }
        for dir in configured {
            if follow_links {
                push_linked_hooks(&mut dirs, &dir, &top);
            } else if let Some(w) = push_mountable_hooks(&mut dirs, &dir, &top) {
                crate::ui::warn(&w);
            }
        }
    }
    (dirs, problems, truncated)
}

/// The repositories in the directories above `roots`. git only answers for
/// the nearest repository, but hooks also run when the user works in one
/// further out. Up to the filesystem root, as [`linked_git_hooks`]: without a
/// repository a directory costs a few `lstat` calls. A home directory that is
/// a repository counts. `GIT_CEILING_DIRECTORIES` does not: it limits where git
/// searches from here, not which repositories the user works in.
fn surrounding_repositories(roots: &[PathBuf]) -> Vec<&Path> {
    let mut seen: std::collections::HashSet<&Path> = roots.iter().map(PathBuf::as_path).collect();
    roots
        .iter()
        .flat_map(|r| r.ancestors().skip(1))
        .filter(|d| seen.insert(d) && crate::sandbox::has_dot_git_or_is_bare(d))
        .collect()
}

/// Add the hooks directory of a surrounding repository where protection is a
/// bind mount (Linux). Returns a warning for what a mount cannot hold, since
/// the launch works without it.
fn push_mountable_hooks(dirs: &mut Vec<PathBuf>, hooks: &Path, within: &[&Path]) -> Option<String> {
    let inside = |p: &Path| within.iter().any(|r| p.starts_with(r) && p != *r);
    let target = crate::config::canonicalize_deepest(&lexical_normalize(hooks));
    let holds_root = within.iter().any(|r| r.starts_with(&target));
    let named = crate::sandbox::validate_sbpl_path(&target).is_ok();
    let shown = crate::audit::escape_path(&hooks.to_string_lossy());
    if named && !holds_root && !dirs.contains(&target) {
        dirs.push(target.clone());
    }
    if within.contains(&target.as_path()) || (inside(&target) && !named) {
        return Some(format!(
            "the git hooks directory {shown} of a surrounding repository is not write-protected \
             this session: it is a whole writable directory, or its path has ( ) \" ; or \\. \
             Point core.hooksPath at a separate directory."
        ));
    }
    crate::sandbox::resolution_entries(hooks)
        .iter()
        .any(|entry| entry.is_symlink() && inside(entry))
        .then(|| {
            format!(
                "the git hooks directory {shown} of a surrounding repository is reached through \
                 a symlink the session can replace. Point core.hooksPath at the real directory."
            )
        })
}

/// Each `core.hooksPath` directory in effect for the repository `root` is in,
/// as configured, and why a value could not be read or used.
fn configured_hooks_dirs(root: &Path) -> (Vec<PathBuf>, Vec<String>) {
    let (mut dirs, mut problems) = (Vec::new(), Vec::new());
    let shown = crate::audit::escape_path(&root.to_string_lossy());
    let args = [
        "config",
        "-z",
        "--show-scope",
        "--includes",
        "--path",
        "--get-all",
        "core.hooksPath",
    ];
    let out = match crate::git::try_output(root, &args) {
        Ok(out) => out,
        Err(crate::git::GitOutputError::Io(e)) => {
            return (dirs, vec![format!("{shown}: {e}")]);
        }
        Err(_) => return (dirs, problems),
    };
    // `-z`: scope NUL value NUL, repeated. Not trimmed: the value is used
    // exactly as git will use it, or refused.
    let text = String::from_utf8_lossy(&out.stdout);
    let fields: Vec<&str> = text.split('\0').collect();
    let scoped: Vec<&[&str]> = fields
        .chunks_exact(2)
        .filter(|kv| kv[0] != "command")
        .collect();
    let mut values: Vec<String> = scoped.last().map(|kv| kv[1].into()).into_iter().collect();
    // git skips the repository's own config, without an error, when it
    // cannot read the repository.
    if !scoped
        .iter()
        .any(|kv| matches!(kv[0], "local" | "worktree"))
    {
        match hooks_paths_on_disk(root) {
            Ok((found, warnings)) => {
                values.extend(found);
                for w in &warnings {
                    crate::ui::warn(w);
                }
            }
            Err(e) => problems.push(format!("{shown}: {e}")),
        }
    }
    for raw in values.iter().filter(|raw| !raw.is_empty()) {
        if raw.trim() != raw || raw.chars().any(char::is_control) {
            problems.push(format!(
                "{shown}: the value has surrounding whitespace or control characters"
            ));
            continue;
        }
        let raw = Path::new(raw);
        dirs.push(if raw.is_absolute() {
            raw.to_path_buf()
        } else if root.join(".git").symlink_metadata().is_ok() {
            root.join(raw)
        } else {
            match crate::git::project_root(root) {
                Ok(top) => top.join(raw),
                Err(_) => root.join(raw),
            }
        });
    }
    (dirs, problems)
}

/// The names git runs as hooks (githooks(5)). Used only where a hooks
/// directory is too broad to deny as a whole.
pub(crate) const GIT_HOOK_NAMES: &[&str] = &[
    "applypatch-msg",
    "commit-msg",
    "fsmonitor-watchman",
    "p4-changelist",
    "p4-post-changelist",
    "p4-pre-submit",
    "p4-prepare-changelist",
    "post-applypatch",
    "post-checkout",
    "post-commit",
    "post-index-change",
    "post-merge",
    "post-receive",
    "post-rewrite",
    "post-update",
    "pre-applypatch",
    "pre-auto-gc",
    "pre-commit",
    "pre-merge-commit",
    "pre-push",
    "pre-rebase",
    "pre-receive",
    "prepare-commit-msg",
    "proc-receive",
    "push-to-checkout",
    "reference-transaction",
    "sendemail-validate",
    "update",
];

/// Each `<gitdir>/hooks` that is a symlink, with its git directory, for every
/// root and every directory above one. Not only the nearest: git skips a `.git`
/// it does not accept as a repository and searches on.
fn linked_git_hooks(roots: &[PathBuf]) -> Vec<(PathBuf, PathBuf)> {
    let mut found = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let above = roots.iter().flat_map(|r| r.ancestors());
    for git_dir in above.filter(|d| seen.insert(*d)).flat_map(git_dirs_on_disk) {
        let hooks = git_dir.join("hooks");
        if hooks.is_symlink() && !found.iter().any(|(h, _)| *h == hooks) {
            found.push((hooks, git_dir));
        }
    }
    found
}

/// Add what the hooks directory `hooks` leads to: each symlink on the way,
/// wherever it is, so none can be re-pointed, and the directory at the end,
/// which may not exist yet. A directory that holds one of `within` cannot be
/// denied as a whole without stopping all work there, so its hook files are.
/// A path no rule can name is left out with a warning: the launch works
/// without it today.
fn push_linked_hooks(dirs: &mut Vec<PathBuf>, hooks: &Path, within: &[&Path]) {
    let inside = |p: &Path| within.iter().any(|r| p.starts_with(r) && p != *r);
    let mut wanted: Vec<PathBuf> = crate::sandbox::resolution_entries(hooks)
        .iter()
        .filter(|entry| entry.is_symlink())
        .filter_map(|link| {
            let parent = crate::config::canonicalize_deepest(link.parent()?);
            Some(parent.join(link.file_name()?))
        })
        .collect();
    let target = crate::config::canonicalize_deepest(hooks);
    if within.iter().any(|r| r.starts_with(&target)) {
        wanted.extend(
            GIT_HOOK_NAMES
                .iter()
                .map(|name| target.join(name))
                .filter(|file| inside(file)),
        );
    } else {
        wanted.push(target);
    }
    for path in wanted {
        if dirs.contains(&path) {
            continue;
        }
        if crate::sandbox::validate_sbpl_path(&path).is_err() {
            crate::ui::warn(&format!(
                "the git hooks directory {} is not write-protected this session: the sandbox \
                 profile cannot name that path. Rename it to a path without ( ) \" ; or \\.",
                crate::audit::escape_path(&path.to_string_lossy())
            ));
            continue;
        }
        dirs.push(path);
    }
}

/// `core.hooksPath` as the config files of `root`'s own git directories set
/// it, whether or not git accepts the repository, and a warning for each file
/// that could not be read in full. git is only started for a file that can
/// hold the key, so an ordinary launch pays two small reads.
fn hooks_paths_on_disk(root: &Path) -> Result<(Vec<String>, Vec<String>), String> {
    let (mut values, mut warnings) = (Vec::new(), Vec::new());
    for file in git_dirs_on_disk(root)
        .iter()
        .flat_map(|d| [d.join("config"), d.join("config.worktree")])
    {
        let regular = match crate::untrusted::read_untrusted(&file, 1 << 20) {
            Ok(Some(text)) => {
                let lower = text.to_ascii_lowercase();
                if !lower.contains("hookspath") && !lower.contains("[include") {
                    continue;
                }
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            // Too large, a link or not UTF-8: git can still read those.
            _ => std::fs::metadata(&file).is_ok_and(|m| m.is_file()),
        };
        let name = file.to_string_lossy();
        // Without its includes when git cannot read the file with them. A file
        // git cannot read at all must not stop the launch that repairs it.
        let mut complete = false;
        for includes in ["--includes", "--no-includes"] {
            if !regular {
                break;
            }
            let args = [
                "config",
                "-z",
                "--file",
                &name,
                includes,
                "--path",
                "--get-all",
                "core.hooksPath",
            ];
            let out = crate::git::try_output(root, &args).map_err(|e| e.to_string())?;
            if matches!(out.status.code(), Some(0 | 1)) {
                let found = String::from_utf8_lossy(&out.stdout);
                values.extend(found.split_terminator('\0').next_back().map(String::from));
                complete = includes == "--includes";
                break;
            }
        }
        if !complete {
            warnings.push(format!(
                "git cannot read all of {}; a core.hooksPath directory set in the part it cannot \
                 read, or in a file it includes, is not write-protected this session",
                crate::audit::escape_path(&name)
            ));
        }
    }
    Ok((values, warnings))
}

/// `a/./b/../c` to `a/c` without touching the filesystem.
fn lexical_normalize(p: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// Resolve the shared `.git` directory that governs `dir`, if any.
///
/// This is the directory that actually holds `hooks/` and `config` — the two
/// files that make a repo a persistence vector:
/// - normal repo → `<repo>/.git`
/// - worktree    → the **main** repo's `.git` (the worktree's own `.git` is a file)
/// - bare repo   → the repo directory itself
/// - a path *inside* a repo → that repo's `.git` (git walks up)
///
/// Returns `None` when `dir` is not in a git repository or does not exist.
/// Callers must treat that as a no-op, never an error.
///
/// Unlike [`git_common_dir`] this applies **no** unsafe-root/`$HOME` filtering.
/// A path it returns can only ever narrow access, because the caller turns it
/// into write denies, so there is nothing for a filter to protect against.
/// `git_common_dir` needs those filters because it also grants access.
///
/// The asymmetry runs the other way, and it is the part worth guarding: a
/// `None` here means the denies are never emitted, so every new reason to
/// return `None` fails **open**. An error from git is not one of them: git
/// reports a damaged repository the way it reports none, so the answer then
/// comes from the files on disk. Do not add a refusal that a repo
/// can trigger through its own config. `rev-parse` is on
/// `git::CONTENT_FREE_SUBCOMMANDS` for exactly this reason: were it not, a
/// hostile `filter.*.clean` in a granted repo would make the hardened invoker
/// refuse, and that repo's `.git/hooks` would lose its deny.
pub fn git_dir_of(dir: &Path) -> Option<PathBuf> {
    try_git_dir_of(dir).ok().flatten()
}

/// Fallible counterpart to [`git_dir_of`] for writable-root protection.
///
/// Returns `Ok(None)` when `dir` does not exist or is not inside a git
/// repository, `Ok(Some(gitdir))` when resolved (by `git` or the git-free
/// fallback), and `Err` when neither found a gitdir and `git` timed out or
/// failed to run, or `dir` has a `.git` entry that leads nowhere
/// ([`unresolved_dot_git`]).
pub fn try_git_dir_of(dir: &Path) -> Result<Option<PathBuf>, String> {
    Ok(try_git_dir_of_with(git_common_dir_query(dir), dir)?.map(|(found, _)| found))
}

/// [`try_git_dir_of`] for a caller that *grants* access to the result: `None`
/// when git could not confirm the directory. The fallback takes the word of
/// files an earlier session may have written, which is enough for a deny only.
pub fn try_confirmed_git_dir_of(dir: &Path) -> Result<Option<PathBuf>, String> {
    Ok(try_git_dir_of_with(git_common_dir_query(dir), dir)?
        .and_then(|(found, confirmed)| confirmed.then_some(found)))
}

fn git_common_dir_query(dir: &Path) -> Option<std::process::Command> {
    crate::git::command(dir, &["rev-parse", "--git-common-dir"])
}

/// [`git_dir_of`] with the hardened invoker's result injected.
///
/// Exists so the no-trusted-git arm is reachable in a test: `trusted_git()`
/// caches in a `OnceLock`, so on a host that has git the fallback branch is
/// otherwise unreachable and a revert of the wiring goes unnoticed.
#[cfg(test)]
fn git_dir_of_with(cmd: Option<std::process::Command>, dir: &Path) -> Option<PathBuf> {
    let found = try_git_dir_of_with(cmd, dir).ok().flatten();
    found.map(|(found, _)| found)
}

/// The flag is true only when git itself named the directory.
fn try_git_dir_of_with(
    cmd: Option<std::process::Command>,
    dir: &Path,
) -> Result<Option<(PathBuf, bool)>, String> {
    // git exits the same way for "no repository here" and for a repository it
    // cannot read, so the files on disk decide which it is.
    let unanswered = || match gitdir_without_git_ancestors(dir) {
        Some(found) => Ok(Some((found, false))),
        None => unresolved_dot_git(dir).map_or(Ok(None), Err),
    };
    let Some(cmd) = cmd else {
        // No trusted git on this machine, or one that could not be confined.
        // Before this fallback existed, that returned `None` and every
        // gitdir-derived deny for a worktree, bare, or separate-gitdir repo
        // silently vanished — the fail-open the doc comment above warns about,
        // now reachable on an ordinary machine whose git simply lives outside
        // the trusted directories.
        //
        // Reading `<dir>/.git` and bare-repo metadata via `lstat` / `O_NONBLOCK`
        // recovers all layouts without running anything and is not a
        // PATH-hijack surface.
        return unanswered();
    };
    let output = match crate::git::output_bounded(cmd, crate::git::GIT_TIMEOUT) {
        Ok(output) => output,
        Err(e) => {
            if !dir.is_dir() {
                return Ok(None);
            }
            // A wedged or unspawnable git (e.g. a planted FIFO in `config`)
            // must not strip persistence denies: fall back to git-free
            // discovery across `dir` and its ancestors, and fail closed if no
            // gitdir can be confirmed.
            return gitdir_without_git_ancestors(dir)
                .map(|found| Some((found, false)))
                .ok_or_else(|| {
                    format!("failed to resolve git directory for {}: {e}", dir.display())
                });
        }
    };
    let raw = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !output.status.success() || raw.is_empty() {
        return unanswered();
    }
    // git prints the common dir relative to `dir` (`.git`, `../.git`, `.` for a
    // bare repo) unless it is absolute (worktree).
    let path = if Path::new(&raw).is_absolute() {
        PathBuf::from(&raw)
    } else {
        dir.join(&raw)
    };
    let resolved = std::fs::canonicalize(&path).unwrap_or(path);
    if resolved.is_dir() {
        Ok(Some((resolved, true)))
    } else {
        unanswered()
    }
}

/// Why the `.git` entry of `dir` itself leads to no git directory, when that
/// leaves something writable unprotected.
///
/// `None` without such an entry (one in a parent directory says nothing about
/// `dir`), and when it names a missing directory outside `dir`: a stale
/// worktree or a copied submodule, with nothing below `dir` to protect.
fn unresolved_dot_git(dir: &Path) -> Option<String> {
    let dot_git = dir.join(".git");
    std::fs::symlink_metadata(&dot_git).ok()?;
    let target = std::fs::read_link(&dot_git).ok().or_else(|| {
        let text = crate::untrusted::read_untrusted(&dot_git, 4096).ok()??;
        gitdir_pointer(&text).map(PathBuf::from)
    });
    if let Some(target) = target {
        let target = lexical_normalize(&dir.join(target));
        if !crate::config::canonicalize_deepest(&target)
            .starts_with(crate::config::canonicalize_deepest(dir))
        {
            return None;
        }
    }
    let shown = |path: &Path| crate::audit::escape_path(&path.to_string_lossy());
    let (dot_git, dir) = (shown(&dot_git), shown(dir));
    Some(format!(
        "{dot_git} does not lead to a git directory, so cplt cannot write-protect the hooks \
         and config of that repository. Outside the sandbox, run `git status` in {dir} to see \
         what is wrong and restore the git directory, or remove {dot_git} if this is not a \
         repository. Then launch again."
    ))
}

/// The git directories `root` itself leads to, read from disk without git:
/// the one its `.git` entry names (or `root`, for a bare repository) and the
/// shared one behind it. Parent directories are not searched.
///
/// For denies only. It holds when git cannot read the repository, and when git
/// reports another one: while this one is damaged, git may answer with an
/// outer repository instead.
pub fn git_dirs_on_disk(root: &Path) -> Vec<PathBuf> {
    let Some(named) = own_git_dir(root) else {
        return Vec::new();
    };
    let common = resolve_commondir(named.clone());
    let mut dirs = vec![common];
    // A linked worktree's admin directory too: a separate git directory can
    // have the same kind of path.
    if !dirs.contains(&named) {
        dirs.push(named);
    }
    dirs
}

/// The paths git follows from `root` to its git directory, as written: a
/// `.git` file or link, the directory that file names, and the one a
/// `commondir` names. Empty when `.git` is an ordinary directory. The
/// repository may start above `root`, as git searches parent directories.
pub fn git_dir_spellings(root: &Path) -> Vec<PathBuf> {
    let Some(top) = root.ancestors().find(|a| {
        std::fs::symlink_metadata(a.join(".git")).is_ok() || (*a == root && is_bare_layout(a))
    }) else {
        return Vec::new();
    };
    let mut paths = Vec::new();
    let dot_git = top.join(".git");
    if std::fs::symlink_metadata(&dot_git).is_ok_and(|m| !m.is_dir()) {
        paths.extend(pointer_target(top));
        paths.push(dot_git);
    }
    paths.extend(own_git_dir(top).and_then(|named| commondir_target(&named)));
    paths
}

/// `<main>` when `git_dir` is `<main>/worktrees/<name>`.
pub(crate) fn worktree_main(git_dir: &Path) -> Option<PathBuf> {
    let main = git_dir.parent().filter(|p| p.ends_with("worktrees"))?;
    main.parent()
        .filter(|m| has_git_dir_layout(m))
        .map(Path::to_path_buf)
}

/// Whether `dir` has the `config` git writes into every git directory. The
/// other entries stay writable for git, so a damaged repository can lack them.
fn has_git_dir_layout(dir: &Path) -> bool {
    matches!(
        crate::untrusted::read_untrusted(&dir.join("config"), 1 << 20),
        Ok(Some(text)) if text.to_ascii_lowercase().contains("repositoryformatversion")
    )
}

/// Follow `<gitdir>/commondir` if present as a regular non-symlink file.
fn resolve_commondir(resolved: PathBuf) -> PathBuf {
    // git writes `../..` for every worktree, so a missing or different
    // `commondir` there is damage.
    if let Some(main) = worktree_main(&resolved) {
        return main;
    }
    // A worktree's pointer names `<main>/.git/worktrees/<name>`, which is NOT
    // the directory that holds `hooks/` and `config` — those live in the shared
    // dir, which `git rev-parse --git-common-dir` returns and which the
    // per-worktree dir names in its own `commondir` file (git writes literally
    // `../..`). Returning the per-worktree dir would satisfy nothing: the denies
    // would land on paths that do not exist while the real hooks stayed open.
    //
    // Submodules and `--separate-git-dir` repos have no `commondir`; their
    // pointer already names the common dir, so they fall through unchanged.
    if let Some(common) = commondir_target(&resolved) {
        let common = std::fs::canonicalize(&common).unwrap_or(common);
        if common.is_dir() {
            return common;
        }
    }
    resolved
}

/// The path in `<git_dir>/commondir`, joined to `git_dir` when relative.
fn commondir_target(git_dir: &Path) -> Option<PathBuf> {
    // `commondir` is agent-writable (not write-denied): refuse a FIFO/symlink.
    let raw = crate::untrusted::read_untrusted(&git_dir.join("commondir"), 4096).ok()??;
    let raw = raw.trim();
    (!raw.is_empty()).then(|| git_dir.join(raw))
}

/// Recognize a bare git repository (or gitdir itself) without running git.
///
/// Uses `symlink_metadata` (`lstat`) so a planted FIFO or symlink at `HEAD`,
/// `objects`, `refs`, `commondir`, or `config` never blocks or redirects
/// discovery.
fn is_bare_layout(dir: &Path) -> bool {
    let entry = |name: &str| std::fs::symlink_metadata(dir.join(name));
    let dir_or_link = |name: &str| entry(name).is_ok_and(|m| m.is_dir() || m.is_symlink());
    let head = entry("HEAD").is_ok_and(|m| !m.is_dir());
    (head
        && ((dir_or_link("objects") && dir_or_link("refs"))
            || entry("commondir").is_ok_and(|m| !m.is_dir())))
        || has_git_dir_layout(dir)
}

/// Resolve `<dir>`'s git directory without running git, walking up ancestors
/// (stopping if an ancestor owns a `.git` entry, matching git's own search).
fn gitdir_without_git_ancestors(dir: &Path) -> Option<PathBuf> {
    if !dir.is_dir() {
        return None;
    }
    for ancestor in dir.ancestors() {
        if std::fs::symlink_metadata(ancestor.join(".git")).is_ok() || is_bare_layout(ancestor) {
            return gitdir_without_git(ancestor);
        }
    }
    None
}

/// Resolve `<dir>`'s git directory by reading `<dir>/.git` or recognizing a
/// bare repository layout, without running git.
///
/// Used when no trusted git binary exists or `git` gives no answer. Handles all
/// layouts that matter for persistence denies:
/// - `<dir>/.git` directory → an ordinary repo, the gitdir is `<dir>/.git`
/// - `<dir>/.git` file      → a worktree or submodule, holding `gitdir: <path>`
/// - bare repository        → `<dir>` itself (having `HEAD` plus `objects` &
///   `refs`, or `commondir`)
///
/// The pointer is resolved relative to `<dir>` when relative, canonicalized,
/// and accepted only if it is a directory — matching what the git-backed path
/// returns. Deliberately no validation beyond that: the result is turned into
/// write denies by the caller, so a wrong answer can only over-deny, never
/// grant. (`git_common_dir` returns before granting whenever there is no
/// trusted git, because its commondir-steering check runs the invoker too.)
fn gitdir_without_git(dir: &Path) -> Option<PathBuf> {
    let named = own_git_dir(dir)?;
    if dir.join(".git").is_dir() {
        return Some(named);
    }
    Some(resolve_commondir(named))
}

/// The git directory `dir` names, before any `commondir` is followed.
fn own_git_dir(dir: &Path) -> Option<PathBuf> {
    let dot_git = dir.join(".git");
    if std::fs::symlink_metadata(&dot_git).is_ok() {
        // `metadata`, not `symlink_metadata`: git follows a `.git` symlink to a
        // directory, and the git-backed path canonicalizes to the target. Not
        // following it here would drop straight to the `read_to_string` branch,
        // fail with EISDIR, and lose the target's denies.
        let meta = std::fs::metadata(&dot_git).ok()?;
        if meta.is_dir() {
            return std::fs::canonicalize(&dot_git).ok().or(Some(dot_git));
        }
        let path = pointer_target(dir)?;
        let resolved = std::fs::canonicalize(&path).unwrap_or(path);
        if !resolved.is_dir() {
            // A worktree whose admin directory is gone still has its main one.
            return worktree_main(&lexical_normalize(&resolved));
        }
        return Some(resolved);
    }
    is_bare_layout(dir)
        .then(|| std::fs::canonicalize(dir).ok())
        .flatten()
}

/// The path the `.git` file in `dir` names, joined to `dir` when relative.
fn pointer_target(dir: &Path) -> Option<PathBuf> {
    // Regular file only. `read_regular_following` opens with O_NONBLOCK and
    // fstats the open fd so neither a planted FIFO nor a TOCTOU swap between
    // stat and open can block the launch, and caps the read at 4 KiB.
    let contents = crate::untrusted::read_regular_following(&dir.join(".git"), 4096).ok()??;
    gitdir_pointer(&contents).map(|p| dir.join(p))
}

/// The path in a `.git` file.
fn gitdir_pointer(contents: &str) -> Option<&str> {
    contents
        .lines()
        .find_map(|l| l.trim().strip_prefix("gitdir:"))
        .map(str::trim)
        .filter(|p| !p.is_empty())
}

/// Why [`git_common_dir`] left a worktree's shared git dir ungranted. Discovery
/// only returns it: a launch prints [`Self::warning`], `cplt doctor` shows it as
/// a finding, so neither reports it twice.
#[derive(Debug, PartialEq, Eq)]
pub struct CommonDirProblem {
    pub message: String,
    pub fix: String,
}

impl CommonDirProblem {
    /// The one-line startup warning.
    #[must_use]
    pub fn warning(&self) -> String {
        format!("{} {}.", self.message, self.fix)
    }
}

/// Detect if the project is a git worktree and return the shared `.git` directory.
///
/// In a git worktree, the project's `.git` is a file pointing to the main repo's
/// `.git/worktrees/<name>`. Git operations need read+write access to the shared
/// `.git` directory (objects, refs, packed-refs, etc.).
///
/// The grant is `None` when:
/// - Not in a git repo
/// - Not a worktree (regular repo with `.git` dir in project root)
/// - The common dir resolves to an unsafe root
/// - The common dir is not under `$HOME`
/// - The common dir has an SBPL-unsafe character
///
/// The last two come with a [`CommonDirProblem`] unless `allow_write` already
/// covers the dir; otherwise git just fails inside the sandbox with no reason
/// given.
pub fn git_common_dir(
    home_dir: &Path,
    project_dir: &Path,
    allow_write: &[PathBuf],
) -> (Option<PathBuf>, Option<CommonDirProblem>) {
    let resolved = match worktree_common_dir(project_dir) {
        Ok(Some(resolved)) => resolved,
        Ok(None) => return (None, None),
        Err(target) => {
            // The user granting it explicitly is the one-step recovery for a
            // separate gitdir kept outside the project on purpose.
            if allow_write.iter().any(|w| target.starts_with(w)) {
                return (None, None);
            }
            // Escaped: the path comes from a file the agent can write.
            let shown = target.to_string_lossy().escape_debug().to_string();
            return (
                None,
                Some(CommonDirProblem {
                    message: format!(
                        "Not granting the git directory {shown} named by this project's .git \
                         file: it lies outside the project and is not a linked worktree of it, \
                         so git will fail inside the sandbox."
                    ),
                    fix: format!(
                        "If that git directory is yours, grant it with --allow-write {shown}, \
                         or keep the grant with cplt config set --local allow.write {shown}"
                    ),
                }),
            );
        }
    };
    // Safety: reject unsafe roots
    if crate::is_unsafe_root(&resolved, home_dir) {
        return (None, None);
    }
    // An unsafe character here must not brick the launch. `prepare()` validates
    // every path it interpolates into the SBPL profile and returns Err on the
    // first bad one, aborting the run — and this path comes off the filesystem,
    // not out of the user's own config, so a directory named with a quote is
    // enough to stop cplt starting at all. The pressure that creates is to
    // rerun the agent unsandboxed, which costs far more than what is dropped
    // here.
    //
    // Skipping is the safe direction because what gets dropped is a *grant*,
    // not a deny: the gitdir denies are keyed on `<project>/.git` and are
    // emitted either way, and without this grant the common dir is not writable
    // at all — it lies outside both the project tree and the granted home
    // directories. The cost is that in-worktree git fails inside the sandbox,
    // loudly, which the problem explains.
    let quotable = crate::sandbox::validate_sbpl_path(&resolved).is_ok();
    // Must be under $HOME to prevent overly broad filesystem access
    if quotable && resolved.starts_with(home_dir) {
        return (Some(resolved), None);
    }
    if allow_write.iter().any(|w| resolved.starts_with(w)) {
        return (None, None);
    }
    // The character check wins over the $HOME one: config loading rejects an
    // unquotable `--allow-write`, so that fix would not work here.
    let problem = if quotable {
        CommonDirProblem {
            message: format!(
                "Not granting the shared git directory {} (outside $HOME), so git in this \
                 worktree will fail inside the sandbox.",
                resolved.display()
            ),
            // `--allow-write` gets the same grant cplt gives one under `$HOME`:
            // the hooks and config denies stay.
            fix: format!(
                "Move the repository under $HOME, or grant it with --allow-write {}",
                resolved.display()
            ),
        }
    } else {
        CommonDirProblem {
            // Escaped: a newline in the name must not split the line.
            message: format!(
                "Not granting the shared git directory {}: its path has a character \
                 the sandbox profile cannot quote, so git in this worktree will fail \
                 inside the sandbox.",
                resolved.to_string_lossy().escape_debug()
            ),
            fix: "Rename the directory to drop any \" ( ) ; \\ or control character".into(),
        }
    };
    (None, Some(problem))
}

/// The repository behind `dir`, as [`git_dir_of`] reports it, but only when
/// the layout that names it is one git itself wrote: a plain `.git` directory,
/// or a `.git` pointer that [`worktree_common_dir`] confirms (inside the
/// checkout, or a linked worktree whose admin dir points back at it).
///
/// `None` for a pointer file or link the target repository does not confirm,
/// and for a `commondir` steered at another repository. Both are files in the
/// checkout the agent can write, so anything that binds to a repository
/// identity (the trust store) must not take their word for it.
#[must_use]
pub fn verified_git_dir_of(dir: &Path) -> Option<PathBuf> {
    match worktree_common_dir(dir) {
        Err(_) => None,
        Ok(Some(common)) => Some(common),
        Ok(None) => {
            let common = git_dir_of(dir)?;
            // A plain repository: git dir and common dir are the same place.
            // A steered `commondir` makes them differ and is refused.
            let git_dir = crate::git::output(dir, &["rev-parse", "--absolute-git-dir"])
                .filter(|o| o.status.success())
                .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
                .and_then(|p| std::fs::canonicalize(p).ok())?;
            if git_dir != common {
                return None;
            }
            // `worktree_common_dir` follows a `.git` symlink before it asks
            // anything, so a link to another repository's `.git` looks like a
            // plain repository. Only a real `.git` directory counts; a bare
            // repository has no toplevel and no `.git` entry to check.
            let top = crate::git::output(dir, &["rev-parse", "--show-toplevel"])
                .filter(|o| o.status.success())
                .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()));
            match top {
                // And `dir` must be in that toplevel: with `core.worktree`
                // set, a `.git` link elsewhere reports the real checkout.
                Some(top) => (std::fs::symlink_metadata(top.join(".git"))
                    .is_ok_and(|m| m.is_dir())
                    && std::fs::canonicalize(dir).is_ok_and(|d| {
                        std::fs::canonicalize(&top).is_ok_and(|t| d.starts_with(t))
                    }))
                .then_some(common),
                // A bare repository: `dir` must be inside it. A `.git` link
                // to a bare repository also has no toplevel.
                None => std::fs::canonicalize(dir)
                    .is_ok_and(|d| d.starts_with(&common))
                    .then_some(common),
            }
        }
    }
}

/// The shared git dir of a linked worktree or separate gitdir, with a steered
/// `commondir` rejected. `None` for a plain repo, whose `.git` the project grant
/// already covers. `Err` when the project's `.git` file points outside the
/// project at something that is not a linked worktree of it. No unsafe-root or
/// `$HOME` filtering: [`git_common_dir`] applies that.
fn worktree_common_dir(project_dir: &Path) -> Result<Option<PathBuf>, PathBuf> {
    let Some(resolved) = git_dir_of(project_dir) else {
        return Ok(None);
    };
    // `git_dir_of` runs the hardened invoker and canonicalizes; it also
    // subsumes the old `raw == ".git"` spelling check, because the comparison
    // below is against the *resolved* local `.git` rather than git's output.
    // Not a worktree — the common dir is the project's own `.git` directory,
    // which the project grant already covers.
    let local = project_dir.join(".git");
    if resolved == std::fs::canonicalize(&local).unwrap_or_else(|_| local.clone()) {
        return Ok(None);
    }
    // `--git-common-dir` is not trustworthy on its own: git derives it from a
    // `commondir` file inside the gitdir, which sits in the project tree the
    // agent can write. Planting one makes git name *another repository*, and
    // the unsafe-root and $HOME checks wave it through — it is a real git repo
    // under $HOME, so it is neither an unsafe root nor outside home. The grant
    // that follows would hand over that repo's whole object store (every file
    // ever committed, reachable with `git cat-file` regardless of the
    // working-tree deny) plus its refs.
    //
    // Only two layouts are legitimate, and both are relative to the gitdir git
    // actually resolved for this project:
    //   - separate gitdir / plain repo: the common dir *is* the gitdir
    //   - worktree: the common dir is `<gitdir>/../..`, because git writes
    //     literally `../..` into `<main>/.git/worktrees/<name>/commondir`
    // A steered commondir satisfies neither, and is never named in a warning.
    let Some(git_dir) = crate::git::output(project_dir, &["rev-parse", "--absolute-git-dir"])
        .filter(|o| o.status.success())
        .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
    else {
        return Ok(None);
    };
    let git_dir = std::fs::canonicalize(&git_dir).unwrap_or(git_dir);
    let is_worktree_layout = git_dir.parent().and_then(Path::parent) == Some(resolved.as_path());
    if resolved != git_dir && !is_worktree_layout {
        return Ok(None);
    }
    // A `.git` file (or link) at the checkout root is a pointer the agent may
    // have written, from this project dir or an earlier launch one level up.
    // Honour it only when the git dir it names is inside that checkout, or is
    // a linked worktree's admin dir whose `gitdir` file (written by git,
    // outside the project) points back at the `.git` file. A link is never
    // authenticated that way: its target can be another checkout's own
    // pointer. Anything else would grant read+write on an unrelated repo.
    let top = crate::git::output(project_dir, &["rev-parse", "--show-toplevel"])
        .filter(|o| o.status.success())
        .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
        .and_then(|p| std::fs::canonicalize(p).ok());
    let project = std::fs::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
    // No toplevel means a bare repository. The project must then be inside it;
    // a `.git` link in an ancestor naming a bare repository has no toplevel
    // either, and would otherwise be granted from here.
    if top.is_none() && !project.starts_with(&resolved) {
        return Err(git_dir);
    }
    let top = top.unwrap_or(project);
    let entry = top.join(".git");
    let meta = std::fs::symlink_metadata(&entry);
    let is_link = meta.as_ref().is_ok_and(|m| m.file_type().is_symlink());
    let pointer = is_link || meta.as_ref().is_ok_and(std::fs::Metadata::is_file);
    if pointer && !git_dir.starts_with(&top) {
        if is_link {
            return Err(git_dir);
        }
        let back = crate::untrusted::read_untrusted(&git_dir.join("gitdir"), 4096)
            .ok()
            .flatten()
            .map(|s| PathBuf::from(s.trim()))
            .and_then(|p| std::fs::canonicalize(p).ok());
        if !(is_worktree_layout && back.is_some() && back == std::fs::canonicalize(&entry).ok()) {
            return Err(git_dir);
        }
    }
    Ok(Some(resolved))
}

/// Find the Electron `.app/Contents` that a Copilot CLI shim runs under.
///
/// When Copilot is installed via the VS Code extension, the `copilot` binary is a
/// shell script shim that invokes VS Code's Electron runtime:
/// ```text
/// ELECTRON_RUN_AS_NODE=1 "/Applications/Visual Studio Code.app/.../Code Helper (Plugin)" \
///   "/path/to/copilotCLIShim.js" "$@"
/// ```
///
/// The Electron Framework (loaded by `dyld` at startup) lives inside the `.app`
/// bundle. Without read + `file-map-executable` access the sandbox blocks `dyld`
/// from loading it, causing an immediate `SIGABRT`.
///
/// Returns `<bundle>.app/Contents` (not the whole bundle) to limit scope.
/// Only a shell script that references `copilotCLIShim.js` is matched. The
/// editor bundle it points at can be any Electron app (VS Code, VS Code
/// Insiders, or another editor that ships the Copilot shim), but this does not
/// detect the editors themselves or other Electron-based tools.
pub fn discover_electron_app(copilot_bin: &Path) -> Option<PathBuf> {
    // Only process shell scripts (text files), not compiled binaries
    let content = std::fs::read_to_string(copilot_bin).ok()?;
    if !content.starts_with("#!") {
        return None;
    }

    // Must be a Copilot CLI shim — not some unrelated script
    if !content.contains("copilotCLIShim.js") {
        return None;
    }

    // Extract the .app bundle from quoted paths in the shim.
    // The shim uses double-quoted paths: "/.../Something.app/.../Binary"
    for path in extract_quoted_paths(&content) {
        if let Some(app_contents) = find_app_contents(&path) {
            // Verify it's a real macOS app bundle
            if !app_contents.join("Info.plist").is_file() {
                continue;
            }
            // Canonicalize to resolve symlinks, then verify the resolved path
            // still has the .app/Contents structure. Without this check, a
            // symlinked Contents/ could resolve to an arbitrary directory and
            // punch a read+exec hole through the sandbox.
            let canonical = std::fs::canonicalize(&app_contents).unwrap_or(app_contents);
            if canonical.file_name().is_some_and(|n| n == "Contents")
                && canonical
                    .parent()
                    .and_then(|p| p.extension())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
            {
                return Some(canonical);
            }
        }
    }
    None
}

/// Extract double-quoted absolute paths from shell script content.
fn extract_quoted_paths(content: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let bytes = content.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            // Find the closing quote
            if let Some(end) = content[i + 1..].find('"') {
                let inner = &content[i + 1..i + 1 + end];
                if inner.starts_with('/') {
                    paths.push(PathBuf::from(inner));
                }
                i += 2 + end;
                continue;
            }
        }
        i += 1;
    }
    paths
}

/// Walk up from a path to find the outermost `<something>.app/Contents`.
/// Returns the `Contents` directory of the top-level `.app` bundle.
///
/// Electron editors nest helper apps inside the main bundle:
/// `Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/...`
/// We need the outermost bundle (`Visual Studio Code.app/Contents`) because that's
/// where `Electron Framework.framework` lives.
fn find_app_contents(path: &Path) -> Option<PathBuf> {
    let mut result: Option<PathBuf> = None;
    let mut current = path;
    loop {
        if let Some(name) = current.file_name()
            && name == "Contents"
            && let Some(parent) = current.parent()
            && parent
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
        {
            // Keep going — we want the outermost match
            result = Some(current.to_path_buf());
        }
        match current.parent() {
            Some(p) if p != current => current = p,
            _ => break,
        }
    }
    result
}

/// Resolve a command name to its real path (following symlinks).
///
/// Reads `PATH` in-process rather than spawning `which`. `discover_tools` runs
/// on every launch, in the unsandboxed parent, before the agent starts — and it
/// called this once per tool plus once per app dir. Spawning a bare `which`
/// there means a `which` planted in one of the write+exec grants a previous
/// session had (mise shims, `PNPM_HOME`, `~/.bun/bin`) executes as the user.
/// A pure-Rust lookup has nothing to hijack. Same reasoning as
/// `git::TRUSTED_BIN_DIRS`, one rung better: no spawn beats a trusted spawn.
///
/// Not a trusted-directory lookup, deliberately: the point of discovery is to
/// report what is on the user's `PATH`, wherever it lives. The returned path is
/// only ever *reported* or turned into a sandbox grant, never executed — except
/// by `discover_agents`/`discover_copilot`, which run version probes for
/// `cplt doctor` only.
/// The PATH entry for `name` as found — a shim stays a shim. Canonicalize it
/// yourself when you want the target.
pub fn which_on_path(name: &str) -> Option<PathBuf> {
    crate::sandbox::which_binary(name)
}

/// [`which_resolved`] for an agent: a cplt PATH shim is skipped, so the path
/// shown is the real binary the shim stands in for (#514).
fn real_agent_binary(name: &str) -> Option<PathBuf> {
    // Doctor must report the standalone Copilot the launch prefers (#753).
    if name == "copilot" {
        return crate::agent::Agent::Copilot.resolve_binary().ok();
    }
    let path = crate::shim::real_binary(name)?;
    Some(std::fs::canonicalize(&path).unwrap_or(path))
}

fn which_resolved(name: &str) -> Option<PathBuf> {
    let path = crate::sandbox::which_binary(name)?;
    Some(std::fs::canonicalize(&path).unwrap_or(path))
}

/// Find native `.node` modules matching a name in Copilot's package dirs:
/// the old `~/.copilot/pkg/universal/<ver>/prebuilds/<platform>/` and, since
/// the 1.0.9x builds from npm and Homebrew,
/// `<pkg>/<platform>/<ver>/prebuilds/<platform>/`, with `<pkg>` resolved as
/// the launch resolves it ([`crate::sandbox::copilot_pkg_dir`]).
fn find_native_modules(home_dir: &Path, module_name: &str) -> Vec<PathBuf> {
    let mut version_dirs: Vec<PathBuf> = Vec::new();
    let read = |d: &Path| -> Vec<PathBuf> {
        std::fs::read_dir(d)
            .map(|e| e.flatten().map(|e| e.path()).collect())
            .unwrap_or_default()
    };
    version_dirs.extend(read(&home_dir.join(".copilot/pkg/universal")));
    // The launch's own resolver, so `COPILOT_PKG_CACHE_HOME`,
    // `COPILOT_CACHE_HOME` and `XDG_CACHE_HOME` count as they do for Copilot.
    // The default is scanned as well: Copilot's loader still looks there for a
    // newer runtime when a cache variable moves the cache.
    let os = std::env::consts::OS;
    let default = crate::sandbox::copilot_default_pkg_dir(home_dir, os);
    let mut pkg_dirs = vec![default.clone()];
    if let Ok(moved) = crate::sandbox::copilot_pkg_dir(&|n: &str| std::env::var_os(n), home_dir, os)
        && moved != default
    {
        pkg_dirs.push(moved);
    }
    for pkg in pkg_dirs {
        for platform in read(&pkg) {
            version_dirs.extend(read(&platform));
        }
    }

    let mut results = Vec::new();
    for entry in version_dirs {
        let prebuilds = entry.join("prebuilds");
        if !prebuilds.exists() {
            continue;
        }
        // Check all arch directories (darwin-arm64, darwin-x64, etc.)
        if let Ok(arch_entries) = std::fs::read_dir(&prebuilds) {
            for arch_entry in arch_entries.flatten() {
                let module_path = arch_entry.path().join(module_name);
                if module_path.exists() {
                    results.push(module_path);
                }
            }
        }
    }
    results.sort();
    results
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // test code: no unsandboxed parent to protect (#239)
mod tests {
    fn gh_fixture(dir: &std::path::Path, body: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let gh = dir.join("gh");
        std::fs::write(&gh, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).unwrap();
        gh
    }

    const T: std::time::Duration = std::time::Duration::from_secs(10);
    /// The product's 500 ms reader grace is tuned for a prompt launch. On a
    /// loaded runner the reader threads, or a sibling test's fork that still
    /// holds the pipe's write end, can exceed it with the fixture long gone (#1303).
    const G: std::time::Duration = std::time::Duration::from_secs(10);

    fn isolated_gh_lookup(
        gh: &std::path::Path,
        dir: &std::path::Path,
        timeout: std::time::Duration,
        grace: std::time::Duration,
    ) -> Result<Option<String>, String> {
        temp_env::with_vars(
            [
                "HOME",
                "XDG_CONFIG_HOME",
                "XDG_DATA_HOME",
                "XDG_CACHE_HOME",
                "XDG_RUNTIME_DIR",
            ]
            .map(|key| (key, Some(dir.as_os_str()))),
            || super::gh_auth_token_in(gh, timeout, grace, Some(dir)),
        )
    }

    #[test]
    fn gh_lookup_reports_spawn_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let gh = gh_fixture(tmp.path(), "exit 0");
        std::fs::remove_file(&gh).unwrap();
        let err = isolated_gh_lookup(&gh, tmp.path(), T, G).unwrap_err();
        assert_eq!(err, "could not start gh");
    }

    #[test]
    fn gh_lookup_reports_child_timeout() {
        let tmp = tempfile::tempdir().unwrap();
        let gh = gh_fixture(tmp.path(), "exec /bin/sleep 30");
        let timeout = std::time::Duration::from_secs(1);
        let err = isolated_gh_lookup(&gh, tmp.path(), timeout, G).unwrap_err();
        assert_eq!(err, "gh did not exit within 1s");
    }

    #[test]
    fn gh_lookup_reports_stdout_read_miss_after_exit() {
        let tmp = tempfile::tempdir().unwrap();
        let gh = gh_fixture(tmp.path(), "/bin/sleep 2 & exit 0");
        let grace = std::time::Duration::ZERO;
        let err = isolated_gh_lookup(&gh, tmp.path(), T, grace).unwrap_err();
        assert_eq!(err, "could not read gh's stdout after it exited");
    }

    /// #1227: no private state dir means no lookup, and the user is told.
    #[test]
    fn gh_lookup_warns_when_the_state_dir_cannot_be_made() {
        let tmp = tempfile::tempdir().unwrap();
        let gh = gh_fixture(tmp.path(), "echo gho_x");
        let err = super::gh_auth_token_with_state(
            &gh,
            T,
            G,
            None,
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
        )
        .unwrap_err();
        assert!(err.contains("private state dir"), "{err}");
        let msg = super::gh_lookup_failed_message(&err);
        assert!(msg.contains("gh's stored token was not read"), "{msg}");
    }

    /// #1227: a wrapper that fails under the private XDG_STATE_HOME (a mise
    /// shim) is reported with gh's sanitized reason.
    #[test]
    fn gh_lookup_warns_when_a_shim_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let gh = gh_fixture(
            tmp.path(),
            "printf 'mise ERROR No version is set for shim: gh\\033[0m\\nmore\\n' >&2; exit 1",
        );
        let err = super::gh_auth_token_in(&gh, T, G, None).unwrap_err();
        assert_eq!(
            err,
            "gh failed: mise ERROR No version is set for shim: gh[0m"
        );
        assert!(super::gh_lookup_failed_message(&err).contains("mise shim"));
    }

    #[test]
    fn gh_lookup_withholds_stderr_that_holds_a_token() {
        let tmp = tempfile::tempdir().unwrap();
        let gh = gh_fixture(tmp.path(), "echo 'bad gho_secret123' >&2; exit 1");
        let err = super::gh_auth_token_in(&gh, T, G, None).unwrap_err();
        assert!(!err.contains("gho_"), "{err}");
    }

    #[test]
    fn sanitizer_checks_prefixes_after_dropping_control_chars() {
        assert_eq!(
            super::sanitized_stderr(b"bad gh\x07o_abc"),
            "(output withheld)"
        );
    }

    #[test]
    fn sanitizer_withholds_long_hex_and_base62_runs() {
        let hex = format!("err {}", "a1".repeat(20));
        assert_eq!(super::sanitized_stderr(hex.as_bytes()), "(output withheld)");
        let b62 = format!("err {}", "Ab9".repeat(10));
        assert_eq!(super::sanitized_stderr(b62.as_bytes()), "(output withheld)");
        let short = format!("err {}", "Ab9".repeat(9));
        assert_eq!(super::sanitized_stderr(short.as_bytes()), short);
    }

    /// Not logged in is not a failure: nothing to warn about.
    #[test]
    fn gh_lookup_without_a_login_is_quiet() {
        let tmp = tempfile::tempdir().unwrap();
        let gh = gh_fixture(
            tmp.path(),
            "echo 'no oauth token found for github.com' >&2; exit 1",
        );
        assert_eq!(super::gh_auth_token_in(&gh, T, G, None), Ok(None));
    }

    #[test]
    fn gh_lookup_refuses_relative_writable_and_non_regular_config() {
        use crate::untrusted::tests::mkfifo;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let (safe, rw) = (root.join("safe"), root.join("rw"));
        std::fs::create_dir_all(&safe).unwrap();
        std::fs::create_dir_all(&rw).unwrap();
        let writable = vec![rw.clone()];
        let with = |dir: &str, f: &dyn Fn()| {
            temp_env::with_vars([("GH_CONFIG_DIR", Some(dir)), ("XDG_CONFIG_HOME", None)], f);
        };
        let check = || gh_lookup_config_dir(&root, &writable);
        with("rel/gh", &|| {
            assert!(check().is_err(), "relative");
        });
        with(rw.to_str().unwrap(), &|| {
            assert!(check().is_err(), "writable dir");
        });
        with(safe.to_str().unwrap(), &|| {
            assert_eq!(check(), Ok(safe.clone()), "no hosts.yml");
        });
        std::fs::write(rw.join("real.yml"), "github.com:\n").unwrap();
        std::os::unix::fs::symlink(rw.join("real.yml"), safe.join("hosts.yml")).unwrap();
        with(safe.to_str().unwrap(), &|| {
            assert!(check().is_err(), "symlink into writable");
        });
        std::fs::remove_file(safe.join("hosts.yml")).unwrap();
        mkfifo(&safe.join("hosts.yml"));
        with(safe.to_str().unwrap(), &|| {
            assert!(check().is_err(), "FIFO");
        });
        std::fs::remove_file(safe.join("hosts.yml")).unwrap();
        std::fs::write(root.join("dotfiles.yml"), "github.com:\n").unwrap();
        std::os::unix::fs::symlink(root.join("dotfiles.yml"), safe.join("hosts.yml")).unwrap();
        with(safe.to_str().unwrap(), &|| {
            assert!(check().is_ok(), "dotfile-manager link");
        });
        // hosts.yml through a hop that lives in the writable tree.
        std::fs::remove_file(safe.join("hosts.yml")).unwrap();
        std::os::unix::fs::symlink(root.join("dotfiles.yml"), rw.join("hop")).unwrap();
        std::os::unix::fs::symlink(rw.join("hop"), safe.join("hosts.yml")).unwrap();
        with(safe.to_str().unwrap(), &|| {
            assert!(check().is_err(), "hosts.yml hop in writable");
        });
        // The config dir through a hop in the writable tree.
        let other = root.join("other");
        std::fs::create_dir_all(&other).unwrap();
        std::os::unix::fs::symlink(&other, rw.join("dirhop")).unwrap();
        std::os::unix::fs::symlink(rw.join("dirhop"), root.join("cfg")).unwrap();
        with(root.join("cfg").to_str().unwrap(), &|| {
            assert!(check().is_err(), "config dir hop in writable");
        });
        // A file-only grant on hosts.yml.
        let file_grant = vec![other.join("hosts.yml")];
        with(other.to_str().unwrap(), &|| {
            assert!(
                gh_lookup_config_dir(&root, &file_grant).is_err(),
                "file grant"
            );
        });
        // A file-only grant spelled through a symlinked dir, before hosts.yml exists.
        let fresh = root.join("fresh");
        std::fs::create_dir_all(&fresh).unwrap();
        std::os::unix::fs::symlink(&fresh, root.join("freshlink")).unwrap();
        let linked_grant = vec![root.join("freshlink/hosts.yml")];
        with(fresh.to_str().unwrap(), &|| {
            assert!(
                gh_lookup_config_dir(&root, &linked_grant).is_err(),
                "file grant via symlinked dir, hosts.yml missing"
            );
        });
        // config.yml linked to a FIFO in the writable tree stalls gh too.
        mkfifo(&rw.join("cfg.fifo"));
        std::os::unix::fs::symlink(rw.join("cfg.fifo"), fresh.join("config.yml")).unwrap();
        with(fresh.to_str().unwrap(), &|| {
            assert!(check().is_err(), "config.yml into writable FIFO");
        });
        std::fs::remove_file(fresh.join("config.yml")).unwrap();
        // A hosts.yml hard-linked from the writable tree.
        std::fs::write(fresh.join("hosts.yml"), "github.com:\n").unwrap();
        std::fs::hard_link(fresh.join("hosts.yml"), rw.join("hard.yml")).unwrap();
        with(fresh.to_str().unwrap(), &|| {
            assert!(check().is_err(), "hard link");
        });
        // A missing dir under an alias of a writable tree.
        std::os::unix::fs::symlink(&rw, root.join("alias")).unwrap();
        with(root.join("alias/missing/gh").to_str().unwrap(), &|| {
            assert!(check().is_err(), "missing dir via alias");
        });
    }

    use super::*;

    /// Run git in `dir`, ignoring the developer's own git config.
    fn git_in(dir: &Path, args: &[&str]) -> bool {
        std::process::Command::new(crate::git::trusted_git().expect("trusted git"))
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    /// A `commondir` file planted inside the project's own gitdir must not be
    /// able to steer the sandbox grant at a different repository.
    ///
    /// Git reads `$GIT_DIR/commondir` for any gitdir, not only worktrees, and
    /// its contents come straight back out of `git rev-parse
    /// --git-common-dir`. The under-$HOME and unsafe-root checks do not catch
    /// it: the target is a genuine repo in a perfectly ordinary place. Without
    /// the layout check the victim's whole object store would be granted
    /// read+write.
    #[test]
    fn git_common_dir_rejects_a_planted_commondir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = &std::fs::canonicalize(tmp.path()).expect("canonicalize tmp");
        let home = home.as_path();
        let attacker = home.join("attacker");
        let victim = home.join("victim");
        std::fs::create_dir_all(&attacker).expect("mkdir attacker");
        std::fs::create_dir_all(&victim).expect("mkdir victim");
        if !git_in(&attacker, &["init", "-q", "-b", "main"])
            || !git_in(&victim, &["init", "-q", "-b", "main"])
        {
            eprintln!("SKIPPED: git unavailable");
            return;
        }

        // Sanity: an ordinary repo is not a worktree, so there is no grant.
        assert_eq!(
            git_common_dir(home, &attacker, &[]),
            (None, None),
            "a plain repo must not produce a common-dir grant"
        );

        // The agent has write access to its own project tree, so it can write
        // this file. Git now reports the victim's .git as the common dir.
        std::fs::write(
            attacker.join(".git/commondir"),
            victim.join(".git").to_string_lossy().as_bytes(),
        )
        .expect("plant commondir");

        assert_eq!(
            git_common_dir(home, &attacker, &[]),
            (None, None),
            "a planted commondir must not grant access to another repository"
        );
    }

    /// A `.git` file in the project naming another repository's git dir is
    /// not honoured: no grant, and a problem to warn about.
    #[test]
    fn git_common_dir_refuses_a_git_file_pointing_at_another_repo() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = &std::fs::canonicalize(tmp.path()).expect("canonicalize tmp");
        let home = home.as_path();
        let project = home.join("project");
        let other = home.join("other");
        std::fs::create_dir_all(&project).expect("mkdir project");
        std::fs::create_dir_all(&other).expect("mkdir other");
        if !git_in(&other, &["init", "-q", "-b", "main"]) {
            eprintln!("SKIPPED: git unavailable");
            return;
        }
        std::fs::write(
            project.join(".git"),
            format!("gitdir: {}\n", other.join(".git").display()),
        )
        .expect("write .git file");

        let (grant, problem) = git_common_dir(home, &project, &[]);
        assert_eq!(grant, None, "a foreign .git pointer must not be granted");
        let target = std::fs::canonicalize(other.join(".git")).unwrap();
        let problem = problem.expect("the refusal must be reported").warning();
        assert!(
            problem.contains(&format!("--allow-write {}", target.display())),
            "{problem}"
        );
        assert_eq!(
            git_common_dir(home, &project, std::slice::from_ref(&target)),
            (None, None),
            "an explicit --allow-write is the recovery and silences the warning"
        );
    }

    /// The pointer check also covers a launch from a subdirectory, and a
    /// `.git` that is a link to a pointer file.
    #[test]
    fn git_common_dir_refuses_a_foreign_pointer_from_a_subdir_or_link() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = &std::fs::canonicalize(tmp.path()).expect("canonicalize tmp");
        let home = home.as_path();
        let other = home.join("other");
        std::fs::create_dir_all(&other).expect("mkdir other");
        if !git_in(&other, &["init", "-q", "-b", "main"]) {
            eprintln!("SKIPPED: git unavailable");
            return;
        }
        let pointer = format!("gitdir: {}\n", other.join(".git").display());

        let project = home.join("project");
        std::fs::create_dir_all(project.join("sub")).expect("mkdir sub");
        std::fs::write(project.join(".git"), &pointer).expect("write .git");
        let (grant, problem) = git_common_dir(home, &project.join("sub"), &[]);
        assert_eq!(
            grant, None,
            "subdir launch must not grant a foreign pointer"
        );
        assert!(problem.is_some(), "subdir refusal must be reported");

        let linked = home.join("linked");
        std::fs::create_dir_all(&linked).expect("mkdir linked");
        // The link names another checkout's real worktree pointer, whose
        // admin dir points back at that file, not at this project.
        std::fs::write(other.join("f"), "x").expect("write");
        assert!(git_in(&other, &["add", "-A"]), "git add");
        assert!(git_in(&other, &["commit", "-qm", "init"]), "git commit");
        let wt = home.join("other-wt");
        assert!(
            git_in(
                &other,
                &["worktree", "add", "-q", "-b", "feat", &wt.to_string_lossy()]
            ),
            "git worktree add"
        );
        std::os::unix::fs::symlink(wt.join(".git"), linked.join(".git")).expect("symlink");
        let (grant, problem) = git_common_dir(home, &linked, &[]);
        assert_eq!(grant, None, "a linked .git must not grant a foreign repo");
        assert!(problem.is_some(), "link refusal must be reported");
    }

    /// A `.git` link in a parent naming a bare repository has no toplevel, so
    /// a launch from a subdirectory must not be taken for a bare repository.
    #[test]
    fn git_common_dir_refuses_a_bare_link_from_a_subdir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = &std::fs::canonicalize(tmp.path()).expect("canonicalize tmp");
        let home = home.as_path();
        let bare = home.join("bare.git");
        std::fs::create_dir_all(&bare).expect("mkdir bare");
        if !git_in(&bare, &["init", "-q", "--bare"]) {
            eprintln!("SKIPPED: git unavailable");
            return;
        }
        let project = home.join("project");
        std::fs::create_dir_all(project.join("sub")).expect("mkdir sub");
        std::os::unix::fs::symlink(&bare, project.join(".git")).expect("symlink");
        let (grant, _) = git_common_dir(home, &project.join("sub"), &[]);
        assert_eq!(
            grant, None,
            "a bare repository behind a link must not be granted"
        );
        assert_eq!(
            verified_git_dir_of(&project.join("sub")),
            None,
            "and has no verified identity"
        );
        assert_eq!(
            verified_git_dir_of(&project),
            None,
            "nor at the link itself"
        );

        // A repository with `core.worktree` set reports its own checkout as
        // the toplevel of any directory whose `.git` links to it.
        let real = home.join("real");
        std::fs::create_dir_all(&real).expect("mkdir real");
        assert!(git_in(&real, &["init", "-q"]), "git init");
        assert!(
            git_in(&real, &["config", "core.worktree", &real.to_string_lossy()]),
            "git config"
        );
        let foreign = home.join("foreign");
        std::fs::create_dir_all(&foreign).expect("mkdir foreign");
        std::os::unix::fs::symlink(real.join(".git"), foreign.join(".git")).expect("symlink");
        assert_eq!(
            verified_git_dir_of(&foreign),
            None,
            "a link to a repository with core.worktree has no identity"
        );
        assert!(
            verified_git_dir_of(&real).is_some(),
            "the real checkout still does"
        );
        assert_eq!(
            verified_git_dir_of(&bare),
            std::fs::canonicalize(&bare).ok(),
            "a bare repository is still itself"
        );
    }

    /// The layout check must not break the case it exists to allow: a real
    /// `git worktree add` still resolves to the main repo's `.git`.
    #[test]
    fn git_common_dir_still_resolves_a_real_worktree() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = &std::fs::canonicalize(tmp.path()).expect("canonicalize tmp");
        let home = home.as_path();
        let main = home.join("main");
        std::fs::create_dir_all(&main).expect("mkdir main");
        if !git_in(&main, &["init", "-q", "-b", "main"]) {
            eprintln!("SKIPPED: git unavailable");
            return;
        }
        std::fs::write(main.join("f.txt"), "x").expect("write");
        assert!(git_in(&main, &["add", "-A"]), "git add");
        assert!(git_in(&main, &["commit", "-qm", "init"]), "git commit");

        let wt = home.join("wt");
        assert!(
            git_in(
                &main,
                &["worktree", "add", "-q", "-b", "feat", &wt.to_string_lossy()]
            ),
            "git worktree add"
        );

        let expected = std::fs::canonicalize(main.join(".git")).expect("canonicalize .git");
        assert_eq!(
            git_common_dir(home, &wt, &[]),
            (Some(expected), None),
            "a real worktree must still resolve to the main repo's .git"
        );
    }

    /// A common dir that cannot be interpolated into the profile must be
    /// skipped, not turned into a launch failure.
    ///
    /// `prepare()` returns Err on the first path containing an SBPL-unsafe
    /// character, and this path is read off the filesystem — so a directory
    /// named with a quote would otherwise stop cplt starting at all, whose only
    /// remedy is to run the agent unsandboxed.
    #[test]
    fn git_common_dir_skips_an_unquotable_path_instead_of_failing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = &std::fs::canonicalize(tmp.path()).expect("canonicalize tmp");
        let home = home.as_path();
        let main = home.join("ma\"in");
        std::fs::create_dir_all(&main).expect("mkdir main");
        if !git_in(&main, &["init", "-q", "-b", "main"]) {
            eprintln!("SKIPPED: git unavailable");
            return;
        }
        std::fs::write(main.join("f.txt"), "x").expect("write");
        assert!(git_in(&main, &["add", "-A"]), "git add");
        assert!(git_in(&main, &["commit", "-qm", "init"]), "git commit");

        let wt = home.join("wt");
        assert!(
            git_in(
                &main,
                &["worktree", "add", "-q", "-b", "feat", &wt.to_string_lossy()],
            ),
            "git worktree add"
        );

        // Precondition: this really is a path prepare() would reject.
        assert!(
            crate::sandbox::validate_sbpl_path(&main.join(".git")).is_err(),
            "fixture must produce an SBPL-unsafe path"
        );
        let (grant, problem) = git_common_dir(home, &wt, &[]);
        assert_eq!(
            grant, None,
            "an unquotable common dir must be skipped, not returned for \
             prepare() to hard-error on"
        );
        let problem = problem.expect("the skip is reported");
        assert!(problem.message.contains("cannot quote"), "{problem:?}");
    }

    /// A worktree under `$HOME` of a repo at `root/<main_name>`, outside it.
    /// Returns `(root, home, main, wt)`, or `None` without git.
    fn worktree_outside_home(
        tmp: &Path,
        main_name: &str,
    ) -> Option<(PathBuf, PathBuf, PathBuf, PathBuf)> {
        let root = std::fs::canonicalize(tmp).expect("canonicalize tmp");
        let home = root.join("home");
        let main = root.join(main_name);
        std::fs::create_dir_all(&home).expect("mkdir home");
        std::fs::create_dir_all(&main).expect("mkdir main");
        if !git_in(&main, &["init", "-q", "-b", "main"]) {
            eprintln!("SKIPPED: git unavailable");
            return None;
        }
        assert!(git_in(&main, &["commit", "-q", "--allow-empty", "-m", "i"]));
        let wt = home.join("wt");
        assert!(git_in(
            &main,
            &["worktree", "add", "-q", "-b", "feat", &wt.to_string_lossy()]
        ));
        Some((root, home, main, wt))
    }

    /// A worktree under `$HOME` whose shared git dir is outside it: not
    /// granted, but reported with its path so the user learns why git fails
    /// (#629). An `allow_write` covering it silences the report.
    #[test]
    fn common_dir_outside_home_is_reported_not_granted() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let Some((root, home, main, wt)) = worktree_outside_home(tmp.path(), "shared") else {
            return;
        };
        let common = std::fs::canonicalize(main.join(".git")).expect("canonicalize .git");

        let (grant, problem) = git_common_dir(&home, &wt, &[]);
        assert_eq!(grant, None);
        let msg = problem.expect("outside $HOME is reported").warning();
        let d = common.display();
        assert!(
            msg.contains(&format!("shared git directory {d} (outside $HOME)")),
            "{msg}"
        );
        assert!(msg.contains(&format!("--allow-write {d}")), "{msg}");
        assert!(!msg.contains('\n'), "one line: {msg}");

        assert_eq!(
            git_common_dir(&home, &wt, std::slice::from_ref(&main)),
            (None, None),
            "a covering --allow-write already grants it"
        );
        assert_eq!(
            git_common_dir(&root, &wt, &[]),
            (Some(common), None),
            "under $HOME it is granted, nothing to report"
        );
    }

    /// Outside `$HOME` with an SBPL-unsafe character, `--allow-write` would be
    /// rejected by config loading, so the character problem is the one reported,
    /// on one line even when the character is a newline.
    #[test]
    fn unquotable_common_dir_outside_home_gets_the_rename_fix() {
        for name in ["sha\"red", "sha\nred"] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let Some((_, home, main, wt)) = worktree_outside_home(tmp.path(), name) else {
                return;
            };
            assert!(crate::sandbox::validate_sbpl_path(&main).is_err());
            let (grant, problem) = git_common_dir(&home, &wt, &[]);
            assert_eq!(grant, None);
            let msg = problem.expect("the skip is reported").warning();
            assert!(msg.contains("cannot quote"), "{msg}");
            assert!(msg.contains("Rename"), "{msg}");
            assert!(!msg.contains("--allow-write"), "{msg}");
            assert!(!msg.contains('\n'), "one line: {msg}");
        }
    }

    /// Without a trusted git, a worktree's gitdir must still resolve — it is
    /// where the real hooks live, and losing it means losing their write deny.
    /// The `.git` file is read directly; nothing is spawned.
    #[test]
    fn gitdir_without_git_follows_a_worktree_to_the_shared_dir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let main_git = root.join("main/.git");
        let per_worktree = main_git.join("worktrees/wt");
        std::fs::create_dir_all(&per_worktree).expect("mkdir");
        // What `git worktree add` writes: the pointer names the per-worktree
        // dir, which names the shared dir in its own `commondir`.
        std::fs::write(per_worktree.join("commondir"), "../..\n").expect("write commondir");
        let wt = root.join("wt");
        std::fs::create_dir_all(&wt).expect("mkdir");
        std::fs::write(
            wt.join(".git"),
            format!("gitdir: {}\n", per_worktree.display()),
        )
        .expect("write");

        // The SHARED dir, not the per-worktree one: `hooks/` and `config` live
        // there, and it is what `git rev-parse --git-common-dir` returns.
        assert_eq!(gitdir_without_git(&wt).as_deref(), Some(main_git.as_path()));
    }

    /// The wiring, not just the helper: with no trusted git, `git_dir_of` must
    /// fall back rather than return `None`. Untestable through `git_dir_of`
    /// itself on a host that has git — `trusted_git()` caches — so the invoker
    /// result is injected.
    #[test]
    fn git_dir_of_falls_back_when_there_is_no_trusted_git() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let proj = root.join("proj");
        std::fs::create_dir_all(proj.join(".git")).expect("mkdir");

        assert_eq!(
            git_dir_of_with(None, &proj).as_deref(),
            Some(proj.join(".git").as_path()),
            "no trusted git must fall back to reading .git, not fail open"
        );
    }

    /// `read_to_string` on a FIFO blocks forever with no writer. An agent that
    /// can write `<root>/.git` could `mkfifo` it and hang the next launch
    /// before the sandbox exists. Real git exits rather than blocking.
    #[test]
    fn gitdir_without_git_refuses_a_non_regular_dot_git() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let proj = root.join("proj");
        std::fs::create_dir_all(&proj).expect("mkdir");
        let fifo = proj.join(".git");

        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success());
        if !made {
            return; // no mkfifo on this machine — nothing to assert
        }
        assert_eq!(
            gitdir_without_git(&proj),
            None,
            "a FIFO .git must be refused, not read"
        );
    }

    /// `<gitdir>/worktrees/*/commondir` is agent-writable: a FIFO there must
    /// not hang launch, and a symlink must not be read through.
    #[test]
    fn gitdir_without_git_refuses_fifo_or_symlink_commondir() {
        use crate::untrusted::tests::{bounded, mkfifo};
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let wt = root.join("main.git/worktrees/wt");
        std::fs::create_dir_all(&wt).unwrap();
        let proj = root.join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(proj.join(".git"), format!("gitdir: {}\n", wt.display())).unwrap();
        mkfifo(&wt.join("commondir"));
        let p = proj.clone();
        assert_eq!(bounded(move || gitdir_without_git(&p)), Some(wt.clone()));

        std::fs::remove_file(wt.join("commondir")).unwrap();
        std::fs::write(root.join("cd"), "../..").unwrap();
        std::os::unix::fs::symlink(root.join("cd"), wt.join("commondir")).unwrap();
        assert_eq!(gitdir_without_git(&proj), Some(wt), "read through symlink");
    }

    /// A `.git` symlink to a real gitdir is a supported layout, and git follows
    /// it. Reading link metadata instead would take the pointer-file branch and
    /// fail with EISDIR, losing the target's denies.
    #[test]
    fn gitdir_without_git_follows_a_dot_git_symlink() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let real = root.join("elsewhere.git");
        std::fs::create_dir_all(&real).expect("mkdir");
        let proj = root.join("proj");
        std::fs::create_dir_all(&proj).expect("mkdir");
        std::os::unix::fs::symlink(&real, proj.join(".git")).expect("symlink");

        assert_eq!(gitdir_without_git(&proj).as_deref(), Some(real.as_path()));
    }

    /// A relative pointer is the form git actually writes for a submodule.
    #[test]
    fn gitdir_without_git_resolves_a_relative_pointer() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let real = root.join(".git/modules/sub");
        std::fs::create_dir_all(&real).expect("mkdir");
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).expect("mkdir");
        std::fs::write(sub.join(".git"), "gitdir: ../.git/modules/sub\n").expect("write");

        assert_eq!(gitdir_without_git(&sub).as_deref(), Some(real.as_path()));
    }

    #[test]
    fn gitdir_without_git_handles_a_plain_repo_and_a_non_repo() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");

        let plain = root.join("plain");
        std::fs::create_dir_all(plain.join(".git")).expect("mkdir");
        assert_eq!(
            gitdir_without_git(&plain).as_deref(),
            Some(plain.join(".git").as_path())
        );

        let bare = root.join("nothing");
        std::fs::create_dir_all(&bare).expect("mkdir");
        assert_eq!(gitdir_without_git(&bare), None, "no .git entry at all");
    }

    /// A pointer that does not resolve to a directory is refused rather than
    /// returned — the git-backed path applies the same `is_dir` check.
    #[test]
    fn gitdir_without_git_refuses_a_dangling_pointer() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let dir = root.join("proj");
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join(".git"), "gitdir: /nonexistent/elsewhere\n").expect("write");
        assert_eq!(gitdir_without_git(&dir), None);

        std::fs::write(dir.join(".git"), "not a pointer at all\n").expect("write");
        assert_eq!(gitdir_without_git(&dir), None);
    }

    /// `git_dir_of` is the resolver behind the #212 sibling-repo protections;
    /// each shape below places the hooks somewhere different.
    #[test]
    fn git_dir_of_resolves_every_repo_shape() {
        // Spawns `cp`/`git`/`sleep` by name: hold the env lock so no test swaps PATH (#832).
        crate::with_env_lock_no_xdg(|| {
            let base = tempfile::tempdir().expect("tempdir");
            let git = |args: &[&str], cwd: &Path| {
                let ok =
                    std::process::Command::new(crate::git::trusted_git().expect("trusted git"))
                        .args(args)
                        .current_dir(cwd)
                        .env("GIT_CONFIG_GLOBAL", "/dev/null")
                        .env("GIT_CONFIG_NOSYSTEM", "1")
                        .env("GIT_AUTHOR_NAME", "t")
                        .env("GIT_AUTHOR_EMAIL", "t@e")
                        .env("GIT_COMMITTER_NAME", "t")
                        .env("GIT_COMMITTER_EMAIL", "t@e")
                        .output()
                        .expect("run git")
                        .status
                        .success();
                assert!(ok, "git {args:?} should succeed");
            };

            // Not a repo, and not inside one: a no-op, never an error.
            let plain = base.path().join("plain");
            std::fs::create_dir(&plain).unwrap();
            // A tempdir can itself live inside a repo (TMPDIR under a checkout), and
            // git would then walk up and find that one — assert only when it does not.
            if git_dir_of(base.path()).is_none() {
                assert!(
                    git_dir_of(&plain).is_none(),
                    "a path outside any repo must resolve to None"
                );
            }
            assert!(
                git_dir_of(&base.path().join("does-not-exist")).is_none(),
                "a path that does not exist must resolve to None"
            );

            // Normal repo, and a subdirectory of it: the repo's own .git.
            let repo = base.path().join("repo");
            std::fs::create_dir(&repo).unwrap();
            git(&["init", "--quiet"], &repo);
            git(&["commit", "--quiet", "--allow-empty", "-m", "x"], &repo);
            let repo_git = std::fs::canonicalize(repo.join(".git")).unwrap();
            assert_eq!(git_dir_of(&repo), Some(repo_git.clone()));
            let sub = repo.join("sub");
            std::fs::create_dir(&sub).unwrap();
            assert_eq!(
                git_dir_of(&sub),
                Some(repo_git.clone()),
                "a grant inside a repo resolves to that repo's .git"
            );

            // Worktree: the shared .git of the MAIN repo, not <worktree>/.git.
            let wt = base.path().join("wt");
            git(
                &[
                    "worktree",
                    "add",
                    "--quiet",
                    "-b",
                    "b2",
                    wt.to_str().unwrap(),
                ],
                &repo,
            );
            assert_eq!(
                git_dir_of(&wt),
                Some(repo_git),
                "a worktree resolves to the main repo's shared .git"
            );

            // Bare repo: the repo directory itself (hooks live at <root>/hooks).
            let bare = base.path().join("bare.git");
            std::fs::create_dir(&bare).unwrap();
            git(&["init", "--bare", "--quiet"], &bare);
            assert_eq!(
                git_dir_of(&bare),
                Some(std::fs::canonicalize(&bare).unwrap()),
                "a bare repo resolves to itself"
            );
        });
    }

    #[test]
    fn which_resolved_finds_common_tools() {
        // /usr/bin/true should always exist on macOS/Linux
        let result = which_resolved("true");
        assert!(result.is_some(), "should find 'true' in PATH");
    }

    #[test]
    fn which_resolved_returns_none_for_missing() {
        let result = which_resolved("nonexistent-tool-xyz-12345");
        assert!(result.is_none());
    }

    #[test]
    fn find_native_modules_handles_missing_dir() {
        let fake_home = PathBuf::from("/nonexistent/home/xyz");
        let result = find_native_modules(&fake_home, "keytar.node");
        assert!(result.is_empty());
    }

    #[test]
    fn auth_discovery_detects_env_vars() {
        temp_env::with_var("COPILOT_GITHUB_TOKEN", Some("test-token-value"), || {
            let home = tempfile::tempdir().unwrap();
            let auth = discover_auth_with(home.path(), || None);
            assert!(
                auth.env_tokens
                    .contains(&"COPILOT_GITHUB_TOKEN".to_string())
            );
        });
    }

    #[test]
    fn auth_config_discovery_follows_gh_overrides() {
        let home = tempfile::tempdir().unwrap();
        let gh = home.path().join("relocated-gh");
        let xdg = home.path().join("xdg");
        for dir in [&gh, &xdg.join("gh")] {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join("hosts.yml"), "github.com:\n").unwrap();
        }
        temp_env::with_vars(
            [
                ("GH_CONFIG_DIR", Some(gh.as_os_str())),
                ("XDG_CONFIG_HOME", Some(xdg.as_os_str())),
            ],
            || {
                assert_eq!(gh_hosts_yml(home.path()), Some(gh.join("hosts.yml")));
                assert!(discover_auth_with(home.path(), || None).gh_config_exists);
            },
        );
        temp_env::with_vars(
            [
                ("GH_CONFIG_DIR", None),
                ("XDG_CONFIG_HOME", Some(xdg.as_os_str())),
            ],
            || {
                assert_eq!(gh_hosts_yml(home.path()), Some(xdg.join("gh/hosts.yml")));
                assert!(discover_auth_with(home.path(), || None).gh_config_exists);
            },
        );
        temp_env::with_vars(
            [("GH_CONFIG_DIR", None::<&str>), ("XDG_CONFIG_HOME", None)],
            || assert!(!discover_auth_with(home.path(), || None).gh_config_exists),
        );
    }

    #[test]
    fn auth_discovery_retains_only_presence_of_stored_token() {
        let home = tempfile::tempdir().unwrap();
        let auth = discover_auth_with(home.path(), || Some("gho_private_fixture".into()));
        assert!(auth.gh_cli_auth);
        assert!(!format!("{auth:?}").contains("gho_private_fixture"));
    }

    #[test]
    fn auth_any_available_with_env_token() {
        let auth = AuthDiscovery {
            env_tokens: vec!["GH_TOKEN".to_string()],
            gh_cli_auth: false,
            gh_config_exists: false,
            security_cli_exists: false,
            keytar_nodes: vec![],
        };
        assert!(auth.any_auth_available());
    }

    #[test]
    fn auth_none_available_when_empty() {
        let auth = AuthDiscovery {
            env_tokens: vec![],
            gh_cli_auth: false,
            gh_config_exists: false,
            security_cli_exists: false,
            keytar_nodes: vec![],
        };
        assert!(!auth.any_auth_available());
    }

    #[test]
    fn tool_discovery_finds_git() {
        crate::with_env_lock_no_xdg(|| {
            let home = PathBuf::from(std::env::var("HOME").unwrap());
            let tools = discover_tools(&home, &[]);
            assert!(
                tools.tools.iter().any(|t| t.name == "git"),
                "git should be found on any dev machine"
            );
        });
    }

    #[test]
    fn path_discovery_runs_without_panic() {
        crate::with_env_lock_no_xdg(|| {
            let home = PathBuf::from(std::env::var("HOME").unwrap());
            let project = std::env::current_dir().unwrap();
            let paths = discover_paths(&home, &project);
            // Just verify it doesn't panic and returns plausible results
            let _ = paths.copilot_dir_exists;
        });
    }

    // ── Electron app discovery ──────────────────────────────────

    #[test]
    fn extract_quoted_paths_finds_absolute_paths() {
        let content = r#"#!/bin/sh
ELECTRON_RUN_AS_NODE=1 "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)" "/Users/test/copilotCLIShim.js" "$@"
"#;
        let paths = extract_quoted_paths(content);
        assert_eq!(paths.len(), 2);
        assert_eq!(
            paths[0],
            PathBuf::from(
                "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)"
            )
        );
        assert_eq!(paths[1], PathBuf::from("/Users/test/copilotCLIShim.js"));
    }

    #[test]
    fn extract_quoted_paths_skips_relative_and_variables() {
        let content = r#"#!/bin/sh
"relative/path" "$@" "/absolute/path"
"#;
        let paths = extract_quoted_paths(content);
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0], PathBuf::from("/absolute/path"));
    }

    #[test]
    fn find_app_contents_outermost_bundle() {
        // Nested .app bundles — should return the outermost .app/Contents
        let path = PathBuf::from(
            "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)",
        );
        let result = find_app_contents(&path);
        assert_eq!(
            result.unwrap(),
            PathBuf::from("/Applications/Visual Studio Code.app/Contents")
        );
    }

    #[test]
    fn find_app_contents_single_bundle() {
        let path = PathBuf::from("/Applications/Cursor.app/Contents/MacOS/Cursor");
        let result = find_app_contents(&path);
        assert_eq!(
            result.unwrap(),
            PathBuf::from("/Applications/Cursor.app/Contents")
        );
    }

    #[test]
    fn find_app_contents_no_bundle() {
        let path = PathBuf::from("/usr/local/bin/node");
        let result = find_app_contents(&path);
        assert!(result.is_none());
    }

    #[test]
    fn find_app_contents_home_applications() {
        let path = PathBuf::from(
            "/Users/test/Applications/Visual Studio Code - Insiders.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper",
        );
        let result = find_app_contents(&path);
        assert_eq!(
            result.unwrap(),
            PathBuf::from("/Users/test/Applications/Visual Studio Code - Insiders.app/Contents")
        );
    }

    #[test]
    fn discover_electron_app_non_shim_returns_none() {
        // A compiled binary (non-text) should return None
        let tmp = tempfile::env::temp_dir().join("cplt-test-binary");
        std::fs::write(&tmp, [0x7f, 0x45, 0x4c, 0x46]).unwrap(); // ELF magic
        let result = discover_electron_app(&tmp);
        std::fs::remove_file(&tmp).ok();
        assert!(result.is_none());
    }

    #[test]
    fn discover_electron_app_non_copilot_shim_returns_none() {
        // A shell script without copilotCLIShim.js marker
        let tmp = tempfile::env::temp_dir().join("cplt-test-non-copilot");
        std::fs::write(&tmp, "#!/bin/sh\necho hello\n").unwrap();
        let result = discover_electron_app(&tmp);
        std::fs::remove_file(&tmp).ok();
        assert!(result.is_none());
    }

    #[test]
    fn copilot_sea_cache_dir_returns_none_if_missing() {
        let tmp = tempfile::env::temp_dir().join("cplt-test-no-cache");
        assert!(copilot_sea_cache_dir(&tmp).is_none());
    }

    #[test]
    fn copilot_sea_cache_dir_returns_some_if_parent_exists() {
        let tmp = tempfile::env::temp_dir().join("cplt-test-cache-parent");
        std::fs::create_dir_all(tmp.join(".cache/copilot")).unwrap();
        let expected = tmp.join(".cache/copilot/pkg");
        assert_eq!(copilot_sea_cache_dir(&tmp), Some(expected));
    }

    #[test]
    fn copilot_sea_cache_dir_returns_some_if_exists() {
        let tmp = tempfile::env::temp_dir().join("cplt-test-cache-exists");
        std::fs::create_dir_all(tmp.join(".cache/copilot/pkg")).unwrap();
        let expected = tmp.join(".cache/copilot/pkg");
        assert_eq!(copilot_sea_cache_dir(&tmp), Some(expected));
    }

    // ── #298: version probes must not hang doctor ───────────────

    /// Write an executable shell script with the given body. Callers that care
    /// which process the probe kills use `exec ...`, so the direct child of the
    /// probe *is* that command and no intermediate shell absorbs the signal.
    #[cfg(unix)]
    fn fake_binary(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        // Written in-process, the script would be open for writing while other
        // test threads fork; a fork in that window inherits the descriptor and
        // our exec fails ETXTBSY. `cp` gives `path` an inode whose only writable
        // descriptor lives in the child (same fix as copilot_extract's Fixture).
        let staging = dir.join(format!("{name}.staging"));
        std::fs::write(&staging, format!("#!/bin/sh\n{body}\n")).unwrap();
        let copied = std::process::Command::new("/bin/cp")
            .arg(&staging)
            .arg(&path)
            .status()
            .unwrap();
        assert!(copied.success(), "cp of the fake binary failed: {copied}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// A binary that never exits must be given up on, not waited for forever.
    ///
    /// The bound is the point of the test: before #298 this call never
    /// returned, and a regression must fail CI rather than wedge it. The fake
    /// sleeps far longer than [`PROBE_TIMEOUT`], so a broken timeout caps out
    /// at the sleep and then fails the elapsed assertion.
    #[cfg(unix)]
    #[test]
    fn version_probe_gives_up_on_a_binary_that_never_exits() {
        // Spawns `cp`/`git`/`sleep` by name: hold the env lock so no test swaps PATH (#832).
        crate::with_env_lock_no_xdg(|| {
            let dir = tempfile::tempdir().unwrap();
            // The fake ticks a file for as long as it lives, so its liveness is
            // observable from the filesystem: no `pgrep`, no `ps`, nothing that can
            // be absent from the machine and turn the orphan check below into a
            // silent pass.
            let heartbeat = dir.path().join("alive");
            let bin = fake_binary(
                dir.path(),
                "wedged",
                &format!(
                    "exec sh -c 'while : ; do printf x >> \"{}\" ; sleep 0.2 ; done'",
                    heartbeat.display()
                ),
            );

            let start = Instant::now();
            let outcome = probe_version(&bin, &["--version"]);
            let elapsed = start.elapsed();

            assert_eq!(
                outcome,
                VersionProbe::TimedOut,
                "a wedged probe reports TimedOut"
            );
            assert!(
                elapsed < PROBE_TIMEOUT * 3,
                "probe should return near PROBE_TIMEOUT, took {elapsed:?}"
            );

            // Killing without reaping turns one hang into an orphan that outlives
            // the command — the exact state found on the machine in #298. Dropping
            // the Child handle does not do this, so prove the process is gone: a
            // dead ticker stops growing its file.
            let ticks = || std::fs::metadata(&heartbeat).map_or(0, |m| m.len());
            let before = ticks();
            assert!(
                before > 0,
                "the fake never ran, so the check proves nothing"
            );
            std::thread::sleep(Duration::from_millis(800));
            assert_eq!(ticks(), before, "timed-out probe left the child running");
        });
    }

    /// A probe that exits but leaves a child holding its stdout must still
    /// return: waiting for EOF on that pipe is the same hang wearing a
    /// different hat, so the read is bounded too.
    #[cfg(unix)]
    #[test]
    fn version_probe_gives_up_when_a_grandchild_holds_the_pipe() {
        // Spawns `cp`/`git`/`sleep` by name: hold the env lock so no test swaps PATH (#832).
        crate::with_env_lock_no_xdg(|| {
            let dir = tempfile::tempdir().unwrap();
            // Bounded on purpose: the grandchild only has to outlive the probe's
            // read grace, and a short sleep cleans itself up instead of needing a
            // `pkill` this test cannot guarantee exists.
            let bin = fake_binary(dir.path(), "forker", "sleep 30 &\nexit 0");

            let start = Instant::now();
            let outcome = probe_version(&bin, &["--version"]);
            assert_eq!(outcome, VersionProbe::Unknown);
            assert!(
                start.elapsed() < PROBE_TIMEOUT,
                "a held-open pipe must not extend the probe, took {:?}",
                start.elapsed()
            );
        });
    }

    /// #374: doctor and discovery run `copilot --version` outside the sandbox
    /// and never see `prepare`, so the probe must not pass a cache variable a
    /// project could point at a planted runtime.
    #[test]
    fn version_probe_drops_the_copilot_cache_variables() {
        let cmd = probe_command(Path::new("/usr/bin/copilot"), &["--version"]);
        // The env is cleared to the helper list, then these are removed: a
        // removal after a clear leaves no entry, so absent or None both pass.
        let passed: Vec<_> = cmd
            .get_envs()
            .filter(|(_, v)| v.is_some())
            .map(|(k, _)| k.to_owned())
            .collect();
        for var in [
            "COPILOT_PKG_CACHE_HOME",
            "COPILOT_CACHE_HOME",
            "COPILOT_HOME",
            "XDG_CACHE_HOME",
        ] {
            assert!(!passed.iter().any(|k| k == var), "{var} reaches the probe");
        }
    }

    #[test]
    fn parse_version_handles_v_prefix() {
        assert_eq!(parse_version("1.18.35\n").as_deref(), Some("1.18.35"));
        assert_eq!(parse_version("opencode v2.0.24").as_deref(), Some("2.0.24"));
        assert_eq!(
            parse_version("GitHub Copilot CLI 1.0.21.").as_deref(),
            Some("1.0.21")
        );
        assert_eq!(parse_version("verbose nothing"), None);
    }

    /// The happy path still parses, and a binary that answers is never
    /// misreported as timed out.
    ///
    /// Through the generous budgets, not the production ones: this test is
    /// about parsing and exit status, and on a loaded machine starting even
    /// `exec false` has taken longer than [`PROBE_TIMEOUT`] (#528). The bounds
    /// have their own tests above. A probe that never reaps an answering
    /// binary still fails here, only after a minute instead of five seconds.
    #[cfg(unix)]
    #[test]
    fn version_probe_parses_a_prompt_answer() {
        const ROOM: Duration = Duration::from_mins(1);
        let dir = tempfile::tempdir().unwrap();
        let ok = fake_binary(dir.path(), "quick", "exec echo GitHub Copilot CLI 1.0.21.");
        assert_eq!(
            probe_version_bounded(&ok, &["--version"], ROOM, ROOM),
            VersionProbe::Version("1.0.21".to_string())
        );

        // Non-zero exit is "ran, said nothing useful" — not a timeout.
        let bad = fake_binary(dir.path(), "broken", "exec false");
        assert_eq!(
            probe_version_bounded(&bad, &["--version"], ROOM, ROOM),
            VersionProbe::Unknown
        );
    }
}

#[cfg(test)]
mod wsl_tool_report_tests {
    use super::*;

    fn tool(name: &str, path: &str) -> ToolInfo {
        ToolInfo {
            name: name.to_string(),
            path: PathBuf::from(path),
        }
    }

    /// The doctor line itself, not the predicate: a Windows-side `npm` must be
    /// graded red and must fail the critical checks (#271).
    #[test]
    fn windows_side_critical_tool_is_reported_red_and_fails_critical() {
        let tools = vec![tool("npm", "/mnt/c/Users/N129069/AppData/Roaming/npm/npm")];
        let (lines, ok) = tool_lines(&tools, true, Path::new("/home/u"));
        assert!(!ok, "a Windows-side npm must fail the critical checks");
        assert!(
            lines[0].contains('\u{2717}') && !lines[0].contains('\u{2713}'),
            "expected a red cross, got: {}",
            lines[0]
        );
        assert!(
            lines[0].contains("/mnt/c/Users/~/AppData/Roaming/npm/npm")
                && !lines[0].contains("N129069"),
            "the line must name the offending path, without the Windows user, got: {}",
            lines[0]
        );
    }

    /// A mise shim canonicalizes to mise itself; printing that as the tool's
    /// path was wrong for every mise-managed tool.
    #[test]
    fn mise_shim_is_reported_as_via_mise() {
        let tools = vec![
            tool("node", "/opt/homebrew/Cellar/mise/1/bin/mise"),
            tool("mise", "/opt/homebrew/Cellar/mise/1/bin/mise"),
        ];
        let (lines, ok) = tool_lines(&tools, false, Path::new("/home/u"));
        assert!(ok);
        assert!(lines[0].ends_with("node: via mise"), "{}", lines[0]);
        assert!(lines[1].contains("mise: /opt/homebrew"), "{}", lines[1]);
    }

    /// Copilot 1.0.9x keeps its native code in the user cache, not in
    /// `~/.copilot/pkg`; both layouts must be found.
    #[test]
    fn native_modules_are_found_in_both_layouts() {
        let home = tempfile::tempdir().unwrap();
        let old = home
            .path()
            .join(".copilot/pkg/universal/1.0.20/prebuilds/darwin-arm64");
        // The default cache under this temp home, so the test neither reads
        // nor writes the real cache when a cache variable is set on the host.
        let new = crate::sandbox::copilot_default_pkg_dir(home.path(), std::env::consts::OS)
            .join("p-arch/1.0.94-5/prebuilds/p-arch");
        for d in [&old, &new] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("keytar.node"), "").unwrap();
        }
        let found = find_native_modules(home.path(), "keytar.node");
        let ours: Vec<_> = found
            .iter()
            .filter(|p| p.starts_with(home.path()))
            .collect();
        assert_eq!(ours.len(), 2, "{found:?}");
    }

    /// A non-critical tool is only warned about — it is not a broken install.
    #[test]
    fn windows_side_build_tool_is_warned_not_failed() {
        let tools = vec![tool(
            "gradle",
            "/mnt/c/apps/Gradle/gradle-8.10.2/bin/gradle",
        )];
        let (lines, ok) = tool_lines(&tools, true, Path::new("/home/u"));
        assert!(
            ok,
            "a Windows-side gradle is a warning, not a critical failure"
        );
        assert!(
            lines[0].contains('\u{26a0}'),
            "expected a warning sign, got: {}",
            lines[0]
        );
        assert!(
            lines[0].contains("does not start from a bubblewrap session"),
            "got: {}",
            lines[0]
        );
    }

    /// Off WSL, `/mnt/c` is an ordinary mount and the tool is fine.
    #[test]
    fn mnt_path_outside_wsl_stays_green() {
        let tools = vec![tool("npm", "/mnt/c/npm")];
        let (lines, ok) = tool_lines(&tools, false, Path::new("/home/u"));
        assert!(ok);
        assert!(lines[0].contains('\u{2713}'), "got: {}", lines[0]);
    }

    /// The inventory is pasted into public issues: no username.
    #[test]
    fn tool_under_home_is_shown_with_tilde() {
        let tools = vec![tool("node", "/home/u/.local/bin/node")];
        let (lines, _) = tool_lines(&tools, false, Path::new("/home/u"));
        assert!(
            lines[0].ends_with("node: ~/.local/bin/node"),
            "got: {}",
            lines[0]
        );
    }

    /// npm is the tool the reporter actually tripped over, so it has to be
    /// probed at all (#271).
    #[test]
    fn npm_is_checked() {
        assert!(TOOLS_TO_CHECK.contains(&"npm"));
    }

    #[test]
    fn discover_paths_refuses_fifo_git_config() {
        let dir = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        crate::untrusted::tests::plant_fifo_git_config(dir.path());
        let p = dir.path().to_path_buf();
        let h = home.path().to_path_buf();
        let d = crate::untrusted::tests::bounded(move || discover_paths(&h, &p));
        assert!(!d.is_git_repo);
    }

    #[test]
    fn git_dir_of_falls_back_on_fifo_git_config() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        crate::untrusted::tests::plant_fifo_git_config(&root);
        let p = root.clone();
        let found = crate::untrusted::tests::bounded(move || git_dir_of(&p));
        assert_eq!(
            found,
            Some(root.join(".git")),
            "timed-out git must fall back to .git so persistence denies stay emitted"
        );
    }

    #[test]
    fn git_common_dir_refuses_fifo_git_config() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let main = root.join("main");
        crate::untrusted::tests::plant_fifo_git_config(&main);
        let wt_admin = main.join(".git/worktrees/wt");
        std::fs::create_dir_all(&wt_admin).unwrap();
        std::fs::write(wt_admin.join("commondir"), "../..\n").unwrap();
        let wt = root.join("wt");
        std::fs::create_dir_all(&wt).unwrap();
        std::fs::write(wt.join(".git"), format!("gitdir: {}\n", wt_admin.display())).unwrap();

        let h = root.clone();
        // `git_common_dir` calls `git_dir_of` (falls back after 5s) + `rev-parse --absolute-git-dir` (5s).
        let (common, problem) = crate::untrusted::tests::bounded_within(
            std::time::Duration::from_secs(20),
            move || git_common_dir(&h, &wt, &[]),
        );
        assert!(common.is_none() && problem.is_none());
    }

    #[test]
    fn gitdir_without_git_recognizes_bare_repo_safely() {
        use crate::untrusted::tests::{bounded, mkfifo};
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();

        let bare = root.join("bare.git");
        std::fs::create_dir_all(bare.join("objects")).unwrap();
        std::fs::create_dir_all(bare.join("refs")).unwrap();
        std::fs::write(bare.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        mkfifo(&bare.join("config"));
        let b = bare.clone();
        assert_eq!(bounded(move || gitdir_without_git(&b)), Some(bare.clone()));

        // Dangling symlink at HEAD and FIFO at HEAD must not block or redirect.
        let dangling = root.join("dangling.git");
        std::fs::create_dir_all(dangling.join("objects")).unwrap();
        std::fs::create_dir_all(dangling.join("refs")).unwrap();
        std::os::unix::fs::symlink("refs/heads/missing", dangling.join("HEAD")).unwrap();
        mkfifo(&dangling.join("config"));
        let d = dangling.clone();
        assert_eq!(bounded(move || gitdir_without_git(&d)), Some(dangling));

        let fifo_head = root.join("fifo-head.git");
        std::fs::create_dir_all(fifo_head.join("objects")).unwrap();
        std::fs::create_dir_all(fifo_head.join("refs")).unwrap();
        mkfifo(&fifo_head.join("HEAD"));
        mkfifo(&fifo_head.join("config"));
        let fh = fifo_head.clone();
        assert_eq!(bounded(move || gitdir_without_git(&fh)), Some(fifo_head));
    }

    #[test]
    fn try_git_dir_of_falls_back_for_bare_repo_and_subdir_with_fifo_config() {
        use crate::untrusted::tests::{bounded, mkfifo};
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let bare = root.join("bare.git");
        std::fs::create_dir_all(bare.join("objects")).unwrap();
        std::fs::create_dir_all(bare.join("refs")).unwrap();
        let sub = bare.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(bare.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        mkfifo(&bare.join("config"));

        let b = bare.clone();
        assert_eq!(
            bounded(move || try_git_dir_of(&b)),
            Ok(Some(bare.clone())),
            "bare repo with FIFO config must resolve to itself"
        );
        assert_eq!(
            bounded(move || try_git_dir_of(&sub)),
            Ok(Some(bare)),
            "subdir of bare repo with FIFO config must resolve to bare repo"
        );
    }

    #[test]
    #[allow(clippy::disallowed_methods)] // absolute /bin/sleep to simulate a timed-out git subprocess
    fn try_git_dir_of_with_fails_closed_on_timeout_without_gitdir() {
        let tmp = tempfile::tempdir().unwrap();
        let plain = std::fs::canonicalize(tmp.path()).unwrap().join("plain");
        std::fs::create_dir_all(&plain).unwrap();
        let mut cmd = std::process::Command::new("/bin/sleep");
        cmd.arg("30");
        let p = plain.clone();
        let res = crate::untrusted::tests::bounded(move || try_git_dir_of_with(Some(cmd), &p));
        assert!(
            res.is_err(),
            "timeout on an existing writable directory with no recoverable gitdir must fail closed: {res:?}"
        );
    }

    /// `<base>/<name>` as `git init` with `args` leaves it, canonicalized.
    #[allow(clippy::disallowed_methods)] // resolved through git::trusted_git()
    fn init_repo(base: &Path, name: &str, args: &[&str]) -> PathBuf {
        let repo = std::fs::canonicalize(base).unwrap().join(name);
        std::fs::create_dir_all(&repo).unwrap();
        let ok = std::process::Command::new(crate::git::trusted_git().expect("trusted git"))
            .args(["init", "-q"])
            .args(args)
            .current_dir(&repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .expect("run git")
            .success();
        assert!(ok, "git init {args:?}");
        repo
    }

    /// git reports an error for a repository without `HEAD`; the lookup still
    /// finds its directory, and says git did not confirm it.
    #[test]
    fn git_dir_is_found_on_disk_when_git_reports_an_error() {
        crate::with_env_lock_no_xdg(|| {
            let tmp = tempfile::tempdir().unwrap();
            let split = init_repo(tmp.path(), "split", &["--separate-git-dir=.bare"]);
            let bare = init_repo(tmp.path(), "bare", &["--bare"]);
            for (repo, git_dir) in [(&split, split.join(".bare")), (&bare, bare.clone())] {
                assert_eq!(
                    try_confirmed_git_dir_of(repo),
                    Ok(Some(git_dir.clone())),
                    "healthy"
                );
                std::fs::remove_file(git_dir.join("HEAD")).unwrap();
                std::fs::remove_dir_all(git_dir.join("objects")).unwrap();
                std::fs::remove_dir_all(git_dir.join("refs")).unwrap();
                assert_eq!(try_git_dir_of(repo), Ok(Some(git_dir.clone())));
                assert_eq!(git_dirs_on_disk(repo), [git_dir]);
                assert_eq!(
                    crate::sandbox::named_root_git_dirs(std::slice::from_ref(repo)),
                    Ok(vec![])
                );
                assert_eq!(
                    try_confirmed_git_dir_of(repo),
                    Ok(None),
                    "a directory git does not confirm is never granted"
                );
            }
        });
    }

    /// An empty answer from git, or a path that is no directory, is no answer.
    #[test]
    #[allow(clippy::disallowed_methods)] // absolute /bin/echo stands in for git
    fn an_unusable_answer_from_git_falls_back_to_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir(repo.join(".bare")).unwrap();
        std::fs::write(repo.join(".git"), "gitdir: .bare\n").unwrap();
        for answer in ["", "missing"] {
            let mut cmd = std::process::Command::new("/bin/echo");
            cmd.arg(answer);
            assert_eq!(
                try_git_dir_of_with(Some(cmd), &repo),
                Ok(Some((repo.join(".bare"), false))),
                "{answer:?}"
            );
        }
        let without_git = try_git_dir_of_with(None, &repo);
        assert_eq!(without_git, Ok(Some((repo.join(".bare"), false))));
    }

    /// A linked worktree leads to the shared directory with its `commondir`
    /// missing or different, and with its admin directory gone.
    #[test]
    fn a_damaged_worktree_still_leads_to_the_shared_git_dir() {
        crate::with_env_lock_no_xdg(|| {
            let tmp = tempfile::tempdir().unwrap();
            let repo = init_repo(tmp.path(), "repo", &[]);
            let other = init_repo(tmp.path(), "other", &[]);
            let admin = repo.join(".git/worktrees/wt");
            let wt = repo.join("wt");
            std::fs::create_dir_all(&admin).unwrap();
            std::fs::create_dir_all(&wt).unwrap();
            std::fs::write(wt.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
            let shared = vec![repo.join(".git")];
            let both = vec![repo.join(".git"), admin.clone()];
            assert_eq!(git_dirs_on_disk(&wt), both, "commondir missing");
            let elsewhere = other.join(".git").display().to_string();
            std::fs::write(admin.join("commondir"), elsewhere).unwrap();
            assert_eq!(git_dirs_on_disk(&wt), both, "commondir different");
            std::fs::remove_dir_all(repo.join(".git/worktrees")).unwrap();
            assert_eq!(git_dirs_on_disk(&wt), shared, "admin directory gone");
        });
    }

    /// The directory a `.git` file names counts next to the shared one, also
    /// when its path looks like a linked worktree's or it has a `commondir`.
    #[test]
    fn the_named_git_dir_counts_next_to_the_shared_one() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let config = "[core]\n\trepositoryformatversion = 0\n";
        for named in ["x/worktrees/n", "y/gd"] {
            std::fs::create_dir_all(base.join(named)).unwrap();
        }
        std::fs::write(base.join("x/config"), config).unwrap();
        std::fs::write(base.join("y/gd/commondir"), "..\n").unwrap();
        for (named, shared) in [("x/worktrees/n", "x"), ("y/gd", "y")] {
            std::fs::write(base.join(".git"), format!("gitdir: {named}\n")).unwrap();
            assert_eq!(
                git_dirs_on_disk(&base),
                [base.join(shared), base.join(named)]
            );
        }
    }

    /// Only a `.git` entry of the directory itself, leading nowhere or to a
    /// missing directory inside it, is an error.
    #[test]
    fn only_an_unusable_dot_git_of_the_directory_itself_is_an_error() {
        crate::with_env_lock_no_xdg(|| {
            let tmp = tempfile::tempdir().unwrap();
            let base = std::fs::canonicalize(tmp.path()).unwrap();
            let dir = |name: &str| {
                let dir = base.join(name);
                std::fs::create_dir_all(dir.join("sub")).unwrap();
                dir
            };
            for (name, text) in [
                ("empty", ""),
                ("words", "not a pointer\n"),
                ("inside", "gitdir: .bare\n"),
                ("dotdot", "gitdir: ../dotdot/x/../.bare\n"),
            ] {
                let d = dir(name);
                std::fs::write(d.join(".git"), text).unwrap();
                let err = try_git_dir_of(&d).expect_err(name);
                assert!(err.contains("does not lead to a git directory"), "{err}");
                assert!(err.contains("Outside the sandbox"), "{err}");
                let unconfined = crate::git::tests::without_confinement(|| try_git_dir_of(&d));
                assert!(unconfined.is_err(), "{name}: {unconfined:?}");
                assert_eq!(try_git_dir_of(&d.join("sub")), Ok(None), "below {name}");
            }
            let fifo = dir("fifo");
            crate::untrusted::tests::mkfifo(&fifo.join(".git"));
            let f = fifo.clone();
            assert!(crate::untrusted::tests::bounded(move || try_git_dir_of(&f)).is_err());
            assert_eq!(try_git_dir_of(&fifo.join("sub")), Ok(None));
            let link = dir("link");
            std::os::unix::fs::symlink(".bare", link.join(".git")).unwrap();
            assert!(try_git_dir_of(&link).is_err());

            // A stale worktree or a copied submodule: nothing here to protect.
            let stale = dir("stale");
            let gone = format!("gitdir: {}\n", base.join("gone/.git/worktrees/w").display());
            std::fs::write(stale.join(".git"), gone).unwrap();
            assert_eq!(try_git_dir_of(&stale), Ok(None));
            // A damaged ordinary repository resolves to its `.git`.
            let ordinary = dir("ordinary");
            std::fs::create_dir(ordinary.join(".git")).unwrap();
            assert_eq!(try_git_dir_of(&ordinary), Ok(Some(ordinary.join(".git"))));
            // Folders that only share names with a repository are not one.
            let plain = dir("plain");
            for name in ["objects", "refs"] {
                std::fs::create_dir(plain.join(name)).unwrap();
            }
            for text in ["[core]\n", "port = 8080\n", ""] {
                std::fs::write(plain.join("config"), text).unwrap();
                assert_eq!(try_git_dir_of(&plain), Ok(None));
                assert_eq!(git_dirs_on_disk(&plain), Vec::<PathBuf>::new());
            }
        });
    }

    /// A mount holds the directory a link leads to, not the link, so only the
    /// directory is listed: a listed link would refuse the launch.
    #[test]
    fn mountable_hooks_leave_out_what_a_mount_cannot_hold() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir_all(root.join("real/hooks")).unwrap();
        std::os::unix::fs::symlink("real", root.join("link")).unwrap();
        let push = |hooks: PathBuf| {
            let mut dirs = Vec::new();
            let warning = push_mountable_hooks(&mut dirs, &hooks, &[&root]);
            (dirs, warning.unwrap_or_default())
        };
        let hooks = root.join("real/hooks");
        assert_eq!(push(hooks.clone()), (vec![hooks.clone()], String::new()));
        let (dirs, warning) = push(root.join("link/hooks"));
        assert_eq!(dirs, [hooks]);
        assert!(warning.contains("symlink"), "{warning}");
        for whole_or_unnameable in [root.clone(), root.join("a(b)")] {
            let (dirs, warning) = push(whole_or_unnameable);
            assert!(dirs.is_empty(), "{dirs:?}");
            assert!(warning.contains("not write-protected"), "{warning}");
        }
        // Above the root nothing is writable, so there is nothing to say.
        let above = root.parent().unwrap().to_path_buf();
        assert_eq!(push(above), (vec![], String::new()));
    }

    /// git ignores the config of a repository it cannot read, so the hooks
    /// directory it names is read from the file.
    #[test]
    fn hooks_path_of_an_unreadable_repository_is_still_found() {
        crate::with_env_lock_no_xdg(|| {
            let tmp = tempfile::tempdir().unwrap();
            let set = "[core]\n\thooksPath = .githooks\n";
            let large = format!("# {}\n{set}", "x".repeat(1 << 20));
            // The included file cannot be parsed in `bad include`, the config
            // itself in `unparsable`.
            for (name, extra, more, found, warned) in [
                ("set", set, "", true, false),
                ("included", "[include]\n\tpath = more\n", set, true, false),
                ("large", &large, "", true, false),
                ("no value", "[include]\n\tpath = more\n", "", false, false),
                (
                    "bad include",
                    "[core]\n\thooksPath = .githooks\n[include]\n\tpath = more\n",
                    "[core\n",
                    true,
                    true,
                ),
                (
                    "unparsable",
                    "[core]\n# hooksPath = a\n\thooksPath = ~/b\n[core\n",
                    "",
                    false,
                    true,
                ),
            ] {
                let repo = init_repo(tmp.path(), name, &[]);
                let git_dir = repo.join(".git");
                let config = std::fs::read_to_string(git_dir.join("config")).unwrap();
                std::fs::write(git_dir.join("config"), config + extra).unwrap();
                std::fs::write(git_dir.join("more"), more).unwrap();
                std::fs::remove_file(git_dir.join("HEAD")).unwrap();
                let (_, warnings) = hooks_paths_on_disk(&repo).unwrap();
                assert_eq!(!warnings.is_empty(), warned, "{name}: {warnings:?}");
                let (dirs, problems, _) = repo_hooks_dirs(std::slice::from_ref(&repo));
                let expected: &[PathBuf] = if found {
                    &[repo.join(".githooks")]
                } else {
                    &[]
                };
                assert_eq!(dirs, expected, "{name}");
                assert!(problems.is_empty(), "{name}: {problems:?}");
            }
            // Not a file at all: a warning, and git is not started for it.
            let repo = init_repo(tmp.path(), "fifo", &[]);
            std::fs::remove_file(repo.join(".git/config")).unwrap();
            crate::untrusted::tests::mkfifo(&repo.join(".git/config"));
            let (values, warnings) =
                crate::untrusted::tests::bounded(move || hooks_paths_on_disk(&repo)).unwrap();
            assert!(values.is_empty() && warnings.len() == 1, "{warnings:?}");
        });
    }
}
