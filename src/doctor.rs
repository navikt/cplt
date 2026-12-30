//! `cplt doctor`: findings, not inventory.
//!
//! The question doctor answers is "will cplt work on this host for this
//! agent, and if the agent just failed, which enforcement decision caused
//! it?" — offline, without building a sandbox, so it still answers when a
//! launch cannot. The output is written to be pasted into a public issue:
//! paths are `~/…`, token *names* only, and the software inventory stays
//! behind `--verbose`.
//!
//! The rules here are pure functions over what the launch already resolved
//! (`Resolved`, the generated `LandlockPolicy`, the agent), so they cannot
//! answer from fewer inputs than the launch uses (#447). `main.rs` gathers
//! those inputs and prints; this module decides.

use crate::agent::{Agent, KeychainSubstitute, PACKAGE_REGISTRY_DOMAINS};
use crate::proxy::NetPolicy;
use crate::sandbox::LandlockPolicy;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// The agent will not start, or cplt will not launch.
    Blocking,
    /// Something will fail mid-session, or a protection is silently off.
    Warning,
    /// A suggestion: nothing fails and no protection is off.
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub level: Level,
    pub message: String,
    pub fix: Option<String>,
}

impl Finding {
    #[must_use]
    pub fn blocking(message: impl Into<String>, fix: impl Into<String>) -> Self {
        Self {
            level: Level::Blocking,
            message: message.into(),
            fix: Some(fix.into()),
        }
    }

    #[must_use]
    pub fn warning(message: impl Into<String>, fix: Option<String>) -> Self {
        Self {
            level: Level::Warning,
            message: message.into(),
            fix,
        }
    }

    #[must_use]
    pub fn info(message: impl Into<String>, fix: Option<String>) -> Self {
        Self {
            level: Level::Info,
            message: message.into(),
            fix,
        }
    }
}

/// `~/…` for anything under `home`, so a pasted report does not carry the
/// username. A Windows profile reached through WSL,
/// `/mnt/<drive>/Users/<name>/…`, carries the Windows username instead, and
/// is shown as `/mnt/<drive>/Users/~/…`.
#[must_use]
pub fn tilde(path: &Path, home: &Path) -> String {
    match path.strip_prefix(home) {
        Ok(rest) if rest.as_os_str().is_empty() => "~".to_string(),
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => hide_windows_user(path).display().to_string(),
    }
}

/// `/mnt/<drive>/Users/<name>/…` → `/mnt/<drive>/Users/~/…`; anything else
/// unchanged. Not gated on WSL: the name is private either way.
fn hide_windows_user(path: &Path) -> PathBuf {
    let parts: Vec<_> = path.components().collect();
    let is_profile = crate::agent::is_windows_interop_path(path)
        && parts.len() > 4
        && parts[3].as_os_str().eq_ignore_ascii_case("users");
    if !is_profile {
        return path.to_path_buf();
    }
    let mut out: PathBuf = parts[..4].iter().collect();
    out.push("~");
    out.extend(&parts[5..]);
    out
}

/// The same, for free-form text that may quote a path.
///
/// `tilde` needs a `Path`; an error string built elsewhere — `cplt refuses to
/// sandbox '/Users/hans'`, a WSL tool at `/mnt/c/Users/<name>/…` — carries the
/// username in the middle of a sentence. The default view is meant to be
/// pasted into a public issue, so the substitution has to reach those too.
#[must_use]
pub fn tilde_in_text(text: &str, home: &Path) -> String {
    let home = home.to_string_lossy();
    let home = home.trim_end_matches('/');
    let text = if home.is_empty() {
        text.to_string()
    } else {
        replace_home(text, home)
    };
    hide_windows_user_in_text(&text)
}

/// Replaces `home` only where it stands as a whole path: not inside
/// `/newroot/home/u` and not as the prefix of `/home/anna`.
fn replace_home(text: &str, home: &str) -> String {
    let word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-');
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for (i, _) in text.match_indices(home) {
        if i < last {
            continue;
        }
        let before = text[..i].chars().next_back();
        let mut after = text[i + home.len()..].chars();
        let starts = before.is_none_or(|c| !(word(c) || matches!(c, '/' | '.' | '~')));
        // A `.` ends a sentence unless a name continues after it.
        let ends = match after.next() {
            None | Some('/') => true,
            Some('.') => after.next().is_none_or(|c| !word(c)),
            Some(c) => !word(c),
        };
        if starts && ends {
            out.push_str(&text[last..i]);
            out.push('~');
            last = i + home.len();
        }
    }
    out.push_str(&text[last..]);
    out
}

/// `hide_windows_user` for a path quoted inside a sentence: the component
/// after `/mnt/<drive>/Users/` becomes `~`. The name ends where prose would
/// end a path (see `profile_name_len`), so the rest of the sentence survives.
fn hide_windows_user_in_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("/mnt/") {
        let (head, tail) = rest.split_at(i + "/mnt/".len());
        out.push_str(head);
        let b = tail.as_bytes();
        let profile = b.len() > 8
            && b[0].is_ascii_alphabetic()
            && b[1] == b'/'
            && tail
                .get(2..8)
                .is_some_and(|u| u.eq_ignore_ascii_case("users/"));
        let name_len = if profile {
            profile_name_len(&tail[8..])
        } else {
            0
        };
        if name_len == 0 {
            rest = tail;
            continue;
        }
        out.push_str(&tail[..8]);
        out.push('~');
        rest = &tail[8 + name_len..];
    }
    out.push_str(rest);
    out
}

/// Length of the profile name at the start of `s`. It stops at whitespace or
/// punctuation that ends a path in prose. A name with spaces (`Kari
/// Nordmann`) is taken whole only when its words run straight on to a `/` or
/// a closing quote; otherwise `kari and /mnt/…` would swallow the sentence.
fn profile_name_len(s: &str) -> usize {
    let word = |s: &str| {
        s.find(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '/' | ':' | ',' | ')' | ']' | ';' | '\'' | '"' | '`' | '\x1b'
                )
        })
        .unwrap_or(s.len())
    };
    let first = word(s);
    let mut end = first;
    while let Some(rest) = s[end..].strip_prefix(' ') {
        match word(rest) {
            0 => break,
            w => end += 1 + w,
        }
    }
    if matches!(s[end..].chars().next(), Some('/' | '\'' | '"' | '`')) {
        end
    } else {
        first
    }
}

// ── Rule: tracked secrets vs. the .env deny ────────────────────

/// A tracked secret under the `.env` deny breaks every git command that hashes
/// the index (`add`, `diff`, `stash`, `commit -a`) with `cannot hash`. The
/// file list comes from `cplt check`'s `tracked_sensitive_files` (#451).
///
/// `extension_only` says a file is on the list only because of
/// `sandbox.deny_key_files_by_extension` (`server.pem`, not `.pem`), so
/// turning that key off is a narrower fix than `allow_env_files`.
#[must_use]
pub fn tracked_env_finding(
    files: &[String],
    allow_env_files: bool,
    extension_only: bool,
) -> Option<Finding> {
    if allow_env_files || files.is_empty() {
        return None;
    }
    let list = files.join(", ");
    let first = &files[0];
    Some(Finding::warning(
        format!(
            "{list} {} tracked in git and allow_env_files is off: git add/diff/stash/commit -a \
             will fail with `cannot hash`.",
            if files.len() == 1 { "is" } else { "are" }
        ),
        Some(format!(
            // `--` and quoting: a tracked path can contain spaces, and one
            // beginning with a dash would be read as a flag. The fix line is
            // meant to be pasted.
            "git rm --cached -- '{first}' && echo '{first}' >> .gitignore  \
             (or sandbox.allow_env_files = true{})",
            if extension_only {
                ", or for the key files matched by extension only, \
                 sandbox.deny_key_files_by_extension = false"
            } else {
                ""
            }
        )),
    ))
}

// ── Rule: Pi's trust lock vs. the read-only agent root ─────────

/// Whether the resolved policy grants `dir` itself read-only.
/// Read-only *and* unable to create entries.
///
/// `!write` alone is not the question any more. A create-only grant is
/// `write: false` with named entries it may `mkdir`, which is exactly what
/// lets Pi take its lock — so keying on `write` would report "Pi will not
/// start" on a host where it now starts fine. Adding a dimension to the access
/// model makes every existing `!write` check potentially incomplete; this is
/// one of them.
fn dir_is_read_only(policy: &LandlockPolicy, dir: &Path) -> bool {
    policy
        .fs_rules
        .iter()
        .find(|r| r.path == dir)
        .is_some_and(|r| !r.access.write && !r.access.create_dirs)
}

/// Pi creates a lock *directory* in `~/.pi/agent` to read `trust.json`
/// (`withTrustFileLock` in `dist/core/trust-manager.js`, present in the
/// released 0.85.1), and that root is granted read-only in every regime —
/// Landlock rule and, when bubblewrap is active, the mount too. So no Pi
/// version and no bubblewrap state changes the answer (#449).
#[must_use]
pub fn pi_lock_finding(agent: Agent, policy: &LandlockPolicy, home: &Path) -> Option<Finding> {
    if agent != Agent::Pi || !dir_is_read_only(policy, &home.join(".pi/agent")) {
        return None;
    }
    Some(Finding::blocking(
        "Pi will not start: ~/.pi/agent is read-only in this run, and Pi takes a write lock \
         there (trust.json.lock) before a session exists.",
        "run pi outside cplt for now; a cplt fix that grants the lock is in progress (#449)",
    ))
}

// ── Rule: shims resolving outside a granted root ───────────────

/// A `(name, path-as-found-on-PATH)` pair; the path must be the PATH entry,
/// not its canonical target, or there is no shim left to inspect.
pub type ToolOnPath<'a> = (&'a str, &'a Path);

/// One warning per tool whose symlink target the policy does not grant
/// execute on. Same predicate the launch warns with (#390).
#[must_use]
pub fn shim_findings(
    policy: &LandlockPolicy,
    tools: &[ToolOnPath<'_>],
    home: &Path,
) -> Vec<Finding> {
    tools
        .iter()
        .filter_map(|(name, path)| {
            let target = crate::check::shim_target_without_exec(policy, path)?;
            let dir = target.parent().unwrap_or(&target).to_path_buf();
            Some(Finding::warning(
                format!(
                    "{name} is a shim resolving to {}, which this run does not grant execute on: \
                     running it fails with exit 126 and no message.",
                    tilde(&target, home)
                ),
                Some(format!(
                    "--allow-exec {} (or [sandbox] allow.exec)",
                    tilde(&dir, home)
                )),
            ))
        })
        .collect()
}

// ── Bubblewrap: three states, not a PATH lookup ────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bubblewrap {
    /// Present and able to create the namespaces the launch needs.
    Usable(PathBuf),
    /// On disk, but the probe the launch runs fails (no user namespaces, a
    /// hardened kernel, some WSL configs). Auto-detect falls back silently.
    Unusable { path: PathBuf, reason: String },
    /// Not in any trusted directory.
    NotInstalled,
    /// `use_bubblewrap = false` / `--no-bubblewrap`.
    Disabled,
    /// Not a Linux host.
    NotApplicable,
}

impl Bubblewrap {
    #[must_use]
    pub fn active(&self) -> bool {
        matches!(self, Self::Usable(_))
    }

    /// The `bubblewrap:` fragment of the enforcement line.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::Usable(_) => "bubblewrap: active".to_string(),
            Self::Unusable { reason, .. } => format!("bubblewrap: installed, {reason}"),
            Self::NotInstalled => "bubblewrap: not installed".to_string(),
            Self::Disabled => "bubblewrap: disabled by config".to_string(),
            Self::NotApplicable => String::new(),
        }
    }
}

/// What the launch's own `bubblewrap::resolve` would conclude for `config`:
/// the same trusted-directory lookup, and the same wrapper — the launch's
/// rules, overlays and deny masks — probed with `bwrap … /bin/true`. A probe
/// with an empty rule set can pass where the launch's fails and falls back to
/// Landlock only, and every finding keyed on `active()` would then be wrong.
///
/// `scratch` is `Resolved::scratch_dir`. When it is on and `config` has no
/// scratch dir (doctor's does not), the probe makes a session scratch dir of
/// its own the way the launch does, so the scratch bind and the file deny
/// masks, whose placeholder lives there, are probed. It and any ancestor it
/// had to create are removed before this returns.
///
/// Still not probed: the pnpm shadow dir (the launch copies pnpm into a fresh
/// directory under `~/.cplt-pnpm-shadow` and grants it read+execute; doctor
/// will not copy files for a diagnosis; `run_doctor` names the copy's source
/// or warns when none is coming, #944), and, if the scratch dir cannot be
/// created here, the scratch bind and file masks.
///
/// `grants` come from [`crate::sandbox::launch_grants`], validated once by the
/// caller, which reports a failure as its own finding (#602).
#[cfg(target_os = "linux")]
#[must_use]
pub fn bubblewrap_state(
    use_bubblewrap: Option<bool>,
    scratch: bool,
    config: &crate::sandbox::SandboxConfig,
    grants: &[(PathBuf, PathBuf)],
) -> Bubblewrap {
    use crate::sandbox::bubblewrap_probe;
    if use_bubblewrap == Some(false) {
        return Bubblewrap::Disabled;
    }
    let Some(path) = bubblewrap_probe::check_availability() else {
        return Bubblewrap::NotInstalled;
    };
    let probe_scratch =
        (scratch && config.scratch_dir.is_none()).then(|| ProbeScratch::create(config.home_dir));
    let probed = crate::sandbox::SandboxConfig {
        scratch_dir: config
            .scratch_dir
            .or_else(|| probe_scratch.as_ref().and_then(ProbeScratch::path)),
        ..config.clone()
    };
    match bubblewrap_probe::test_launch(&probed, grants) {
        Ok(()) => Bubblewrap::Usable(path),
        Err(reason) => Bubblewrap::Unusable {
            path,
            reason: probe_reason(&reason, config.home_dir),
        },
    }
}

/// The configured deny paths the launch's wrapper would leave unmasked
/// (#386), probed with the same scratch dir [`bubblewrap_state`] makes, so a
/// missing mask placeholder counts as it would on launch.
#[cfg(target_os = "linux")]
#[must_use]
pub fn unmasked_deny_paths(
    scratch: bool,
    config: &crate::sandbox::SandboxConfig,
    grants: &[(PathBuf, PathBuf)],
) -> Vec<PathBuf> {
    let probe_scratch =
        (scratch && config.scratch_dir.is_none()).then(|| ProbeScratch::create(config.home_dir));
    let probed = crate::sandbox::SandboxConfig {
        scratch_dir: config
            .scratch_dir
            .or_else(|| probe_scratch.as_ref().and_then(ProbeScratch::path)),
        ..config.clone()
    };
    crate::sandbox::bubblewrap_probe::unmasked_user_denies(&probed, grants)
}

/// Not Linux: nothing is masked, so nothing is reported.
#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn unmasked_deny_paths(
    _scratch: bool,
    _config: &crate::sandbox::SandboxConfig,
    _grants: &[(PathBuf, PathBuf)],
) -> Vec<PathBuf> {
    Vec::new()
}

/// A session scratch dir for one probe. Dropping it removes the dir and then
/// every directory `ScratchDir::create` had to make, so doctor leaves nothing
/// behind on a host that never launched.
#[cfg(target_os = "linux")]
struct ProbeScratch {
    dir: Option<crate::scratch::ScratchDir>,
    /// Deepest first, the order they must be removed in.
    created: Vec<PathBuf>,
}

#[cfg(target_os = "linux")]
impl ProbeScratch {
    fn create(home_dir: &Path) -> Self {
        let base = crate::scratch::ScratchDir::base(home_dir);
        // `ScratchDir::create` also makes `~/.cache` on Linux.
        let cache = home_dir.join(".cache");
        let created = std::iter::once(cache.as_path())
            .filter(|p| p.symlink_metadata().is_err())
            .chain(
                base.ancestors()
                    .take_while(|p| p.symlink_metadata().is_err()),
            )
            .map(Path::to_path_buf)
            .collect();
        Self {
            dir: crate::scratch::ScratchDir::create(home_dir).ok(),
            created,
        }
    }

    fn path(&self) -> Option<&Path> {
        self.dir.as_ref().map(crate::scratch::ScratchDir::path)
    }
}

#[cfg(target_os = "linux")]
impl Drop for ProbeScratch {
    fn drop(&mut self) {
        drop(self.dir.take());
        for dir in &self.created {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn bubblewrap_state(
    _use_bubblewrap: Option<bool>,
    _scratch: bool,
    _config: &crate::sandbox::SandboxConfig,
    _grants: &[(PathBuf, PathBuf)],
) -> Bubblewrap {
    Bubblewrap::NotApplicable
}

/// The first line of a probe error, without the `bwrap test failed: ` that
/// `test_functionality` puts in front of bwrap's own `bwrap: …`. bwrap names
/// the mount it failed on, often under home, so the username is hidden here:
/// the reason is printed on the enforcement line as well as in a finding.
#[cfg(any(target_os = "linux", test))]
fn probe_reason(raw: &str, home: &Path) -> String {
    let line = raw
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("probe failed");
    tilde_in_text(
        line.strip_prefix("bwrap test failed: ").unwrap_or(line),
        home,
    )
}

/// xdg-dbus-proxy in a trusted dir, the one the broker runs (#849).
#[must_use]
pub fn dbus_proxy_installed() -> bool {
    crate::git::trusted_binary("xdg-dbus-proxy").is_some()
}

/// A brokered MCP server whose login lives in the keychain gets the
/// session bus only through xdg-dbus-proxy, filtered to the Secret Service
/// (#849). `servers`: the ids of such specs; `found`: the proxy is in a
/// trusted dir.
#[must_use]
pub fn dbus_proxy_finding(servers: &[String], found: bool) -> Option<Finding> {
    (!servers.is_empty() && !found).then(|| {
        Finding::warning(
            format!(
                "xdg-dbus-proxy is not installed: the brokered MCP server(s) {} get no session \
                 bus, so they cannot read their keychain login.",
                servers.join(", ")
            ),
            Some(
                "install xdg-dbus-proxy from your distribution's packages, or run \
                 `cplt doctor --fix`"
                    .to_string(),
            ),
        )
    })
}

/// bwrap before 0.8 has no `--disable-userns`, so a brokered MCP server
/// child on Linux may create nested user namespaces (#849): more kernel
/// surface, no host privilege. The child still starts. `servers`: the
/// brokered spec ids; `supported`: [`crate::mcp_broker::bwrap_disables_userns`].
#[must_use]
pub fn disable_userns_finding(servers: &[String], supported: Option<bool>) -> Option<Finding> {
    (!servers.is_empty() && supported == Some(false)).then(|| {
        Finding::warning(
            format!(
                "bubblewrap is older than 0.8: the brokered MCP server(s) {} run without \
                 --disable-userns, so they can create nested user namespaces.",
                servers.join(", ")
            ),
            Some("upgrade bubblewrap to 0.8 or later".to_string()),
        )
    })
}

/// The `fix:` line when the launch needs bubblewrap and `state` cannot give it.
/// A reason that is not from bwrap is cplt's own refusal and names its fix.
#[must_use]
pub fn needed_bubblewrap_fix(state: &Bubblewrap) -> &'static str {
    match state {
        Bubblewrap::Disabled => {
            "run `cplt config set sandbox.use_bubblewrap true` (or drop --no-bubblewrap), or \
             `cplt config set sandbox.allow_git_config_write true` to start without this \
             protection"
        }
        Bubblewrap::Unusable { reason, .. }
            if !["bwrap", "Failed to spawn bwrap"]
                .iter()
                .any(|p| reason.starts_with(p)) =>
        {
            "do what the message above says"
        }
        _ => {
            "install bubblewrap into a trusted system directory such as /usr/bin or \
             /usr/local/bin, enable user namespaces \
             (sysctl kernel.unprivileged_userns_clone=1), or drop that key"
        }
    }
}

/// Auto-detect (`use_bubblewrap` unset) found no usable bubblewrap, so the
/// launch runs Landlock + seccomp only and says so in one line nobody reads.
/// `use_bubblewrap = true` has its own blocking finding; `false` was a choice.
#[must_use]
/// `apparmor_fix`: [`apparmor_fix`], passed in so tests do not depend on
/// the host's sysctl or /etc/apparmor.d.
pub fn bubblewrap_finding(
    state: &Bubblewrap,
    use_bubblewrap: Option<bool>,
    apparmor_fix: Option<String>,
) -> Option<Finding> {
    if use_bubblewrap.is_some() {
        return None;
    }
    match state {
        Bubblewrap::NotInstalled => Some(Finding::warning(
            "bubblewrap is not installed: the launch runs Landlock + seccomp only, without the \
             mount-level protections listed above.",
            Some(BWRAP_INSTALL_HINT.to_string()),
        )),
        Bubblewrap::Unusable { reason, .. } => {
            let lower = reason.to_ascii_lowercase();
            // bwrap says "No permissions to create new namespace" or fails
            // "setting up uid map" when unprivileged user namespaces are off.
            let userns = lower.contains("namespace") || lower.contains("uid map");
            // Read from the sysctl, not the error text (#834).
            let hint = if apparmor_fix.is_some() {
                apparmor_fix
            } else {
                userns.then(|| USERNS_HINT.to_string())
            };
            Some(Finding::warning(
                format!(
                    "bubblewrap is installed but its probe fails ({reason}): the launch falls \
                     back to Landlock + seccomp only."
                ),
                hint,
            ))
        }
        _ => None,
    }
}

/// Ubuntu 23.10+ (`kernel.apparmor_restrict_unprivileged_userns = 1`) lets
/// only programs with an AppArmor `userns` profile create user namespaces,
/// and Ubuntu ships none for bwrap.
#[must_use]
pub fn apparmor_restricts_userns() -> bool {
    std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        .is_ok_and(|v| v.trim() == "1")
}

/// The one-time fix for [`apparmor_restricts_userns`]: a profile that lets
/// /usr/bin/bwrap, and only it, create user namespaces.
pub const APPARMOR_BWRAP_FIX: &str = "AppArmor blocks bubblewrap's user namespaces \
(kernel.apparmor_restrict_unprivileged_userns = 1). Allow them for bwrap only, once:
  sudo tee /etc/apparmor.d/bwrap >/dev/null <<'EOF'
abi <abi/4.0>,
include <tunables/global>

profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
  include if exists <local/bwrap>
}
EOF
  sudo apparmor_parser -r /etc/apparmor.d/bwrap";

/// Ubuntu 24.04's own profile for bwrap, shipped but not always loaded.
pub const SHIPPED_BWRAP_PROFILE: &str = "/etc/apparmor.d/bwrap-userns-restrict";

/// The AppArmor fix for this host, when [`apparmor_restricts_userns`]: load
/// Ubuntu's own bwrap profile if it is there, else write one. Never both,
/// which would be two profiles for /usr/bin/bwrap.
#[must_use]
pub fn apparmor_fix() -> Option<String> {
    apparmor_restricts_userns()
        .then(|| apparmor_fix_text(std::path::Path::new(SHIPPED_BWRAP_PROFILE).exists()))
}

/// [`apparmor_fix`]'s text; `shipped`: [`SHIPPED_BWRAP_PROFILE`] exists.
#[must_use]
pub fn apparmor_fix_text(shipped: bool) -> String {
    if shipped {
        format!(
            "AppArmor blocks bubblewrap's user namespaces \
             (kernel.apparmor_restrict_unprivileged_userns = 1). Load the profile Ubuntu \
             ships for bwrap, once:\n  sudo apparmor_parser -r {SHIPPED_BWRAP_PROFILE}"
        )
    } else {
        APPARMOR_BWRAP_FIX.to_string()
    }
}
/// The profile [`APPARMOR_BWRAP_FIX`] writes, exactly.
pub const APPARMOR_BWRAP_PROFILE: &str = "abi <abi/4.0>,
include <tunables/global>

profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
  include if exists <local/bwrap>
}
";

/// How to install bubblewrap where cplt looks for it.
pub const BWRAP_INSTALL_HINT: &str = "sudo apt install bubblewrap (or your distro's package; it must land in a trusted \
     system directory such as /usr/bin or /usr/local/bin)";

/// How to enable the user namespaces bubblewrap needs; also in the OpenCode v2 refusal.
pub const USERNS_HINT: &str = "enable user namespaces (sysctl kernel.unprivileged_userns_clone=1; on \
     Ubuntu 23.10+ kernel.apparmor_restrict_unprivileged_userns blocks them)";

// ── Rule: global-only keys in .cplt.toml ───────────────────────

/// Tables a `.cplt.toml` cannot carry. Its schema has only `[deny]` and
/// `[propose]`, so the loader files these under unknown keys and the launch
/// ignores them (#484), with a warning that blames a newer cplt.
const GLOBAL_ONLY_TABLES: &[&str] = &["sandbox", "proxy", "gh_guard", "git_guard"];

/// `[sandbox]`, `[proxy]`, `[gh_guard]` or `[git_guard]` keys in `.cplt.toml`:
/// the launch ignores every one, so the setting the author wrote is not in
/// force. Key names only. `label` names the file, for a named repository's.
#[must_use]
pub fn global_only_repo_keys_finding(
    repo: &crate::repo_config::RepoConfig,
    label: &str,
) -> Option<Finding> {
    let keys: Vec<String> = repo
        .unknown
        .iter()
        .filter(|(table, _)| GLOBAL_ONLY_TABLES.contains(&table.as_str()))
        .flat_map(|(table, value)| match value.as_table() {
            Some(t) if !t.is_empty() => t.keys().map(|k| format!("{table}.{k}")).collect(),
            _ => vec![table.clone()],
        })
        .collect();
    if keys.is_empty() {
        return None;
    }
    Some(Finding::warning(
        format!(
            "{label} sets {}, which a repository cannot set: the launch ignores {}.",
            keys.join(", "),
            if keys.len() == 1 { "it" } else { "them" }
        ),
        Some(
            "set it in your own config (`cplt config set <key> <value>`, or add --local for \
             this repository only); a permission the repository needs goes under [propose] \
             (`cplt config set --repo <key> true`)"
                .to_string(),
        ),
    ))
}

// ── Rule: a project on a Windows drive under WSL ───────────────

/// A project under `/mnt/<drive>/` is served over 9p (or virtiofs), where
/// nobody has verified Landlock's behaviour and every file access crosses the
/// VM boundary. Same path test as the Windows-interop agent check, gated on
/// the same WSL signal: on plain Linux `/mnt/c` is an ordinary mount.
#[must_use]
pub fn wsl_drive_project_finding(project_dir: &Path, wsl: bool) -> Option<Finding> {
    // The joined component makes the bare drive root, `/mnt/c` itself, count.
    if !crate::agent::is_wsl_interop_binary(&project_dir.join("x"), wsl) {
        return None;
    }
    // Only the drive: the rest is usually /mnt/c/Users/<name>/….
    let drive = project_dir
        .components()
        .nth(2)?
        .as_os_str()
        .to_string_lossy();
    Some(Finding::warning(
        format!(
            "The project is on the Windows drive /mnt/{drive}: Landlock enforcement on that \
             mount is unverified, and every file access crosses the VM boundary (9p or \
             virtiofs), which is slow."
        ),
        Some("move the project into the distro (e.g. ~/src) and run cplt there".to_string()),
    ))
}

// ── Rule: the network policy blocks the agent's own hosts ──────

/// The agent's own infrastructure hosts and, under an active allowlist, the
/// package registries, run through the proxy's gate the way `cplt check net`
/// does (`explain_domain`, port 443, no network). One warning naming what is
/// blocked, so a policy too strict for the agent cannot pass doctor (#604).
///
/// Registries count only under an allowlist: without one, a registry is
/// blocked only by a blocklist the user wrote on purpose.
#[must_use]
pub fn agent_hosts_finding(agent: Agent, policy: &NetPolicy) -> Option<Finding> {
    let hosts = agent.default_allowed_domains();
    let blocked: Vec<(&str, crate::check::NetExplain)> = hosts
        .iter()
        .filter(|h| policy.allowlist_active || !PACKAGE_REGISTRY_DOMAINS.contains(h))
        .map(|h| {
            (
                *h,
                crate::check::explain_domain(policy, h, 443, true, false),
            )
        })
        .filter(|(_, e)| e.decision != crate::check::Decision::Allowed)
        .collect();
    if blocked.is_empty() {
        return None;
    }
    // One fix per distinct cause, so a mix (an agent host on the blocklist, a
    // registry off the allowlist) names every remedy it needs. Every active
    // allowlist carries the agent's own hosts (#605), so BLOCKED-ALLOWLIST is
    // only ever a registry, which one key merges; an agent host is blocked by
    // a blocklist, and its explain fix points there.
    let mut fixes: Vec<String> = Vec::new();
    for (_, e) in &blocked {
        let fix = if e.status == "BLOCKED-ALLOWLIST" {
            Some(
                "set proxy.default_allowlist = true (or pass --default-allowlist) to merge the \
                 package registries into your allowed_domains, or add them to that file"
                    .to_string(),
            )
        } else {
            e.fix.clone()
        };
        if let Some(fix) = fix.filter(|f| !fixes.contains(f)) {
            fixes.push(fix);
        }
    }
    let mut named: Vec<String> = blocked
        .iter()
        .take(3)
        .map(|(h, e)| format!("{h} ({})", e.status))
        .collect();
    if blocked.len() > 3 {
        named.push(format!("{} more", blocked.len() - 3));
    }
    Some(Finding::warning(
        format!(
            "The network policy blocks host(s) {} needs: {}. The agent cannot reach \
             them.",
            agent.display_name(),
            named.join(", ")
        ),
        (!fixes.is_empty()).then(|| fixes.join("; ")),
    ))
}

// ── Rule: a /dev grant without bubblewrap ──────────────────────

/// A grant on `/dev` (or `/`, or `/dev/pts` itself) covers every numbered
/// terminal of the user's other windows, which the default policy withholds
/// (GHSA-q3p2-6x2x-8w8w). Under bubblewrap `--dev /dev` gives the session its
/// own devpts and the grant only reaches that; without it, the host's.
///
/// Honest about what is left: on Linux seccomp still denies `TIOCSTI` /
/// `TIOCLINUX`, so it is reading input and forging output, not injection.
#[must_use]
pub fn pts_grant_finding(
    policy: &LandlockPolicy,
    bubblewrap_active: bool,
    linux: bool,
) -> Option<Finding> {
    if bubblewrap_active {
        return None;
    }
    let pts = Path::new("/dev/pts");
    // The widest covering grant: `--allow-read / --allow-write /dev` must be
    // reported as the write it is, not the read rule that comes first.
    // A grant below it, `/dev/pts/3`, reaches that one terminal only; a
    // covering grant outranks it.
    let matching = || {
        policy
            .fs_rules
            .iter()
            .filter(|r| r.access.read || r.access.write)
            .filter(|r| pts.starts_with(&r.path) || r.path.starts_with(pts))
    };
    let rule =
        matching().max_by_key(|r| (pts.starts_with(&r.path), r.access.write, r.access.execute))?;
    // Never under-warn: a covering read grant must not hide a write grant on
    // one terminal below it.
    let other_write = matching()
        .find(|r| r.access.write && !rule.access.write)
        .map(|w| format!(", and write into {} (allow.write)", w.path.display()))
        .unwrap_or_default();
    let covers = pts.starts_with(&rule.path);
    let them = if covers { "them" } else { "it" };
    // The rule carries access, not the config key it came from; an
    // `allow.exec` grant is read + execute.
    let (kind, reach) = if rule.access.write {
        (
            "allow.write",
            format!("read what you type in {them} and write into {them}"),
        )
    } else if rule.access.execute {
        (
            "allow.exec",
            format!("read what you type in {them}{other_write}"),
        )
    } else {
        (
            "allow.read",
            format!("read what you type in {them}{other_write}"),
        )
    };
    let (devices, fix) = if linux {
        (
            "/dev/pts/N",
            "let bubblewrap wrap the launch (sudo apt install bubblewrap; its private /dev/pts \
             holds only the session's own terminals), or drop the grant and run PTY-hungry \
             commands outside cplt",
        )
    } else {
        (
            "/dev/ttysNNN",
            "drop the grant and run PTY-hungry commands outside cplt; if you need it, pass \
             --allow-write /dev for a single run rather than keeping it in config",
        )
    };
    let seccomp = if linux {
        " seccomp still blocks TIOCSTI keystroke injection."
    } else {
        ""
    };
    let target = if covers {
        format!("every {devices}, the terminals of your other windows")
    } else {
        "a terminal that may belong to another window".to_string()
    };
    Some(Finding::warning(
        format!(
            "{kind} {} reaches {target}: the agent can {reach}.{seccomp}",
            rule.path.display()
        ),
        Some(fix.to_string()),
    ))
}

// ── Mid-session degradations ──────────────────────────────────

/// `scratch_dir` off. TMPDIR then stays the system temp dir, where the
/// sandbox denies exec unless `allow_tmp_exec`, and the git and gh guard
/// shims are never installed: they live in the scratch dir
/// (`redirect_to_guard_shim` in `main.rs`).
#[must_use]
pub fn scratch_off_finding(scratch_dir: bool, guards_on: bool, tmp_exec: bool) -> Option<Finding> {
    if scratch_dir {
        return None;
    }
    let mut lost = Vec::new();
    if !tmp_exec {
        lost.push(
            "TMPDIR stays the system temp dir, where the sandbox denies exec, so `go test`, \
             node-gyp and other builds that run binaries from it fail with `Operation not \
             permitted`",
        );
    }
    if guards_on {
        lost.push(
            "the git and gh guards are not installed, so the guard verdicts above do not apply",
        );
    }
    if lost.is_empty() {
        return None;
    }
    Some(Finding::warning(
        format!("scratch_dir is off: {}.", lost.join("; ")),
        Some("cplt config set sandbox.scratch_dir true (or drop --no-scratch-dir)".to_string()),
    ))
}

/// `quiet` on macOS, where the git guard strips `-u` from a push because
/// `.git/config` is read-only: the parent records the upstream after the
/// session only when not quiet (`cplt::upstream::apply` in `main.rs`).
#[must_use]
pub fn quiet_upstream_finding(
    macos: bool,
    quiet: bool,
    git_guard_on: bool,
    scratch_dir: bool,
) -> Option<Finding> {
    (macos && quiet && git_guard_on && scratch_dir).then(|| {
        Finding::warning(
            "quiet is on, so cplt does not record the upstream after `git push -u` in the \
             sandbox (.git/config is read-only there): later pushes need the branch named.",
            Some(
                "cplt config set sandbox.quiet false, or run `git branch -u origin/<branch>` \
                 outside the sandbox"
                    .to_string(),
            ),
        )
    })
}

/// Whether `version` (as `--version` printed it, e.g. `1.0.94-5`) is at
/// least `min`. Unparseable is false.
fn version_at_least(version: &str, min: (u32, u32, u32)) -> bool {
    let core = version.trim().trim_start_matches('v');
    let mut parts = core
        .split(|c: char| !c.is_ascii_digit())
        .map(str::parse::<u32>);
    match (parts.next(), parts.next(), parts.next()) {
        (Some(Ok(a)), Some(Ok(b)), Some(Ok(c))) => (a, b, c) >= min,
        _ => false,
    }
}

/// `sandbox.enabled` in Copilot's `~/.copilot/settings.json`. Off by
/// default in Copilot, and off here when the file is missing or unreadable.
#[must_use]
pub fn copilot_own_sandbox_enabled(home: &Path) -> bool {
    crate::agent::read_small_regular_file(&home.join(".copilot/settings.json"))
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| {
            v.pointer("/sandbox/enabled")
                .and_then(serde_json::Value::as_bool)
        })
        .unwrap_or(false)
}

/// Copilot CLI 1.0.83+ has a command sandbox of its own, which cannot start
/// inside cplt's. cplt turns it off for the session
/// (`copilot_sandbox_support_overridden`), unless the user passes the
/// override variable through. Only reported when the user turned it on.
#[must_use]
pub fn copilot_own_sandbox_finding(
    agent: Agent,
    version: Option<&str>,
    enabled: bool,
    handed_back: bool,
) -> Option<Finding> {
    if agent != Agent::Copilot
        || !enabled
        || !version.is_some_and(|v| version_at_least(v, (1, 0, 83)))
    {
        return None;
    }
    Some(if handed_back {
        Finding::warning(
            "COPILOT_CLI_SANDBOX_SUPPORT_OVERRIDE is passed through, so Copilot tries to start \
             its own command sandbox inside cplt's, where it cannot: seccomp denies the \
             namespaces it needs on Linux, and macOS refuses a nested sandbox-exec.",
            Some("drop COPILOT_CLI_SANDBOX_SUPPORT_OVERRIDE from sandbox.pass_env".to_string()),
        )
    } else {
        Finding::warning(
            "Copilot's own command sandbox is on in ~/.copilot/settings.json, but cplt turns \
             it off for the session because it cannot start inside cplt's: shell commands run \
             with cplt as the only boundary.",
            Some(
                "no action needed; see docs/known-impacts.md (\"Copilot CLI's own command sandbox\")"
                    .to_string(),
            ),
        )
    })
}

/// Linux: native Secret Service access depends on the sandbox backend.
/// Warn when a session bus makes a keyring login plausible and no token
/// reaches Copilot another way; this does not check the stored login.
#[must_use]
pub fn linux_keyring_finding(
    agent: Agent,
    linux: bool,
    session_bus: bool,
    env_token: bool,
    stored_token_handover: bool,
    why: &str,
) -> Option<Finding> {
    (linux && agent == Agent::Copilot && session_bus && !env_token && !stored_token_handover).then(
        || {
            Finding::warning(
                "Native keyring access is not guaranteed in the sandbox; token handover is recommended. \
             Landlock below ABI v9 does not block pathname bus connections; active bubblewrap masks selected endpoints. The stored login was not checked.",
                Some(format!(
                    "set gh_guard.inject_token = true (with --force) and leave a token variable \
                 permitted, or export a valid COPILOT_GITHUB_TOKEN. cplt did not pass Copilot's \
                 own keyring login: {why}. Copilot inside the sandbox then reports \"Saved \
                 sign-in could not be read from credential storage\""
                )),
            )
        },
    )
}

// ── Rendering ──────────────────────────────────────────────────

/// The findings block plus the summary line. `ok` is the one-line "what is
/// fine" roll-up; `header` is printed by the caller, which owns the inputs.
///
/// The whole block goes through `tilde_in_text` on the way out: a finding's
/// text is often an error built elsewhere that quotes a path, and this block
/// is what gets pasted into a public issue.
#[must_use]
pub fn render(findings: &[Finding], ok: &[String], verbose_hint: bool, home: &Path) -> String {
    use crate::ui::{GREEN, RED, RESET, YELLOW, stdout_color};
    use std::fmt::Write as _;
    let mut out = String::new();
    let blocking = findings
        .iter()
        .filter(|f| f.level == Level::Blocking)
        .count();
    let warnings = findings
        .iter()
        .filter(|f| f.level == Level::Warning)
        .count();

    for f in findings {
        let (sym, color) = match f.level {
            Level::Blocking => ("✗", RED),
            Level::Warning => ("⚠", YELLOW),
            Level::Info => ("ℹ", RESET),
        };
        let _ = writeln!(
            out,
            "{}{sym}{} {}",
            stdout_color(color),
            stdout_color(RESET),
            f.message
        );
        if let Some(fix) = &f.fix {
            let _ = writeln!(out, "  fix: {fix}");
        }
    }
    if !ok.is_empty() {
        let joined = ok
            .iter()
            .map(|s| format!("{}✓{} {s}", stdout_color(GREEN), stdout_color(RESET)))
            .collect::<Vec<_>>()
            .join(" · ");
        let _ = writeln!(out, "{joined}");
    }
    let _ = writeln!(out);
    let verdict = if blocking > 0 {
        format!(
            "{}{blocking} blocking, {warnings} warning{}.{}",
            stdout_color(RED),
            if warnings == 1 { "" } else { "s" },
            stdout_color(RESET)
        )
    } else if warnings > 0 {
        format!(
            "{}0 blocking, {warnings} warning{}.{}",
            stdout_color(YELLOW),
            if warnings == 1 { "" } else { "s" },
            stdout_color(RESET)
        )
    } else {
        format!(
            "{}No problems found.{}",
            stdout_color(GREEN),
            stdout_color(RESET)
        )
    };
    let hint = if verbose_hint {
        " `cplt doctor --verbose` for the inventory, `cplt check` to probe enforcement."
    } else {
        " `cplt check` to probe enforcement."
    };
    let _ = writeln!(out, "{verdict}{hint}");
    tilde_in_text(&out, home)
}

/// The effective settings that most often explain a report, on one line.
/// `quiet` is passed separately: doctor forces the resolved one on.
#[must_use]
pub fn settings_line(
    r: &crate::config::Resolved,
    agent: Agent,
    quiet: bool,
    linux: bool,
) -> String {
    let on = |b: bool| if b { "on" } else { "off" };
    let guard = |enabled: bool, mode: crate::config::EnforcementMode| {
        if enabled {
            mode.to_string()
        } else {
            "off".to_string()
        }
    };
    let cache = if r.allow_cache_exec_any {
        "any".to_string()
    } else if r.allow_cache_exec.is_empty() {
        "none".to_string()
    } else {
        r.allow_cache_exec.join(",")
    };
    // On Linux only Copilot has a substitute (its keyring login); for the
    // rest the setting changes nothing, so "on" would mislead.
    let substitute = if linux && agent != Agent::Copilot {
        "n/a on Linux".to_string()
    } else {
        format!(
            "{} ({})",
            on(crate::sandbox::keychain_substitute_enabled(
                agent,
                r.keychain_substitute
            )),
            if r.keychain_substitute.is_some() {
                "config"
            } else {
                "default"
            }
        )
    };
    format!(
        "keychain_substitute {substitute} · quiet {} · git_guard {} · gh_guard {} · \
         allow_cache_exec {cache} · scratch {}",
        on(quiet),
        guard(r.git_guard.enabled, r.git_guard.mode),
        guard(r.gh_guard.enabled, r.gh_guard.mode),
        on(r.scratch_dir),
    )
}

/// Closes the header: what to paste, and what not to.
pub const PASTE_HINT: &str = "Paste this default output into an issue: paths under your home show \
     as ~/… and tokens by name only; check any other path before you post. `--verbose` adds \
     absolute paths and is not paste-safe.";

/// The launch's Keychain/token decision, as doctor reports it.
pub struct AuthDecision<'a> {
    pub agent: Agent,
    /// What [`crate::sandbox::keychain_substitute`] returned for this launch.
    pub substitute: Option<&'a KeychainSubstitute>,
    /// `sandbox.keychain_substitute` as configured; `None` is the default.
    pub setting: Option<bool>,
    /// Why the grant stayed, when the launch would say so.
    pub kept_reason: Option<&'a str>,
    pub macos: bool,
    /// The first of the agent's token variables exported and not in `deny.env`.
    pub env_token: Option<&'a str>,
    /// Trusted gh returned a stored github.com token; validity is not checked.
    pub gh_login: bool,
    /// Copilot's keytar module is installed. Whether it holds a login is not
    /// checked; kept so a Linux keytar user gets no false blocking finding.
    pub other_login: bool,
    /// Copilot on Linux: the launch's own handover decision
    /// (`copilot_stored_token_handover`), with the reason when it is refused.
    pub gh_handover: Option<Result<(), &'static str>>,
    /// The launch would pass the stored gh token to OpenCode 1.x as
    /// `OPENCODE_AUTH_CONTENT` (`sandbox::opencode_handover_planned`).
    pub opencode_handover: bool,
}

/// gh has no github.com token cplt can read: nothing to hand over.
pub const GH_NO_LOGIN: &str = "gh holds no github.com token cplt can read";
/// gh_guard off: cplt hands nothing over, but Copilot may still run gh itself.
pub const GH_GUARD_OFF: &str = "gh_guard is off";
pub const SCRATCH_OFF: &str = "the scratch dir is off";
pub const BLOCK_AUTH_TOKEN_OFF: &str = "gh_guard.block_auth_token is off";
/// Reasons the handover is refused while Copilot may still run real
/// `gh auth token` itself, so doctor hedges instead of blocking.
const GH_SELF_SERVE: [&str; 3] = [GH_GUARD_OFF, SCRATCH_OFF, BLOCK_AUTH_TOKEN_OFF];
pub const NO_TRUSTED_GH: &str = "no trusted gh found";
/// Copilot has its own login (keytar or `~/.copilot/config.json`).
pub const NATIVE_LOGIN: &str = "Copilot has its own login";

/// OpenCode v2 never reads `OPENCODE_AUTH_CONTENT`, and the launch removes it,
/// so passing it does nothing (#716/#729). Said instead of dropped; names
/// where the value came from.
#[must_use]
pub fn opencode_v2_auth_content_note(
    cli_pass_env: &[String],
    pass_env: &[String],
    inherit_env: bool,
    exported: bool,
) -> Option<String> {
    let has = |l: &[String]| l.iter().any(|v| v == "OPENCODE_AUTH_CONTENT");
    let source = if has(cli_pass_env) {
        "--pass-env OPENCODE_AUTH_CONTENT"
    } else if has(pass_env) {
        "sandbox.pass_env = [\"OPENCODE_AUTH_CONTENT\"]"
    } else if inherit_env && exported {
        "--inherit-env with OPENCODE_AUTH_CONTENT exported"
    } else {
        return None;
    };
    Some(format!(
        "{source} has no effect: OpenCode v2 does not read it.\n\
         cplt removes it from the agent's environment.\n\
         Sign in inside OpenCode instead, or use OpenCode 1.x."
    ))
}

const MULTIPLE_ACCOUNTS: &str = "Keychain holds multiple `copilot-cli` entries, so cplt kept the \
     Keychain grant instead of substituting a gh token.";
const MULTIPLE_ACCOUNTS_EFFECT: &str = "When signing in via gh with gh_guard active, MCP servers \
     inside Copilot can fail to read a GitHub token after the first `gh auth token` call.";
const MULTIPLE_ACCOUNTS_FIX: &str = "open Keychain Access -> login, search for `copilot-cli`, and \
     delete unused entries (leave at most one matching your gh account, or none if you sign in \
     via gh; `/logout` in Copilot does not remove them when signed in via gh)";

/// Several Copilot accounts in the Keychain are why the grant stayed. The
/// launch and `cplt doctor` both ask here, so they agree. `has_token`: a
/// substitute or an exported token reaches Copilot.
#[must_use]
pub fn multiple_copilot_accounts(
    agent: Agent,
    macos: bool,
    has_token: bool,
    kept_reason: Option<&str>,
) -> bool {
    agent == Agent::Copilot
        && macos
        && !has_token
        && kept_reason.is_some_and(crate::sandbox::is_multiple_copilot_accounts_reason)
}

/// The launch notice for [`multiple_copilot_accounts`]: `(short, full)`.
#[must_use]
pub fn multiple_copilot_accounts_notice() -> (String, String) {
    (
        format!("{MULTIPLE_ACCOUNTS} To fix: {MULTIPLE_ACCOUNTS_FIX}."),
        format!("{MULTIPLE_ACCOUNTS} {MULTIPLE_ACCOUNTS_EFFECT} To fix: {MULTIPLE_ACCOUNTS_FIX}."),
    )
}

/// The Keychain grant (macOS agents that use the Keychain only), the
/// `auth:` line, and a finding when the source can fail with no fallback.
/// Token names only, never values.
#[must_use]
pub fn auth_report(d: &AuthDecision<'_>, home: &Path) -> (Option<String>, String, Option<Finding>) {
    let keychain =
        (d.macos && d.agent.needs_keychain()).then(|| match (d.substitute, d.kept_reason) {
            (Some(_), _) => "denied".to_string(),
            (None, Some(why)) => format!("granted ({why})"),
            (None, None) => "granted".to_string(),
        });
    let name = d.agent.display_name();
    let auth = match d.substitute {
        Some(KeychainSubstitute::EnvVar(v)) => format!("{v} (exported, used as-is)"),
        Some(KeychainSubstitute::GhToken { var, .. }) => {
            format!("`gh auth token` (passed as {var})")
        }
        Some(KeychainSubstitute::File(p)) => format!("{} (token file)", tilde(p, home)),
        Some(KeychainSubstitute::SecretService(_)) => {
            "Copilot's keyring login (read on the host, passed as COPILOT_GITHUB_TOKEN)".to_string()
        }
        None => match d.env_token {
            Some(v) => format!("{v} (exported)"),
            None if d.macos && d.agent.needs_keychain() => {
                format!("left to {name}: Keychain access granted, stored login not checked")
            }
            None if d.agent == Agent::Copilot && d.gh_handover == Some(Ok(())) => {
                "stored gh token for github.com (handed over, validity not checked)".to_string()
            }
            None if d.agent == Agent::Copilot
                && matches!(d.gh_handover, Some(Err(w)) if GH_SELF_SERVE.contains(&w)) =>
            {
                format!(
                    "not handed over by cplt: {}; Copilot may still use gh's own login if \
                     the sandbox can read gh's token store",
                    d.gh_handover.and_then(Result::err).unwrap_or_default()
                )
            }
            None if d.agent == Agent::Copilot
                && matches!(d.gh_handover, Some(Err(w)) if w != GH_NO_LOGIN) =>
            {
                format!(
                    "gh login found, not handed over: {}",
                    d.gh_handover.and_then(Result::err).unwrap_or_default()
                )
            }
            None if d.agent == Agent::OpenCode && d.opencode_handover => {
                "stored gh token for github.com (passed as OPENCODE_AUTH_CONTENT)".to_string()
            }
            None if d.agent == Agent::Copilot && d.gh_login => {
                "stored gh token for github.com found (validity and handover not checked)"
                    .to_string()
            }
            None if d.agent == Agent::Copilot && d.other_login => {
                "not checked (Copilot's keytar module is installed)".to_string()
            }
            None if d.agent == Agent::Copilot => "none".to_string(),
            None if d.agent == Agent::Shell => "none (the shell needs no login)".to_string(),
            None => format!("left to {name}: cplt hands over no token"),
        },
    };
    let finding = match d.substitute {
        Some(KeychainSubstitute::EnvVar(v)) if d.agent == Agent::Copilot => Some(Finding::warning(
            format!(
                "{v} is exported, so Copilot gets it as-is instead of the Keychain: cplt \
                 checks no account and has no fallback, so a stale token means a sign-in \
                 failure."
            ),
            Some(
                "clear COPILOT_GITHUB_TOKEN, GH_TOKEN and GITHUB_TOKEN in a subshell, then run \
                 `gh auth login --hostname github.com --web` on the host; to test native login, \
                 set both sandbox.keychain_substitute=false and gh_guard.inject_token=false \
                 and restore their actual prior values afterwards"
                    .to_string(),
            ),
        )),
        // The launch refuses the handover for a reason the user can fix, and
        // nothing else gives Copilot a login. gh_guard off is hedged in the
        // auth line instead: Copilot may still run gh itself.
        None if d.agent == Agent::Copilot
            && d.env_token.is_none()
            && !d.other_login
            && matches!(d.gh_handover, Some(Err(w))
                if ![GH_NO_LOGIN, NATIVE_LOGIN].contains(&w) && !GH_SELF_SERVE.contains(&w)) =>
        {
            let why = d.gh_handover.and_then(Result::err).unwrap_or_default();
            Some(Finding::blocking(
                format!(
                    "Copilot will not get your gh login: {why}, so the stored token is not \
                     handed over and no token variable reaches the sandbox."
                ),
                format!(
                    "turn gh_guard and the scratch dir on, install gh in one of {}, and keep \
                     GH_TOKEN out of deny.env; or export COPILOT_GITHUB_TOKEN",
                    crate::git::TRUSTED_BIN_DIRS.join(", ")
                ),
            ))
        }
        None if d.agent == Agent::Copilot
            && d.env_token.is_none()
            && !d.gh_login
            && !d.other_login
            && !d.macos
            // Copilot may run gh itself; the auth line already hedges.
            && !matches!(d.gh_handover, Some(Err(w)) if GH_SELF_SERVE.contains(&w)) =>
        {
            Some(Finding::blocking(
                "No credential source discovered for Copilot: no stored gh token for github.com \
                 was retrieved and none of COPILOT_GITHUB_TOKEN, GH_TOKEN, GITHUB_TOKEN \
                 reaches the sandbox.",
                "clear COPILOT_GITHUB_TOKEN, GH_TOKEN and GITHUB_TOKEN in a subshell, then run \
                 `gh auth login --hostname github.com --web` on the host",
            ))
        }
        None if multiple_copilot_accounts(
            d.agent,
            d.macos,
            d.env_token.is_some(),
            d.kept_reason,
        ) =>
        {
            Some(Finding::warning(
                format!("{MULTIPLE_ACCOUNTS} {MULTIPLE_ACCOUNTS_EFFECT}"),
                Some(MULTIPLE_ACCOUNTS_FIX.to_string()),
            ))
        }
        _ => None,
    };
    (keychain, auth, finding)
}

/// The nudge for an install from before forced proxy became the default for
/// new configs (#822). Shown only while no layer and no preset set
/// `proxy.forced`; setting it either way silences it. Never changes anything.
#[must_use]
pub fn proxy_forced_nudge(r: &crate::config::Resolved, can_force: bool) -> Option<Finding> {
    if !r.with_proxy || !can_force {
        return None;
    }
    let unset = r.bool_layer("proxy", "forced") == Some(crate::config::ConfigLayer::Baseline);
    (unset && r.preset.is_none() && !r.proxy_forced).then(|| {
        Finding::warning(
            "proxy.forced is off, so a tool that ignores HTTPS_PROXY can connect around the \
             proxy. New configs turn it on. With it on, direct connects fail, and on Linux \
             DNS and UDP are blocked too (see docs/known-impacts.md).",
            Some(
                "cplt config set proxy.forced true, or `cplt config set --force proxy.forced false` (weakens the sandbox) to \
                 keep it off and silence this"
                    .to_string(),
            ),
        )
    })
}

/// The nudge for a config from before `sandbox.refuse_unenforced` (#386).
/// Shown only where it would change something on this host: a deny path
/// that bubblewrap is not there to enforce, or one it cannot mask. Silent
/// once the key is set either way. Never changes anything.
#[must_use]
pub fn refuse_unenforced_nudge(
    r: &crate::config::Resolved,
    bwrap: &Bubblewrap,
    unmasked: &[PathBuf],
) -> Option<Finding> {
    let unset =
        r.bool_layer("sandbox", "refuse_unenforced") == Some(crate::config::ConfigLayer::Baseline);
    let applies = match bwrap {
        Bubblewrap::NotApplicable => false,
        Bubblewrap::Usable(_) => !unmasked.is_empty(),
        _ => true,
    };
    (unset && applies && !r.deny_paths.is_empty()).then(|| {
        Finding::warning(
            "A deny path in your config is not enforced on this host (bubblewrap is not \
             usable, or cannot mask the path). cplt warns and launches anyway. New configs \
             refuse the launch instead.",
            Some(
                "cplt config set sandbox.refuse_unenforced true, or \
                 `cplt config set sandbox.refuse_unenforced false` (weakens the sandbox) to keep the warning and \
                 silence this"
                    .to_string(),
            ),
        )
    })
}

/// The nudge for an install from before Copilot's `agents/` and
/// `permissions-config.json` were denied for new configs (#906). Shown only
/// while no layer sets `sandbox.allow_copilot_host_persistence`.
#[must_use]
pub fn copilot_persistence_nudge(
    r: &crate::config::Resolved,
    agent: crate::agent::Agent,
) -> Option<Finding> {
    let unset = r.bool_layer("sandbox", "allow_copilot_host_persistence")
        == Some(crate::config::ConfigLayer::Baseline);
    (agent == crate::agent::Agent::Copilot && unset).then(|| {
        Finding::warning(
            "The sandbox can write ~/.copilot/agents/ and permissions-config.json. A custom \
             agent there can run a command when a later host session selects it, and saved \
             approvals skip prompts there. New configs deny both (see SECURITY.md).",
            Some(
                "cplt config set sandbox.allow_copilot_host_persistence false, or \
                 `cplt config set --force sandbox.allow_copilot_host_persistence true` (weakens the sandbox) to \
                 keep them writable and silence this"
                    .to_string(),
            ),
        )
    })
}

/// The Linux nudge for a config from before a missing host-persistence
/// directory was masked for new configs. Shown only while no layer sets
/// `sandbox.mask_missing_deny_paths`; setting it either way silences it.
#[must_use]
pub fn mask_missing_deny_paths_nudge(
    r: &crate::config::Resolved,
    bwrap_usable: bool,
) -> Option<Finding> {
    let layer = r.bool_layer("sandbox", "mask_missing_deny_paths");
    (bwrap_usable && layer == Some(crate::config::ConfigLayer::Baseline)).then(|| {
        Finding::warning(
            "A host-persistence directory that does not exist yet (~/.copilot/agents/, Pi's \
             extensions/) is not protected: the agent can create it, and a later host session \
             loads it. New configs mount an empty read-only directory there.",
            Some(
                "cplt config set sandbox.mask_missing_deny_paths true, or set it to false to \
                 keep today's behaviour and silence this"
                    .to_string(),
            ),
        )
    })
}

/// The nudge for a config from before the brief was on for new configs
/// (#967). Shown only while no layer sets `sandbox.brief`.
#[must_use]
pub fn brief_nudge(r: &crate::config::Resolved) -> Option<Finding> {
    (r.bool_layer("sandbox", "brief") == Some(crate::config::ConfigLayer::Baseline)).then(|| {
        Finding::info(
            "The agent is not told what the sandbox allows, so it learns by hitting denials. \
             New configs write a per-session brief and load it into Copilot and OpenCode.",
            Some(
                "cplt config set sandbox.brief true, or set it to false to keep today's \
                 behaviour and silence this"
                    .to_string(),
            ),
        )
    })
}

/// The Linux nudge for a config from before `.git/config` became read-only
/// for new configs (#386). Shown only while no layer sets
/// `sandbox.allow_git_config_write`; setting it either way silences it.
#[must_use]
pub fn git_config_write_nudge(r: &crate::config::Resolved, bwrap_usable: bool) -> Option<Finding> {
    // Never suggest what would refuse every launch.
    let layer = r.bool_layer("sandbox", "allow_git_config_write");
    (bwrap_usable && layer == Some(crate::config::ConfigLayer::Baseline)).then(|| {
        Finding::warning(
            "The agent can write .git/config, so it can set core.hooksPath or \
             core.fsmonitor, which run unsandboxed on your next git command. New configs \
             make it read-only (needs Bubblewrap); in-session `git config` and `git remote` \
             then fail.",
            Some(
                "cplt config set sandbox.allow_git_config_write false, or set it to true to \
                 keep it writable and silence this"
                    .to_string(),
            ),
        )
    })
}

/// #1005 / #1010: with no global user config, the per-key "new configs" nudges
/// would all fire on day one (including when only a `--local` file exists,
/// e.g. from `cplt link` or `cplt trust accept`). One pointer to
/// `cplt config init` replaces them.
#[must_use]
pub fn no_user_config_finding(has_local: bool) -> Finding {
    let message = if has_local {
        "No user config yet (only a per-repo --local config). `cplt config init` writes a \
         user config with the secure defaults."
    } else {
        "No cplt config yet. `cplt config init` \
         writes a config with the secure defaults."
    };
    Finding::warning(message, Some("cplt config init".to_string()))
}

/// Exit non-zero iff something is blocking — the contract the old doctor had
/// for its "critical" checks.
#[must_use]
pub fn exit_nonzero(findings: &[Finding]) -> bool {
    findings.iter().any(|f| f.level == Level::Blocking)
}

/// The command that turns the gh guard on, as the push hint prints it.
pub const ENABLE_GH_GUARD: &str = "cplt config set gh_guard.enabled true";
/// The fix when the guard is off because of the command-line flag.
pub const DROP_NO_GH_GUARD: &str = "drop --no-gh-guard";

/// The push hint's fix for where the guard was turned off.
#[must_use]
pub fn gh_guard_fix(no_gh_guard_flag: bool) -> &'static str {
    if no_gh_guard_flag {
        DROP_NO_GH_GUARD
    } else {
        ENABLE_GH_GUARD
    }
}

/// What decides whether `git push` over HTTPS can authenticate inside the
/// sandbox (#1121). Read from git config only: no network, no `gh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushRemote {
    /// The remote a bare `git push` uses: `remote.pushDefault`, else `origin`.
    pub remote: String,
    /// Its push URL (`pushurl`, else `url`).
    pub url: String,
    /// The gh guard host the URL is HTTPS to, if any.
    pub https_host: Option<String>,
    /// Credential helpers for that host that can answer inside the sandbox
    /// without the gh guard.
    pub usable_helpers: Vec<String>,
}

/// The push remote of `project_dir`, from one hardened `git config --list`.
///
/// Scope `command` is skipped: that is the parent's own `CONFIG_OVERRIDES`
/// (which empties `credential.helper`), not the user's config. System config
/// is skipped by the hardening too, as it is inside the sandbox.
///
/// shortcut: ignores `branch.<b>.pushRemote` and `url.*.insteadOf`; upgrade if
/// a remote rewritten to HTTPS that way needs the hint.
#[must_use]
pub fn push_remote(
    project_dir: &Path,
    hosts: &[String],
    env: impl Into<HelperEnv>,
) -> Option<PushRemote> {
    let out = crate::git::output(project_dir, &["config", "--list", "-z", "--show-scope"])?;
    if !out.status.success() {
        return None;
    }
    parse_push_remote(&String::from_utf8_lossy(&out.stdout), hosts, env)
}

fn parse_push_remote(
    list: &str,
    hosts: &[String],
    env: impl Into<HelperEnv>,
) -> Option<PushRemote> {
    let env = env.into();
    let mut fields = list.split('\0');
    let mut entries = Vec::new();
    while let (Some(scope), Some(kv)) = (fields.next(), fields.next()) {
        if scope == "command" {
            continue;
        }
        let (k, v) = kv.split_once('\n').unwrap_or((kv, ""));
        // Section and variable are case-insensitive, the subsection is not:
        // `remote.Fork.url` and `remote.fork.url` are two remotes.
        let k = match (k.split_once('.'), k.rsplit_once('.')) {
            (Some((sec, _)), Some((mid, var))) if mid.len() > sec.len() => format!(
                "{}{}.{}",
                sec.to_ascii_lowercase(),
                &mid[sec.len()..],
                var.to_ascii_lowercase()
            ),
            _ => k.to_ascii_lowercase(),
        };
        entries.push((k, v.to_string()));
    }
    let last = |key: &str| {
        entries
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    };
    let remote = last("remote.pushdefault").unwrap_or_else(|| "origin".to_string());
    let url = last(&format!("remote.{remote}.pushurl"))
        .or_else(|| last(&format!("remote.{remote}.url")))?;
    let https_host = url
        .strip_prefix("https://")
        .and_then(|rest| rest.split(['/', ':']).next())
        .map(|h| h.rsplit('@').next().unwrap_or(h).to_ascii_lowercase())
        .filter(|h| hosts.iter().any(|g| g == h));
    let mut usable_helpers = Vec::new();
    if https_host.is_some() {
        for (k, v) in &entries {
            let Some(scope) = k
                .strip_prefix("credential.")
                .and_then(|r| r.strip_suffix("helper"))
            else {
                continue;
            };
            if !(scope.is_empty()
                || scope
                    .strip_suffix('.')
                    .is_some_and(|u| credential_scope_matches(u, &url)))
            {
                continue;
            }
            // An empty value resets the list, as git does.
            if v.is_empty() {
                usable_helpers.clear();
            } else if helper_answers_in_sandbox(v, &env) {
                usable_helpers.push(v.clone());
            }
        }
    }
    // git asks the askpass program when no helper answered.
    if https_host.is_some() && env.askpass {
        usable_helpers.push("GIT_ASKPASS".to_string());
    }
    Some(PushRemote {
        remote,
        url,
        https_host,
        usable_helpers,
    })
}

/// Whether `credential.<scope>.*` applies to the HTTPS push `url`, by git's
/// urlmatch rules: same scheme, host equal (each `*` label matches one
/// label), user equal if the scope names one, path a prefix at a `/`.
/// Every matching entry applies in config order, as `credential.c` does.
fn credential_scope_matches(scope: &str, url: &str) -> bool {
    fn split(u: &str) -> Option<(Option<&str>, String, &str)> {
        let rest = u.strip_prefix("https://")?;
        let (auth, path) = rest.split_once('/').unwrap_or((rest, ""));
        let (user, host) = match auth.rsplit_once('@') {
            Some((u, h)) => (Some(u.split(':').next().unwrap_or(u)), h),
            None => (None, auth),
        };
        let host = host
            .strip_suffix(":443")
            .unwrap_or(host)
            .to_ascii_lowercase();
        Some((user, host, path.trim_end_matches('/')))
    }
    let (Some((s_user, s_host, s_path)), Some((u_user, u_host, u_path))) =
        (split(scope), split(url))
    else {
        return false;
    };
    let host_ok = s_host.split('.').count() == u_host.split('.').count()
        && s_host
            .split('.')
            .zip(u_host.split('.'))
            .all(|(s, u)| s == "*" || s == u);
    let user_ok = s_user.is_none() || s_user == u_user;
    let path_ok = s_path.is_empty()
        || u_path == s_path
        || u_path
            .strip_prefix(s_path)
            .is_some_and(|r| r.starts_with('/'));
    host_ok && user_ok && path_ok
}

/// What the sandboxed child will have that decides whether a credential helper
/// can answer: the launch's effective env and paths, never the parent's.
#[derive(Debug, Clone)]
pub struct HelperEnv {
    /// This session keeps the Keychain grant.
    pub keychain: bool,
    /// `GH_TOKEN` or `GITHUB_TOKEN` reaches the child (--pass-env, --inherit-env).
    pub gh_token: bool,
    /// `GIT_ASKPASS` or `SSH_ASKPASS` reaches the child.
    pub askpass: bool,
    pub linux: bool,
    pub project_dir: PathBuf,
    pub home: PathBuf,
}

impl From<bool> for HelperEnv {
    fn from(keychain: bool) -> Self {
        Self {
            keychain,
            gh_token: false,
            askpass: false,
            linux: cfg!(target_os = "linux"),
            project_dir: PathBuf::new(),
            home: PathBuf::new(),
        }
    }
}

/// Whether `store --file <path>` can read its file inside the sandbox: the
/// project is readable, `~/.git-credentials` and the rest of `$HOME` are not,
/// and a path outside both is assumed readable (never fire on a guess).
fn store_file_readable(helper: &str, env: &HelperEnv) -> bool {
    let mut it = helper.split_whitespace().skip(1);
    let mut file = None;
    while let Some(t) = it.next() {
        if t == "--file" {
            file = it.next();
        } else if let Some(f) = t.strip_prefix("--file=") {
            file = Some(f);
        }
    }
    let Some(f) = file else { return false };
    let path = match f.strip_prefix("~/") {
        Some(rest) => env.home.join(rest),
        None => env.project_dir.join(f),
    };
    if !env.project_dir.as_os_str().is_empty() && path.starts_with(&env.project_dir) {
        return true;
    }
    env.home.as_os_str().is_empty() || !path.starts_with(&env.home)
}

/// Whether a helper can answer inside the sandbox without the gh guard.
/// Measured on macOS (#1121): gh's own reaches its token store only through
/// the guard, unless a token is passed in; `store` reads `~/.git-credentials`,
/// which is hard-denied, unless `--file` names a readable path; `cache` fails
/// with "unable to connect to cache daemon: Operation not permitted" on macOS,
/// while on Linux its socket under `XDG_RUNTIME_DIR`/`~/.cache/git` may be
/// reachable, so it counts as usable there; `osxkeychain` and GCM answer only
/// when this session keeps the Keychain grant. Anything else is assumed to
/// work, so the hint never fires on a guess.
fn helper_answers_in_sandbox(helper: &str, env: &HelperEnv) -> bool {
    if helper.contains("gh auth git-credential") {
        return env.gh_token;
    }
    let name = helper.split_whitespace().next().unwrap_or_default();
    let name = name.rsplit('/').next().unwrap_or(name);
    let name = name.strip_prefix("git-credential-").unwrap_or(name);
    match name {
        "store" => store_file_readable(helper, env),
        "cache" => env.linux,
        "osxkeychain" | "manager" | "manager-core" => env.keychain,
        _ => true,
    }
}

/// The one launch line for an HTTPS GitHub push that nothing can
/// authenticate, or `None`.
#[must_use]
pub fn push_hint(push: Option<&PushRemote>, gh_guard: bool, fix: &str) -> Option<String> {
    let p = push?;
    let host = p.https_host.as_deref()?;
    (!gh_guard && p.usable_helpers.is_empty()).then(|| {
        format!(
            "git push to https://{host} will fail: no credential helper works in the \
             sandbox while the gh guard is off. Turn it on: {fix}"
        )
    })
}

/// Whether gh in the sandbox has a token: a stored login, or an exported
/// `GH_TOKEN`/`GITHUB_TOKEN` that survives the launch's env and `deny_env`.
#[must_use]
pub fn gh_token_reachable(stored_login: bool, env: &HelperEnv) -> bool {
    stored_login || env.gh_token
}

/// The note under a gh write operation the policy allows while the `push:`
/// line says no credentials reach the sandbox (#1144).
#[must_use]
pub fn no_credentials_note(label: &str) -> String {
    format!("{label:<14}allowed by policy; no GitHub credentials reachable in the sandbox")
}

/// `cplt doctor`'s `push:` line.
#[must_use]
pub fn push_line(push: Option<&PushRemote>, gh_guard: bool, gh_token: bool) -> String {
    let Some(p) = push else {
        return "no push remote".to_string();
    };
    let Some(host) = p.https_host.as_deref() else {
        // Never the URL: it can embed a token, and this output is pasted.
        return format!(
            "{}: not HTTPS to a GitHub host, the gh guard does not apply",
            p.remote
        );
    };
    let helpers = if p.usable_helpers.is_empty() {
        "no usable credential helper".to_string()
    } else {
        // A count, not the command text: a helper can carry a literal secret.
        format!("{} usable credential helper(s)", p.usable_helpers.len())
    };
    let guard = if gh_guard {
        "gh guard on"
    } else {
        "gh guard off"
    };
    let token = if gh_token {
        "gh token for github.com found"
    } else {
        "no gh token"
    };
    format!("{} (https://{host}): {helpers}, {guard}, {token}", p.remote)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exported_token_counts_as_gh_token() {
        let mut env = HelperEnv::from(false);
        assert!(!gh_token_reachable(false, &env));
        assert!(gh_token_reachable(true, &env));
        env.gh_token = true;
        assert!(gh_token_reachable(false, &env));
        let p = PushRemote {
            remote: "origin".into(),
            url: "https://github.com/o/r.git".into(),
            https_host: Some("github.com".into()),
            usable_helpers: vec![],
        };
        assert!(
            push_line(Some(&p), true, gh_token_reachable(false, &env))
                .contains("gh token for github.com found")
        );
    }

    #[test]
    fn write_op_note_says_policy_allows_but_no_credentials() {
        assert_eq!(
            no_credentials_note("pr merge"),
            "pr merge      allowed by policy; no GitHub credentials reachable in the sandbox"
        );
    }
    use crate::sandbox::{FsAccess, FsRule};

    #[test]
    fn refuse_unenforced_nudge_only_when_unset() {
        let r = |toml: &str| {
            toml::from_str::<crate::config::Config>(toml)
                .unwrap()
                .merge(crate::config::CliFlags::default())
                .unwrap()
        };
        let usable = Bubblewrap::Usable(PathBuf::from("/usr/bin/bwrap"));
        let deny = "[deny]\npaths = [\"/dev\"]\n";
        let old = r(deny);
        assert!(!old.refuse_unenforced);
        assert!(refuse_unenforced_nudge(&old, &Bubblewrap::NotInstalled, &[]).is_some());
        let dev = [PathBuf::from("/dev")];
        assert!(
            refuse_unenforced_nudge(&old, &usable, &dev).is_some(),
            "the probe left /dev unmasked"
        );
        assert!(refuse_unenforced_nudge(&old, &Bubblewrap::NotApplicable, &[]).is_none());
        let maskable = r(concat!(
            "[deny]\npaths = [\"",
            env!("CARGO_MANIFEST_DIR"),
            "\"]\n"
        ));
        assert!(refuse_unenforced_nudge(&maskable, &usable, &[]).is_none());
        assert!(refuse_unenforced_nudge(&r(""), &Bubblewrap::NotInstalled, &[]).is_none());
        let set = |v: bool| r(&format!("[sandbox]\nrefuse_unenforced = {v}\n{deny}"));
        assert!(set(true).refuse_unenforced);
        assert!(refuse_unenforced_nudge(&set(true), &Bubblewrap::Disabled, &[]).is_none());
        assert!(refuse_unenforced_nudge(&set(false), &Bubblewrap::Disabled, &[]).is_none());
    }

    #[test]
    fn copilot_persistence_nudge_only_when_unset() {
        use crate::agent::Agent;
        let r = |toml: &str| {
            toml::from_str::<crate::config::Config>(toml)
                .unwrap()
                .merge(crate::config::CliFlags::default())
                .unwrap()
        };
        let old = r("");
        assert!(
            old.allow_copilot_host_persistence,
            "unset keeps today's behaviour"
        );
        assert!(copilot_persistence_nudge(&old, Agent::Copilot).is_some());
        assert!(copilot_persistence_nudge(&old, Agent::Claude).is_none());
        let new = r(&crate::config::default_config_contents());
        assert!(!new.allow_copilot_host_persistence);
        assert!(copilot_persistence_nudge(&new, Agent::Copilot).is_none());
        let kept = r("[sandbox]\nallow_copilot_host_persistence = true\n");
        assert!(copilot_persistence_nudge(&kept, Agent::Copilot).is_none());
    }

    #[test]
    fn brief_on_for_new_configs_and_nudged_only_when_unset() {
        let r = |toml: &str| {
            toml::from_str::<crate::config::Config>(toml)
                .unwrap()
                .merge(crate::config::CliFlags::default())
                .unwrap()
        };
        let old = r("");
        assert!(
            !old.brief,
            "an existing config without the key keeps the brief off"
        );
        let nudge = brief_nudge(&old).expect("unset key is nudged");
        assert_eq!(nudge.level, Level::Info);
        let out = render(&[nudge], &[], false, Path::new("/h"));
        assert!(
            out.contains("No problems found"),
            "info is not a warning: {out}"
        );
        let new = r(&crate::config::default_config_contents());
        assert!(new.brief, "cplt config init turns the brief on");
        assert!(brief_nudge(&new).is_none());
        assert!(brief_nudge(&r("[sandbox]\nbrief = false\n")).is_none());
    }

    #[test]
    fn mask_missing_deny_paths_nudge_only_when_unset() {
        let r = |toml: &str| {
            toml::from_str::<crate::config::Config>(toml)
                .unwrap()
                .merge(crate::config::CliFlags::default())
                .unwrap()
        };
        let old = r("");
        assert!(
            !old.mask_missing_deny_paths,
            "unset keeps today's behaviour"
        );
        assert!(mask_missing_deny_paths_nudge(&old, true).is_some());
        assert!(mask_missing_deny_paths_nudge(&old, false).is_none());
        let new = r(&crate::config::default_config_contents());
        assert!(new.mask_missing_deny_paths);
        assert!(mask_missing_deny_paths_nudge(&new, true).is_none());
        let off = r("[sandbox]\nmask_missing_deny_paths = false\n");
        assert!(mask_missing_deny_paths_nudge(&off, true).is_none());
    }

    #[test]
    fn git_config_write_nudge_only_when_unset() {
        let r = |toml: &str| {
            toml::from_str::<crate::config::Config>(toml)
                .unwrap()
                .merge(crate::config::CliFlags::default())
                .unwrap()
        };
        let old = r("");
        assert!(
            old.allow_git_config_write,
            "an existing config keeps today's behaviour"
        );
        assert!(git_config_write_nudge(&old, true).is_some());
        assert!(git_config_write_nudge(&old, false).is_none());
        let new = r(&crate::config::default_config_contents());
        assert!(!new.allow_git_config_write, "new configs deny the write");
        assert!(git_config_write_nudge(&new, true).is_none());
        assert!(
            git_config_write_nudge(&r("[sandbox]\nallow_git_config_write = true\n"), true)
                .is_none()
        );
    }

    #[test]
    fn proxy_forced_nudge_only_when_unset() {
        let r = |toml: &str| {
            toml::from_str::<crate::config::Config>(toml)
                .unwrap()
                .merge(crate::config::CliFlags::default())
                .unwrap()
        };
        // Existing install, no key: nudged, and the value is still off.
        let old = r("");
        assert!(!old.proxy_forced);
        assert!(proxy_forced_nudge(&old, true).is_some());
        // Never suggest what would refuse every launch.
        assert!(proxy_forced_nudge(&old, false).is_none());
        assert!(proxy_forced_nudge(&r("[proxy]\nenabled = false\n"), true).is_none());
        // New install (seeded template), explicit off, or a preset: silent.
        let new = r(&crate::config::default_config_contents());
        assert!(new.proxy_forced);
        assert!(proxy_forced_nudge(&new, true).is_none());
        assert!(proxy_forced_nudge(&r("[proxy]\nforced = false\n"), true).is_none());
        assert!(proxy_forced_nudge(&r("[sandbox]\npreset = \"permissive\"\n"), true).is_none());
    }

    fn policy(rules: Vec<(&str, bool, bool)>) -> LandlockPolicy {
        LandlockPolicy {
            fs_rules: rules
                .into_iter()
                .map(|(p, write, execute)| FsRule {
                    nofollow: false,
                    path: PathBuf::from(p),
                    access: FsAccess {
                        read: true,
                        write,
                        execute,
                        ioctl: false,
                        create_dirs: false,
                    },
                })
                .collect(),
            net_rules: vec![],
            bind_rules: vec![],
            restrict_net_connect: false,
            restrict_net_bind: false,
            proxy_forced: false,
            home_dir: PathBuf::from("/home/u"),
            precreate_dirs: vec![],
            plain_file: None,
        }
    }

    #[test]
    fn tilde_hides_the_username() {
        let home = Path::new("/Users/hans");
        assert_eq!(
            tilde(Path::new("/Users/hans/.pi/agent"), home),
            "~/.pi/agent"
        );
        assert_eq!(tilde(home, home), "~");
        assert_eq!(tilde(Path::new("/usr/bin/git"), home), "/usr/bin/git");
    }

    /// Under WSL a Windows-side tool carries the Windows username.
    #[test]
    fn tilde_hides_the_windows_username() {
        let home = Path::new("/home/u");
        assert_eq!(
            tilde(
                Path::new("/mnt/c/Users/Kari Nordmann/AppData/Roaming/npm/npm"),
                home
            ),
            "/mnt/c/Users/~/AppData/Roaming/npm/npm"
        );
        assert_eq!(
            tilde(Path::new("/mnt/d/users/kari"), home),
            "/mnt/d/users/~"
        );
        // Nothing to hide, or not a drive.
        assert_eq!(tilde(Path::new("/mnt/c/Users"), home), "/mnt/c/Users");
        assert_eq!(tilde(Path::new("/mnt/c/apps/x"), home), "/mnt/c/apps/x");
        assert_eq!(
            tilde(Path::new("/mnt/data/Users/kari"), home),
            "/mnt/data/Users/kari"
        );
    }

    /// Error text from elsewhere quotes paths mid-sentence.
    #[test]
    fn tilde_in_text_hides_both_usernames() {
        let home = Path::new("/home/u");
        assert_eq!(
            tilde_in_text(
                "copilot resolves to a Windows install:\n  /mnt/c/Users/Kari Nordmann/AppData/npm/copilot\n",
                home
            ),
            "copilot resolves to a Windows install:\n  /mnt/c/Users/~/AppData/npm/copilot\n"
        );
        assert_eq!(
            tilde_in_text("can't bind '/mnt/d/users/kari' and /home/u/x", home),
            "can't bind '/mnt/d/users/~' and ~/x"
        );
        for same in [
            "/mnt/c/Users/",
            "/mnt/data/Users/kari",
            "/mnt/c/apps/x",
            "/mnt/",
        ] {
            assert_eq!(tilde_in_text(same, home), same);
        }
    }

    /// The profile name ends where prose ends a path.
    #[test]
    fn tilde_in_text_keeps_the_sentence_after_a_windows_name() {
        let home = Path::new("/home/u");
        for (text, want) in [
            (
                "/mnt/c/Users/kari: permission denied (os error 13)",
                "/mnt/c/Users/~: permission denied (os error 13)",
            ),
            (
                "/mnt/c/Users/kari and /mnt/c/Users/ola ok",
                "/mnt/c/Users/~ and /mnt/c/Users/~ ok",
            ),
            (
                "in /mnt/c/Users/kari, then more",
                "in /mnt/c/Users/~, then more",
            ),
            ("(/mnt/c/Users/kari)", "(/mnt/c/Users/~)"),
            ("[/mnt/c/Users/kari]", "[/mnt/c/Users/~]"),
            ("/mnt/c/Users/kari; x", "/mnt/c/Users/~; x"),
            (
                "\x1b[1m/mnt/c/Users/kari\x1b[0m",
                "\x1b[1m/mnt/c/Users/~\x1b[0m",
            ),
            ("'/mnt/c/Users/Kari Nordmann' x", "'/mnt/c/Users/~' x"),
        ] {
            assert_eq!(tilde_in_text(text, home), want, "{text:?}");
        }
    }

    /// `$HOME` is replaced only as a whole path.
    #[test]
    fn tilde_in_text_matches_home_at_a_boundary() {
        let slash = Path::new("/home/ann/");
        assert_eq!(
            tilde_in_text("refuses to sandbox '/home/ann'", slash),
            "refuses to sandbox '~'"
        );
        assert_eq!(
            tilde_in_text("HOME=/home/ann is /home/ann.", slash),
            "HOME=~ is ~."
        );
        let home = Path::new("/home/ann");
        assert_eq!(tilde_in_text("/home/anna/x", home), "/home/anna/x");
        assert_eq!(tilde_in_text("/home/ann.bak/x", home), "/home/ann.bak/x");
        assert_eq!(
            tilde_in_text("/newroot/home/ann/.cache", home),
            "/newroot/home/ann/.cache"
        );
        assert_eq!(tilde_in_text("'/home/ann/x'", home), "'~/x'");
        assert_eq!(tilde_in_text("/home/ann", Path::new("/")), "/home/ann");
    }

    #[test]
    fn probe_reason_drops_the_wrapper_prefix() {
        let home = Path::new("/home/u");
        assert_eq!(
            probe_reason("bwrap test failed: bwrap: Can't mount proc\nmore", home),
            "bwrap: Can't mount proc"
        );
        assert_eq!(probe_reason("\n  other  \n", home), "other");
        assert_eq!(probe_reason("", home), "probe failed");
        // bwrap names the mount it failed on; the reason is printed as is.
        assert_eq!(
            probe_reason(
                "bwrap test failed: bwrap: Can't bind mount /home/u/.cache on /newroot/home/u/.cache",
                home
            ),
            "bwrap: Can't bind mount ~/.cache on /newroot/home/u/.cache"
        );
        assert_eq!(
            probe_reason("bwrap: Can't find source path /mnt/c/Users/kari/x", home),
            "bwrap: Can't find source path /mnt/c/Users/~/x"
        );
    }

    #[test]
    fn tracked_env_finding_needs_a_tracked_file_and_the_deny() {
        let files = vec!["config/.env.local".to_string()];
        assert!(
            tracked_env_finding(&files, true, false).is_none(),
            "deny off: nothing to say"
        );
        assert!(
            tracked_env_finding(&[], false, false).is_none(),
            "nothing tracked: nothing to say"
        );
        let f = tracked_env_finding(&files, false, false).expect("finding");
        assert_eq!(f.level, Level::Warning);
        assert!(f.message.contains("cannot hash"));
        let fix = f.fix.as_deref().unwrap();
        assert!(fix.contains("git rm --cached -- 'config/.env.local'"));
        assert!(
            !fix.contains("deny_key_files_by_extension"),
            "an exact-name match has nothing to do with the extension key: {fix}"
        );
        let f = tracked_env_finding(&["certs/server.pem".to_string()], false, true).unwrap();
        let fix = f.fix.as_deref().unwrap();
        assert!(
            fix.contains("sandbox.allow_env_files = true")
                && fix.contains("sandbox.deny_key_files_by_extension = false"),
            "an extension-only match names the narrower key too: {fix}"
        );
    }

    #[test]
    fn pi_lock_rule_fires_for_any_pi_on_a_read_only_root() {
        let home = Path::new("/home/u");
        let ro_root = policy(vec![("/home/u/.pi/agent", false, false)]);
        assert!(pi_lock_finding(Agent::Copilot, &ro_root, home).is_none());
        let blocking = pi_lock_finding(Agent::Pi, &ro_root, home).unwrap();
        assert_eq!(blocking.level, Level::Blocking);
        assert!(blocking.message.contains("trust.json.lock"));
        assert!(!blocking.fix.as_deref().unwrap().contains("0.85.1"));
        // A policy that grants the root writable has nothing to warn about.
        let rw_root = policy(vec![("/home/u/.pi/agent", true, false)]);
        assert!(pi_lock_finding(Agent::Pi, &rw_root, home).is_none());
    }

    #[test]
    fn shim_findings_use_the_launch_predicate() {
        // A real symlink whose target is outside every exec grant.
        let tmp =
            tempfile::env::temp_dir().join(format!("cplt-doctor-shim-{}", std::process::id()));
        let granted = tmp.join("granted");
        let outside = tmp.join("outside");
        std::fs::create_dir_all(&granted).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let target = outside.join("real");
        std::fs::write(&target, "").unwrap();
        // The shim is named by its canonical directory, as a PATH entry the
        // launch canonicalized would be; the predicate compares paths textually.
        let granted_c = std::fs::canonicalize(&granted).unwrap();
        let shim = granted_c.join("node");
        std::os::unix::fs::symlink(&target, &shim).unwrap();
        let p = policy(vec![(granted_c.to_str().unwrap(), false, true)]);

        let found = shim_findings(&p, &[("node", shim.as_path())], &tmp);
        assert_eq!(found.len(), 1);
        assert!(found[0].message.starts_with("node is a shim"));
        assert!(found[0].fix.as_deref().unwrap().contains("--allow-exec"));

        // The target granted too: not a shim problem.
        let outside_c = std::fs::canonicalize(&outside).unwrap();
        let p2 = policy(vec![
            (granted_c.to_str().unwrap(), false, true),
            (outside_c.to_str().unwrap(), false, true),
        ]);
        assert!(shim_findings(&p2, &[("node", shim.as_path())], &tmp).is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn needed_bubblewrap_fix_talks_about_the_install_only_when_bwrap_fails() {
        let unusable = |reason: &str| Bubblewrap::Unusable {
            path: "/usr/bin/bwrap".into(),
            reason: reason.into(),
        };
        for state in [
            Bubblewrap::NotInstalled,
            unusable("bwrap: setting up uid map: Permission denied"),
            unusable("bwrap test failed:"),
            unusable("Failed to spawn bwrap test: Permission denied"),
        ] {
            let fix = needed_bubblewrap_fix(&state);
            assert!(fix.contains("install bubblewrap"), "{state:?}: {fix}");
        }
        let fix = needed_bubblewrap_fix(&unusable("could not list ~/namespace/.git/worktrees"));
        assert!(!fix.contains("bubblewrap"), "{fix}");
        let fix = needed_bubblewrap_fix(&Bubblewrap::Disabled);
        assert!(
            fix.contains("sandbox.use_bubblewrap true") && !fix.contains("install"),
            "{fix}"
        );
    }

    #[test]
    fn bubblewrap_finding_only_on_auto_detect_without_a_usable_bwrap() {
        assert!(disable_userns_finding(&["nais".into()], Some(true)).is_none());
        assert!(disable_userns_finding(&["nais".into()], None).is_none());
        assert!(disable_userns_finding(&[], Some(false)).is_none());
        assert!(disable_userns_finding(&["nais".into()], Some(false)).is_some());
        assert!(dbus_proxy_finding(&[], false).is_none());
        assert!(dbus_proxy_finding(&["nais".into()], true).is_none());
        let f = dbus_proxy_finding(&["nais".into()], false).expect("missing proxy warns");
        assert!(f.message.contains("nais"), "{}", f.message);
        let missing = Bubblewrap::NotInstalled;
        let f = bubblewrap_finding(&missing, None, None).expect("not installed warns");
        assert_eq!(f.level, Level::Warning);
        let fix = f.fix.unwrap();
        assert!(fix.contains("apt install bubblewrap"));
        assert!(fix.contains("/usr/local/bin"), "not only /usr/bin: {fix}");
        // `true` has its own blocking finding; `false` was a choice.
        assert!(bubblewrap_finding(&missing, Some(true), None).is_none());
        assert!(bubblewrap_finding(&missing, Some(false), None).is_none());
        assert!(
            bubblewrap_finding(&Bubblewrap::Usable("/usr/bin/bwrap".into()), None, None).is_none()
        );
        assert!(bubblewrap_finding(&Bubblewrap::NotApplicable, None, None).is_none());

        let userns = Bubblewrap::Unusable {
            path: "/usr/bin/bwrap".into(),
            reason: "bwrap: setting up uid map: Permission denied".into(),
        };
        let f = bubblewrap_finding(&userns, None, None).expect("unusable warns");
        assert!(f.message.contains("uid map"));
        assert!(f.fix.unwrap().contains("unprivileged_userns_clone"));
        let other = Bubblewrap::Unusable {
            path: "/usr/bin/bwrap".into(),
            reason: "bwrap: Can't mount proc".into(),
        };
        assert!(
            bubblewrap_finding(&other, None, None)
                .unwrap()
                .fix
                .is_none()
        );
        // The sysctl, not the error text, picks the AppArmor fix (#834).
        let fix = bubblewrap_finding(&other, None, Some(apparmor_fix_text(false)))
            .unwrap()
            .fix
            .unwrap();
        assert!(fix.contains("profile bwrap /usr/bin/bwrap"), "{fix}");
        assert!(fix.contains("userns,"), "{fix}");
        assert!(
            fix.contains("apparmor_parser -r /etc/apparmor.d/bwrap"),
            "{fix}"
        );
    }

    #[test]
    fn wsl_drive_project_names_the_drive_but_not_the_user() {
        let p = Path::new("/mnt/c/Users/hans/src/app");
        let f = wsl_drive_project_finding(p, true).expect("finding");
        assert!(f.message.contains("/mnt/c:"));
        assert!(f.message.contains("9p or virtiofs"), "{}", f.message);
        assert!(!f.message.contains("hans"));
        assert!(f.fix.unwrap().contains("~/src"));
        // Not WSL: /mnt/c is an ordinary mount.
        assert!(wsl_drive_project_finding(p, false).is_none());
        // WSL's own mounts and the Linux filesystem are fine.
        assert!(wsl_drive_project_finding(Path::new("/mnt/wsl/x"), true).is_none());
        assert!(wsl_drive_project_finding(Path::new("/home/u/src/app"), true).is_none());
        // The bare drive root is on the drive too.
        for root in ["/mnt/c", "/mnt/c/"] {
            let f = wsl_drive_project_finding(Path::new(root), true).expect(root);
            assert!(f.message.contains("/mnt/c:"), "{root}: {}", f.message);
        }
        assert!(wsl_drive_project_finding(Path::new("/mnt"), true).is_none());
    }

    /// `--allow-read / --allow-write /dev`: the read rule comes first, the
    /// write is what reaches the terminals.
    #[test]
    fn pts_grant_finding_reports_the_widest_covering_grant() {
        let both = policy(vec![("/", false, false), ("/dev", true, false)]);
        let f = pts_grant_finding(&both, false, true).expect("finding");
        assert!(f.message.starts_with("allow.write /dev "), "{}", f.message);
        let exec = policy(vec![("/", false, false), ("/dev", false, true)]);
        let f = pts_grant_finding(&exec, false, true).expect("finding");
        assert!(f.message.starts_with("allow.exec /dev "), "{}", f.message);
    }

    #[test]
    fn pts_grant_finding_fires_on_a_covering_grant_without_bubblewrap() {
        let dev_rw = policy(vec![("/dev/null", true, false), ("/dev", true, false)]);
        let f = pts_grant_finding(&dev_rw, false, true).expect("finding");
        assert!(
            f.message
                .starts_with("allow.write /dev reaches every /dev/pts/N")
        );
        assert!(f.message.contains("TIOCSTI"), "honest about seccomp");
        assert!(f.fix.unwrap().contains("bubblewrap"));
        // bubblewrap gives the session its own devpts.
        assert!(pts_grant_finding(&dev_rw, true, true).is_none());
        // macOS: no seccomp claim, no bubblewrap fix.
        let mac = pts_grant_finding(&dev_rw, false, false).unwrap();
        assert!(mac.message.contains("/dev/ttysNNN"));
        assert!(!mac.message.contains("TIOCSTI"));
        assert!(!mac.fix.unwrap().contains("bubblewrap"));
        // Read-only covering grant still leaks input, but not output.
        let pts_ro = policy(vec![("/dev/pts", false, false)]);
        let f = pts_grant_finding(&pts_ro, false, true).unwrap();
        assert!(f.message.starts_with("allow.read /dev/pts reaches every"));
        assert!(!f.message.contains("write into"));
        // One terminal below it reaches that terminal, not every one; a
        // covering grant elsewhere in the policy still wins.
        let one = policy(vec![("/dev/pts/3", true, false)]);
        let f = pts_grant_finding(&one, false, true).unwrap();
        assert!(
            f.message
                .starts_with("allow.write /dev/pts/3 reaches a terminal that"),
            "{}",
            f.message
        );
        assert!(f.message.contains("write into it."), "{}", f.message);
        let both = policy(vec![("/dev/pts/3", true, false), ("/dev", false, false)]);
        let f = pts_grant_finding(&both, false, true).unwrap();
        assert!(
            f.message.starts_with("allow.read /dev reaches every"),
            "{}",
            f.message
        );
        // ... but the write on the one terminal is still reported.
        assert!(
            f.message
                .contains(", and write into /dev/pts/3 (allow.write)."),
            "{}",
            f.message
        );
        // The default device grants do not cover /dev/pts.
        let defaults = policy(vec![
            ("/dev/null", true, false),
            ("/dev/tty", true, false),
            ("/dev/ptmx", true, false),
            ("/dev/shm", true, false),
        ]);
        assert!(pts_grant_finding(&defaults, false, true).is_none());
    }

    #[test]
    fn render_puts_the_verdict_last_and_counts_levels() {
        let findings = vec![
            Finding::blocking("Pi will not start", "run outside"),
            Finding::warning("x is tracked", None),
        ];
        let out = render(
            &findings,
            &["auth: gh CLI".to_string()],
            true,
            Path::new("/home/u"),
        );
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].contains("Pi will not start"));
        assert_eq!(lines[1].trim(), "fix: run outside");
        assert!(lines[2].contains("x is tracked"));
        assert!(lines[3].contains("auth: gh CLI"));
        assert!(lines.last().unwrap().starts_with("1 blocking, 1 warning."));
        assert!(lines.last().unwrap().contains("--verbose"));
        assert!(exit_nonzero(&findings));
        assert!(!exit_nonzero(&findings[1..]));
        assert!(render(&[], &[], false, Path::new("/home/u")).contains("No problems found."));
    }

    /// A finding built from an error elsewhere — `resolve_binary` naming a
    /// Windows-side agent under WSL — is hidden on the way out, whatever rule
    /// produced it.
    #[test]
    fn render_hides_usernames_in_every_finding() {
        let findings = vec![Finding::blocking(
            "copilot resolves to a Windows install reached through WSL interop:\n  \
             /mnt/c/Users/kari/AppData/Roaming/npm/copilot",
            "--allow-exec /home/u/bin",
        )];
        let out = render(
            &findings,
            &["x /home/u/y".to_string()],
            false,
            Path::new("/home/u"),
        );
        assert!(!out.contains("kari"), "{out}");
        assert!(!out.contains("/home/u"), "{out}");
        assert!(out.contains("/mnt/c/Users/~/AppData"), "{out}");
        assert!(out.contains("fix: --allow-exec ~/bin"), "{out}");
    }

    fn net(allowed: &[&str], active: bool, blocked: &[&str]) -> NetPolicy {
        NetPolicy {
            allowed_ports: vec![443],
            allowed_domains: allowed.iter().map(|s| (*s).to_string()).collect(),
            allowlist_active: active,
            blocked_domains: blocked.iter().map(|s| (*s).to_string()).collect(),
            ..NetPolicy::default()
        }
    }

    #[test]
    fn agent_hosts_pass_without_an_allowlist_or_under_the_agent_defaults() {
        for agent in Agent::ALL {
            assert_eq!(
                agent_hosts_finding(*agent, &net(&[], false, &[])),
                None,
                "{agent:?}"
            );
            let defaults = agent.default_allowed_domains();
            assert_eq!(
                agent_hosts_finding(*agent, &net(&defaults, true, &[])),
                None,
                "{agent:?}"
            );
        }
    }

    /// The #604 setup after #605: a user allowlist gets the agent's own hosts
    /// but not the registries, and the fix is the key that merges them.
    #[test]
    fn an_allowlist_without_the_registries_warns() {
        let mut allowed = Agent::Copilot.infra_domains();
        allowed.push("example.com");
        let f = agent_hosts_finding(Agent::Copilot, &net(&allowed, true, &[]))
            .expect("registries are blocked");
        assert_eq!(f.level, Level::Warning);
        assert!(f.message.contains("(BLOCKED-ALLOWLIST)"), "{}", f.message);
        assert!(f.message.contains(" more."), "{}", f.message);
        let fix = f.fix.unwrap();
        assert!(fix.contains("default_allowlist = true"), "{fix}");
        assert!(fix.contains("package registries"), "{fix}");
    }

    /// Only a blocklist can block an agent host now, so that is where the fix
    /// points, not at an allowlist key.
    #[test]
    fn a_blocklisted_agent_host_points_at_the_blocklist() {
        let defaults = Agent::Copilot.default_allowed_domains();
        let f = agent_hosts_finding(
            Agent::Copilot,
            &net(&defaults, true, &["githubcopilot.com"]),
        )
        .expect("blocked agent host");
        assert!(
            f.message.contains("githubcopilot.com (BLOCKED)"),
            "{}",
            f.message
        );
        assert!(f.fix.unwrap().contains("remove it from that file"));

        // Mixed causes name both remedies.
        let mut allowed = Agent::Copilot.infra_domains();
        allowed.push("example.com");
        let f = agent_hosts_finding(Agent::Copilot, &net(&allowed, true, &["githubcopilot.com"]))
            .expect("mixed");
        let fix = f.fix.unwrap();
        assert!(fix.contains("remove it from that file"), "{fix}");
        assert!(fix.contains("default_allowlist = true"), "{fix}");
    }

    #[test]
    fn a_blocklisted_registry_counts_only_under_an_allowlist() {
        let blocked = ["pypi.org"];
        assert_eq!(
            agent_hosts_finding(Agent::Shell, &net(&[], false, &blocked)),
            None
        );
        let defaults = Agent::Shell.default_allowed_domains();
        let f = agent_hosts_finding(Agent::Shell, &net(&defaults, true, &blocked))
            .expect("blocked registry under an allowlist");
        assert!(f.message.contains("pypi.org (BLOCKED)"), "{}", f.message);
    }

    fn decision(agent: Agent, macos: bool) -> AuthDecision<'static> {
        AuthDecision {
            agent,
            substitute: None,
            setting: None,
            kept_reason: None,
            macos,
            env_token: None,
            gh_login: false,
            other_login: false,
            gh_handover: None,
            opencode_handover: false,
        }
    }

    #[test]
    fn auth_exported_copilot_token_warns_and_names_only() {
        let sub = KeychainSubstitute::EnvVar("GH_TOKEN");
        let d = AuthDecision {
            substitute: Some(&sub),
            env_token: Some("GH_TOKEN"),
            ..decision(Agent::Copilot, true)
        };
        let (kc, auth, f) = auth_report(&d, Path::new("/Users/u"));
        assert_eq!(kc.as_deref(), Some("denied"));
        assert_eq!(auth, "GH_TOKEN (exported, used as-is)");
        let f = f.expect("an exported token used as-is is a warning");
        assert_eq!(f.level, Level::Warning);
        assert!(
            f.fix
                .unwrap()
                .contains("gh auth login --hostname github.com --web")
        );
    }

    #[test]
    fn auth_gh_token_never_prints_the_value() {
        let sub = KeychainSubstitute::GhToken {
            var: "GH_TOKEN",
            token: crate::agent::SecretToken::new("gho_secret".into()),
        };
        let d = AuthDecision {
            substitute: Some(&sub),
            ..decision(Agent::Copilot, true)
        };
        let (kc, auth, f) = auth_report(&d, Path::new("/Users/u"));
        assert_eq!(kc.as_deref(), Some("denied"));
        assert_eq!(auth, "`gh auth token` (passed as GH_TOKEN)");
        assert!(!auth.contains("gho_secret"));
        assert!(f.is_none());
    }

    #[test]
    fn auth_mismatch_reason_shows_on_the_grant() {
        let d = AuthDecision {
            kept_reason: Some("gh is a, Copilot is b: kept to avoid switching account"),
            ..decision(Agent::Copilot, true)
        };
        let (kc, _, f) = auth_report(&d, Path::new("/Users/u"));
        assert_eq!(
            kc.as_deref(),
            Some("granted (gh is a, Copilot is b: kept to avoid switching account)")
        );
        assert!(f.is_none());
    }

    /// #1358: the launch notice gives doctor's reason and fix, under the same
    /// condition.
    #[test]
    fn multiple_keychain_accounts_notice_matches_doctor() {
        let reason = "the Keychain holds 2 Copilot accounts and cplt cannot tell which one Copilot uses: kept to avoid switching account";
        let d = AuthDecision {
            kept_reason: Some(reason),
            ..decision(Agent::Copilot, true)
        };
        let f = auth_report(&d, Path::new("/Users/u")).2.expect("finding");
        let (short, full) = multiple_copilot_accounts_notice();
        let fix = f.fix.expect("fix");
        assert!(short.contains(&fix) && full.contains(&fix));
        assert!(full.starts_with(&f.message));
        assert!(short.contains("kept the Keychain grant"));

        let show = multiple_copilot_accounts;
        assert!(show(Agent::Copilot, true, false, Some(reason)));
        assert!(!show(Agent::Copilot, true, true, Some(reason)), "token");
        assert!(!show(Agent::Copilot, false, false, Some(reason)), "Linux");
        assert!(!show(Agent::Claude, true, false, Some(reason)), "agent");
        assert!(!show(Agent::Copilot, true, false, Some("no token: x")));
        assert!(!show(Agent::Copilot, true, false, None));
    }

    #[test]
    fn auth_multiple_keychain_accounts_warns_with_fix() {
        let reason = "the Keychain holds 2 Copilot accounts and cplt cannot tell which one Copilot uses: kept to avoid switching account";
        let d = AuthDecision {
            kept_reason: Some(reason),
            ..decision(Agent::Copilot, true)
        };
        let (_, _, f) = auth_report(&d, Path::new("/Users/u"));
        let f = f.expect("multiple Copilot accounts should emit a warning");
        assert_eq!(f.level, Level::Warning);
        assert!(f.message.contains("copilot-cli"));
        assert!(
            f.fix
                .as_deref()
                .is_some_and(|fix| fix.contains("Keychain Access") && fix.contains("copilot-cli"))
        );

        // Negative cases: non-macOS, exported env token, non-Copilot agent, and
        // a single-account mismatch whose account text happens to mention "Copilot accounts".
        let cases = [
            AuthDecision {
                kept_reason: Some(reason),
                gh_login: true,
                ..decision(Agent::Copilot, false)
            },
            AuthDecision {
                kept_reason: Some(reason),
                env_token: Some("GH_TOKEN"),
                ..decision(Agent::Copilot, true)
            },
            AuthDecision {
                kept_reason: Some(reason),
                ..decision(Agent::Claude, true)
            },
            AuthDecision {
                kept_reason: Some(
                    "gh is a, Copilot is Copilot accounts: kept to avoid switching account",
                ),
                ..decision(Agent::Copilot, true)
            },
        ];
        for (i, case) in cases.into_iter().enumerate() {
            let (_, _, f) = auth_report(&case, Path::new("/Users/u"));
            assert!(f.is_none(), "unexpected finding for case {i}: {f:?}");
        }
    }

    #[test]
    fn auth_claude_never_says_gh() {
        for macos in [true, false] {
            let d = AuthDecision {
                gh_login: true,
                ..decision(Agent::Claude, macos)
            };
            let (kc, auth, f) = auth_report(&d, Path::new("/Users/u"));
            assert!(!auth.contains("gh"), "{auth}");
            assert_eq!(kc.is_some(), macos);
            assert!(f.is_none());
        }
        let sub = KeychainSubstitute::EnvVar("CLAUDE_CODE_OAUTH_TOKEN");
        let d = AuthDecision {
            substitute: Some(&sub),
            ..decision(Agent::Claude, true)
        };
        let (kc, auth, f) = auth_report(&d, Path::new("/Users/u"));
        assert_eq!(kc.as_deref(), Some("denied"));
        assert_eq!(auth, "CLAUDE_CODE_OAUTH_TOKEN (exported, used as-is)");
        assert!(f.is_none(), "the gh advice is Copilot's");
    }

    #[test]
    fn keychain_grant_does_not_claim_a_stored_login() {
        for agent in [Agent::Copilot, Agent::Claude] {
            let (kc, auth, finding) = auth_report(&decision(agent, true), Path::new("/fixture"));
            assert_eq!(kc.as_deref(), Some("granted"));
            assert!(auth.contains("stored login not checked"), "{auth}");
            assert!(finding.is_none());
        }
    }

    #[test]
    fn auth_copilot_on_linux_without_login_blocks() {
        let (kc, auth, f) = auth_report(&decision(Agent::Copilot, false), Path::new("/home/u"));
        assert!(kc.is_none());
        assert_eq!(auth, "none");
        let finding = f.unwrap();
        assert_eq!(finding.level, Level::Blocking);
        let fix = finding.fix.unwrap();
        assert!(fix.contains("gh auth login --hostname github.com --web"));
        assert!(fix.contains("COPILOT_GITHUB_TOKEN, GH_TOKEN and GITHUB_TOKEN"));
        let d = AuthDecision {
            gh_login: true,
            ..decision(Agent::Copilot, false)
        };
        let (_, auth, f) = auth_report(&d, Path::new("/home/u"));
        assert_eq!(
            auth,
            "stored gh token for github.com found (validity and handover not checked)"
        );
        assert!(f.is_none());
        let (_, auth, _) = auth_report(&decision(Agent::Shell, false), Path::new("/home/u"));
        assert_eq!(auth, "none (the shell needs no login)");
    }

    #[test]
    fn scratch_off_names_what_is_lost() {
        assert!(scratch_off_finding(true, true, false).is_none());
        let f = scratch_off_finding(false, true, false).unwrap();
        assert!(f.message.contains("denies exec"), "{}", f.message);
        assert!(
            f.message.contains("guards are not installed"),
            "{}",
            f.message
        );
        let f = scratch_off_finding(false, false, false).unwrap();
        assert!(!f.message.contains("guards"), "{}", f.message);
        let f = scratch_off_finding(false, true, true).unwrap();
        assert!(!f.message.contains("denies exec"), "{}", f.message);
        assert!(scratch_off_finding(false, false, true).is_none());
    }

    #[test]
    fn quiet_upstream_only_where_the_upstream_would_be_recorded() {
        assert!(quiet_upstream_finding(true, true, true, true).is_some());
        assert!(
            quiet_upstream_finding(false, true, true, true).is_none(),
            "Linux keeps -u"
        );
        assert!(quiet_upstream_finding(true, false, true, true).is_none());
        assert!(quiet_upstream_finding(true, true, false, true).is_none());
        assert!(quiet_upstream_finding(true, true, true, false).is_none());
    }

    #[test]
    fn version_compare() {
        assert!(version_at_least("1.0.83", (1, 0, 83)));
        assert!(version_at_least("1.0.94-5", (1, 0, 83)));
        assert!(version_at_least("v1.1.0", (1, 0, 83)));
        assert!(!version_at_least("1.0.82", (1, 0, 83)));
        assert!(!version_at_least("0.9.100", (1, 0, 83)));
        assert!(!version_at_least("unknown", (1, 0, 83)));
    }

    #[test]
    fn copilot_own_sandbox() {
        let new = Some("1.0.94");
        assert!(copilot_own_sandbox_finding(Agent::Copilot, new, false, false).is_none());
        assert!(copilot_own_sandbox_finding(Agent::Copilot, Some("1.0.82"), true, false).is_none());
        assert!(copilot_own_sandbox_finding(Agent::Copilot, None, true, false).is_none());
        assert!(copilot_own_sandbox_finding(Agent::Claude, new, true, false).is_none());
        let off = copilot_own_sandbox_finding(Agent::Copilot, new, true, false).unwrap();
        assert!(off.message.contains("turns it off"), "{}", off.message);
        let back = copilot_own_sandbox_finding(Agent::Copilot, new, true, true).unwrap();
        assert!(back.message.contains("passed through"), "{}", back.message);
    }

    #[test]
    fn copilot_own_sandbox_setting_is_read() {
        let home = tempfile::tempdir().unwrap();
        assert!(!copilot_own_sandbox_enabled(home.path()));
        std::fs::create_dir_all(home.path().join(".copilot")).unwrap();
        let file = home.path().join(".copilot/settings.json");
        std::fs::write(&file, r#"{"sandbox":{"enabled":true}}"#).unwrap();
        assert!(copilot_own_sandbox_enabled(home.path()));
        std::fs::write(&file, r#"{"sandbox":{"enabled":false}}"#).unwrap();
        assert!(!copilot_own_sandbox_enabled(home.path()));
    }

    #[test]
    fn linux_keyring_only_when_no_token_reaches_copilot() {
        let finding = linux_keyring_finding(Agent::Copilot, true, true, false, false, "").unwrap();
        assert_eq!(finding.level, Level::Warning);
        assert!(
            finding
                .message
                .contains("Landlock below ABI v9 does not block pathname bus connections")
        );
        assert!(
            finding
                .message
                .contains("active bubblewrap masks selected endpoints")
        );
        let fix = finding.fix.unwrap();
        assert!(fix.contains("gh_guard.inject_token = true"));
        assert!(fix.contains("Saved sign-in could not be read from credential storage"));
        assert!(!fix.contains("copilot logout"));
        assert!(linux_keyring_finding(Agent::Copilot, false, true, false, false, "").is_none());
        assert!(linux_keyring_finding(Agent::Copilot, true, false, false, false, "").is_none());
        assert!(linux_keyring_finding(Agent::Copilot, true, true, true, false, "").is_none());
        assert!(linux_keyring_finding(Agent::Copilot, true, true, false, true, "").is_none());
        assert!(linux_keyring_finding(Agent::Claude, true, true, false, false, "").is_none());
    }

    #[test]
    fn settings_line_reports_effective_values() {
        use crate::config::{CliFlags, Config};
        let mut r = Config::default().merge(CliFlags::default()).unwrap();
        let line = settings_line(&r, Agent::Copilot, false, false);
        assert!(
            line.starts_with("keychain_substitute on (default) · quiet off"),
            "{line}"
        );
        assert!(line.contains("allow_cache_exec none"), "{line}");
        r.keychain_substitute = Some(false);
        r.allow_cache_exec = vec!["ms-playwright".into()];
        r.git_guard.enabled = false;
        let line = settings_line(&r, Agent::Copilot, true, false);
        assert!(
            line.starts_with("keychain_substitute off (config) · quiet on"),
            "{line}"
        );
        assert!(line.contains("git_guard off"), "{line}");
        assert!(line.contains("allow_cache_exec ms-playwright"), "{line}");
        assert!(settings_line(&r, Agent::Pi, true, false).contains("keychain_substitute off"));
    }

    #[test]
    fn settings_line_says_substitute_is_na_on_linux_except_copilot() {
        use crate::config::{CliFlags, Config};
        let r = Config::default().merge(CliFlags::default()).unwrap();
        for agent in [Agent::Claude, Agent::OpenCode, Agent::Pi, Agent::Shell] {
            let line = settings_line(&r, agent, false, true);
            assert!(
                line.starts_with("keychain_substitute n/a on Linux ·"),
                "{line}"
            );
        }
        let line = settings_line(&r, Agent::Copilot, false, true);
        assert!(
            line.starts_with("keychain_substitute on (default)"),
            "{line}"
        );
    }

    #[test]
    fn auth_copilot_linux_blocked_handover_is_blocking() {
        let d = AuthDecision {
            gh_login: true,
            gh_handover: Some(Err(NO_TRUSTED_GH)),
            ..decision(Agent::Copilot, false)
        };
        let (_, auth, f) = auth_report(&d, Path::new("/home/u"));
        assert_eq!(auth, "gh login found, not handed over: no trusted gh found");
        let f = f.expect("a refused handover with no other source blocks");
        assert_eq!(f.level, Level::Blocking);
        assert!(f.message.contains(NO_TRUSTED_GH), "{}", f.message);
        assert!(
            f.fix.as_deref().unwrap().contains("/opt/homebrew/bin"),
            "{:?}",
            f.fix
        );
        // Reachable without gh_login: a mise-only gh fails the trusted lookup.
        let d = AuthDecision {
            gh_login: false,
            ..d
        };
        assert!(auth_report(&d, Path::new("/home/u")).2.is_some());
        // An exported token or Copilot's own login: no finding.
        for d in [
            AuthDecision {
                env_token: Some("GH_TOKEN"),
                ..d
            },
            AuthDecision {
                other_login: true,
                ..d
            },
        ] {
            assert!(auth_report(&d, Path::new("/home/u")).2.is_none());
        }
    }

    #[test]
    fn auth_copilot_gh_guard_off_is_hedged_not_blocking() {
        let d = AuthDecision {
            gh_login: true,
            gh_handover: Some(Err(GH_GUARD_OFF)),
            ..decision(Agent::Copilot, false)
        };
        let (_, auth, f) = auth_report(&d, Path::new("/home/u"));
        assert!(
            auth.contains("Copilot may still use gh's own login"),
            "{auth}"
        );
        assert!(f.is_none());
        for why in [NATIVE_LOGIN, GH_NO_LOGIN] {
            let d = AuthDecision {
                gh_handover: Some(Err(why)),
                other_login: why == NATIVE_LOGIN,
                ..d
            };
            assert!(auth_report(&d, Path::new("/home/u")).2.is_none(), "{why}");
        }
        let d = AuthDecision {
            gh_handover: Some(Ok(())),
            ..d
        };
        let (_, auth, f) = auth_report(&d, Path::new("/home/u"));
        assert_eq!(
            auth,
            "stored gh token for github.com (handed over, validity not checked)"
        );
        assert!(f.is_none());
    }

    #[test]
    fn auth_opencode_handover_is_named() {
        let d = AuthDecision {
            gh_login: true,
            opencode_handover: true,
            ..decision(Agent::OpenCode, false)
        };
        let (_, auth, f) = auth_report(&d, Path::new("/home/u"));
        assert_eq!(
            auth,
            "stored gh token for github.com (passed as OPENCODE_AUTH_CONTENT)"
        );
        assert!(f.is_none());
        let (_, auth, _) = auth_report(&decision(Agent::OpenCode, false), Path::new("/home/u"));
        assert_eq!(auth, "left to OpenCode: cplt hands over no token");
    }

    #[test]
    fn opencode_v2_auth_content_note_names_the_source() {
        let var = || vec!["OPENCODE_AUTH_CONTENT".to_string()];
        assert!(opencode_v2_auth_content_note(&["GH_TOKEN".into()], &[], false, true).is_none());
        assert!(opencode_v2_auth_content_note(&[], &[], true, false).is_none());
        let n = opencode_v2_auth_content_note(&var(), &var(), false, false).unwrap();
        assert_eq!(n.lines().count(), 3, "{n}");
        assert!(
            n.starts_with("--pass-env OPENCODE_AUTH_CONTENT has no effect"),
            "{n}"
        );
        let n = opencode_v2_auth_content_note(&[], &var(), false, false).unwrap();
        assert!(n.starts_with("sandbox.pass_env"), "{n}");
        let n = opencode_v2_auth_content_note(&[], &[], true, true).unwrap();
        assert!(
            n.starts_with("--inherit-env with OPENCODE_AUTH_CONTENT exported"),
            "{n}"
        );
    }

    #[test]
    fn global_only_repo_keys_are_named_and_proposals_are_not() {
        let parse = |t: &str| toml::from_str::<crate::repo_config::RepoConfig>(t).unwrap();
        assert!(
            global_only_repo_keys_finding(
                &parse("[propose]\nallow_docker = true\n[deny]\nenv = [\"X\"]\n"),
                ".cplt.toml"
            )
            .is_none()
        );
        let f = global_only_repo_keys_finding(
            &parse(
                "[sandbox]\nquiet = true\nallow_cache_exec = [\"x\"]\n[gh_guard]\nenabled = false\n\
             [proxy]\nport = 1\n[git_guard]\nmode = \"off\"\n[future]\nx = 1\n",
            ),
            "~/src/other/.cplt.toml",
        )
        .expect("global-only keys must be reported");
        assert_eq!(f.level, Level::Warning);
        assert!(f.fix.is_some());
        assert!(
            f.message.starts_with("~/src/other/.cplt.toml sets "),
            "{}",
            f.message
        );
        for key in [
            "sandbox.quiet",
            "sandbox.allow_cache_exec",
            "gh_guard.enabled",
            "proxy.port",
            "git_guard.mode",
        ] {
            assert!(f.message.contains(key), "{key} missing: {}", f.message);
        }
        assert!(!f.message.contains("future"), "{}", f.message);
    }

    #[test]
    fn no_user_config_finding_distinguishes_local_only_from_unconfigured() {
        let none = no_user_config_finding(false);
        assert_eq!(none.level, Level::Warning);
        assert!(none.message.contains("No cplt config yet"), "{none:?}");
        assert_eq!(none.fix.as_deref(), Some("cplt config init"));

        let local_only = no_user_config_finding(true);
        assert_eq!(local_only.level, Level::Warning);
        assert!(
            local_only
                .message
                .contains("No user config yet (only a per-repo --local config)"),
            "{local_only:?}"
        );
        assert_eq!(local_only.fix.as_deref(), Some("cplt config init"));
    }

    fn gh() -> Vec<String> {
        vec!["github.com".to_string()]
    }

    fn list(entries: &[(&str, &str, &str)]) -> String {
        entries
            .iter()
            .map(|(s, k, v)| format!("{s}\0{k}\n{v}\0"))
            .collect()
    }

    #[test]
    fn https_remote_with_guard_off_gets_the_hint_and_command() {
        let p = parse_push_remote(
            &list(&[("local", "remote.origin.url", "https://github.com/o/r.git")]),
            &gh(),
            false,
        )
        .unwrap();
        let hint = push_hint(Some(&p), false, ENABLE_GH_GUARD).expect("hint");
        assert!(
            hint.ends_with("cplt config set gh_guard.enabled true"),
            "{hint}"
        );
        assert_eq!(
            push_hint(Some(&p), true, ENABLE_GH_GUARD),
            None,
            "guard on: no hint"
        );
        assert!(
            push_line(Some(&p), false, true).contains("no usable credential helper, gh guard off")
        );
    }

    #[test]
    fn ssh_or_other_host_gets_no_hint() {
        for url in [
            "git@github.com:o/r.git",
            "https://gitlab.com/o/r.git",
            "ssh://github.com/o/r",
        ] {
            let p = parse_push_remote(&list(&[("local", "remote.origin.url", url)]), &gh(), false)
                .unwrap();
            assert_eq!(push_hint(Some(&p), false, ENABLE_GH_GUARD), None, "{url}");
            assert!(push_line(Some(&p), false, false).contains("the gh guard does not apply"));
        }
    }

    #[test]
    fn helpers_and_push_remote_resolve_like_git() {
        let p = parse_push_remote(
            &list(&[
                ("command", "credential.helper", ""),
                ("global", "credential.helper", "osxkeychain"),
                ("global", "credential.https://github.com.helper", ""),
                (
                    "global",
                    "credential.https://github.com.helper",
                    "!/opt/gh auth git-credential",
                ),
                ("global", "credential.helper", "store"),
                ("local", "remote.origin.url", "git@github.com:o/r.git"),
                ("local", "remote.fork.url", "https://x@GitHub.com/me/r.git"),
                ("local", "remote.pushDefault", "fork"),
            ]),
            &gh(),
            false,
        )
        .unwrap();
        assert_eq!(p.remote, "fork");
        assert_eq!(p.https_host.as_deref(), Some("github.com"));
        // The empty scoped value reset osxkeychain; gh and store need the guard.
        assert!(p.usable_helpers.is_empty(), "{:?}", p.usable_helpers);
        assert!(push_hint(Some(&p), false, ENABLE_GH_GUARD).is_some());
        let keychain = parse_push_remote(
            &list(&[
                ("global", "credential.helper", "osxkeychain"),
                ("local", "remote.origin.url", "https://github.com/o/r"),
            ]),
            &gh(),
            false,
        )
        .unwrap();
        assert!(
            push_hint(Some(&keychain), false, ENABLE_GH_GUARD).is_some(),
            "no Keychain grant"
        );
        let granted = parse_push_remote(
            &list(&[
                ("global", "credential.helper", "osxkeychain"),
                ("local", "remote.origin.url", "https://github.com/o/r"),
            ]),
            &gh(),
            true,
        )
        .unwrap();
        assert_eq!(
            push_hint(Some(&granted), false, ENABLE_GH_GUARD),
            None,
            "Keychain granted"
        );
        assert_eq!(
            parse_push_remote(&list(&[]), &gh(), false),
            None,
            "no remote"
        );
    }

    #[test]
    fn push_line_never_prints_url_or_helper_text() {
        let secret = parse_push_remote(
            &list(&[(
                "local",
                "remote.origin.url",
                "https://u:TOKEN@gitlab.com/o/r.git",
            )]),
            &gh(),
            false,
        )
        .unwrap();
        assert!(!push_line(Some(&secret), false, false).contains("TOKEN"));
        let helper = parse_push_remote(
            &list(&[
                ("global", "credential.helper", "!echo password=SECRET"),
                ("local", "remote.origin.url", "https://github.com/o/r"),
            ]),
            &gh(),
            false,
        )
        .unwrap();
        let line = push_line(Some(&helper), false, false);
        assert!(
            !line.contains("SECRET") && line.contains("1 usable"),
            "{line}"
        );
    }

    #[test]
    fn remote_subsection_is_case_sensitive() {
        let p = parse_push_remote(
            &list(&[
                ("local", "remote.Fork.url", "https://github.com/me/r"),
                ("local", "remote.fork.url", "git@github.com:me/r.git"),
                ("local", "remote.pushdefault", "Fork"),
            ]),
            &gh(),
            false,
        )
        .unwrap();
        assert_eq!(p.https_host.as_deref(), Some("github.com"), "{}", p.url);
    }

    #[test]
    fn url_scoped_helpers_match_like_git() {
        let helpers = |scope: &str, v: &str| {
            parse_push_remote(
                &list(&[
                    ("global", &format!("credential.{scope}.helper"), v),
                    (
                        "local",
                        "remote.origin.url",
                        "https://me@github.com/o/r.git",
                    ),
                ]),
                &gh(),
                true,
            )
            .unwrap()
            .usable_helpers
            .len()
        };
        for scope in [
            "https://github.com",
            "https://github.com/",
            "https://*.com",
            "https://me@github.com",
            "https://github.com/o",
            "https://GitHub.com/o/r.git",
        ] {
            assert_eq!(helpers(scope, "osxkeychain"), 1, "{scope}");
        }
        for scope in [
            "http://github.com",
            "https://gitlab.com",
            "https://you@github.com",
            "https://github.com/other",
            "https://github.com/o/re",
            "github.com",
        ] {
            assert_eq!(helpers(scope, "osxkeychain"), 0, "{scope}");
        }
        // A matching scoped reset clears an earlier global helper.
        let reset = parse_push_remote(
            &list(&[
                ("global", "credential.helper", "osxkeychain"),
                ("global", "credential.https://github.com/o.helper", ""),
                ("local", "remote.origin.url", "https://github.com/o/r"),
            ]),
            &gh(),
            true,
        )
        .unwrap();
        assert!(reset.usable_helpers.is_empty());
    }

    #[test]
    fn helpers_usable_only_where_measured_to_answer() {
        for (h, kc, ok) in [
            ("cache --timeout 900", true, false),
            ("store", true, false),
            ("!/opt/homebrew/bin/gh auth git-credential", true, false),
            ("osxkeychain", false, false),
            ("osxkeychain", true, true),
            ("/usr/local/bin/git-credential-manager", false, false),
            ("manager", true, true),
            ("libsecret", false, true),
        ] {
            let mut env = HelperEnv::from(kc);
            env.linux = false;
            assert_eq!(helper_answers_in_sandbox(h, &env), ok, "{h} keychain={kc}");
        }
        assert!(gh_guard_fix(true).contains("--no-gh-guard"));
        assert_eq!(gh_guard_fix(false), ENABLE_GH_GUARD);
    }

    #[test]
    fn helpers_follow_the_effective_child_env_and_platform() {
        let env = |f: &dyn Fn(&mut HelperEnv)| {
            let mut e = HelperEnv::from(false);
            e.linux = false;
            e.project_dir = PathBuf::from("/home/u/proj");
            e.home = PathBuf::from("/home/u");
            f(&mut e);
            e
        };
        let gh = "!/opt/homebrew/bin/gh auth git-credential";
        assert!(!helper_answers_in_sandbox(gh, &env(&|_| {})));
        assert!(helper_answers_in_sandbox(gh, &env(&|e| e.gh_token = true)));
        let e = env(&|_| {});
        for (h, ok) in [
            ("store --file /home/u/proj/.creds", true),
            ("store --file=.creds", true),
            ("store --file ~/proj/.creds", true),
            ("store --file ~/.config/git/credentials", false),
            ("store --file /home/u/other", false),
            ("store --file /opt/shared/creds", true),
            ("store", false),
        ] {
            assert_eq!(helper_answers_in_sandbox(h, &e), ok, "{h}");
        }
        assert!(!helper_answers_in_sandbox("cache", &e));
        assert!(helper_answers_in_sandbox(
            "cache",
            &env(&|e| e.linux = true)
        ));
        let p = parse_push_remote(
            &list(&[("local", "remote.origin.url", "https://github.com/o/r")]),
            &["github.com".to_string()],
            env(&|e| e.askpass = true),
        )
        .unwrap();
        assert_eq!(push_hint(Some(&p), false, ENABLE_GH_GUARD), None);
    }
}
