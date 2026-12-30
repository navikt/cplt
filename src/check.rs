//! `cplt check` — verify & explain sandbox enforcement.
//!
//! Two layers, matching the PRD (#142):
//!
//! 1. **Enforcement probes** (Layer 1) execute inside the *real* resolved
//!    sandbox / against the resolved proxy policy and report ground truth:
//!    a path is genuinely readable or the kernel denies it, a domain is
//!    genuinely permitted by the proxy or refused. Those probes live in the
//!    binary (`main.rs`), which owns the sandbox plumbing; they feed their
//!    results into the [`CheckItem`] / [`Report`] types defined here.
//!
//! 2. **Explain + fix** (Layer 2) is the pure policy-query API in this module:
//!    [`explain_path`], [`explain_domain`], and [`explain_exec`]. Each maps a
//!    result to *why* (which rule / status governs it) and *how to change it*
//!    (the exact config key / flag / preset). These reuse the existing matchers
//!    — the Landlock `fs_rules` model, [`crate::proxy::classify_connect`], and
//!    the gh/git guard classifiers — rather than duplicating them.
//!
//! # Honest scope
//!
//! Probes reflect cplt's *resolved policy*: what cplt itself grants or blocks.
//! A passing network probe means "cplt is not blocking this" — not that the
//! target is up or that an arbitrary agent action with a different cwd/env would
//! behave identically. The static `fs_rules` model is a faithful approximation
//! of the enforced filesystem policy; where the live probe disagrees (e.g. a
//! macOS SBPL deny-subpath the Landlock model can't express) the *probe* is
//! authoritative and the explanation notes the difference.

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::proxy::{self, NetPolicy, NetVerdict};
use crate::sandbox::{
    DENIED_DOTFILES, DENIED_FILES, DENIED_HOME_SUBPATHS, FsAccess, LandlockPolicy,
};
#[cfg(target_os = "macos")]
use crate::sandbox::{PathBinDir, TOOL_READ_DIRS, path_bin_dirs};

/// Ground-truth (or, for static-only queries, policy) decision for one probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    /// cplt permits the operation.
    Allowed,
    /// cplt blocks the operation.
    Blocked,
    /// The probe could not be run to a conclusive result (e.g. the target does
    /// not exist, or a probe prerequisite failed). Never counts as a verified
    /// protection. On a graded battery probe it does fail the enforcement
    /// verdict (nothing was observed, so it cannot be vouched for), which
    /// gives a non-zero exit; it is never counted as over-blocked.
    Inconclusive,
}

impl Decision {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allowed => "ALLOWED",
            Decision::Blocked => "BLOCKED",
            Decision::Inconclusive => "INCONCLUSIVE",
        }
    }
}

// ── Layer 2: filesystem explain ────────────────────────────────

/// Static explanation of a path against the resolved filesystem policy.
#[derive(Debug, Clone, Serialize)]
pub struct FsExplain {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
    /// The longest matching allow rule (most specific ancestor), if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<String>,
    /// Whether the path is a known protected credential location.
    pub credential: bool,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

impl FsExplain {
    /// The decision the static model predicts for a *read* of this path.
    #[must_use]
    pub fn read_decision(&self) -> Decision {
        if self.read {
            Decision::Allowed
        } else {
            Decision::Blocked
        }
    }

    /// The decision the static model predicts for a *write* to this path.
    #[must_use]
    pub fn write_decision(&self) -> Decision {
        if self.write {
            Decision::Allowed
        } else {
            Decision::Blocked
        }
    }
}

/// Render `{read,write,execute}` as a compact `read+write+execute` string.
fn access_str(a: &FsAccess) -> String {
    let mut parts = Vec::new();
    if a.read {
        parts.push("read");
    }
    if a.write {
        parts.push("write");
    }
    if a.execute {
        parts.push("execute");
    }
    if parts.is_empty() {
        "no access".to_string()
    } else {
        parts.join("+")
    }
}

/// Is `path` equal to, or nested under, `base` (component-wise)?
fn within(path: &Path, base: &Path) -> bool {
    path == base || path.starts_with(base)
}

/// Whether `path` is a known protected credential location under `home`.
///
/// Reuses the sandbox's own deny lists (`DENIED_DOTFILES`, `DENIED_FILES`,
/// `DENIED_HOME_SUBPATHS`) so the classification never drifts from what the
/// profile actually withholds.
#[must_use]
pub fn is_credential_path(home: &Path, path: &Path) -> bool {
    for d in DENIED_DOTFILES {
        if within(path, &home.join(d)) {
            return true;
        }
    }
    for f in DENIED_FILES {
        if within(path, &home.join(f)) {
            return true;
        }
    }
    for f in DENIED_HOME_SUBPATHS {
        if within(path, &home.join(f)) {
            return true;
        }
    }
    false
}

/// Explain a path against the resolved filesystem policy (longest-prefix match).
///
/// Landlock grants are additive over a path's ancestors, so the effective access
/// is the union of every rule whose path is an ancestor-or-equal of `path`; the
/// most specific such rule is reported as the matched rule. The reason→fix text
/// is drawn from a small catalog focused on the high-frequency cases
/// (credentials, the project dir) with a sensible generic fallback.
#[must_use]
pub fn explain_path(
    policy: &LandlockPolicy,
    home: &Path,
    project_dir: &Path,
    path: &Path,
) -> FsExplain {
    let mut acc = FsAccess::default();
    let mut matched: Option<&Path> = None;
    for rule in &policy.fs_rules {
        if within(path, &rule.path) {
            acc.read |= rule.access.read;
            acc.write |= rule.access.write;
            acc.execute |= rule.access.execute;
            let longer = matched.is_none_or(|m| rule.path.as_os_str().len() > m.as_os_str().len());
            if longer {
                matched = Some(&rule.path);
            }
        }
    }
    #[cfg(target_os = "macos")]
    for &dir in TOOL_READ_DIRS {
        let dir_path = Path::new(dir);
        if within(path, dir_path) {
            acc.read = true;
            acc.execute = true;
            let longer = matched.is_none_or(|m| dir_path.as_os_str().len() > m.as_os_str().len());
            if longer {
                matched = Some(dir_path);
            }
        }
    }

    let credential = is_credential_path(home, path);
    let matched_str = matched.map(|p| p.display().to_string());

    let (reason, fix) = if credential && !acc.read {
        (
            "protected credential path, never exposed to the agent (deny-by-default). \
             This is intentional."
                .to_string(),
            None,
        )
    } else if credential && acc.read {
        (
            "credential path, but read was explicitly granted for this run \
             (allow.read / --allow-read)."
                .to_string(),
            Some(
                "remove the matching allow.read entry / --allow-read flag to re-protect it."
                    .to_string(),
            ),
        )
    } else if within(path, project_dir) {
        (
            format!("covered by the project-dir rule ({}).", access_str(&acc)),
            None,
        )
    } else if acc.read || acc.write || acc.execute {
        (
            format!(
                "granted {} by rule {}.",
                access_str(&acc),
                matched_str.as_deref().unwrap_or("(project dir)")
            ),
            None,
        )
    } else {
        (
            "not covered by any allow rule, so it is denied by default.".to_string(),
            // `--repo-dir` is named because the other two do not cover the
            // case they look like they cover: a write grant is deliberately
            // non-executable, so following this advice for another repository
            // makes its files editable and its build still fail. Named without
            // probing the path — `explain_path` stays pure, and the sentence is
            // true whether or not this particular path is a repository.
            Some(
                "grant access with --allow-read <PATH> (read) or --allow-write <PATH> (read+write), \
                 or add it under [allow] read/write in config. If it is another git repository \
                 you also need to build, test or push in, name it with --repo-dir <DIR> instead: \
                 a write grant is not executable, so its build will not run under --allow-write."
                    .to_string(),
            ),
        )
    };

    FsExplain {
        read: acc.read,
        write: acc.write,
        execute: acc.execute,
        matched_rule: matched_str,
        credential,
        reason,
        fix,
    }
}

/// The most specific tree the sandbox makes **writable** that contains `path`,
/// if any.
///
/// Asked of the emitted `fs_rules` — the same model [`explain_path`] reports
/// from and the one `assemble_sandbox` hands to `cplt check` — rather than a
/// hand-kept list of writable locations, so the answer cannot drift from the
/// grants those rules carry. Longest match wins, matching `explain_path`'s
/// `matched_rule`: the innermost rule is the one a caller can act on.
///
/// **What this accounts for, exactly.** The `fs_rules` grants, minus one
/// enforced subtraction: the macOS `path_bin_dirs` write-denies (see
/// [`write_denied`]). It is *not* a reflection of every write-deny the SBPL
/// profile emits — `~/.gradle/jdks`, `~/.konan/dependencies`, the DOTNET subdirs, the write-then-exec
/// cache denies and the `.git` denies all narrow the real policy further and
/// are not subtracted here. Those omissions can only make this over-report (a
/// path called writable that macOS in fact denies), never under-report, so a
/// caller warning on `Some` warns spuriously at worst. Subtracting the rest
/// would mean modelling the profile's regex denies, which is a larger change
/// than this predicate's callers need.
///
/// Two platform asymmetries, both of them the module doc's "the probe is
/// authoritative" caveat in miniature:
///
/// - macOS re-denies write across the PATH-resolved bin/shim directories
///   (`emit_path_bin_denies`, last-match-wins), and Landlock cannot express
///   that. Those are subtracted here from the same `path_bin_dirs` list the
///   profile emits, so a mise- or bun-installed binary is correctly reported
///   read-only on macOS and correctly reported writable on Linux, where it is.
/// - On Linux the bubblewrap overlay re-binds mise's `shims/` and `installs/`
///   read-only, which would make some of those safe again — not subtracted,
///   because bwrap is absent on any host without user namespaces and degrades
///   at spawn time, so the grant may well stand.
#[must_use]
pub fn writable_tree_over(policy: &LandlockPolicy, home: &Path, path: &Path) -> Option<PathBuf> {
    if write_denied(home, path) {
        return None;
    }
    policy
        .fs_rules
        .iter()
        .filter(|r| r.access.write)
        .filter_map(|r| {
            if within(path, &r.path) {
                return Some(r.path.clone());
            }
            // The policy says `/tmp` where the kernel sees `/private/tmp`: a
            // resolved path only matches the root in canonical form too.
            let canonical = std::fs::canonicalize(&r.path).ok()?;
            (canonical != r.path && within(path, &canonical)).then_some(canonical)
        })
        .max_by_key(|p| p.as_os_str().len())
}

/// The last entry on the way to `path` that sits in a writable tree, and that
/// tree (#385 F04).
///
/// [`writable_tree_over`] answers for one path. An agent that can write any
/// directory the path passes through, or any symlink it follows, can swap that
/// entry and redirect the file without touching the file itself. So this
/// resolves `path` one component at a time, the way the kernel does, and asks
/// about every entry it steps on: each directory, each symlink where it sits
/// (its parent resolved), and the final target. A symlink chain longer than
/// `MAXSYMLINKS` stops being followed, as the kernel stops too.
#[must_use]
pub fn writable_tree_on_path(
    policy: &LandlockPolicy,
    home: &Path,
    path: &Path,
) -> Option<(PathBuf, PathBuf)> {
    use std::ffi::OsString;
    use std::path::Component;
    fn parts(p: &Path) -> impl DoubleEndedIterator<Item = OsString> + '_ {
        p.components().filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_os_string()),
            Component::ParentDir => Some(OsString::from("..")),
            _ => None,
        })
    }
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    // A stack: the next component to resolve is on top.
    let mut todo: Vec<OsString> = parts(&absolute).rev().collect();
    let mut cur = PathBuf::from("/");
    let mut hops = crate::config::MAXSYMLINKS;
    let mut entries = Vec::new();
    while let Some(name) = todo.pop() {
        if name == ".." {
            cur.pop();
            continue;
        }
        let next = cur.join(&name);
        entries.push(next.clone());
        match std::fs::read_link(&next) {
            Ok(target) if hops > 0 => {
                hops -= 1;
                if target.is_absolute() {
                    cur = PathBuf::from("/");
                }
                todo.extend(parts(&target).rev());
            }
            _ => cur = next,
        }
    }
    entries.push(cur);
    // The last hit, so the entry named is the one to move (`proj/lists`),
    // not the writable root above it that every later entry also sits in.
    entries
        .into_iter()
        .rev()
        .find_map(|e| writable_tree_over(policy, home, &e).map(|tree| (e, tree)))
}

/// The write grant that lets the agent touch `path`: a writable tree over it
/// or over any entry on the way to it ([`writable_tree_on_path`]), or a write
/// rule *inside* it (#1112). A credential dir is only safe when neither holds:
/// a file-level grant on `<login dir>/config` rewrites the login as surely as
/// a grant over the whole dir.
///
/// "Inside" is decided by name and by identity. By name catches a rule under
/// a dir that does not exist yet (case-insensitively on macOS, where the
/// default volume is). By identity (device and inode of every existing
/// ancestor of the rule) catches a case variant or a symlinked spelling of
/// the dir. Unsure means inside: this only refuses a credential.
#[must_use]
pub fn writable_on_or_under(policy: &LandlockPolicy, home: &Path, path: &Path) -> Option<PathBuf> {
    writable_on_or_under_except(policy, home, path, &[])
}

/// [`writable_on_or_under`], minus file rules cplt itself emits inside
/// `path` (an agent's own `write_files`, such as OpenCode's legacy
/// `auth.json` in its config dir). `exempt` holds exact paths; a rule is
/// skipped only when its path is one of them verbatim and nothing but a
/// plain file (or nothing) sits there. Any other rule inside still counts.
#[must_use]
pub fn writable_on_or_under_except(
    policy: &LandlockPolicy,
    home: &Path,
    path: &Path,
    exempt: &[PathBuf],
) -> Option<PathBuf> {
    if let Some((_, tree)) = writable_tree_on_path(policy, home, path) {
        return Some(tree);
    }
    let own_entry = |p: &Path| {
        exempt.iter().any(|e| e == p)
            && match p.symlink_metadata() {
                Ok(m) => m.is_file() || m.is_dir(),
                Err(e) => e.kind() == std::io::ErrorKind::NotFound,
            }
    };
    policy
        .fs_rules
        .iter()
        .find(|r| r.access.write && rule_inside(&r.path, path) && !own_entry(&r.path))
        .map(|r| r.path.clone())
}

/// The first of gh's config and data dirs (as the gh guard pins them) that
/// the session can write, with the write rule that reaches it. The guard hands
/// a token to the `gh` it runs, and gh reads `hosts.yml`, `config.yml` and
/// extensions from these dirs, so they must not be agent-controlled.
/// Matched by identity, so a link pointing into a writable tree counts.
#[must_use]
pub fn gh_dir_writable(
    policy: &LandlockPolicy,
    home: &Path,
    dirs: &[PathBuf],
) -> Option<(PathBuf, PathBuf)> {
    dirs.iter()
        .find_map(|d| writable_on_or_under(policy, home, d).map(|rule| (d.clone(), rule)))
}

fn rule_inside(rule: &Path, dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let lexical = if cfg!(target_os = "macos") {
        let lower = |p: &Path| PathBuf::from(p.to_string_lossy().to_lowercase());
        within(&lower(rule), &lower(dir))
    } else {
        within(rule, dir)
    };
    lexical
        || std::fs::metadata(dir).is_ok_and(|d| {
            rule.ancestors().any(|a| {
                std::fs::metadata(a).is_ok_and(|m| m.dev() == d.dev() && m.ino() == d.ino())
            })
        })
}

/// The resolved target of `path`, when the policy grants execute on `path` but
/// not on what it actually resolves to (#390).
///
/// Landlock resolves a symlink and checks the **target**, so a shim in a granted
/// bin directory whose real binary lives in an ungranted one cannot be executed.
/// The kernel refuses the `execve` and the caller sees exit 126 with nothing
/// printed — a failure that reads as "cplt is broken" rather than "your runtime
/// is installed somewhere the policy does not grant", and whose obvious next
/// step (copying the binary into the project) is a far worse posture than
/// granting the real path.
///
/// cplt cannot observe the refusal itself: the kernel denies the exec inside the
/// sandbox and the parent only sees an exit status it cannot attribute. So this
/// is a preflight — asked of the same resolved policy the run is about to
/// enforce, before the launch, and only about the one binary cplt resolved.
///
/// Only sees a symlink that is still one by the time cplt resolves it: an agent
/// binary discovered on PATH, and a `cplt exec` binary that is run through its
/// link because the link and its target have different names (#640, a mise
/// shim, for instance). Any other `cplt exec` binary is canonicalized before it
/// gets here, so what runs is the target and there is no shim left to name —
/// the exec still fails, and the remedy is still `--allow-exec` on that
/// directory, but this says nothing about it.
///
/// Returns `None` when `path` is not a symlink, when it cannot be resolved, or
/// when the target is granted execute anyway (the ordinary case: nvm, fnm, asdf,
/// mise, volta and nodenv all keep shim and target under one granted root).
#[must_use]
pub fn shim_target_without_exec(policy: &LandlockPolicy, path: &Path) -> Option<PathBuf> {
    // Only a real symlink counts. `canonicalize` also normalizes `..` and
    // resolves symlinks in PARENT components, so comparing it against the input
    // reports a plain binary reached through `bin/../bin/node`, or through a
    // symlinked parent directory, as a shim — a warning about a symlink the user
    // does not have. A warning that fires on ordinary launches is how warnings
    // get ignored.
    if !std::fs::symlink_metadata(path)
        .ok()?
        .file_type()
        .is_symlink()
    {
        return None;
    }
    let target = std::fs::canonicalize(path).ok()?;
    if target == path {
        return None;
    }
    let granted = |p: &Path| {
        policy
            .fs_rules
            .iter()
            .any(|r| r.access.execute && within(p, &r.path))
    };
    // Only a *shim* problem: if the policy does not grant the shim either, the
    // exec fails for the ordinary reason and this message would misdiagnose it.
    (granted(path) && !granted(&target)).then_some(target)
}

/// The usual install locations that *this* policy keeps non-writable, for a
/// binary called `file_name`.
///
/// "Read-only" is a property of the resolved policy, not of the path: an
/// `allow.write` grant can make `~/.local/bin` writable for a run, and a
/// warning that then tells the user to install there would contradict the very
/// predicate it fired on. Asked of [`writable_tree_over`], so it cannot.
#[must_use]
pub fn read_only_install_dirs(
    policy: &LandlockPolicy,
    home: &Path,
    file_name: &std::ffi::OsStr,
) -> Vec<PathBuf> {
    [
        home.join(".local/bin"),
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/opt/homebrew/bin"),
    ]
    .into_iter()
    .filter(|d| writable_tree_over(policy, home, &d.join(file_name)).is_none())
    .collect()
}

/// Whether a write **deny** the platform actually enforces covers `path`.
///
/// macOS only: SBPL is last-match-wins, so `emit_path_bin_denies` genuinely
/// takes write back across those trees. Landlock cannot subtract from an
/// allowed tree, so on Linux there is nothing to subtract.
#[cfg(target_os = "macos")]
fn write_denied(home: &Path, path: &Path) -> bool {
    path_bin_dirs(home).iter().any(|d| match d {
        PathBinDir::Subtree(p) => within(path, p),
        // Anchored to one component, like the regex the profile emits.
        PathBinDir::TopLevel(p) => path.parent() == Some(p.as_path()),
    })
}

#[cfg(not(target_os = "macos"))]
fn write_denied(_home: &Path, _path: &Path) -> bool {
    false
}

// ── Layer 2: network explain ───────────────────────────────────

/// Static explanation of a CONNECT target against the resolved proxy policy.
#[derive(Debug, Clone, Serialize)]
pub struct NetExplain {
    pub decision: Decision,
    /// The proxy audit-log status (`ALLOWED`, `BLOCKED-PRIVATE`, `NO-PROXY`, …).
    pub status: String,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

/// Explain a domain/port against the resolved proxy policy.
///
/// When the proxy is disabled cplt does no domain filtering at all, so this is
/// reported honestly (`NO-PROXY`) rather than implying a block. Otherwise the
/// verdict comes straight from [`crate::proxy::classify_connect`] — the same
/// gate logic the live proxy enforces — and each `BLOCKED-*` status is mapped to
/// the governing config plus the exact fix.
///
/// `proxy_forced` only changes advice: under `proxy.forced` cplt ignores
/// `allow_localhost_any` (#53, see `Resolved::reconcile_proxy_forced`), so the
/// fix must not offer it (#674).
#[must_use]
pub fn explain_domain(
    policy: &NetPolicy,
    host: &str,
    port: u16,
    proxy_enabled: bool,
    proxy_forced: bool,
) -> NetExplain {
    if !proxy_enabled {
        return NetExplain {
            decision: Decision::Allowed,
            status: "NO-PROXY".to_string(),
            reason: "the CONNECT proxy is disabled, so cplt does not filter domains; \
                     egress is constrained only by the kernel port policy (443 + --allow-port)."
                .to_string(),
            fix: Some(
                "enable domain filtering with --with-proxy, or lock egress down with --preset strict."
                    .to_string(),
            ),
        };
    }

    let verdict = proxy::classify_connect(policy, host, port);
    let (decision, reason, fix) = match verdict {
        NetVerdict::Allowed => (
            Decision::Allowed,
            "permitted by the proxy policy, cplt is not blocking this.".to_string(),
            None,
        ),
        // Loopback is governed by allow.localhost alone. A localhost opt-in
        // skips the port, allowlist and private gates, so any of those three
        // on a loopback host means the opt-in is missing. --allow-port and
        // allowed_domains cannot help: the profile denies loopback after a
        // port grant, and the allowlist is never consulted for loopback.
        NetVerdict::BlockedPort | NetVerdict::BlockedAllowlist | NetVerdict::BlockedPrivate
            if proxy::is_loopback_host(&proxy::normalize_hostname(host)) =>
        {
            (
                Decision::Blocked,
                format!("localhost port {port} is not in the allowed localhost ports."),
                Some(format!(
                    "allow it with --allow-localhost {port} (or [allow] localhost in config){}",
                    random_port_advice(proxy_forced)
                )),
            )
        }
        NetVerdict::BlockedPort => (
            Decision::Blocked,
            format!("port {port} is not in the allowed-ports set (443 + --allow-port)."),
            Some(format!(
                "allow it with --allow-port {port} (or [allow] ports in config)."
            )),
        ),
        NetVerdict::BlockedAllowlist => (
            Decision::Blocked,
            "a fail-closed domain allowlist is active and this host is not in it \
             (the agent's own and detected provider hosts, the package registries when \
             proxy.default_allowlist is on, your allowed_domains and [allow] domains)."
                .to_string(),
            Some(
                "add it to allowed_domains (--allowed-domains FILE / [proxy] allowed_domains), \
                 or run with --allow-all-domains."
                    .to_string(),
            ),
        ),
        NetVerdict::Blocked if proxy::is_blocked_in_list(host, &proxy::builtin_blocklist()) => (
            Decision::Blocked,
            "the host is on cplt's built-in blocklist.".to_string(),
            Some(
                "the built-in blocklist has no per-host exemption; it is enforced by the proxy, \
                 so outside proxy-forced mode a client that ignores HTTPS_PROXY can still \
                 reach the host directly on 443."
                    .to_string(),
            ),
        ),
        NetVerdict::Blocked => (
            Decision::Blocked,
            "the host matches your blocklist file (--blocked-domains) or a blocklist subscription."
                .to_string(),
            Some("if you trust it, remove it from that file or subscription.".to_string()),
        ),
        NetVerdict::BlockedPrivate => (
            Decision::Blocked,
            "private / loopback / link-local target, blocked as an SSRF safeguard \
             (e.g. cloud metadata 169.254.169.254, internal services)."
                .to_string(),
            Some(
                // This verdict is the PRE-DNS gate, which fires on an IP literal
                // before `allow_private_domains` is ever consulted — that list is
                // only read by the post-DNS guard. So an IP-literal target cannot
                // be allowed by any key, and saying so beats sending the user to a
                // flag that will not help them.
                "for a trusted internal host use --allow-private-domain <DOMAIN> \
                 (or proxy.allow_private_domains in config); an IP-literal target \
                 cannot be allowed — give the host a DNS name; for a local dev \
                 server use --allow-localhost <PORT>."
                    .to_string(),
            ),
        ),
    };

    NetExplain {
        decision,
        status: verdict.status().to_string(),
        reason,
        fix,
    }
}

/// [`explain_domain`], plus the one case where a pre-DNS block gets the wrong
/// fix: a name that is not spelled as loopback but resolves to it
/// (`127.0.0.1.nip.io`, `lvh.me`).
///
/// The proxy's localhost carve-out lifts the port and allowlist gates only for
/// a name that is loopback as written ([`proxy::is_loopback_host`]), because
/// those gates run before DNS. A loopback alias therefore has to pass them like
/// any remote host, and the localhost opt-in only matters after DNS
/// ([`proxy::classify_resolved`]). The proxy does not resolve first on purpose:
/// with a fail-closed allowlist, resolving a name the allowlist refuses would
/// give the agent a DNS lookup for any name it likes, which is an exfiltration
/// channel. `cplt check net` runs on the host, so it can resolve here and say
/// what actually opens the target. `resolve` is the proxy's resolver in
/// production and a stub in tests.
#[must_use]
pub fn explain_domain_resolved(
    policy: &NetPolicy,
    host: &str,
    port: u16,
    proxy_enabled: bool,
    proxy_forced: bool,
    resolve: impl FnOnce(&str, u16) -> Vec<std::net::SocketAddr>,
) -> NetExplain {
    let mut expl = explain_domain(policy, host, port, proxy_enabled, proxy_forced);
    let gate = if expl.status == NetVerdict::BlockedPort.status() {
        format!("--allow-port {port} (which also opens port {port} to remote hosts)")
    } else if expl.status == NetVerdict::BlockedAllowlist.status() {
        format!("{host} in allowed_domains")
    } else {
        return expl;
    };
    if proxy::is_loopback_host(&proxy::normalize_hostname(host)) {
        return expl;
    }
    let addrs = resolve(host, port);
    let Some(first) = addrs.first() else {
        return expl;
    };
    if !addrs.iter().all(|a| a.ip().is_loopback()) {
        return expl;
    }
    expl.reason = format!(
        "{} {host} resolves to loopback ({}), but the proxy lifts this gate for a \
         localhost target only when the name itself is loopback (localhost, *.localhost, \
         127.0.0.1, [::1]): the gate runs before DNS.",
        expl.reason,
        first.ip()
    );
    expl.fix = Some(format!(
        "connect to localhost:{port} with --allow-localhost {port} (or [allow] localhost \
         in config){} To keep the name {host}, add the localhost opt-in and {gate}.",
        random_port_advice(proxy_forced)
    ));
    expl
}

/// The tail of a localhost fix: `allow_localhost_any` for a random port, or,
/// under `proxy.forced`, that it is ignored there (#674).
fn random_port_advice(proxy_forced: bool) -> &'static str {
    if proxy_forced {
        ". allow_localhost_any has no effect under proxy.forced (--preset strict), so a \
         service on a random port needs a fixed port, or proxy.forced off."
    } else {
        ", or --allow-localhost-any for a service on a random port."
    }
}

// ── Layer 2: exec explain ──────────────────────────────────────

/// The exec-relevant slice of the resolved policy, for [`explain_exec`].
pub struct ExecContext<'a> {
    allow_docker: bool,
    /// Linux only: a no-op on macOS, so it allows nothing there (#782).
    allow_rootless_docker: bool,
    allow_tmp_exec: bool,
    gh_guard: &'a crate::config::GhGuardPolicy,
    git_guard: &'a crate::config::GitGuardPolicy,
    project_dir: &'a Path,
    /// The repository facts the launch bakes in, captured the same way and from
    /// the same trusted git.
    repo_facts: crate::gh_proxy::RepoFacts,
    /// The gh scope set a launch captures: the launch repository plus every
    /// named root whose origin is on GitHub.
    repo_scope: Vec<String>,
    /// Both guards install themselves through a PATH shim in the scratch dir.
    /// Without one there is no shim, so the guards do not run whatever the
    /// config says — which is what the launch summary reports as `inactive`.
    scratch_dir: bool,
    /// [`crate::sandbox::PreparedSandbox::wsl_interop_hidden`].
    wsl_interop_hidden: bool,
}

impl<'a> ExecContext<'a> {
    /// Build the context from the same values a launch resolves from.
    ///
    /// The fields above are private and this is the only constructor, which is
    /// the point. `check exec` answers "what will happen if I run this", and it
    /// got that wrong five times in two days — reporting a block under
    /// `mode = "warn"` while the launch ran the command and moved the remote;
    /// reporting a block with no scratch dir, where no guard runs at all;
    /// reporting a feature-branch push blocked on the default config; reporting
    /// a named repository outside the gh scope; and still reporting
    /// `gh auth token` blocked while the launch serves it from cache (#440).
    ///
    /// Every one had the same cause. The context was assembled by hand from
    /// whatever the author remembered, so each input the launch gained had to
    /// be added in two places, and the second was missed. Deriving it here from
    /// `Resolved` plus the three things a launch knows that config does not — the
    /// project directory, the named roots and the WSL interop mask — means a new
    /// input reaches this surface or it reaches neither (#447).
    #[must_use]
    pub fn for_launch(
        resolved: &'a crate::config::Resolved,
        project_dir: &'a Path,
        named_roots: &[&Path],
        wsl_interop_hidden: bool,
    ) -> Self {
        let real_git = crate::git::trusted_git();
        // As the launch decides it: the remote is asked only when the policy
        // needs its default branch.
        let ask_remote =
            resolved.git_guard.enabled && resolved.git_guard.protect_default_branch_only;
        let mut repo_facts = real_git
            .map(|git| crate::gh_proxy::capture_repo_facts_at_launch(git, project_dir, ask_remote))
            .unwrap_or_default();
        repo_facts.trusted_ssh = crate::gh_proxy::launch_ssh();
        // `repos_match`, not `contains`: the launch dedups case-insensitively
        // and ignoring a `.git` suffix, so holding an exact-match set here
        // would be a scope set the launch never has.
        let mut repo_scope: Vec<String> = Vec::new();
        if let Some(git) = real_git {
            for dir in std::iter::once(project_dir).chain(named_roots.iter().copied()) {
                if let Ok(repo) = crate::gh_proxy::detect_current_repo(git, dir)
                    && !repo_scope
                        .iter()
                        .any(|member| crate::gh_proxy::repos_match(member, &repo))
                {
                    repo_scope.push(repo);
                }
            }
        }
        Self {
            allow_docker: resolved.allow_docker,
            allow_rootless_docker: cfg!(target_os = "linux") && resolved.allow_rootless_docker,
            allow_tmp_exec: resolved.allow_tmp_exec,
            gh_guard: &resolved.gh_guard,
            git_guard: &resolved.git_guard,
            project_dir,
            repo_facts,
            repo_scope,
            scratch_dir: resolved.scratch_dir,
            wsl_interop_hidden,
        }
    }
}

/// Static explanation of whether a command would run under the resolved policy.
#[derive(Debug, Clone, Serialize)]
// A field added here is a breaking change for anything matching the struct
// exhaustively; `objection` was the second. Marked so the next one is not.
#[non_exhaustive]
pub struct ExecExplain {
    pub decision: Decision,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    /// Set when the command runs *despite* a guard objecting — warn and audit
    /// mode.
    ///
    /// Three states exist and `decision` can express two: blocked, allowed and
    /// uncontested, allowed over an objection. The third is what a team running
    /// warn mode before switching to block wants to count, and it was
    /// recoverable only by parsing English out of `reason`, which is not a
    /// contract worth relying on (#441). It reaches `--json` through
    /// `CheckItem.note`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub objection: Option<String>,
}

/// The file-name (last component) of a command word, lowercased.
fn command_basename(cmd: &str) -> String {
    Path::new(cmd)
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default()
}

/// What a guard refusal means for `check exec`, given the mode that guard runs in.
///
/// `gate_git` and `gate` answer one question — does the policy object? — and
/// return `Err` when it does. Whether that objection *stops* the command is a
/// separate decision the launch makes from the enforcement mode, and
/// `check exec` used to skip it: every refusal was reported `BLOCKED`, so a
/// developer in warn mode was told a push would be blocked while the launch
/// printed a warning and pushed. `check exec` exists to answer "what will
/// happen", which makes it the one surface where that drift is the whole
/// defect (#431).
fn refusal_decision(
    mode: crate::config::EnforcementMode,
    refusal: &crate::gh_proxy::Refusal,
    blocked_fix: &str,
    guard: &str,
) -> ExecExplain {
    use crate::config::EnforcementMode;
    match mode {
        EnforcementMode::Block => ExecExplain {
            decision: Decision::Blocked,
            reason: refusal.banner_line(),
            // The guard's own guidance when it carries some, the generic line
            // otherwise. The guards write remedies specific to the command that
            // was refused — which repository to name, which spelling is allowed
            // — and this surface used to show only the first line, so it told
            // the reader less than the launch would have. It is the surface
            // someone consults deliberately; it should not be the poorer one.
            // Flattened to one line for the `Fix:` column; the lines addressed
            // to the agent are not in this field to begin with.
            fix: Some(if refusal.guidance.is_empty() {
                blocked_fix.to_string()
            } else {
                refusal
                    .guidance
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ")
            }),
            objection: None,
        },
        // The command runs. Saying "allowed" alone would hide that the policy
        // objected, so the reason carries the objection and the fix says how to
        // make it bite. The headline, not the banner: "BLOCKED by sandbox"
        // inside a line that says ALLOWED is the contradiction this exists to
        // remove.
        EnforcementMode::Warn | EnforcementMode::Audit => {
            let objection = refusal.headline.as_str();
            let mode_name = match mode {
                EnforcementMode::Warn => "warn",
                _ => "audit",
            };
            ExecExplain {
                decision: Decision::Allowed,
                reason: format!(
                    "the {guard} guard objects, but it runs in {mode_name} mode, so the \
                 command runs. {objection}"
                ),
                fix: Some(format!(
                    "set {guard}_guard.mode = \"block\" to enforce this."
                )),
                // The structured half of the same fact. `decision` says the
                // command runs; this says the policy objected, so a consumer
                // counting what block mode would stop does not have to parse
                // the prose above (#441).
                objection: Some(objection.to_string()),
            }
        }
    }
}

/// npm's subcommand, past any global options before it (`npm --prefix app exec`).
fn npm_subcommand<'a>(rest: &[&'a str]) -> Option<&'a str> {
    let mut it = rest.iter();
    while let Some(&a) = it.next() {
        if !a.starts_with('-') {
            return Some(a);
        }
        // Known value-taking globals only; an unlisted one followed by a separate
        // value falls back to the generic answer.
        if matches!(
            a,
            "--prefix"
                | "-C"
                | "--cache"
                | "--registry"
                | "--userconfig"
                | "--globalconfig"
                | "--loglevel"
                | "-w"
                | "--workspace"
        ) {
            it.next();
        }
    }
    None
}

/// Explain whether `argv` would run, is guard-blocked, or needs an `allow_*`.
///
/// Reuses the gh/git guard classifiers ([`crate::gh_proxy::gate_for_project`],
/// [`crate::gh_proxy::gate_git`]) so the verdict matches what the in-sandbox
/// wrappers enforce, and the `allow_docker` / `allow_tmp_exec` gates for the
/// other high-frequency cases. Unrecognized commands get an honest generic
/// answer (they run, subject to the fs/net policy).
#[must_use]
pub fn explain_exec(argv: &[String], ctx: &ExecContext) -> ExecExplain {
    let Some(first) = argv.first() else {
        return ExecExplain {
            decision: Decision::Inconclusive,
            reason: "no command given.".to_string(),
            fix: None,
            objection: None,
        };
    };
    // `cplt check exec "git push origin main"` hands over one word. Judged as
    // a command named `git push origin main`, it matched no guard and read
    // "not specifically gated", while `cplt exec` blocks the same push. Split
    // it the way the shell would have without the quotes, unless the word is
    // an existing path (a binary under a directory with a space in it).
    // Quotes are honoured as the shell would: `HEAD:'main'` is `HEAD:main`,
    // `-C "repo copy"` is one word.
    if let [only] = argv
        && only.split_whitespace().nth(1).is_some()
        && !Path::new(only).exists()
    {
        let Some(words) = shell_words(only) else {
            return ExecExplain {
                decision: Decision::Inconclusive,
                reason: "unbalanced quotes in the command.".to_string(),
                fix: Some("pass the command's words as separate arguments.".to_string()),
                objection: None,
            };
        };
        return explain_exec(&words, ctx);
    }
    let base = command_basename(first);
    let rest: Vec<&str> = argv[1..].iter().map(String::as_str).collect();

    // Seatbelt refuses the exec before any guard sees it, so a setuid
    // `docker`/`git`/`gh` is blocked whatever its guard would say. On Linux
    // the guards still decide; the bit only changes the reason text below.
    if cfg!(target_os = "macos")
        && let Some(e) = explain_setuid(first)
    {
        return e;
    }

    // Not for `git` and `gh`: their shims pick the real binary, which need not
    // be the one this name resolves to.
    if ctx.wsl_interop_hidden && !matches!(base.as_str(), "git" | "gh") && is_windows_program(first)
    {
        return ExecExplain {
            decision: Decision::Blocked,
            reason: "Windows programs cannot start in this run: Bubblewrap hides the WSL \
                     interop socket they need."
                .to_string(),
            fix: Some(
                "run it from a terminal outside cplt. See docs/known-impacts.md.".to_string(),
            ),
            objection: None,
        };
    }

    // ── Docker family: gated by allow_docker (socket = host RCE) ──
    if matches!(
        base.as_str(),
        "docker" | "docker-compose" | "colima" | "nerdctl"
    ) {
        return if ctx.allow_docker {
            ExecExplain {
                decision: Decision::Allowed,
                reason: "Docker access is enabled (allow_docker=on).".to_string(),
                fix: None,
                objection: None,
            }
        } else if ctx.allow_rootless_docker {
            ExecExplain {
                decision: Decision::Allowed,
                reason: "Rootless Docker/Podman access is enabled (allow_rootless_docker=on). \
                         Rootful daemon sockets are masked only under Bubblewrap or Landlock \
                         ABI v9+; otherwise they stay reachable."
                    .to_string(),
                fix: None,
                objection: None,
            }
        } else {
            ExecExplain {
                decision: Decision::Blocked,
                reason: "Docker access is gated off. cplt denies the daemon socket and \
                         ~/.docker (allow_docker=off) because socket access is effectively \
                         host RCE and volume mounts bypass the sandbox filesystem."
                    .to_string(),
                fix: Some(
                    "--allow-docker, or [sandbox] allow_docker = true (or --preset full-trust)."
                        .to_string(),
                ),
                objection: None,
            }
        };
    }

    // ── git: push-prevention guard ──
    if base == "git" {
        if !ctx.git_guard.enabled {
            return ExecExplain {
                decision: Decision::Allowed,
                reason: "git runs; push prevention is not enabled for this run.".to_string(),
                fix: None,
                objection: None,
            };
        }
        if !ctx.scratch_dir {
            return ExecExplain {
                decision: Decision::Allowed,
                reason: "git runs unguarded: the git guard needs a scratch dir for its \
                         PATH shim, and this run has none, so the guard is inactive \
                         however it is configured."
                    .to_string(),
                fix: Some("remove `sandbox.scratch_dir = false` to let the guard run.".to_string()),
                objection: None,
            };
        }
        return match crate::gh_proxy::gate_git(
            &rest,
            ctx.git_guard.prevent_push,
            ctx.git_guard.prevent_force_push,
            ctx.git_guard.protect_default_branch_only,
            &ctx.git_guard.allow_push,
            // The launch hands the gate a real git so it can resolve which
            // branches a push actually targets; without one no push is ever
            // provably feature-only and the default-branch arm fails closed.
            crate::git::trusted_git(),
            &ctx.repo_facts,
        ) {
            Ok(()) => ExecExplain {
                decision: Decision::Allowed,
                reason: "allowed by the git guard.".to_string(),
                fix: None,
                objection: None,
            },
            Err(msg) => refusal_decision(
                ctx.git_guard.mode,
                &msg,
                "push to an allowed branch/remote, configure [git] allow_push, \
                 or disable with git_push_prevention = false.",
                "git",
            ),
        };
    }

    // ── gh: destructive-operation guard ──
    if base == "gh" {
        if !ctx.gh_guard.enabled {
            return ExecExplain {
                decision: Decision::Allowed,
                reason: "gh runs; the gh guard is not enabled for this run.".to_string(),
                fix: None,
                objection: None,
            };
        }
        // The launch serves this from the cached token file rather than
        // running the real `gh`, so reporting the policy's block would be
        // wrong (#440).
        if ctx.gh_guard.block_auth_token && crate::gh_proxy::is_auth_token_request(&rest) {
            return ExecExplain {
                decision: Decision::Allowed,
                reason: "gh auth token is served from the token file cplt wrote at startup, \
                         not by running gh — so the agent can authenticate without the token \
                         being an environment variable every child process can read."
                    .to_string(),
                fix: None,
                objection: None,
            };
        }
        if !ctx.scratch_dir {
            return ExecExplain {
                decision: Decision::Allowed,
                reason: "gh runs unguarded: the gh guard needs a scratch dir for its \
                         PATH shim, and this run has none, so the guard is inactive \
                         however it is configured."
                    .to_string(),
                fix: Some("remove `sandbox.scratch_dir = false` to let the guard run.".to_string()),
                objection: None,
            };
        }
        let policy = crate::gh_proxy::GatePolicy {
            mode: ctx.gh_guard.mode,
            scope_check: ctx.gh_guard.scope_check,
            block_auth_token: ctx.gh_guard.block_auth_token,
            unknown_command: match ctx.gh_guard.unknown_command {
                crate::config::UnknownCommandPolicy::Allow => {
                    crate::gh_proxy::UnknownCommandDecision::Allow
                }
                crate::config::UnknownCommandPolicy::Block => {
                    crate::gh_proxy::UnknownCommandDecision::Block
                }
            },
            allow_api_write: ctx.gh_guard.allow_api_write,
            allow_pr_merge: ctx.gh_guard.allow_pr_merge,
        };
        let verdict = crate::gh_proxy::gate_for_project(
            &rest,
            ctx.project_dir,
            &policy,
            &ctx.repo_scope,
            ctx.gh_guard.hosts.as_deref(),
            &ctx.gh_guard.allow_extensions,
        );
        return match verdict {
            // `check` makes no network calls, so it cannot say which way this goes.
            Ok(approval) if approval.check_merge_protection => ExecExplain {
                decision: Decision::Allowed,
                reason: "allowed by gh_guard.allow_pr_merge only if, when it runs, the pull \
                         request is the authenticated account's own and an active ruleset \
                         on its base branch that the account cannot bypass requires an \
                         approving review that a new push dismisses; refused otherwise."
                    .to_string(),
                fix: None,
                objection: None,
            },
            Ok(approval) if !approval.graphql_targets.is_empty() => ExecExplain {
                decision: Decision::Allowed,
                reason: "allowed by the gh guard if every review thread it writes to \
                         belongs to a repository in scope; the guard asks GitHub when \
                         the command runs."
                    .to_string(),
                fix: None,
                objection: None,
            },
            Ok(_) => ExecExplain {
                decision: Decision::Allowed,
                reason: "allowed by the gh guard.".to_string(),
                fix: None,
                objection: None,
            },
            Err(msg) => refusal_decision(
                ctx.gh_guard.mode,
                &msg,
                "use a read-only / in-scope gh command, run it from the startup \
                 repository's checkout, or relax the gh guard (e.g. [sandbox] \
                 gh_proxy settings).",
                "gh",
            ),
        };
    }

    // ── tmp/scratch exec: binary-drop prevention ──
    if !ctx.allow_tmp_exec && looks_like_tmp_path(first) {
        return ExecExplain {
            decision: Decision::Blocked,
            reason: "executing a binary from /tmp or the scratch dir is blocked \
                     (binary-drop prevention: writable-but-non-executable)."
                .to_string(),
            fix: Some(
                "--allow-tmp-exec, or [sandbox] allow_tmp_exec = true (dangerous).".to_string(),
            ),
            objection: None,
        };
    }

    if let Some(e) = explain_setuid(first) {
        return e;
    }

    // npx fetches a package that is not in the project into `~/.npm/_npx` and
    // runs it from there. `~/.npm` is writable and deliberately not executable
    // (write-then-exec), so the run fails with `bad interpreter: Operation not
    // permitted`, which names neither cplt nor the rule.
    if base == "npx" || (base == "npm" && matches!(npm_subcommand(&rest), Some("exec" | "x"))) {
        return ExecExplain {
            decision: Decision::Allowed,
            reason: "npx runs. With npm's default cache, a package that is not installed \
                     in the project is fetched into ~/.npm/_npx and run from there. \
                     ~/.npm is writable and not executable (write-then-exec), so that \
                     fails with `bad interpreter: Operation not permitted`. If \
                     npm_config_cache already points under the cache dir and \
                     allow_cache_exec names npm/_npx, it runs."
                .to_string(),
            fix: Some(
                "add the package to the project (`npm install -D <pkg>`), so npx runs it \
                 from node_modules/.bin; or set npm_config_cache in your shell profile to \
                 \"$HOME/Library/Caches/npm\" on macOS or \"$HOME/.cache/npm\" on Linux, then \
                 `--pass-env npm_config_cache --allow-cache-exec npm/_npx`. See \
                 docs/known-impacts.md#npx."
                    .to_string(),
            ),
            objection: None,
        };
    }

    let mut reason = "not specifically gated. It runs inside the sandbox, subject to the \
                      filesystem, network, and env policy."
        .to_string();
    // `sh -c "git push origin main"`, `make release`: the guards are PATH
    // shims, so a git or gh this command starts is judged when it runs, not
    // here. Saying only "not gated" read as "the push inside is allowed".
    if argv[1..]
        .iter()
        .flat_map(|a| a.split(|c: char| c.is_whitespace() || ";&|()`'\"".contains(c)))
        .any(|w| matches!(command_basename(w).as_str(), "git" | "gh"))
    {
        reason.push_str(
            " Any git or gh it starts still passes through the guards when it runs; \
             check that command directly, e.g. `cplt check exec git push origin main`.",
        );
    }
    ExecExplain {
        decision: Decision::Allowed,
        reason,
        fix: None,
        objection: None,
    }
}

/// Split `s` into words the way `sh` would for plain words: whitespace
/// separates, `'…'` and `"…"` group and are removed, `\` escapes the next
/// character (outside single quotes). No expansion. `None` on an unclosed quote.
fn shell_words(s: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('"') | None, '\\') => {
                word.extend(chars.next());
                in_word = true;
            }
            (Some(_), c) => word.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                in_word = true;
            }
            (None, c) if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            (None, c) => {
                word.push(c);
                in_word = true;
            }
        }
    }
    if quote.is_some() {
        return None;
    }
    if in_word {
        words.push(word);
    }
    Some(words)
}

/// Setuid/setgid binaries (`/bin/ps`, `top`, `sudo`) behave differently in the
/// sandbox (#620): Seatbelt refuses to exec them (`EPERM`), and on Linux
/// `no_new_privs` makes the kernel ignore the bit, so they run unprivileged.
/// `None` when the command does not resolve or carries neither bit.
fn explain_setuid(cmd: &str) -> Option<ExecExplain> {
    use std::os::unix::fs::PermissionsExt as _;
    let path = if cmd.contains('/') {
        PathBuf::from(cmd)
    } else {
        crate::sandbox::which_binary(cmd)?
    };
    let mode = std::fs::metadata(&path).ok()?.permissions().mode();
    if mode & 0o6000 == 0 {
        return None;
    }
    Some(if cfg!(target_os = "macos") {
        ExecExplain {
            decision: Decision::Blocked,
            reason: format!(
                "{} is setuid/setgid, and setuid/setgid binaries cannot run under Seatbelt \
                 (exec fails with EPERM).",
                path.display()
            ),
            fix: Some(
                "use an alternative that is not setuid/setgid, or run the command outside cplt."
                    .to_string(),
            ),
            objection: None,
        }
    } else {
        ExecExplain {
            decision: Decision::Allowed,
            reason: format!(
                "{} is setuid/setgid. It runs, but without elevated privileges: the sandbox \
                 sets no_new_privs, so the kernel ignores the bit.",
                path.display()
            ),
            fix: None,
            objection: None,
        }
    })
}

/// Whether WSL would hand `cmd` to Windows. WSL decides by the `MZ` header, not
/// the name, so a Linux script on `/mnt/c` is not one. The name counts only
/// when there is no header to read.
fn is_windows_program(cmd: &str) -> bool {
    use std::io::Read as _;
    let mut path = PathBuf::from(cmd);
    if !cmd.contains('/') {
        path = crate::sandbox::which_binary(cmd).unwrap_or(path);
    }
    let path = path.canonicalize().unwrap_or(path);
    let mut magic = [0u8; 2];
    let read = crate::untrusted::open_untrusted(&path)
        .is_ok_and(|f| f.is_some_and(|mut f| f.read_exact(&mut magic).is_ok()));
    if read {
        magic == *b"MZ"
    } else {
        path.extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
    }
}

fn looks_like_tmp_path(cmd: &str) -> bool {
    cmd.starts_with("/tmp/") || cmd.starts_with("/private/tmp/") || cmd.starts_with("/var/tmp/")
}

// ── Report assembly & rendering ────────────────────────────────

/// One line item in a check report — a single probe or explained query.
#[derive(Debug, Clone, Serialize)]
pub struct CheckItem {
    /// Short human label, e.g. "read project dir".
    pub name: String,
    /// "filesystem" | "network" | "exec".
    pub category: String,
    /// The concrete target (path, `host:port`, or command).
    pub target: String,
    /// Ground-truth (probe) or policy (static) decision.
    pub decision: Decision,
    /// For the enforcement battery: what a working sandbox is expected to do.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<Decision>,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    /// Extra context (reachability, model-vs-probe mismatch, …).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl CheckItem {
    /// Did this item meet its expectation? `None` expectation ⇒ not graded.
    #[must_use]
    pub fn passed(&self) -> Option<bool> {
        self.expected.map(|e| e == self.decision)
    }
}

/// A full `cplt check` report.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub agent: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    pub platform: String,
    /// Whether every protection held (no expected block was allowed) and at
    /// least one was verified. An expected-allowed probe that was blocked does
    /// not clear this: that is a policy too strict, counted in `over_blocked`.
    pub enforcing: bool,
    /// Number of expected-BLOCKED protections that were actually blocked.
    pub verified: usize,
    /// Number of expected-ALLOWED probes that were blocked (policy too strict).
    pub over_blocked: usize,
    /// True for the bare enforcement battery (drives the verdict rendering).
    pub battery: bool,
    pub items: Vec<CheckItem>,
}

impl Report {
    /// Build a report from graded items, computing the enforcement verdict.
    #[must_use]
    pub fn new(
        agent: String,
        preset: Option<String>,
        battery: bool,
        items: Vec<CheckItem>,
    ) -> Self {
        let verified = items
            .iter()
            .filter(|i| i.expected == Some(Decision::Blocked) && i.decision == Decision::Blocked)
            .count();
        let is_over_blocked = |i: &CheckItem| {
            i.expected == Some(Decision::Allowed) && i.decision == Decision::Blocked
        };
        let over_blocked = items.iter().filter(|i| is_over_blocked(i)).count();
        // Enforcing iff every graded expectation held AND at least one protection
        // (an expected block) was verified. A blocked expected-allowed probe means
        // the policy is too strict, not that the sandbox leaks, so it does not
        // clear the verdict. An inconclusive graded probe does: nothing was
        // observed, so the battery cannot vouch for it.
        let all_graded_passed = items
            .iter()
            .all(|i| i.passed() != Some(false) || is_over_blocked(i));
        let enforcing = battery && all_graded_passed && verified >= 1;
        Report {
            agent,
            preset,
            platform: platform_name().to_string(),
            enforcing,
            verified,
            over_blocked,
            battery,
            items,
        }
    }

    /// Serialize the report as pretty JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }

    /// The process exit code: 0 when enforcing (or a targeted, non-battery
    /// query), non-zero when the battery could not confirm enforcement or an
    /// expected-allowed probe was blocked.
    #[must_use]
    pub fn exit_nonzero(&self) -> bool {
        self.battery && (!self.enforcing || self.over_blocked > 0)
    }

    /// Render a clean human-readable report.
    #[must_use]
    pub fn render(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();

        if self.battery {
            self.render_battery(&mut out);
        } else {
            for item in &self.items {
                render_targeted_item(&mut out, item);
            }
        }

        // Verdict line (battery only).
        if self.battery {
            let _ = writeln!(out);
            let mut suffix = format!("agent={}", self.agent);
            if let Some(p) = &self.preset {
                let _ = write!(suffix, " · preset={p}");
            }
            if self.enforcing && self.over_blocked > 0 {
                let _ = writeln!(
                    out,
                    "→ Sandbox is enforcing, but {} expected-allowed check(s) were blocked \
                     (policy too strict) · {}",
                    self.over_blocked, suffix
                );
            } else if self.enforcing {
                let _ = writeln!(
                    out,
                    "→ Sandbox is ENFORCING ({} protection{} verified) · {}",
                    self.verified,
                    if self.verified == 1 { "" } else { "s" },
                    suffix
                );
            } else {
                let _ = writeln!(
                    out,
                    "→ Sandbox is NOT ENFORCING. {} · {}",
                    self.failure_summary(),
                    suffix
                );
            }
        }
        out
    }

    fn render_battery(&self, out: &mut String) {
        use std::fmt::Write as _;
        for cat in ["filesystem", "network", "exec"] {
            let items: Vec<&CheckItem> = self.items.iter().filter(|i| i.category == cat).collect();
            if items.is_empty() {
                continue;
            }
            let _ = writeln!(out, "{}", cat_title(cat));
            for item in items {
                let sym = match item.passed() {
                    Some(true) => "✓",
                    Some(false) => "✗",
                    None => "·",
                };
                let mut line = format!("  {sym} {:<26} → {}", item.name, item.decision.as_str());
                if item.passed() == Some(false)
                    && let Some(exp) = item.expected
                {
                    let _ = write!(line, "  [expected {}]", exp.as_str());
                }
                if item.decision == Decision::Inconclusive
                    && let Some(note) = &item.note
                {
                    let _ = write!(line, "  ({note})");
                }
                let _ = writeln!(out, "{line}");
                if item.passed() == Some(false) {
                    let _ = writeln!(out, "      Reason: {}", item.reason);
                    if let Some(fix) = &item.fix {
                        let _ = writeln!(out, "      Fix: {fix}");
                    }
                }
            }
        }
    }

    fn failure_summary(&self) -> String {
        let mut reasons = Vec::new();
        let under = self
            .items
            .iter()
            .filter(|i| i.expected == Some(Decision::Blocked) && i.decision == Decision::Allowed)
            .count();
        if under > 0 {
            reasons.push(format!("{under} protection(s) did NOT block"));
        }
        if self.over_blocked > 0 {
            reasons.push(format!(
                "{} expected-allowed check(s) were blocked",
                self.over_blocked
            ));
        }
        let inconclusive = self
            .items
            .iter()
            .filter(|i| i.expected.is_some() && i.decision == Decision::Inconclusive)
            .count();
        if inconclusive > 0 {
            reasons.push(format!("{inconclusive} check(s) were inconclusive"));
        }
        if self.verified == 0 && reasons.is_empty() {
            reasons.push("no protection could be verified".to_string());
        }
        reasons.join("; ")
    }
}

fn render_targeted_item(out: &mut String, item: &CheckItem) {
    use std::fmt::Write as _;
    let _ = writeln!(out, "{}: {}", item.target, item.decision.as_str());
    let _ = writeln!(out, "  Reason: {}", item.reason);
    if let Some(note) = &item.note {
        let _ = writeln!(out, "  Note: {note}");
    }
    match &item.fix {
        Some(fix) => {
            let _ = writeln!(out, "  Fix: {fix}");
        }
        // No fix on a block means the model knows the block and it is
        // deliberate; "none needed" there read as a contradiction (#621). An
        // inconclusive probe observed nothing, so it gets no stock line; a fix
        // the model knows (it predicts BLOCKED) is still printed above.
        None => match item.decision {
            Decision::Allowed => {
                let _ = writeln!(out, "  Fix: none needed (intentional).");
            }
            Decision::Blocked => {
                let _ = writeln!(out, "  Fix: none, the block is intentional.");
            }
            Decision::Inconclusive => {}
        },
    }
}

fn cat_title(cat: &str) -> &'static str {
    match cat {
        "filesystem" => "Filesystem",
        "network" => "Network",
        "exec" => "Exec",
        _ => "Other",
    }
}

#[must_use]
fn platform_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos (Seatbelt)"
    } else if cfg!(target_os = "linux") {
        "linux (Landlock+seccomp)"
    } else {
        "unsupported"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{GhGuardPolicy, GitGuardPolicy};
    use crate::sandbox::{FsAccess, FsRule, LandlockPolicy};

    fn rule(path: &str, read: bool, write: bool, execute: bool) -> FsRule {
        FsRule {
            nofollow: false,
            path: PathBuf::from(path),
            access: FsAccess {
                read,
                write,
                execute,
                ioctl: false,
                create_dirs: false,
            },
        }
    }

    fn policy(rules: Vec<FsRule>) -> LandlockPolicy {
        LandlockPolicy {
            fs_rules: rules,
            net_rules: Vec::new(),
            bind_rules: Vec::new(),
            restrict_net_connect: true,
            restrict_net_bind: false,
            proxy_forced: false,
            home_dir: PathBuf::from("/home/u"),
            precreate_dirs: vec![],
            plain_file: None,
        }
    }

    /// A grant root named through a symlink (`/tmp` for `/private/tmp`)
    /// still covers the resolved path.
    #[cfg(unix)]
    #[test]
    fn writable_tree_over_matches_a_symlinked_root_in_canonical_form() {
        let tmp = tempfile::tempdir().unwrap();
        let t = std::fs::canonicalize(tmp.path()).unwrap();
        let real = t.join("private-tmp");
        std::fs::create_dir(&real).unwrap();
        let alias = t.join("tmp");
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let p = policy(vec![rule(alias.to_str().unwrap(), true, true, false)]);
        let home = t.join("home");
        assert_eq!(
            writable_tree_over(&p, &home, &real.join("x/s.json")),
            Some(real.clone())
        );
        assert_eq!(writable_tree_over(&p, &home, &t.join("other/s.json")), None);
    }

    #[test]
    fn gh_dir_writable_follows_links_into_a_writable_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let t = std::fs::canonicalize(tmp.path()).unwrap();
        let home = t.join("home");
        let project = t.join("project");
        let safe = home.join(".config/gh");
        std::fs::create_dir_all(project.join("gh")).unwrap();
        std::fs::create_dir_all(&safe).unwrap();
        let p = policy(vec![rule(project.to_str().unwrap(), true, true, false)]);
        assert_eq!(
            gh_dir_writable(&p, &home, std::slice::from_ref(&safe)),
            None
        );
        let inside = project.join("gh");
        assert_eq!(
            gh_dir_writable(&p, &home, &[safe.clone(), inside.clone()]),
            Some((inside, project.clone()))
        );
        // A link outside the tree whose target is inside it.
        let link = t.join("link-gh");
        std::os::unix::fs::symlink(project.join("gh"), &link).unwrap();
        assert_eq!(
            gh_dir_writable(&p, &home, std::slice::from_ref(&link)),
            Some((link, project.clone()))
        );
        // Not created yet, inside the tree.
        let later = project.join("later/gh");
        assert!(gh_dir_writable(&p, &home, &[later]).is_some());
    }

    /// #1112: a write rule on a file or subdir inside a credential dir makes
    /// the dir unsafe, matched by name, case variant and identity. A FIFO or a
    /// symlink planted as the granted file still counts: the rule is the grant.
    #[test]
    fn writable_on_or_under_catches_grants_inside_the_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let t = std::fs::canonicalize(tmp.path()).unwrap();
        let home = t.join("home");
        let login = home.join("Library/Application Support/nais");
        std::fs::create_dir_all(login.join("sub")).unwrap();
        let ask = |grant: &Path| {
            let p = policy(vec![rule(grant.to_str().unwrap(), true, true, false)]);
            writable_on_or_under(&p, &home, &login)
        };
        let file = login.join("config.yaml");
        assert_eq!(ask(&file), Some(file.clone()), "file grant");
        let sub = login.join("sub");
        assert_eq!(ask(&sub), Some(sub.clone()), "subdir grant");
        assert_eq!(ask(&home), Some(home.clone()), "grant over the dir");
        assert_eq!(ask(&t.join("elsewhere")), None, "unrelated grant");
        assert_eq!(
            ask(&home.join("Library/nais-other")),
            None,
            "sibling prefix"
        );
        // A read-only rule inside is not a write grant.
        let p = policy(vec![rule(file.to_str().unwrap(), true, false, false)]);
        assert_eq!(writable_on_or_under(&p, &home, &login), None);

        // Planted entries: a FIFO and a symlink as the granted file.
        let fifo = login.join("fifo");
        crate::untrusted::tests::mkfifo(&fifo);
        assert_eq!(ask(&fifo), Some(fifo.clone()), "fifo grant");
        let link = login.join("link");
        std::os::unix::fs::symlink(t.join("elsewhere"), &link).unwrap();
        assert_eq!(ask(&link), Some(link.clone()), "symlink grant");

        // A symlinked spelling of the dir is caught by identity.
        let alias = t.join("alias");
        std::os::unix::fs::symlink(&login, &alias).unwrap();
        let via = alias.join("config.yaml");
        assert_eq!(ask(&via), Some(via.clone()), "symlinked spelling");

        // A case variant: by name on macOS, by identity where the volume
        // folds case.
        let upper = home.join("Library/Application Support/NAIS/config.yaml");
        if cfg!(target_os = "macos") || std::fs::metadata(upper.parent().unwrap()).is_ok() {
            assert_eq!(ask(&upper), Some(upper.clone()), "case variant");
        }
    }

    /// #385 F04: a list file outside every writable tree is still the agent's
    /// to redirect when a directory or symlink on the way to it is writable.
    #[cfg(unix)]
    #[test]
    fn writable_tree_on_path_catches_a_writable_entry_on_the_way() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let t = std::fs::canonicalize(tmp.path()).unwrap();
        let (proj, safe, other) = (t.join("proj"), t.join("safe"), t.join("other"));
        for d in [&proj, &safe, &other] {
            std::fs::create_dir(d).unwrap();
        }
        std::fs::write(safe.join("allowed.txt"), "x\n").unwrap();
        // A link inside the writable project that points out of it.
        symlink(&safe, proj.join("lists")).unwrap();
        // A chain that only passes through the project: other/hop -> proj/hop2 -> safe.
        symlink(proj.join("hop2"), other.join("hop")).unwrap();
        symlink(&safe, proj.join("hop2")).unwrap();

        let p = policy(vec![rule(proj.to_str().unwrap(), true, true, false)]);
        let home = t.join("home");
        let ask = |path: &Path| writable_tree_on_path(&p, &home, path);

        assert_eq!(ask(&safe.join("allowed.txt")), None);
        assert_eq!(
            ask(&proj.join("lists/allowed.txt")),
            Some((proj.join("lists"), proj.clone()))
        );
        assert_eq!(
            ask(&other.join("hop/allowed.txt")),
            Some((proj.join("hop2"), proj.clone()))
        );

        // `..` after a symlink is taken from where the link leads, as the
        // kernel does: other/up -> proj/sub, so other/up/../../safe passes
        // through proj/sub. Read lexically it would never touch proj.
        std::fs::create_dir(proj.join("sub")).unwrap();
        symlink(proj.join("sub"), other.join("up")).unwrap();
        assert_eq!(
            ask(&other.join("up/../../safe/allowed.txt")),
            Some((proj.join("sub"), proj.clone()))
        );

        // A relative target resolves against the link's own directory:
        // other/rel -> ../proj/hop2, which is itself a link out to safe.
        symlink("../proj/hop2", other.join("rel")).unwrap();
        assert_eq!(
            ask(&other.join("rel/allowed.txt")),
            Some((proj.join("hop2"), proj.clone()))
        );

        // A symlink loop ends once the hop budget runs out, in or out of a
        // writable tree.
        symlink("b", other.join("a")).unwrap();
        symlink("a", other.join("b")).unwrap();
        assert_eq!(ask(&other.join("a/allowed.txt")), None);
        symlink("lb", proj.join("la")).unwrap();
        symlink("la", proj.join("lb")).unwrap();
        assert!(ask(&proj.join("la/allowed.txt")).is_some());

        // A missing component is walked lexically from there on: the file an
        // agent could create at that path is the one named.
        assert_eq!(ask(&safe.join("missing/allowed.txt")), None);
        assert_eq!(
            ask(&proj.join("missing/allowed.txt")),
            Some((proj.join("missing/allowed.txt"), proj.clone()))
        );
    }

    // ── explain_path ──

    #[test]
    fn project_dir_is_read_write() {
        let home = Path::new("/home/u");
        let proj = Path::new("/home/u/proj");
        let p = policy(vec![rule("/home/u/proj", true, true, true)]);
        let e = explain_path(&p, home, proj, Path::new("/home/u/proj/build/out"));
        assert_eq!(e.read_decision(), Decision::Allowed);
        assert_eq!(e.write_decision(), Decision::Allowed);
        assert!(e.reason.contains("project-dir"));
        assert!(e.fix.is_none());
    }

    #[test]
    fn ssh_key_is_blocked_credential() {
        let home = Path::new("/home/u");
        let proj = Path::new("/home/u/proj");
        // No rule grants ~/.ssh — deny by default.
        let p = policy(vec![rule("/home/u/proj", true, true, true)]);
        let e = explain_path(&p, home, proj, Path::new("/home/u/.ssh/id_rsa"));
        assert_eq!(e.read_decision(), Decision::Blocked);
        assert!(e.credential);
        assert!(e.reason.contains("credential"));
        // Intentional — no fix recommended.
        assert!(e.fix.is_none());
    }

    #[test]
    fn aws_dir_is_credential() {
        let home = Path::new("/home/u");
        assert!(is_credential_path(
            home,
            Path::new("/home/u/.aws/credentials")
        ));
        assert!(is_credential_path(home, Path::new("/home/u/.ssh")));
        assert!(is_credential_path(home, Path::new("/home/u/.netrc")));
        assert!(!is_credential_path(home, Path::new("/home/u/proj/src")));
    }

    #[test]
    fn unlisted_path_is_blocked_with_fix() {
        let home = Path::new("/home/u");
        let proj = Path::new("/home/u/proj");
        let p = policy(vec![rule("/home/u/proj", true, true, true)]);
        let e = explain_path(&p, home, proj, Path::new("/opt/other"));
        assert_eq!(e.read_decision(), Decision::Blocked);
        assert!(!e.credential);
        let fix = e.fix.as_deref().unwrap();
        assert!(fix.contains("--allow-read"));
        // The two grants named first do not cover the case they look like they
        // cover: `--allow-write` is deliberately non-executable, so a reader who
        // follows it for another repository gets editable files and a build that
        // still will not run. The narrow remedy has to be in the same sentence.
        assert!(
            fix.contains("--repo-dir") && fix.contains("not executable"),
            "the fix must name the remedy that actually works for a repository: {fix}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_tool_read_dirs_are_explained_as_allowed() {
        let home = Path::new("/Users/u");
        let proj = Path::new("/Users/u/proj");
        let p = policy(vec![rule("/Users/u/proj", true, true, true)]);
        let e = explain_path(
            &p,
            home,
            proj,
            Path::new("/Library/Java/JavaVirtualMachines/temurin-25.jdk/Contents/Home/bin/java"),
        );
        assert_eq!(e.read_decision(), Decision::Allowed);
        assert_eq!(e.write_decision(), Decision::Blocked);
        assert!(e.execute);
        assert_eq!(
            e.matched_rule.as_deref(),
            Some("/Library/Java/JavaVirtualMachines")
        );
        assert!(e.fix.is_none());
    }

    // ── explain_domain ──

    fn net_policy(allowed: &[&str], blocked: &[&str], ports: &[u16]) -> NetPolicy {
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
    fn allowed_domain_is_allowed() {
        let np = net_policy(&["github.com"], &[], &[443]);
        let e = explain_domain(&np, "github.com", 443, true, false);
        assert_eq!(e.decision, Decision::Allowed);
        assert_eq!(e.status, "ALLOWED");
    }

    #[test]
    fn unknown_domain_blocked_by_allowlist() {
        let np = net_policy(&["github.com"], &[], &[443]);
        let e = explain_domain(&np, "evil.example", 443, true, false);
        assert_eq!(e.decision, Decision::Blocked);
        assert_eq!(e.status, "BLOCKED-ALLOWLIST");
        assert!(e.fix.as_deref().unwrap().contains("allowed_domains"));
    }

    #[test]
    fn metadata_ip_blocked_private() {
        // Empty allowlist ⇒ allow-all, so the SSRF guard is what blocks it.
        let np = net_policy(&[], &[], &[443]);
        let e = explain_domain(&np, "169.254.169.254", 443, true, false);
        assert_eq!(e.decision, Decision::Blocked);
        assert_eq!(e.status, "BLOCKED-PRIVATE");
    }

    #[test]
    fn bad_port_blocked() {
        let np = net_policy(&[], &[], &[443]);
        let e = explain_domain(&np, "github.com", 22, true, false);
        assert_eq!(e.decision, Decision::Blocked);
        assert_eq!(e.status, "BLOCKED-PORT");
    }

    #[test]
    fn loopback_port_fix_names_allow_localhost() {
        // --allow-port 6969 does not reach a local listener on 6969; only
        // --allow-localhost 6969 does. The fix must not send users to the
        // flag that opens remote egress and still fails.
        let np = net_policy(&[], &[], &[443]);
        for host in ["127.0.0.1", "localhost", "[::1]"] {
            let e = explain_domain(&np, host, 6969, true, false);
            assert_eq!(e.status, "BLOCKED-PORT");
            let fix = e.fix.as_deref().unwrap();
            assert!(
                fix.contains("--allow-localhost 6969") && !fix.contains("--allow-port"),
                "{host}: {fix}"
            );
        }
        let e = explain_domain(&np, "github.com", 6969, true, false);
        assert!(e.fix.as_deref().unwrap().contains("--allow-port 6969"));

        // An allowed port with an active allowlist (strict mode) reaches the
        // allowlist gate, and a plain allowed port reaches the private gate.
        // Neither allowed_domains nor a private-domain grant opens loopback.
        let mut strict = net_policy(&["github.com"], &[], &[443]);
        strict.allowlist_active = true;
        for (np, status) in [
            (strict, "BLOCKED-ALLOWLIST"),
            (net_policy(&[], &[], &[443]), "BLOCKED-PRIVATE"),
        ] {
            let e = explain_domain(&np, "localhost", 443, true, false);
            assert_eq!(e.status, status);
            let fix = e.fix.as_deref().unwrap();
            assert!(
                fix.contains("--allow-localhost 443") && !fix.contains("allowed_domains"),
                "{status}: {fix}"
            );
        }
    }

    /// #674: under proxy.forced the launch ignores allow_localhost_any (#53),
    /// so the localhost fix must not send the user to it, and must say why.
    #[test]
    fn loopback_fix_under_proxy_forced_does_not_offer_localhost_any() {
        let np = net_policy(&[], &[], &[443]);
        let lo = |_: &str, p: u16| vec![std::net::SocketAddr::from(([127, 0, 0, 1], p))];
        for forced in [false, true] {
            let direct = explain_domain(&np, "localhost", 6969, true, forced);
            let alias = explain_domain_resolved(&np, "127.0.0.1.nip.io", 6969, true, forced, lo);
            for e in [direct, alias] {
                let fix = e.fix.as_deref().unwrap();
                assert!(fix.contains("--allow-localhost 6969"), "{fix}");
                assert_eq!(fix.contains("--allow-localhost-any"), !forced, "{fix}");
                assert_eq!(
                    fix.contains("no effect under proxy.forced"),
                    forced,
                    "{fix}"
                );
            }
        }
    }

    /// #645: a name that resolves to loopback (`127.0.0.1.nip.io`) is blocked
    /// before DNS, where the proxy cannot know it is loopback. The fix must
    /// name the localhost opt-in, and must say the gate still applies to the
    /// name, because the live proxy refuses `127.0.0.1.nip.io:6969` with
    /// `--allow-localhost 6969` alone (BLOCKED-PORT) and connects only with
    /// `--allow-port 6969` added. The stub resolver keeps this off the network.
    #[test]
    fn loopback_alias_fix_names_allow_localhost_and_the_gate() {
        let lo = |_: &str, p: u16| vec![std::net::SocketAddr::from(([127, 0, 0, 1], p))];
        let alias = "127.0.0.1.nip.io";

        let mut optin = net_policy(&[], &[], &[443]);
        optin.allow_localhost_ports = vec![6969];
        for np in [net_policy(&[], &[], &[443]), optin] {
            let e = explain_domain_resolved(&np, alias, 6969, true, false, lo);
            assert_eq!(e.status, "BLOCKED-PORT", "the proxy blocks it too");
            let fix = e.fix.as_deref().unwrap();
            assert!(fix.contains("--allow-localhost 6969"), "{fix}");
            assert!(fix.contains("localhost:6969"), "{fix}");
            assert!(fix.contains("--allow-port 6969"), "{fix}");
            assert!(e.reason.contains("resolves to loopback"), "{}", e.reason);
        }

        let mut strict = net_policy(&["github.com"], &[], &[443]);
        strict.allowlist_active = true;
        let e = explain_domain_resolved(&strict, alias, 443, true, false, lo);
        assert_eq!(e.status, "BLOCKED-ALLOWLIST");
        let fix = e.fix.as_deref().unwrap();
        assert!(fix.contains("--allow-localhost 443"), "{fix}");
        assert!(fix.contains("127.0.0.1.nip.io in allowed_domains"), "{fix}");

        // A name that resolves elsewhere keeps the generic advice, and the
        // resolver is not consulted for a loopback literal or a non-DNS block.
        let public = |_: &str, p: u16| vec![std::net::SocketAddr::from(([1, 1, 1, 1], p))];
        let np = net_policy(&[], &[], &[443]);
        let e = explain_domain_resolved(&np, "example.org", 6969, true, false, public);
        assert!(!e.fix.as_deref().unwrap().contains("--allow-localhost"));
        let unreachable = |_: &str, _: u16| -> Vec<std::net::SocketAddr> { panic!("resolved") };
        let _ = explain_domain_resolved(&np, "localhost", 6969, true, false, unreachable);
        let _ = explain_domain_resolved(&np, alias, 443, true, false, unreachable);
    }

    #[test]
    fn proxy_disabled_is_not_filtered() {
        let np = net_policy(&[], &[], &[443]);
        let e = explain_domain(&np, "anything.example", 443, false, false);
        assert_eq!(e.decision, Decision::Allowed);
        assert_eq!(e.status, "NO-PROXY");
    }

    #[test]
    fn builtin_blocklist_host_names_the_builtin_list() {
        // webhook.site ships in blocked-domains.txt; put it in the policy's
        // blocked_domains too (as the merged built-in ∪ user list would) so
        // classify_connect actually returns Blocked for it.
        let np = net_policy(&[], &["webhook.site"], &[443]);
        let e = explain_domain(&np, "webhook.site", 443, true, false);
        assert_eq!(e.decision, Decision::Blocked);
        assert_eq!(e.status, "BLOCKED");
        assert!(
            e.reason.contains("built-in blocklist"),
            "reason must attribute the block to the built-in list: {}",
            e.reason
        );
        let fix = e.fix.as_deref().unwrap();
        assert!(
            fix.contains("no per-host exemption") && fix.contains("HTTPS_PROXY"),
            "fix must say there is no per-host exemption and warn about clients \
             bypassing HTTPS_PROXY outside proxy-forced mode: {fix}"
        );
    }

    #[test]
    fn user_file_blocklist_host_points_at_the_users_file() {
        // example.org is not in blocked-domains.txt, so it can only be here
        // via the user's --blocked-domains file / subscription.
        let np = net_policy(&[], &["example.org"], &[443]);
        let e = explain_domain(&np, "example.org", 443, true, false);
        assert_eq!(e.decision, Decision::Blocked);
        assert_eq!(e.status, "BLOCKED");
        assert!(
            e.reason.contains("--blocked-domains"),
            "reason must point at the user's blocklist file: {}",
            e.reason
        );
    }

    // ── explain_exec ──

    fn exec_ctx<'a>(
        gh: &'a GhGuardPolicy,
        git: &'a GitGuardPolicy,
        allow_docker: bool,
    ) -> ExecContext<'a> {
        // The tests construct directly because they assert on policy shape
        // rather than on a checkout — but they are inside this module, which is
        // what keeps `for_launch` the only way in from anywhere else.
        ExecContext {
            allow_docker,
            allow_rootless_docker: false,
            allow_tmp_exec: false,
            gh_guard: gh,
            git_guard: git,
            project_dir: Path::new("/home/u/proj"),
            repo_facts: crate::gh_proxy::RepoFacts::default(),
            repo_scope: Vec::new(),
            scratch_dir: true,
            wsl_interop_hidden: false,
        }
    }

    #[test]
    fn review_extension_check_exec_uses_configured_names() {
        let gh = GhGuardPolicy {
            enabled: true,
            allow_extensions: vec!["dash".to_string()],
            ..GhGuardPolicy::default()
        };
        let git = GitGuardPolicy::default();
        let mut ctx = exec_ctx(&gh, &git, false);
        for scope in [Vec::new(), vec!["o/r".to_string()]] {
            ctx.repo_scope = scope;
            let explain = |selector: &str, extension: &str| {
                explain_exec(&["gh", "-R", selector, extension].map(str::to_string), &ctx)
            };
            assert_eq!(explain("o/r", "dash").decision, Decision::Allowed);
            let invalid = explain("invalid", "dash");
            assert_eq!(invalid.decision, Decision::Blocked);
            assert!(
                invalid.reason.contains("Invalid -R/--repo"),
                "{}",
                invalid.reason
            );
            assert_eq!(explain("o/r", "other").decision, Decision::Blocked);
        }
    }

    #[test]
    fn docker_blocked_without_allow() {
        let gh = GhGuardPolicy::default();
        let git = GitGuardPolicy::default();
        let ctx = exec_ctx(&gh, &git, false);
        let e = explain_exec(&["docker".into(), "ps".into()], &ctx);
        assert_eq!(e.decision, Decision::Blocked);
        assert!(e.fix.as_deref().unwrap().contains("--allow-docker"));
    }

    #[test]
    fn docker_allowed_under_rootless_docker() {
        let gh = GhGuardPolicy::default();
        let git = GitGuardPolicy::default();
        let mut ctx = exec_ctx(&gh, &git, false);
        ctx.allow_rootless_docker = true;
        let e = explain_exec(&["docker".into(), "ps".into()], &ctx);
        assert_eq!(e.decision, Decision::Allowed);
        assert!(e.reason.contains("allow_rootless_docker"));
    }

    #[test]
    fn npx_names_the_cache_exec_rule_and_the_fix() {
        let gh = GhGuardPolicy::default();
        let git = GitGuardPolicy::default();
        let ctx = exec_ctx(&gh, &git, false);
        for argv in [
            &["npx", "cowsay"][..],
            &["npm", "exec", "cowsay"],
            &["npm", "x"],
            &["npm", "--silent", "x", "cowsay"],
            &["npm", "--prefix", "./app", "exec", "cowsay"],
            &["npm", "--prefix=./app", "exec", "cowsay"],
        ] {
            let argv: Vec<String> = argv.iter().map(|s| (*s).to_string()).collect();
            let e = explain_exec(&argv, &ctx);
            assert!(e.reason.contains("~/.npm/_npx"), "{argv:?}");
            assert!(e.fix.as_deref().unwrap().contains("npm/_npx"), "{argv:?}");
        }
        for argv in [
            &["npm", "install"][..],
            &["npm", "--prefix", "x", "install"],
        ] {
            let argv: Vec<String> = argv.iter().map(|s| (*s).to_string()).collect();
            let e = explain_exec(&argv, &ctx);
            assert!(e.reason.starts_with("not specifically gated"), "{argv:?}");
        }
    }

    #[test]
    fn docker_allowed_with_flag() {
        let gh = GhGuardPolicy::default();
        let git = GitGuardPolicy::default();
        let ctx = exec_ctx(&gh, &git, true);
        let e = explain_exec(&["/usr/bin/docker".into(), "ps".into()], &ctx);
        assert_eq!(e.decision, Decision::Allowed);
    }

    #[test]
    fn git_push_blocked_when_guard_enabled() {
        let gh = GhGuardPolicy::default();
        let git = GitGuardPolicy {
            enabled: true,
            ..GitGuardPolicy::default()
        };
        let ctx = exec_ctx(&gh, &git, false);
        let e = explain_exec(
            &["git".into(), "push".into(), "origin".into(), "main".into()],
            &ctx,
        );
        assert_eq!(e.decision, Decision::Blocked);
    }

    /// `cplt check exec "gh pr merge 1"` (one quoted word) must get the verdict
    /// `cplt exec` gives, not "not specifically gated" (navikt/copilot#1348).
    #[test]
    fn a_quoted_command_is_judged_like_the_unquoted_one() {
        let gh = GhGuardPolicy {
            enabled: true,
            ..GhGuardPolicy::default()
        };
        let git = GitGuardPolicy {
            enabled: true,
            ..GitGuardPolicy::default()
        };
        let ctx = exec_ctx(&gh, &git, false);
        for cmd in ["git push origin main", "gh pr merge 1"] {
            let e = explain_exec(&[cmd.into()], &ctx);
            assert_eq!(e.decision, Decision::Blocked, "{cmd}");
        }
        // Quotes are honoured like the shell does: a quoted `main` is still
        // `main`, and `-C "a dir"` is one word. Needs a real repository (with
        // a space in its path): the default-branch arm fails closed without one.
        if let Some(git) = crate::git::trusted_git() {
            let tmp = tempfile::tempdir().unwrap();
            let repo = tmp.path().join("repo copy");
            std::fs::create_dir(&repo).unwrap();
            #[allow(clippy::disallowed_methods)] // `git` is trusted_git(), not a bare name
            let run = |args: &[&str]| {
                let ok = std::process::Command::new(git)
                    .args(args)
                    .current_dir(&repo)
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .output()
                    .is_ok_and(|o| o.status.success());
                assert!(ok, "git {args:?}");
            };
            run(&["init", "-q"]);
            run(&["symbolic-ref", "HEAD", "refs/heads/feat"]);
            run(&[
                "-c",
                "user.email=t@e",
                "-c",
                "user.name=t",
                "commit",
                "--allow-empty",
                "-qm",
                "i",
            ]);
            run(&["branch", "main"]);
            run(&["remote", "add", "origin", "https://github.com/o/o.git"]);
            run(&[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/main",
            ]);
            let only = GitGuardPolicy {
                enabled: true,
                protect_default_branch_only: true,
                ..GitGuardPolicy::default()
            };
            let mut only_ctx = exec_ctx(&gh, &only, false);
            only_ctx.repo_facts = crate::gh_proxy::capture_repo_facts(git, &repo);
            let dir = repo.display();
            for push in ["HEAD:main", "HEAD:'main'", "\"HEAD:main\"", "feat:\"main\""] {
                let cmd = format!("git -C \"{dir}\" push origin {push}");
                let e = explain_exec(std::slice::from_ref(&cmd), &only_ctx);
                assert_eq!(e.decision, Decision::Blocked, "{cmd}");
            }
            let cmd = format!("git -C '{dir}' push origin HEAD:'feat'");
            let e = explain_exec(&[cmd], &only_ctx);
            assert_eq!(
                e.decision,
                Decision::Allowed,
                "a quoted feature push must be allowed"
            );
        }
        let e = explain_exec(&["git push origin 'main".into()], &ctx);
        assert_eq!(
            e.decision,
            Decision::Inconclusive,
            "an unterminated quote is inconclusive"
        );
        assert_eq!(
            shell_words(r#"a 'b c' "d\"e" f\ g ''"#).unwrap(),
            ["a", "b c", "d\"e", "f g", ""]
        );
        // A shell wrapping the push: exec decides at run time, and says so,
        // also when the git sits next to a shell operator.
        for script in ["git push origin main", "cd repo&&git push origin main"] {
            let e = explain_exec(&["sh".into(), "-c".into(), script.into()], &ctx);
            assert_eq!(e.decision, Decision::Allowed);
            assert!(
                e.reason.contains("passes through the guards when it runs"),
                "{script}"
            );
        }
        let e = explain_exec(&["node".into(), "app.js".into()], &ctx);
        assert!(
            !e.reason.contains("guards when it runs"),
            "a plain node run is not a shell wrapper"
        );
    }

    #[test]
    fn git_status_allowed() {
        let gh = GhGuardPolicy::default();
        let git = GitGuardPolicy {
            enabled: true,
            ..GitGuardPolicy::default()
        };
        let ctx = exec_ctx(&gh, &git, false);
        let e = explain_exec(&["git".into(), "status".into()], &ctx);
        assert_eq!(e.decision, Decision::Allowed);
    }

    #[test]
    fn generic_command_runs() {
        let gh = GhGuardPolicy::default();
        let git = GitGuardPolicy::default();
        let ctx = exec_ctx(&gh, &git, false);
        let e = explain_exec(&["node".into(), "app.js".into()], &ctx);
        assert_eq!(e.decision, Decision::Allowed);
    }

    /// The launch serves `gh auth token` from the file cplt wrote at startup
    /// rather than running the real `gh`, so reporting the block the policy
    /// would otherwise imply is wrong (#440).
    #[test]
    fn gh_auth_token_is_served_not_blocked() {
        // The interception only exists when the guard runs: with it off there
        // is no shim, and the real `gh` handles the command.
        let gh = GhGuardPolicy {
            enabled: true,
            ..GhGuardPolicy::default()
        };
        let git = GitGuardPolicy::default();
        assert!(
            gh.block_auth_token,
            "the interception is on by default; this test means nothing otherwise"
        );
        let ctx = exec_ctx(&gh, &git, false);

        let e = explain_exec(&["gh".into(), "auth".into(), "token".into()], &ctx);
        assert_eq!(e.decision, Decision::Allowed);
        // The message does not interpolate `e.reason`: CodeQL traces this
        // branch's string back through the guard plumbing and reports it as
        // cleartext logging of sensitive information. It is a fixed
        // explanation, not a token, so the alert is wrong — but the assertion
        // reads fine without it, and arguing with the scanner is worth less
        // than the two words of diagnostic it costs.
        assert!(
            e.reason.contains("served from the token file"),
            "the explanation must say where the token comes from"
        );

        // Another `gh auth` subcommand is not the intercepted one.
        let other = explain_exec(&["gh".into(), "auth".into(), "status".into()], &ctx);
        assert_ne!(
            other.reason, e.reason,
            "only `auth token` is served from the file"
        );
    }

    /// Three states, and `decision` can express two. A consumer counting what
    /// block mode would stop needs the third without parsing prose (#441).
    #[test]
    fn warn_mode_marks_the_objection_structurally() {
        let gh = GhGuardPolicy::default();
        let git = GitGuardPolicy {
            enabled: true,
            mode: crate::config::EnforcementMode::Warn,
            ..GitGuardPolicy::default()
        };
        let ctx = exec_ctx(&gh, &git, false);

        let objected = explain_exec(
            &["git".into(), "push".into(), "origin".into(), "main".into()],
            &ctx,
        );
        assert_eq!(objected.decision, Decision::Allowed, "warn mode runs it");
        assert!(
            objected.objection.is_some(),
            "but the policy objected, and that must be recoverable without \
             reading the reason text"
        );

        // A command nothing objects to must not carry one, or the field says
        // nothing.
        let clean = explain_exec(&["node".into(), "app.js".into()], &ctx);
        assert_eq!(clean.decision, Decision::Allowed);
        assert!(clean.objection.is_none());
    }

    /// A guard that writes its own remedy must have it reach the reader. The
    /// generic fix is the fallback, not the default — `check exec` used to show
    /// only the first line and drop everything the guard said after it.
    #[test]
    fn a_refusal_carries_the_guards_own_guidance() {
        use crate::config::EnforcementMode;
        let refusal = crate::gh_proxy::Refusal {
            headline: "'gh api' targets 'other/repo'.".to_string(),
            guidance: "Reason: token exfiltration prevention.\n\
                       Allowed gh commands already authenticate through the gh guard."
                .to_string(),
            agent_note: &["Please make a note of this for the human operator."],
        };
        let out = refusal_decision(EnforcementMode::Block, &refusal, "generic", "gh");
        assert_eq!(
            out.reason,
            "⚠️ BLOCKED by sandbox: 'gh api' targets 'other/repo'."
        );
        let fix = out.fix.expect("a blocked verdict carries a fix");
        assert_eq!(
            fix,
            "Reason: token exfiltration prevention. Allowed gh commands already authenticate through the gh guard.",
            "the guard's guidance, flattened to one line, and nothing addressed to the agent"
        );

        let bare = crate::gh_proxy::Refusal {
            guidance: String::new(),
            ..refusal.clone()
        };
        let out = refusal_decision(EnforcementMode::Block, &bare, "generic", "gh");
        assert_eq!(
            out.fix.as_deref(),
            Some("generic"),
            "a refusal with nothing beyond the headline falls back to the generic fix"
        );

        // Warn mode reports the headline as the objection, without the banner
        // that would contradict ALLOWED.
        let out = refusal_decision(EnforcementMode::Warn, &refusal, "generic", "gh");
        assert_eq!(out.decision, Decision::Allowed);
        assert_eq!(
            out.objection.as_deref(),
            Some("'gh api' targets 'other/repo'.")
        );
        assert!(!out.reason.contains("BLOCKED"), "{}", out.reason);
    }

    // ── Report verdict & JSON ──

    fn blocked_item(name: &str) -> CheckItem {
        CheckItem {
            name: name.to_string(),
            category: "filesystem".to_string(),
            target: name.to_string(),
            decision: Decision::Blocked,
            expected: Some(Decision::Blocked),
            reason: "r".to_string(),
            fix: None,
            note: None,
        }
    }

    fn allowed_item(name: &str) -> CheckItem {
        CheckItem {
            name: name.to_string(),
            category: "filesystem".to_string(),
            target: name.to_string(),
            decision: Decision::Allowed,
            expected: Some(Decision::Allowed),
            reason: "r".to_string(),
            fix: None,
            note: None,
        }
    }

    #[test]
    fn enforcing_when_all_expectations_met() {
        let items = vec![allowed_item("proj"), blocked_item("ssh")];
        let r = Report::new("copilot".into(), Some("strict".into()), true, items);
        assert!(r.enforcing);
        assert_eq!(r.verified, 1);
        assert!(!r.exit_nonzero());
        assert!(r.render().contains("ENFORCING"));
    }

    #[test]
    fn not_enforcing_when_protection_leaks() {
        let mut leak = blocked_item("ssh");
        leak.decision = Decision::Allowed; // protection failed to block
        let r = Report::new(
            "copilot".into(),
            None,
            true,
            vec![allowed_item("proj"), leak],
        );
        assert!(!r.enforcing);
        assert_eq!(r.over_blocked, 0);
        assert!(r.exit_nonzero());
        assert!(
            r.render()
                .contains("NOT ENFORCING. 1 protection(s) did NOT block")
        );
    }

    fn over_blocked_item() -> CheckItem {
        let mut item = allowed_item("reach githubcopilot.com");
        item.decision = Decision::Blocked;
        item.reason = "not on the allowlist".to_string();
        item.fix = Some("add it to allow_domains".to_string());
        item
    }

    #[test]
    fn over_block_only_is_enforcing_but_too_strict() {
        let r = Report::new(
            "copilot".into(),
            None,
            true,
            vec![over_blocked_item(), blocked_item("ssh")],
        );
        assert!(r.enforcing, "a too-strict policy still enforces");
        assert_eq!(r.over_blocked, 1);
        assert!(r.exit_nonzero(), "over-blocking still fails CI");
        let out = r.render();
        assert!(!out.contains("NOT ENFORCING"), "{out}");
        assert!(
            out.contains("Sandbox is enforcing, but 1 expected-allowed check(s) were blocked (policy too strict)"),
            "{out}"
        );
        assert!(r.to_json().contains("\"over_blocked\": 1"));
    }

    #[test]
    fn under_block_wins_over_over_block() {
        let mut leak = blocked_item("ssh");
        leak.decision = Decision::Allowed;
        let r = Report::new(
            "copilot".into(),
            None,
            true,
            vec![over_blocked_item(), leak, blocked_item("metadata")],
        );
        assert!(!r.enforcing);
        assert_eq!(r.over_blocked, 1);
        let out = r.render();
        assert!(
            out.contains("NOT ENFORCING. 1 protection(s) did NOT block; 1 expected-allowed"),
            "{out}"
        );
    }

    #[test]
    fn inconclusive_allowed_probe_is_not_over_blocked() {
        let mut unsure = allowed_item("reach githubcopilot.com");
        unsure.decision = Decision::Inconclusive;
        let r = Report::new(
            "copilot".into(),
            None,
            true,
            vec![unsure, blocked_item("ssh")],
        );
        assert_eq!(r.over_blocked, 0);
        assert!(!r.enforcing, "an unobserved probe cannot be vouched for");
        assert!(r.exit_nonzero());
        let out = r.render();
        assert!(!out.contains("too strict"), "{out}");
        assert!(
            out.contains("NOT ENFORCING. 1 check(s) were inconclusive"),
            "{out}"
        );
    }

    #[test]
    fn failed_probe_shows_reason_and_fix() {
        let r = Report::new(
            "copilot".into(),
            None,
            true,
            vec![over_blocked_item(), blocked_item("ssh")],
        );
        let out = r.render();
        assert!(out.contains("      Reason: not on the allowlist"), "{out}");
        assert!(out.contains("      Fix: add it to allow_domains"), "{out}");
        // Passing probes stay one line.
        assert_eq!(out.matches("Reason:").count(), 1, "{out}");
    }

    #[test]
    fn json_shape_has_fields() {
        let r = Report::new("copilot".into(), None, true, vec![blocked_item("ssh")]);
        let j = r.to_json();
        assert!(j.contains("\"enforcing\""));
        assert!(j.contains("\"verified\""));
        assert!(j.contains("\"over_blocked\": 0"));
        assert!(j.contains("\"items\""));
        assert!(j.contains("\"decision\": \"blocked\""));
    }

    /// #620: a setuid binary cannot exec under Seatbelt and runs unprivileged
    /// under Linux's no_new_privs; a plain binary stays generic.
    #[test]
    fn setuid_binary_reported_per_platform() {
        use std::os::unix::fs::PermissionsExt as _;
        let gh = GhGuardPolicy::default();
        let git = GitGuardPolicy::default();
        let ctx = exec_ctx(&gh, &git, false);
        let target = concat!(env!("CARGO_MANIFEST_DIR"), "/target");
        std::fs::create_dir_all(target).unwrap();
        // Not /tmp: the tmp-exec rule would block the plain binary on Linux.
        let dir = tempfile::tempdir_in(target).unwrap();
        let bin = dir.path().join("tool");
        std::fs::write(&bin, "#!/bin/sh\n").unwrap();

        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let e = explain_exec(&[bin.display().to_string()], &ctx);
        assert_eq!(e.decision, Decision::Allowed);
        assert!(
            e.reason.starts_with("not specifically gated"),
            "unexpected reason"
        );

        for mode in [0o4755, 0o2755] {
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(mode)).unwrap();
            let e = explain_exec(&[bin.display().to_string()], &ctx);
            if cfg!(target_os = "macos") {
                assert_eq!(e.decision, Decision::Blocked, "mode {mode:o}");
                assert!(e.reason.contains("Seatbelt"), "unexpected reason");
                assert!(e.fix.as_deref().unwrap().contains("outside cplt"));
            } else {
                assert_eq!(e.decision, Decision::Allowed, "mode {mode:o}");
                assert!(
                    e.reason.contains("without elevated privileges"),
                    "unexpected reason"
                );
            }
        }

        // A guarded name does not skip the setuid check on macOS: Seatbelt
        // refuses the exec before the git guard ever sees it.
        let git_bin = dir.path().join("git");
        std::fs::write(&git_bin, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&git_bin, std::fs::Permissions::from_mode(0o4755)).unwrap();
        let e = explain_exec(&[git_bin.display().to_string(), "status".into()], &ctx);
        if cfg!(target_os = "macos") {
            assert_eq!(e.decision, Decision::Blocked, "unexpected reason");
            assert!(e.reason.contains("Seatbelt"), "unexpected reason");
        } else {
            assert!(!e.reason.contains("Seatbelt"), "unexpected reason");
        }
    }

    /// #1381: a Windows program cannot start while bubblewrap hides the WSL
    /// interop socket. Its header decides, so a Linux program stays allowed.
    #[test]
    fn windows_program_is_blocked_only_while_interop_is_hidden() {
        let gh = GhGuardPolicy::default();
        let git = GitGuardPolicy::default();
        let mut ctx = exec_ctx(&gh, &git, true);
        // Not /tmp: the tmp-exec rule would block every file here.
        let target = concat!(env!("CARGO_MANIFEST_DIR"), "/target");
        std::fs::create_dir_all(target).unwrap();
        let dir = tempfile::tempdir_in(target).unwrap();
        let file = |name: &str, content: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, content).unwrap();
            path.display().to_string()
        };
        let link = |name: &str, to: &str| {
            let path = dir.path().join(name);
            std::os::unix::fs::symlink(to, &path).unwrap();
            path.display().to_string()
        };
        let exe = file("tool.exe", "MZ\u{0}");
        let empty = file("EMPTY.EXE", "");
        let windows = [
            link("link", &exe),
            link("empty-link", &empty),
            // Docker being on does not make a Windows docker start.
            link("docker", &exe),
            file("no-extension", "MZ\u{0}"),
            dir.path().join("not-built.exe").display().to_string(),
            "cplt-no-such-tool.EXE".to_string(),
            exe,
            empty,
        ];
        let script = file("script.exe", "#!/bin/sh\n");
        let linux = [
            link("script-link.exe", &script),
            script,
            file("tool", "#!/bin/sh\n"),
            // The guard's shim picks the real git.
            link("git", &windows[0]),
        ];

        ctx.wsl_interop_hidden = true;
        for cmd in &windows {
            let e = explain_exec(&[cmd.clone(), "arg".into()], &ctx);
            assert_eq!(e.decision, Decision::Blocked, "{cmd}: {}", e.reason);
            assert!(e.reason.contains("WSL interop socket"), "{}", e.reason);
            assert!(e.fix.unwrap().contains("outside cplt"));
        }
        for cmd in &linux {
            let e = explain_exec(std::slice::from_ref(cmd), &ctx);
            assert_eq!(e.decision, Decision::Allowed, "{cmd}: {}", e.reason);
        }

        ctx.wsl_interop_hidden = false;
        for cmd in &windows {
            let e = explain_exec(std::slice::from_ref(cmd), &ctx);
            assert_eq!(e.decision, Decision::Allowed, "{cmd}: {}", e.reason);
        }
    }

    /// #621: "none needed" must never follow BLOCKED, and an inconclusive
    /// probe gets no fix line at all.
    #[test]
    fn targeted_render_never_says_none_needed_after_a_block() {
        let item = |decision| CheckItem {
            name: "read".to_string(),
            category: "filesystem".to_string(),
            target: "/p/x (read)".to_string(),
            decision,
            expected: None,
            reason: "r".to_string(),
            fix: None,
            note: None,
        };
        let render = |d| Report::new("shell".into(), None, false, vec![item(d)]).render();
        assert!(render(Decision::Allowed).contains("Fix: none needed"));
        let blocked = render(Decision::Blocked);
        assert!(!blocked.contains("none needed"), "{blocked}");
        assert!(
            blocked.contains("Fix: none, the block is intentional."),
            "{blocked}"
        );
        let inconclusive = render(Decision::Inconclusive);
        assert!(!inconclusive.contains("Fix:"), "{inconclusive}");
        // A fix the model knows (it predicts BLOCKED) still helps when the
        // probe could not run, e.g. --allow-read for a missing path.
        let mut known = item(Decision::Inconclusive);
        known.fix = Some("grant it with --allow-read <PATH>.".to_string());
        let known = Report::new("shell".into(), None, false, vec![known]).render();
        assert!(
            known.contains("  Fix: grant it with --allow-read"),
            "{known}"
        );
    }
}
