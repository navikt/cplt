//! Landlock LSM sandbox backend for Linux.
//!
//! # Cross-platform design
//!
//! This module is **always compiled** on all platforms. The rule generation
//! and description logic is pure Rust with no kernel dependencies, enabling
//! unit tests to run on macOS. Only the kernel application functions are
//! behind `#[cfg(target_os = "linux")]`.
//!
//! # Security model differences from macOS (Seatbelt)
//!
//! Landlock is allowlist-only — it cannot deny access to subpaths within an
//! allowed directory. On macOS, SBPL can deny `.env` reads and `.git/hooks`
//! writes inside the project dir at the kernel level. Landlock cannot, so this
//! is a real platform asymmetry — do not overclaim parity:
//!
//! - `.env` / secret reads: the project tree is readable, but the CONNECT
//!   proxy blocks HTTPS exfiltration of whatever is read (defense-in-depth,
//!   not a read deny).
//! - `.git/hooks`, `.git/config`, `.gitmodules`, `.cplt.toml`: these stay
//!   **writable** under Landlock alone. Env hardening (`GIT_CONFIG_NOSYSTEM`,
//!   the injected `GIT_CONFIG_*` overrides) constrains git's *config
//!   resolution* for commands run inside the sandbox — it does NOT stop the
//!   agent from writing a `.git/hooks/post-commit` that then runs unsandboxed
//!   the next time the user runs git. That persistence gap is only closed when
//!   the Bubblewrap layer is active, which re-binds the project's pre-existing
//!   git-persistence paths read-only (see `sandbox_bubblewrap::build_bwrap_args`).
//!
//! Landlock network rules (ABI v4+) are port-based, not address-based.
//! This means port 443 allows connecting to ANY host on that port, including
//! localhost. On macOS, Seatbelt can deny localhost separately, but Landlock
//! cannot. Use `--with-proxy` on Linux for localhost SSRF protection.
//! The proxy handles domain-level filtering on both platforms.

use super::policy;
#[cfg(target_os = "linux")]
use crate::ui;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
use landlock::{ABI, PathBeneath};
#[cfg(target_os = "linux")]
use std::os::fd::{BorrowedFd, RawFd};

// ── Cross-platform types ───────────────────────────────────────

/// Filesystem access flags for a Landlock rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FsAccess {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
    /// Grant `LANDLOCK_ACCESS_FS_IOCTL_DEV` (Landlock ABI v5+, kernel ≥ 6.8).
    ///
    /// Required for character and block devices that need `ioctl()` — most
    /// importantly `/dev/tty` for `tcsetattr()` (raw mode). Not granted on
    /// `/dev/pts`: that is a directory of *other* terminals' slaves.
    /// Without this flag on ABI v5+, the terminal stays in cooked/echo mode:
    /// OSC colour-query responses are echoed as visible text and the process
    /// hangs waiting for a response it already "missed".
    ///
    /// For non-device files and directories `IoctlDev` is a no-op; set it
    /// only on device paths to keep the policy least-privilege.
    pub ioctl: bool,
    /// Grant `MakeDir | RemoveDir` on this directory without granting `write`:
    /// existing files stay unwritable, no regular file, symlink or hardlink can
    /// be created. The Landlock half of `AgentDir::create_dirs` (an app's
    /// `mkdir`-based lock in an otherwise read-only config dir).
    ///
    /// # Limit — read this before granting it
    ///
    /// Landlock cannot scope creation to a *name*: this is `mkdir` of ANY new
    /// subdirectory under the path and `rmdir` of any *empty* one. And that pair
    /// is a **rename** grant: `current_check_refer_path` (security/landlock/
    /// fs.c) checks only the MAKE and REMOVE rights on the parent when source
    /// and destination share a directory — `Refer` is consulted only across
    /// directories. So on a plain-Landlock host `mv bin bin.old; mv tmp bin`
    /// swaps a writable sibling into an exec-only child's place: the H-13/H-05
    /// escape the read-only parent exists to close.
    ///
    /// Therefore `prepare_impl` keeps this flag **only when bubblewrap resolved
    /// active**, where every exec-only child and writable sibling is a
    /// mountpoint (`ro_protect`, `pins`, the writable binds) and rename/rmdir of
    /// a mountpoint is `EBUSY`; the bwrap layer also binds the dir writable so
    /// `mkdir` is not `EROFS`. Without bubblewrap the flag is cleared and the
    /// directory stays read-only. Withheld either way: `WriteFile`, `Truncate`,
    /// `MakeReg`, `MakeSym`, `Refer` — nothing here can put bytes in the tree.
    pub create_dirs: bool,
}

/// Read-only on all of `/proc`: `--allow-jvm-attach`, and under bubblewrap
/// always (#790, see `prepare_impl`).
pub fn proc_read_rule() -> FsRule {
    FsRule {
        nofollow: false,
        path: PathBuf::from("/proc"),
        access: FsAccess {
            read: true,
            write: false,
            execute: false,
            ioctl: false,
            create_dirs: false,
        },
    }
}

/// A filesystem access rule: allow `access` on `path` and its subtree.
///
/// Landlock is deny-by-default — only paths with explicit rules are
/// accessible. Sensitive paths (`.ssh`, `.gnupg`, etc.) are simply
/// not added to the ruleset.
#[derive(Debug, Clone)]
pub struct FsRule {
    pub path: PathBuf,
    pub access: FsAccess,
    /// Open `path` without following a symlink in ANY component
    /// (`openat2(RESOLVE_NO_SYMLINKS)`, or a component walk where seccomp
    /// refuses openat2), and fail the launch if one is there.
    ///
    /// Set on the cache-exec and Cypress state rules, whose paths sit in a tree
    /// the agent can write, and which `prepare()` rewrites to the canonical path
    /// it validated, and on writable AppDir roots, which name the path
    /// `writable_app_root_rule_path` checked. A link swapped in after that check (at the entry, or at an
    /// intermediate component such as `~/.cache/pnpm` for `pnpm/dlx`) would
    /// otherwise move a write (or write+execute) grant onto its target. A flag
    /// on the rule rather than an index list, so removing or filtering rules
    /// cannot misalign it.
    pub nofollow: bool,
}

/// TCP connect or bind port rule (requires Landlock ABI v4+, kernel 6.7+).
#[derive(Debug, Clone, Copy)]
pub struct NetRule {
    pub port: u16,
}

/// Complete Landlock policy compiled from SandboxConfig.
///
/// This is a platform-agnostic description of what the Landlock ruleset
/// will enforce. It's built by [`generate_policy()`] and applied by
/// [`apply_policy()`] (Linux only).
#[derive(Debug, Clone)]
pub struct LandlockPolicy {
    pub fs_rules: Vec<FsRule>,
    pub net_rules: Vec<NetRule>,
    /// TCP bind allowlist rules (`AccessNet::BindTcp`, Landlock ABI v4+, kernel 6.7+).
    ///
    /// Populated only when `restrict_net_bind` is true. Landlock is allowlist-only
    /// with no single-port deny or range rule, so denying bind on
    /// [`policy::OAUTH_CALLBACK_PORT`] (62471) requires handling `AccessNet::BindTcp`
    /// and permitting only ephemeral `bind(0)` (`port 0`) plus configured
    /// `localhost_ports` (never `OAUTH_CALLBACK_PORT`). On kernels < 6.7
    /// (ABI < v4) that lack net rules, `CompatLevel::BestEffort` drops `BindTcp`;
    /// host-side broker port reservation (and Bubblewrap `netns` when active) is
    /// the fallback.
    pub bind_rules: Vec<NetRule>,
    /// Whether to handle (and thus restrict) TCP connect at the kernel level.
    /// When false, all outbound TCP connect is unrestricted by Landlock.
    /// This is set to false when `allow_localhost_any` is true because Landlock
    /// network rules are port-based only — they cannot distinguish localhost
    /// from remote hosts. The proxy still provides domain-level filtering.
    pub restrict_net_connect: bool,
    /// Whether to handle (and thus restrict) TCP bind at the kernel level (#1017).
    /// Set only when the MCP broker holds the OAuth callback port for this
    /// session; when false, `AccessNet::BindTcp` is left unhandled so agents
    /// can bind any port as before.
    pub restrict_net_bind: bool,
    /// Proxy-forced mode (#53): kernel egress is locked to the proxy port and
    /// the default `*:443` allow is dropped. Recorded here so `precompute()` can
    /// FAIL CLOSED when the kernel cannot enforce TCP-connect restriction
    /// (Landlock ABI < v4): warn-and-continue would launch the agent with open
    /// direct networking behind the very flag meant to prevent it.
    pub proxy_forced: bool,
    /// Home directory — used to pre-create cache-exec directories that
    /// Landlock needs to open(O_PATH) before the sandbox is applied.
    pub home_dir: PathBuf,
    /// Writable home tool dirs (build caches such as `$CARGO_HOME/registry`)
    /// pre-created before the sandbox is applied, for the same reason.
    pub precreate_dirs: Vec<PathBuf>,
    /// Index into `fs_rules` of the one rule that must be a single plain
    /// file: the repository-root `AGENTS.md` (#252). Opened at exec time, not
    /// in `precompute()`, because cplt writes it after the policy is built, and
    /// only with [`open_plain_file`]'s checks. An index, not a path: a user
    /// `allow.read`/`allow.write` naming the same file is a separate rule and
    /// keeps its own, ordinary open (and survives a revoke).
    pub plain_file: Option<usize>,
}

/// Pre-computed data for sandbox application in the child process.
///
/// Everything here is computed in the parent (where allocation and I/O
/// are safe). The `pre_exec` hook only receives this immutable data and
/// makes raw syscalls — no allocation, no file I/O, with one exception:
/// paths in `deferred_paths` are magic symlinks (e.g. `/proc/self`) that
/// must be opened in the child after fork so they resolve to the child's
/// pid rather than the parent's.
///
/// File descriptors in `pre_opened_fds` are opened with `O_PATH | O_CLOEXEC`
/// in `precompute()`. They survive `fork()` and are used by
/// `apply_precomputed()` via `BorrowedFd` — no `open()` or allocation
/// in the async-signal-unsafe post-fork context, except for the deferred
/// paths described above.
#[cfg(target_os = "linux")]
#[derive(Clone)]
pub struct PrecomputedSandbox {
    // NOTE: the kernel ABI version is deliberately *not* stored here. Ruleset
    // construction uses `CompatLevel::BestEffort` (see `build_best_effort_ruleset`)
    // which downgrades unsupported features per-kernel, so `apply_precomputed()`
    // never branches on the ABI version. Availability is still probed once in
    // `precompute()` for the diagnostic network warning.
    /// Pre-opened `O_PATH` file descriptors for Landlock filesystem rules.
    /// Opened in `precompute()` (parent), used in `apply_precomputed()` (child).
    /// Raw fds (i32) so the struct remains Clone-able. Closed on exec via
    /// `O_CLOEXEC`; the parent leaks them (harmless — ~30 fds, program exits).
    pub pre_opened_fds: Vec<(RawFd, FsAccess)>,
    /// Paths that must be opened in the child process because they are magic
    /// symlinks that resolve differently per-process (e.g. `/proc/self` resolves
    /// to `/proc/<pid>` — the parent's pid, not the child's).
    /// `CString` allocation happens in `precompute()` (parent, safe).
    /// The actual `open()` call happens in `apply_precomputed()` (child).
    pub deferred_paths: Vec<(std::ffi::CString, FsAccess)>,
    /// [`LandlockPolicy::plain_file`], opened in the child with
    /// [`open_plain_file`] and skipped if refused or absent. Deferred because
    /// the parent writes the file after `precompute()`: an fd opened here would
    /// miss a file created on first run and pin the old inode once the write
    /// renames a new one over it.
    pub deferred_plain_file: Option<(std::ffi::CString, FsAccess)>,
    pub net_rules: Vec<NetRule>,
    pub bind_rules: Vec<NetRule>,
    /// Whether to restrict TCP connect at the kernel level.
    pub restrict_net_connect: bool,
    /// Whether to restrict TCP bind at the kernel level (#1017).
    pub restrict_net_bind: bool,
    pub seccomp_filter: Vec<BpfInstruction>,
}

/// A single BPF instruction for the seccomp filter.
///
/// Pre-built in the parent, applied via prctl in the child.
#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BpfInstruction {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

// ── Linux-specific constants ───────────────────────────────────
//
// These mirror the macOS constants in sandbox_policy.rs but with
// Linux-specific paths. Some duplication with macOS is intentional
// to keep each platform's paths independent and auditable.

/// System paths that need read access.
/// Linux equivalent of macOS `SYSTEM_READ_FILES` in sandbox_policy.rs.
const LINUX_SYSTEM_READ_PATHS: &[&str] = &[
    "/etc/ssl",
    "/etc/pki",             // RHEL/Fedora CA certificates
    "/etc/ca-certificates", // Debian/Ubuntu CA certificates
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf", // Name service switch (DNS resolution)
    "/etc/host.conf",     // Resolver configuration
    "/etc/gai.conf",      // getaddrinfo configuration
    "/etc/shells",
    "/etc/passwd",
    "/etc/localtime",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/zshrc",
    "/etc/bashrc",
    "/etc/bash.bashrc", // Debian/Ubuntu
    "/etc/profile",
    "/etc/profile.d",
    "/etc/alternatives", // Debian alternatives system
    "/etc/environment",
    "/etc/default",
    "/etc/security", // PAM config (read-only)
    "/usr/include",  // C/C++ system headers — needed by cc/gcc for native crate builds
];

/// Tool directories with read + execute access.
/// Linux equivalent of macOS `TOOL_READ_DIRS` in sandbox_policy.rs.
pub(super) const LINUX_TOOL_DIRS: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/lib64",
    "/usr/libexec",
    "/usr/local",
    "/usr/share",
    "/lib",
    "/lib64",
    "/snap",                      // Ubuntu Snap packages
    "/run/current-system",        // NixOS
    "/home/linuxbrew/.linuxbrew", // Homebrew on Linux; /opt/homebrew counterpart in TOOL_READ_DIRS
];

/// Device and pseudo-filesystem paths that Node.js and common tools need,
/// granted read + write + ioctl.
///
/// `/dev/pts` is deliberately absent — see the comment below this list.
const DEVICE_FILES: &[&str] = &[
    "/dev/null",
    "/dev/urandom",
    "/dev/zero",
    "/dev/random",
    "/dev/tty",  // Terminal device (interactive tools)
    "/dev/ptmx", // PTY master multiplexer — hands out a fresh master only
    "/dev/shm",  // POSIX shared memory (Node.js, Chromium)
];

// Why `/dev/pts` is not in either list (GHSA-q3p2-6x2x-8w8w, Linux half).
//
// It used to sit in [`DEVICE_FILES`] with `write: true, ioctl: true`.
// Landlock is path-beneath, so that covered every `/dev/pts/N` — the PTY
// slave of every other terminal the user has open, not just the agent's own:
//
// * **read** consumes that terminal's input queue, so the sandboxed process
//   captures what the user types in another window (a passphrase, a pasted
//   token) and those bytes never reach the program that was meant to get them;
// * **write** forges output in that terminal and can drive an OSC 52
//   clipboard write;
// * **ioctl** reaches `TIOCSTI` on a kernel that still exposes it, which is
//   keystroke *injection*, i.e. command execution rather than spoofing.
//   6.2 added `CONFIG_LEGACY_TIOCSTI` as the gate, but it is `default y`
//   upstream: Fedora/Debian/Arch ship it off, yet self-built and many
//   vendor/cloud kernels leave it on, and pre-6.2 kernels expose TIOCSTI
//   unconditionally with no capability. Where the config is on, the
//   `dev.tty.legacy_tiocsti` sysctl toggles it at runtime. So a real set of
//   supported configurations still exposes it — do not assume ≥6.2 is safe.
//
// The one exception is bwrap's private devpts, granted by the in-namespace
// helper only (`private_devpts_rule` in sandbox_bubblewrap.rs, #1016).
//
// There is no `/dev/pts` rule at all now. Nothing in a normal session opens a
// `/dev/pts/N` by path: the agent's terminal arrives as inherited fds 0/1/2,
// Landlock binds rights at `open()` rather than on each read or write, and
// `ttyname()`/`stat()` are not governed by Landlock at all. `/dev/tty` keeps
// read + write + ioctl and always resolves to the caller's own controlling
// terminal, so raw mode still works.
//
// Dropping the path rule does not close the inherited-fd case: `TIOCSTI` /
// `TIOCLINUX` on fd 0 (the controlling terminal, never opened by path) stayed
// reachable because Landlock does not mediate ioctls on an inherited fd. The
// seccomp rule in `build_seccomp_filter` denies those two requests at the
// syscall layer regardless of fd, which is what actually covers this path on a
// kernel that still exposes them.
//
// The cost is the same as on macOS: a sandboxed process cannot allocate its
// own PTY (`openpty`/`forkpty`, `script`, `tmux`, `pexpect`), because the new
// slave can only be reached by the same kind of name an attacker would use.

// ── Policy generation (cross-platform, pure logic) ─────────────

/// Generate a Landlock policy from a sandbox configuration.
///
/// This is pure logic with no kernel calls — it translates the
/// platform-agnostic `SandboxConfig` into a set of `FsRule` and
/// `NetRule` values that describe what the sandbox should allow.
///
/// Returns a `LandlockPolicy` that can be applied with `apply_policy()`
/// on Linux, or described with `describe_policy()` on any platform.
///
/// # Protected paths: Landlock enforces none of them
///
/// `policy::PROTECTED_IN_ROOT` and `policy::PROTECTED_IN_GITDIR` name the paths
/// that must stay unwritable inside a tree the sandbox makes writable —
/// `.git/hooks`, `.cplt.toml`, `.agents/plugins`, `<gitdir>/config`,
/// `<gitdir>/refs/remotes/*/HEAD` and the rest. **This function emits no rule
/// for any of them, and cannot.** Landlock is purely additive: a `FsRule` granting write on a directory cannot have a
/// sub-path subtracted from it, and there is no deny form to express one.
///
/// So on Linux the whole set is carried by the bubblewrap read-only overlay
/// (`bubblewrap::git_persistence_paths`) — for the subset those tables mark
/// `LinuxCoverage::Bwrap` — and by nothing at all on a host without user
/// namespaces, where bubblewrap is unavailable. The same goes for the rename
/// pins (`bubblewrap::rename_pin_paths`), which keep those paths *denoting* what
/// they protect: they are mountpoints, and Landlock has no equivalent — it
/// cannot make a directory unrenameable inside a tree it granted write on.
/// Concretely, on a Landlock-only host the remote-HEAD rewrite of
/// GHSA-cm6f-3wjh-x9qx is NOT blocked by the filesystem — the gate's
/// launch-time baking is the only thing standing in front of it there, and
/// that only holds within one launch — and neither is the project-root
/// variant, GHSA-39xf-9j26-f82m, which has nothing in front of it at all:
/// `mv .github` aside, write `hooks/evil.json`, move it back, and the hook
/// runs unsandboxed on the host in the next session. That is a real
/// gap, not an oversight, and it is stated here so the absence is visible from
/// the backend that has it. #207 survived for months precisely because a control that was
/// effective on macOS and ineffective on Linux looked identical in the code.
/// The emitted rule, if any, that makes `path` writable without also making it
/// executable.
///
/// The overlap half of `sandbox::validate_exec_grants`, asked of the rules this
/// backend is about to emit rather than of `sandbox::writable_trees`. Landlock
/// is additive, so granting execute on a file under such a rule hands the agent
/// the write-plus-execute pair — it overwrites the file and runs it. Trees that
/// are already executable are not a finding: the pair exists there by design
/// (the project and scratch dirs) and this grant adds nothing to it.
fn writable_non_exec_tree_over<'a>(fs_rules: &'a [FsRule], path: &Path) -> Option<&'a FsRule> {
    fs_rules
        .iter()
        .find(|r| r.access.write && !r.access.execute && path.starts_with(&r.path))
}

/// Whether a first-party grant on `path` is dropped because a symlink moves it
/// onto a credential entry ([`policy::refused_first_party_dir`], #551). Warns
/// when it is, so a tool that then fails to start says why.
fn refused_link(home: &Path, path: &Path, what: &str) -> bool {
    let Some(target) = policy::refused_first_party_dir(home, path) else {
        return false;
    };
    crate::ui::warn(&format!(
        "The {what} {} resolves to {}, which is or holds a credential directory, \
         so it is not granted.",
        path.display(),
        target.display()
    ));
    true
}

/// True, after a warning, when a writable AppDir root is reached through a
/// symlink ([`policy::refused_writable_app_root`]): following it would grant
/// write wherever a previous session pointed it.
fn refused_app_root(home: &Path, path: &Path) -> bool {
    let Some(target) = policy::refused_writable_app_root(home, path) else {
        return false;
    };
    crate::ui::warn(&policy::app_root_warning(path, &target));
    true
}

/// A credential entry that a symlink moves into a granted tree (#551).
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialLink {
    /// The `DENIED_DOTFILES` / `DENIED_FILES` / `DENIED_HOME_SUBPATHS` entry.
    pub rel: &'static str,
    /// `~/{rel}` with its parent resolved ([`policy::credential_entries`]).
    pub named: PathBuf,
    /// Where `~/{rel}` resolves. Canonical, and it exists.
    pub target: PathBuf,
    /// The rule path whose tree holds `target`.
    pub grant: PathBuf,
}

/// The credential entries whose resolved path is readable through `rules`.
///
/// Landlock can only grant: `~/.ssh -> ~/dotfiles/ssh` leaves the key
/// readable to any rule covering `~/dotfiles`, and nothing in the ruleset can
/// take it back. Bubblewrap masks these; without it the caller warns.
///
/// Left out: an entry that resolves to its own `$HOME` spelling (no link), a
/// target that does not exist (nothing to mask), and one a rule grants on
/// purpose: `--allow-docker`'s `~/.docker`, a user `allow.read` naming the
/// resolved file with no symlink outside the entry in between
/// ([`policy::reaches_entry_directly`]), or a `DENIED_HOME_SUBPATHS` file that
/// resolves inside its own granted tool dir, which is the documented Landlock
/// limit whether linked or not. One that links out of that dir is masked: the
/// tool dir's rule does not reach it, only another grant does.
#[must_use]
#[cfg(target_os = "linux")]
pub fn credential_links(home: &Path, rules: &[FsRule]) -> Vec<CredentialLink> {
    let canon_home = crate::config::canonicalize_deepest(home);
    let granted: Vec<(&Path, PathBuf)> = rules
        .iter()
        .filter_map(|r| Some((r.path.as_path(), std::fs::canonicalize(&r.path).ok()?)))
        .collect();
    let mut out = Vec::new();
    for (rel, named, target) in policy::credential_entries(home) {
        if target == canon_home.join(rel) || !target.exists() {
            continue;
        }
        let subpath = policy::DENIED_HOME_SUBPATHS.contains(&rel);
        let spelled = home.join(rel);
        // A rule that names the entry or its target itself, not one a symlink
        // inside a granted tree carries there (the agent can plant that). A
        // tool dir rule covers its subpath file only where the file resolves
        // inside it: `~/.m2/settings.xml -> ~/dotfiles/m2.xml` is out of the
        // `~/.m2` rule's reach, and only another grant exposes it.
        let on_purpose = granted.iter().any(|(path, canon)| {
            *path == spelled
                || (*canon == target && policy::reaches_entry_directly(path, &named, &target))
                || (subpath && spelled.starts_with(path) && target.starts_with(canon))
        });
        if on_purpose {
            continue;
        }
        if let Some((_, grant)) = granted.iter().find(|(_, c)| target.starts_with(c)) {
            out.push(CredentialLink {
                rel,
                named,
                target,
                grant: grant.clone(),
            });
        }
    }
    out
}

/// What `sandbox.deny_copilot_dir_exec` cannot withdraw (#324), as launch
/// warnings. Landlock adds up every rule on a path, so another rule that
/// grants execute puts it back:
///
/// - over the resolved `~/.copilot` (it is a symlink into `~/.local/bin`, the
///   project, a cache): all of `~/.copilot` stays executable and the key does
///   nothing;
/// - inside it (Copilot installed under `~/.copilot`): that subtree stays
///   executable, and has to, or Copilot cannot start.
///
/// `copilot` is the canonical `~/.copilot`, as the agent-dir rule carries it.
#[must_use]
#[cfg(target_os = "linux")]
pub fn copilot_dir_exec_residuals(
    rules: &[FsRule],
    copilot: &Path,
    install_dir: Option<&Path>,
) -> Vec<String> {
    rules
        .iter()
        .filter(|r| r.access.execute)
        .filter_map(|r| {
            if copilot.starts_with(&r.path) {
                Some(format!(
                    "sandbox.deny_copilot_dir_exec cannot take effect: ~/.copilot resolves \
                     to {}, inside {}, which is granted execute. Landlock adds the rules \
                     together, so everything in ~/.copilot stays executable through that \
                     grant. Point ~/.copilot at a directory outside every executable grant.",
                    copilot.display(),
                    r.path.display()
                ))
            } else if r.path.starts_with(copilot) {
                let why = if install_dir == Some(r.path.as_path()) {
                    "Copilot is installed there and cannot start without it"
                } else {
                    "it has an execute grant of its own"
                };
                Some(format!(
                    "sandbox.deny_copilot_dir_exec: {} stays executable, and everything \
                     below it: {why}. The rest of ~/.copilot is not executable.",
                    r.path.display()
                ))
            } else {
                None
            }
        })
        .collect()
}

/// What `sandbox.protect_pnpm_config` cannot withhold, as launch warnings.
/// Landlock adds up every rule on a path, so a grant that covers pnpm's config
/// dir (`XDG_CONFIG_HOME` inside the project, an `allow.read` on `~/.config`)
/// gives `auth.ini` and `rc` back, and write too when the grant has it.
#[must_use]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn pnpm_config_residuals(rules: &[FsRule], home: &Path) -> Vec<String> {
    policy::pnpm_config_dirs(home)
        .into_iter()
        .filter_map(|dir| {
            let canon = std::fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
            let r = rules
                .iter()
                .filter(|r| r.access.read || r.access.write)
                .find(|r| dir.starts_with(&r.path) || canon.starts_with(&r.path))?;
            Some(format!(
                "sandbox.protect_pnpm_config cannot take effect on {}: it is inside {}, \
                 which is granted {}. Landlock adds the rules together, so pnpm's token \
                 files stay readable through that grant. Under bubblewrap, \
                 --deny-path {}/auth.ini masks the file.",
                dir.display(),
                r.path.display(),
                if r.access.write {
                    "read and write"
                } else {
                    "read"
                },
                dir.display()
            ))
        })
        .collect()
}

fn podman_state_dirs(config: &super::SandboxConfig) -> Vec<PathBuf> {
    match policy::DockerAccess::from_flags(config.allow_docker, config.allow_rootless_docker) {
        policy::DockerAccess::Off => Vec::new(),
        _ => policy::linux_podman_state_dirs(
            config.home_dir,
            policy::current_uid(),
            policy::xdg_runtime_dir_env().as_deref(),
        ),
    }
}

/// The pnpm lock dir this launch grants, if any ([`policy::linux_pnpm_lock_dirs`]).
/// Not one that touches a deny path, which Landlock could not carve back out, or
/// cplt's own state, where a write grant would refuse the launch.
pub(crate) fn pnpm_lock_dirs(config: &super::SandboxConfig) -> Vec<PathBuf> {
    if !cfg!(target_os = "linux") {
        return Vec::new();
    }
    let state = policy::cplt_state_dirs(config.home_dir);
    let closed: Vec<&PathBuf> = state.iter().flatten().chain(config.extra_deny).collect();
    let mut dirs = policy::linux_pnpm_lock_dirs(
        policy::current_uid(),
        policy::xdg_runtime_dir_env().as_deref(),
    );
    dirs.retain(|d| !closed.iter().any(|c| super::overlaps_state(d, c)));
    dirs
}

/// The dirs in the runtime dir a launch creates before it grants them.
fn runtime_state_dirs(config: &super::SandboxConfig) -> Vec<PathBuf> {
    let mut dirs = podman_state_dirs(config);
    dirs.extend(pnpm_lock_dirs(config));
    dirs
}

/// Create the Podman and pnpm dirs [`generate_policy`] grants. A rule on a
/// missing path is skipped and bwrap drops its bind, so a first
/// `podman --remote` could not create `libpod/` in the read-only runtime dir,
/// nor pnpm its store lock dir (#1347).
/// Made the way they would (0700, never through a link, never the runtime
/// dir itself). Launch only, before the policy: inspect writes nothing (#1198).
pub fn ensure_runtime_state_dirs(config: &super::SandboxConfig) {
    for dir in runtime_state_dirs(config) {
        use std::os::unix::fs::DirBuilderExt as _;
        let _ = std::fs::DirBuilder::new().mode(0o700).create(dir);
    }
}

/// The dirs [`ensure_runtime_state_dirs`] would create. For
/// `cplt check`, which must not write the host (#1227).
pub fn missing_runtime_state_dirs(config: &super::SandboxConfig) -> Vec<PathBuf> {
    runtime_state_dirs(config)
        .into_iter()
        .filter(|d| d.symlink_metadata().is_err())
        .collect()
}

pub fn generate_policy(config: &super::SandboxConfig) -> LandlockPolicy {
    let mut fs_rules = Vec::new();
    let home = config.home_dir;

    // ── Project directory and every named repository: full access ──
    //
    // A named root gets exactly the project's grant, which is what separates it
    // from an `allow.write` tree: those are read+write and deliberately NOT
    // executable (#319), so a sibling granted that way can be edited but its
    // own build cannot run. A repository the user named is a place to work.
    //
    // A nested root is redundant here — it already sits under the project rule
    // — and harmless: Landlock unions rules, and the access is identical.
    for root in
        std::iter::once(config.project_dir).chain(config.named_roots.iter().map(PathBuf::as_path))
    {
        fs_rules.push(FsRule {
            nofollow: false,
            path: root.to_path_buf(),
            access: FsAccess {
                read: true,
                write: true,
                execute: true,
                ioctl: false,
                create_dirs: false,
            },
        });
    }

    // ── System read paths ──
    for &p in LINUX_SYSTEM_READ_PATHS {
        fs_rules.push(FsRule {
            nofollow: false,
            path: PathBuf::from(p),
            access: FsAccess {
                read: true,
                write: false,
                execute: false,
                ioctl: false,
                create_dirs: false,
            },
        });
    }

    // ── Tool directories: read + execute ──
    for &p in LINUX_TOOL_DIRS {
        fs_rules.push(FsRule {
            nofollow: false,
            path: PathBuf::from(p),
            access: FsAccess {
                read: true,
                write: false,
                execute: true,
                ioctl: false,
                create_dirs: false,
            },
        });
    }

    // ── Application directories (filtered by discovery) ──
    // `sandbox.protect_pnpm_config`: Landlock cannot take `auth.ini` and `rc`
    // out of a granted directory, so pnpm's config dir gets no rule at all and
    // its `config.yaml` a read-only file rule instead. A `config.yaml` that
    // resolves onto a token file (a link an earlier, writable session could
    // have planted) or into a credential directory gets none.
    let pnpm_config_dirs = if config.protect_pnpm_config {
        policy::pnpm_config_dirs(home)
    } else {
        Vec::new()
    };
    for dir in &pnpm_config_dirs {
        let yaml = dir.join(policy::PNPM_CONFIG_YAML);
        let Some(target) = policy::first_party_read_target(home, &yaml) else {
            continue;
        };
        if policy::pnpm_credential_files(home)
            .iter()
            .any(|f| std::fs::canonicalize(f).unwrap_or_else(|_| f.clone()) == target)
        {
            continue;
        }
        fs_rules.push(FsRule {
            nofollow: false,
            path: yaml,
            access: FsAccess {
                read: true,
                write: false,
                execute: false,
                ioctl: false,
                create_dirs: false,
            },
        });
    }
    for dir in policy::app_dirs() {
        let process_exec = dir.process_exec_paths(home);
        let write = dir.write_paths(home);
        let read = dir.read_paths(home);
        // all_paths() returns deduplicated union of all categories
        for path in dir.all_paths(home) {
            if pnpm_config_dirs.contains(&path) {
                continue;
            }
            let include = match &config.existing_app_dirs {
                Some(existing) => existing
                    .iter()
                    .any(|e| e == path.to_string_lossy().as_ref()),
                None => true,
            };
            if include && refused_link(home, &path, "application directory") {
                continue;
            }
            if include && write.contains(&path) && refused_app_root(home, &path) {
                continue;
            }
            if include {
                // `map_exec` is deliberately not consulted: Landlock's EXECUTE
                // is checked on execve() alone and has no mmap(PROT_EXEC) hook,
                // so honouring it would grant full execve for a right the
                // loader reaches with READ_FILE (#243). Every AppDir that maps
                // executable pages also process-execs, so this changes nothing
                // today — it keeps the rule from drifting when one does not.
                let execute = process_exec.contains(&path);
                let writable = write.contains(&path);
                // read permission mirrors SBPL: only paths in read_paths() get file-read*.
                // A write-only path (not in read_paths) does not get read access.
                let readable = read.contains(&path);
                // A writable root names the canonical path just checked and is
                // opened with RESOLVE_NO_SYMLINKS (inode-checked under bwrap),
                // so a link swapped in after the check fails the launch
                // instead of moving the write grant onto its target.
                let (nofollow, path) = if writable {
                    (true, policy::writable_app_root_rule_path(home, &path))
                } else {
                    (false, path)
                };
                fs_rules.push(FsRule {
                    nofollow,
                    path,
                    access: FsAccess {
                        read: readable,
                        write: writable,
                        execute,
                        ioctl: false,
                        create_dirs: false,
                    },
                });
            }
        }
    }

    if policy::cypress_runtime_intent(config.allow_cache_exec, config.allow_cache_exec_any) {
        fs_rules.push(FsRule {
            nofollow: true,
            path: policy::cypress_app_data_dir_with_env(home, config.copilot_cache_env),
            access: FsAccess {
                read: true,
                write: true,
                execute: false,
                ioctl: false,
                create_dirs: false,
            },
        });
    }

    // ── Home tool directories (filtered by discovery, relocated homes resolved) ──
    // A symlinked dir needs no separate target rule: Landlock opens `path`
    // following the link, so the rule lands on the target inode. That is also
    // why `active_tool_dirs` drops a dir whose target is refused outright
    // instead of just not naming the target (#523).
    let tool_dirs = policy::active_tool_dirs(home, config.existing_home_tool_dirs);
    for policy::ResolvedToolDir { path, dir, .. } in &tool_dirs {
        fs_rules.push(FsRule {
            nofollow: false,
            path: path.clone(),
            access: FsAccess {
                read: true,
                write: dir.write,
                // `process_exec` alone. Landlock checks EXECUTE on execve()
                // (`file_open` with `FMODE_EXEC`) and has no hook for
                // `mmap(PROT_EXEC)`, which a dynamic loader reaches with
                // READ_FILE — so `map_exec`, which buys exactly
                // `file-map-executable` on macOS, cannot be expressed here as
                // anything narrower than full execve. Honouring it made every
                // `write: true, map_exec: true` dependency store write+execute
                // on Linux and nowhere else (#243).
                execute: dir.process_exec,
                ioctl: false,
                create_dirs: false,
            },
        });
    }

    // ── Trees that keep EXECUTE despite `process_exec: false` (#243) ──
    // Landlock unions these with the write grant on the tool dir above, which
    // is the write+execute pair each entry's `LinuxCoverage::Gap` records.
    for entry in policy::EXEC_IN_WRITABLE {
        fs_rules.push(FsRule {
            nofollow: false,
            path: home.join(entry.path),
            access: FsAccess {
                read: true,
                write: false,
                execute: true,
                ioctl: false,
                create_dirs: false,
            },
        });
    }

    // ── Cache exec carve-out (opt-in; Linux equivalent of macOS allow_cache_exec) ──
    // `~/.cache` is granted read+write by HOME_TOOL_DIRS but deliberately NOT
    // execute, to block binary-drop staging (a rogue agent writing a binary into
    // a cache dir and running it). `--allow-cache-exec <SUBDIR>` opts a specific
    // subdir back into exec for tools that legitimately run binaries from there
    // (e.g. Playwright's `ms-playwright/chromium-*`); `--allow-cache-exec-any`
    // opens exec across the entire `~/.cache` tree (dangerous — separate flag).
    //
    // Landlock grants are additive (union over a path's ancestors), so adding an
    // execute rule on `~/.cache/<subdir>` grants exec there while the rest of
    // `~/.cache` stays non-executable.
    //
    // SECURITY: subdir entries are filtered to traversal-free relative paths via
    // cache_exec_subdir_is_safe() — see that function for why this is load-bearing on
    // Linux but not macOS.
    //
    // The base is always `~/.cache`, never `$XDG_CACHE_HOME`: an environment
    // value pointing at `~/.config` would otherwise hand the agent write+execute
    // on cplt's own config and trust store.
    let cache_base = home.join(".cache");
    if config.allow_cache_exec_any {
        fs_rules.push(FsRule {
            nofollow: true,
            path: cache_base.clone(),
            access: FsAccess {
                read: true,
                write: true,
                execute: true,
                ioctl: false,
                create_dirs: false,
            },
        });
    } else {
        for subdir in config.allow_cache_exec {
            if policy::cache_exec_subdir_is_safe(subdir)
                && policy::under_refused_app_root(home, &cache_base.join(subdir)).is_none()
            {
                fs_rules.push(FsRule {
                    nofollow: true,
                    path: cache_base.join(subdir),
                    access: FsAccess {
                        read: true,
                        write: true,
                        execute: true,
                        ioctl: false,
                        create_dirs: false,
                    },
                });
            }
        }
    }

    // ── Copilot install directory: read + execute ──
    if let Some(dir) = config.copilot_install_dir {
        fs_rules.push(FsRule {
            nofollow: false,
            path: dir.to_path_buf(),
            access: FsAccess {
                read: true,
                write: false,
                execute: true,
                ioctl: false,
                create_dirs: false,
            },
        });
    }

    // ── Git hooks path: read + execute ──
    if let Some(p) = config.git_hooks_path {
        fs_rules.push(FsRule {
            nofollow: false,
            path: p.to_path_buf(),
            access: FsAccess {
                read: true,
                write: false,
                execute: true,
                ioctl: false,
                create_dirs: false,
            },
        });
    }

    // ── Git worktree common dirs: read + write ──
    //
    // The project's own, plus every named root whose repository data does not
    // live at `<root>/.git`. Without the second set, `git` inside a named
    // linked worktree fails with `not a git repository`: the tree is granted
    // and the directory holding its objects and refs is not.
    for p in config
        .git_common_dir
        .into_iter()
        .chain(config.named_root_git_dirs.iter().map(PathBuf::as_path))
    {
        fs_rules.push(FsRule {
            nofollow: false,
            path: p.to_path_buf(),
            access: FsAccess {
                read: true,
                write: true,
                execute: false,
                ioctl: false,
                create_dirs: false,
            },
        });
    }

    // ── Repository-root AGENTS.md: read only, this one file (#252) ──
    let mut plain_file = None;
    if let Some(p) = config
        .root_agents_md
        .filter(|p| !policy::grant_is_refused(home, p))
    {
        plain_file = Some(fs_rules.len());
        fs_rules.push(FsRule {
            nofollow: false,
            path: p.to_path_buf(),
            access: FsAccess {
                read: true,
                write: false,
                execute: false,
                ioctl: false,
                create_dirs: false,
            },
        });
    }

    // ── Scratch directory: read + write + execute (always) ──
    // The scratch dir is the controlled alternative to /tmp for compile-then-exec
    // workflows (e.g. node-gyp, cargo). Execute is always allowed here regardless
    // of allow_tmp_exec, which controls only system temp dirs like /tmp.
    // cplt just created the dir under a canonical path, so a link in it is
    // never intended and must not decide what the grant covers.
    if let Some(dir) = config.scratch_dir {
        fs_rules.push(FsRule {
            nofollow: true,
            path: dir.to_path_buf(),
            access: FsAccess {
                read: true,
                write: true,
                execute: true,
                ioctl: false,
                create_dirs: false,
            },
        });
    }

    // ── /tmp: read + write, execute if allow_tmp_exec OR allow_jvm_attach ──
    // ByteBuddy/MockK self-attach spawns a helper process that writes temp files
    // to /tmp and the JVM may dlopen() native libs from there.
    fs_rules.push(FsRule {
        nofollow: false,
        path: PathBuf::from("/tmp"),
        access: FsAccess {
            read: true,
            write: true,
            execute: config.allow_tmp_exec || config.allow_jvm_attach,
            ioctl: false,
            create_dirs: false,
        },
    });

    // macOS Seatbelt (`emit_temp_rules`) grants read+write on `/private/tmp`
    // and `/private/var/folders` (the canonical `confstr(_CS_DARWIN_USER_TEMP_DIR)`).
    // Include `/private/var/folders` here so policy queries on macOS
    // (`opener_config_writable`, `check`, `drop_writable`) see it as writable (#1026).
    #[cfg(target_os = "macos")]
    fs_rules.push(FsRule {
        nofollow: false,
        path: PathBuf::from("/private/var/folders"),
        access: FsAccess {
            read: true,
            write: true,
            execute: config.allow_tmp_exec,
            ioctl: false,
            create_dirs: false,
        },
    });

    // ── Device files: read + write + ioctl (no execute) ──
    // ioctl: true grants LANDLOCK_ACCESS_FS_IOCTL_DEV (ABI v5+, kernel ≥ 6.8).
    // Without it, tcsetattr() on /dev/tty is denied — the terminal stays in
    // cooked/echo mode and Copilot's TUI hangs.
    for &dev in DEVICE_FILES {
        fs_rules.push(FsRule {
            nofollow: false,
            path: PathBuf::from(dev),
            access: FsAccess {
                read: true,
                write: true,
                execute: false,
                ioctl: true,
                create_dirs: false,
            },
        });
    }

    // ── /proc/self: Node.js reads /proc/self/exe, /proc/self/maps, /proc/self/cgroup ──
    // This path is a magic symlink resolved per-process. It is deferred to the
    // child in apply_precomputed() where it resolves to the correct pid.
    fs_rules.push(FsRule {
        nofollow: false,
        path: PathBuf::from("/proc/self"),
        access: FsAccess {
            read: true,
            write: false,
            execute: false,
            ioctl: false,
            create_dirs: false,
        },
    });

    // ── /proc: JVM Attach API needs to read /proc/<pid>/ of the target JVM ──
    // ByteBuddy/MockK self-attach spawns an external process that reads
    // /proc/<target_pid>/cmdline, /proc/<target_pid>/root/tmp/, etc.
    // Only granted with allow_jvm_attach since /proc can expose process info.
    if config.allow_jvm_attach {
        fs_rules.push(proc_read_rule());
    }

    // ── Extra read paths from config ──
    // Hard-denied files (policy::DENIED_FILES) and credential directories
    // (policy::DENIED_DOTFILES) are filtered out: Landlock is grant-only, so a
    // grant on ~/.netrc or ~/.ssh has no deny to lose to and would make the
    // documented guarantee false on Linux only (#207, #291). A grant on a file
    // *inside* a denied dotfile directory is the supported override and passes
    // through. `prepare()` rejects the refused forms before we get here — this
    // keeps the ruleset invariant true for every caller of `generate_policy`.
    for p in config.extra_read {
        if policy::grant_is_refused(home, p) {
            continue;
        }
        fs_rules.push(FsRule {
            nofollow: false,
            path: p.clone(),
            access: FsAccess {
                read: true,
                write: false,
                execute: false,
                ioctl: false,
                create_dirs: false,
            },
        });
    }

    // ── Extra write paths from config ──
    for p in config.extra_write {
        if policy::grant_is_refused(home, p) {
            continue;
        }
        fs_rules.push(FsRule {
            nofollow: false,
            path: p.clone(),
            access: FsAccess {
                read: true,
                write: true,
                execute: false,
                ioctl: false,
                create_dirs: false,
            },
        });
    }

    // ── Extra exec paths from config (`allow.exec`) ──
    // Read AND execute: `execve` on a dynamically linked binary also opens the
    // ELF interpreter and the libraries beside it, so an execute-only grant
    // returns EACCES for every real tool. Never write — `sandbox::prepare`
    // refuses an exec grant that overlaps a writable tree precisely because
    // Landlock unions the two and cannot subtract one from the other.
    for p in config.extra_exec {
        if policy::grant_is_refused(home, p) {
            continue;
        }
        fs_rules.push(FsRule {
            nofollow: false,
            path: p.clone(),
            access: FsAccess {
                read: true,
                write: false,
                execute: true,
                ioctl: false,
                create_dirs: false,
            },
        });
    }

    // ── Extra socket paths from config ──
    for p in config.extra_socket {
        if policy::grant_is_refused(home, p) {
            continue;
        }
        fs_rules.push(FsRule {
            nofollow: false,
            path: p.clone(),
            access: FsAccess {
                read: true,
                write: true,
                execute: false,
                ioctl: false,
                create_dirs: false,
            },
        });
    }

    // ── MCP broker socket (#834): one exact path. Read+write is what
    // `connect(2)` needs from ABI v9; under bubblewrap it is also the writable
    // bind that carries the socket past the private /tmp. `prepare` refuses a
    // socket without bubblewrap, since below v9 nothing else masks D-Bus.
    if let Some(socket) = config.mcp_socket {
        fs_rules.push(FsRule {
            nofollow: false,
            path: socket.to_path_buf(),
            access: FsAccess {
                read: true,
                write: true,
                execute: false,
                ioctl: false,
                create_dirs: false,
            },
        });
    }

    // ── GPG signing files (read-only subset of ~/.gnupg) ──
    if config.allow_gpg_signing {
        for &file in policy::GPG_SIGNING_ALLOW_FILES {
            // Landlock follows a link out of `~/.gnupg` (#551).
            if policy::gpg_signing_file_target(home, file).is_none() {
                crate::ui::warn(&format!(
                    "~/.gnupg/{file} is a link out of ~/.gnupg or onto a credential, so \
                     --allow-gpg-signing does not grant it."
                ));
                continue;
            }
            fs_rules.push(FsRule {
                nofollow: false,
                path: home.join(".gnupg").join(file),
                access: FsAccess {
                    read: true,
                    write: false,
                    execute: false,
                    ioctl: false,
                    create_dirs: false,
                },
            });
        }
        // gpg-agent and keyboxd sockets (read + write for IPC)
        for socket in &["S.gpg-agent", "S.keyboxd"] {
            fs_rules.push(FsRule {
                nofollow: false,
                path: home.join(".gnupg").join(socket),
                access: FsAccess {
                    read: true,
                    write: true,
                    execute: false,
                    ioctl: false,
                    create_dirs: false,
                },
            });
        }
        // GnuPG >= 2.1.13 keeps the real sockets in the runtime dir
        // (`/run/user/<uid>/gnupg/d.<hash>/S.gpg-agent`); the `~/.gnupg`
        // entries above are then plain "socket redirect" files naming this
        // path. Connecting there needed no Landlock right before ABI v9, so
        // the omission was invisible; from v9 on, `ResolveUnix` is enforced and
        // signing would break without this rule. Scoped to `gnupg/` — not the
        // whole runtime dir, which holds the D-Bus and systemd sockets.
        for dir in policy::linux_runtime_dirs(
            policy::current_uid(),
            policy::xdg_runtime_dir_env().as_deref(),
        ) {
            fs_rules.push(FsRule {
                nofollow: false,
                path: dir.join("gnupg"),
                access: FsAccess {
                    read: true,
                    write: true,
                    execute: false,
                    ioctl: false,
                    create_dirs: false,
                },
            });
        }
    }

    // ── Docker/Podman daemon sockets and ~/.docker (--allow-docker) ──
    // Read+write on the daemon endpoints is what `connect(2)` needs once the
    // kernel gates pathname sockets (ABI v9). Below v9 it changes nothing — an
    // ungranted socket was already connectable — so this is not a widening.
    // Sockets are *not* masked by bubblewrap in this mode either; both halves
    // read the same path list.
    //
    // Docker Desktop for Linux serves the daemon from inside that tree, at
    // `~/.docker/desktop/docker.sock`, so the socket list carries it too
    // (#279), as it carries every running colima profile's socket (#209). It has to be its own read+write rule: `ResolveUnix` — the right
    // `connect(2)` needs from ABI v9 — is granted on the write branch of
    // `create_path_beneath_rule` alone, so the read-only parent grant below
    // leaves the socket unconnectable. Landlock unions the rights of every
    // rule covering a path, so the two rules coexist.
    //
    // `~/.docker` is read-only, matching the macOS profile (#155): the CLI
    // needs config.json for contexts and registry auth. No write, and no
    // execute — `execute` here is full process-exec (see #243), and a
    // writable+executable config dir would be a binary-drop path. Unlike
    // macOS there is no carve-out for `~/.docker/trust/private`: Landlock
    // cannot deny a subpath of a granted directory.
    //
    // `--allow-rootless-docker` (#782) grants only the rootless sockets under
    // the runtime dirs: no rootful socket, no `~/.docker`, no Testcontainers
    // config. Rootless Podman is reached through `DOCKER_HOST`.
    let docker =
        policy::DockerAccess::from_flags(config.allow_docker, config.allow_rootless_docker);
    let uid = policy::current_uid();
    let xdg = policy::xdg_runtime_dir_env();
    let docker_sockets = match docker {
        policy::DockerAccess::All => policy::linux_docker_socket_paths(home, uid, xdg.as_deref()),
        policy::DockerAccess::Rootless => {
            policy::linux_rootless_socket_paths(home, uid, xdg.as_deref())
        }
        policy::DockerAccess::Off => Vec::new(),
    };
    let podman_state = podman_state_dirs(config);
    for path in docker_sockets.into_iter().chain(podman_state) {
        fs_rules.push(FsRule {
            // A rootless entry lives in a dir the user owns, so a link there
            // (`$XDG_RUNTIME_DIR/docker.sock -> /run/docker.sock`) swapped in
            // after the policy was built must fail closed, not move the grant.
            nofollow: docker == policy::DockerAccess::Rootless,
            path,
            access: FsAccess {
                read: true,
                write: true,
                execute: false,
                ioctl: false,
                create_dirs: false,
            },
        });
    }
    // The runtime dir itself stays read-only, so the lock dir cannot be
    // renamed or swapped from inside.
    for path in pnpm_lock_dirs(config) {
        fs_rules.push(FsRule {
            nofollow: true,
            path,
            access: FsAccess {
                read: true,
                write: true,
                execute: false,
                ioctl: false,
                create_dirs: false,
            },
        });
    }
    if config.allow_docker {
        fs_rules.push(FsRule {
            nofollow: false,
            path: home.join(".docker"),
            access: FsAccess {
                read: true,
                write: false,
                execute: false,
                ioctl: false,
                create_dirs: false,
            },
        });
        // TestContainers' own config (`docker.host`), read-only like on
        // macOS (#209). The rule follows a symlink, so the resolved target is
        // checked too: a link into `~/.ssh` would otherwise grant the key.
        let tc_props = home.join(".testcontainers.properties");
        if policy::first_party_read_target(home, &tc_props).is_some() {
            fs_rules.push(FsRule {
                nofollow: false,
                path: tc_props,
                access: FsAccess {
                    read: true,
                    write: false,
                    execute: false,
                    ioctl: false,
                    create_dirs: false,
                },
            });
        }
    }

    // ── Home config files: individual read-only rules ──
    // Landlock PathBeneath rules are always recursive — a rule on $HOME
    // would grant read to the entire home tree including ~/.ssh, ~/.gnupg.
    // Instead, enumerate the specific config files/dirs that tools need.
    //
    // A rule path is opened with `O_PATH` and no `O_NOFOLLOW`, so Landlock binds
    // it to whatever the symlink resolves to. A dotfiles home that points
    // `~/.gitconfig` at `~/.git-credentials` or `~/.netrc` would hand the agent
    // that inode through a rule that names something harmless, and Landlock is
    // grant-only, so there is no deny to lose to. `first_party_read_target`
    // resolves the link and refuses a target anywhere inside a credential
    // directory. `grant_is_refused`, the filter `extra_read` goes through
    // above, is not enough here: it lets a user name `~/.ssh/known_hosts` on
    // purpose, and a `~/.gitconfig -> ~/.ssh/id_ed25519` link carries no such
    // intent.
    let home_config = policy::HOME_CONFIG_FILES.iter().map(|f| home.join(f));
    for path in home_config.chain(policy::gh_config_files_elsewhere(home)) {
        if policy::first_party_read_target(home, &path).is_none() {
            continue;
        }
        fs_rules.push(FsRule {
            nofollow: false,
            path,
            access: FsAccess {
                read: true,
                write: false,
                execute: false,
                ioctl: false,
                create_dirs: false,
            },
        });
    }
    // yarn 1 (#881), checked like an AppDir: a link onto or around a
    // credential directory is refused, any other link is followed.
    // The grant covers `config` too, so it is skipped when `config` is one
    // the file check refuses (a hardlinked key, say).
    // ponytail: checks `config` only, not every file under `global/`.
    let yarn_dir = home.join(policy::YARN_CONFIG_DIR);
    let yarn_rc = yarn_dir.join("config");
    if std::fs::metadata(&yarn_dir).is_ok_and(|m| m.is_dir())
        && !refused_link(home, &yarn_dir, "yarn config directory")
        && (yarn_rc.symlink_metadata().is_err()
            || policy::first_party_read_target(home, &yarn_rc).is_some())
    {
        fs_rules.push(FsRule {
            nofollow: false,
            path: yarn_dir,
            access: FsAccess {
                read: true,
                write: false,
                execute: false,
                ioctl: false,
                create_dirs: false,
            },
        });
    }

    // ── Agent-specific directories ──
    if config.agent.needs_copilot_dir() {
        // ~/.copilot itself is an ordinary AgentDir now (agent.rs `config_dirs`)
        // and is emitted by the agent_dirs loop below, execute included — that
        // execve grant is carried over from the rule this replaced, not
        // required by the .node addons, which dlopen with READ_FILE (#243).
        // `sandbox.deny_copilot_dir_exec` withdraws it (#324).
        //
        // Copilot SEA cache — auto-updaters download newer versions here.
        // Execute is required for Node to spawn the newer ripgrep / helpers.
        // (Write access is already inherited from the broader ~/.cache allow).
        // Resolved as Copilot resolves it (#374): only `~/.cache/copilot/pkg`
        // unless a cache variable moves it, and never into a writable tree,
        // where this rule would union with the write grant.
        for path in super::copilot_pkg_grants(config, "linux") {
            fs_rules.push(FsRule {
                nofollow: false,
                path,
                access: FsAccess {
                    read: true,
                    write: false,
                    execute: true,
                    ioctl: false,
                    create_dirs: false,
                },
            });
        }
    }
    for dir in config.agent_dirs {
        if refused_link(home, &dir.path, "agent directory") {
            continue;
        }
        fs_rules.push(FsRule {
            nofollow: false,
            path: dir.path.clone(),
            access: FsAccess {
                read: true,
                write: dir.write,
                // `process_exec` alone, for the reason spelled out on the home
                // tool dirs above (#243). `map_exec` is deliberately ignored
                // rather than unused: Landlock EXECUTE is checked on execve()
                // and the loader reaches mmap(PROT_EXEC) with READ_FILE, so
                // honouring it would grant full execve for a right dlopen does
                // not need. Copilot is the first AgentDir to set it, and its
                // addons load here without it.
                execute: dir.process_exec,
                ioctl: false,
                // Landlock cannot scope creation to a name, so this is the
                // parent-wide MakeDir|RemoveDir — and `prepare_impl` clears it
                // again unless bubblewrap resolved active (see the field doc).
                create_dirs: !dir.create_dirs.is_empty(),
            },
        });
        // File-level write grants within a read-only dir
        for file in &dir.write_files {
            let path = dir.path.join(file);
            if policy::first_party_read_target(home, &path).is_none() {
                crate::ui::warn(&format!(
                    "{} links into a credential directory, so it is not granted.",
                    path.display()
                ));
                continue;
            }
            fs_rules.push(FsRule {
                nofollow: false,
                path,
                access: FsAccess {
                    read: true,
                    write: true,
                    execute: false,
                    ioctl: false,
                    create_dirs: false,
                },
            });
        }
    }

    // ── Network rules (requires ABI v4+, kernel 6.7+) ──
    // Default: allow HTTPS (443) — Copilot needs it to reach GitHub APIs.
    // This mirrors the macOS SBPL profile which allows outbound 443.
    //
    // Proxy-forced mode (#53): drop the 443 seed so the ONLY allowed egress
    // port is the proxy port (plus any configured localhost ports). Landlock
    // network rules are port-based and CANNOT pin to localhost, so restricting
    // the allowed port set to the proxy port is how we force all HTTPS traffic
    // through the CONNECT proxy — a direct connect to any host on :443 is then
    // kernel-denied, defeating the `env -u HTTPS_PROXY` / raw-socket bypass.
    //
    // Fail closed: if `proxy_forced` is set but no proxy port is present
    // (a contradiction the orchestration in main.rs already prevents), we still
    // emit a policy with NO 443 rule rather than silently re-seeding 443 — an
    // over-restrictive (deny) policy is the safe failure, not an open one.
    //
    // Residual (Linux only): because Landlock is port-based, allowing the proxy
    // port also allows `evil.com:<proxy_port>` if something listens there. That
    // narrow channel is closed by #114 (netns + localhost pinning). On macOS the
    // SBPL profile pins to `localhost:<proxy_port>`, so there is no residual.
    let mut net_rules = if config.proxy_forced {
        Vec::new()
    } else {
        vec![NetRule { port: 443 }]
    };
    if let Some(port) = config.proxy_port
        && !net_rules.iter().any(|r| r.port == port)
    {
        net_rules.push(NetRule { port });
    }
    // `extra_ports` (#297) is dropped under proxy-forced for the same reason the
    // 443 seed is: a port rule here is a direct kernel egress path to any remote
    // host on that port, outside the proxy and so outside its domain filtering
    // and its log. Keeping it would widen the documented `evil.com:<proxy_port>`
    // residual to a port the user has already announced. The proxy still allows
    // CONNECT tunnels on these ports, so proxy-aware tools keep working; only
    // raw TCP loses the path. `main.rs` warns when the two are combined.
    if !config.proxy_forced {
        for &port in config.extra_ports {
            if !net_rules.iter().any(|r| r.port == port) {
                net_rules.push(NetRule { port });
            }
        }
    }
    for &port in config.localhost_ports {
        if !net_rules.iter().any(|r| r.port == port) {
            net_rules.push(NetRule { port });
        }
    }

    // Reserve the fixed MCP OAuth loopback callback port (#1017) only when the
    // MCP broker holds it for this session. Landlock is allowlist-only with no
    // deny/range rule, so `AccessNet::BindTcp` is handled only then (granting
    // ephemeral `bind(0)` plus `localhost_ports`, excluding
    // `OAUTH_CALLBACK_PORT`); in all other sessions `BindTcp` is left
    // unhandled so dev servers can bind any port.
    let restrict_net_bind = config.restrict_oauth_bind;
    let mut bind_rules = Vec::new();
    if restrict_net_bind {
        // A port-0 grant lets the kernel pick any ephemeral port, 62471
        // included, and Landlock has no deny rule to carve it out. Once the
        // guard holds the port no bind can get it; until then (another holder
        // still owns it and the guard is retrying) ephemeral binds stay denied.
        if config.oauth_port_claimed {
            bind_rules.push(NetRule { port: 0 });
        }
        for &port in config.localhost_ports {
            if port != 0
                && port != policy::OAUTH_CALLBACK_PORT
                && !bind_rules.iter().any(|r| r.port == port)
            {
                bind_rules.push(NetRule { port });
            }
        }
    }

    // Denied dotfiles and denied files are handled by simply NOT adding
    // them to the ruleset — Landlock is deny-by-default.
    //
    // Note: This means we cannot deny subpaths within an allowed tree
    // (e.g. .env files, or .git/hooks, inside the project dir). For .env the
    // proxy blocks exfiltration (defense-in-depth). But project-internal
    // .git/hooks / .git/config / .gitmodules / .cplt.toml stay WRITABLE here —
    // env hardening does NOT stop an agent from planting a hook that runs
    // unsandboxed on the next git invocation. That gap is closed only by the
    // Bubblewrap read-only re-bind. See module-level doc comment.

    // Landlock network rules are port-based only — they cannot distinguish
    // localhost from remote hosts. When allow_localhost_any is true, we must
    // disable kernel-level ConnectTcp restriction entirely (the proxy still
    // provides domain filtering and port enforcement for remote connections).
    let restrict_net_connect = !config.allow_localhost_any;

    // ── The cplt binary itself: read + execute ──
    //
    // The guard wrappers are `exec <cplt> git-gate ...` / `gh-gate ...` — they
    // re-enter this binary from inside the sandbox to reach the decision. macOS
    // gets that for free from a blanket `(allow process-exec)`; Landlock has no
    // such thing, so without an explicit rule the wrapper dies with
    // "exec: /path/to/cplt: Permission denied" and *every* git command fails —
    // `status`, `log`, `--version`, not only `push`.
    //
    // It worked at all only by accident of layout: the usual install locations
    // are already granted read+execute by something else — `/usr/local`,
    // `/snap` and `/home/linuxbrew/.linuxbrew` via LINUX_TOOL_DIRS,
    // `~/.local/bin` (`install.sh`'s default) and `~/.cargo/bin` via
    // HOME_TOOL_DIRS — so those installs re-entered fine. Nothing covers
    // `~/bin`, which `install.sh` picks when that is the writable directory on
    // PATH, or wherever `--dir` points, and there the wrapper died. The guard's
    // own design requires this grant; leaving it to depend on where the user
    // installed cplt is what made it look like it worked.
    //
    // The file, not its directory: `~/.local/bin` holds whatever else the user
    // put there, and none of it needs to become executable inside the sandbox.
    // No boundary is given up — `gh-gate`/`git-gate` take their policy from
    // argv, so an agent that can exec cplt can pass its own flags, but it could
    // always do that when cplt lived in a granted directory, and it can skip the
    // wrapper entirely by calling git by absolute path. The guard is a policy on
    // intent, not a boundary.
    //
    // Emitted last, and only after the same writable-tree overlap check
    // `sandbox::validate_exec_grants` applies to every user `allow.exec` grant.
    // This grant is generated rather than written by the user, so there is no
    // config line to refuse at — but it is the same pair, and Landlock is
    // additive: a write rule on an ancestor unions with an execute rule on a
    // child and nothing can subtract it. Install cplt under a tree that is
    // writable-but-not-executable and the agent gets `WriteFile` from that
    // tree's rule and `Execute` from this one, which is the binary-drop staging
    // path `validate_exec_grants` exists to refuse. `/tmp` is exactly that
    // shape by default — untar a release there to try it out and the pair is
    // real — while `~/.local/bin`, `~/.cargo/bin` and `/usr/local` are
    // read-only and already executable, and the project dir already carries
    // execute by design, so none of them trip it.
    //
    // The check runs against the rules actually emitted rather than against
    // `sandbox::writable_trees`, because what matters is whether execute is
    // *new* here. The project and scratch dirs are writable and executable by
    // design; skipping the grant there would break the guard to close a hole
    // that is already open by construction.
    match std::env::current_exe() {
        Ok(cplt_bin) => match writable_non_exec_tree_over(&fs_rules, &cplt_bin) {
            // Warn and skip rather than grant. Skipping means the wrappers
            // cannot re-enter and every guarded git and gh command fails
            // loudly, which is the right way round: a guard that has stopped
            // working says so, where a silently writable-and-executable cplt
            // binary does not.
            Some(tree) => {
                // Same rule set the finding came from, so the suggestion cannot
                // name a location this run's `allow.write` has made writable.
                let safe: Vec<String> = ["/usr/local/bin", "~/.local/bin"]
                    .iter()
                    .map(|d| {
                        let expanded = d
                            .strip_prefix("~/")
                            .map_or_else(|| std::path::PathBuf::from(d), |rel| home.join(rel));
                        (d, expanded.join("cplt"))
                    })
                    .filter(|(_, probe)| writable_non_exec_tree_over(&fs_rules, probe).is_none())
                    .map(|(d, _)| (*d).to_string())
                    .collect();
                let advice = if safe.is_empty() {
                    "Install cplt outside that tree, or drop the write grant covering it, and rerun."
                        .to_string()
                } else {
                    format!(
                        "Install cplt outside that tree ({}) and rerun.",
                        safe.join(" or ")
                    )
                };
                // The consequence is Landlock's, not Seatbelt's: on macOS
                // `process-exec` is granted profile-wide, so the wrapper
                // re-enters whether or not this rule was emitted, and nothing
                // fails. This function still runs there — `cplt check` builds
                // its explanation from it — so the unconditional claim told
                // macOS users their guards were about to break, and then
                // nothing broke. A guard that cries wolf about itself teaches
                // people to ignore it (#400).
                let consequence = if cfg!(target_os = "linux") {
                    "so the gh and git guard wrappers cannot re-execute cplt — every guarded \
                     command will fail with \"Permission denied\""
                } else {
                    "so the rule is skipped. On this platform the wrappers still re-enter, \
                     because the profile grants process-exec generally — but the binary staying \
                     agent-writable is the hazard on its own"
                };
                crate::ui::warn(&format!(
                    "the cplt binary at {} sits under {}, which the sandbox makes writable. \
                     Granting it execute would let the agent overwrite cplt and run it, {consequence}. {advice}",
                    cplt_bin.display(),
                    tree.path.display()
                ));
            }
            None => fs_rules.push(FsRule {
                nofollow: false,
                path: cplt_bin,
                access: FsAccess {
                    read: true,
                    write: false,
                    execute: true,
                    ioctl: false,
                    create_dirs: false,
                },
            }),
        },
        // Say so rather than silently rebuilding the bug. Dropping the rule
        // quietly is exactly the failure #348 fixed, and the symptom — every
        // git command failing with "Permission denied" from a wrapper — gives
        // no hint of the cause.
        Err(e) => crate::ui::warn(&format!(
            "cannot locate the cplt binary ({e}); the gh and git guard wrappers \
             re-execute it, so every guarded command will fail with \
             \"Permission denied\". Disable the guards or reinstall cplt."
        )),
    }

    let mut precreate_dirs: Vec<_> = tool_dirs
        .into_iter()
        .filter(|d| d.dir.write)
        .map(|d| d.path)
        .collect();
    precreate_dirs.extend(
        fs_rules
            .iter()
            .filter(|rule| {
                rule.access.write && rule.access.execute && rule.path.starts_with(&cache_base)
            })
            .map(|rule| rule.path.clone()),
    );
    // Never create under another HOME (the passwd one, when this launch was
    // given a different HOME): its tool dirs belong to that account (#1273).
    // A relocated dir outside every HOME (GOPATH=/opt/go) is still created.
    let other_home = crate::config::account_home().filter(|a| a != home);
    precreate_dirs
        .retain(|d| d.starts_with(home) || other_home.as_ref().is_none_or(|a| !d.starts_with(a)));
    precreate_dirs.sort();
    precreate_dirs.dedup();

    LandlockPolicy {
        fs_rules,
        net_rules,
        bind_rules,
        restrict_net_connect,
        restrict_net_bind,
        proxy_forced: config.proxy_forced,
        home_dir: home.to_path_buf(),
        precreate_dirs,
        plain_file,
    }
}

/// Keep `hidden` files (an OpenCode v2 session's host `service.json`, #719)
/// out of every rule. Landlock cannot carve a file out of a granted
/// directory, so a rule on a file's parent is replaced by one rule per entry,
/// with the same access, minus the hidden names. Entries the host creates
/// later are never granted. Any other rule that covers a file (an ancestor,
/// or a link to it) is refused rather than left to expose it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn hide_files(
    rules: &mut Vec<FsRule>,
    plain_file: &mut Option<usize>,
    hidden: &[PathBuf],
) -> Result<(), String> {
    let canon = crate::config::canonicalize_deepest;
    let files: Vec<PathBuf> = hidden.iter().map(|f| canon(f)).collect();
    // A hard link is the same file under another name, which no name-based
    // rule can keep out.
    for f in &files {
        use std::os::unix::fs::MetadataExt as _;
        if std::fs::symlink_metadata(f).is_ok_and(|m| m.nlink() > 1) {
            return Err(format!(
                "OpenCode v2 keeps the host service file {} away from the agent, but it \
                 has more than one hard link, so another name could expose it. Remove the \
                 extra link. See https://github.com/navikt/cplt/issues/719",
                f.display()
            ));
        }
    }
    let mut i = 0;
    while i < rules.len() {
        let dir = canon(&rules[i].path);
        let Some(file) = files.iter().find(|f| f.starts_with(&dir)) else {
            i += 1;
            continue;
        };
        if file.parent() != Some(dir.as_path()) {
            return Err(format!(
                "OpenCode v2 keeps the host service file {} away from the agent, but the \
                 grant on {} covers it, and Landlock cannot take a file back out of a \
                 granted directory. Launch from a narrower project dir, or narrow that \
                 allow.read/allow.write entry. See https://github.com/navikt/cplt/issues/719",
                file.display(),
                rules[i].path.display()
            ));
        }
        let rule = rules.remove(i);
        if let Some(p) = plain_file.as_mut().filter(|p| **p > i) {
            *p -= 1;
        }
        let skip: Vec<_> = files
            .iter()
            .filter(|f| f.parent() == Some(dir.as_path()))
            .filter_map(|f| f.file_name())
            .collect();
        // Appended, so the loop checks each entry too: a link to an ancestor
        // or to the file itself is refused above.
        // A link out of the dir is skipped: the dir rule never reached its
        // target, and Landlock would grant whatever it names (an agent with
        // write access here could have planted `x -> ~/.ssh/id_ed25519`).
        // The rule names the checked target and is opened without following
        // links, so an entry swapped for a link after this check fails the
        // launch instead of moving the grant.
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let Ok(real) = std::fs::canonicalize(e.path()) else {
                continue;
            };
            // A link back to the dir or above it (`ln -s . loop`) would expand
            // this dir again, forever.
            if dir.starts_with(&real) {
                continue;
            }
            if real.starts_with(&dir) && !skip.contains(&e.file_name().as_os_str()) {
                if rules.len() > 100_000 {
                    return Err(format!(
                        "{} has too many entries to grant one by one for OpenCode v2. \
                         See https://github.com/navikt/cplt/issues/719",
                        dir.display()
                    ));
                }
                rules.push(FsRule {
                    path: real,
                    nofollow: true,
                    ..rule.clone()
                });
            }
        }
    }
    Ok(())
}

/// How [`describe_policy`] lists the root `AGENTS.md` rule (#252), as one
/// string so `PreparedSandbox::revoke_root_agents_md` can remove exactly it.
pub(crate) fn root_agents_md_description(file: &Path) -> String {
    format!(
        "## Read only, repository-root AGENTS.md\n  {}\n\n",
        file.display()
    )
}

/// Human-readable summary of the Landlock policy for `--print-profile`.
pub fn describe_policy(policy: &LandlockPolicy) -> String {
    let mut out = String::new();
    out.push_str("# Landlock filesystem policy (deny-by-default)\n");
    out.push_str("# Only listed paths are accessible. Everything else is denied.\n\n");

    let mut full = Vec::new();
    let mut read_exec = Vec::new();
    let mut read_write = Vec::new();
    let mut read_only = Vec::new();
    let mut write_only = Vec::new();

    for (i, rule) in policy.fs_rules.iter().enumerate() {
        if policy.plain_file == Some(i) {
            continue;
        }
        let a = &rule.access;
        match (a.read, a.write, a.execute) {
            (true, true, true) => full.push(&rule.path),
            (true, false, true) => read_exec.push(&rule.path),
            (true, true, false) => read_write.push(&rule.path),
            (true, false, false) => read_only.push(&rule.path),
            (false, true, false) => write_only.push(&rule.path),
            _ => {} // other combinations are unusual
        }
    }

    if !full.is_empty() {
        out.push_str("## Full access (read + write + execute)\n");
        for p in &full {
            let _ = writeln!(out, "  {}", p.display());
        }
        out.push('\n');
    }
    if !read_exec.is_empty() {
        out.push_str("## Read + execute\n");
        for p in &read_exec {
            let _ = writeln!(out, "  {}", p.display());
        }
        out.push('\n');
    }
    if !read_write.is_empty() {
        out.push_str("## Read + write\n");
        for p in &read_write {
            let _ = writeln!(out, "  {}", p.display());
        }
        out.push('\n');
    }
    if !read_only.is_empty() {
        out.push_str("## Read only\n");
        for p in &read_only {
            let _ = writeln!(out, "  {}", p.display());
        }
        out.push('\n');
    }
    if !write_only.is_empty() {
        out.push_str("## Write only\n");
        for p in &write_only {
            let _ = writeln!(out, "  {}", p.display());
        }
        out.push('\n');
    }
    if let Some(rule) = policy.plain_file.and_then(|i| policy.fs_rules.get(i)) {
        out.push_str(&root_agents_md_description(&rule.path));
    }

    if !policy.restrict_net_connect {
        out.push_str("## Network (TCP connect)\n");
        out.push_str("  UNRESTRICTED (--allow-localhost-any; proxy provides filtering)\n\n");
    } else if !policy.net_rules.is_empty() {
        out.push_str("## Network (TCP connect, requires kernel 6.7+ / ABI v4)\n");
        for rule in &policy.net_rules {
            let _ = writeln!(out, "  port {}", rule.port);
        }
        out.push('\n');
    }
    if policy.restrict_net_bind {
        out.push_str("## Network (TCP bind, requires kernel 6.7+ / ABI v4)\n");
        for rule in &policy.bind_rules {
            if rule.port == 0 {
                out.push_str("  port 0 (ephemeral)\n");
            } else {
                let _ = writeln!(out, "  port {}", rule.port);
            }
        }
        let _ = writeln!(
            out,
            "  # port {} (OAuth callback) is denied; on kernels < 6.7 (ABI < v4) without net rules,\n\
             # the host broker's 127.0.0.1:{} listener (and bwrap netns if active) is the fallback.",
            policy::OAUTH_CALLBACK_PORT,
            policy::OAUTH_CALLBACK_PORT
        );
        out.push('\n');
    } else {
        out.push_str("## Network (TCP bind)\n");
        out.push_str("  UNRESTRICTED (no broker OAuth callback port guard active)\n\n");
    }

    out.push_str("# Note: Landlock is allowlist-only. Paths not listed above are denied.\n");
    out.push_str(
        "# Landlock cannot deny subpaths inside the writable project dir, so\n\
         # .env/.pem reads are mitigated only by proxy exfiltration filtering,\n\
         # and .git/hooks / .git/config / .gitmodules / .cplt.toml stay WRITABLE\n\
         # (a persistence asymmetry vs macOS). Bubblewrap, when active, re-binds\n\
         # the project's pre-existing git-persistence paths read-only.\n",
    );

    out
}

// ── Linux-only: Landlock kernel application ────────────────────

/// Highest kernel-supported Landlock ABI as a plain version number.
///
/// Delegates to [`check_availability`], which performs the single-syscall
/// version probe (never securityfs: `/sys/kernel/security/landlock/abi_version`
/// is root-only on some hosts such as GitHub Actions runners, so file-based
/// probing under-reports availability).
#[cfg(target_os = "linux")]
pub fn available_abi_version() -> Option<u32> {
    // `landlock::ABI` carries the version as its discriminant (`V1 = 1` …
    // `V9 = 9`), so the cast IS the mapping. This used to be a hand-kept
    // `match` with a `_ => 1` fallback, which silently reported 1 for every
    // ABI whose arm was missing — not merely under-reporting: it makes
    // `require_landlock!(n)` in the Linux suite panic on a capable host and
    // inverts the ABI-conditional tests. A cast cannot drift out of date, so
    // the bug class is gone rather than guarded against.
    Some(check_availability().ok()? as u32)
}

/// Check Landlock availability and return the highest supported ABI version.
///
/// # Single-probe, best-effort strategy
///
/// This performs the officially recommended availability probe: one
/// `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` syscall,
/// which returns the highest ABI version the running kernel supports (or a
/// negative errno if Landlock is unavailable). It replaces the historical
/// V6→V1 hard-requirement probe loop.
///
/// Enforcement logic deliberately does **not** branch on the returned version:
/// the actual ruleset is built with [`CompatLevel::BestEffort`], so the
/// `landlock` crate transparently drops the access rights the kernel lacks
/// (see [`build_best_effort_ruleset`]). This keeps cplt portable across kernels
/// 5.13 → 6.12+ without per-ABI feature branching, which the crate authors
/// explicitly discourage ("it is difficult to track detailed ABI differences").
/// The returned version is used only for diagnostics (`--doctor`) and the
/// "network filtering unavailable on this kernel" warning.
///
/// The version query is a direct syscall, not a securityfs read, so it works
/// even where `/sys/kernel/security/landlock/abi_version` is root-only
/// (e.g. GitHub Actions runners).
///
/// Called in the parent process during `prepare()` — never in `pre_exec`.
#[cfg(target_os = "linux")]
pub fn check_availability() -> Result<ABI, String> {
    // LANDLOCK_CREATE_RULESET_VERSION flag (== 1): asks the kernel for the
    // supported ABI version instead of creating a real ruleset.
    const LANDLOCK_CREATE_RULESET_VERSION: libc::c_ulong = 1;

    // SAFETY: a NULL attr with size 0 plus the VERSION flag is the documented
    // version-query form of landlock_create_ruleset(2). It allocates no file
    // descriptor and has no side effects; it only returns the ABI version.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };

    if ret < 1 {
        return Err("Landlock is not available on this system.\n\
             Requires Linux 5.13+ with Landlock enabled in the kernel.\n\
             Check: cat /sys/kernel/security/lsm (should include 'landlock')"
            .to_string());
    }

    // Clamp to the highest ABI this build understands. A newer kernel reporting
    // a version above V9 is treated as V9 — best-effort construction still
    // opportunistically enables every feature the kernel supports.
    let abi = match ret {
        1 => ABI::V1,
        2 => ABI::V2,
        3 => ABI::V3,
        4 => ABI::V4,
        5 => ABI::V5,
        6 => ABI::V6,
        7 => ABI::V7,
        8 => ABI::V8,
        _ => ABI::V9,
    };
    Ok(abi)
}

/// Build a created Landlock ruleset using the official best-effort pattern.
///
/// # Why best-effort (kernel-version portability)
///
/// Rather than probing each ABI level and hard-requiring a specific one, we
/// declare the **maximum** feature set once and let the `landlock` crate strip
/// whatever the running kernel cannot enforce:
///
/// * The ABI v1 filesystem baseline is a **hard requirement**. If the kernel
///   cannot enforce even v1 filesystem access control, ruleset construction
///   fails here and the sandbox refuses to run (fail closed — see below).
/// * Everything above v1 (Refer, Truncate, IoctlDev, TCP-connect scoping, …) is
///   declared under [`CompatLevel::BestEffort`] — the v6 set as a block, plus
///   `ResolveUnix` (v9) and `Scope::AbstractUnixSocket` (v6) named
///   individually — so on older kernels those rights are silently dropped
///   instead of causing a hard error.
///
/// This lets one binary degrade gracefully across kernels 5.13 → 7.1+ without
/// branching on the ABI version in application code.
///
/// # What the v9/v6 additions buy, and where they buy nothing
///
/// * `AccessFs::ResolveUnix` (v9, kernel **7.1**) is the only right that can
///   gate `connect(2)` to a **pathname** UNIX socket. It is what stops the
///   `/run/user/<uid>/bus` → `systemd-run --user` escape at the kernel. On any
///   kernel below 7.1 the crate drops it and **nothing** in Landlock replaces
///   it — the mount masks in `sandbox_bubblewrap` are then the only defence,
///   and only when bwrap actually runs. Today that means: on essentially every
///   deployed kernel (Ubuntu 24.04 = 6.8, Debian 13 = 6.12, Fedora 42 ≈ 6.15)
///   this line does nothing at all.
/// * `Scope::AbstractUnixSocket` (v6, kernel 6.12) blocks connecting to
///   **abstract** sockets created outside the sandbox — X11 input injection via
///   `@/tmp/.X11-unix/X0` being the motivating case. Abstract sockets have no
///   path, so bwrap cannot mask them; below 6.12 that channel stays open.
///   What it costs: Xlib tries the abstract name first and falls back to the
///   pathname socket `/tmp/.X11-unix/X0`, which stays reachable (`/tmp` is
///   granted read+write), so X clients still connect — they just lose the
///   abstract shortcut. Under bubblewrap X11 is already unreachable either
///   way, since `/tmp` is a fresh tmpfs. Sockets the agent's own children
///   create are inside the domain and unaffected. Note #114's `--unshare-net`
///   would close this channel on any kernel, since abstract sockets are
///   scoped to a network namespace.
///
/// Both are requested best-effort, so neither can turn a sandbox that works
/// today into one that fails to start.
///
/// # Fail-closed contract
///
/// Best-effort applies to *feature downgrade across ABI versions only*, never
/// to skipping enforcement. The hard-required v1 baseline plus the
/// `RulesetStatus::NotEnforced` check at each `restrict_self()` call site
/// guarantee the sandbox never silently runs the agent unsandboxed.
///
/// `restrict_net_connect` controls whether TCP connect is handled at all: when
/// false (e.g. `--allow-localhost-any`) we do not handle `AccessNet::ConnectTcp`,
/// leaving connect unrestricted by Landlock (the proxy provides filtering).
///
/// `restrict_net_bind` controls whether TCP bind is handled at all (#1017): it
/// is true only when the MCP broker holds the OAuth callback port for this
/// session, so dev servers stay unrestricted in all other sessions.
#[cfg(target_os = "linux")]
fn build_best_effort_ruleset(
    restrict_net_connect: bool,
    restrict_net_bind: bool,
) -> std::io::Result<landlock::RulesetCreated> {
    use landlock::{
        ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, Ruleset, RulesetAttr, Scope,
    };

    let ruleset = Ruleset::default()
        // SECURITY: hard-require the v1 filesystem baseline — fail closed if the
        // kernel cannot provide even that.
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(ABI::V1))
        .map_err(std::io::Error::other)?
        // Opportunistically request everything up to v6; the crate drops the
        // unsupported rights on older kernels.
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(ABI::V6))
        .map_err(std::io::Error::other)?
        // ResolveUnix (v9) is requested by name rather than via
        // `AccessFs::from_all(ABI::V9)`. In this crate version the two happen
        // to be equivalent (v7 and v8 add no `AccessFs` right; `from_all(V9)`
        // == `from_all(V6) | ResolveUnix`), but naming it keeps a future crate
        // bump from silently pulling an unknown right into the *handled* set —
        // and in Landlock, handled-but-never-granted means denied, so that
        // would break exactly the newest kernels this line exists to protect.
        .handle_access(AccessFs::ResolveUnix)
        .map_err(std::io::Error::other)?
        // Scope abstract UNIX sockets out of the domain (v6, kernel 6.12+).
        // Named individually for the same reason (v6 also defines
        // `Scope::Signal`, which cplt deliberately does not request: bwrap's
        // PID namespace already covers cross-domain signalling, and requesting
        // it without bwrap would break nothing but buys little).
        .scope(Scope::AbstractUnixSocket)
        .map_err(std::io::Error::other)?;

    // Handle TCP connect (ABI v4+) only when network restriction is enabled.
    // Handle TCP bind (ABI v4+) only when the MCP broker holds the OAuth
    // callback port (62471) for this session, so it stays unbindable even
    // under `--allow-localhost-any` without restricting dev servers otherwise.
    // Under BestEffort both are silently dropped on kernels < 6.7 (ABI < v4)
    // that lack Landlock net rules; fallback there is the host broker's
    // exclusive 127.0.0.1:62471 listener (plus bwrap netns when active).
    let ruleset = if restrict_net_bind {
        ruleset
            .handle_access(AccessNet::BindTcp)
            .map_err(std::io::Error::other)?
    } else {
        ruleset
    };
    let ruleset = if restrict_net_connect {
        ruleset
            .handle_access(AccessNet::ConnectTcp)
            .map_err(std::io::Error::other)?
    } else {
        ruleset
    };

    ruleset.create().map_err(std::io::Error::other)
}

/// Pre-compute all sandbox data in the parent process.
///
/// This does all I/O and allocation before fork(), so the `pre_exec`
/// hook only needs to make raw syscalls. This avoids async-signal-safety
/// issues when forking a multi-threaded process (the proxy thread may
/// be running).
///
/// File descriptors are opened here with `O_PATH | O_CLOEXEC`. The
/// `CString` allocation for path conversion happens safely in the parent.
/// The child's `pre_exec` hook receives only raw fd numbers.
///
/// Exception: paths that are magic symlinks (e.g. `/proc/self`) cannot
/// be resolved in the parent because they would yield the parent's pid.
/// These are stored in `deferred_paths` and opened with a single `open()`
/// call in the child after fork.
///
/// Platform difference: Landlock operates on File Descriptors, so a path
/// that does not exist will not be added to the final Landlock sandbox.
/// This is contrary to the way it is done on macOS, where paths with write
/// access will always be included.
///
/// Called once in `prepare()`. The returned `PrecomputedSandbox` is
/// cloned into the `pre_exec` closure.
/// Fail-closed gate for proxy-forced mode (#53).
///
/// `proxy_forced` locks kernel egress to the proxy port, which is only
/// enforceable via Landlock's `ConnectTcp` access right (ABI v4+, kernel 6.7+).
/// On older kernels that right is unavailable, so no net rule is ever applied —
/// returning an error here makes the caller refuse to launch rather than run the
/// agent with unrestricted direct networking behind a misleading warning.
///
/// Returns `Ok(())` when not in proxy-forced mode (the caller's existing
/// warn-and-continue behavior is unaffected) or when the ABI can enforce the
/// restriction.
#[cfg(target_os = "linux")]
fn check_proxy_forced_enforceable(
    proxy_forced: bool,
    abi_version: ABI,
    restrict_net_connect: bool,
) -> Result<(), String> {
    if proxy_forced && abi_version < ABI::V4 {
        return Err(format!(
            "proxy.forced requires kernel-level network restriction \
             (Landlock ABI v4+, kernel 6.7+), which this kernel does not support \
             (probed ABI v{abi_version}); cannot honor forced egress. \
             Upgrade the kernel or disable proxy.forced."
        ));
    }
    // Defense in depth: proxy.forced also requires net-connect restriction to be
    // ON. `restrict_net_connect` is false only when `allow_localhost_any` is set,
    // a combination main.rs already rejects before launch — but guard it here at
    // the enforcement layer too, so a future launch path that forgets the
    // orchestration conflict check can never silently launch with open
    // networking. This never fires on a valid current path.
    if proxy_forced && !restrict_net_connect {
        return Err(
            "proxy.forced requires kernel network restriction, but it is disabled by \
             allow_localhost_any; refusing to launch (fail-closed, no open networking)."
                .to_string(),
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn precompute(policy: LandlockPolicy) -> Result<PrecomputedSandbox, String> {
    let abi_version = check_availability()?;
    let seccomp_filter = build_seccomp_filter(policy.proxy_forced);

    // Fail closed (#53): proxy-forced mode locks kernel egress to the proxy port
    // (the default `*:443` allow is dropped). Enforcing that requires Landlock
    // TCP-connect restriction (ConnectTcp, ABI v4+ / kernel 6.7+). If the kernel
    // cannot enforce it, warn-and-continue would launch the agent with open
    // direct networking — the exact bypass proxy-forced exists to close. Refuse
    // to launch instead. The non-forced path keeps its warn-and-continue
    // behavior below. macOS SBPL is unaffected (it enforces regardless).
    check_proxy_forced_enforceable(
        policy.proxy_forced,
        abi_version,
        policy.restrict_net_connect,
    )?;

    if abi_version < ABI::V4 && policy.restrict_net_connect {
        // Check if proxy is configured (proxy_port would have been added to net_rules)
        let has_proxy = policy.net_rules.iter().any(|r| r.port != 443);
        if has_proxy {
            ui::warn(&format!(
                "Landlock ABI v{abi_version} (kernel < 6.7): \
                 TCP port filtering unavailable. Network security provided by proxy only."
            ));
        } else {
            ui::error(&format!(
                "WARNING: Landlock ABI v{abi_version} (kernel < 6.7) \
                 and no proxy configured, so outbound network is UNRESTRICTED. \
                 Use --with-proxy or upgrade to kernel 6.7+ for network isolation."
            ));
        }
    }

    // Pre-create writable HOME_TOOL_DIRS and explicit cache-exec directories
    // that may not exist yet.
    // Landlock requires open(O_PATH) to succeed, so non-existent paths are
    // silently skipped. Writable cache dirs (e.g. ~/.cargo/registry) are
    // expected to be created on first use by build tools — we ensure they
    // exist so the Landlock rule can be applied and the sandboxed process
    // can actually write there.
    //
    // Scope: only HOME_TOOL_DIRS with write=true and cache-exec paths. We do NOT
    // pre-create user --allow-write paths, socket paths, or arbitrary writable
    // rules — those require the user to set up the filesystem themselves.
    for path in &policy.precreate_dirs {
        if std::fs::symlink_metadata(path).is_err() {
            let _ = std::fs::create_dir_all(path);
        }
    }

    let (pre_opened_fds, deferred_paths, deferred_plain_file) = open_fs_rules(&policy)?;

    let net_rules = policy.net_rules.clone();
    let bind_rules = policy.bind_rules.clone();
    let restrict_net_connect = policy.restrict_net_connect;
    let restrict_net_bind = policy.restrict_net_bind;

    Ok(PrecomputedSandbox {
        pre_opened_fds,
        deferred_paths,
        deferred_plain_file,
        net_rules,
        bind_rules,
        restrict_net_connect,
        restrict_net_bind,
        seccomp_filter,
    })
}

/// Raise the soft open-file limit (`RLIMIT_NOFILE`) toward `rlim_max` when the
/// current soft limit cannot hold `rule_count` pre-opened `O_PATH` descriptors
/// plus headroom for the process's other descriptors (#590).
///
/// Linux still defaults `rlim_cur` to 1024 while `rlim_max` is typically
/// 524288 or 1048576. Without this, ~1000 filesystem rules exhaust the soft
/// limit in `open_fs_rules`. If `rlim_max` itself is too low, the `EMFILE` /
/// `ENFILE` check in `open_fs_rules` fails closed with an actionable message.
#[cfg(target_os = "linux")]
fn ensure_nofile_headroom(rule_count: usize) {
    const HEADROOM: libc::rlim_t = 256;
    let needed = (rule_count as libc::rlim_t).saturating_add(HEADROOM);
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `rlim` is a valid writable `libc::rlimit`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut rlim) } != 0 {
        return;
    }
    if rlim.rlim_cur >= needed || rlim.rlim_cur >= rlim.rlim_max {
        return;
    }
    let target = if rlim.rlim_max == libc::RLIM_INFINITY {
        needed
    } else {
        needed.min(rlim.rlim_max)
    };
    if target > rlim.rlim_cur {
        rlim.rlim_cur = target;
        // SAFETY: `rlim` holds `rlim_cur <= rlim_max`.
        unsafe {
            libc::setrlimit(libc::RLIMIT_NOFILE, &raw const rlim);
        }
    }
}

#[cfg(target_os = "linux")]
fn close_pre_opened_fds(fds: &mut Vec<(RawFd, FsAccess)>) {
    for (fd, _) in fds.drain(..) {
        // SAFETY: each `fd` in `fds` was opened by `open_fs_rules` and is owned here.
        unsafe {
            libc::close(fd);
        }
    }
}

/// The descriptors and deferred paths [`PrecomputedSandbox`] holds for
/// `policy.fs_rules`.
#[cfg(target_os = "linux")]
#[allow(clippy::type_complexity)]
fn open_fs_rules(
    policy: &LandlockPolicy,
) -> Result<
    (
        Vec<(RawFd, FsAccess)>,
        Vec<(std::ffi::CString, FsAccess)>,
        Option<(std::ffi::CString, FsAccess)>,
    ),
    String,
> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    ensure_nofile_headroom(policy.fs_rules.len());

    // Pre-open all filesystem paths in the parent process.
    // This avoids CString allocation and open() calls in pre_exec.
    // Paths under /proc/self are magic symlinks that resolve to /proc/<pid> —
    // the parent's pid, not the child's. Defer those to apply_precomputed().
    let mut pre_opened_fds = Vec::new();
    let mut deferred_paths = Vec::new();
    let mut deferred_plain_file = None;
    for (i, rule) in policy.fs_rules.iter().enumerate() {
        let Ok(c_path) = CString::new(rule.path.as_os_str().as_bytes()) else {
            close_pre_opened_fds(&mut pre_opened_fds);
            return Err(format!("Path contains null byte: {}", rule.path.display()));
        };
        if policy.plain_file == Some(i) {
            deferred_plain_file = Some((c_path, rule.access));
            continue;
        }
        if rule.path.starts_with("/proc/self") {
            deferred_paths.push((c_path, rule.access));
            continue;
        }
        let fd = if rule.nofollow {
            match open_nofollow_rule(&rule.path) {
                Ok(Some(fd)) => std::os::fd::IntoRawFd::into_raw_fd(fd),
                Ok(None) => continue,
                Err(e) => {
                    close_pre_opened_fds(&mut pre_opened_fds);
                    return Err(nofollow_refusal(&rule.path, &e));
                }
            }
        } else {
            let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
            if fd < 0 {
                let err = std::io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) {
                    close_pre_opened_fds(&mut pre_opened_fds);
                    return Err(nofollow_refusal(&rule.path, &err));
                }
            }
            fd
        };
        if fd >= 0 {
            pre_opened_fds.push((fd, rule.access));
        }
        // Skip paths that don't exist (fd < 0) — the tool may not be installed.
    }
    Ok((pre_opened_fds, deferred_paths, deferred_plain_file))
}

#[cfg(target_os = "linux")]
impl PrecomputedSandbox {
    /// Rebuild the rules from `policy` after it changed (OpenCode v2, #719).
    pub fn reload(&mut self, policy: &LandlockPolicy) -> Result<(), String> {
        ensure_nofile_headroom(
            self.pre_opened_fds
                .len()
                .saturating_add(policy.fs_rules.len()),
        );
        let (fds, deferred, plain) = open_fs_rules(policy)?;
        for (fd, _) in std::mem::replace(&mut self.pre_opened_fds, fds) {
            // SAFETY: an O_PATH descriptor this struct opened and owns.
            unsafe { libc::close(fd) };
        }
        self.deferred_paths = deferred;
        self.deferred_plain_file = plain;
        self.net_rules.clone_from(&policy.net_rules);
        self.bind_rules.clone_from(&policy.bind_rules);
        self.restrict_net_bind = policy.restrict_net_bind;
        Ok(())
    }
}

/// Build the seccomp BPF filter program in the parent process.
///
/// Returns a Vec of BPF instructions ready to be passed to prctl()
/// in the child. No allocation needed in pre_exec.
///
/// Security: The filter validates `seccomp_data.arch` first to prevent
/// bypass via 32-bit compat syscall ABI (e.g. `int 0x80` on x86_64).
///
/// # `proxy_forced`: restricting IP sockets to plain TCP
///
/// Landlock's network rights cover **TCP only** (`ConnectTcp` / `BindTcp`);
/// UDP is not gated until ABI v10, which no released kernel and no version of
/// the `landlock` crate provides. So in every mode — `proxy.forced` included —
/// outbound UDP was completely unrestricted at the kernel, and
/// `socket(AF_INET, SOCK_DGRAM, 0)` + `sendto()` exfiltrated to any host with
/// no preconditions and without ever touching the proxy or its logs. macOS is
/// unaffected: under proxy-forced its SBPL drops the `*:443` allow and
/// `(deny default)` closes UDP along with everything else.
///
/// seccomp can close this because the socket *family*, *type* and *protocol*
/// are plain integer arguments — no pointer dereference, so BPF can inspect
/// them directly, on every kernel, with no ABI dependency. The rule is an
/// allow-list (AF_INET/AF_INET6 may only be SOCK_STREAM with protocol 0 or
/// IPPROTO_TCP) rather than a deny-list of UDP and raw, because SCTP and DCCP
/// are stream/seqpacket protocols that would otherwise walk straight through
/// it with the same never-touches-the-proxy property as UDP.
///
/// It is gated on `proxy_forced` and applied nowhere else. In default mode
/// denying `SOCK_DGRAM` would break `getaddrinfo(3)` for every non-proxied
/// tool. Under `proxy.forced` the agent's own DNS is already pointless — the
/// only reachable TCP port is the proxy's, and the proxy resolves names itself
/// on the far side of `CONNECT` — so nothing that was working stops working.
///
/// What it does cost: any non-TCP IP socket, so a UDP-speaking dev tool
/// reached through `--allow-localhost <port>` (a local statsd, a DNS server
/// under test) loses its socket — and so does code that never sends a packet
/// but opens such a socket to ask the kernel something. The JDK's
/// `NetworkInterface.c` opens `socket(AF_INET, SOCK_DGRAM, 0)` purely to issue
/// `SIOCGIFCONF` and throws `SocketException` on `EPERM`, which Gradle's
/// `InetAddressFactory` propagates; Gradle is already unusable under
/// `proxy.forced` on Linux because kernel egress is pinned to the proxy port,
/// so this costs little in practice, but "UDP tool" understates the blast
/// radius. It happens because seccomp sees only the family and type at
/// `socket(2)` —
/// the destination address does not exist until `connect`/`sendto`, and it
/// arrives behind a pointer, which BPF cannot follow. A loopback carve-out is
/// therefore not expressible at this layer; it would need per-syscall address
/// inspection (seccomp-unotify or eBPF LSM), which is far more machinery than
/// this branch. The trade is deliberate: `proxy.forced` means "all egress goes
/// through the proxy", and a silent UDP side channel contradicts that far more
/// than a rare local UDP tool needs it.
#[cfg(target_os = "linux")]
fn build_seccomp_filter(proxy_forced: bool) -> Vec<BpfInstruction> {
    // BPF constants
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;
    const BPF_ALU: u16 = 0x04;
    const BPF_AND: u16 = 0x50;

    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const EPERM_VAL: u32 = 1;

    // seccomp_data field offsets. `args` starts at 16 and each entry is 8
    // bytes little-endian, so the low word of arg N is at 16 + 8*N.
    const NR_OFFSET: u32 = 0;
    const ARCH_OFFSET: u32 = 4;
    const ARG0_LO_OFFSET: u32 = 16;
    const ARG1_LO_OFFSET: u32 = 24;
    const ARG2_LO_OFFSET: u32 = 32;

    // Expected architecture audit values
    #[cfg(target_arch = "x86_64")]
    const EXPECTED_ARCH: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
    #[cfg(target_arch = "aarch64")]
    const EXPECTED_ARCH: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64

    const fn stmt(code: u16, k: u32) -> BpfInstruction {
        BpfInstruction {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> BpfInstruction {
        BpfInstruction { code, jt, jf, k }
    }

    // Blocked syscall numbers — privilege escalation and system modification
    // syscalls that a sandboxed code assistant should never need.
    // `mut` is needed on x86_64 where we push additional arch-specific entries below.
    #[allow(unused_mut)]
    let mut blocked: Vec<u32> = vec![
        libc::SYS_ptrace as u32,
        libc::SYS_process_vm_readv as u32,
        libc::SYS_process_vm_writev as u32,
        libc::SYS_mount as u32,
        libc::SYS_umount2 as u32,
        libc::SYS_unshare as u32,
        libc::SYS_setns as u32,
        libc::SYS_pivot_root as u32,
        libc::SYS_chroot as u32,
        libc::SYS_kexec_load as u32,
        libc::SYS_init_module as u32,
        libc::SYS_finit_module as u32,
        libc::SYS_delete_module as u32,
        libc::SYS_reboot as u32,
        libc::SYS_swapon as u32,
        libc::SYS_swapoff as u32,
        libc::SYS_personality as u32,
        libc::SYS_keyctl as u32,
        libc::SYS_request_key as u32,
        libc::SYS_add_key as u32,
        libc::SYS_io_uring_setup as u32,
        libc::SYS_io_uring_enter as u32,
        libc::SYS_io_uring_register as u32,
        libc::SYS_userfaultfd as u32,
        libc::SYS_perf_event_open as u32,
        libc::SYS_bpf as u32,
    ];

    // x86_64-only syscalls — these don't exist on aarch64.
    #[cfg(target_arch = "x86_64")]
    {
        blocked.push(libc::SYS_iopl as u32);
        blocked.push(libc::SYS_ioperm as u32);
        blocked.push(libc::SYS_modify_ldt as u32);
    }

    let mut filter = Vec::with_capacity(blocked.len() * 2 + 4);

    // Step 1: Validate architecture — prevent bypass via compat syscall ABI.
    // If arch doesn't match, return EPERM for all syscalls.
    filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, ARCH_OFFSET));
    filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, EXPECTED_ARCH, 1, 0));
    filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM_VAL));

    // Step 2: Load syscall number and check against blocklist.
    filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, NR_OFFSET));

    // Step 2a (x86_64 only): reject the x32 ABI outright.
    //
    // x32 syscalls arrive with arch == AUDIT_ARCH_X86_64 — so the arch check
    // above passes them — but the syscall number carries __X32_SYSCALL_BIT
    // (0x4000_0000). Nothing below matches such a number, so every JEQ falls
    // through to the default allow: on a kernel built with CONFIG_X86_X32_ABI
    // that let x32 callers reach `ptrace`, `unshare` and (once the rule below
    // exists) `socket` unfiltered. Two instructions close the whole class.
    #[cfg(target_arch = "x86_64")]
    {
        const BPF_JGE: u16 = 0x30;
        const X32_SYSCALL_BIT: u32 = 0x4000_0000;
        filter.push(jump(BPF_JMP | BPF_JGE | BPF_K, X32_SYSCALL_BIT, 0, 1));
        filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM_VAL));
    }

    // For each blocked syscall: compare and jump to EPERM if match
    for &nr in &blocked {
        filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
        filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM_VAL));
    }

    // Step 2a': deny nested user and mount namespaces created through
    // `clone`/`clone3` (#1191). `unshare`/`setns` are already in the blocklist,
    // but `clone(CLONE_NEWUSER)` reaches the same place. A nested namespace
    // created mid-session would not see binds the session adds later, and a
    // new user namespace hands its creator a full capability set inside it.
    //
    // `clone3` passes its flags behind a pointer (`struct clone_args`), which
    // BPF cannot read, so it is refused with ENOSYS. That is what kernels
    // before 5.3 return and what Docker's default seccomp profile does, so
    // glibc, musl, Go and Rust std all fall back to `clone`, where the flags
    // are a plain integer (arg0 on both x86_64 and aarch64). The kernel takes
    // clone flags as `unsigned long`, but every CLONE_NEW* bit sits in the low
    // word, so comparing the low 32 bits is enough.
    //
    // A still holds the syscall number. The non-clone path leaves A untouched
    // for the ioctl block; the allowed-clone path returns ALLOW directly, so A
    // holding the masked flags never reaches a later compare.
    {
        const ENOSYS_VAL: u32 = libc::ENOSYS as u32;
        const NS_FLAGS: u32 = (libc::CLONE_NEWUSER | libc::CLONE_NEWNS) as u32;
        filter.push(jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            libc::SYS_clone3 as u32,
            0,
            1,
        ));
        filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS_VAL));
        filter.push(jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            libc::SYS_clone as u32,
            0,
            5,
        ));
        filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, ARG0_LO_OFFSET));
        filter.push(stmt(BPF_ALU | BPF_AND | BPF_K, NS_FLAGS));
        filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0));
        filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM_VAL));
        filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    }

    // Step 2b: deny the terminal-injection ioctls (GHSA-q3p2-6x2x-8w8w,
    // CVE-2017-5226). Always applied, in every mode.
    //
    // `ioctl(fd, TIOCSTI, &c)` pushes a byte into the *input* queue of the
    // caller's controlling terminal; a sandboxed agent can queue a command
    // line onto the terminal it inherited as fd 0 and exit, and the parent
    // shell then reads and runs it — a full sandbox escape. `TIOCLINUX` is the
    // console sibling (selection paste / VT poke) with the same effect on a
    // text console. Neither has any legitimate use inside the sandbox.
    //
    // Landlock cannot stop this — it binds fs rights at `open()` and does not
    // mediate ioctls on an already-inherited fd (its own docs name TIOCSTI as
    // the example) — and bubblewrap is launched without `--new-session`, so the
    // child keeps that controlling terminal. seccomp is the layer that sees the
    // request, because it is a plain integer argument, not a pointer. The
    // kernel takes `cmd` as `unsigned int`, so it compares only the low 32 bits
    // of arg1 (the request); the upper word is truncated away and cannot smuggle
    // a matching value past this check. arg1 is the request, never the fd
    // (arg0), so benign requests on any fd — `TIOCGWINSZ` (0x5413), the raw-mode
    // `termios` calls (`TCGETS`/`TCSETS`, 0x5401/0x5402) — carry different
    // request numbers, miss both compares, and fall through to the allow.
    //
    // bubblewrap's own man page recommends exactly this seccomp deny for the
    // CVE-2017-5226 controlling-terminal case.
    {
        const TIOCSTI: u32 = libc::TIOCSTI as u32; // 0x5412, asm-generic (x86_64 + aarch64)
        const TIOCLINUX: u32 = libc::TIOCLINUX as u32; // 0x541C, asm-generic (x86_64 + aarch64)

        // A still holds the syscall number here (the blocklist loop only
        // compares and jumps, never reloads). If this is not ioctl, jf skips
        // the whole block (4 instructions) and leaves A untouched for whatever
        // follows.
        filter.push(jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            libc::SYS_ioctl as u32,
            0,
            4,
        ));
        filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, ARG1_LO_OFFSET));
        // TIOCSTI → jump over the TIOCLINUX compare onto the deny return.
        filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, TIOCSTI, 1, 0));
        // TIOCLINUX → fall through to the deny; anything else → skip it (a
        // benign ioctl falls out of the block to the allow below).
        filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, TIOCLINUX, 0, 1));
        filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM_VAL));
    }

    // Step 3 (proxy-forced only): allow only plain TCP for AF_INET/AF_INET6.
    // See the function doc for why this is gated and what it costs.
    //
    // Deliberately an allow-list, not a deny-list of UDP and raw. Denying
    // SOCK_DGRAM and SOCK_RAW would leave SCTP and DCCP wide open —
    // `socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP)` and
    // `socket(AF_INET, SOCK_SEQPACKET, IPPROTO_SCTP)` are neither, and
    // `inet_create()` autoloads the protocol module for an unprivileged
    // caller, so they carry exactly the UDP property this rule exists to
    // remove: egress that never touches the proxy and appears in no log.
    // Enumerating protocols is a losing game; permitting the one the sandbox
    // actually needs is not.
    //
    // Only the low 32 bits of each argument are examined, which is exactly
    // what the kernel itself uses: `socket(2)` takes `int` family, type and
    // protocol, so the upper word is truncated away and cannot be used to slip
    // a matching value past this check.
    //
    // The type argument carries SOCK_NONBLOCK/SOCK_CLOEXEC in its high bits,
    // so it is masked with SOCK_TYPE_MASK (0xf) before comparison — the same
    // thing `__sock_create()` does.
    if proxy_forced {
        const AF_INET: u32 = libc::AF_INET as u32;
        const AF_INET6: u32 = libc::AF_INET6 as u32;
        const SOCK_TYPE_MASK: u32 = 0xf;
        const SOCK_STREAM: u32 = libc::SOCK_STREAM as u32;
        const IPPROTO_TCP: u32 = libc::IPPROTO_TCP as u32;

        // Reload the syscall number into A. The blocklist loop leaves it in A,
        // but the ioctl block above reloads A with arg1 on its benign-ioctl
        // fall-through, so reload here rather than depend on which path we came
        // from. jf = 11 skips the whole block below and lands on the
        // default-allow return appended after it.
        filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, NR_OFFSET));
        filter.push(jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            libc::SYS_socket as u32,
            0,
            11,
        ));
        filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, ARG0_LO_OFFSET));
        // AF_VSOCK reaches the hypervisor host from a VM guest and is not a
        // path to the proxy, so it is denied outright (jt = 8 lands on the deny).
        filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_VSOCK as u32, 8, 0));
        // AF_INET / AF_INET6 → fall through to the type check; anything else
        // (AF_UNIX, AF_NETLINK, …) → skip the whole block to the allow.
        filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, AF_INET, 1, 0));
        filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 0, 7));
        filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, ARG1_LO_OFFSET));
        filter.push(stmt(BPF_ALU | BPF_AND | BPF_K, SOCK_TYPE_MASK));
        // Anything but SOCK_STREAM (DGRAM, RAW, SEQPACKET, …) → deny.
        filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, SOCK_STREAM, 0, 3));
        filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, ARG2_LO_OFFSET));
        // protocol 0 (the default for SOCK_STREAM, i.e. TCP) or an explicit
        // IPPROTO_TCP → allow. IPPROTO_SCTP / IPPROTO_MPTCP / anything else on
        // a stream socket → deny.
        filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 2, 0));
        filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_TCP, 1, 0));
        filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM_VAL));
    }

    // Default: allow
    filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    filter
}

/// Apply the pre-computed sandbox to the current process.
///
/// Called in the child's `pre_exec` hook. File descriptors are pre-opened
/// and BPF instructions pre-built in the parent via `precompute()`.
///
/// # Safety (async-signal-safety)
///
/// The Landlock crate API does heap-allocate internally (Ruleset, add_rule,
/// etc.). This runs after fork() in a multi-threaded process (the proxy
/// thread is running). Strictly, heap allocation in pre_exec is not
/// async-signal-safe. In practice this is safe because:
/// 1. The proxy thread spends nearly all time blocked in I/O syscalls
///    (epoll_wait/recv/send), not holding the allocator lock.
/// 2. The Landlock allocations are small and fast (~microseconds).
/// 3. This is the same risk profile as any Rust program using
///    Command::spawn() with pre_exec in a multi-threaded context.
///
/// Deferred paths (magic symlinks like `/proc/self`) also require one
/// `open()` call per path in the child.
/// The risk profile is the same as the heap allocation above.
///
/// The seccomp filter application is allocation-free (raw prctl syscall).
#[cfg(target_os = "linux")]
pub fn apply_precomputed(sandbox: &PrecomputedSandbox) -> std::io::Result<()> {
    use landlock::{AccessNet, NetPort, RulesetCreatedAttr, RulesetStatus};

    // Best-effort ruleset: full v6 feature set declared, unsupported rights
    // dropped by the crate on older kernels. The hard-required v1 baseline plus
    // the NotEnforced check below keep this fail-closed. See
    // [`build_best_effort_ruleset`].
    let mut created =
        build_best_effort_ruleset(sandbox.restrict_net_connect, sandbox.restrict_net_bind)?;

    // Add filesystem rules for deferred paths (e.g. /proc/self).
    // These are magic symlinks that resolve per-process — opened here in the
    // child so /proc/self resolves to the child's pid, not the parent's.
    // Deferred paths should only be used in special cases (such as /proc/self),
    // and are probably required for proper operation so failing to open is an error.
    for (c_path, access) in &sandbox.deferred_paths {
        let raw_fd: RawFd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let path_beneath_rule = create_path_beneath_rule(&raw_fd, access);
        created = created
            .add_rule(path_beneath_rule)
            .map_err(std::io::Error::other)?;
    }

    // The root AGENTS.md (#252): opened now, after the parent wrote it, and
    // skipped rather than failing the launch when it is absent or refused.
    if let Some((c_path, access)) = &sandbox.deferred_plain_file
        && let Some(raw_fd) = open_plain_file(c_path)
    {
        created = created
            .add_rule(create_path_beneath_rule(&raw_fd, access))
            .map_err(std::io::Error::other)?;
    }

    // Add filesystem rules using pre-opened file descriptors.
    // No open() or CString allocation — just borrow the raw fd.
    for &(raw_fd, access) in &sandbox.pre_opened_fds {
        let path_beneath_rule = create_path_beneath_rule(&raw_fd, &access);
        created = created
            .add_rule(path_beneath_rule)
            .map_err(std::io::Error::other)?;
    }

    // Add network rules only when network restriction is active. On kernels
    // < 6.7 the ConnectTcp/BindTcp handling was best-effort-dropped above, so
    // these NetPort rules are silently dropped too (no per-ABI branch needed).
    if sandbox.restrict_net_connect {
        for rule in &sandbox.net_rules {
            created = created
                .add_rule(NetPort::new(rule.port, AccessNet::ConnectTcp))
                .map_err(std::io::Error::other)?;
        }
    }
    if sandbox.restrict_net_bind {
        for rule in &sandbox.bind_rules {
            created = created
                .add_rule(NetPort::new(rule.port, AccessNet::BindTcp))
                .map_err(std::io::Error::other)?;
        }
    }

    // Apply Landlock — this is irreversible.
    let status = created.restrict_self().map_err(std::io::Error::other)?;

    if status.ruleset == RulesetStatus::NotEnforced {
        return Err(std::io::Error::other(
            "Landlock rules were not enforced by the kernel",
        ));
    }

    // Apply pre-built seccomp filter.
    apply_seccomp_filter(&sandbox.seccomp_filter)?;

    Ok(())
}

/// Apply Landlock + seccomp to the current process from a plain rule list,
/// opening every `O_PATH` fd **in the caller's own mount namespace**.
///
/// # Why this exists (Bubblewrap re-entry)
///
/// The normal path splits work between `precompute()` (parent: opens fds,
/// builds BPF) and `apply_precomputed()` (child pre_exec: raw syscalls only).
/// Those fds are opened in the **host** mount namespace before `fork()`.
///
/// Under Bubblewrap that is wrong: `bwrap` replaces `/proc`, `/dev` and
/// `/tmp` with fresh mounts and mirrors writable paths via bind mounts, so
/// the inodes visible at those paths *inside* the namespaces differ from the
/// host inodes a pre-`fork()` fd would reference. Landlock rules bind to the
/// inode behind the fd, so host fds would grant rights on the wrong objects
/// (e.g. the host `/tmp`, invisible inside) and miss the real ones (the
/// namespace's fresh `/tmp` tmpfs, its `--dev` device nodes, its devpts).
///
/// This function is called by the re-entry helper **inside** the bwrap
/// namespaces (a freshly exec'd, single-threaded process). Opening the fds
/// here binds each rule to exactly the inode present at that path inside the
/// namespaces, making Landlock semantics under bwrap identical to the
/// non-bwrap path. Because the process is single-threaded and pre-`main`,
/// ordinary allocation and `open()` are safe — none of the async-signal
/// constraints of `apply_precomputed()` apply.
///
/// The process must `execve()` the agent immediately afterwards; the leaked
/// `O_PATH | O_CLOEXEC` fds are closed by that `execve`.
#[cfg(target_os = "linux")]
pub(crate) fn apply_landlock_and_seccomp_now(
    fs_rules: &[(FsRule, Option<FileId>)],
    net_rules: &[NetRule],
    bind_rules: &[NetRule],
    restrict_net_connect: bool,
    restrict_net_bind: bool,
    proxy_forced: bool,
    plain_file: Option<usize>,
) -> std::io::Result<()> {
    use landlock::{AccessNet, NetPort, RulesetCreatedAttr, RulesetStatus};
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    // Same best-effort construction as the fork-based path — the hard-required
    // v1 baseline fails closed if Landlock is unavailable inside the namespace.
    let mut created = build_best_effort_ruleset(restrict_net_connect, restrict_net_bind)?;

    // Open each rule's path in *this* namespace. `/proc/self` resolves to this
    // process's pid, which is preserved across the upcoming `execve()`, so no
    // deferral is needed here (unlike the fork-based path).
    for (i, (rule, host_id)) in fs_rules.iter().enumerate() {
        let c_path = CString::new(rule.path.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::other("path contains null byte"))?;
        let raw_fd: RawFd = if plain_file == Some(i) {
            match open_plain_file(&c_path) {
                Some(fd) => fd,
                None => continue,
            }
        } else if rule.nofollow {
            match open_nofollow_in_namespace(&rule.path, *host_id) {
                Ok(Some(fd)) => std::os::fd::IntoRawFd::into_raw_fd(fd),
                Ok(None) => continue,
                Err(e) => {
                    return Err(std::io::Error::other(NofollowRefused(nofollow_refusal(
                        &rule.path, &e,
                    ))));
                }
            }
        } else {
            let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
            if fd < 0 {
                let err = std::io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) {
                    return Err(std::io::Error::other(NofollowRefused(nofollow_refusal(
                        &rule.path, &err,
                    ))));
                }
            }
            fd
        };
        if raw_fd < 0 {
            // Path not present inside the namespace — skip, mirroring precompute().
            continue;
        }
        let path_beneath_rule = create_path_beneath_rule(&raw_fd, &rule.access);
        let add_res = created
            .add_rule(path_beneath_rule)
            .map_err(std::io::Error::other);
        // SAFETY: `raw_fd` was opened for this iteration only; Landlock copied the
        // kernel object reference in `add_rule`, so closing it now keeps at most
        // one rule descriptor open at a time inside the namespace (#590).
        unsafe {
            libc::close(raw_fd);
        }
        created = add_res?;
    }

    if restrict_net_connect {
        for rule in net_rules {
            created = created
                .add_rule(NetPort::new(rule.port, AccessNet::ConnectTcp))
                .map_err(std::io::Error::other)?;
        }
    }
    if restrict_net_bind {
        for rule in bind_rules {
            created = created
                .add_rule(NetPort::new(rule.port, AccessNet::BindTcp))
                .map_err(std::io::Error::other)?;
        }
    }

    let status = created.restrict_self().map_err(std::io::Error::other)?;
    if status.ruleset == RulesetStatus::NotEnforced {
        return Err(std::io::Error::other(
            "Landlock rules were not enforced by the kernel",
        ));
    }

    // Seccomp is rebuilt here rather than serialized across the re-entry — the
    // BPF program is architecture-specific but otherwise constant, so building
    // it in-process is simpler and cannot drift from the fork-based path.
    apply_seccomp_filter(&build_seccomp_filter(proxy_forced))?;

    Ok(())
}

/// Open a [`FsRule::nofollow`] rule path with `O_PATH`, following no symlink
/// in any component, or `Ok(None)` when it does not exist (skipped, like any
/// other missing rule path).
///
/// `openat2(RESOLVE_NO_SYMLINKS)` fails with `ELOOP` on a link anywhere in the
/// walk, the final component included (`O_NOFOLLOW` is not passed, so a final
/// link is refused rather than opened as itself). `O_NOFOLLOW` alone covers
/// only the final component: a link at `~/.cache/pnpm` would still carry a
/// `pnpm/dlx` grant away. Every other error is returned so the caller fails
/// closed, `ENOSYS` included: openat2 is Linux 5.6, below Landlock's 5.13
/// floor, but a container's seccomp profile can still refuse it.
#[cfg(target_os = "linux")]
pub(crate) fn open_nofollow_rule(path: &Path) -> std::io::Result<Option<std::os::fd::OwnedFd>> {
    let flags = libc::O_PATH | libc::O_CLOEXEC;
    let opened = match super::openat2_no_symlinks(libc::AT_FDCWD, path, flags, 0) {
        // A seccomp profile that refuses openat2: walk instead, same guarantee.
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) => {
            open_no_symlinks_walk(path)
        }
        r => r,
    };
    match opened {
        Ok(fd) => Ok(Some(fd)),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

/// `RESOLVE_NO_SYMLINKS` by hand: open each component of an absolute `path`
/// with `O_PATH | O_NOFOLLOW` relative to the previous one, and fail with
/// `ELOOP` on a symlink anywhere, the final component included. `..` is
/// refused too, as it could step back out of a checked directory.
#[cfg(target_os = "linux")]
pub(crate) fn open_no_symlinks_walk(path: &Path) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;
    let open = |dir: libc::c_int, name: &std::ffi::CStr| -> std::io::Result<OwnedFd> {
        let fd = unsafe {
            libc::openat(
                dir,
                name.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd.as_raw_fd(), &raw mut st) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if st.st_mode & libc::S_IFMT == libc::S_IFLNK {
            return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
        }
        Ok(fd)
    };
    let mut cur = open(libc::AT_FDCWD, c"/")?;
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => {
                let name = std::ffi::CString::new(name.as_bytes())
                    .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
                cur = open(cur.as_raw_fd(), &name)?;
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
            }
        }
    }
    Ok(cur)
}

/// The launch-stopping message for a [`FsRule::nofollow`] rule that could not
/// be opened safely (or any rule that hit `EMFILE`/`ENFILE`, #590).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn nofollow_refusal(path: &Path, e: &std::io::Error) -> String {
    if matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) {
        return format!(
            "Refusing to grant {}: the open-file limit (RLIMIT_NOFILE / `ulimit -n`) was \
             reached while opening Landlock rule descriptors ({e}). Raise `ulimit -n` or \
             reduce the number of filesystem grants.",
            path.display()
        );
    }
    let why = match e.raw_os_error() {
        Some(libc::ELOOP) => "a symlink appeared in its path after cplt checked it".to_string(),
        // Older Docker seccomp profiles answer an unknown syscall with EPERM.
        Some(libc::ENOSYS | libc::EPERM) => {
            "the kernel, or a seccomp profile around cplt, refuses \
                               openat2(2), which cplt needs to open it without following \
                               symlinks"
                .to_string()
        }
        _ => format!("it could not be opened without following symlinks ({e})"),
    };
    format!(
        "Refusing to grant {}: {why}. Not starting, because the grant could land on a \
         different directory than the one cplt checked.",
        path.display()
    )
}

/// `(st_dev, st_ino)` of a directory, the same through every bind mount of it.
#[cfg(target_os = "linux")]
pub(crate) type FileId = (u64, u64);

#[cfg(target_os = "linux")]
fn file_id(fd: &std::os::fd::OwnedFd) -> std::io::Result<FileId> {
    use std::os::fd::AsRawFd;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &raw mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((st.st_dev, st.st_ino))
}

/// The host inode a [`FsRule::nofollow`] rule names, `None` when the path does
/// not exist. Taken by the parent before bubblewrap starts, for the re-entry
/// helper to compare against (see [`open_nofollow_in_namespace`]).
#[cfg(target_os = "linux")]
pub(crate) fn nofollow_host_id(path: &Path) -> Result<Option<FileId>, String> {
    match open_nofollow_rule(path) {
        Ok(Some(fd)) => file_id(&fd).map(Some),
        Ok(None) => Ok(None),
        Err(e) => Err(e),
    }
    .map_err(|e| nofollow_refusal(path, &e))
}

/// A [`FsRule::nofollow`] rule refused inside the bubblewrap namespace. The
/// helper reports it to the parent as a refusal, not a startup failure, so
/// auto-detect does not fall back to Landlock-only.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(crate) struct NofollowRefused(pub String);

#[cfg(target_os = "linux")]
impl std::fmt::Display for NofollowRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(target_os = "linux")]
impl std::error::Error for NofollowRefused {}

/// [`open_nofollow_rule`] inside the bubblewrap namespace, then check the fd
/// is the inode the parent found at the same path on the host (`host_id`).
///
/// Why both. bwrap binds a writable rule by path: `mount(2)` resolves the
/// source and then the destination, so a symlink swapped in and back between
/// the two lookups (renameat2 `RENAME_EXCHANGE` in a loop) can mount another
/// tree's root *at* the granted path. The walk to it is then symlink-free and
/// `RESOLVE_NO_SYMLINKS` alone passes, but the fd is that tree's root inode.
/// A bind mount shares its source's `st_dev` and `st_ino`, so comparing them
/// with the host's catches exactly that. A mount that lands anywhere else only
/// makes a tree writable at the mount level: Landlock, applied here on this
/// fd, is still what grants write and execute, and it grants them on the
/// checked inode alone.
#[cfg(target_os = "linux")]
fn open_nofollow_in_namespace(
    path: &Path,
    host_id: Option<FileId>,
) -> std::io::Result<Option<std::os::fd::OwnedFd>> {
    let Some(fd) = open_nofollow_rule(path)? else {
        return Ok(None);
    };
    if file_id(&fd).is_ok_and(|id| Some(id) == host_id) {
        return Ok(Some(fd));
    }
    Err(std::io::Error::other(
        "the directory in the namespace is not the one cplt checked on the host",
    ))
}

/// Open a rule path that must name one plain file (#252), or `None`.
///
/// The path is repository content: between cplt's check and this open, a
/// hostile repo can swap it for a symlink or hard link to a secret, and a
/// plain `O_PATH` open would follow the one and bind the rule to the other.
/// `O_NOFOLLOW` opens a symlink as itself, and `fstat` on the fd checks the
/// very inode the rule binds to: a regular file with exactly one name.
///
/// Called in the forked child too, so it only makes raw syscalls.
#[cfg(target_os = "linux")]
fn open_plain_file(c_path: &std::ffi::CStr) -> Option<RawFd> {
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let plain = unsafe { libc::fstat(fd, &raw mut st) } == 0
        && st.st_mode & libc::S_IFMT == libc::S_IFREG
        && st.st_nlink == 1;
    if plain {
        Some(fd)
    } else {
        unsafe { libc::close(fd) };
        None
    }
}

/// Build a `PathBeneath` rule carrying the **full** access-rights set implied
/// by `access`, independent of the running kernel's ABI.
///
/// # Why no ABI branching here
///
/// The rule is always added to a ruleset built by [`build_best_effort_ruleset`]
/// under [`CompatLevel::BestEffort`](landlock::CompatLevel::BestEffort). The
/// `landlock` crate performs a per-rule compatibility pass at `add_rule()`
/// time: rights the kernel does not support (Refer on < v2, Truncate on < v3,
/// IoctlDev on < v5) are silently stripped from *this* rule. Declaring the
/// maximum set and letting the crate downgrade is exactly the best-effort
/// pattern, and keeps this function free of `abi_version` comparisons.
///
/// The consistency check the crate runs uses the ruleset's *requested* handled
/// access (`AccessFs::from_all(ABI::V9)`), which is a superset of everything
/// set below, so no rule is ever rejected here.
#[cfg(target_os = "linux")]
fn create_path_beneath_rule<'fd>(
    raw_fd: &'fd RawFd,
    access: &FsAccess,
) -> PathBeneath<BorrowedFd<'fd>> {
    use std::os::fd::BorrowedFd;

    use landlock::PathBeneath;

    let access_flags = access_to_flags(access);
    // Safety: raw_fd was opened in precompute() and is still valid
    // (O_CLOEXEC keeps it alive until exec, fork inherits it).
    let fd = unsafe { BorrowedFd::borrow_raw(*raw_fd) };
    PathBeneath::new(fd, access_flags)
}

/// Map an [`FsAccess`] to the concrete Landlock rights it grants.
///
/// Extracted from [`create_path_beneath_rule`] so the flag mapping — which the
/// kernel otherwise hides inside an opaque `PathBeneath` — can be asserted
/// directly. That is where `create_dirs` becomes `MakeDir | RemoveDir` and
/// nothing else, the guarantee `create_dirs_maps_to_mkdir_rmdir_only` pins.
#[cfg(target_os = "linux")]
fn access_to_flags(access: &FsAccess) -> landlock::BitFlags<landlock::AccessFs> {
    use landlock::AccessFs;

    let mut access_flags = if access.read {
        AccessFs::ReadFile | AccessFs::ReadDir
    } else {
        landlock::BitFlags::EMPTY
    };

    if access.write {
        access_flags |= AccessFs::WriteFile
            | AccessFs::RemoveDir
            | AccessFs::RemoveFile
            | AccessFs::MakeDir
            | AccessFs::MakeReg
            | AccessFs::MakeSym
            | AccessFs::MakeFifo
            | AccessFs::MakeSock
            // Refer (v2): rename()/link() across Landlock domains — build tools
            // (cargo, git) moving files between directories need it.
            // Truncate (v3): truncate()/ftruncate() and O_TRUNC opens.
            // Both are best-effort-stripped on kernels that predate them.
            | AccessFs::Refer
            | AccessFs::Truncate
            // ResolveUnix (v9, kernel >= 7.1): connect()/sendmsg() to a
            // pathname UNIX socket. `build_best_effort_ruleset` *handles* this
            // right from v9 up, and in Landlock handled-but-ungranted means
            // denied — so it has to be granted deliberately or a 7.1 kernel
            // starts refusing connections that work everywhere else today.
            //
            // Granting it with write (never with read alone) is the decision.
            // Connecting to a socket is a write-shaped operation, and the
            // write set is exactly the set of places a socket may legitimately
            // be reached: `--allow-socket` paths and the gpg-agent /
            // Docker-daemon sockets are all added as read+write rules above,
            // and agent-created sockets live in the project dir or the scratch
            // dir. The read-only tree (system libs, tool configs) holds no
            // socket anyone needs.
            //
            // Denied on 7.1+ as a result, each checked and each intended:
            // `/run/user/<uid>/{bus,systemd}` and `/run/dbus/system_bus_socket`
            // (the escape this whole change exists to close);
            // `/run/systemd/resolve/io.systemd.Resolve` — nss-resolve then
            // returns UNAVAIL and glibc falls through to the `dns` NSS source,
            // so name resolution still works; `/var/run/nscd/socket` — same
            // graceful fallback; `/dev/log` — syslog(3) fails silently and
            // nothing in an agent session depends on it; Wayland, PulseAudio
            // and PipeWire sockets under `$XDG_RUNTIME_DIR` — a terminal
            // coding agent has no business in a display or audio server.
            //
            // Residual, stated plainly: `/tmp` is granted read+write wholesale
            // (agents genuinely need it, and `--allow-jvm-attach` /
            // `--allow-msbuild` exist precisely to connect to sockets there),
            // so a pre-existing ssh-agent or tmux socket under `/tmp` keeps
            // ResolveUnix on 7.1+. Under bubblewrap that is moot — `/tmp` is a
            // fresh empty tmpfs — but without bubblewrap it stays reachable.
            //
            // Below kernel 7.1 the crate strips this right and none of the
            // above is enforced at all; the bwrap mount masks are the only
            // thing standing there.
            | AccessFs::ResolveUnix;
    }

    if access.create_dirs {
        // `mkdir` of any new subdirectory name and `rmdir` of any *empty* one.
        // No WriteFile/Truncate (existing files stay unwritable), no MakeReg/
        // MakeSym (no file or symlink to point exec at agent-controlled
        // content). Withholding Refer does NOT stop same-directory rename —
        // MakeDir|RemoveDir alone suffice for that — which is why this flag
        // only survives `prepare_impl` under bubblewrap, where the mountpoints
        // make the rename EBUSY. See `FsAccess::create_dirs`.
        access_flags |= AccessFs::MakeDir | AccessFs::RemoveDir;
    }

    if access.execute {
        access_flags |= AccessFs::Execute;
    }

    if access.ioctl {
        // IoctlDev (v5, kernel ≥ 6.8) enforces ioctl() on character/block
        // devices. Grant it for device paths so tcsetattr() on /dev/tty
        // succeeds — without it raw mode fails, the terminal stays in
        // cooked/echo mode and Copilot's TUI hangs. Best-effort-stripped on
        // kernels < 6.8 where the right does not exist.
        access_flags |= AccessFs::IoctlDev;
    }

    access_flags
}

/// Apply a pre-built seccomp BPF filter via prctl.
///
/// The filter must be constructed by `build_seccomp_filter()` or
/// `build_no_child_filter()` in the parent process. This function only makes
/// one syscall.
#[cfg(target_os = "linux")]
fn apply_seccomp_filter(filter: &[BpfInstruction]) -> std::io::Result<()> {
    #[repr(C)]
    struct SockFprog {
        len: libc::c_ushort,
        filter: *const BpfInstruction,
    }

    let prog = SockFprog {
        len: filter.len() as libc::c_ushort,
        filter: filter.as_ptr(),
    };

    // PR_SET_NO_NEW_PRIVS is already set, by Landlock's restrict_self() or by
    // apply_no_child_filter().
    let ret = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &raw const prog,
        )
    };

    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }

    Ok(())
}

/// A filter that lets a process run but not start another one: `fork`, `vfork`
/// and `clone` fail with `EPERM` unless `clone` makes a thread. `execve` stays
/// allowed, since a wrapper that execs the real program is still one process.
///
/// `clone3` passes its flags through a pointer, which seccomp cannot read, so
/// it reports `ENOSYS` and libc falls back to `clone`.
#[cfg(target_os = "linux")]
#[must_use]
pub(crate) fn build_no_child_filter() -> Vec<BpfInstruction> {
    // LD | W | ABS, ALU | AND | K, JMP | JEQ | K, JMP | JGE | K, RET | K.
    const LOAD: u16 = 0x20;
    const AND: u16 = 0x54;
    const JEQ: u16 = 0x15;
    #[cfg(target_arch = "x86_64")]
    const JGE: u16 = 0x35;
    const RET: u16 = 0x06;

    const ALLOW: u32 = 0x7fff_0000;
    const DENY: u32 = 0x0005_0000 | libc::EPERM as u32;
    const NO_SUCH_CALL: u32 = 0x0005_0000 | libc::ENOSYS as u32;

    #[cfg(target_arch = "x86_64")]
    const NATIVE_ARCH: u32 = 0xC000_003E;
    #[cfg(target_arch = "aarch64")]
    const NATIVE_ARCH: u32 = 0xC000_00B7;

    const fn op(code: u16, k: u32, jt: u8, jf: u8) -> BpfInstruction {
        BpfInstruction { code, jt, jf, k }
    }

    #[allow(unused_mut)] // only x86_64 appends
    let mut filter = vec![
        // seccomp_data: nr at 0, arch at 4, low word of arg 0 at 16.
        op(LOAD, 4, 0, 0),
        op(JEQ, NATIVE_ARCH, 1, 0),
        op(RET, DENY, 0, 0),
        op(LOAD, 0, 0, 0),
        op(JEQ, libc::SYS_clone3 as u32, 0, 1),
        op(RET, NO_SUCH_CALL, 0, 0),
    ];
    #[cfg(target_arch = "x86_64")]
    filter.extend([
        // The x32 table repeats these calls under numbers with bit 30 set.
        op(JGE, 0x4000_0000, 0, 1),
        op(RET, DENY, 0, 0),
        op(JEQ, libc::SYS_fork as u32, 0, 1),
        op(RET, DENY, 0, 0),
        op(JEQ, libc::SYS_vfork as u32, 0, 1),
        op(RET, DENY, 0, 0),
    ]);
    filter.extend([
        op(JEQ, libc::SYS_clone as u32, 0, 4),
        op(LOAD, 16, 0, 0),
        op(AND, libc::CLONE_THREAD as u32, 0, 0),
        op(JEQ, 0, 0, 1),
        op(RET, DENY, 0, 0),
        op(RET, ALLOW, 0, 0),
    ]);
    filter
}

/// Apply [`build_no_child_filter`] to the calling thread. Two `prctl` calls and
/// no allocation, so it is safe between fork and exec.
///
/// Sets `no_new_privs` itself: without it an unprivileged process may not
/// install a filter. That also drops setuid, so never use it on bubblewrap.
#[cfg(target_os = "linux")]
pub(crate) fn apply_no_child_filter(filter: &[BpfInstruction]) -> std::io::Result<()> {
    // SAFETY: plain syscall with integer arguments.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    apply_seccomp_filter(filter)
}

/// Names of blocked syscalls for display/testing purposes.
/// Cross-architecture names only — x86_64-specific syscalls are appended
/// via `blocked_syscall_names()` to match `build_seccomp_filter()`.
const BLOCKED_SYSCALL_NAMES_COMMON: &[&str] = &[
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "mount",
    "umount2",
    "unshare",
    "setns",
    "pivot_root",
    "chroot",
    "kexec_load",
    "init_module",
    "finit_module",
    "delete_module",
    "reboot",
    "swapon",
    "swapoff",
    "personality",
    "keyctl",
    "request_key",
    "add_key",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "userfaultfd",
    "perf_event_open",
    "bpf",
];

/// Return the full list of blocked syscall names for the current architecture.
pub fn blocked_syscall_names() -> Vec<&'static str> {
    #[allow(unused_mut)]
    let mut names = BLOCKED_SYSCALL_NAMES_COMMON.to_vec();
    #[cfg(target_arch = "x86_64")]
    {
        names.extend_from_slice(&["iopl", "ioperm", "modify_ldt"]);
    }
    names
}

// ── Tests (cross-platform) ─────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    // Fake homes live under /fake, not /home: /home is an automount on
    // macOS, and every lookup of a missing name there costs tens of
    // milliseconds. Policy generation resolves dozens of home paths per call,
    // which made this module take minutes on the macOS CI runner.

    /// The openat2 fallback opens a real path and refuses a link at the end
    /// or in the middle, and a `..` component.
    #[cfg(target_os = "linux")]
    #[test]
    fn no_symlinks_walk_refuses_links_anywhere() {
        let root = std::fs::canonicalize(tempfile::tempdir().unwrap().keep()).unwrap();
        std::fs::create_dir_all(root.join("real/sub")).unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("link")).unwrap();
        assert!(open_no_symlinks_walk(&root.join("real/sub")).is_ok());
        for bad in [
            root.join("link"),
            root.join("link/sub"),
            root.join("real/../real"),
        ] {
            let e = open_no_symlinks_walk(&bad).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(libc::ELOOP), "{}", bad.display());
        }
        let missing = open_no_symlinks_walk(&root.join("real/nope")).unwrap_err();
        assert_eq!(missing.raw_os_error(), Some(libc::ENOENT));
    }

    /// A seccomp profile that refuses openat2 answers ENOSYS or, in older
    /// Docker profiles, EPERM. Both must name the cause.
    #[cfg(target_os = "linux")]
    #[test]
    fn nofollow_refusal_names_seccomp_for_enosys_and_eperm() {
        for errno in [libc::ENOSYS, libc::EPERM] {
            let e = std::io::Error::from_raw_os_error(errno);
            let msg = nofollow_refusal(Path::new("/home/u/.cache/x"), &e);
            assert!(msg.contains("openat2(2)"), "errno {errno}: {msg}");
        }
    }

    /// `create_dirs` maps to `MakeDir | RemoveDir` and to NOTHING that could
    /// write file content: no WriteFile, Truncate, MakeReg or MakeSym. Refer is
    /// also withheld, but note what that does and does not buy: it blocks
    /// cross-directory rename/link, not same-directory rename — the two rights
    /// granted here are sufficient for that, which is why the flag is
    /// bubblewrap-gated in `prepare_impl` (mountpoints make the rename EBUSY).
    /// Linux-only because `AccessFs` and the mapping exist only there.
    #[cfg(target_os = "linux")]
    #[test]
    fn create_dirs_maps_to_mkdir_rmdir_only() {
        use landlock::AccessFs;

        let flags = access_to_flags(&FsAccess {
            read: true,
            write: false,
            execute: false,
            ioctl: false,
            create_dirs: true,
        });

        assert!(flags.contains(AccessFs::MakeDir), "mkdir must be permitted");
        assert!(
            flags.contains(AccessFs::RemoveDir),
            "rmdir must be permitted (proper-lockfile releases the lock)"
        );
        for forbidden in [
            AccessFs::WriteFile,
            AccessFs::Truncate,
            AccessFs::MakeReg,
            AccessFs::MakeSym,
            AccessFs::MakeFifo,
            AccessFs::MakeSock,
            AccessFs::RemoveFile,
            AccessFs::Refer,
        ] {
            assert!(
                !flags.contains(forbidden),
                "create_dirs must not grant {forbidden:?} — existing files and \
                 the exec-only child must stay safe"
            );
        }
    }

    /// Pre-create skips another HOME's dirs, not a relocated dir outside every HOME (#1273).
    #[test]
    fn precreate_dirs_stay_under_home() {
        let home = Path::new("/home/scratch");
        let dir = crate::sandbox::HOME_TOOL_DIRS
            .iter()
            .find(|d| d.write)
            .unwrap();
        let tool_dirs = [
            crate::sandbox::ResolvedToolDir {
                path: PathBuf::from("/account/.gradle"),
                target: None,
                dir,
            },
            crate::sandbox::ResolvedToolDir {
                path: PathBuf::from("/opt/go"),
                target: None,
                dir,
            },
            crate::sandbox::ResolvedToolDir {
                path: home.join(".inside"),
                target: None,
                dir,
            },
        ];
        let mut config = test_config(Path::new("/project"), home);
        config.existing_home_tool_dirs = Some(&tool_dirs);
        let policy = temp_env::with_var("CPLT_TEST_ACCOUNT_HOME", Some("/account"), || {
            generate_policy(&config)
        });
        let got = &policy.precreate_dirs;
        assert!(got.contains(&home.join(".inside")), "{got:?}");
        assert!(got.contains(&PathBuf::from("/opt/go")), "{got:?}");
        assert!(!got.contains(&PathBuf::from("/account/.gradle")), "{got:?}");
    }

    /// Build a minimal SandboxConfig for testing.
    fn test_config<'a>(
        project_dir: &'a Path,
        home_dir: &'a Path,
    ) -> super::super::SandboxConfig<'a> {
        super::super::SandboxConfig {
            project_dir,
            home_dir,
            extra_read: &[],
            extra_write: &[],
            extra_exec: &[],
            extra_socket: &[],
            extra_deny: &[],
            named_roots: &[],
            named_root_git_dirs: &[],
            managed_worktree_root: None,
            worktree_socket: None,
            mcp_socket: None,
            restrict_oauth_bind: false,
            oauth_port_claimed: false,
            existing_home_tool_dirs: None,
            existing_app_dirs: None,
            extra_ports: &[],
            localhost_ports: &[],
            proxy_port: None,
            proxy_forced: false,
            allow_env_files: false,
            allow_localhost_any: false,
            scratch_dir: None,
            playwright_socket_dir: None,
            allow_tmp_exec: false,
            copilot_install_dir: None,
            copilot_cache_env: &crate::sandbox::no_cache_env,
            java_home: None,
            dotnet_root: None,
            git_hooks_path: None,
            repo_hooks_dirs: &[],
            repo_hooks_unreadable: &[],
            git_common_dir: None,
            root_agents_md: None,
            allow_gpg_signing: false,
            deny_clipboard: false,
            deny_dns: false,
            netns: false,
            deny_nested_git: false,
            readonly_host_tool_paths: false,
            refuse_cache_exec_links: false,
            refuse_unenforced: false,
            proxy_enabled: false,
            deny_key_files_by_extension: false,
            strict_macos_reads: false,
            protect_pnpm_config: false,
            deny_copilot_dir_exec: false,
            allow_copilot_host_persistence: false,
            persistence_skip: &[],
            mask_missing_deny_paths: false,
            allow_jvm_attach: false,
            allow_msbuild: false,
            allow_docker: false,
            allow_rootless_docker: false,
            electron_app_dir: None,
            agent: crate::agent::Agent::Copilot,
            agent_dirs: &[],
            allow_cache_exec: &[],
            allow_cache_exec_any: false,
            allow_browser: false,
            use_bubblewrap: None,
            allow_git_config_write: true,
            keychain_substitute: None,
        }
    }

    /// #1057 review: the default OpenCode layout, judged by the real
    /// policy, keeps the v2 GitHub MCP config dir usable despite cplt's own
    /// `auth.json` file rule there. A user file grant inside still refuses.
    #[test]
    fn opencode_config_dir_check_exempts_only_cplts_own_plain_files() {
        let tmp = tempfile::tempdir_in(concat!(env!("CARGO_MANIFEST_DIR"), "/target")).unwrap();
        let t = std::fs::canonicalize(tmp.path()).unwrap();
        let (home, project) = (t.join("home"), t.join("proj"));
        let oc = home.join(".config/opencode");
        std::fs::create_dir_all(&oc).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(oc.join("auth.json"), "{}").unwrap();
        std::fs::write(oc.join("opencode.json"), "{}").unwrap();
        let vars = [
            ("XDG_CONFIG_HOME", None::<&str>),
            ("XDG_DATA_HOME", None),
            ("XDG_STATE_HOME", None),
            ("XDG_CACHE_HOME", None),
            ("OPENCODE_CONFIG_DIR", None),
        ];
        temp_env::with_vars(vars, || {
            // #1282: cplt's own `opencode.json` rule is exempt while it is a
            // plain file (the proxy it can switch on is fixed and read-only);
            // a link planted there could redirect the read, so it counts.
            let dirs = crate::agent::Agent::OpenCode.config_dirs(&home);
            let mut config = test_config(&project, &home);
            config.agent = crate::agent::Agent::OpenCode;
            config.agent_dirs = &dirs;
            let policy = generate_policy(&config);
            // The fixture must sit outside every tree the policy grants by
            // itself (a checkout under a temp dir puts `target/` in one).
            let bare = generate_policy(&test_config(&project, &home));
            if let Some((_, tree)) = crate::check::writable_tree_on_path(&bare, &home, &oc) {
                eprintln!(
                    "skipped: fixture home {} is inside always-writable {}; move the checkout",
                    home.display(),
                    tree.display()
                );
                return;
            }
            assert!(
                policy
                    .fs_rules
                    .iter()
                    .any(|r| r.access.write && r.path == oc.join("auth.json")),
                "fixture: cplt's own auth.json rule is present"
            );
            assert_eq!(
                crate::opencode_v2::config_dir_writable(&policy, &home, &oc),
                None
            );
            // The plain helper still sees the rule: the exemption is scoped.
            assert!(crate::check::writable_on_or_under(&policy, &home, &oc).is_some());
            // Only for the dir the agent dir names: asked through another
            // spelling of it, the same rule counts.
            let alias = t.join("alias");
            std::os::unix::fs::symlink(&oc, &alias).unwrap();
            assert_eq!(
                crate::opencode_v2::config_dir_writable(&policy, &home, &alias),
                Some(oc.join("auth.json"))
            );
            // Planted at the exempt path: a live or dangling symlink, or a
            // FIFO, is not cplt's plain file and refuses.
            let auth = oc.join("auth.json");
            let check = || crate::opencode_v2::config_dir_writable(&policy, &home, &oc);
            std::fs::remove_file(&auth).unwrap();
            std::os::unix::fs::symlink(oc.join("opencode.json"), &auth).unwrap();
            assert_eq!(check(), Some(auth.clone()), "live symlink");
            std::fs::remove_file(&auth).unwrap();
            std::os::unix::fs::symlink(oc.join("missing"), &auth).unwrap();
            assert_eq!(check(), Some(auth.clone()), "dangling symlink");
            std::fs::remove_file(&auth).unwrap();
            crate::untrusted::tests::mkfifo(&auth);
            assert_eq!(check(), Some(auth.clone()), "fifo");
            std::fs::remove_file(&auth).unwrap();
            std::fs::write(&auth, "{}").unwrap();
            let oj = oc.join("opencode.json");
            std::fs::remove_file(&oj).unwrap();
            std::os::unix::fs::symlink(oc.join("elsewhere.json"), &oj).unwrap();
            assert_eq!(check(), Some(oj.clone()), "linked opencode.json");
            std::fs::remove_file(&oj).unwrap();
            std::fs::write(&oj, "{}").unwrap();

            let extra = [oc.join("plugins")];
            let mut config = test_config(&project, &home);
            config.agent = crate::agent::Agent::OpenCode;
            config.agent_dirs = &dirs;
            config.extra_write = &extra;
            let policy = generate_policy(&config);
            assert_eq!(
                crate::opencode_v2::config_dir_writable(&policy, &home, &oc),
                Some(oc.join("plugins"))
            );
        });
    }

    #[test]
    fn project_dir_gets_full_access() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let config = test_config(&project, &home);
        let policy = generate_policy(&config);

        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == project)
            .expect("project dir should be in rules");
        assert!(rule.access.read);
        assert!(rule.access.write);
        assert!(rule.access.execute);
    }

    #[test]
    fn denied_dotfiles_not_in_ruleset() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let config = test_config(&project, &home);
        let policy = generate_policy(&config);

        for dotfile in policy::DENIED_DOTFILES {
            let path = home.join(dotfile);
            let found = policy.fs_rules.iter().any(|r| r.path == path);
            assert!(!found, "denied dotfile {dotfile} should NOT be in ruleset");
        }
    }

    /// The other half of `denied_dotfiles_not_in_ruleset`: deny-by-omission is
    /// not enough once the user *grants* the directory. Landlock is grant-only,
    /// so an unfiltered `allow.read = "~/.ssh"` became a working read rule and
    /// opened every key in it — on Linux only, since macOS's subpath deny beat
    /// the same grant (#291). `prepare()` refuses the run, and this keeps the
    /// invariant true for every other caller of `generate_policy`.
    #[test]
    fn a_granted_denied_dotfile_directory_stays_out_of_the_ruleset() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let granted: Vec<PathBuf> = policy::DENIED_DOTFILES
            .iter()
            .map(|d| home.join(d))
            .collect();

        let mut config = test_config(&project, &home);
        for (read, write, exec, socket) in [
            (true, false, false, false),
            (false, true, false, false),
            (false, false, true, false),
            (false, false, false, true),
        ] {
            config.extra_read = if read { &granted } else { &[] };
            config.extra_write = if write { &granted } else { &[] };
            config.extra_exec = if exec { &granted } else { &[] };
            config.extra_socket = if socket { &granted } else { &[] };
            let policy = generate_policy(&config);

            for path in &granted {
                assert!(
                    !policy.fs_rules.iter().any(|r| &r.path == path),
                    "granted denied dotfile {} must not enter the ruleset",
                    path.display()
                );
            }
        }
    }

    /// A grant on a file *inside* one of those directories is the supported
    /// override and must still reach the ruleset — the route the refusal above
    /// tells users to take. `~/.ssh/known_hosts` needs write for `ssh` to append
    /// to it on a first connection.
    #[test]
    fn a_granted_file_inside_a_denied_dotfile_directory_survives() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let key = vec![home.join(".ssh/id_ed25519")];
        let known_hosts = vec![home.join(".ssh/known_hosts")];

        let mut config = test_config(&project, &home);
        config.extra_read = &key;
        config.extra_write = &known_hosts;
        let policy = generate_policy(&config);

        let read = policy
            .fs_rules
            .iter()
            .find(|r| r.path == key[0])
            .expect("~/.ssh/id_ed25519 must be in the ruleset");
        assert!(read.access.read);
        assert!(!read.access.write, "a read grant must not become writable");

        let write = policy
            .fs_rules
            .iter()
            .find(|r| r.path == known_hosts[0])
            .expect("~/.ssh/known_hosts must be in the ruleset");
        assert!(write.access.read && write.access.write);
    }

    /// `--allow-docker` on Linux grants `~/.docker` read-only (#155). Off, the
    /// dir stays out of the ruleset (covered by `denied_dotfiles_not_in_ruleset`).
    #[test]
    fn allow_docker_grants_docker_config_read_only() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let mut config = test_config(&project, &home);
        config.allow_docker = true;
        let policy = generate_policy(&config);

        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == home.join(".docker"))
            .expect("~/.docker should be in the ruleset with --allow-docker");
        assert!(rule.access.read);
        assert!(!rule.access.write, "~/.docker must not be writable");
        assert!(
            !rule.access.execute,
            "~/.docker must not carry execute (Landlock execute is process-exec, #243)"
        );
    }

    /// A running colima profile's socket, found by the on-disk scan, gets its
    /// own read+write rule under `--allow-docker` (`ResolveUnix` rides on the
    /// write branch), and is mount-masked without it (#209).
    #[test]
    fn colima_profile_socket_granted_with_docker_and_masked_without() {
        let project = PathBuf::from("/fake/user/project");
        let home = tempfile::tempdir().unwrap();
        let colima_home = tempfile::tempdir().unwrap();
        let profile = colima_home.path().join("work");
        std::fs::create_dir(&profile).unwrap();
        let sock = profile.join("docker.sock");
        let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();

        let (policy, masks) = temp_env::with_var("COLIMA_HOME", Some(colima_home.path()), || {
            let mut config = test_config(&project, home.path());
            config.allow_docker = true;
            let masks = policy::socket_mask_paths(
                home.path(),
                policy::current_uid(),
                None,
                policy::DockerAccess::Off,
            );
            (generate_policy(&config), masks)
        });

        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == sock)
            .expect("the colima profile socket should be in the ruleset with --allow-docker");
        assert!(rule.access.read && rule.access.write);
        assert!(!rule.access.execute);
        assert!(
            masks.contains(&sock),
            "without --allow-docker it must be masked"
        );
    }

    /// `--allow-rootless-docker` (#782) grants read+write on the runtime-dir
    /// Podman/Docker sockets only: no rootful socket, no colima profile, no
    /// `~/.docker`, no Testcontainers config.
    #[test]
    fn rootless_docker_grants_only_the_rootless_sockets() {
        let project = PathBuf::from("/fake/user/project");
        let home = tempfile::tempdir().unwrap();
        let colima_home = tempfile::tempdir().unwrap();
        let profile = colima_home.path().join("work");
        std::fs::create_dir(&profile).unwrap();
        let sock = profile.join("docker.sock");
        let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();

        let policy = temp_env::with_var("COLIMA_HOME", Some(colima_home.path()), || {
            let mut config = test_config(&project, home.path());
            config.allow_rootless_docker = true;
            generate_policy(&config)
        });
        let has = |p: &Path| policy.fs_rules.iter().any(|r| r.path == p);

        let podman = PathBuf::from(format!("/run/user/{}/podman", policy::current_uid()));
        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == podman)
            .expect("the rootless podman dir should be granted");
        assert!(rule.access.read && rule.access.write && !rule.access.execute);
        let libpod = podman.with_file_name("libpod");
        assert!(
            policy
                .fs_rules
                .iter()
                .any(|r| r.path == libpod && r.access.write),
            "#790: podman --remote writes its lock files under libpod/"
        );
        for denied in [
            Path::new("/run/podman"),
            Path::new("/run/docker.sock"),
            sock.as_path(),
            &home.path().join(".docker"),
            &home.path().join(".testcontainers.properties"),
        ] {
            assert!(!has(denied), "{} must not be granted", denied.display());
        }
        assert!(
            rule.nofollow,
            "a rootless grant must not follow a link swapped in later"
        );
    }

    /// `XDG_RUNTIME_DIR` inside a Colima dir with no live socket yet gets no
    /// rule under that dir: a profile started later would be connectable on
    /// ABI v9 (#785).
    #[test]
    fn rootless_docker_grants_nothing_under_a_colima_dir() {
        let project = PathBuf::from("/fake/user/project");
        let home = tempfile::tempdir().unwrap();
        let colima_home = tempfile::tempdir().unwrap();
        let profile = std::fs::canonicalize(colima_home.path())
            .unwrap()
            .join("work");
        std::fs::create_dir(&profile).unwrap();

        let policy = temp_env::with_vars(
            [
                ("COLIMA_HOME", Some(colima_home.path().as_os_str())),
                ("XDG_RUNTIME_DIR", Some(profile.as_os_str())),
            ],
            || {
                let mut config = test_config(&project, home.path());
                config.allow_rootless_docker = true;
                generate_policy(&config)
            },
        );
        // Other XDG_RUNTIME_DIR users (mise, D-Bus) are not container sockets.
        for name in ["docker.sock", "podman", "libpod"] {
            let p = profile.join(name);
            assert!(
                !policy.fs_rules.iter().any(|r| r.path.starts_with(&p)),
                "{} granted",
                p.display()
            );
        }
        assert!(!profile.join("libpod").exists(), "no libpod/ made in it");
    }

    /// #1347: a launch creates pnpm's store lock dir (0700) and grants exactly
    /// that, read+write and nofollow. The runtime dir gets no write.
    #[cfg(target_os = "linux")]
    #[test]
    fn pnpm_lock_dirs_are_created_and_granted() {
        use std::os::unix::fs::PermissionsExt as _;
        let project = PathBuf::from("/fake/user/project");
        let home = tempfile::tempdir().unwrap();
        let rt = tempfile::tempdir().unwrap();
        let root = rt.path().canonicalize().unwrap();
        temp_env::with_var("XDG_RUNTIME_DIR", Some(&root), || {
            let config = test_config(&project, home.path());
            let missing = missing_runtime_state_dirs(&config);
            assert_eq!(missing.len(), 1, "{missing:?}");
            assert!(missing.iter().all(|d| !d.exists()), "inspect creates none");
            ensure_runtime_state_dirs(&config);
            assert!(missing_runtime_state_dirs(&config).is_empty());

            let policy = generate_policy(&config);
            for dir in &missing {
                let mode = dir.symlink_metadata().unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o700, "{}", dir.display());
                let rule = policy
                    .fs_rules
                    .iter()
                    .find(|r| r.path == *dir)
                    .expect("the lock dir should be granted");
                assert!(rule.access.read && rule.access.write && rule.nofollow);
                assert!(!rule.access.execute && !rule.access.ioctl && !rule.access.create_dirs);
            }
            assert!(
                !policy.fs_rules.iter().any(|r| r.access.write
                    && root.starts_with(&r.path)
                    && r.path != Path::new("/tmp")),
                "the runtime dir itself must not be writable"
            );
        });
    }

    /// A deny path at, above or inside a lock dir wins, and so does cplt's own
    /// state: a write grant there would refuse a launch that works today.
    #[cfg(target_os = "linux")]
    #[test]
    fn pnpm_lock_dirs_yield_to_deny_paths_and_cplt_state() {
        let project = PathBuf::from("/fake/user/project");
        let home = tempfile::tempdir().unwrap();
        let state = home.path().join(".config/cplt/run");
        let rt = home.path().join("rt");
        for d in [&state, &rt] {
            std::fs::create_dir_all(d).unwrap();
        }
        let lock = format!("pnpm-store-operation-locks-{}", policy::current_uid());
        let granted = |xdg: &Path, deny: &[PathBuf]| {
            temp_env::with_vars(
                [
                    ("XDG_RUNTIME_DIR", Some(xdg.as_os_str())),
                    ("XDG_CONFIG_HOME", None),
                ],
                || {
                    let mut config = test_config(&project, home.path());
                    config.extra_deny = deny;
                    pnpm_lock_dirs(&config).len()
                },
            )
        };
        assert_eq!(granted(&rt, &[]), 1, "control");
        assert_eq!(granted(&rt, std::slice::from_ref(&rt)), 0);
        assert_eq!(granted(&rt, &[rt.join(&lock)]), 0);
        assert_eq!(granted(&rt, &[rt.join(&lock).join("x")]), 0);
        assert_eq!(granted(&state, &[]), 0);
    }

    /// `~/.testcontainers.properties` is read-only under `--allow-docker` (#209).
    #[test]
    fn allow_docker_grants_testcontainers_properties_read_only() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let mut config = test_config(&project, &home);
        config.allow_docker = true;
        let policy = generate_policy(&config);

        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == home.join(".testcontainers.properties"))
            .expect("~/.testcontainers.properties should be in the ruleset with --allow-docker");
        assert!(rule.access.read);
        assert!(!rule.access.write, "it must not be writable");
        assert!(!rule.access.execute);
    }

    /// A `~/.testcontainers.properties` symlinked into `~/.ssh` gets no rule:
    /// Landlock would follow the link and grant the key (#209).
    #[test]
    fn testcontainers_properties_linked_into_ssh_is_not_granted() {
        let project = PathBuf::from("/fake/user/project");
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir(home.path().join(".ssh")).unwrap();
        std::fs::write(home.path().join(".ssh/id_ed25519"), "key").unwrap();
        let link = home.path().join(".testcontainers.properties");
        std::os::unix::fs::symlink(home.path().join(".ssh/id_ed25519"), &link).unwrap();
        let mut config = test_config(&project, home.path());
        config.allow_docker = true;

        let policy = generate_policy(&config);
        assert!(
            !policy.fs_rules.iter().any(|r| r.path == link),
            "a link into ~/.ssh must not become a read rule"
        );
    }

    /// Docker Desktop for Linux's socket sits at `~/.docker/desktop/docker.sock`,
    /// inside the read-only `~/.docker` grant (#279). It needs its own
    /// read+write rule: `create_path_beneath_rule` adds `ResolveUnix` — the
    /// right `connect(2)` needs from ABI v9 — on the write branch alone, so a
    /// Desktop user on kernel 7.1 would otherwise get a readable `config.json`
    /// and a refused connection.
    #[test]
    fn allow_docker_grants_the_desktop_socket_read_write() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let mut config = test_config(&project, &home);
        config.allow_docker = true;
        let policy = generate_policy(&config);

        let socket = home.join(".docker").join("desktop").join("docker.sock");
        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == socket)
            .expect("Docker Desktop's socket should be in the ruleset with --allow-docker");
        assert!(
            rule.access.read && rule.access.write,
            "the Desktop socket needs write for ResolveUnix, got {:?}",
            rule.access
        );
        assert!(
            !rule.access.execute,
            "a socket must not carry execute, got {:?}",
            rule.access
        );
    }

    /// Without `--allow-docker` the Desktop socket is granted nothing; the
    /// bubblewrap mask list is what takes it away (see `socket_mask_paths`).
    #[test]
    fn docker_desktop_socket_absent_without_allow_docker() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let config = test_config(&project, &home);
        let policy = generate_policy(&config);

        let socket = home.join(".docker").join("desktop").join("docker.sock");
        assert!(
            !policy.fs_rules.iter().any(|r| r.path == socket),
            "the Desktop socket must stay out of the ruleset without --allow-docker"
        );
    }

    /// `allow.exec` must grant read AND execute. Landlock's EXECUTE right
    /// covers `execve`, but a dynamically linked binary is only half the story:
    /// the kernel then opens `PT_INTERP` and the loader opens the libraries the
    /// RPATH names, both of which live inside the same relocated prefix for a
    /// source-built Homebrew (#202/#232). Without the read half every real tool
    /// under the grant still fails with EACCES, which is the exact symptom the
    /// grant exists to fix.
    #[test]
    fn exec_grant_carries_read_and_execute_but_not_write() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let granted = vec![home.join(".linuxbrew")];

        let mut config = test_config(&project, &home);
        config.extra_exec = &granted;
        let policy = generate_policy(&config);

        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == granted[0])
            .expect("allow.exec path should be in the ruleset");
        assert!(
            rule.access.execute,
            "allow.exec must grant execute — that is the whole point"
        );
        assert!(
            rule.access.read,
            "allow.exec must grant read: exec without read is EACCES for any \
             dynamically linked binary (ELF interpreter + RPATH libraries)"
        );
        assert!(
            !rule.access.write,
            "allow.exec must never grant write — writable + executable is a binary-drop path"
        );
    }

    /// Landlock is grant-only: nothing emits a deny for a `DENIED_FILES` entry,
    /// the path is simply never granted. So the interesting case is not the
    /// default config — it is a user who explicitly asked for the path. Before
    /// #207 that grant went into the ruleset unfiltered and won, which made the
    /// documented "not overridable" guarantee false on Linux while this test
    /// still passed.
    #[test]
    fn denied_files_not_in_ruleset() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let granted: Vec<PathBuf> = policy::DENIED_FILES.iter().map(|f| home.join(f)).collect();

        let mut config = test_config(&project, &home);
        config.extra_read = &granted;
        config.extra_write = &granted;
        config.extra_socket = &granted;
        let policy = generate_policy(&config);

        for file in policy::DENIED_FILES {
            let path = home.join(file);
            let found = policy.fs_rules.iter().any(|r| r.path == path);
            assert!(
                !found,
                "denied file {file} should NOT be in ruleset even when granted"
            );
        }
    }

    /// The other half of the guarantee: `DENIED_HOME_SUBPATHS` is documented as
    /// overridable, so an `allow.read` on one must still produce a grant.
    /// Filtering it here would be a regression, not a fix.
    #[test]
    fn denied_home_subpath_grant_survives() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let granted: Vec<PathBuf> = policy::DENIED_HOME_SUBPATHS
            .iter()
            .map(|f| home.join(f))
            .collect();

        let mut config = test_config(&project, &home);
        config.extra_read = &granted;
        let policy = generate_policy(&config);

        for file in policy::DENIED_HOME_SUBPATHS {
            let path = home.join(file);
            let rule = policy
                .fs_rules
                .iter()
                .find(|r| r.path == path)
                .unwrap_or_else(|| panic!("overridable file {file} should be granted"));
            assert!(rule.access.read);
        }
    }

    /// DENIED_HOME_SUBPATHS (credential files inside allowed tool dirs) are NOT
    /// individually enforceable on Linux because Landlock cannot deny subpaths
    /// within allowed directories. The parent dirs (.m2, .gradle, .cargo) are
    /// allowed for dependency resolution — accepting this as a known limitation.
    /// macOS enforces these via literal SBPL deny rules (last-match-wins).
    #[test]
    fn denied_home_subpaths_not_enforceable_on_linux() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let config = test_config(&project, &home);
        let policy = generate_policy(&config);

        // These files live inside allowed HOME_TOOL_DIRS — Landlock grants access
        // to the parent dir, and there's no mechanism to carve out individual files.
        for file in policy::DENIED_HOME_SUBPATHS {
            let path = home.join(file);
            // The file itself shouldn't have a direct rule (no explicit allow or deny)
            let has_direct_rule = policy.fs_rules.iter().any(|r| r.path == path);
            assert!(
                !has_direct_rule,
                "DENIED_HOME_SUBPATHS file {file} should NOT have a direct Landlock rule"
            );
        }
    }

    #[test]
    fn cache_exec_subdir_grants_execute_on_that_subdir() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let subdirs = vec!["ms-playwright".to_string()];
        let mut config = test_config(&project, &home);
        config.allow_cache_exec = &subdirs;
        let policy = generate_policy(&config);

        let target = home.join(".cache/ms-playwright");
        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == target)
            .expect("~/.cache/ms-playwright should be in the ruleset");
        assert!(rule.access.execute, "cache-exec subdir must grant execute");
        assert!(rule.access.read);
        assert!(rule.access.write);

        // The rest of ~/.cache stays non-executable: the plain .cache HOME_TOOL_DIR
        // rule grants read+write only.
        let cache_rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == home.join(".cache"))
            .expect(".cache should still be in ruleset");
        assert!(
            !cache_rule.access.execute,
            "the broad ~/.cache rule must NOT grant execute"
        );
    }

    #[test]
    fn cache_exec_base_ignores_xdg_cache_home() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let subdirs = vec!["Cypress".to_string()];
        // A hostile XDG_CACHE_HOME aimed at cplt's own config directory.
        let env = |name: &str| (name == "XDG_CACHE_HOME").then(|| "/fake/user/.config".into());

        for any in [false, true] {
            let mut config = test_config(&project, &home);
            config.allow_cache_exec = &subdirs;
            config.allow_cache_exec_any = any;
            config.copilot_cache_env = &env;
            let policy = generate_policy(&config);
            let exec_writable: Vec<_> = policy
                .fs_rules
                .iter()
                .filter(|rule| rule.access.write && rule.access.execute)
                .map(|rule| rule.path.clone())
                .collect();
            let expected = if any {
                home.join(".cache")
            } else {
                home.join(".cache/Cypress")
            };
            assert!(exec_writable.contains(&expected), "{exec_writable:?}");
            assert!(
                exec_writable
                    .iter()
                    .all(|p| !p.starts_with(home.join(".config"))),
                "XDG_CACHE_HOME must not move the cache-exec base: {exec_writable:?}"
            );
        }
    }

    #[test]
    fn cache_exec_and_cypress_state_rules_are_opened_nofollow() {
        // Under the env lock: the expected list and the policy must both see
        // the same XDG dirs (a concurrent test moving XDG_CONFIG_HOME made
        // `~/.config/pnpm` slip past the AppDir filter).
        crate::with_env_lock_no_xdg(|| {
            let project = PathBuf::from("/fake/user/project");
            let home = PathBuf::from("/fake/user");
            let subdirs = vec!["Cypress".to_string(), "ms-playwright".to_string()];
            let nofollow_paths = |policy: &LandlockPolicy| {
                let mut paths: Vec<_> = policy
                    .fs_rules
                    .iter()
                    .filter(|rule| rule.nofollow)
                    .map(|rule| rule.path.clone())
                    // Writable AppDir roots are nofollow too; this test is about the rest.
                    .filter(|p| {
                        !policy::app_dirs()
                            .iter()
                            .any(|d| d.write_paths(&home).contains(p))
                    })
                    .collect();
                paths.sort();
                paths
            };

            let mut config = test_config(&project, &home);
            config.allow_cache_exec = &subdirs;
            assert_eq!(
                nofollow_paths(&generate_policy(&config)),
                vec![
                    home.join(".cache/Cypress"),
                    home.join(".cache/ms-playwright"),
                    policy::cypress_app_data_dir_with_env(&home, &policy::no_cache_env),
                ]
            );

            // `allow_cache_exec_any` grants the whole cache; it needs the flag as
            // much as a single entry does.
            config.allow_cache_exec = &[];
            config.allow_cache_exec_any = true;
            assert_eq!(
                nofollow_paths(&generate_policy(&config)),
                vec![home.join(".cache")]
            );

            // No cache exec, no nofollow rule: nothing else changes how it opens.
            config.allow_cache_exec_any = false;
            assert!(nofollow_paths(&generate_policy(&config)).is_empty());
        });
    }

    #[test]
    fn cache_exec_supports_nested_subdir() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let subdirs = vec!["ms-playwright/chromium-1217".to_string()];
        let mut config = test_config(&project, &home);
        config.allow_cache_exec = &subdirs;
        let policy = generate_policy(&config);

        let target = home.join(".cache/ms-playwright/chromium-1217");
        assert!(
            policy
                .fs_rules
                .iter()
                .any(|r| r.path == target && r.access.execute),
            "nested cache-exec subdir should grant execute"
        );
    }

    #[test]
    fn cache_exec_any_grants_execute_on_whole_cache() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let mut config = test_config(&project, &home);
        config.allow_cache_exec_any = true;
        let policy = generate_policy(&config);

        let target = home.join(".cache");
        assert!(
            policy
                .fs_rules
                .iter()
                .any(|r| r.path == target && r.access.execute),
            "allow_cache_exec_any should grant execute on the whole ~/.cache tree"
        );
    }

    #[test]
    fn cache_exec_rejects_path_traversal() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        // A crafted subdir must not grant execute outside ~/.cache. On Linux the
        // kernel resolves `..` at open() time, so an unfiltered value like
        // "../../bin" would otherwise escape the cache dir.
        let subdirs = vec![
            "../../bin".to_string(),
            "..".to_string(),
            "/etc".to_string(),
            "foo/../../bar".to_string(),
        ];
        // Baseline: identical config with no cache-exec entries.
        let baseline = generate_policy(&test_config(&project, &home));
        let baseline_exec = baseline
            .fs_rules
            .iter()
            .filter(|r| r.access.execute)
            .count();

        let mut config = test_config(&project, &home);
        config.allow_cache_exec = &subdirs;
        let policy = generate_policy(&config);

        // Every traversal entry must be rejected, so no *new* executable rule is
        // added beyond the baseline. This proves the guard actually drops the
        // crafted subdirs rather than the assertions passing vacuously.
        let exec_count = policy.fs_rules.iter().filter(|r| r.access.execute).count();
        assert_eq!(
            exec_count, baseline_exec,
            "traversal subdirs must not add any executable rule"
        );

        for rule in &policy.fs_rules {
            // No executable rule may resolve outside ~/.cache because of these entries.
            if rule.access.execute {
                assert!(
                    !rule.path.to_string_lossy().contains(".."),
                    "traversal subdir must not produce an executable rule: {:?}",
                    rule.path
                );
                assert_ne!(
                    rule.path,
                    PathBuf::from("/etc"),
                    "absolute subdir must not produce an executable rule on /etc"
                );
            }
        }
    }

    #[test]
    fn cache_exec_subdir_is_safe_accepts_and_rejects() {
        assert!(policy::cache_exec_subdir_is_safe("ms-playwright"));
        assert!(policy::cache_exec_subdir_is_safe(
            "ms-playwright/chromium-1217"
        ));
        assert!(policy::cache_exec_subdir_is_safe("pnpm/dlx"));
        assert!(!policy::cache_exec_subdir_is_safe(""));
        assert!(!policy::cache_exec_subdir_is_safe(".."));
        assert!(!policy::cache_exec_subdir_is_safe("../etc"));
        assert!(!policy::cache_exec_subdir_is_safe("foo/../../bar"));
        assert!(!policy::cache_exec_subdir_is_safe("/etc"));
        assert!(!policy::cache_exec_subdir_is_safe("."));
    }

    #[test]
    fn system_read_paths_are_readonly() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let config = test_config(&project, &home);
        let policy = generate_policy(&config);

        for &p in LINUX_SYSTEM_READ_PATHS {
            let rule = policy
                .fs_rules
                .iter()
                .find(|r| r.path == Path::new(p))
                .unwrap_or_else(|| panic!("system path {p} should be in rules"));
            assert!(rule.access.read, "{p} should have read");
            assert!(!rule.access.write, "{p} should NOT have write");
            assert!(!rule.access.execute, "{p} should NOT have execute");
        }
    }

    #[test]
    fn tool_dirs_have_read_and_execute() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let config = test_config(&project, &home);
        let policy = generate_policy(&config);

        for &p in LINUX_TOOL_DIRS {
            let rule = policy
                .fs_rules
                .iter()
                .find(|r| r.path == Path::new(p))
                .unwrap_or_else(|| panic!("tool dir {p} should be in rules"));
            assert!(rule.access.read, "{p} should have read");
            assert!(!rule.access.write, "{p} should NOT have write");
            assert!(rule.access.execute, "{p} should have execute");
        }
    }

    /// #202: Homebrew on Linux installs into /home/linuxbrew/.linuxbrew, and the whole
    /// prefix needs read + execute. `bin/*` are symlinks into `Cellar/`, and Landlock
    /// checks the resolved inode, so a bin-only grant never covers the binary at all;
    /// the binaries then carry PT_INTERP=/home/linuxbrew/.linuxbrew/lib/ld.so, which
    /// needs read + execute in its own right.
    #[test]
    fn linuxbrew_prefix_is_readable_and_executable() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let policy = generate_policy(&test_config(&project, &home));

        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == Path::new("/home/linuxbrew/.linuxbrew"))
            .expect("linuxbrew prefix should be a tool dir");
        assert!(rule.access.read);
        assert!(rule.access.execute);
        assert!(!rule.access.write, "linuxbrew prefix must not be writable");
    }

    #[test]
    fn home_tool_dirs_permissions_match() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let config = test_config(&project, &home);
        let policy = generate_policy(&config);

        for dir in policy::home_tool_dirs() {
            let path = home.join(dir.path);
            let rule = policy
                .fs_rules
                .iter()
                .find(|r| r.path == path)
                .unwrap_or_else(|| panic!("home tool dir {} should be in rules", dir.path));
            assert!(rule.access.read, "{} should have read", dir.path);
            assert_eq!(rule.access.write, dir.write, "{} write mismatch", dir.path);
            assert_eq!(
                rule.access.execute, dir.process_exec,
                "{} execute mismatch",
                dir.path
            );
        }
    }

    /// #243: Landlock has no `mmap(PROT_EXEC)` right, so `map_exec` used to be
    /// promoted to full `execve()`. Every dependency store that carries
    /// `map_exec` for dylib loading was therefore write+execute on Linux and
    /// nowhere else.
    #[test]
    fn map_exec_alone_does_not_grant_execute() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let policy = generate_policy(&test_config(&project, &home));

        for rel in [
            ".cargo/registry",
            ".cargo/git",
            ".gradle/caches",
            ".m2/repository",
            ".nuget",
            "go/pkg",
        ] {
            let dir = policy::home_tool_dirs()
                .iter()
                .find(|d| d.path == rel)
                .unwrap_or_else(|| panic!("{rel} should be a home tool dir"));
            assert!(
                dir.write && dir.map_exec && !dir.process_exec,
                "{rel} premise"
            );
            let rule = policy
                .fs_rules
                .iter()
                .find(|r| r.path == home.join(rel))
                .unwrap_or_else(|| panic!("{rel} should be in rules"));
            assert!(rule.access.write, "{rel} must stay writable");
            assert!(
                !rule.access.execute,
                "{rel} is writable, so it must not also be executable"
            );
        }
    }

    /// `~/.gradle` and `~/.m2` hold files host builds run or obey later, so
    /// Landlock grants write only to their cache subdirs: it cannot deny
    /// inside a granted tree, so the root rule itself must be read-only.
    #[test]
    fn gradle_and_maven_roots_are_read_only_rules() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let policy = generate_policy(&test_config(&project, &home));
        let write = |rel: &str| {
            policy
                .fs_rules
                .iter()
                .filter(|r| r.path == home.join(rel))
                .any(|r| r.access.write)
        };
        for rel in [".gradle", ".m2", ".yarn"] {
            assert!(!write(rel), "{rel} root must not be writable");
        }
        for rel in [
            ".gradle/caches",
            ".gradle/wrapper",
            ".m2/repository",
            ".yarn/berry",
        ] {
            assert!(write(rel), "{rel} must stay writable");
        }
        for rule in policy.fs_rules.iter().filter(|r| r.access.write) {
            for host in [
                ".gradle/init.d",
                ".gradle/daemon",
                ".gradle/gradle.properties",
                ".m2/settings.xml",
            ] {
                assert!(
                    !home.join(host).starts_with(&rule.path),
                    "{host} under {:?}",
                    rule.path
                );
            }
        }
        // Landlock checks rmdir, rename and symlink creation against the
        // parent: with no RemoveDir/RemoveFile/MakeSym/Refer on a read-only
        // parent, a writable child root cannot be swapped for a symlink.
        #[cfg(target_os = "linux")]
        for rule in policy.fs_rules.iter().filter(|r| {
            [".gradle", ".m2", ".yarn", ".npm", ".cargo"]
                .iter()
                .any(|p| r.path == home.join(p))
        }) {
            use landlock::AccessFs;
            let flags = access_to_flags(&rule.access);
            for bit in [
                AccessFs::RemoveDir,
                AccessFs::RemoveFile,
                AccessFs::MakeSym,
                AccessFs::Refer,
            ] {
                assert!(!flags.contains(bit), "{:?} grants {bit:?}", rule.path);
            }
        }
    }

    /// `sandbox.readonly_host_tool_paths`: with the twins applied, the wrapper
    /// distributions and `~/.konan` get no write rule; their sibling caches
    /// keep theirs. Landlock needs no deny for these: the grant itself shrinks.
    #[test]
    fn readonly_host_tool_twins_drop_the_write_rule() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        for key in [false, true] {
            let mut dirs: Vec<_> = crate::sandbox::HOME_TOOL_DIRS
                .iter()
                .map(|d| d.resolve(&home, &[]))
                .collect();
            if key {
                crate::sandbox::apply_readonly_host_tool_paths(&mut dirs);
            }
            let mut config = test_config(&project, &home);
            config.existing_home_tool_dirs = Some(&dirs);
            let policy = generate_policy(&config);
            let write = |rel: &str| {
                policy
                    .fs_rules
                    .iter()
                    .any(|r| r.path == home.join(rel) && r.access.write)
            };
            for rel in [".gradle/wrapper", ".m2/wrapper", ".konan"] {
                assert_eq!(write(rel), !key, "key={key} {rel}");
            }
            for rel in [".gradle/caches", ".m2/repository", ".npm/_npx"] {
                assert!(write(rel), "key={key} {rel}");
            }
        }
    }

    /// The carve-outs are a table with a stated reason each, not an absence:
    /// every one of them keeps EXECUTE, and `.gradle/jdks` gets its own rule
    /// because it is not a `HOME_TOOL_DIRS` entry.
    /// A named root's git dir is granted write here, so the state-dir refusal
    /// (`writable_trees`) must list it too (#1095).
    #[test]
    fn named_root_git_dir_write_is_in_writable_trees() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let dirs = [home.join(".config")];
        let mut config = test_config(&project, &home);
        config.named_root_git_dirs = &dirs;
        let policy = generate_policy(&config);
        assert!(
            policy
                .fs_rules
                .iter()
                .any(|r| r.path == dirs[0] && r.access.write)
        );
        assert!(
            super::super::writable_trees(&config)
                .iter()
                .any(|(t, _)| *t == dirs[0])
        );
    }

    #[test]
    fn exec_in_writable_trees_keep_execute() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let policy = generate_policy(&test_config(&project, &home));

        for entry in policy::EXEC_IN_WRITABLE {
            let rule = policy
                .fs_rules
                .iter()
                .find(|r| r.path == home.join(entry.path) && r.access.execute)
                .unwrap_or_else(|| panic!("{} should keep execute", entry.path));
            assert!(rule.access.read, "{} should have read", entry.path);
        }
    }

    /// #238: `$PNPM_HOME` is `~/.local/share/pnpm` on Linux, and `pnpm setup`
    /// puts it on PATH — the global shims sit directly in it. Landlock cannot
    /// subtract a deny from an allowed tree, so the only shape that works is
    /// not granting write on the dir in the first place and granting it on
    /// `store/` instead, which is all `pnpm install` needs.
    #[test]
    fn pnpm_home_is_not_writable_but_its_store_is() {
        crate::with_env_lock_no_xdg(|| {
            let project = PathBuf::from("/fake/user/project");
            let home = PathBuf::from("/fake/user");
            let policy = generate_policy(&test_config(&project, &home));
            let Some(data) = policy::AppDirKind::Data.resolve("", "", "pnpm", &home) else {
                return;
            };

            for rule in policy.fs_rules.iter().filter(|r| r.path == data) {
                assert!(
                    !rule.access.write,
                    "$PNPM_HOME must not be writable — a shim dropped there runs unsandboxed on the next PATH lookup"
                );
            }
            let store = data.join("store");
            assert!(
                policy
                    .fs_rules
                    .iter()
                    .any(|r| r.path == store && r.access.write),
                "pnpm's content-addressable store must stay writable for ordinary `pnpm install`"
            );
        });
    }

    #[test]
    fn pnpm_self_management_storage_has_its_required_effective_permissions() {
        crate::with_env_lock_no_xdg(|| {
            let project = PathBuf::from("/fake/user/project");
            let home = PathBuf::from("/fake/user");
            let policy = generate_policy(&test_config(&project, &home));
            let effective_access = |path: &Path| {
                policy
                    .fs_rules
                    .iter()
                    .filter(|rule| path.starts_with(&rule.path))
                    .fold(FsAccess::default(), |mut access, rule| {
                        access.read |= rule.access.read;
                        access.write |= rule.access.write;
                        access.execute |= rule.access.execute;
                        access
                    })
            };

            for rel in ["Library/pnpm/store", ".local/share/pnpm/store"] {
                let access = effective_access(&home.join(rel));
                assert!(
                    access.read && access.write && !access.execute,
                    "{rel} must remain writable but non-executable"
                );
            }
            for rel in [
                "Library/pnpm/package-manager-store",
                ".local/share/pnpm/package-manager-store",
            ] {
                let access = effective_access(&home.join(rel));
                assert!(
                    access.read && access.write && access.execute,
                    "{rel} must be writable and executable for pnpm self-management"
                );
            }
        });
    }

    /// The same class one tree over, where the structural fix does apply:
    /// `~/.bun/bin` and `~/.deno/bin` are covered by their parents losing write.
    #[test]
    fn bun_and_deno_roots_are_not_writable() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let policy = generate_policy(&test_config(&project, &home));

        for dir in [".bun", ".deno"] {
            let path = home.join(dir);
            let rule = policy
                .fs_rules
                .iter()
                .find(|r| r.path == path)
                .unwrap_or_else(|| panic!("{dir} should be in rules"));
            assert!(
                !rule.access.write,
                "~/{dir} must not be writable — its bin/ is on PATH"
            );
        }
        assert!(
            policy
                .fs_rules
                .iter()
                .any(|r| r.path == home.join(".bun/install") && r.access.write),
            "bun's global module cache must stay writable"
        );
    }

    #[test]
    fn scratch_dir_always_has_exec() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let scratch = PathBuf::from("/fake/user/.cplt-scratch/session-1");

        // Scratch dir should always have exec, regardless of allow_tmp_exec.
        // The scratch dir is the controlled alternative to /tmp for
        // compile-then-exec workflows (node-gyp, cargo).
        let mut config = test_config(&project, &home);
        config.scratch_dir = Some(&scratch);
        config.allow_tmp_exec = false;
        let policy = generate_policy(&config);

        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == scratch)
            .expect("scratch dir should be in rules");
        assert!(rule.access.read);
        assert!(rule.access.write);
        assert!(
            rule.access.execute,
            "scratch dir should always have exec (independent of allow_tmp_exec)"
        );
        assert!(rule.nofollow, "a link at the scratch dir must be refused");
        let base = scratch.parent().unwrap();
        for r in policy.fs_rules.iter().filter(|r| r.access.write) {
            assert!(!base.starts_with(&r.path), "{} covers it", r.path.display());
        }
    }

    #[test]
    fn extra_read_paths_added() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let extra = vec![PathBuf::from("/mnt/data")];
        let mut config = test_config(&project, &home);
        config.extra_read = &extra;
        let policy = generate_policy(&config);

        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == Path::new("/mnt/data"))
            .expect("extra read path should be in rules");
        assert!(rule.access.read);
        assert!(!rule.access.write);
        assert!(!rule.access.execute);
    }

    /// `--project-dir <subdir>` with `sandbox.agents_md`: the root AGENTS.md
    /// cplt writes is granted read-only as a single file, never its directory
    /// (#252). A refused path (here a hard-denied file) gets no rule at all.
    #[test]
    fn root_agents_md_is_read_only_file_rule() {
        let project = PathBuf::from("/fake/user/repo/apps/web");
        let home = PathBuf::from("/fake/user");
        let file = PathBuf::from("/fake/user/repo/AGENTS.md");
        let mut config = test_config(&project, &home);
        config.root_agents_md = Some(&file);
        let policy = generate_policy(&config);

        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == file)
            .expect("root AGENTS.md should be in rules");
        assert!(rule.access.read);
        assert!(!rule.access.write && !rule.access.execute && !rule.access.create_dirs);
        assert!(
            !policy
                .fs_rules
                .iter()
                .any(|r| r.path == Path::new("/fake/user/repo")),
            "the repository root itself must not be granted"
        );

        // A user grant on the same file stays its own, untagged rule.
        let user = [file.clone()];
        config.extra_read = &user;
        let policy = generate_policy(&config);
        let i = policy.plain_file.expect("tagged");
        assert_eq!(policy.fs_rules[i].path, file);
        assert_eq!(
            policy.fs_rules.iter().filter(|r| r.path == file).count(),
            2,
            "the user's grant and the tagged rule must both exist"
        );
        config.extra_read = &[];

        let refused = home.join(".netrc");
        config.root_agents_md = Some(&refused);
        let policy = generate_policy(&config);
        assert!(!policy.fs_rules.iter().any(|r| r.path == refused));
    }

    #[test]
    fn extra_socket_paths_added() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let extra = vec![PathBuf::from("/var/run/custom.sock")];
        let mut config = test_config(&project, &home);
        config.extra_socket = &extra;
        let policy = generate_policy(&config);

        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == Path::new("/var/run/custom.sock"))
            .expect("extra socket path should be in rules");
        assert!(rule.access.read);
        assert!(rule.access.write);
        assert!(!rule.access.execute);
        assert!(!rule.access.ioctl);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mcp_socket_is_one_read_write_rule_and_a_bwrap_bind() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let mut config = test_config(&project, &home);
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("m");
        let _l = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        config.mcp_socket = Some(&socket);
        let policy = generate_policy(&config);
        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == socket)
            .expect("the socket gets a rule");
        assert!(rule.access.read && rule.access.write);
        assert!(!rule.access.execute && !rule.access.create_dirs);
        let s = socket.to_string_lossy().into_owned();
        let args = super::super::bubblewrap::build_bwrap_args(
            &policy.fs_rules,
            super::super::bubblewrap::Overlays::default(),
            &super::super::bubblewrap::DenyMasks::default(),
        );
        let tmpfs = args.iter().position(|a| a == "--tmpfs").unwrap();
        let bind = args
            .windows(3)
            .position(|w| w[0] == "--bind" && w[1] == s && w[2] == s)
            .expect("the socket is bound into the namespace");
        assert!(bind > tmpfs, "after the private /tmp, or it is hidden");
        assert!(
            !args
                .windows(2)
                .any(|w| w[0] == "--bind" && w[1] == dir.path().to_string_lossy()),
            "only the socket, not its directory"
        );
    }

    #[test]
    fn extra_write_paths_added() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let extra = vec![PathBuf::from("/mnt/output")];
        let mut config = test_config(&project, &home);
        config.extra_write = &extra;
        let policy = generate_policy(&config);

        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == Path::new("/mnt/output"))
            .expect("extra write path should be in rules");
        assert!(rule.access.read);
        assert!(rule.access.write);
    }

    #[test]
    fn proxy_port_added_to_net_rules() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let mut config = test_config(&project, &home);
        config.proxy_port = Some(8080);
        let policy = generate_policy(&config);

        assert!(policy.net_rules.iter().any(|r| r.port == 8080));
    }

    #[test]
    fn default_path_seeds_443() {
        // Regression guard: with proxy_forced=false the default path must still
        // seed the 443 allowance exactly as before #53.
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let config = test_config(&project, &home);
        assert!(!config.proxy_forced);
        let policy = generate_policy(&config);

        assert!(policy.net_rules.iter().any(|r| r.port == 443));
    }

    #[test]
    fn proxy_forced_drops_443_and_allows_only_proxy_port() {
        // #53: with proxy_forced=true the ONLY allowed egress port must be the
        // proxy port — 443 must NOT be seeded, so direct HTTPS is kernel-denied
        // and all traffic is forced through the proxy.
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let mut config = test_config(&project, &home);
        config.proxy_forced = true;
        config.proxy_port = Some(8080);
        let policy = generate_policy(&config);

        assert!(policy.net_rules.iter().any(|r| r.port == 8080));
        assert!(
            !policy.net_rules.iter().any(|r| r.port == 443),
            "proxy_forced must not seed the 443 rule"
        );
    }

    #[test]
    fn proxy_forced_without_port_fails_closed_no_443() {
        // Defensive fail-closed: proxy_forced with no proxy port is a
        // contradiction the orchestration prevents, but we must still produce a
        // deny (no 443) policy rather than silently re-adding 443.
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let mut config = test_config(&project, &home);
        config.proxy_forced = true;
        config.proxy_port = None;
        let policy = generate_policy(&config);

        assert!(
            !policy.net_rules.iter().any(|r| r.port == 443),
            "fail-closed: proxy_forced without a port must not re-add 443"
        );
    }

    /// An `FsRule` with just the access bits the overlap check reads.
    fn rule(path: &str, write: bool, execute: bool) -> FsRule {
        FsRule {
            nofollow: false,
            path: PathBuf::from(path),
            access: FsAccess {
                read: true,
                write,
                execute,
                ioctl: false,
                create_dirs: false,
            },
        }
    }

    #[test]
    fn a_writable_non_exec_tree_over_the_cplt_binary_is_a_finding() {
        // `/tmp` is read+write and *not* executable unless --allow-tmp-exec or
        // --allow-jvm-attach is set, which is the shape that matters: granting
        // execute on a file under it unions into write-plus-execute, and the
        // agent can overwrite cplt and run it. "Untar a release into /tmp and
        // try it" puts the binary exactly there.
        let rules = vec![rule("/tmp", true, false)];
        assert_eq!(
            writable_non_exec_tree_over(&rules, Path::new("/tmp/cplt-0.1/cplt"))
                .map(|r| r.path.as_path()),
            Some(Path::new("/tmp"))
        );
    }

    #[test]
    fn an_already_executable_writable_tree_is_not_a_finding() {
        // The project dir and the scratch dir are write+exec by design. The
        // grant adds nothing there, so skipping it would break the guard
        // wrappers to close a hole that is open by construction.
        let rules = vec![rule("/fake/user/project", true, true)];
        assert!(
            writable_non_exec_tree_over(&rules, Path::new("/fake/user/project/target/debug/cplt"))
                .is_none()
        );
    }

    #[test]
    fn a_read_only_tool_dir_is_not_a_finding() {
        // `~/.local/bin`, `~/.cargo/bin`, `/usr/local` — read-only and already
        // executable, which is where cplt is normally installed.
        let rules = vec![rule("/usr/local", false, true), rule("/tmp", true, false)];
        assert!(writable_non_exec_tree_over(&rules, Path::new("/usr/local/bin/cplt")).is_none());
    }

    #[test]
    fn a_sibling_path_does_not_match_on_a_prefix() {
        // `starts_with` on `Path` is component-wise, so `/tmpfoo` is not under
        // `/tmp`. Asserted so a later switch to string prefixes is caught.
        let rules = vec![rule("/tmp", true, false)];
        assert!(writable_non_exec_tree_over(&rules, Path::new("/tmpfoo/cplt")).is_none());
    }

    #[test]
    fn generate_policy_grants_execute_on_the_cplt_binary() {
        // #348: without this rule the guard wrappers cannot re-enter cplt and
        // every guarded git and gh command fails with "Permission denied".
        // The test binary is not under any writable-non-executable tree of a
        // fixture config, so the grant must survive the overlap check.
        //
        // Fails if the *test* binary itself lives under `/tmp` — say with
        // `CARGO_TARGET_DIR=/tmp/...` — because `/tmp` is writable and not
        // executable, so the overlap check correctly skips the grant. That is
        // the check working, not the test breaking; build elsewhere.
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let policy = generate_policy(&test_config(&project, &home));
        let exe = std::env::current_exe().unwrap();
        assert!(
            policy
                .fs_rules
                .iter()
                .any(|r| r.path == exe && r.access.read && r.access.execute && !r.access.write),
            "the cplt binary must be granted read+execute and not write"
        );
    }

    #[test]
    fn generate_policy_skips_the_cplt_exec_grant_under_a_writable_tree() {
        // Pins the *wiring*: the four tests above pin the predicate, but
        // nothing catches `generate_policy` dropping the call. Making the
        // binary's own parent an `allow.write` tree (read+write, no execute)
        // is the write-plus-execute pair the check exists to refuse, so no
        // rule for the binary may be emitted at all.
        let exe = std::env::current_exe().unwrap();
        let writable = vec![exe.parent().unwrap().to_path_buf()];
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let mut config = test_config(&project, &home);
        config.extra_write = &writable;
        let policy = generate_policy(&config);
        assert!(
            !policy.fs_rules.iter().any(|r| r.path == exe),
            "no execute grant on the cplt binary when it sits under a writable tree"
        );
    }

    #[test]
    fn generate_policy_keeps_the_cplt_exec_grant_under_the_project_dir() {
        // The other half of the wiring. The check deliberately runs against the
        // rules actually emitted, not against `writable_trees`, because the
        // project dir is writable *and* executable by design — skipping the
        // grant there would break the guard to close a hole that is already
        // open by construction. Nothing pinned that: rewiring the check to
        // `writable_trees` passes every other test in the suite while silently
        // disarming the guard for anyone running cplt from their own checkout.
        let exe = std::env::current_exe().unwrap();
        let project = exe.parent().unwrap().to_path_buf();
        let home = PathBuf::from("/fake/user");
        let policy = generate_policy(&test_config(&project, &home));
        assert!(
            policy
                .fs_rules
                .iter()
                .any(|r| r.path == exe && r.access.execute),
            "the grant must survive a project dir that is writable and executable"
        );
    }

    #[test]
    fn generate_policy_records_proxy_forced_flag() {
        // The proxy_forced flag must reach the policy so precompute() can
        // fail closed on kernels that can't enforce net restriction (#53).
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let mut config = test_config(&project, &home);
        config.proxy_forced = true;
        config.proxy_port = Some(8080);
        assert!(generate_policy(&config).proxy_forced);

        let mut config2 = test_config(&project, &home);
        config2.proxy_forced = false;
        assert!(!generate_policy(&config2).proxy_forced);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proxy_forced_fails_closed_below_abi_v4() {
        // #53: on kernels < 6.7 (ABI < v4) ConnectTcp is unavailable, so kernel
        // egress cannot be locked to the proxy port. proxy_forced must then
        // refuse to launch rather than warn-and-continue with open networking.
        for abi in [ABI::V1, ABI::V2, ABI::V3] {
            assert!(
                check_proxy_forced_enforceable(true, abi, true).is_err(),
                "proxy_forced must fail closed on ABI {abi} (< v4)"
            );
        }
        // ABI v4+ can enforce, so proxy_forced is allowed.
        assert!(check_proxy_forced_enforceable(true, ABI::V4, true).is_ok());
        assert!(check_proxy_forced_enforceable(true, ABI::V5, true).is_ok());
        // Non-forced mode is never gated — old kernels keep warn-and-continue.
        assert!(check_proxy_forced_enforceable(false, ABI::V1, true).is_ok());
        // Defense in depth: proxy_forced with net restriction disabled
        // (allow_localhost_any) fails closed even on a capable kernel.
        assert!(
            check_proxy_forced_enforceable(true, ABI::V5, false).is_err(),
            "proxy_forced must fail closed when net restriction is disabled"
        );
        // Non-forced with restriction disabled is fine.
        assert!(check_proxy_forced_enforceable(false, ABI::V5, false).is_ok());
    }

    // ── seccomp: UDP / raw-socket denial under proxy-forced (Finding B) ──

    /// Run the built filter against a synthetic `seccomp_data` and return the
    /// action the kernel would take. A ~30-line interpreter is cheaper than
    /// asserting on instruction shapes, and it actually tests the semantics:
    /// an off-by-one in a jump offset silently allows the syscall it is meant
    /// to block, and no structural assertion would catch that.
    #[cfg(target_os = "linux")]
    fn run_filter(filter: &[BpfInstruction], nr: u32, arch: u32, args: [u64; 6]) -> u32 {
        // seccomp_data as a byte-addressable little-endian record.
        let mut data = [0u8; 64];
        data[0..4].copy_from_slice(&nr.to_le_bytes());
        data[4..8].copy_from_slice(&arch.to_le_bytes());
        for (i, a) in args.iter().enumerate() {
            data[16 + i * 8..24 + i * 8].copy_from_slice(&a.to_le_bytes());
        }

        let mut acc: u32 = 0;
        let mut pc: usize = 0;
        loop {
            let ins = &filter[pc];
            pc += 1;
            match ins.code {
                // BPF_LD | BPF_W | BPF_ABS
                0x20 => {
                    let o = ins.k as usize;
                    acc = u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
                }
                // BPF_ALU | BPF_AND | BPF_K
                0x54 => acc &= ins.k,
                // BPF_JMP | BPF_JEQ | BPF_K
                0x15 => {
                    pc += usize::from(if acc == ins.k { ins.jt } else { ins.jf });
                }
                // BPF_JMP | BPF_JGE | BPF_K
                0x35 => {
                    pc += usize::from(if acc >= ins.k { ins.jt } else { ins.jf });
                }
                // BPF_RET | BPF_K
                0x06 => return ins.k,
                other => panic!("unhandled BPF opcode {other:#x} at pc {}", pc - 1),
            }
            assert!(pc < filter.len(), "filter ran off the end (missing return)");
        }
    }

    #[cfg(target_os = "linux")]
    const ALLOW: u32 = 0x7fff_0000;
    #[cfg(target_os = "linux")]
    const EPERM: u32 = 0x0005_0000 | 1;
    #[cfg(target_os = "linux")]
    const ARCH: u32 = if cfg!(target_arch = "x86_64") {
        0xC000_003E
    } else {
        0xC000_00B7
    };

    #[cfg(target_os = "linux")]
    fn sock(family: u64, ty: u64) -> [u64; 6] {
        [family, ty, 0, 0, 0, 0]
    }

    #[cfg(target_os = "linux")]
    fn sock_proto(family: u64, ty: u64, proto: u64) -> [u64; 6] {
        [family, ty, proto, 0, 0, 0]
    }

    /// Without `no_new_privs` only root could install the filter.
    #[cfg(target_os = "linux")]
    #[test]
    fn applying_the_no_child_filter_sets_no_new_privs() {
        // On a thread of its own: neither setting can be undone.
        std::thread::spawn(|| {
            apply_no_child_filter(&build_no_child_filter()).unwrap();
            // SAFETY: plain syscall with integer arguments.
            assert_eq!(
                unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) },
                1
            );
        })
        .join()
        .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[allow(clippy::disallowed_methods)] // never run
    fn a_refused_no_child_filter_is_reported_with_its_reason() {
        std::thread::spawn(|| {
            // Refuse `prctl(PR_SET_SECCOMP)`, the call that installs a filter.
            let op = |code, k, jt, jf| BpfInstruction { code, jt, jf, k };
            let refuse = [
                op(0x20, 0, 0, 0),
                op(0x15, libc::SYS_prctl as u32, 0, 3),
                op(0x20, 16, 0, 0),
                op(0x15, libc::PR_SET_SECCOMP as u32, 0, 1),
                op(0x06, EPERM, 0, 0),
                op(0x06, ALLOW, 0, 0),
            ];
            apply_no_child_filter(&refuse).unwrap();
            let e = crate::git::confine(std::process::Command::new("/bin/true")).unwrap_err();
            assert!(
                e.to_string()
                    .contains("seccomp filter: Operation not permitted"),
                "{e}"
            );
        })
        .join()
        .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn no_child_filter_allows_threads_and_denies_processes() {
        const ENOSYS: u32 = 0x0005_0000 | libc::ENOSYS as u32;
        let filter = build_no_child_filter();
        let run = |nr: libc::c_long, arg0: libc::c_int| {
            run_filter(&filter, nr as u32, ARCH, [arg0 as u64, 0, 0, 0, 0, 0])
        };
        let thread = libc::CLONE_VM | libc::CLONE_FS | libc::CLONE_SIGHAND | libc::CLONE_THREAD;
        assert_eq!(run(libc::SYS_clone, thread), ALLOW, "a thread");
        assert_eq!(run(libc::SYS_clone, libc::SIGCHLD), EPERM, "fork");
        assert_eq!(
            run(
                libc::SYS_clone,
                libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD
            ),
            EPERM,
            "posix_spawn"
        );
        assert_eq!(run(libc::SYS_clone3, 0), ENOSYS, "clone3 flags are opaque");
        assert_eq!(run(libc::SYS_execve, 0), ALLOW, "exec in place");
        assert_eq!(run(libc::SYS_read, 0), ALLOW);
        // Another architecture numbers the calls differently.
        assert_eq!(
            run_filter(&filter, libc::SYS_read as u32, ARCH ^ 1, [0; 6]),
            EPERM
        );
        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(run(libc::SYS_fork, 0), EPERM);
            assert_eq!(run(libc::SYS_vfork, 0), EPERM);
            assert_eq!(run(libc::SYS_fork | 0x4000_0000, 0), EPERM, "x32");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proxy_forced_seccomp_denies_inet_datagram_and_raw() {
        let filter = build_seccomp_filter(true);
        let nr = libc::SYS_socket as u32;
        for family in [libc::AF_INET as u64, libc::AF_INET6 as u64] {
            for ty in [libc::SOCK_DGRAM as u64, libc::SOCK_RAW as u64] {
                assert_eq!(
                    run_filter(&filter, nr, ARCH, sock(family, ty)),
                    EPERM,
                    "proxy-forced must EPERM socket(family={family}, type={ty}) — \
                     this is the UDP exfiltration channel Landlock cannot see"
                );
                // SOCK_NONBLOCK / SOCK_CLOEXEC must not open a bypass: the
                // type is masked with SOCK_TYPE_MASK before comparison.
                let flagged = ty | (libc::SOCK_NONBLOCK as u64) | (libc::SOCK_CLOEXEC as u64);
                assert_eq!(
                    run_filter(&filter, nr, ARCH, sock(family, flagged)),
                    EPERM,
                    "SOCK_NONBLOCK/SOCK_CLOEXEC must not bypass the type check"
                );
                // The kernel truncates the args to int, so a high-word trick
                // cannot produce a matching family the filter fails to see.
                assert_eq!(
                    run_filter(&filter, nr, ARCH, sock(family | 0x1_0000_0000, ty)),
                    EPERM,
                    "high bits in the family argument must not bypass the check"
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proxy_forced_seccomp_denies_vsock() {
        let nr = libc::SYS_socket as u32;
        let vsock = libc::AF_VSOCK as u64;
        for ty in [libc::SOCK_STREAM as u64, libc::SOCK_DGRAM as u64] {
            assert_eq!(
                run_filter(&build_seccomp_filter(true), nr, ARCH, sock(vsock, ty)),
                EPERM
            );
            assert_eq!(
                run_filter(&build_seccomp_filter(false), nr, ARCH, sock(vsock, ty)),
                ALLOW,
                "only proxy.forced restricts socket families"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proxy_forced_seccomp_denies_sctp_and_dccp() {
        // The reason the rule is an allow-list. SCTP and DCCP are reached with
        // SOCK_STREAM / SOCK_SEQPACKET, so a deny-list of DGRAM+RAW would let
        // them through — and inet_create() autoloads the module for an
        // unprivileged caller, so "the module probably is not loaded" is not a
        // mitigation.
        let filter = build_seccomp_filter(true);
        let nr = libc::SYS_socket as u32;
        for family in [libc::AF_INET as u64, libc::AF_INET6 as u64] {
            for (ty, proto) in [
                (libc::SOCK_STREAM as u64, libc::IPPROTO_SCTP as u64),
                (libc::SOCK_SEQPACKET as u64, libc::IPPROTO_SCTP as u64),
                (libc::SOCK_DCCP as u64, 0),
                // MPTCP is also not plain TCP; it is denied by the same arm.
                (libc::SOCK_STREAM as u64, 262),
            ] {
                assert_eq!(
                    run_filter(&filter, nr, ARCH, sock_proto(family, ty, proto)),
                    EPERM,
                    "proxy-forced must deny socket({family}, {ty}, {proto}) —                      a non-TCP IP socket never reaches the proxy"
                );
            }
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn x32_syscalls_cannot_walk_past_the_filter() {
        // x32 passes the arch check (arch == AUDIT_ARCH_X86_64) but sets
        // __X32_SYSCALL_BIT in the syscall number, so no JEQ in the blocklist
        // or the socket rule matches and everything fell through to the
        // default allow. Both filter shapes must reject the whole ABI.
        const X32_BIT: u32 = 0x4000_0000;
        for proxy_forced in [false, true] {
            let filter = build_seccomp_filter(proxy_forced);
            for nr in [
                libc::SYS_ptrace as u32,
                libc::SYS_socket as u32,
                libc::SYS_read as u32,
            ] {
                assert_eq!(
                    run_filter(&filter, nr | X32_BIT, ARCH, [0; 6]),
                    EPERM,
                    "x32 syscall {nr} must be refused (proxy_forced={proxy_forced})"
                );
            }
            // The native numbers are unaffected by the guard.
            assert_eq!(
                run_filter(&filter, libc::SYS_read as u32, ARCH, [0; 6]),
                ALLOW
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proxy_forced_seccomp_still_allows_what_the_agent_needs() {
        let filter = build_seccomp_filter(true);
        let nr = libc::SYS_socket as u32;
        // TCP is Landlock's job (ConnectTcp pins it to the proxy port) and
        // must stay callable, or the agent cannot reach the proxy at all.
        for family in [libc::AF_INET as u64, libc::AF_INET6 as u64] {
            assert_eq!(
                run_filter(&filter, nr, ARCH, sock(family, libc::SOCK_STREAM as u64)),
                ALLOW,
                "TCP sockets must stay allowed under proxy-forced"
            );
        }
        // An explicit IPPROTO_TCP is the same thing as protocol 0 here and
        // must not be caught by the protocol arm.
        for family in [libc::AF_INET as u64, libc::AF_INET6 as u64] {
            assert_eq!(
                run_filter(
                    &filter,
                    nr,
                    ARCH,
                    sock_proto(family, libc::SOCK_STREAM as u64, libc::IPPROTO_TCP as u64)
                ),
                ALLOW,
                "an explicit IPPROTO_TCP stream socket must stay allowed"
            );
        }
        // Non-IP families are untouched: AF_UNIX carries local IPC that the
        // agent's own tooling needs, AF_NETLINK is used by libc for interface
        // enumeration.
        for family in [libc::AF_UNIX as u64, libc::AF_NETLINK as u64] {
            assert_eq!(
                run_filter(&filter, nr, ARCH, sock(family, libc::SOCK_DGRAM as u64)),
                ALLOW,
                "only AF_INET/AF_INET6 datagrams are denied, family={family} is not"
            );
        }
        // A different syscall whose first args happen to look like AF_INET +
        // SOCK_DGRAM must not be caught by the socket rule.
        assert_eq!(
            run_filter(
                &filter,
                libc::SYS_write as u32,
                ARCH,
                sock(libc::AF_INET as u64, libc::SOCK_DGRAM as u64)
            ),
            ALLOW,
            "the UDP rule must only apply to socket(2)"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn default_mode_seccomp_leaves_udp_alone() {
        // Not a nicety: denying SOCK_DGRAM outside proxy-forced would break
        // getaddrinfo(3) for every non-proxied tool in the sandbox.
        let filter = build_seccomp_filter(false);
        let nr = libc::SYS_socket as u32;
        for family in [libc::AF_INET as u64, libc::AF_INET6 as u64] {
            for ty in [libc::SOCK_DGRAM as u64, libc::SOCK_RAW as u64] {
                assert_eq!(
                    run_filter(&filter, nr, ARCH, sock(family, ty)),
                    ALLOW,
                    "default mode must not touch UDP/raw sockets (DNS depends on it)"
                );
            }
        }
        // The rule is genuinely absent, not merely inert.
        assert!(
            build_seccomp_filter(true).len() > filter.len(),
            "the proxy-forced filter must carry extra instructions"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn seccomp_blocklist_and_arch_guard_survive_the_udp_rule() {
        // Regression guard: the UDP block is appended after the blocklist and
        // must not shift any jump target in it.
        for proxy_forced in [false, true] {
            let filter = build_seccomp_filter(proxy_forced);
            assert_eq!(
                run_filter(&filter, libc::SYS_ptrace as u32, ARCH, [0; 6]),
                EPERM,
                "ptrace must stay blocked (proxy_forced={proxy_forced})"
            );
            assert_eq!(
                run_filter(&filter, libc::SYS_unshare as u32, ARCH, [0; 6]),
                EPERM,
                "unshare must stay blocked (proxy_forced={proxy_forced})"
            );
            assert_eq!(
                run_filter(&filter, libc::SYS_read as u32, ARCH, [0; 6]),
                ALLOW,
                "ordinary syscalls must stay allowed (proxy_forced={proxy_forced})"
            );
            // Wrong arch (32-bit compat entry) is refused before anything else.
            assert_eq!(
                run_filter(&filter, libc::SYS_read as u32, 0x4000_0003, [0; 6]),
                EPERM,
                "arch guard must reject the compat ABI (proxy_forced={proxy_forced})"
            );
        }
    }

    /// Filter-semantics test for the nested-namespace clone deny (#1191).
    #[cfg(target_os = "linux")]
    #[test]
    fn seccomp_denies_nested_namespace_clone() {
        let clone = libc::SYS_clone as u32;
        let flags = |f: i32| -> [u64; 6] { [f as u64, 0, 0, 0, 0, 0] };
        let enosys = 0x0005_0000 | libc::ENOSYS as u32;
        for proxy_forced in [false, true] {
            let filter = build_seccomp_filter(proxy_forced);
            for f in [
                libc::CLONE_NEWUSER,
                libc::CLONE_NEWNS,
                libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::SIGCHLD,
            ] {
                assert_eq!(run_filter(&filter, clone, ARCH, flags(f)), EPERM, "{f:#x}");
            }
            // fork-style and thread-style clones stay allowed.
            for f in [
                libc::SIGCHLD,
                libc::CLONE_VM
                    | libc::CLONE_FS
                    | libc::CLONE_FILES
                    | libc::CLONE_SIGHAND
                    | libc::CLONE_THREAD
                    | libc::CLONE_SYSVSEM
                    | libc::CLONE_SETTLS
                    | libc::CLONE_PARENT_SETTID
                    | libc::CLONE_CHILD_CLEARTID,
            ] {
                assert_eq!(run_filter(&filter, clone, ARCH, flags(f)), ALLOW, "{f:#x}");
            }
            // clone3 hides its flags behind a pointer: ENOSYS so libc falls back.
            assert_eq!(
                run_filter(&filter, libc::SYS_clone3 as u32, ARCH, [0; 6]),
                enosys
            );
            // The clone block must not swallow later rules.
            let tiocsti = u64::from(libc::TIOCSTI as u32);
            assert_eq!(
                run_filter(
                    &filter,
                    libc::SYS_ioctl as u32,
                    ARCH,
                    [0, tiocsti, 0, 0, 0, 0]
                ),
                EPERM
            );
        }
    }

    /// Filter-semantics test for the TIOCSTI/TIOCLINUX deny (GHSA-q3p2-6x2x-8w8w,
    /// CVE-2017-5226). This runs the built BPF program through the userspace
    /// `run_filter` interpreter, so it proves the *filter logic* returns EPERM —
    /// it is not a real `ioctl(2)` syscall under a kernel-installed filter. The
    /// live syscall test lives in `tests/integration_linux.rs`, which only runs
    /// on Linux CI.
    #[cfg(target_os = "linux")]
    #[test]
    fn seccomp_denies_terminal_injection_ioctls() {
        let ioctl = libc::SYS_ioctl as u32;
        // ioctl args are [fd, request, arg, …]; the request is arg1.
        let req = |fd: u64, request: u64| -> [u64; 6] { [fd, request, 0, 0, 0, 0] };
        // Narrow to u32 (what the filter compares) then widen — `libc::Ioctl`
        // is `c_ulong` on gnu, so a bare `as u64` would be a same-type cast.
        let tiocsti = u64::from(libc::TIOCSTI as u32);
        let tioclinux = u64::from(libc::TIOCLINUX as u32);

        // Applied in both modes — the escape does not depend on proxy-forced.
        for proxy_forced in [false, true] {
            let filter = build_seccomp_filter(proxy_forced);

            for request in [tiocsti, tioclinux] {
                // Denied on the inherited controlling terminal (fd 0) and on
                // any other fd — the rule matches arg1 (request), never arg0.
                for fd in [0u64, 3, 7] {
                    assert_eq!(
                        run_filter(&filter, ioctl, ARCH, req(fd, request)),
                        EPERM,
                        "ioctl request {request:#x} must be denied on fd {fd} \
                         (proxy_forced={proxy_forced})"
                    );
                }
                // The kernel truncates `cmd` to unsigned int; a high-word trick
                // must not produce a request the low-word compare fails to see.
                assert_eq!(
                    run_filter(&filter, ioctl, ARCH, req(0, request | 0x1_0000_0000)),
                    EPERM,
                    "high bits in the ioctl request must not bypass the deny \
                     (proxy_forced={proxy_forced})"
                );
            }

            // Benign terminal ioctls the sandbox needs must still be allowed:
            // window size and the raw-mode termios calls carry different
            // request numbers and must fall through to ALLOW.
            for request in [
                u64::from(libc::TIOCGWINSZ as u32),
                u64::from(libc::TCGETS as u32),
                u64::from(libc::TCSETS as u32),
            ] {
                assert_eq!(
                    run_filter(&filter, ioctl, ARCH, req(0, request)),
                    ALLOW,
                    "benign ioctl request {request:#x} must stay allowed \
                     (proxy_forced={proxy_forced})"
                );
            }

            // A non-ioctl syscall whose arg1 happens to equal TIOCSTI must not
            // be caught: the rule is gated on the ioctl syscall number.
            assert_eq!(
                run_filter(&filter, libc::SYS_write as u32, ARCH, req(0, tiocsti)),
                ALLOW,
                "the ioctl deny must only apply to ioctl(2) (proxy_forced={proxy_forced})"
            );

            // Mutation guard for the `LD NR_OFFSET` reload at the head of the
            // socket arm: a benign ioctl whose request (arg1) coincidentally
            // equals SYS_socket must still be allowed. fd (arg0) = 2 is the
            // worst case — without the reload the socket arm keeps arg1 in the
            // accumulator, matches SYS_socket, then reads arg0 as AF_INET (2)
            // and reaches the SOCK_STREAM check, mis-denying the ioctl. Only
            // meaningful under proxy-forced, where the socket arm exists.
            if proxy_forced {
                assert_eq!(
                    run_filter(
                        &filter,
                        ioctl,
                        ARCH,
                        req(2, u64::from(libc::SYS_socket as u32))
                    ),
                    ALLOW,
                    "a benign ioctl whose request number equals SYS_socket must \
                     not be mis-denied by the socket arm (NR reload missing)"
                );
            }
        }
        // Mutation guard: the TIOCSTI/TIOCLINUX asserts above run the actual BPF
        // program, so deleting the ioctl arm from `build_seccomp_filter` flips
        // those results to ALLOW and fails this test. There is no weaker
        // "instruction count" backstop — the semantics are the check.
    }

    #[test]
    fn extra_ports_added_to_net_rules() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let ports = vec![443, 8443];
        let mut config = test_config(&project, &home);
        config.extra_ports = &ports;
        let policy = generate_policy(&config);

        assert!(policy.net_rules.iter().any(|r| r.port == 443));
        assert!(policy.net_rules.iter().any(|r| r.port == 8443));
    }

    #[test]
    fn extra_ports_dropped_under_proxy_forced() {
        // #297: a Landlock port rule is a direct egress path to any remote host
        // on that port, outside the proxy's log and domain filtering. Under
        // proxy_forced the allowed set must be the proxy port alone. Same config
        // both ways, so only the gate can make this pass.
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let ports = vec![9999];
        let mut config = test_config(&project, &home);
        config.extra_ports = &ports;

        let default_mode = generate_policy(&config);
        assert!(
            default_mode.net_rules.iter().any(|r| r.port == 9999),
            "default mode must still honour --allow-port"
        );

        config.proxy_forced = true;
        config.proxy_port = Some(8080);
        let forced = generate_policy(&config);
        assert!(
            !forced.net_rules.iter().any(|r| r.port == 9999),
            "proxy_forced must not open an extra port at the kernel level"
        );
        assert_eq!(
            forced.net_rules.iter().map(|r| r.port).collect::<Vec<_>>(),
            vec![8080],
            "proxy_forced allows the proxy port and nothing else"
        );
    }

    #[test]
    fn localhost_ports_in_net_rules() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let ports = vec![3000, 5173];
        let mut config = test_config(&project, &home);
        config.localhost_ports = &ports;
        let policy = generate_policy(&config);

        assert!(policy.net_rules.iter().any(|r| r.port == 3000));
        assert!(policy.net_rules.iter().any(|r| r.port == 5173));
        assert!(policy.restrict_net_connect);
    }

    #[test]
    fn allow_localhost_any_disables_net_connect_restriction() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let mut config = test_config(&project, &home);
        config.allow_localhost_any = true;
        let policy = generate_policy(&config);

        // Net rules are still populated (used for display) but restriction is off
        assert!(!policy.restrict_net_connect);
    }

    #[test]
    fn default_config_restricts_net_connect() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let config = test_config(&project, &home);
        let policy = generate_policy(&config);

        assert!(policy.restrict_net_connect);
        assert!(policy.net_rules.iter().any(|r| r.port == 443));
        assert!(!policy.restrict_net_bind);
        assert!(policy.bind_rules.is_empty());
    }

    #[test]
    fn restrict_oauth_bind_gates_landlock_bind_rules() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let ports = [3000, policy::OAUTH_CALLBACK_PORT];

        let mut without_broker = test_config(&project, &home);
        without_broker.localhost_ports = &ports;
        let policy_without = generate_policy(&without_broker);
        assert!(!policy_without.restrict_net_bind);
        assert!(policy_without.bind_rules.is_empty());

        let mut with_broker = test_config(&project, &home);
        with_broker.localhost_ports = &ports;
        with_broker.allow_localhost_any = true;
        with_broker.restrict_oauth_bind = true;
        with_broker.oauth_port_claimed = true;
        let policy_with = generate_policy(&with_broker);
        assert!(policy_with.restrict_net_bind);
        assert!(policy_with.bind_rules.iter().any(|r| r.port == 0));
        assert!(policy_with.bind_rules.iter().any(|r| r.port == 3000));
        assert!(
            !policy_with
                .bind_rules
                .iter()
                .any(|r| r.port == policy::OAUTH_CALLBACK_PORT)
        );

        // Guard still waiting for another holder: no port-0 grant, or the
        // kernel could hand 62471 to an ephemeral bind.
        with_broker.oauth_port_claimed = false;
        let pending = generate_policy(&with_broker);
        assert!(pending.restrict_net_bind);
        assert_eq!(
            pending
                .bind_rules
                .iter()
                .map(|r| r.port)
                .collect::<Vec<_>>(),
            vec![3000]
        );
    }

    #[test]
    fn discovery_filtering_limits_home_tool_dirs() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let existing: Vec<policy::ResolvedToolDir> = policy::home_tool_dirs()
            .iter()
            .filter(|d| [".cargo/bin", ".cargo/registry", ".cargo/git", ".nvm"].contains(&d.path))
            .map(|d| d.resolve(&home, &[]))
            .collect();
        let mut config = test_config(&project, &home);
        config.existing_home_tool_dirs = Some(&existing);
        let policy = generate_policy(&config);

        // .cargo/bin and .nvm should be present
        assert!(
            policy
                .fs_rules
                .iter()
                .any(|r| r.path == home.join(".cargo/bin"))
        );
        assert!(policy.fs_rules.iter().any(|r| r.path == home.join(".nvm")));

        // .pyenv should NOT be present (not in discovery list)
        assert!(
            !policy
                .fs_rules
                .iter()
                .any(|r| r.path == home.join(".pyenv"))
        );
    }

    #[test]
    fn gpg_signing_adds_specific_files() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let mut config = test_config(&project, &home);
        config.allow_gpg_signing = true;
        let policy = generate_policy(&config);

        // Public key files should be read-only
        let pubring = home.join(".gnupg/pubring.kbx");
        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == pubring)
            .expect("pubring.kbx should be in rules");
        assert!(rule.access.read);
        assert!(!rule.access.write);

        // Agent socket should be read+write
        let socket = home.join(".gnupg/S.gpg-agent");
        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == socket)
            .expect("gpg-agent socket should be in rules");
        assert!(rule.access.read);
        assert!(rule.access.write);
    }

    /// #551: a GPG signing file that links out of `~/.gnupg`, onto the private
    /// keys, or into another credential dir is not granted. One that stays
    /// inside is, and so is every file of a `~/.gnupg` linked elsewhere whole.
    #[test]
    fn gpg_signing_files_linked_out_of_gnupg_are_refused() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let gnupg = home.join("dotfiles/gnupg");
        std::fs::create_dir_all(gnupg.join("private-keys-v1.d")).unwrap();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::write(home.join(".ssh/id_ed25519"), "key").unwrap();
        std::fs::write(home.join("elsewhere"), "x").unwrap();
        std::fs::write(gnupg.join("gpg.conf"), "").unwrap();
        std::fs::write(gnupg.join("private-keys-v1.d/k.key"), "").unwrap();
        symlink(&gnupg, home.join(".gnupg")).unwrap();
        symlink(home.join(".ssh/id_ed25519"), gnupg.join("pubring.kbx")).unwrap();
        symlink(home.join("elsewhere"), gnupg.join("pubring.gpg")).unwrap();
        symlink(
            gnupg.join("private-keys-v1.d/k.key"),
            gnupg.join("trustdb.gpg"),
        )
        .unwrap();
        // Inside ~/.gnupg, but a directory: the rule would grant all of it.
        symlink(".", gnupg.join("common.conf")).unwrap();

        let project = home.join("project");
        let mut config = test_config(&project, &home);
        config.allow_gpg_signing = true;
        let policy = generate_policy(&config);
        let granted = |f: &str| {
            let p = home.join(".gnupg").join(f);
            policy.fs_rules.iter().any(|r| r.path == p)
        };
        assert!(granted("gpg.conf"));
        for f in ["pubring.kbx", "pubring.gpg", "trustdb.gpg", "common.conf"] {
            assert!(
                !granted(f),
                "{f} links out of ~/.gnupg and must not be granted"
            );
        }
    }

    /// #551: an agent dir or AppDir linked into `~/.aws`, or onto a tree that
    /// holds a linked `~/.ssh`, is not granted, nor is a `write_files` entry
    /// linked into `~/.ssh`. Landlock would follow the link. An unlinked agent
    /// dir and one linked somewhere harmless still are.
    #[test]
    fn first_party_dirs_linked_into_credentials_are_refused() {
        crate::with_env_lock_no_xdg(|| {
            use std::os::unix::fs::symlink;
            let tmp = tempfile::tempdir().unwrap();
            let home = tmp.path().canonicalize().unwrap();
            for d in [
                ".aws",
                "dotfiles/ssh",
                "harmless",
                ".config/opencode",
                "npmdots",
            ] {
                std::fs::create_dir_all(home.join(d)).unwrap();
            }
            // `~/.codex -> ~/npmdots` holds the linked `~/.npmrc` (review item 4).
            std::fs::write(home.join("npmdots/npmrc"), "token").unwrap();
            symlink(home.join("npmdots/npmrc"), home.join(".npmrc")).unwrap();
            symlink(home.join("npmdots"), home.join(".codex")).unwrap();
            std::fs::write(home.join("dotfiles/ssh/id_ed25519"), "key").unwrap();
            symlink(home.join("dotfiles/ssh"), home.join(".ssh")).unwrap();
            symlink(home.join(".aws"), home.join(".claude")).unwrap();
            symlink(home.join("dotfiles"), home.join(".gemini")).unwrap();
            symlink(home.join("harmless"), home.join(".pi")).unwrap();
            symlink(
                home.join(".ssh/id_ed25519"),
                home.join(".config/opencode/auth.json"),
            )
            .unwrap();
            // The first AppDir path under $HOME, linked into ~/.aws.
            let app = policy::app_dirs()
                .iter()
                .flat_map(|d| d.all_paths(&home))
                .find(|p| p.starts_with(&home))
                .expect("an AppDir under $HOME");
            std::fs::create_dir_all(app.parent().unwrap()).unwrap();
            symlink(home.join(".aws"), &app).unwrap();

            let dir = |path: PathBuf, write_files: Vec<&'static str>| crate::agent::AgentDir {
                is_file: false,
                path,
                write: true,
                map_exec: false,
                process_exec: false,
                write_files,
                create_dirs: vec![],
                via: vec![],
            };
            let agent_dirs = [
                dir(home.join(".claude"), vec![]),
                dir(home.join(".gemini"), vec![]),
                dir(home.join(".pi"), vec![]),
                dir(home.join(".codex"), vec![]),
                dir(home.join(".config/opencode"), vec!["auth.json"]),
            ];
            let project = home.join("project");
            let mut config = test_config(&project, &home);
            config.agent_dirs = &agent_dirs;
            let policy = generate_policy(&config);
            let granted = |p: &Path| policy.fs_rules.iter().any(|r| r.path == p);

            assert!(!granted(&home.join(".claude")), "linked into ~/.aws");
            assert!(!granted(&home.join(".gemini")), "holds the linked ~/.ssh");
            assert!(!granted(&home.join(".codex")), "holds the linked ~/.npmrc");
            assert!(
                !granted(&app),
                "AppDir {} linked into ~/.aws",
                app.display()
            );
            assert!(
                !granted(&home.join(".config/opencode/auth.json")),
                "write_files entry linked onto the key"
            );
            assert!(granted(&home.join(".pi")), "a harmless link stays granted");
            assert!(
                granted(&home.join(".config/opencode")),
                "an unlinked dir stays"
            );
        });
    }

    /// #551 review: a `DENIED_HOME_SUBPATHS` file is exempt from its mask
    /// only where it resolves inside its own granted tool dir. Linked out of
    /// `~/.m2`, the `~/.m2` rule no longer reaches it, and the grant that does
    /// gets it masked.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_subpath_file_linked_out_of_its_tool_dir_is_masked() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        std::fs::create_dir_all(home.join(".m2")).unwrap();
        std::fs::create_dir_all(home.join("dotfiles/m2")).unwrap();
        std::fs::write(home.join("dotfiles/m2.xml"), "pw").unwrap();
        symlink(home.join("dotfiles/m2.xml"), home.join(".m2/settings.xml")).unwrap();
        let rule = |p: PathBuf| FsRule {
            nofollow: false,
            path: p,
            access: FsAccess {
                read: true,
                write: true,
                execute: false,
                ioctl: false,
                create_dirs: false,
            },
        };
        let rules = [rule(home.join(".m2")), rule(home.join("dotfiles"))];
        let links = credential_links(&home, &rules);
        assert!(
            links.iter().any(|l| l.rel == ".m2/settings.xml"),
            "{links:?}"
        );

        // `~/.m2` linked whole: the file resolves inside the tool dir's own
        // grant, the documented Landlock limit, and is left alone.
        std::fs::remove_dir_all(home.join(".m2")).unwrap();
        std::fs::write(home.join("dotfiles/m2/settings.xml"), "pw").unwrap();
        symlink(home.join("dotfiles/m2"), home.join(".m2")).unwrap();
        let links = credential_links(&home, &rules);
        assert!(
            !links.iter().any(|l| l.rel == ".m2/settings.xml"),
            "{links:?}"
        );
    }

    #[test]
    fn gpg_signing_off_excludes_gnupg() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let config = test_config(&project, &home);
        let policy = generate_policy(&config);

        let gnupg_rules: Vec<_> = policy
            .fs_rules
            .iter()
            .filter(|r| r.path.starts_with(home.join(".gnupg")))
            .collect();
        assert!(
            gnupg_rules.is_empty(),
            "gnupg paths should not be in rules when gpg signing is off"
        );
    }

    #[test]
    fn copilot_install_dir_gets_read_exec() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let install_dir = PathBuf::from("/fake/user/.cache/copilot/pkg");
        let mut config = test_config(&project, &home);
        config.copilot_install_dir = Some(&install_dir);
        let policy = generate_policy(&config);

        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == install_dir)
            .expect("copilot install dir should be in rules");
        assert!(rule.access.read);
        assert!(!rule.access.write);
        assert!(rule.access.execute);
    }

    /// #374: the SEA cache exec rule follows Copilot's own resolution, and
    /// keeps the default as well.
    #[test]
    fn copilot_sea_cache_exec_rule_follows_the_cache_variables() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let env = |k: &str| match k {
            "XDG_CACHE_HOME" => Some("/srv/xdg".into()),
            "COPILOT_CACHE_HOME" => Some("/opt/copilot-cache".into()),
            _ => None,
        };
        let mut config = test_config(&project, &home);
        config.copilot_cache_env = &env;
        let policy = generate_policy(&config);
        for path in [
            "/fake/user/.cache/copilot/pkg",
            "/srv/xdg/copilot/pkg",
            "/opt/copilot-cache/pkg",
        ] {
            let rule = policy
                .fs_rules
                .iter()
                .find(|r| r.path == Path::new(path))
                .unwrap_or_else(|| panic!("{path} should have an exec rule"));
            assert!(rule.access.read && rule.access.execute && !rule.access.write);
        }
    }

    /// The paths that get the Copilot SEA exec rule with `COPILOT_CACHE_HOME`
    /// set to `value`, in a real tree: `<tmp>/project`, `<tmp>/home`, and
    /// `allow.write = <tmp>/w`.
    fn copilot_exec_rules_with(tmp: &Path, value: &Path) -> Vec<PathBuf> {
        let (project, home, w) = (tmp.join("project"), tmp.join("home"), tmp.join("w"));
        for d in [&project, &home, &w] {
            std::fs::create_dir_all(d).unwrap();
        }
        let extra_write = [w];
        let value = value.as_os_str().to_owned();
        let env = move |k: &str| (k == "COPILOT_CACHE_HOME").then(|| value.clone());
        let mut config = test_config(&project, &home);
        config.extra_write = &extra_write;
        config.copilot_cache_env = &env;
        generate_policy(&config)
            .fs_rules
            .into_iter()
            .filter(|r| r.access.execute && r.path.ends_with("pkg"))
            .map(|r| r.path)
            .collect()
    }

    fn real_tempdir() -> (tempfile::TempDir, PathBuf) {
        // Not under the system temp dir, which is itself a writable tree.
        let tmp = tempfile::tempdir_in(concat!(env!("CARGO_MANIFEST_DIR"), "/target")).unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        (tmp, root)
    }

    /// #374: a cache variable that lands in a writable tree would union the
    /// exec rule with the write grant, so it is refused and only the default
    /// keeps its rule.
    #[test]
    fn copilot_sea_cache_in_a_writable_tree_gets_no_exec_rule() {
        let (_guard, tmp) = real_tempdir();
        for value in [
            tmp.join("project/.cache"),
            tmp.join("w/cache"),
            PathBuf::from("/tmp/cplt-copilot-cache"),
        ] {
            let rules = copilot_exec_rules_with(&tmp, &value);
            assert_eq!(
                rules,
                [tmp.join("home/.cache/copilot/pkg")],
                "{} must be refused",
                value.display()
            );
        }
    }

    /// #374: a symlinked value is granted where it resolves, since Landlock
    /// follows the link and the policy should name what it covers.
    #[test]
    fn copilot_sea_cache_behind_a_symlink_is_granted_at_its_target() {
        let (_guard, tmp) = real_tempdir();
        std::fs::create_dir_all(tmp.join("real")).unwrap();
        std::os::unix::fs::symlink(tmp.join("real"), tmp.join("link")).unwrap();
        let rules = copilot_exec_rules_with(&tmp, &tmp.join("link"));
        assert_eq!(
            rules,
            [tmp.join("home/.cache/copilot/pkg"), tmp.join("real/pkg")]
        );
    }

    #[test]
    fn tmp_no_exec_by_default() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let config = test_config(&project, &home);
        let policy = generate_policy(&config);

        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == Path::new("/tmp"))
            .expect("/tmp should be in rules");
        assert!(rule.access.read);
        assert!(rule.access.write);
        assert!(
            !rule.access.execute,
            "/tmp should not have execute by default"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_var_folders_is_writable_in_fs_rules() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let mut config = test_config(&project, &home);
        let policy = generate_policy(&config);

        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == Path::new("/private/var/folders"))
            .expect("/private/var/folders should be in macOS fs_rules");
        assert!(rule.access.read);
        assert!(rule.access.write);
        assert!(
            !rule.access.execute,
            "/private/var/folders should not have execute by default"
        );

        config.allow_tmp_exec = true;
        let exec_policy = generate_policy(&config);
        let exec_rule = exec_policy
            .fs_rules
            .iter()
            .find(|r| r.path == Path::new("/private/var/folders"))
            .expect("/private/var/folders should be in macOS fs_rules");
        assert!(exec_rule.access.execute);
    }

    #[test]
    fn jvm_attach_grants_tmp_exec_and_proc_read() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let mut config = test_config(&project, &home);
        config.allow_jvm_attach = true;
        let policy = generate_policy(&config);

        let tmp_rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == Path::new("/tmp"))
            .expect("/tmp should be in rules");
        assert!(
            tmp_rule.access.execute,
            "/tmp should have execute when allow_jvm_attach is true"
        );

        let proc_rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == Path::new("/proc"))
            .expect("/proc should be in rules when allow_jvm_attach is true");
        assert!(proc_rule.access.read, "/proc should have read");
        assert!(!proc_rule.access.write, "/proc should not have write");
        assert!(!proc_rule.access.execute, "/proc should not have execute");
    }

    #[test]
    fn device_files_have_read_write() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let config = test_config(&project, &home);
        let policy = generate_policy(&config);

        for &dev in DEVICE_FILES {
            let rule = policy
                .fs_rules
                .iter()
                .find(|r| r.path == Path::new(dev))
                .unwrap_or_else(|| panic!("device {dev} should be in rules"));
            assert!(rule.access.read, "{dev} should have read");
            assert!(rule.access.write, "{dev} should have write");
            assert!(!rule.access.execute, "{dev} should NOT have execute");
        }
    }

    #[test]
    fn proc_self_is_readonly() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let config = test_config(&project, &home);
        let policy = generate_policy(&config);

        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == Path::new("/proc/self"))
            .expect("/proc/self should be in rules");
        assert!(rule.access.read);
        assert!(!rule.access.write);
        assert!(!rule.access.execute);
    }

    #[test]
    fn describe_policy_includes_all_sections() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let mut config = test_config(&project, &home);
        config.proxy_port = Some(8080);
        let policy = generate_policy(&config);
        let desc = describe_policy(&policy);

        assert!(desc.contains("deny-by-default"));
        assert!(desc.contains("Full access"));
        assert!(desc.contains("/fake/user/project"));
        assert!(desc.contains("Read + execute"));
        assert!(desc.contains("Read only"));
        assert!(desc.contains("Network"));
        assert!(desc.contains("port 8080"));
        assert!(desc.contains("allowlist-only"));
    }

    #[test]
    fn describe_policy_shows_unrestricted_when_localhost_any() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let mut config = test_config(&project, &home);
        config.allow_localhost_any = true;
        let policy = generate_policy(&config);
        let desc = describe_policy(&policy);

        assert!(desc.contains("UNRESTRICTED"));
        assert!(desc.contains("--allow-localhost-any"));
    }

    #[test]
    fn blocked_syscall_names_not_empty() {
        let names = blocked_syscall_names();
        assert!(
            names.len() >= 26,
            "should block at least 26 dangerous syscalls, got {}",
            names.len()
        );
    }

    #[test]
    fn yarn_config_dir_is_read_only_and_never_a_credential_link() {
        crate::with_env_lock_no_xdg(|| {
            let project = PathBuf::from("/fake/user/project");
            let home = tempfile::tempdir().unwrap();
            let home = home.path();
            let yarn = home.join(policy::YARN_CONFIG_DIR);
            let rule_for = |home: &Path| {
                generate_policy(&test_config(&project, home))
                    .fs_rules
                    .into_iter()
                    .find(|r| r.path == yarn)
            };
            assert!(rule_for(home).is_none(), "absent dir: no rule");

            std::fs::create_dir_all(home.join(".ssh")).unwrap();
            std::fs::create_dir_all(home.join(".config")).unwrap();
            std::os::unix::fs::symlink(home.join(".ssh"), &yarn).unwrap();
            assert!(rule_for(home).is_none(), "a link onto ~/.ssh is refused");

            std::fs::remove_file(&yarn).unwrap();
            std::fs::create_dir(&yarn).unwrap();
            let rule = rule_for(home).expect("real dir is granted");
            assert!(rule.access.read);
            assert!(!rule.access.write && !rule.access.execute);

            let key = home.join(".ssh/id_ed25519");
            std::fs::write(&key, "key").unwrap();
            std::fs::hard_link(&key, yarn.join("config")).unwrap();
            assert!(rule_for(home).is_none(), "a hardlinked key as `config`");
        });
    }

    #[test]
    fn home_config_files_are_readable() {
        crate::with_env_lock_no_xdg(|| {
            let project = PathBuf::from("/fake/user/project");
            let home = PathBuf::from("/fake/user");
            let config = test_config(&project, &home);
            let policy = generate_policy(&config);

            for &file in policy::HOME_CONFIG_FILES {
                let path = home.join(file);
                let rule = policy
                    .fs_rules
                    .iter()
                    .find(|r| r.path == path)
                    .unwrap_or_else(|| panic!("home config file {file} should be in rules"));
                assert!(rule.access.read, "{file} should have read");
                assert!(!rule.access.write, "{file} should NOT have write");
                assert!(!rule.access.execute, "{file} should NOT have execute");
            }

            // #522: the shared list is the whole grant. Every read-only home rule
            // that no AppDir or tool dir accounts for must be a list entry, and
            // every entry must be emitted, so an entry chained onto this backend
            // alone fails here.
            let app_paths: Vec<PathBuf> = policy::app_dirs()
                .iter()
                .flat_map(|d| d.all_paths(&home))
                .chain(policy::HOME_TOOL_DIRS.iter().map(|d| home.join(d.path)))
                .collect();
            let emitted: std::collections::BTreeSet<&Path> = policy
                .fs_rules
                .iter()
                .filter(|r| r.access.read && !r.access.write && !r.access.execute)
                .filter(|r| !app_paths.contains(&r.path))
                .filter_map(|r| r.path.strip_prefix(&home).ok())
                .collect();
            let expected: std::collections::BTreeSet<&Path> =
                policy::HOME_CONFIG_FILES.iter().map(Path::new).collect();
            assert_eq!(
                emitted, expected,
                "Landlock home config grants drifted from the shared list"
            );
            // git's XDG ignore/attributes defaults: unreadable, git drops the
            // global ignore rules with only a warning.
            assert!(emitted.contains(Path::new(".config/git/ignore")));
            assert!(emitted.contains(Path::new(".config/git/attributes")));

            // Nothing Linux used to grant on its own may come back, directly or
            // through an ancestor (`~/.config/git` covered git's XDG `credentials`
            // store).
            for rel in [
                ".zshrc",
                ".bashrc",
                ".profile",
                ".bash_profile",
                ".zprofile",
                ".node_repl_history",
                ".config/git/credentials",
            ] {
                let path = home.join(rel);
                assert!(
                    !policy.fs_rules.iter().any(|r| path.starts_with(&r.path)),
                    "{rel} is not in the shared list and must not be granted"
                );
            }

            // $HOME itself must NOT be in the ruleset (would grant recursive read)
            assert!(
                !policy.fs_rules.iter().any(|r| r.path == home),
                "$HOME must not have a blanket rule (Landlock is recursive)"
            );
        });
    }

    #[test]
    fn copilot_config_dir_is_writable_and_executable() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let agent_dirs = crate::agent::Agent::Copilot.config_dirs(&home);
        let mut config = test_config(&project, &home);
        config.agent_dirs = &agent_dirs;
        let policy = generate_policy(&config);

        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == home.join(".copilot"))
            .expect(".copilot dir should be in rules");
        assert!(rule.access.read);
        assert!(rule.access.write);
        assert!(
            rule.access.execute,
            ".copilot keeps the execve grant the hand-written rule carried. NOT \
             for the .node addons — Landlock EXECUTE is execve-only and dlopen \
             needs READ_FILE (#243). `sandbox.deny_copilot_dir_exec` drops it (#324)"
        );
    }

    /// `sandbox.deny_copilot_dir_exec` (#324): with the key the `.copilot` rule
    /// loses execute and keeps read and write; every other rule is unchanged.
    #[test]
    fn deny_copilot_dir_exec_drops_only_execute_on_dot_copilot() {
        // Policy generation reads HOME/XDG/PATH: hold the env lock (#832).
        crate::with_env_lock_no_xdg(|| {
            let project = PathBuf::from("/fake/user/project");
            let home = PathBuf::from("/fake/user");
            // No `~/.copilot` entry: reported, so a relocated dir is not silent.
            let mut claude_dirs = crate::agent::Agent::Claude.config_dirs(&home);
            assert!(!crate::agent::deny_copilot_dir_exec(
                &mut claude_dirs,
                &home
            ));
            let rules = |deny: bool| {
                let mut agent_dirs = crate::agent::Agent::Copilot.config_dirs(&home);
                if deny {
                    assert!(crate::agent::deny_copilot_dir_exec(&mut agent_dirs, &home));
                }
                let mut config = test_config(&project, &home);
                config.agent_dirs = &agent_dirs;
                generate_policy(&config).fs_rules
            };
            let (off, on) = (rules(false), rules(true));
            assert_eq!(off.len(), on.len());
            let dot_copilot = home.join(".copilot");
            for (a, b) in off.iter().zip(&on) {
                assert_eq!(a.path, b.path);
                if a.path == dot_copilot {
                    assert!(a.access.execute, "key off keeps execute");
                    assert!(!b.access.execute, "key on drops execute");
                    assert!(b.access.read && b.access.write, "read and write stay");
                    let restored = FsAccess {
                        execute: true,
                        ..b.access
                    };
                    assert_eq!(a.access, restored, "only execute differs");
                } else {
                    assert_eq!(a.access, b.access, "{} must not change", a.path.display());
                }
            }
            assert!(on.iter().any(|r| r.path == dot_copilot));
        });
    }

    /// Rules for Copilot with the key on and `~/.copilot` resolved to `copilot`,
    /// as `canonicalize_agent_dirs` would leave it.
    #[cfg(target_os = "linux")]
    fn copilot_rules_with_key(
        project: &Path,
        home: &Path,
        copilot: &Path,
        install_dir: Option<&Path>,
    ) -> Vec<FsRule> {
        let mut dirs = crate::agent::Agent::Copilot.config_dirs(home);
        assert!(crate::agent::deny_copilot_dir_exec(&mut dirs, home));
        dirs[0].path = copilot.to_path_buf();
        let mut config = test_config(project, home);
        config.agent_dirs = &dirs;
        config.copilot_install_dir = install_dir;
        generate_policy(&config).fs_rules
    }

    /// #324 review: a `~/.copilot` that resolves into a tree granted execute
    /// (here the project) gets execute back through Landlock's union, so the
    /// key cannot take effect. That is warned, naming the rule; the ordinary
    /// layout warns nothing.
    #[cfg(target_os = "linux")]
    #[test]
    fn copilot_dir_exec_residual_when_dot_copilot_links_into_an_exec_tree() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");

        let plain = home.join(".copilot");
        let rules = copilot_rules_with_key(&project, &home, &plain, None);
        assert!(copilot_dir_exec_residuals(&rules, &plain, None).is_empty());

        let linked = project.join("dotfiles/copilot");
        let rules = copilot_rules_with_key(&project, &home, &linked, None);
        let w = copilot_dir_exec_residuals(&rules, &linked, None);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("cannot take effect"), "{w:?}");
        assert!(w[0].contains("inside /fake/user/project,"), "{w:?}");
    }

    /// #324 review: Copilot installed under `~/.copilot` keeps its install
    /// dir's execute grant, which it cannot start without. Warned, naming
    /// exactly that dir; the rest of `~/.copilot` is not executable.
    #[cfg(target_os = "linux")]
    #[test]
    fn copilot_dir_exec_residual_when_copilot_is_installed_inside_it() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let copilot = home.join(".copilot");
        let install = copilot.join("install/bin");

        let rules = copilot_rules_with_key(&project, &home, &copilot, Some(&install));
        let w = copilot_dir_exec_residuals(&rules, &copilot, Some(&install));
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains("/fake/user/.copilot/install/bin stays executable"),
            "{w:?}"
        );
        assert!(w[0].contains("Copilot is installed there"), "{w:?}");
        assert!(!w[0].contains("cannot take effect"), "{w:?}");
    }

    #[test]
    fn copilot_dir_absent_for_non_copilot_agent() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let mut config = test_config(&project, &home);
        config.agent = crate::agent::Agent::OpenCode;
        let policy = generate_policy(&config);

        assert!(
            !policy
                .fs_rules
                .iter()
                .any(|r| r.path == home.join(".copilot")),
            ".copilot should NOT be in rules for non-Copilot agent"
        );
    }

    #[test]
    fn agent_dirs_added_to_policy() {
        let project = PathBuf::from("/fake/user/project");
        let home = PathBuf::from("/fake/user");
        let agent_dirs = vec![
            crate::agent::AgentDir {
                is_file: false,
                path: home.join(".config/opencode"),
                write: false,
                map_exec: false,
                process_exec: false,
                write_files: vec!["auth.json"],
                create_dirs: vec![],
                via: vec![],
            },
            crate::agent::AgentDir {
                is_file: false,
                path: home.join(".local/share/opencode"),
                write: true,
                map_exec: false,
                process_exec: false,
                write_files: vec![],
                create_dirs: vec![],
                via: vec![],
            },
            crate::agent::AgentDir {
                is_file: false,
                path: home.join(".local/state/opencode"),
                write: true,
                map_exec: false,
                process_exec: false,
                write_files: vec![],
                create_dirs: vec![],
                via: vec![],
            },
            crate::agent::AgentDir {
                is_file: false,
                path: home.join(".cache/opencode"),
                write: true,
                map_exec: false,
                process_exec: false,
                write_files: vec![],
                create_dirs: vec![],
                via: vec![],
            },
            crate::agent::AgentDir {
                is_file: false,
                path: home.join(".cache/opencode/bin"),
                write: false,
                map_exec: false,
                process_exec: true,
                write_files: vec![],
                create_dirs: vec![],
                via: vec![],
            },
        ];
        let mut config = test_config(&project, &home);
        config.agent = crate::agent::Agent::OpenCode;
        config.agent_dirs = &agent_dirs;
        let policy = generate_policy(&config);

        let config_rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == home.join(".config/opencode"))
            .expect("OpenCode config dir should be in rules");
        assert!(config_rule.access.read);
        assert!(!config_rule.access.write, "config dir should be read-only");

        // write_files should generate a separate rule for auth.json
        let auth_rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == home.join(".config/opencode/auth.json"))
            .expect("auth.json should have its own rule");
        assert!(auth_rule.access.read);
        assert!(auth_rule.access.write, "auth.json should be writable");
        assert!(
            !auth_rule.access.execute,
            "auth.json should NOT be executable"
        );

        let data_rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == home.join(".local/share/opencode"))
            .expect("OpenCode data dir should be in rules");
        assert!(data_rule.access.read);
        assert!(data_rule.access.write, "data dir should be writable");
        assert!(
            !data_rule.access.execute,
            "data dir should NOT be executable"
        );

        let state_rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == home.join(".local/state/opencode"))
            .expect("OpenCode state data dir should be in rules");
        assert!(state_rule.access.read);
        assert!(state_rule.access.write, "state data dir should be writable");
        assert!(
            !state_rule.access.execute,
            "state data dir should NOT be executable"
        );

        let cache_rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == home.join(".cache/opencode"))
            .expect("OpenCode cache dir should be in rules");
        assert!(cache_rule.access.read);
        assert!(cache_rule.access.write, "cache dir should be writable");

        let bin_rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == home.join(".cache/opencode/bin"))
            .expect("OpenCode cache/bin should be in rules");
        assert!(bin_rule.access.read);
        assert!(!bin_rule.access.write, "cache/bin should NOT be writable");
        assert!(
            bin_rule.access.execute,
            "cache/bin should be executable (managed tools)"
        );
    }

    #[test]
    fn app_dirs_included_when_existing_is_none() {
        crate::with_env_lock_no_xdg(|| {
            let project = PathBuf::from("/fake/user/project");
            let home = PathBuf::from("/fake/user");
            let config = test_config(&project, &home);
            let policy = generate_policy(&config);

            // Resolve at least one mise app dir path; skip if no home dir
            let mise_paths: Vec<PathBuf> = policy::app_dirs()[0].all_paths(&home);
            if mise_paths.is_empty() {
                return;
            }

            let found = mise_paths
                .iter()
                .any(|p| policy.fs_rules.iter().any(|r| &r.path == p));
            assert!(
                found,
                "With existing_app_dirs=None, at least one mise app dir path should appear in policy"
            );
        });
    }

    #[test]
    fn uv_data_rule_is_read_exec_and_cache_rule_writable_nofollow() {
        crate::with_env_lock_no_xdg(|| {
            let home = PathBuf::from("/fake/user");
            let project = home.join("project");
            let config = test_config(&project, &home);
            let policy = generate_policy(&config);
            let rule = |p: &str| {
                policy
                    .fs_rules
                    .iter()
                    .find(|r| r.path == home.join(p))
                    .unwrap_or_else(|| panic!("no rule for {p}"))
            };
            let data = rule(".local/share/uv");
            assert!(data.access.read && data.access.execute && !data.access.write);
            let cache = rule(".cache/uv");
            assert!(cache.access.write);
            // A swapped-in link after the check must fail the open, not move the grant.
            assert!(cache.nofollow);
        });
    }

    #[test]
    fn symlinked_writable_app_dir_roots_get_no_rule() {
        crate::with_env_lock_no_xdg(|| {
            let home = std::fs::canonicalize(tempfile::tempdir().unwrap().keep()).unwrap();
            let elsewhere = home.join(".config/othertool");
            std::fs::create_dir_all(&elsewhere).unwrap();
            let roots: Vec<PathBuf> = policy::app_dirs()
                .iter()
                .flat_map(|d| d.write_paths(&home))
                .filter(|p| p.starts_with(&home))
                .collect();
            assert!(!roots.is_empty());
            for root in &roots {
                std::fs::create_dir_all(root.parent().unwrap()).unwrap();
                std::os::unix::fs::symlink(&elsewhere, root).unwrap();
            }
            let project = home.join("project");
            let config = test_config(&project, &home);
            let policy = generate_policy(&config);
            for root in &roots {
                assert!(
                    !policy.fs_rules.iter().any(|r| &r.path == root),
                    "symlinked writable app dir {} still granted",
                    root.display()
                );
            }
            assert!(
                !policy
                    .fs_rules
                    .iter()
                    .any(|r| r.path == elsewhere && r.access.write)
            );
        });
    }

    #[test]
    fn app_dirs_excluded_when_no_match() {
        crate::with_env_lock_no_xdg(|| {
            let project = PathBuf::from("/fake/user/project");
            let home = PathBuf::from("/fake/user");
            let mut config = test_config(&project, &home);
            let nonexistent = vec!["/nonexistent".to_string()];
            config.existing_app_dirs = Some(&nonexistent);
            let policy = generate_policy(&config);

            // Some mise paths may appear read-only (the Config kind is read-only).
            // The important property is that writable app-dir paths are excluded.
            let write_paths = policy::app_dirs()[0].write_paths(&home);
            for p in &write_paths {
                assert!(
                    !policy
                        .fs_rules
                        .iter()
                        .any(|r| &r.path == p && r.access.write),
                    "With non-matching existing_app_dirs, mise write path {} should NOT appear in policy with write access",
                    p.display()
                );
            }
            // Also verify process_exec paths are not granted execute
            let exec_paths = policy::app_dirs()[0].process_exec_paths(&home);
            for p in &exec_paths {
                assert!(
                    !policy
                        .fs_rules
                        .iter()
                        .any(|r| &r.path == p && r.access.execute),
                    "With non-matching existing_app_dirs, mise exec path {} should NOT appear in policy with execute",
                    p.display()
                );
            }
        });
    }

    #[test]
    fn app_dir_fsaccess_flags_match_permissions() {
        crate::with_env_lock_no_xdg(|| {
            let project = PathBuf::from("/fake/user/project");
            let home = PathBuf::from("/fake/user");
            let config = test_config(&project, &home);
            let policy = generate_policy(&config);

            let mise = &policy::app_dirs()[0];
            let all_paths = mise.all_paths(&home);
            if all_paths.is_empty() {
                return;
            }

            let write_paths = mise.write_paths(&home);
            let process_exec_paths = mise.process_exec_paths(&home);
            let map_exec_paths = mise.map_exec_paths(&home);
            let read_paths = mise.read_paths(&home);

            for path in &all_paths {
                let rule = policy.fs_rules.iter().find(|r| &r.path == path);
                let Some(rule) = rule else {
                    panic!(
                        "missing FsRule for expected app-dir path {}",
                        path.display()
                    );
                };

                if write_paths.contains(path) {
                    assert!(
                        rule.access.write,
                        "path {} is in write_paths but FsRule.write is false",
                        path.display()
                    );
                }

                if process_exec_paths.contains(path) || map_exec_paths.contains(path) {
                    assert!(
                        rule.access.execute,
                        "path {} is in exec paths but FsRule.execute is false",
                        path.display()
                    );
                }

                if read_paths.contains(path) {
                    assert!(
                        rule.access.read,
                        "path {} is in read_paths but FsRule.read is false",
                        path.display()
                    );
                } else {
                    assert!(
                        !rule.access.read,
                        "path {} is NOT in read_paths but FsRule.read is true",
                        path.display()
                    );
                }

                if read_paths.contains(path)
                    && !write_paths.contains(path)
                    && !process_exec_paths.contains(path)
                    && !map_exec_paths.contains(path)
                {
                    assert!(
                        !rule.access.write,
                        "path {} is read-only but FsRule.write is true",
                        path.display()
                    );
                    assert!(
                        !rule.access.execute,
                        "path {} is read-only but FsRule.execute is true",
                        path.display()
                    );
                }
            }
        });
    }

    /// `sandbox.protect_pnpm_config`: Landlock cannot take files out of a
    /// granted dir, so with the key on pnpm's config dir gets no rule and its
    /// `config.yaml` a read-only file rule; with it off the dir rule is the
    /// read+write one it always was. A `config.yaml` linked onto `auth.ini`
    /// gets no rule.
    #[test]
    fn protect_pnpm_config_replaces_the_dir_grant_with_config_yaml() {
        let covering = |policy: &LandlockPolicy, p: &Path| -> (bool, bool) {
            policy
                .fs_rules
                .iter()
                .filter(|r| p.starts_with(&r.path))
                .fold((false, false), |(r, w), rule| {
                    (r || rule.access.read, w || rule.access.write)
                })
        };
        // A real, empty home: a fake /fake/user is an automount on macOS, and
        // lookups there can fail in ways a missing file does not. Not under
        // /tmp: the policy grants /tmp read+write, which covers the dir.
        let tmp = tempfile::tempdir_in(concat!(env!("CARGO_MANIFEST_DIR"), "/target")).unwrap();
        let home = std::fs::canonicalize(tmp.path()).expect("canonical");
        let cfg = home.join(".config/pnpm");
        crate::with_env_lock_no_xdg(|| {
            let project = home.join("project");
            let mut config = test_config(&project, &home);
            let off = generate_policy(&config);
            let dir_rules: Vec<&FsRule> = off.fs_rules.iter().filter(|r| r.path == cfg).collect();
            assert_eq!(dir_rules.len(), 1, "key off: one rule for the dir");
            assert!(dir_rules[0].access.read && dir_rules[0].access.write);
            assert!(
                !off.fs_rules
                    .iter()
                    .any(|r| r.path.starts_with(&cfg) && r.path != cfg)
            );

            config.protect_pnpm_config = true;
            let on = generate_policy(&config);
            let y = cfg.join("config.yaml");
            assert_eq!(
                covering(&on, &y),
                (true, false),
                "config.yaml read-only; dirs={:?} target={:?} state={:?}",
                policy::pnpm_config_dirs(&home),
                policy::first_party_read_target(&home, &y),
                policy::cplt_state_dir_grant(&home, &y)
            );
            for f in ["auth.ini", "rc", "other"] {
                assert_eq!(covering(&on, &cfg.join(f)), (false, false), "{f}");
            }
            assert_eq!(covering(&on, &cfg), (false, false), "no dir rule");
            let rest = |p: &LandlockPolicy| {
                p.fs_rules
                    .iter()
                    .filter(|r| !r.path.starts_with(&cfg))
                    .map(|r| format!("{r:?}"))
                    .collect::<Vec<_>>()
            };
            assert_eq!(rest(&off), rest(&on), "nothing outside the dir changes");
        });

        std::fs::create_dir_all(&cfg).expect("mkdir");
        std::fs::write(cfg.join("auth.ini"), "//r/:_authToken=x\n").expect("write");
        std::os::unix::fs::symlink(cfg.join("auth.ini"), cfg.join("config.yaml")).expect("symlink");
        crate::with_env_lock_no_xdg(|| {
            let project = home.join("project");
            let mut config = test_config(&project, &home);
            config.protect_pnpm_config = true;
            let policy = generate_policy(&config);
            assert!(
                !policy.fs_rules.iter().any(|r| r.path.starts_with(&cfg)),
                "a config.yaml linked onto auth.ini gets no rule"
            );
        });
    }

    /// A grant covering pnpm's config dir is warned about with the key on;
    /// the default policy has none.
    #[test]
    fn pnpm_config_residuals_name_a_covering_grant() {
        // Not under /tmp, whose read+write grant would cover the dir.
        let tmp = tempfile::tempdir_in(concat!(env!("CARGO_MANIFEST_DIR"), "/target")).unwrap();
        let home = std::fs::canonicalize(tmp.path()).expect("canonical");
        crate::with_env_lock_no_xdg(|| {
            let project = home.join("project");
            let mut config = test_config(&project, &home);
            config.protect_pnpm_config = true;
            let mut policy = generate_policy(&config);
            assert!(pnpm_config_residuals(&policy.fs_rules, &home).is_empty());
            policy.fs_rules.push(FsRule {
                nofollow: false,
                path: home.join(".config"),
                access: FsAccess {
                    read: true,
                    write: false,
                    execute: false,
                    ioctl: false,
                    create_dirs: false,
                },
            });
            let w = pnpm_config_residuals(&policy.fs_rules, &home);
            assert_eq!(w.len(), 1, "{w:?}");
            assert!(w[0].contains("granted read."), "{}", w[0]);
        });
    }

    #[test]
    fn app_dir_effective_permissions_include_parent_rules() {
        crate::with_env_lock_no_xdg(|| {
            let project = PathBuf::from("/fake/user/project");
            let home = PathBuf::from("/fake/user");
            let config = test_config(&project, &home);
            let policy = generate_policy(&config);

            for app_dir in policy::app_dirs() {
                let all_paths = app_dir.all_paths(&home);
                if all_paths.is_empty() {
                    continue;
                }

                let write_paths = app_dir.write_paths(&home);
                let process_exec_paths = app_dir.process_exec_paths(&home);
                let map_exec_paths = app_dir.map_exec_paths(&home);

                for path in &all_paths {
                    // Compute effective access by OR-ing all rules whose path is an ancestor of
                    // or equal to the target path (Landlock rules apply to path and its subtree).
                    let mut effective_read = false;
                    let mut effective_write = false;
                    let mut effective_execute = false;
                    for rule in &policy.fs_rules {
                        if path.starts_with(&rule.path) {
                            effective_read |= rule.access.read;
                            effective_write |= rule.access.write;
                            effective_execute |= rule.access.execute;
                        }
                    }

                    assert!(
                        effective_read,
                        "app-dir path {} should have effective read access",
                        path.display()
                    );

                    if write_paths.contains(path) {
                        assert!(
                            effective_write,
                            "app-dir path {} declares write but effective write is false",
                            path.display()
                        );
                    }

                    if process_exec_paths.contains(path) || map_exec_paths.contains(path) {
                        assert!(
                            effective_execute,
                            "app-dir path {} declares exec but effective execute is false",
                            path.display()
                        );
                    }
                }
            }
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_self_is_deferred_not_pre_opened() {
        let policy = LandlockPolicy {
            fs_rules: vec![
                FsRule {
                    nofollow: false,
                    path: PathBuf::from("/proc/self"),
                    access: FsAccess {
                        read: true,
                        write: false,
                        execute: false,
                        ioctl: false,
                        create_dirs: false,
                    },
                },
                FsRule {
                    nofollow: false,
                    path: PathBuf::from("/tmp"),
                    access: FsAccess {
                        read: true,
                        write: false,
                        execute: false,
                        ioctl: false,
                        create_dirs: false,
                    },
                },
            ],
            net_rules: vec![],
            bind_rules: vec![],
            restrict_net_connect: false,
            restrict_net_bind: false,
            proxy_forced: false,
            home_dir: PathBuf::from("/tmp/test-home"),
            precreate_dirs: vec![],
            plain_file: None,
        };

        let precomputed = precompute(policy).expect("precompute should succeed");

        assert_eq!(
            precomputed.deferred_paths.len(),
            1,
            "exactly one path should be deferred"
        );
        let (c_path, _) = &precomputed.deferred_paths[0];
        assert_eq!(
            c_path.to_str().unwrap(),
            "/proc/self",
            "/proc/self should be in deferred_paths"
        );

        assert_eq!(
            precomputed.pre_opened_fds.len(),
            1,
            "/tmp should be pre-opened; /proc/self must not be"
        );
    }

    /// `fstat` of an fd, for checking which inode a rule would bind to.
    #[cfg(target_os = "linux")]
    fn fd_ino(fd: RawFd) -> u64 {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(fd, &raw mut st) }, 0);
        st.st_ino
    }

    #[cfg(target_os = "linux")]
    fn read_only() -> FsAccess {
        FsAccess {
            read: true,
            write: false,
            execute: false,
            ioctl: false,
            create_dirs: false,
        }
    }

    #[cfg(target_os = "linux")]
    fn nofollow_policy(dir: &Path, path: PathBuf, nofollow: bool) -> LandlockPolicy {
        LandlockPolicy {
            fs_rules: vec![FsRule {
                nofollow,
                path,
                access: read_only(),
            }],
            net_rules: vec![],
            bind_rules: vec![],
            restrict_net_connect: false,
            restrict_net_bind: false,
            proxy_forced: false,
            home_dir: dir.to_path_buf(),
            precreate_dirs: vec![],
            plain_file: None,
        }
    }

    /// A cache-exec or Cypress state path that became a symlink after
    /// `prepare()` checked it must stop the launch, not bind the grant to the
    /// link's target. That holds for a link at the entry itself and for one at
    /// an intermediate component (`~/.cache/pnpm` for `pnpm/dlx`), which
    /// `O_NOFOLLOW` alone would have followed. The same links on an ordinary
    /// rule are still followed.
    #[cfg(target_os = "linux")]
    #[test]
    fn precompute_refuses_a_symlink_in_any_component_of_a_nofollow_rule() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir_all(elsewhere.join("dlx")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.path().join("pnpm")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.path().join("ms-playwright")).unwrap();
        std::fs::create_dir(dir.path().join("real")).unwrap();

        for linked in ["pnpm/dlx", "ms-playwright"] {
            let path = dir.path().join(linked);
            let Err(error) = precompute(nofollow_policy(dir.path(), path.clone(), true)) else {
                panic!("{linked}: a symlinked nofollow rule must be refused");
            };
            assert!(error.contains("a symlink appeared"), "{linked}: {error}");
            let pre = precompute(nofollow_policy(dir.path(), path, false))
                .expect("an ordinary rule follows the link");
            assert_eq!(pre.pre_opened_fds.len(), 1, "{linked}");
        }

        let real = precompute(nofollow_policy(dir.path(), dir.path().join("real"), true))
            .expect("a real directory is granted");
        assert_eq!(real.pre_opened_fds.len(), 1);
        let missing = precompute(nofollow_policy(dir.path(), dir.path().join("nope"), true))
            .expect("a missing path is skipped like any other rule");
        assert!(missing.pre_opened_fds.is_empty());
    }

    /// Under bubblewrap the helper must refuse a directory that is not the
    /// inode the parent checked on the host, even when the path to it has no
    /// symlink: a bind mount raced onto the path looks exactly like that.
    #[cfg(target_os = "linux")]
    #[test]
    fn nofollow_in_namespace_accepts_only_the_host_inode() {
        let dir = tempfile::tempdir().unwrap();
        let (granted, other) = (dir.path().join("granted"), dir.path().join("other"));
        std::fs::create_dir(&granted).unwrap();
        std::fs::create_dir(&other).unwrap();
        let host = nofollow_host_id(&granted).unwrap();
        let other_id = nofollow_host_id(&other).unwrap();
        assert!(host.is_some() && other_id.is_some() && host != other_id);

        assert!(
            open_nofollow_in_namespace(&granted, host)
                .unwrap()
                .is_some(),
            "the checked inode is granted"
        );
        assert!(open_nofollow_in_namespace(&granted, other_id).is_err());
        assert!(
            open_nofollow_in_namespace(&granted, None).is_err(),
            "a directory absent on the host but present in the namespace is refused"
        );
    }

    /// #252: cplt writes the root AGENTS.md after `precompute()`, so the rule
    /// must not be opened there. On a first run the file does not exist yet
    /// (an early open would drop the rule), and when the block changes the
    /// write renames a new inode over the path (an early fd would pin the old,
    /// unlinked one). The child-side open must see the file as written.
    #[cfg(target_os = "linux")]
    #[test]
    fn plain_file_is_opened_after_the_upsert_not_in_precompute() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("AGENTS.md");
        let policy = LandlockPolicy {
            fs_rules: vec![FsRule {
                nofollow: false,
                path: file.clone(),
                access: read_only(),
            }],
            net_rules: vec![],
            bind_rules: vec![],
            restrict_net_connect: false,
            restrict_net_bind: false,
            proxy_forced: false,
            home_dir: dir.path().to_path_buf(),
            precreate_dirs: vec![],
            plain_file: Some(0),
        };

        let pre = precompute(policy).expect("precompute should succeed");
        assert!(pre.pre_opened_fds.is_empty(), "opened before the upsert");
        let (c_path, _) = pre
            .deferred_plain_file
            .as_ref()
            .expect("the root AGENTS.md rule must be deferred to exec");

        // First run: created after precompute, still granted.
        crate::brief::upsert_managed_block(&file).unwrap();
        let fd = open_plain_file(c_path).expect("file written by the upsert");
        assert_eq!(fd_ino(fd), std::fs::metadata(&file).unwrap().ino());

        // Block changes: the upsert renames a new inode over the path.
        std::fs::write(&file, "notes\n").unwrap();
        let before = std::fs::metadata(&file).unwrap().ino();
        crate::brief::upsert_managed_block(&file).unwrap();
        let after = std::fs::metadata(&file).unwrap().ino();
        assert_ne!(before, after, "the upsert should rename a new file in");
        let fd = open_plain_file(c_path).expect("rewritten file");
        assert_eq!(fd_ino(fd), after, "rule bound to a stale inode");
    }

    /// The deferral follows the tagged rule, not the path: a user grant naming
    /// the same file is opened in `precompute()` like any other rule.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_user_grant_on_the_root_agents_md_is_not_deferred() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("AGENTS.md");
        std::fs::write(&file, "x").unwrap();
        let rule = FsRule {
            nofollow: false,
            path: file.clone(),
            access: read_only(),
        };
        let policy = LandlockPolicy {
            fs_rules: vec![rule.clone(), rule],
            net_rules: vec![],
            bind_rules: vec![],
            restrict_net_connect: false,
            restrict_net_bind: false,
            proxy_forced: false,
            home_dir: dir.path().to_path_buf(),
            precreate_dirs: vec![],
            plain_file: Some(1),
        };
        let pre = precompute(policy).expect("precompute should succeed");
        assert_eq!(pre.pre_opened_fds.len(), 1, "the user's grant was deferred");
        assert!(pre.deferred_plain_file.is_some());
    }

    /// The exec-time open of the root AGENTS.md checks the inode it binds to,
    /// not the name: a symlink, a hard link, a FIFO or a directory swapped in
    /// after cplt's check gets no rule. Only a regular file with one link does.
    #[cfg(target_os = "linux")]
    #[test]
    fn open_plain_file_refuses_everything_but_a_single_regular_file() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let c = |p: &Path| std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
        let secret = dir.path().join("credentials");
        std::fs::write(&secret, "x").unwrap();
        let path = dir.path().join("AGENTS.md");

        assert!(open_plain_file(&c(&path)).is_none(), "absent");

        std::os::unix::fs::symlink(&secret, &path).unwrap();
        assert!(open_plain_file(&c(&path)).is_none(), "symlink");
        std::fs::remove_file(&path).unwrap();

        std::fs::hard_link(&secret, &path).unwrap();
        assert!(open_plain_file(&c(&path)).is_none(), "hard link");
        std::fs::remove_file(&path).unwrap();

        assert_eq!(unsafe { libc::mkfifo(c(&path).as_ptr(), 0o600) }, 0);
        assert!(open_plain_file(&c(&path)).is_none(), "fifo");
        std::fs::remove_file(&path).unwrap();

        std::fs::create_dir(&path).unwrap();
        assert!(open_plain_file(&c(&path)).is_none(), "directory");
        std::fs::remove_dir(&path).unwrap();

        std::fs::write(&path, "x").unwrap();
        assert!(open_plain_file(&c(&path)).is_some(), "plain file");
    }

    /// The best-effort ruleset must build successfully on any kernel that
    /// reports Landlock support: it hard-requires only the v1 filesystem
    /// baseline and downgrades every higher-ABI right. If this ever fails on a
    /// Landlock-capable kernel, the sandbox would refuse to run — proving the
    /// hard-required v1 baseline is the *only* gate, not a specific ABI.
    ///
    /// Kernel-dependent, so gated behind availability: environments without
    /// Landlock (older kernels, some CI sandboxes) skip rather than fail.
    #[cfg(target_os = "linux")]
    #[test]
    fn best_effort_ruleset_builds_when_landlock_available() {
        if available_abi_version().is_none() {
            return; // Landlock unavailable here — nothing to assert.
        }
        // Both the network-restricted and the localhost-any (no ConnectTcp)
        // shapes must construct without a hard error, with and without BindTcp.
        build_best_effort_ruleset(true, false).expect("net-restricted ruleset should build");
        build_best_effort_ruleset(true, true).expect("connect+bind ruleset should build");
        build_best_effort_ruleset(false, false).expect("fs-only ruleset should build");
        build_best_effort_ruleset(false, true).expect("bind-restricted ruleset should build");
    }

    /// `available_abi_version()` and `check_availability()` must agree: the
    /// single-syscall probe backs both, and the reported version stays within
    /// the range this build understands (v1..=v9).
    #[cfg(target_os = "linux")]
    #[test]
    fn available_abi_version_agrees_with_check_availability() {
        match check_availability() {
            Ok(_) => {
                let v = available_abi_version()
                    .expect("available_abi_version must be Some when check_availability is Ok");
                assert!(
                    (1..=9).contains(&v),
                    "reported ABI version {v} must be within the supported range"
                );
            }
            Err(_) => assert!(
                available_abi_version().is_none(),
                "available_abi_version must be None when Landlock is unavailable"
            ),
        }
    }

    /// `available_abi_version` casts the `ABI` discriminant instead of keeping
    /// a hand-written table, which is only correct while the crate keeps
    /// numbering the variants after the ABI they name.
    ///
    /// Checked over every variant rather than through the probe: an assertion
    /// that only inspects the running kernel's ABI proves nothing about the
    /// arms that kernel does not report, so on a 6.8 runner (v4) a broken v9
    /// would sail through CI. This runs the same on every host.
    #[cfg(target_os = "linux")]
    #[test]
    fn abi_discriminants_match_their_version_numbers() {
        for (abi, expected) in [
            (ABI::V1, 1),
            (ABI::V2, 2),
            (ABI::V3, 3),
            (ABI::V4, 4),
            (ABI::V5, 5),
            (ABI::V6, 6),
            (ABI::V7, 7),
            (ABI::V8, 8),
            (ABI::V9, 9),
        ] {
            assert_eq!(
                abi as u32, expected,
                "ABI::{abi:?} must have discriminant {expected};                  available_abi_version() casts it directly"
            );
        }
    }

    // ── OpenCode v2 (#719): host service files left out of the rules ──

    /// A fake HOME with both host service files next to other entries, and
    /// the policy an OpenCode launch from `home/proj` builds.
    fn opencode_v2_policy(home: &Path, project: &Path) -> (LandlockPolicy, Vec<PathBuf>) {
        for d in [
            ".config/opencode/agent",
            ".config/opencode/plugins",
            ".local/state/opencode",
            "proj",
        ] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        for f in [
            ".config/opencode/opencode.json",
            ".config/opencode/service.json",
            ".local/state/opencode/service.json",
            ".local/state/opencode/kv.json",
        ] {
            std::fs::write(home.join(f), "x").unwrap();
        }
        // CI runners set XDG_CONFIG_HOME; the dirs must sit in this HOME.
        let unset = [
            "XDG_CONFIG_HOME",
            "XDG_STATE_HOME",
            "XDG_DATA_HOME",
            "OPENCODE_CONFIG_DIR",
        ];
        let dirs =
            temp_env::with_vars_unset(unset, || crate::agent::Agent::OpenCode.config_dirs(home));
        let mut config = test_config(project, home);
        config.agent = crate::agent::Agent::OpenCode;
        config.agent_dirs = &dirs;
        let mut policy = generate_policy(&config);
        // The temp HOME sits under /tmp, which Linux grants: not under test.
        policy
            .fs_rules
            .retain(|r| !(home.starts_with(&r.path) && r.path != home));
        let hidden = [".config/opencode", ".local/state/opencode"]
            .iter()
            .map(|d| home.join(d).join("service.json"))
            .collect();
        (policy, hidden)
    }

    fn rule_on<'a>(policy: &'a LandlockPolicy, path: &Path) -> Option<&'a FsRule> {
        policy.fs_rules.iter().find(|r| r.path == path)
    }

    /// Unit 1: the agent dirs become one rule per sibling with the same
    /// access; no rule names the dirs or a `service.json`.
    #[test]
    fn opencode_v2_service_files_leave_the_agent_dir_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        let (mut policy, hidden) = opencode_v2_policy(&home, &home.join("proj"));
        let dirs = [".config/opencode", ".local/state/opencode"].map(|d| home.join(d));
        let access = dirs
            .clone()
            .map(|d| rule_on(&policy, &d).expect("agent dir").access);
        // A link planted in the writable state dir by an earlier session.
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::write(home.join(".ssh/id_ed25519"), "KEY").unwrap();
        let planted = dirs[1].join("key");
        std::os::unix::fs::symlink(home.join(".ssh/id_ed25519"), &planted).unwrap();
        let mut plain = policy.plain_file;
        hide_files(&mut policy.fs_rules, &mut plain, &hidden).unwrap();
        assert!(rule_on(&policy, &planted).is_none(), "link out of the dir");
        for dir in &dirs {
            assert!(rule_on(&policy, dir).is_none(), "{}", dir.display());
            assert!(rule_on(&policy, &dir.join("service.json")).is_none());
        }
        for (i, e) in [(0, "plugins"), (1, "kv.json")] {
            let r = rule_on(&policy, &dirs[i].join(e)).unwrap_or_else(|| panic!("{e}"));
            assert_eq!(r.access, access[i], "{e}");
            assert!(r.nofollow, "{e}: a swapped-in link must not move the grant");
        }
        // #1282: agent/ and opencode.json have their own writable rules.
        for e in ["agent", "opencode.json"] {
            let r = rule_on(&policy, &dirs[0].join(e)).unwrap_or_else(|| panic!("{e}"));
            assert!(r.access.read && r.access.write, "{e} stays writable");
        }
    }

    /// Unit 2: a dotfiles-style symlinked `~/.config/opencode`: the rule
    /// resolves to the real dir, whose entries are granted, its file not.
    #[test]
    fn opencode_v2_hiding_follows_a_symlinked_config_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let real = root.join("dotfiles/opencode");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("service.json"), "x").unwrap();
        std::fs::write(real.join("opencode.json"), "x").unwrap();
        let link = root.join("home/.config/opencode");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let mut rules = vec![FsRule {
            path: link.clone(),
            access: FsAccess {
                read: true,
                ..FsAccess::default()
            },
            nofollow: false,
        }];
        let mut plain = None;
        hide_files(&mut rules, &mut plain, &[link.join("service.json")]).unwrap();
        let paths: Vec<_> = rules.iter().map(|r| r.path.clone()).collect();
        assert_eq!(paths, [real.join("opencode.json")]);
    }

    /// Unit 3: a rule above a service file (launch from `$HOME`, or
    /// `allow.read ~/.config`) or a link to one is refused by name.
    #[test]
    fn opencode_v2_refuses_a_rule_covering_a_service_file() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        let (policy, hidden) = opencode_v2_policy(&home, &home);
        let mut rules = policy.fs_rules;
        let err = hide_files(&mut rules, &mut None, &hidden).unwrap_err();
        assert!(err.contains(&home.display().to_string()), "{err}");
        assert!(err.contains("issues/719"), "{err}");
        let read = |p: PathBuf| FsRule {
            path: p,
            access: FsAccess {
                read: true,
                ..FsAccess::default()
            },
            nofollow: false,
        };
        let mut rules = vec![read(home.join(".config"))];
        assert!(
            hide_files(&mut rules, &mut None, &hidden).is_err(),
            "allow.read ~/.config"
        );
        std::os::unix::fs::symlink(&hidden[0], home.join("proj/svc")).unwrap();
        let mut rules = vec![read(home.join("proj"))];
        assert!(
            hide_files(&mut rules, &mut None, &hidden).is_ok(),
            "the link itself is not read"
        );
        let mut rules = vec![read(home.join("proj/svc"))];
        assert!(
            hide_files(&mut rules, &mut None, &hidden).is_err(),
            "a rule on a link to it"
        );
        let state = home.join(".local/state/opencode");
        std::os::unix::fs::symlink(".", state.join("dot")).unwrap();
        std::os::unix::fs::symlink("..", state.join("up")).unwrap();
        let mut rules = vec![read(state.clone())];
        hide_files(&mut rules, &mut None, &hidden).unwrap();
        assert!(
            rules.iter().all(|r| !state.starts_with(&r.path)),
            "a loop link is skipped"
        );
        std::fs::hard_link(&hidden[0], home.join(".config/opencode/alias")).unwrap();
        let mut rules = vec![read(home.join("proj"))];
        let err = hide_files(&mut rules, &mut None, &hidden).unwrap_err();
        assert!(err.contains("hard link"), "{err}");
    }

    /// The root `AGENTS.md` index still names its rule after an expansion
    /// removed one before it.
    #[test]
    fn opencode_v2_hiding_keeps_the_plain_file_index() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        let (policy, hidden) = opencode_v2_policy(&home, &home.join("proj"));
        let mut rules = policy.fs_rules;
        let agents = home.join("AGENTS.md");
        rules.push(FsRule {
            path: agents.clone(),
            access: FsAccess {
                read: true,
                ..FsAccess::default()
            },
            nofollow: false,
        });
        let mut plain = Some(rules.len() - 1);
        hide_files(&mut rules, &mut plain, &hidden).unwrap();
        assert_eq!(rules[plain.unwrap()].path, agents);
    }

    /// #590: `nofollow_refusal` explains open-file limit exhaustion (`EMFILE` /
    /// `ENFILE`) with an actionable `ulimit -n` hint instead of falling through
    /// to the generic error string.
    #[test]
    fn nofollow_refusal_reports_emfile_and_enfile_with_open_file_limit_hint() {
        let path = Path::new("/tmp/some-rule");
        for errno in [libc::EMFILE, libc::ENFILE] {
            let err = std::io::Error::from_raw_os_error(errno);
            let msg = nofollow_refusal(path, &err);
            assert!(msg.contains("open-file limit"), "got: {msg}");
            assert!(msg.contains("ulimit -n"), "got: {msg}");
        }
    }

    /// #1282: Linux policy allows Copilot settings (`config.json`, `settings*`)
    /// and `agents/` while keeping hooks, plugins, MCP/LSP, extensions, pkg,
    /// skills, permissions-config.json, and credentials protected.
    #[test]
    fn linux_policy_copilot_settings_and_agents_writable_and_protected_paths_denied() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        let project = home.join("project");
        let xdg_cfg = home.join("xdg-config");
        let xdg_data = home.join("xdg-data");
        let xdg_state = home.join("xdg-state");
        let xdg_cache = home.join("xdg-cache");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(home.join(".copilot")).unwrap();

        temp_env::with_vars(
            [
                ("HOME", Some(home.as_os_str())),
                ("XDG_CONFIG_HOME", Some(xdg_cfg.as_os_str())),
                ("XDG_DATA_HOME", Some(xdg_data.as_os_str())),
                ("XDG_STATE_HOME", Some(xdg_state.as_os_str())),
                ("XDG_CACHE_HOME", Some(xdg_cache.as_os_str())),
            ],
            || {
                let dirs = crate::agent::Agent::Copilot.config_dirs(&home);
                let mut config = test_config(&project, &home);
                config.agent = crate::agent::Agent::Copilot;
                config.agent_dirs = &dirs;
                let mut policy = generate_policy(&config);
                // The temp HOME sits under /tmp or /var/folders, which is granted: not under test.
                policy
                    .fs_rules
                    .retain(|r| !(home.starts_with(&r.path) && r.path != home));
                let copilot = home.join(".copilot");

                assert!(
                    policy
                        .fs_rules
                        .iter()
                        .any(|r| r.path == copilot && r.access.write),
                    "~/.copilot must be writable in Linux policy"
                );
                let denied =
                    crate::agent::Agent::Copilot.host_persistence_paths_with(&dirs, false, &[]);
                for writable_sub in ["config.json", "settings.json", "agents"] {
                    assert!(
                        !denied.contains(&copilot.join(writable_sub)),
                        "{writable_sub} must not be in Linux read-only persistence overlay"
                    );
                }
                for protected_sub in [
                    "hooks",
                    "mcp-config.json",
                    "lsp-config.json",
                    "extensions",
                    "installed-plugins",
                    "pkg",
                    "skills",
                    "permissions-config.json",
                ] {
                    assert!(
                        denied.contains(&copilot.join(protected_sub)),
                        "{protected_sub} must remain in Linux read-only persistence overlay"
                    );
                }
                for cred in [".ssh", ".aws", ".netrc"] {
                    let cred_path = home.join(cred);
                    assert!(
                        !policy.fs_rules.iter().any(|r| {
                            r.access.write
                                && (r.path == cred_path || cred_path.starts_with(&r.path))
                        }),
                        "credential path {cred} must not be writable"
                    );
                }
            },
        );
    }

    /// #1282: Linux policy grants write on OpenCode's `opencode.json`,
    /// `opencode.jsonc`, `cli.json` (when present as a regular file), and
    /// `agent/`/`agents/`, while keeping the config dir itself (hooks, plugins,
    /// MCP, commands/scripts, skills) and credentials non-writable.
    #[test]
    fn linux_policy_opencode_config_and_agent_dirs_writable_and_rest_protected() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        let project = home.join("project");
        let xdg_cfg = home.join("xdg-config");
        let xdg_data = home.join("xdg-data");
        let xdg_state = home.join("xdg-state");
        let xdg_cache = home.join("xdg-cache");
        let oc = xdg_cfg.join("opencode");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&oc).unwrap();

        temp_env::with_vars(
            [
                ("HOME", Some(home.as_os_str())),
                ("XDG_CONFIG_HOME", Some(xdg_cfg.as_os_str())),
                ("XDG_DATA_HOME", Some(xdg_data.as_os_str())),
                ("XDG_STATE_HOME", Some(xdg_state.as_os_str())),
                ("XDG_CACHE_HOME", Some(xdg_cache.as_os_str())),
                ("OPENCODE_CONFIG_DIR", None),
            ],
            || {
                let dirs = crate::agent::Agent::OpenCode.config_dirs(&home);
                let mut config = test_config(&project, &home);
                config.agent = crate::agent::Agent::OpenCode;
                config.agent_dirs = &dirs;
                let mut policy = generate_policy(&config);
                // The temp HOME sits under /tmp or /var/folders, which is granted: not under test.
                policy
                    .fs_rules
                    .retain(|r| !(home.starts_with(&r.path) && r.path != home));

                assert!(
                    policy
                        .fs_rules
                        .iter()
                        .any(|r| r.path == oc && r.access.read && !r.access.write),
                    "OpenCode config dir itself must stay read-only"
                );
                for sub in ["opencode.json", "opencode.jsonc", "agent", "agents"] {
                    let target = oc.join(sub);
                    assert!(
                        policy
                            .fs_rules
                            .iter()
                            .any(|r| r.path == target && r.access.write && !r.access.execute),
                        "{sub} must be writable and non-executable"
                    );
                }
                assert!(
                    !policy
                        .fs_rules
                        .iter()
                        .any(|r| r.path == oc.join("cli.json") && r.access.write),
                    "absent cli.json must not be writable"
                );
                for ro_sub in ["hooks", "plugins", "plugin", "commands", "tools", "skills"] {
                    let p = oc.join(ro_sub);
                    assert!(
                        !policy
                            .fs_rules
                            .iter()
                            .any(|r| r.access.write && (r.path == p || p.starts_with(&r.path))),
                        "{ro_sub} must not be writable"
                    );
                }
                for cred in [".ssh", ".aws", ".netrc"] {
                    let cred_path = home.join(cred);
                    assert!(
                        !policy.fs_rules.iter().any(|r| {
                            r.access.write
                                && (r.path == cred_path || cred_path.starts_with(&r.path))
                        }),
                        "credential path {cred} must not be writable"
                    );
                }

                // Present regular cli.json becomes writable.
                std::fs::write(oc.join("cli.json"), "{}").unwrap();
                let dirs = crate::agent::Agent::OpenCode.config_dirs(&home);
                config.agent_dirs = &dirs;
                let policy_with_cli = generate_policy(&config);
                assert!(policy_with_cli.fs_rules.iter().any(|r| {
                    r.path == oc.join("cli.json") && r.access.write && !r.access.execute
                }));
            },
        );
    }
}
