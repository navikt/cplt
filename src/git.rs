//! Hardened `git` invocation for the **parent** process (issue #210).
//!
//! # Why this module exists
//!
//! cplt runs `git` in the parent — outside the sandbox — with the working
//! directory set to the project being sandboxed: the post-session audit
//! ([`crate::audit`]), the repo-config trust decision ([`crate::repo_config`]),
//! trust identity ([`crate::trust`]), and sandbox path discovery
//! ([`crate::discover`], [`crate::detect`]) all do it.
//!
//! `git` run inside a repository honours **that repository's** configuration,
//! and several config keys name a program git then executes. That config is
//! `<project>/.git/config` in an ordinary checkout, and the shared
//! `<gitdir>/config` for a worktree or bare repo — a directory cplt grants the
//! sandbox write access to either way. On **Linux** it stays agent-writable by
//! design — a read-only bind would break `git config user.email` and can strand
//! a `.git/config.lock`. macOS denies the write (the `config` entry of
//! `sandbox_policy::PROTECTED_IN_GITDIR`, emitted at the tail of the profile so
//! no user allow reopens it). So on Linux a prompt-injected agent that appends
//!
//! ```text
//! [core]
//!     fsmonitor = /path/to/payload
//! ```
//!
//! makes the *next* parent-side `git status` execute `payload` **unsandboxed**.
//! That is a straight sandbox escape, and for [`crate::repo_config`] it is
//! worse still: those invocations are the input to the trust decision.
//!
//! The repository's config is not the only thing an agent can aim at these
//! invocations. The *binary* is the other one: any program looked up by name is
//! resolved from the parent's `PATH` at spawn time, after the agent has
//! finished writing to directories that are on it. [`TRUSTED_BIN_DIRS`] and
//! [`trusted_binary`] are the answer, and are used for every parent-side spawn
//! in cplt, not only git's — this module is where the reasoning lives, so it is
//! where they live. [`TRUSTED_BIN_DIRS`] also spells out what that does not fix.
//!
//! # What is actually reachable
//!
//! Measured against git 2.55 for exactly the subcommands cplt runs
//! (`rev-parse`, `cat-file`, `config`, `remote`, `status --porcelain`,
//! `diff --numstat`, and `diff --quiet`, which it no longer runs):
//!
//! | key | executed by | handled by |
//! |---|---|---|
//! | `core.fsmonitor` | `status`, `diff` | `-c core.fsmonitor=false` |
//! | `diff.<d>.textconv` | `diff --quiet` (via `.gitattributes`) | `--no-textconv` |
//! | `filter.<f>.clean` | `status`, `diff` (via `.gitattributes`) | refuse — see below |
//! | `filter.<f>.process` | `status`, `diff` (via `.gitattributes`) | refuse — see below |
//! | `remote.<r>.uploadpack`, `ext::` URLs | any object read, via a partial clone's lazy fetch | `GIT_NO_LAZY_FETCH`, no transport — see below |
//!
//! # Lazy fetches
//!
//! In a partial clone (`extensions.partialClone` plus `remote.<r>.promisor`),
//! any command that reads a missing object (`cat-file`, `rev-parse
//! <rev>^{commit}`, `diff`) fetches it from the promisor remote first. The
//! remote's URL and `uploadpack` are repository config, so the fetch runs a
//! program of the repository's choosing: `remote.<r>.uploadpack` for a local
//! path, the URL itself for `ext::`. Neither has a fixed key `-c` could name.
//! [`distrust_repo_config`] turns lazy fetching off (`GIT_NO_LAZY_FETCH`, git
//! 2.44 and later) and, for older git, refuses every transport
//! (`GIT_ALLOW_PROTOCOL` set to [`NO_PROTOCOL`]; the repository's own
//! `protocol.<name>.allow` cannot override it, unlike `protocol.allow`), so
//! the fetch dies before it starts a program. The object then reads as missing.
//!
//! Not reachable by any subcommand cplt runs, but overridden anyway because the
//! cost is nil and the next subcommand someone adds must not reopen the hole:
//! `core.hooksPath`, `core.pager`, `core.editor`, `sequence.editor`,
//! `core.sshCommand`, `core.gitProxy`, `core.askPass`,
//! `core.alternateRefsCommand`, `credential.helper`,
//! `uploadpack.packObjectsHook`, `gpg.program`.
//!
//! Confirmed *not* a vector: `alias.*`, except `remote-/` (see
//! [`refuse_transport`]) (git refuses to let an alias shadow a
//! builtin, and every subcommand cplt runs is a builtin), `filter.<f>.smudge`
//! (checkout only), `merge.<m>.driver` (merge only), `diff.<d>.command`
//! (external diff, ignored by `--numstat` and `--quiet`).
//!
//! # No other program
//!
//! The overrides above name the keys known to start a program. [`confine`] is
//! the rule that does not depend on such a list: git started by cplt outside
//! the sandbox may not start another program at all. Every constructor here
//! applies it except the ones [`MAY_START_PROGRAMS`] lists, with the reason for
//! each. The overrides stay: with them a query gives its normal answer, where
//! the rule alone would make some of them fail.
//!
//! The rule limits processes, not access: git keeps the user's file and network
//! access, and may still replace itself with another program (`exec`), which a
//! wrapper around git needs.
//!
//! # The one thing `-c` cannot fix
//!
//! Content filters are named by an arbitrary subsection (`filter.<anything>`),
//! so no fixed `-c` override neutralizes them. Setting the discovered ones to
//! empty *would* stop the execution, but it would also make git compare raw
//! working-tree bytes against a filtered blob — in an LFS or git-crypt repo
//! every filtered file would then read as modified, and the audit would report
//! changes that never happened. Silently wrong is worse than incomplete, so
//! this module **refuses** any subcommand that reads working-tree content when
//! the repository's own config defines a content filter. Callers already handle
//! that failure as a failed git call.
//!
//! Only `local`- and `worktree`-scope config counts as repository-controlled.
//! A filter installed in the user's `--global` config (what `git lfs install`
//! writes by default) is the *user's* choice, not the repo's, and does not
//! trigger the refusal.
//!
//! # What the refusal actually costs
//!
//! Narrower than it first looks, because the paths that *apply* a repo config
//! are all content-free and are never refused:
//!
//! - **`.cplt.toml` still applies.** [`crate::repo_config::load_repo_config`]
//!   reads it with `git cat-file blob HEAD:.cplt.toml` — the object store, not
//!   the working tree — and resolves the repo root with `rev-parse`. Neither
//!   can reach a filter, so a committed config keeps taking effect and already
//!   accepted permissions keep applying.
//! - **The audit degrades** to [`crate::audit::AuditReport::Incomplete`].
//! - **The drift state degrades.** `repo_config::repo_config_state` answers
//!   `Committed` vs `Drifted` with `git diff`, which is refused, so it reports
//!   `Unchecked` with the reason. That is only a message in most places, but
//!   `cplt trust accept` approves nothing but `Committed`, so the one-time
//!   interactive accept is blocked in such a repo.
//!
//! # Accepted, not overlooked
//!
//! An agent inside the sandbox can force the audit to `Incomplete` at will by
//! writing `filter.x.clean` into `.git/config`, wherever that file is writable
//! to it — Linux, per the scope above. That is inherent to failing closed: the
//! only way to answer the query instead is to execute the filter, which is the
//! escape this module exists to prevent. `Incomplete` is a loud "could not
//! verify", never a forged clean session, so denial of the *report* is the
//! correct trade against execution of the *payload*.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

/// Absolute directories a parent-side binary may be resolved from.
///
/// `Command::new("git")` resolves through `execvp` **at spawn time**, using the
/// *parent's* `PATH`. cplt spawns binaries in the parent both after the agent
/// has exited (`audit::Baseline::finish`) and before the next one starts (the
/// gh-guard scope check, the bwrap probe). The sandbox grants write **and**
/// exec to several directories that are on a developer's `PATH` (mise shims,
/// `PNPM_HOME`, `~/.deno/bin`, `~/.bun/bin` — see
/// `sandbox_policy::HOME_TOOL_DIRS` and `APP_DIRS`), so an agent can drop a file
/// named `git` (or `bwrap`, or `mise`) into one of them and have the parent
/// execute it unsandboxed — at the end of this session, or at the start of the
/// next one.
///
/// Every entry is a directory the sandbox exposes **read-only**
/// (`sandbox_policy::TOOL_READ_DIRS` on macOS,
/// `sandbox_landlock::LINUX_TOOL_DIRS` on Linux), so nothing inside the sandbox
/// can write to it — an invariant `sandbox.rs`'s
/// `every_trusted_dir_is_covered_by_a_tool_read_grant` enforces. `/usr/bin`
/// first: it
/// is the only one that is SIP-protected on macOS and root-owned on Linux.
///
/// # What this does not fix
///
/// This closes the "attacker prepends a directory that wins `PATH` resolution"
/// half of the problem, and nothing more. If the user's own `git` lives in an
/// agent-writable tree that also happens to be one of these directories — a
/// Homebrew prefix owned by the user, say, that a `sandbox.allow.write` grant
/// opened up — then resolving to a fixed absolute path still finds the
/// trojaned file. Nor does it cover the agent binary itself, which cplt spawns
/// from wherever it was discovered (commonly an npm global under a mise node
/// install, i.e. a writable+exec tree). Making the whole class safe means not
/// granting write to directories that also carry exec, which is a separate
/// decision.
pub const TRUSTED_BIN_DIRS: &[&str] = &[
    "/usr/bin",
    "/bin",
    "/usr/local/bin",
    "/opt/homebrew/bin",
    // NixOS: the activated system profile, root-owned and read-only granted.
    // Without it a NixOS user has no trusted git at all, which costs more than
    // the audit — `repo_config::load_repo_config` reads `.cplt.toml` with
    // `git cat-file` and reports "no repo config" when git cannot run.
    "/run/current-system/sw/bin",
    // Homebrew on Linux; same trust level as /opt/homebrew/bin.
    "/home/linuxbrew/.linuxbrew/bin",
];

/// An existing regular file that **this process** may execute.
///
/// `which` and `execvp` both require `X_OK` for the calling user, so mode bits
/// alone are the wrong question: a root-owned `0700` `git` has an execute bit
/// set, yet every spawn of it fails with `EACCES` — and accepting it here would
/// shadow a genuinely executable `git` later in [`TRUSTED_BIN_DIRS`], which is
/// the failure mode this predicate exists to prevent. `faccessat` with
/// `AT_EACCESS` asks the kernel the same question the spawn will, owner, group,
/// supplementary groups, other and any ACL included.
///
/// This is a shadowing filter, not a security guarantee. The answer describes
/// the file as it was at this instant; it can be replaced, chmod'ed or
/// unmounted before the spawn (TOCTOU), and nothing here proves the file is
/// the binary it claims to be. Trust comes from the directory being read-only
/// to the sandbox — see [`TRUSTED_BIN_DIRS`] — never from this call.
pub(crate) fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;

    // `X_OK` on its own would also accept a *searchable directory*, so the
    // regular-file check stays. It runs first: it is the cheap rejection.
    if !std::fs::metadata(path).is_ok_and(|m| m.is_file()) {
        return false;
    }
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false; // An interior NUL cannot name a real file.
    };
    // SAFETY: `c_path` is a valid NUL-terminated C string that outlives the call.
    unsafe {
        libc::faccessat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            libc::X_OK,
            libc::AT_EACCESS,
        ) == 0
    }
}

/// Read-only prefixes a trusted binary is allowed to **resolve into**.
///
/// [`TRUSTED_BIN_DIRS`] constrains the *path*, which is not the same thing as
/// the file. `/usr/local/bin/git` and `/opt/homebrew/bin/git` are symlinks on
/// every Homebrew install, and on Homebrew-for-Intel `/usr/local` is owned by
/// the invoking user — so the link can point anywhere, including into a
/// directory the sandbox grants **write** to. Checking only the path would call
/// that trusted and hand the agent the unsandboxed exec this module exists to
/// prevent.
///
/// Rejecting symlinks outright is not the answer: the legitimate targets are
/// real (`/opt/homebrew/bin/git` → `/opt/homebrew/Cellar/git/*/bin/git`,
/// `/run/current-system/sw/bin/git` → `/nix/store/*/bin/git`, `/bin` → `/usr/bin`
/// on a usrmerge distro, Debian's `/etc/alternatives` hop landing back in
/// `/usr/bin`), and refusing them would leave most installs with no trusted git
/// at all. So the target is checked against the *containing* read-only prefixes
/// rather than [`TRUSTED_BIN_DIRS`] itself.
///
/// Every entry is a prefix the sandbox never grants write to: the macOS
/// `sandbox_policy::TOOL_READ_DIRS` and Linux `sandbox_landlock::LINUX_TOOL_DIRS`
/// read-only tool grants, plus the Nix store (root-owned and mounted read-only,
/// and never named by any cplt write grant).
///
/// Only the *final* target is checked, not every hop. A chain whose middle link
/// sits in an agent-writable directory would still pass — but arranging that
/// means the user's own `git` already routes through an agent-writable path,
/// which no supported install does.
pub(crate) const TRUSTED_BIN_ROOTS: &[&str] = &[
    "/usr/bin",
    "/bin",
    "/usr/local",
    "/opt/homebrew",
    "/run/current-system",
    "/nix/store",
    "/snap",
    "/home/linuxbrew/.linuxbrew",
];

/// Does `path` resolve to a file under one of `roots`?
///
/// Both sides are canonicalized: the roots because several are themselves
/// symlinks (`/run/current-system` into the Nix store, `/var` into `/private/var`
/// on macOS), and a textual prefix test against an unresolved root answers the
/// wrong question.
fn resolves_into(path: &Path, roots: &[&str]) -> bool {
    let Ok(target) = std::fs::canonicalize(path) else {
        return false;
    };
    roots
        .iter()
        .filter_map(|r| std::fs::canonicalize(r).ok())
        .any(|root| target.starts_with(root))
}

/// First executable `name` found in `dirs` that resolves into `roots`. Split out
/// of [`trusted_binary`] so the not-found path is testable without depending on
/// the host's `/usr/bin`.
///
/// `name` must be a single normal path component. `Path::join` drops the base
/// entirely for an absolute `name` and happily walks out of it for `../x`, so
/// without this check `trusted_binary` could return a path outside
/// [`TRUSTED_BIN_DIRS`] — the one guarantee it exists to make.
///
/// A candidate whose target escapes `roots` is skipped like a non-executable
/// shadow, not fatal: the search goes on to the next directory, so a repointed
/// `/usr/local/bin/git` still lets a genuine `/opt/homebrew/bin/git` win.
fn find_in(dirs: &[&str], roots: &[&str], name: &str) -> Option<PathBuf> {
    let mut parts = Path::new(name).components();
    if !matches!(parts.next(), Some(std::path::Component::Normal(_))) || parts.next().is_some() {
        return None;
    }
    dirs.iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|p| is_executable_file(p) && resolves_into(p, roots))
}

/// Resolve `name` from [`TRUSTED_BIN_DIRS`], never from `PATH`, and only when
/// it resolves into [`TRUSTED_BIN_ROOTS`].
///
/// For every parent-side spawn. `None` means "not installed anywhere the agent
/// cannot reach"; callers degrade as they already do when the tool is missing.
/// Deliberately no `PATH` fallback: a fallback would restore the exact lookup
/// this exists to remove, and would do so precisely on the machines where the
/// attacker's directory is the only match.
pub fn trusted_binary(name: &str) -> Option<PathBuf> {
    find_in(TRUSTED_BIN_DIRS, TRUSTED_BIN_ROOTS, name)
}

/// The `git` binary, resolved once from [`TRUSTED_BIN_DIRS`].
///
/// Resolved once per process so a directory that appears *during* a session
/// cannot change the answer between two calls, and so the warning below is
/// emitted at most once.
///
/// `None` when no trusted `git` exists. Callers then degrade exactly as they do
/// when git is missing: `Baseline::capture` records no baseline and no
/// untracked set, and the report is `AuditReport::Unavailable` ("change audit
/// unavailable"). Never a clean bill of health — but note it is `Unavailable`,
/// not `Incomplete`, because both capture queries fail together.
pub fn trusted_git() -> Option<&'static Path> {
    static GIT: OnceLock<Option<PathBuf>> = OnceLock::new();
    GIT.get_or_init(|| {
        let found = trusted_binary("git").map(past_xcrun_shim);
        if found.is_none() {
            crate::ui::warn(&format!(
                "no git found in {} — parent-side git queries (audit, repo config \
                 trust, gh guard scope) are skipped rather than resolved through \
                 PATH, which a sandboxed agent can write to. The git-persistence \
                 denies still cover <root>/.git for every writable root; a bare \
                 repository's gitdir cannot be resolved without git and loses them",
                TRUSTED_BIN_DIRS.join(", ")
            ));
        }
        found
    })
    .as_deref()
}

/// On macOS `/usr/bin/git` is not git: it is Apple's `xcrun` shim, which looks
/// up the active developer directory and execs the git inside it on **every**
/// call. That lookup costs about 8 ms per spawn, and a launch runs git a dozen
/// times or more (#666).
///
/// So the shim is asked once, with `xcrun --find git`, which git it would run,
/// and that binary is used directly. It is the same file the shim would exec,
/// chosen by the same `xcode-select` / `DEVELOPER_DIR` inputs, so
/// [`TRUSTED_BIN_DIRS`] still decides where git comes from: `/usr/bin` wins or
/// loses exactly as before, and this only skips the hop inside it.
///
/// The answer is still checked, never taken on faith. xcrun's lookup cache
/// lives under the user's temp dir, which the sandbox can write, but the shim
/// reads that same cache on every call, so trusting it is no worse than
/// before. `--no-cache` is not an option: with a full Xcode it runs
/// `xcodebuild -find`, about 2 s per launch on a CI runner. `PATH` is pinned
/// to `/usr/bin:/bin` because `xcrun --find` falls back to a `PATH` search for
/// a tool the developer directory lacks. And the target must be an executable
/// file that this process can neither write nor replace ([`shim_target`]).
///
/// Otherwise, as with a developer directory a user owns (a dragged-in
/// `Xcode.app`), the git in the active developer directory is used, whose
/// location does not depend on that cache ([`developer_dir_git`]). The shim
/// cannot be kept there: without a usable cache entry it starts `xcodebuild`,
/// which [`confine`] forbids. It is kept only when neither lookup finds a git.
#[cfg(target_os = "macos")]
fn past_xcrun_shim(git: PathBuf) -> PathBuf {
    if git != Path::new("/usr/bin/git") {
        return git;
    }
    printed_path(FIND_GIT)
        .ok()
        .and_then(|target| shim_target(&target))
        .or_else(|| developer_dir_git(&printed_path(DEVELOPER_DIR).ok()?))
        .unwrap_or(git)
}

/// Renew the per-HOME licence entry that Apple's shims in `/usr/bin` (git,
/// python3, ...) share: a session that uses one without a valid entry starts
/// `xcodebuild`, which cannot run in the sandbox, and the shim exits 71. The
/// entries for the tools themselves are per tool; this renews only git's.
///
/// Call it right before the session starts. cplt runs git past the shim, so
/// [`past_xcrun_shim`] is otherwise the only thing that writes the entry, early
/// in the launch. Skipped when no git was found behind the shim.
#[cfg(target_os = "macos")]
pub(crate) fn renew_shim_lookup() {
    if trusted_git().is_some_and(|git| git != Path::new("/usr/bin/git")) {
        renew_with(FIND_GIT);
    }
}

/// Only a timeout warns: without a full Xcode there is no entry to renew, so
/// any other failure says nothing about the session.
#[cfg(target_os = "macos")]
fn renew_with(lookup: Lookup) {
    if printed_path(lookup).is_err_and(|e| e.kind() == std::io::ErrorKind::TimedOut) {
        crate::ui::warn(&format!(
            "Xcode's git lookup did not finish within {} s, so git may not work in this session. \
             Run `/usr/bin/xcrun --find git` in a terminal outside cplt and let it finish.",
            lookup.2.as_secs()
        ));
    }
}

/// A system tool that prints a path: program, arguments and time limit.
#[cfg(target_os = "macos")]
type Lookup = (&'static str, &'static [&'static str], std::time::Duration);

/// Without a valid licence entry this runs `xcodebuild`, which can take long
/// after an Xcode update, and the entry is written only when it finishes.
#[cfg(target_os = "macos")]
const FIND_GIT: Lookup = (
    "/usr/bin/xcrun",
    &["--find", "git"],
    std::time::Duration::from_secs(60),
);

#[cfg(target_os = "macos")]
const DEVELOPER_DIR: Lookup = ("/usr/bin/xcode-select", &["-p"], GIT_TIMEOUT);

/// The path a system tool prints, or an error when it fails or hangs.
#[cfg(target_os = "macos")]
fn printed_path((tool, args, limit): Lookup) -> std::io::Result<PathBuf> {
    let mut cmd = crate::clean_env::helper_command(tool);
    cmd.args(args).env("PATH", "/usr/bin:/bin");
    let out = output_bounded(cmd, limit)?;
    if !out.status.success() {
        return Err(std::io::Error::other(format!("{tool}: {}", out.status)));
    }
    Ok(PathBuf::from(String::from_utf8_lossy(&out.stdout).trim()))
}

/// The git in developer directory `dir`, symlinks resolved. It may belong to
/// the user: the shim would run the same file.
#[cfg(target_os = "macos")]
fn developer_dir_git(dir: &Path) -> Option<PathBuf> {
    let git = dir.join("usr/bin/git");
    if !git.is_absolute() || !is_executable_file(&git) {
        return None;
    }
    std::fs::canonicalize(git).ok()
}

#[cfg(not(target_os = "macos"))]
fn past_xcrun_shim(git: PathBuf) -> PathBuf {
    git
}

/// The resolved path of an absolute, executable `git` that this process cannot
/// modify: neither the file nor the directory holding it is writable by us,
/// and nothing on its path is ours to make writable.
/// Anything the user can write, a sandboxed agent with a write grant there
/// could too.
///
/// The checked path is the one returned, symlinks resolved: running the path
/// xcrun printed would re-walk any link on it at every spawn, and a link that
/// sits in a writable directory could be repointed after this check.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn shim_target(target: &Path) -> Option<PathBuf> {
    if !target.is_absolute() || !is_executable_file(target) {
        return None;
    }
    let real = std::fs::canonicalize(target).ok()?;
    (real.file_name().is_some_and(|n| n == "git")
        && !writable_by_us(&real)
        && real.parent().is_some_and(|dir| !writable_by_us(dir))
        && !real.ancestors().any(owned_by_us))
    .then_some(real)
}

/// An owner can `chmod` a read-only file or directory back to writable, so
/// nothing on the path to the target may belong to us.
fn owned_by_us(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions.
    std::fs::metadata(path).map_or(true, |m| m.uid() == unsafe { libc::geteuid() })
}

fn writable_by_us(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return true; // Cannot ask, so cannot vouch for it.
    };
    // SAFETY: `c_path` is a valid NUL-terminated C string that outlives the call.
    unsafe {
        libc::faccessat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            libc::W_OK,
            libc::AT_EACCESS,
        ) == 0
    }
}

/// `-c key=value` overrides prepended to every parent-side git invocation.
///
/// `-c` beats every config file, so a repository cannot win against this table
/// no matter what it writes into `.git/config`. Each entry names a config key
/// whose value git may **execute**, and which no parent-side cplt invocation
/// legitimately needs.
///
/// The third column is the cost of the override — reviewed per entry, because
/// blanket-applying every hardening flag git offers would break legitimate
/// behaviour (see `GIT_CONFIG_GLOBAL` in [`harden`] for one cplt actually
/// depends on).
pub const CONFIG_OVERRIDES: &[(&str, &str, &str)] = &[
    (
        "core.fsmonitor",
        "false",
        "REACHABLE: run by status/diff. Cost: cplt's own status/diff lose the \
         fsmonitor fast path on a large repo; results are byte-identical.",
    ),
    (
        "core.hooksPath",
        "/dev/null",
        "Hooks are the canonical repo-controlled exec vector, and .git/hooks is \
         agent-writable on the Landlock-only Linux path (macOS denies it, and so \
         does the bubblewrap read-only bind). Covers the hooks directory \
         only; `confine` covers whatever else starts a program. Cost: none for \
         a read-only query; a parent-side commit/gc would silently skip hooks.",
    ),
    (
        "core.pager",
        "cat",
        "Every caller pipes stdout, so no pager runs today. Cost: none.",
    ),
    (
        "core.editor",
        "false",
        "No parent-side subcommand is interactive. Cost: none.",
    ),
    (
        "sequence.editor",
        "false",
        "Rebase/sequencer only. Cost: none.",
    ),
    (
        "core.sshCommand",
        "",
        "Empty restores git's default ssh. The parent runs no transport \
         command. Cost: none.",
    ),
    ("core.gitProxy", "", "Transport only. Cost: none."),
    (
        "core.alternateRefsCommand",
        "",
        "Alternates enumeration only. Cost: none.",
    ),
    (
        "core.askPass",
        "",
        "Empty skips SSH_ASKPASS too, so a credential prompt falls through to \
         GIT_TERMINAL_PROMPT=0 and fails. The parent authenticates nothing. \
         Cost: none.",
    ),
    (
        "credential.helper",
        "",
        "Empty resets the helper list. The parent authenticates nothing. \
         Cost: none.",
    ),
    (
        "protocol.allow",
        "never",
        "Default only: the repository's own protocol.<name>.allow beats it, \
         so GIT_ALLOW_PROTOCOL (NO_PROTOCOL) is the guard, not this. Kept so \
         a caller that drops the env var still starts from no transport. \
         Cost: none.",
    ),
    (
        "uploadpack.packObjectsHook",
        "",
        "Server side only. Cost: none.",
    ),
    (
        "gpg.program",
        "false",
        "The parent verifies no signatures. Cost: none. NOTE detect.rs reads \
         commit.gpgsign, which is a config read, not a gpg invocation.",
    ),
    (
        "submodule.recurse",
        "false",
        "Submodule configs are not scanned by repo_defines_content_filter; \
         recursing into a submodule during status/diff could execute a \
         submodule's filter outside the sandbox. Cost: parent-side status/diff \
         does not recurse into submodules.",
    ),
    (
        "diff.ignoreSubmodules",
        "all",
        "Even with submodule.recurse=false, git status and git diff inspect \
         initialized submodules to compute dirtiness, which can run a \
         submodule's filter.*.clean outside the sandbox. A per-submodule \
         ignore setting beats this key, so insert_hardening_flags passes it \
         as a flag too. Cost: submodule \
         dirtiness is omitted from parent-side status/diff.",
    ),
    (
        "diff.autoRefreshIndex",
        "false",
        "Keeps git diff from rewriting the index of the user's repository when \
         only a file's timestamp changed. Cost: such a file is compared again \
         on the next diff, and diff --quiet may report it as changed, so \
         callers read the --numstat output instead.",
    ),
    (
        "status.submodulesummary",
        "0",
        "Prevents git status from running submodule summary queries in \
         initialized submodules. Cost: none (parent-side status uses \
         --porcelain).",
    ),
];

/// Global flags that take their value as a **separate** token, and are therefore
/// refused outright.
///
/// [`subcommand`] finds the subcommand as the first argument without a leading
/// `-`. With `-C dir diff` it would return `dir`, and [`insert_hardening_flags`]
/// would then add no `--no-textconv` / `--no-ext-diff` — hardening silently
/// absent. The refusal still fails closed (an unrecognised token is treated as
/// content-reading), and no cplt call site passes these, so forbidding them is
/// cheaper and more fail-closed than teaching the parser to consume values.
/// `-c` is refused for the same reason plus a second one: config overrides
/// belong in [`CONFIG_OVERRIDES`], where they are reviewed, not at call sites.
pub(crate) const VALUE_TAKING_GLOBALS: &[&str] = &[
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    // Both take a separate-token value in git 2.55. `--attr-source evil diff`
    // would make `subcommand()` return "evil", silently skipping the diff-flag
    // insertion — the exact mis-parse this refusal exists to prevent. And
    // `--config-env` can override CONFIG_OVERRIDES, since later config
    // parameters win.
    "--config-env",
    "--attr-source",
];

fn is_refused_leading_global(arg: &str) -> bool {
    VALUE_TAKING_GLOBALS.contains(&arg)
        || (!arg.starts_with("--") && (arg.starts_with("-c") || arg.starts_with("-C")))
        || arg.starts_with("--super-prefix=")
        || arg.starts_with("--config-env=")
        || arg.starts_with("--attr-source=")
}

/// Subcommands that provably never read working-tree file **content**, and so
/// can never reach a `.gitattributes` filter or diff driver.
///
/// Everything not on this list is treated as content-reading and gated by
/// [`repo_defines_content_filter`]. The list is an allowlist on purpose: adding
/// a new subcommand fails closed rather than silently inheriting an exemption.
const CONTENT_FREE_SUBCOMMANDS: &[&str] = &[
    "ls-tree",
    "rev-parse",
    "cat-file",
    "config",
    "remote",
    "ls-remote",
    "symbolic-ref",
    "show-ref",
    "check-ref-format",
    "update-ref",
];

/// Inherited environment variables that would undo [`CONFIG_OVERRIDES`] or
/// retarget the query, cleared from every parent-side invocation.
///
/// `GIT_*` is swept wholesale in [`harden`] as well; this named list exists so
/// the clearing is recorded on the `Command` even when the variable is absent
/// from the current environment, which is what makes it testable.
const GIT_ENV_CLEARED: &[&str] = &[
    // Retarget which repository is queried.
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_CEILING_DIRECTORIES",
    // Re-inject config, and therefore re-inject the executable keys.
    "GIT_CONFIG",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_COUNT",
    // Name a program directly, bypassing the config layer entirely.
    "GIT_EXTERNAL_DIFF",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_PAGER",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "GIT_ASKPASS",
    "GIT_PROXY_COMMAND",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_ATTR_SOURCE",
    // Swap the git helper programs (`git-remote-https` and friends).
    "GIT_EXEC_PATH",
];

/// Remove every `GIT_*` variable from `cmd`: the named list unconditionally,
/// so the removal is assertable, plus a sweep of whatever else is set.
///
/// Public for spawns that are not git but run git, such as `gh repo clone`.
/// Removes rather than blanks `GIT_CONFIG_GLOBAL`, so the user's own global
/// config (and gh's credential helper in it) still applies.
pub fn clear_git_env(cmd: &mut Command) {
    for name in GIT_ENV_CLEARED {
        cmd.env_remove(name);
    }
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(key);
        }
    }
}

#[cfg(test)]
thread_local! {
    static HARDENED_COMMANDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Environment applied to every parent-side git invocation.
///
/// Deliberately **not** set here: `GIT_CONFIG_GLOBAL=/dev/null`. cplt reads the
/// user's global config on purpose — `discover::git_hooks_path` reads
/// `core.hooksPath` and `detect` reads `commit.gpgsign`, both to decide what the
/// sandbox must allow. Blanking global config would silently break sandbox path
/// detection for every hooks user, and buys nothing: the threat is the
/// *repository's* config, not the user's. The sandbox grants `~/.gitconfig`
/// and `~/.config/git/config` read-only (`sandbox_policy::HOME_CONFIG_FILES`),
/// and `-c` beats global config as well.
fn harden(cmd: &mut Command) {
    #[cfg(test)]
    HARDENED_COMMANDS.with(|n| n.set(n.get() + 1));

    // Only the helper allowlist: no inherited GIT_* (same reasoning as
    // `gh_proxy::detect_current_repo`) and no token from the user's shell.
    crate::clean_env::helper_env(cmd);
    distrust_repo_config(cmd);
}

/// Treat the repository's own git config as untrusted input for `cmd`.
///
/// For a parent-side git that runs in, or on, a repository the agent can
/// write. It sets the environment below and prepends `--no-pager` and the
/// [`CONFIG_OVERRIDES`], so it must be applied before the subcommand is added.
/// It does not clear the inherited environment; [`command`] does that first,
/// and a caller that keeps some `GIT_*` on purpose must vet them itself.
///
/// A call that needs the network sets `GIT_ALLOW_PROTOCOL` to the protocols
/// it uses after this, and never lets the repository's config name the
/// remote: see `gh_proxy::ls_remote_default_branch`, which runs from `/` on a
/// URL.
pub fn distrust_repo_config(cmd: &mut Command) {
    cmd
        // Skip /etc/gitconfig. Matches the sandboxed child's hardening
        // (`sandbox_policy::HARDENING_ENV_VARS`). Cost: a site-wide
        // /etc/gitconfig is ignored for cplt's own queries.
        .env("GIT_CONFIG_NOSYSTEM", "1")
        // Skip /etc/gitattributes, which can name diff/filter drivers.
        .env("GIT_ATTR_NOSYSTEM", "1")
        // Never block on a credential prompt — the parent has no business
        // prompting, and a hung git would hang cplt.
        .env("GIT_TERMINAL_PROMPT", "0")
        // Generalizes the `--no-optional-locks` that audit.rs passed by hand to
        // every site: read-only queries never take the index lock.
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null());
    refuse_transport(cmd);
    // Every caller pipes stdout, so no pager would start; this makes it
    // independent of that, `pager.<cmd>` included.
    cmd.arg("--no-pager");
    for (key, value, _) in CONFIG_OVERRIDES {
        cmd.arg("-c").arg(format!("{key}={value}"));
    }
}

/// No lazy fetch and no transport for `cmd`: the part of
/// [`distrust_repo_config`] that changes no config value the git gate reads.
/// It adds `-c` arguments, so apply it before the subcommand.
///
/// For a parent-side query that must read the repository's config exactly as
/// the sandboxed git will see it, such as the git guard's launch facts, and so
/// cannot take the [`CONFIG_OVERRIDES`]. Such a query must not run anything
/// that could reach the program-naming keys those override.
pub fn refuse_transport(cmd: &mut Command) {
    cmd
        // A partial clone fetches a missing object from its promisor remote,
        // running whatever `remote.<r>.uploadpack` or an `ext::` URL names.
        // See "Lazy fetches" above. Git 2.44 and later.
        .env("GIT_NO_LAZY_FETCH", "1")
        // No transport: the lazy-fetch guard for git before 2.44, and for
        // any other fetch the repository's config could start. Wins over
        // `protocol.<name>.allow` in that config. See [`NO_PROTOCOL`].
        .env("GIT_ALLOW_PROTOCOL", NO_PROTOCOL)
        .env("GIT_PROTOCOL_FROM_USER", "0");
    // `remote.<r>.vcs=/` names the one helper the allowlist passes, and git
    // runs it as `git remote-/`. No `git-remote-/` file can exist, but git
    // then tries an alias: `[alias "remote-/"] command = !cmd` directly, or
    // `help.autocorrect` turning the unknown `remote-/` into a near alias such
    // as `alias.remote-a`. Both run `cmd` in the parent. Command-scope `-c`
    // beats repository config and reaches the `git remote-/` child through
    // `GIT_CONFIG_PARAMETERS`. The empty `alias.remote-/.command` alone stops
    // both (`expansion of alias 'remote-/' failed; '' is not a git
    // command`); `help.autocorrect=0` covers a git ever autocorrecting past a
    // failed alias; on a git without subsection aliases it may be the only guard. Neither key is one the git gate reads, so the
    // guard's launch queries take them too. An old-style `alias.remote-/` is
    // not a valid key.
    for (key, value) in HELPER_LOOKUP_OVERRIDES {
        cmd.arg("-c").arg(format!("{key}={value}"));
    }
    // `PATH` is deliberately the caller's; the content filters git would
    // look up on it are turned off by [`neutralise_filters`]. With no transport allowed, git
    // starts no `git-remote-<helper>` from it. The
    // calls that allow a transport (`gh_proxy::ls_remote_default_branch`,
    // the clone fallback in main.rs) pin `PATH` themselves.
}

/// Turn off every content filter `cmd` would see, whatever config defines it.
///
/// A filter's command (`filter.lfs.process = git-lfs filter-process`) is
/// resolved through `PATH`, and `PATH` may hold a directory the agent can
/// write ahead of the real one, so a parent-side git that reads or writes
/// working-tree content could run a planted program outside the sandbox. An
/// empty `process`/`clean`/`smudge` with `required=false` makes git pass
/// content through unchanged (checked on git 2.54 and 2.56). Cost: the audit
/// sees LFS-tracked files as pointer changes.
///
/// The names come from `git config --includes --name-only --get-regexp`
/// run as `cmd` itself would be: same program, environment, working
/// directory and the first `leading` arguments (everything before the
/// subcommand). So global, XDG, `include.path` and `includeIf` files are all
/// seen exactly as the real command sees them. Repository-defined names are
/// neutralised too; [`content_filter_probe`] still refuses those.
///
/// Call it on the fully built command, right before it runs: a change to its
/// environment or working directory afterwards would make the listing stale.
/// Never cached for the same reason: `includeIf "onbranch:"` depends on
/// `HEAD`, which the agent moves.
///
/// Set through `GIT_CONFIG_COUNT`, appended to any entries already on `cmd`,
/// not `-c`: `-c` splits at the first `=`, and a subsection name may hold one.
///
/// Fails closed: if the listing cannot be read, the caller must not run `cmd`.
pub fn neutralise_filters(cmd: &mut Command, leading: usize) -> std::io::Result<()> {
    let names = filter_names_for(cmd, leading)?;
    append_config(cmd, &filter_overrides(&names));
    Ok(())
}

fn filter_overrides(names: &[String]) -> Vec<(String, String)> {
    names
        .iter()
        .flat_map(|name| {
            [
                ("process", ""),
                ("clean", ""),
                ("smudge", ""),
                ("required", "false"),
            ]
            .map(|(key, value)| (format!("filter.{name}.{key}"), value.to_owned()))
        })
        .collect()
}

/// Append `pairs` to the `GIT_CONFIG_COUNT` entries already set on `cmd`.
pub fn append_config(cmd: &mut Command, pairs: &[(String, String)]) {
    if pairs.is_empty() {
        return;
    }
    let start: usize = cmd
        .get_envs()
        .find(|(k, _)| *k == "GIT_CONFIG_COUNT")
        .and_then(|(_, v)| v?.to_str()?.parse().ok())
        .unwrap_or(0);
    for (i, (key, value)) in pairs.iter().enumerate() {
        cmd.env(format!("GIT_CONFIG_KEY_{}", start + i), key)
            .env(format!("GIT_CONFIG_VALUE_{}", start + i), value);
    }
    cmd.env("GIT_CONFIG_COUNT", (start + pairs.len()).to_string());
}

/// The filter names git would see for `cmd`.
#[allow(clippy::disallowed_methods)] // `cmd`'s own program, already resolved
fn filter_names_for(cmd: &Command, leading: usize) -> std::io::Result<Vec<String>> {
    let mut list = Command::new(cmd.get_program());
    list.env_clear();
    for (k, v) in cmd.get_envs() {
        if let Some(v) = v {
            list.env(k, v);
        }
    }
    if let Some(dir) = cmd.get_current_dir() {
        list.current_dir(dir);
    }
    list.args(cmd.get_args().take(leading))
        .args([
            "config",
            "--includes",
            "--name-only",
            "-z",
            "--get-regexp",
            r"^filter\.",
        ])
        .stdin(Stdio::null());
    let out = output_bounded(confine(list)?, GIT_TIMEOUT).map_err(|e| {
        std::io::Error::new(e.kind(), format!("could not list git content filters: {e}"))
    })?;
    // `--get-regexp` exits 1 when nothing matches.
    let names = match out.status.code() {
        Some(0) => parse_filter_names(&String::from_utf8_lossy(&out.stdout)),
        Some(1) if out.stdout.is_empty() => Vec::new(),
        _ => {
            return Err(std::io::Error::other(format!(
                "could not list git content filters: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
    };
    Ok(names)
}

/// `filter.<name>.<key>` NUL-separated keys to the distinct `<name>`s. The
/// name may hold dots, so the key is the part after the last one.
fn parse_filter_names(keys: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for key in keys.split('\0') {
        if let Some((name, _)) = key
            .strip_prefix("filter.")
            .and_then(|rest| rest.rsplit_once('.'))
            && !names.iter().any(|n| n == name)
        {
            names.push(name.to_owned());
        }
    }
    names
}

/// The `-c` overrides [`refuse_transport`] adds. See there.
pub const HELPER_LOOKUP_OVERRIDES: &[(&str, &str)] =
    &[("help.autocorrect", "0"), ("alias.remote-/.command", "")];

/// The `GIT_ALLOW_PROTOCOL` value that allows no transport.
///
/// Not the empty string: git splits an empty value into a list holding one
/// empty name, and a `::<url>` URL asks for the remote helper named `""`, so
/// it passes and git runs `git-remote-` from `PATH` (git 2.56.1: `fatal:
/// remote helper '' aborted session`). `/` is no URL scheme and no `::`
/// helper name, so no transport passes (`fatal: transport '' not allowed`).
/// The one thing it does name is `remote.<r>.vcs=/`: git then runs `git
/// remote-/`, which finds no program but would fall through to an alias,
/// so [`refuse_transport`] also neutralises `help.autocorrect` and
/// `alias.remote-/`.
pub const NO_PROTOCOL: &str = "/";

/// Broker checkout and raw blob verification: reads only private
/// administration. Do not route this through command(): its content-filter
/// probe would discover an ambient repository. No common config, global
/// config, hooks or transport may enter this command.
///
/// Not [`confine`]d (see [`MAY_START_PROGRAMS`]): the caller must run it under
/// the session's sandbox.
///
/// `finish` sets the working directory and adds the subcommand; the filter
/// listing runs after it, on the finished command (`read-tree -u` runs smudge
/// filters, a blob check clean filters).
#[allow(clippy::disallowed_methods)] // trusted_git resolves outside agent-writable paths
pub(crate) fn private_data_command(
    private: &Path,
    worktree: &Path,
    finish: impl FnOnce(&mut Command),
) -> Result<Command, String> {
    let mut cmd = Command::new(trusted_git().ok_or("no trusted git binary")?);
    harden(&mut cmd);
    // `harden` already refuses lazy fetches and every transport.
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .arg("--git-dir")
        .arg(private)
        .arg("--work-tree")
        .arg(worktree);
    let leading = cmd.get_args().count();
    finish(&mut cmd);
    neutralise_filters(&mut cmd, leading).map_err(|e| e.to_string())?;
    Ok(cmd)
}

/// The tokens **before** the subcommand — the only position a git global flag
/// can occupy.
///
/// Position matters: `--git-dir` is a global flag *and* a `rev-parse` query
/// (`rev-parse --git-dir`, which cplt runs), and `-C` is a global flag *and* a
/// `diff` copy-detection flag. Scanning the whole argument list would refuse
/// both legitimate uses.
fn leading_globals<'a, 'b>(args: &'a [&'b str]) -> &'a [&'b str] {
    match args.iter().position(|a| !a.starts_with('-')) {
        Some(i) => &args[..i],
        None => args,
    }
}

/// The subcommand in `args` — the first argument that is not a global flag.
fn subcommand<'a>(args: &[&'a str]) -> Option<&'a str> {
    args.iter()
        .find(|a| !a.starts_with('-'))
        .copied()
        // `-c key=value` and `--git-dir=x` take their value in the same token,
        // so a leading `-` is enough to skip them. `-C <dir>` is not used by
        // any cplt call site; if it ever is, the value would be misread as the
        // subcommand and fail closed (treated as content-reading).
        .filter(|s| !s.is_empty())
}

/// True when the subcommand may read working-tree file content, and therefore
/// may run a `.gitattributes`-selected filter or diff driver.
fn reads_worktree_content(args: &[&str]) -> bool {
    match subcommand(args) {
        // Plain `ls-files` lists the index and never refreshes it, so no
        // filter runs. Options that stat or compare the worktree do not
        // get the exemption.
        Some("ls-files") => args.iter().any(|a| match a.strip_prefix("--") {
            Some(long) => ["modified", "others", "deleted", "killed", "debug", "eol"]
                .iter()
                .any(|f| long.starts_with(f)),
            // Combined short flags (`-om`) count too.
            None => a
                .strip_prefix('-')
                .is_some_and(|short| short.contains(['m', 'o', 'd', 'k'])),
        }),
        // `cat-file` reads blobs, but these options run filters or textconv.
        Some("cat-file") => args.iter().any(|a| {
            ["--filters", "--textconv", "--path"]
                .iter()
                .any(|f| a.starts_with(f))
        }),
        Some(sub) => !CONTENT_FREE_SUBCOMMANDS.contains(&sub),
        // No subcommand at all (`git --version`): nothing to read. Still
        // treated as content-reading — fail closed, cost is one config read.
        None => true,
    }
}

/// Insert the hardening flags **immediately after** a `diff` or `status`
/// subcommand.
///
/// `git diff` resolves `diff.<driver>.textconv` and `diff.<driver>.command`
/// through `.gitattributes`. Neither has a fixed key name, so these flags are
/// the only handle. Cost of `--no-textconv`: a binary file with a textconv
/// driver is counted as binary (rendered `(binary)` in the audit) rather than
/// as converted text lines — the file is still reported as changed.
///
/// `--ignore-submodules=all` repeats the `diff.ignoreSubmodules` override as a
/// flag, because a per-submodule `ignore` setting beats that config key but
/// not the command line. git takes the last one, so a caller's own
/// `--ignore-submodules=<mode>` still wins.
///
/// Position is load-bearing: appending them would put them after any `--`
/// pathspec separator, where git reads them as **pathspecs** and silently
/// applies no hardening at all.
fn insert_hardening_flags<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let sub = subcommand(args);
    let flags: &[&str] = match sub {
        Some("diff") => &["--no-textconv", "--no-ext-diff", "--ignore-submodules=all"],
        Some("status") => &["--ignore-submodules=all"],
        _ => &[],
    };
    let mut out: Vec<&str> = Vec::with_capacity(args.len() + flags.len());
    let mut inserted = false;
    for arg in args {
        out.push(arg);
        if !inserted && Some(*arg) == sub {
            out.extend(flags);
            inserted = true;
        }
    }
    out
}

/// Build a hardened `git` command for `project_dir`.
///
/// The command cannot start another program (see [`confine`]).
///
/// Returns `None` when the repository's own config defines a content filter and
/// `args` names a subcommand that would run it. Callers treat `None` exactly
/// like a failed git invocation, which is already an honest "could not verify"
/// outcome.
///
/// Pass `Path::new(".")` for the call sites that intentionally query the
/// process working directory rather than a specific project.
#[must_use]
#[allow(clippy::disallowed_methods)] // the sanctioned path itself: trusted_git() is what every other site routes through
pub fn command(project_dir: &Path, args: &[&str]) -> Option<Command> {
    warn_unbuilt(build_confined(project_dir, args, |_| {}))
}

/// [`command`] without [`confine`]: only for a call that [`MAY_START_PROGRAMS`]
/// lists.
#[must_use]
pub fn unconfined_command(project_dir: &Path, args: &[&str]) -> Option<Command> {
    warn_unbuilt(build(project_dir, args, |_| {}))
}

fn warn_unbuilt(built: Result<Command, GitOutputError>) -> Option<Command> {
    match built {
        Ok(cmd) => Some(cmd),
        Err(GitOutputError::Io(e)) => {
            crate::ui::warn(&format!("skipping a git query: {e}"));
            None
        }
        Err(GitOutputError::Refused) => None,
    }
}

/// [`command`], with `finish` applied to the built command before the
/// content-filter listing, for a caller that must change its environment.
/// The error says why no command was built.
pub fn command_with(
    project_dir: &Path,
    args: &[&str],
    finish: impl FnOnce(&mut Command),
) -> Result<Command, String> {
    build_confined(project_dir, args, finish).map_err(unbuilt_reason)
}

/// [`command_with`] without [`confine`]: only for a call that
/// [`MAY_START_PROGRAMS`] lists.
pub(crate) fn unconfined_command_with(
    project_dir: &Path,
    args: &[&str],
    finish: impl FnOnce(&mut Command),
) -> Result<Command, String> {
    build(project_dir, args, finish).map_err(unbuilt_reason)
}

fn unbuilt_reason(e: GitOutputError) -> String {
    match e {
        GitOutputError::Io(e) => e.to_string(),
        GitOutputError::Refused => {
            "git query refused (see the warning above), or no trusted git binary".into()
        }
    }
}

fn build_confined(
    project_dir: &Path,
    args: &[&str],
    finish: impl FnOnce(&mut Command),
) -> Result<Command, GitOutputError> {
    confine(build(project_dir, args, finish)?).map_err(GitOutputError::Io)
}

/// [`command`], telling a refusal from a failed filter listing, which
/// [`try_output`] reports as an I/O error like a timed-out git.
#[allow(clippy::disallowed_methods)] // the sanctioned path itself
fn build(
    project_dir: &Path,
    args: &[&str],
    finish: impl FnOnce(&mut Command),
) -> Result<Command, GitOutputError> {
    if leading_globals(args)
        .iter()
        .any(|a| is_refused_leading_global(a))
    {
        // Never silent: this branch is unreachable for every current call
        // site, so reaching it means someone added one and needs to know the
        // call was refused rather than quietly degraded.
        crate::ui::warn(&format!(
            "refusing git invocation with a value-taking global flag: {args:?}. \
             Put config overrides in git::CONFIG_OVERRIDES instead."
        ));
        return Err(GitOutputError::Refused);
    }
    if reads_worktree_content(args) {
        match content_filter_probe(project_dir).map_err(GitOutputError::Io)? {
            Some(false) => {}
            Some(true) => {
                warn_refused_once();
                return Err(GitOutputError::Refused);
            }
            None => {
                crate::ui::warn(&probe_timeout_message(project_dir));
                return Err(GitOutputError::Refused);
            }
        }
    }
    let mut cmd = Command::new(trusted_git().ok_or(GitOutputError::Refused)?);
    harden(&mut cmd);
    let args = insert_hardening_flags(args);
    let (globals, rest) = args.split_at(leading_globals(&args).len());
    cmd.args(globals).current_dir(project_dir);
    let leading = cmd.get_args().count();
    cmd.args(rest);
    finish(&mut cmd);
    // Listed on the finished command, and only when it can reach content:
    // one spawn per such query, none for the launch's config reads.
    if !rest.is_empty() && reads_worktree_content(&args) {
        neutralise_filters(&mut cmd, leading).map_err(GitOutputError::Io)?;
    }
    Ok(cmd)
}

/// Parent-side git that [`confine`] does not cover, as (file, call sites, why).
/// `every_unconfined_git_is_listed` fails for a site that is not here.
pub const MAY_START_PROGRAMS: &[(&str, usize, &str)] = &[
    (
        "gh_proxy.rs",
        1,
        "`ls-remote` asks a remote for its default branch, and git speaks HTTPS \
         through a separate `git-remote-https`. Runs in `/` on a URL cplt has \
         checked, over http(s) only, with PATH pinned to TRUSTED_BIN_DIRS.",
    ),
    (
        "main.rs",
        1,
        "`clone` starts `git-remote-https` and `index-pack`. Runs beside the \
         project on a github.com URL cplt built, over https only, with PATH \
         pinned to TRUSTED_BIN_DIRS.",
    ),
    (
        "worktree_broker.rs",
        4,
        "Request-time git of the worktree broker, all of it passed to \
         `sandbox_git`, which applies the session's own sandbox. `status` with \
         submodules needs a child process there.",
    ),
];

#[cfg(test)]
thread_local! {
    // Test seam: make `confine` fail on this thread.
    pub(crate) static FAIL_CONFINE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Stop `cmd` from starting any other program when it runs.
///
/// Apply it last: on macOS as root it returns a new command that wraps `cmd`
/// and keeps only its program, arguments, environment and directory. Set
/// stdin, stdout and stderr on the result.
///
/// Fails closed. An error means the rule cannot be applied here, and `cmd`
/// must not run without it.
pub fn confine(cmd: Command) -> std::io::Result<Command> {
    #[cfg(test)]
    if FAIL_CONFINE.with(std::cell::Cell::get) {
        return Err(cannot_confine("forced by a test"));
    }
    confine_here(cmd).map_err(cannot_confine)
}

/// Starts the error of a git that [`confine`] refused, so that a caller holding
/// only the text does not report "not a repository".
pub const NOT_RUN: &str = "cannot stop git from starting other programs, so it was not run";

fn cannot_confine(why: impl std::fmt::Display) -> std::io::Error {
    let e = format!("{NOT_RUN}: {why}");
    // Many callers only see "no answer", so say why here, once.
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| crate::ui::warn(&e));
    std::io::Error::other(e)
}

/// `RLIMIT_NPROC` 0: `fork` and `posix_spawn` fail with `EAGAIN`, threads and
/// `exec` work, and it can be set inside another sandbox. The kernel ignores it
/// for root, which gets [`confine_as_root`] instead.
#[cfg(target_os = "macos")]
fn confine_here(cmd: Command) -> Result<Command, String> {
    // SAFETY: neither call has preconditions.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    confine_for(cmd, uid, euid)
}

#[cfg(target_os = "macos")]
fn confine_for(mut cmd: Command, uid: u32, euid: u32) -> Result<Command, String> {
    use std::os::unix::process::CommandExt as _;
    if uid == 0 || euid == 0 {
        return confine_as_root(&cmd);
    }
    // SAFETY: `setrlimit` is a plain syscall on a stack value, safe after fork.
    unsafe {
        cmd.pre_exec(|| {
            let none = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_NPROC, &raw const none) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(cmd)
}

#[cfg(target_os = "macos")]
const NO_FORK_PROFILE: &str = "(version 1)(allow default)(deny process-fork)";

/// The same rule as a `sandbox-exec` profile, which also holds for root.
///
/// `sandbox-exec` reports its own failure as exit code 71 of a child that did
/// start, which a caller would read as git's answer. So it is tried once with
/// `/usr/bin/true` first; it fails when cplt itself runs inside a sandbox.
#[cfg(target_os = "macos")]
fn confine_as_root(cmd: &Command) -> Result<Command, String> {
    static PROBE: OnceLock<Result<(), String>> = OnceLock::new();
    PROBE
        .get_or_init(|| probe_profile(NO_FORK_PROFILE))
        .clone()?;
    Ok(wrap_in_sandbox_exec(NO_FORK_PROFILE, cmd))
}

#[cfg(target_os = "macos")]
#[allow(clippy::disallowed_methods)] // absolute system path
fn probe_profile(profile: &str) -> Result<(), String> {
    let probe = wrap_in_sandbox_exec(profile, &Command::new("/usr/bin/true"));
    let out = output_bounded(probe, GIT_TIMEOUT).map_err(|e| format!("sandbox-exec: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    Err(format!(
        "sandbox-exec ({}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    ))
}

/// `cmd` under `sandbox-exec -p profile`, with only the helper env plus what
/// `cmd` set itself: never the user's full environment.
#[cfg(target_os = "macos")]
#[allow(clippy::disallowed_methods)] // absolute system path
pub(crate) fn wrap_in_sandbox_exec(profile: &str, cmd: &Command) -> Command {
    let mut wrapped = Command::new("/usr/bin/sandbox-exec");
    crate::clean_env::helper_env(&mut wrapped);
    wrapped
        .args(["-p", profile])
        .arg(cmd.get_program())
        .args(cmd.get_args());
    for (key, value) in cmd.get_envs() {
        if let Some(value) = value {
            wrapped.env(key, value);
        } else {
            wrapped.env_remove(key);
        }
    }
    if let Some(dir) = cmd.get_current_dir() {
        wrapped.current_dir(dir);
    }
    wrapped.stdin(Stdio::null());
    wrapped
}

/// A seccomp filter, built here and installed between fork and exec. It is
/// first installed on a short-lived thread: a failure in `pre_exec` reaches the
/// caller as a bare errno, and this way it carries the reason.
#[cfg(target_os = "linux")]
fn confine_here(mut cmd: Command) -> Result<Command, String> {
    use crate::sandbox::landlock_mod::{apply_no_child_filter, build_no_child_filter};
    use std::os::unix::process::CommandExt as _;
    let filter = build_no_child_filter();
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .spawn_scoped(s, || apply_no_child_filter(&filter))
            .and_then(|t| {
                t.join()
                    .unwrap_or_else(|_| Err(std::io::Error::other("probe thread panicked")))
            })
    })
    .map_err(|e| format!("seccomp filter: {e}"))?;
    // SAFETY: two `prctl` calls on a filter allocated above, safe after fork.
    unsafe {
        cmd.pre_exec(move || apply_no_child_filter(&filter));
    }
    Ok(cmd)
}

/// Upper bound on any parent-side `git` invocation that reads repository files
/// or configuration. Matches `audit::GIT_TIMEOUT`.
pub const GIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a pipe may keep delivering bytes once the child has exited. A
/// descendant that goes on writing to it must not hang us.
const READ_GRACE: std::time::Duration = std::time::Duration::from_millis(500);

/// Read `pipe` until it closes or, once `exited` is set, until it is empty.
///
/// What a child wrote is in the pipe by the time it has exited, so an empty
/// pipe is then the end of its output. End of file may come much later: a
/// process that inherited the write end keeps it open.
fn drain(
    mut pipe: impl std::io::Read + std::os::fd::AsRawFd,
    exited: &std::sync::atomic::AtomicBool,
) -> std::io::Result<Vec<u8>> {
    use std::io::{Error, ErrorKind};
    let fd = pipe.as_raw_fd();
    // SAFETY: fcntl on a descriptor `pipe` owns for the whole call.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    // SAFETY: as above.
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(Error::last_os_error());
    }
    let mut out = Vec::new();
    let mut chunk = [0; 16 * 1024];
    let mut deadline = None;
    loop {
        // Before the read: an empty pipe is the end only if git had already
        // exited when it was found empty.
        let done = exited.load(std::sync::atomic::Ordering::Acquire);
        match pipe.read(&mut chunk) {
            Ok(0) => return Ok(out),
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if done {
                    return Ok(out);
                }
                let mut wait = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: one valid pollfd. Wakes on data and on close; the
                // limit is how soon `exited` is noticed on a held pipe.
                unsafe { libc::poll(&raw mut wait, 1, 10) };
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
        if done {
            let now = std::time::Instant::now();
            if now > *deadline.get_or_insert(now + READ_GRACE) {
                return Err(Error::new(ErrorKind::TimedOut, "timed out draining git"));
            }
        }
    }
}

/// Run `cmd` to completion, killing and reaping it if it outlives `timeout`.
///
/// Stdout and stderr are drained concurrently on helper threads so a chatty
/// command cannot fill a pipe buffer and deadlock while waiting, and stdin is
/// `/dev/null` so a prompt can never block on the terminal.
///
/// `Ok` means the child exited by itself and its output is complete. On timeout
/// it is SIGKILLed and reaped (no zombie) and an `ErrorKind::TimedOut` error is
/// returned; a child that a signal ended is an error too, never a status.
pub fn output_bounded(
    mut cmd: Command,
    timeout: std::time::Duration,
) -> std::io::Result<std::process::Output> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "missing child output pipe",
        ));
    };
    let exited = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = exited.clone();
    let stdout = std::thread::spawn(move || drain(stdout, &flag));
    let flag = exited.clone();
    let stderr = std::thread::spawn(move || drain(stderr, &flag));

    let status = crate::audit::wait_timeout(&mut child, timeout);
    // Set on a timeout too, so the readers end.
    exited.store(true, std::sync::atomic::Ordering::Release);
    let read = |reader: std::thread::JoinHandle<std::io::Result<Vec<u8>>>| {
        reader
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("git output reader panicked")))
    };
    let (stdout, stderr) = (read(stdout), read(stderr));
    let Some(status) = status else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("git timed out after {timeout:?}"),
        ));
    };
    if status.code().is_none() {
        return Err(std::io::Error::other(format!("git was killed ({status})")));
    }
    Ok(std::process::Output {
        status,
        stdout: stdout?,
        stderr: stderr?,
    })
}

/// Failure mode of [`try_output`] before a child `git` process exits normally.
#[derive(Debug)]
pub enum GitOutputError {
    /// [`command`] refused the invocation (no trusted `git`, a disallowed
    /// global flag, or a content filter / timed-out config probe).
    Refused,
    /// Spawning, waiting for, or draining `git` failed (including
    /// [`std::io::ErrorKind::TimedOut`] when the child was killed and reaped).
    Io(std::io::Error),
}

impl std::fmt::Display for GitOutputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused => f.write_str("git invocation refused"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for GitOutputError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Refused => None,
            Self::Io(e) => Some(e),
        }
    }
}

/// Build and run a hardened `git` command in `project_dir`, bounded by
/// [`GIT_TIMEOUT`].
///
/// Unlike [`output`], distinguishes refusal and spawn/timeout failures from a
/// child process that ran and exited (even non-zero). Security-critical callers
/// that must not treat a timeout the same as "absent" (for example reading
/// `HEAD:.cplt.toml`) should use this.
pub fn try_output(
    project_dir: &Path,
    args: &[&str],
) -> Result<std::process::Output, GitOutputError> {
    let cmd = build_confined(project_dir, args, |_| {})?;
    output_bounded(cmd, GIT_TIMEOUT).map_err(GitOutputError::Io)
}

/// Build and run a hardened `git` command in `project_dir`, bounded by
/// [`GIT_TIMEOUT`].
///
/// Returns `None` when [`command`] refuses the invocation, when spawning or
/// waiting fails, or when `git` outlives [`GIT_TIMEOUT`] (the child is
/// killed and reaped).
#[must_use]
pub fn output(project_dir: &Path, args: &[&str]) -> Option<std::process::Output> {
    try_output(project_dir, args).ok()
}

/// The toplevel of the git repository containing `dir`, not canonicalized.
///
/// `Err` carries the first nonempty line of git's stderr, or the spawn/timeout
/// error, so the caller can say *why* detection failed. `Err(None)` means git
/// gave no reason (no trusted git, or a refused invocation).
///
/// Hardened like every other call: `dir` may be inside a hostile repo.
pub fn project_root(dir: &Path) -> Result<PathBuf, Option<String>> {
    let cmd =
        build_confined(dir, &["rev-parse", "--show-toplevel"], |_| {}).map_err(|e| match e {
            GitOutputError::Io(e) => Some(e.to_string()),
            GitOutputError::Refused => None,
        })?;
    let output = output_bounded(cmd, GIT_TIMEOUT).map_err(|e| Some(e.to_string()))?;
    if output.status.success() {
        let path = String::from_utf8(output.stdout).map_err(|_| None)?;
        return Ok(PathBuf::from(path.trim()));
    }
    Err(String::from_utf8_lossy(&output.stderr)
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(str::to_owned))
}

/// True when the repository at `project_dir` defines a content filter in its
/// **own** (`local` or `worktree` scope) config.
///
/// `git config --list` is itself run through the hardened path, and `config` is
/// on [`CONTENT_FREE_SUBCOMMANDS`], so this does not recurse.
///
/// `--includes` is load-bearing: local config may `include.path` a file that
/// defines the filter, and git honours it when running `status` — a listing
/// without `--includes` would miss it and fail *open*.
///
/// Returns `false` when git cannot answer (not a repo, git missing): there is
/// no repo config to fear in that case, and the caller's own git call will fail
/// on its own terms.
#[must_use]
pub fn repo_defines_content_filter(project_dir: &Path) -> bool {
    content_filter_probe(project_dir)
        .ok()
        .flatten()
        .unwrap_or(true)
}

/// The directory can be agent-named: escape it before it reaches the terminal.
fn probe_timeout_message(dir: &Path) -> String {
    format!(
        "git config probe did not finish (limit {}s); refusing to run git in {}",
        CONFIG_PROBE_TIMEOUT.as_secs(),
        crate::audit::escape_path(&dir.to_string_lossy())
    )
}

/// [`repo_defines_content_filter`], with `None` when the probe did not finish, so
/// the caller can say so instead of claiming a filter exists. `Err` when it
/// could not be [`confine`]d, so was not run.
#[allow(clippy::disallowed_methods)] // git resolved by trusted_git() immediately above
fn content_filter_probe(project_dir: &Path) -> std::io::Result<Option<bool>> {
    let Some(git) = trusted_git() else {
        return Ok(Some(false));
    };
    let mut cmd = Command::new(git);
    harden(&mut cmd);
    cmd.args(["config", "--list", "--show-scope", "--includes", "-z"])
        .current_dir(project_dir);
    // Bounded: an agent-written repo can plant a FIFO where git reads its
    // config (#963). A probe that does not finish refuses, like a found filter.
    let out = match output_bounded(confine(cmd)?, CONFIG_PROBE_TIMEOUT) {
        Ok(out) => out,
        Err(e) if did_not_finish(&e) => return Ok(None),
        Err(_) => return Ok(Some(false)),
    };
    if !out.status.success() {
        return Ok(Some(false));
    }
    // `-z` output is a flat NUL-separated stream of alternating fields:
    // scope NUL "key\nvalue" NUL scope NUL "key\nvalue" NUL ...
    // A valueless key has no newline; `split_once` yielding None handles it.
    let text = String::from_utf8_lossy(&out.stdout);
    let mut fields = text.split('\0');
    while let (Some(scope), Some(entry)) = (fields.next(), fields.next()) {
        if scope != "local" && scope != "worktree" {
            continue;
        }
        let key = entry.split_once('\n').map_or(entry, |(k, _)| k);
        if is_content_filter_key(key) {
            return Ok(Some(true));
        }
    }
    Ok(Some(false))
}

/// Whether an [`output_bounded`] error means git started but timed out or was
/// killed. Any other error means it did not start.
fn did_not_finish(e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::Other)
}

const CONFIG_PROBE_TIMEOUT: std::time::Duration = GIT_TIMEOUT;

/// `filter.<name>.clean` / `filter.<name>.process` — the two filter stages git
/// runs while comparing the working tree. `smudge` is checkout-only and cannot
/// be reached by any read-only query.
fn is_content_filter_key(key: &str) -> bool {
    let Some(rest) = key.strip_prefix("filter.") else {
        return false;
    };
    // Config keys are lowercased by git except for the subsection, which is
    // case-sensitive and may contain dots — so match on the last segment.
    matches!(
        rest.rsplit_once('.').map(|(_, last)| last),
        Some("clean" | "process")
    )
}

/// Explain the refusal once per process. Without this the user sees only an
/// unexplained "audit incomplete".
fn warn_refused_once() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        crate::ui::warn(
            "repository config defines a git content filter (filter.*.clean/process). \
             cplt is skipping working-tree git queries so the filter never runs outside \
             the sandbox. See cplt issue #210.",
        );
    });
}

#[cfg(test)]
pub(crate) mod tests {
    #[test]
    fn no_global_filters_adds_no_config() {
        #[allow(clippy::disallowed_methods)] // never spawned
        let mut cmd = Command::new("/usr/bin/true");
        append_config(&mut cmd, &filter_overrides(&[]));
        assert_eq!(cmd.get_envs().count(), 0);
    }

    #[test]
    fn filter_names_keep_dots_and_odd_characters() {
        let names =
            parse_filter_names("filter.lfs.process\0filter.lfs.required\0filter.a.b c=d.clean\0");
        assert_eq!(names, ["lfs", "a.b c=d"]);
        #[allow(clippy::disallowed_methods)] // never spawned
        let mut cmd = Command::new("/usr/bin/true");
        append_config(&mut cmd, &filter_overrides(&names));
        let env: std::collections::HashMap<_, _> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.unwrap().to_string_lossy().into_owned(),
                )
            })
            .collect();
        assert_eq!(env["GIT_CONFIG_COUNT"], "8");
        assert_eq!(env["GIT_CONFIG_KEY_5"], "filter.a.b c=d.clean");
        assert_eq!(env["GIT_CONFIG_VALUE_5"], "");
        assert_eq!(env["GIT_CONFIG_VALUE_7"], "false");
    }

    #[test]
    fn append_config_keeps_earlier_entries() {
        #[allow(clippy::disallowed_methods)] // never spawned
        let mut cmd = Command::new("/usr/bin/true");
        append_config(&mut cmd, &filter_overrides(&["lfs".to_owned()]));
        append_config(&mut cmd, &[("protocol.allow".into(), "never".into())]);
        let get = |k: &str| {
            cmd.get_envs()
                .find(|(n, _)| *n == k)
                .and_then(|(_, v)| v)
                .map(|v| v.to_string_lossy().into_owned())
        };
        assert_eq!(get("GIT_CONFIG_COUNT").as_deref(), Some("5"));
        assert_eq!(
            get("GIT_CONFIG_KEY_0").as_deref(),
            Some("filter.lfs.process")
        );
        assert_eq!(get("GIT_CONFIG_KEY_4").as_deref(), Some("protocol.allow"));
    }

    /// Parent-side git must go through [`command`], which applies the
    /// config overrides and env clearing. A raw `Command::new` naming git
    /// anywhere else in non-test code fails here unless listed: the listed
    /// sites either run inside the sandbox or read no repository config.
    #[test]
    fn no_raw_git_command_outside_git_rs() {
        const ALLOWED: &[(&str, usize)] = &[
            ("audit.rs", 2),    // cwd `/`; env cleared with `--file -`
            ("upstream.rs", 1), // gate side, inside the sandbox
        ];
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut stack = vec![src.clone()];
        let mut found: Vec<String> = Vec::new();
        while let Some(dir) = stack.pop() {
            for e in std::fs::read_dir(&dir).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                if p.extension().is_none_or(|x| x != "rs") || p.ends_with("src/git.rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&p).unwrap();
                let code = text.split("\nmod tests").next().unwrap_or("");
                let rel = p.strip_prefix(&src).unwrap().to_string_lossy().into_owned();
                let n = code
                    .lines()
                    .filter(|l| l.contains("Command::new(") && l.contains("git"))
                    .count();
                let allowed = ALLOWED.iter().find(|(f, _)| *f == rel).map_or(0, |a| a.1);
                if n != allowed {
                    found.push(format!("{rel}: {n} raw git Command(s), {allowed} allowed"));
                }
            }
        }
        assert!(
            found.is_empty(),
            "route git through git::command: {found:?}"
        );
    }

    /// Git that may start other programs is listed in [`MAY_START_PROGRAMS`].
    #[test]
    fn every_unconfined_git_is_listed() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut stack = vec![src.clone()];
        let mut found: Vec<(String, usize)> = Vec::new();
        while let Some(dir) = stack.pop() {
            for e in std::fs::read_dir(&dir).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                if p.extension().is_none_or(|x| x != "rs") || p.ends_with("src/git.rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&p).unwrap();
                let code = text.split("\nmod tests").next().unwrap_or("");
                let n = code
                    .lines()
                    .filter(|l| !l.trim_start().starts_with("//"))
                    .filter(|l| {
                        l.contains("unconfined_command") || l.contains("private_data_command")
                    })
                    .count();
                if n > 0 {
                    let rel = p.strip_prefix(&src).unwrap().to_string_lossy();
                    found.push((rel.into_owned(), n));
                }
            }
        }
        found.sort();
        let listed: Vec<(String, usize)> = MAY_START_PROGRAMS
            .iter()
            .map(|(file, n, _)| ((*file).to_owned(), *n))
            .collect();
        assert_eq!(found, listed);
    }

    use super::*;

    /// `body` with [`confine`] failing on this thread.
    pub(crate) fn without_confinement<T>(body: impl FnOnce() -> T) -> T {
        FAIL_CONFINE.set(true);
        let out = body();
        FAIL_CONFINE.set(false);
        out
    }

    /// A git command that starts `touch marker` through an alias.
    #[allow(clippy::disallowed_methods)] // a resolved `trusted_git()` path
    fn git_with_a_child(marker: &Path) -> Command {
        let mut cmd = Command::new(trusted_git().unwrap());
        cmd.args(["-c", &format!("alias.x=!touch '{}'", marker.display()), "x"])
            .current_dir("/");
        cmd
    }

    #[test]
    fn a_confined_git_starts_no_other_program() {
        if trusted_git().is_none() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("ran");
        let out = output_bounded(confine(git_with_a_child(&marker)).unwrap(), GIT_TIMEOUT).unwrap();
        assert!(!out.status.success());
        assert!(!marker.exists(), "confined git started a program");

        let out = output_bounded(git_with_a_child(&marker), GIT_TIMEOUT).unwrap();
        assert!(out.status.success() && marker.exists(), "control");
    }

    /// Git splits work on large repositories over threads, which must not fail.
    #[test]
    #[allow(clippy::disallowed_methods)] // a resolved `trusted_git()` path
    fn a_confined_git_may_use_threads() {
        let Some(git) = trusted_git() else { return };
        let dir = tempfile::tempdir().unwrap();
        for i in 0..50 {
            std::fs::write(dir.path().join(format!("f{i}")), "needle\n").unwrap();
        }
        let mut cmd = Command::new(git);
        cmd.args(["grep", "--no-index", "--threads=4", "-l", "needle"])
            .current_dir(dir.path());
        let out = output_bounded(confine(cmd).unwrap(), GIT_TIMEOUT).unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).lines().count(), 50);
    }

    /// Every way to build a parent-side git command refuses, with the reason,
    /// when the rule cannot be applied.
    #[test]
    fn a_git_that_cannot_be_confined_is_not_run() {
        if trusted_git().is_none() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        assert!(command(repo, &["init", "-q"]).unwrap().status().is_ok());
        assert!(try_output(repo, &["config", "--list"]).is_ok(), "control");
        without_confinement(|| {
            let why = "forced by a test";
            // `config` and `rev-parse` read no content, so no probe runs first.
            assert!(command(repo, &["config", "--list"]).is_none());
            let e = command_with(repo, &["config", "--list"], |_| {}).unwrap_err();
            assert!(e.contains(why), "{e}");
            let Err(GitOutputError::Io(e)) = try_output(repo, &["config", "--list"]) else {
                panic!("try_output ran git");
            };
            assert!(e.to_string().contains(why), "{e}");
            let e = project_root(repo).unwrap_err().unwrap();
            assert!(e.contains(why) && e.contains(NOT_RUN), "{e}");
            let e = content_filter_probe(repo).unwrap_err();
            assert!(e.to_string().contains(why), "{e}");
            let e = filter_names_for(&git_with_a_child(repo), 0).unwrap_err();
            assert!(e.to_string().contains(why), "{e}");
        });
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn root_on_macos_gets_the_sandbox_exec_rule() {
        if trusted_git().is_none() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("ran");
        for (uid, euid, wrapped) in [
            (0, 0, true),
            (0, 501, true),
            (501, 0, true),
            (501, 501, false),
        ] {
            let cmd = match confine_for(git_with_a_child(&marker), uid, euid) {
                Ok(cmd) => cmd,
                // Inside another sandbox the profile cannot be applied.
                Err(e) => {
                    assert!(wrapped && e.contains("sandbox-exec"), "{e}");
                    continue;
                }
            };
            assert_eq!(cmd.get_program() == "/usr/bin/sandbox-exec", wrapped);
            let out = output_bounded(cmd, GIT_TIMEOUT).unwrap();
            assert!(!out.status.success());
            assert!(!marker.exists(), "uid {uid}, euid {euid}");
        }
    }

    /// `sandbox-exec` failing is not git answering.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_profile_that_does_not_apply_is_an_error_with_its_reason() {
        let e = probe_profile("(version 1)(no-such-operation)").unwrap_err();
        assert!(e.contains("no-such-operation"), "{e}");
    }

    /// A FIFO as the repo config times the probe out (`None`), which
    /// `command` reports as a timeout, not as a content filter.
    #[test]
    fn config_probe_timeout_is_not_a_content_filter() {
        let dir = tempfile::tempdir().unwrap();
        crate::untrusted::tests::plant_fifo_git_config(dir.path());
        assert_eq!(content_filter_probe(dir.path()).unwrap(), None);
        assert!(repo_defines_content_filter(dir.path()));
        assert!(command(dir.path(), &["status"]).is_none());
    }

    /// The lookup may have to wait for `xcodebuild`, so it gets longer than git.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_xcrun_lookup_gets_longer_than_a_git_call() {
        assert_eq!(FIND_GIT.2, std::time::Duration::from_secs(60));
        assert!(FIND_GIT.2 > GIT_TIMEOUT);
    }

    /// It runs right before the session, so a hung tool must not stop the
    /// launch, and only a hung tool warns.
    #[cfg(target_os = "macos")]
    #[test]
    #[allow(clippy::disallowed_methods)] // re-runs this test binary
    fn a_lookup_that_times_out_warns_and_a_failed_one_does_not() {
        const CHILD: &str = "CPLT_LOOKUP_WARNING_CHILD";
        if std::env::var_os(CHILD).is_some() {
            renew_with(("/usr/bin/false", &[], std::time::Duration::from_secs(30)));
            renew_with(("/bin/sleep", &["30"], std::time::Duration::from_millis(300)));
            return;
        }
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "git::tests::a_lookup_that_times_out_warns_and_a_failed_one_does_not",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{err}");
        assert_eq!(
            err.matches("git may not work in this session").count(),
            1,
            "{err}"
        );
        assert!(err.contains("/usr/bin/xcrun --find git"), "{err}");
    }

    /// `output_bounded` kills and reaps a child that outlives the deadline.
    #[test]
    #[allow(clippy::disallowed_methods)] // absolute trusted system shell for timeout test
    fn output_bounded_kills_and_reaps_hung_child() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "printf '%s\\n' \"$$\" > \"$1\"; exec /bin/sleep 30",
            "_",
            pidfile.to_str().unwrap(),
        ]);
        let started = std::time::Instant::now();
        let err = output_bounded(cmd, std::time::Duration::from_millis(300))
            .expect_err("hung child must time out");
        let waited = started.elapsed();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            waited >= std::time::Duration::from_millis(300)
                && waited < std::time::Duration::from_secs(10),
            "deadline must hold: {waited:?}"
        );
        if let Ok(raw) = std::fs::read_to_string(&pidfile)
            && let Ok(pid) = raw.trim().parse::<libc::pid_t>()
        {
            // SAFETY: signal 0 only probes whether the pid still exists.
            let alive = unsafe { libc::kill(pid, 0) } == 0;
            assert!(!alive, "timed-out child must be killed and reaped");
        }
    }

    #[allow(clippy::disallowed_methods)] // absolute system shell
    fn shell(script: &str, timeout_ms: u64) -> std::io::Result<std::process::Output> {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", script]);
        output_bounded(cmd, std::time::Duration::from_millis(timeout_ms))
    }

    /// The output is complete once the child has exited, also while another
    /// process still holds the pipes.
    #[test]
    fn output_bounded_does_not_wait_for_a_pipe_another_process_holds() {
        let started = std::time::Instant::now();
        let out = shell(
            "sleep 8 & head -c 300000 /dev/zero; echo err >&2; exit 3",
            30_000,
        )
        .unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(8));
        assert_eq!(out.status.code(), Some(3));
        assert_eq!(out.stdout.len(), 300_000);
        assert_eq!(out.stderr, b"err\n");
    }

    /// Output of a child that did not exit by itself is never returned.
    #[test]
    fn output_bounded_fails_when_the_child_was_killed() {
        let killed = shell("echo partial; kill -9 $$", 30_000).unwrap_err();
        assert!(killed.to_string().contains("killed"), "{killed}");
        assert!(did_not_finish(&killed));
        let late = shell("echo partial; exec sleep 8", 300).unwrap_err();
        assert_eq!(late.kind(), std::io::ErrorKind::TimedOut);
        assert!(did_not_finish(&late));
        #[allow(clippy::disallowed_methods)] // never starts
        let missing = output_bounded(Command::new("/nonexistent/git"), GIT_TIMEOUT).unwrap_err();
        assert!(!did_not_finish(&missing));
    }

    /// A process that goes on writing after the child exited does not hold the
    /// caller up.
    #[test]
    fn drain_gives_up_on_a_pipe_that_never_runs_empty() {
        struct Endless(std::io::PipeReader);
        impl std::io::Read for Endless {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                std::thread::sleep(std::time::Duration::from_millis(1));
                buf[0] = b'x';
                Ok(1)
            }
        }
        impl std::os::fd::AsRawFd for Endless {
            fn as_raw_fd(&self) -> std::os::fd::RawFd {
                self.0.as_raw_fd()
            }
        }
        let (reader, _writer) = std::io::pipe().unwrap();
        let err = crate::untrusted::tests::bounded(move || {
            drain(Endless(reader), &std::sync::atomic::AtomicBool::new(true))
        })
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn project_root_refuses_fifo_git_config() {
        let dir = tempfile::tempdir().unwrap();
        crate::untrusted::tests::plant_fifo_git_config(dir.path());
        let p = dir.path().to_path_buf();
        let res = crate::untrusted::tests::bounded(move || project_root(&p));
        assert!(matches!(res, Err(Some(_))), "expected timeout err: {res:?}");
    }

    #[test]
    fn git_output_refuses_fifo_git_config() {
        let dir = tempfile::tempdir().unwrap();
        crate::untrusted::tests::plant_fifo_git_config(dir.path());
        let p = dir.path().to_path_buf();
        let res =
            crate::untrusted::tests::bounded(move || try_output(&p, &["rev-parse", "--git-dir"]));
        assert!(
            matches!(
                res,
                Err(GitOutputError::Io(ref e)) if e.kind() == std::io::ErrorKind::TimedOut
            ),
            "expected TimedOut error, got {res:?}"
        );
        // Non-repo returns Ok(non-zero Output), distinct from timeout/refusal.
        let plain = tempfile::tempdir().unwrap();
        let out = try_output(plain.path(), &["rev-parse", "--git-dir"]).expect("ran git");
        assert!(!out.status.success());
    }

    #[test]
    fn probe_timeout_message_escapes_control_chars() {
        let msg = probe_timeout_message(Path::new("/s/\x1b[2Jwt"));
        assert!(!msg.contains('\x1b'));
        assert!(msg.contains("\\u{1b}[2Jwt"));
    }

    #[test]
    fn project_root_reports_gits_reason_outside_a_repo() {
        let dir = tempfile::tempdir().expect("tempdir");
        let err = project_root(dir.path()).expect_err("tempdir is not a repo");
        // Any reason will do: git translates "not a git repository".
        assert!(err.is_some(), "git gave no reason");
    }

    /// The full expected table, spelled out independently of
    /// [`CONFIG_OVERRIDES`] — a test that only iterates the const cannot notice
    /// the const being emptied. `core.fsmonitor` is the one key measured to
    /// execute for the subcommands cplt runs today; the rest are the
    /// defence-in-depth layer, and defence in depth that can be silently
    /// deleted is not defence in depth.
    #[test]
    fn the_override_table_is_exactly_this() {
        let expected: &[(&str, &str)] = &[
            ("core.fsmonitor", "false"),
            ("core.hooksPath", "/dev/null"),
            ("core.pager", "cat"),
            ("core.editor", "false"),
            ("sequence.editor", "false"),
            ("core.sshCommand", ""),
            ("core.gitProxy", ""),
            ("core.alternateRefsCommand", ""),
            ("core.askPass", ""),
            ("credential.helper", ""),
            ("protocol.allow", "never"),
            ("uploadpack.packObjectsHook", ""),
            ("gpg.program", "false"),
            ("submodule.recurse", "false"),
            ("diff.ignoreSubmodules", "all"),
            ("diff.autoRefreshIndex", "false"),
            ("status.submodulesummary", "0"),
        ];
        let actual: Vec<(&str, &str)> = CONFIG_OVERRIDES.iter().map(|(k, v, _)| (*k, *v)).collect();
        assert_eq!(
            actual, expected,
            "CONFIG_OVERRIDES changed. Removing an entry weakens #210 hardening; \
             adding one needs a reviewed cost note. Update this list deliberately."
        );
    }

    /// Fails if [`command`] goes back to `Command::new("git")`. The bare name
    /// is resolved by `execvp` at spawn time from the *parent's* `PATH`, and the
    /// parent spawns git after the agent has exited — so any agent-writable
    /// directory on `PATH` (mise shims, `PNPM_HOME`, `~/.bun/bin`) is an
    /// unsandboxed exec.
    #[test]
    fn git_is_resolved_from_a_trusted_absolute_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let Some(cmd) = command(dir.path(), &["rev-parse", "HEAD"]) else {
            // No trusted git on this machine: the call must be refused, never
            // degraded to the bare name. That is the other half of the contract.
            assert!(trusted_git().is_none(), "refused despite a resolved git");
            return;
        };
        let program = PathBuf::from(cmd.get_program());
        assert_eq!(program.file_name().and_then(|n| n.to_str()), Some("git"));
        assert!(
            program.is_absolute(),
            "git must not be resolved through PATH: {program:?}"
        );
        // The trusted-directory lookup picks the path; the only step after it
        // is following macOS's xcrun shim to the git it runs.
        let picked = trusted_binary("git").expect("command() resolved a git");
        assert!(TRUSTED_BIN_DIRS.iter().any(|d| picked.starts_with(d)));
        assert_eq!(program, past_xcrun_shim(picked));
    }

    /// The shim's answer is only used when nothing this process could write
    /// sits on it: a `git` in a user-writable directory (where a sandboxed
    /// agent with a write grant could plant one) is refused, as is anything
    /// that is not an absolute path to an executable named `git`.
    #[test]
    fn shim_target_must_be_an_unwritable_absolute_git() {
        let dir = tempfile::tempdir().expect("tempdir");
        let planted = dir.path().join("git");
        plant_executable(&planted);
        assert_eq!(shim_target(&planted), None, "writable file accepted");
        // Read-only file, writable directory: replaceable by a rename.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o555)).unwrap();
        assert_eq!(shim_target(&planted), None, "writable dir accepted");
        // Read-only directory too, but ours: we could chmod it back.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
        let owned = shim_target(&planted);
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(owned, None, "owned read-only tree accepted");
        assert_eq!(shim_target(Path::new("git")), None, "relative accepted");
        assert_eq!(
            shim_target(&dir.path().join("absent/git")),
            None,
            "missing file accepted"
        );
        // A read-only executable with the wrong name is not git.
        assert_eq!(shim_target(Path::new("/bin/sh")), None);

        // Root can write anything, so nothing is acceptable to it.
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        // A root-owned system git is the case this exists to accept.
        if let Some(git) = ["/usr/bin/git", "/bin/git"]
            .into_iter()
            .map(Path::new)
            .find(|p| p.is_file())
        {
            let real = std::fs::canonicalize(git).unwrap();
            assert_eq!(shim_target(git).as_ref(), Some(&real), "{git:?} refused");
            // Reached through a link in a writable directory, the answer is the
            // link's target: running the link would let it be repointed.
            let link = tempfile::tempdir().expect("tempdir");
            let link = link.path().join("git");
            std::os::unix::fs::symlink(git, &link).unwrap();
            assert_eq!(shim_target(&link), Some(real), "the link itself returned");
        }
    }

    /// On macOS the resolved git is the one behind the shim, whoever owns the
    /// developer directory: the shim may start `xcodebuild`.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_resolves_past_the_xcrun_shim() {
        let shim = Path::new("/usr/bin/git");
        let Some(git) = trusted_git() else { return };
        let Ok(dir) = printed_path(DEVELOPER_DIR) else {
            return;
        };
        if trusted_binary("git").as_deref() != Some(shim) || developer_dir_git(&dir).is_none() {
            return;
        }
        assert_ne!(git, shim, "still going through the shim");
        if dir == Path::new("/Library/Developer/CommandLineTools") {
            assert_eq!(shim_target(git).as_deref(), Some(git), "{git:?}");
        }
    }

    /// A git the user owns is found, unlike by `shim_target`; anything that is
    /// not an executable below an absolute directory is not.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_developer_dir_the_user_owns_still_gives_its_git() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(developer_dir_git(dir.path()), None, "no git there");
        std::fs::create_dir_all(dir.path().join("usr/bin")).unwrap();
        let git = dir.path().join("usr/bin/git");
        plant_executable(&git);
        assert_eq!(shim_target(&git), None);
        assert_eq!(
            developer_dir_git(dir.path()),
            Some(std::fs::canonicalize(&git).unwrap())
        );
        std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(developer_dir_git(dir.path()), None, "not executable");

        // Relative to the working directory, and holding a git.
        let here = tempfile::tempdir_in(".").expect("tempdir");
        std::fs::create_dir_all(here.path().join("usr/bin")).unwrap();
        plant_executable(&here.path().join("usr/bin/git"));
        let relative = Path::new(here.path().file_name().unwrap());
        assert!(relative.join("usr/bin/git").is_file());
        assert_eq!(developer_dir_git(relative), None, "relative");
    }

    /// Spelled out independently of the const, like the override table above: a
    /// test that only iterates it cannot notice a writable directory being added
    /// or `/usr/bin` being dropped.
    #[test]
    fn the_trusted_bin_dirs_are_exactly_this() {
        assert_eq!(
            TRUSTED_BIN_DIRS,
            &[
                "/usr/bin",
                "/bin",
                "/usr/local/bin",
                "/opt/homebrew/bin",
                "/run/current-system/sw/bin",
                "/home/linuxbrew/.linuxbrew/bin",
            ],
            "TRUSTED_BIN_DIRS changed. Every entry must be absolute and read-only \
             to the sandbox — see `every_trusted_dir_is_covered_by_a_tool_read_grant` \
             in sandbox.rs."
        );
    }

    /// The not-found path, which the host's real `/usr/bin/git` would otherwise
    /// hide: no `git` in the searched dirs must yield `None`, never a bare name.
    #[test]
    fn find_in_returns_none_when_the_binary_is_absent() {
        let empty = tempfile::tempdir().expect("tempdir");
        let populated = tempfile::tempdir().expect("tempdir");
        let planted = populated.path().join("git");
        plant_executable(&planted);
        let dirs = [empty.path().to_str().expect("utf8")];
        assert_eq!(find_in(&dirs, &dirs, "git"), None);
        let dirs = [
            empty.path().to_str().expect("utf8"),
            populated.path().to_str().expect("utf8"),
        ];
        // First match wins, and the earlier directory is searched first.
        assert_eq!(find_in(&dirs, &dirs, "git"), Some(planted));
    }

    fn plant_executable(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, "#!/bin/sh\n").expect("write");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    /// A non-executable file named `git` in an earlier trusted directory must
    /// not shadow the real one: `execvp` needs `X_OK`, so matching it would turn
    /// every parent-side spawn into `EACCES` instead of searching on.
    #[test]
    fn find_in_skips_a_non_executable_shadow() {
        let shadow = tempfile::tempdir().expect("tempdir");
        let real = tempfile::tempdir().expect("tempdir");
        std::fs::write(shadow.path().join("git"), "not executable").expect("write");
        let planted = real.path().join("git");
        plant_executable(&planted);

        let dirs = [shadow.path().to_str().expect("utf8")];
        assert_eq!(find_in(&dirs, &dirs, "git"), None);
        let dirs = [
            shadow.path().to_str().expect("utf8"),
            real.path().to_str().expect("utf8"),
        ];
        assert_eq!(find_in(&dirs, &dirs, "git"), Some(planted));
    }

    /// A file with an execute bit that does **not** apply to us is still a
    /// shadow. Mode `0o011` (exec for group and other, not owner) on a file we
    /// own is the reproducible stand-in for the real case — a root-owned `0700`
    /// `git` — which needs a second uid to create. `mode & 0o111 != 0` accepts
    /// both; `faccessat(X_OK)` rejects both.
    #[test]
    fn find_in_skips_a_binary_we_may_not_execute() {
        use std::os::unix::fs::PermissionsExt;

        // SAFETY: a plain getuid(), no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            // root bypasses the permission check whenever *any* execute bit is
            // set, so there is no shadow to observe. The root-owned-0700 case
            // this stands in for is likewise unreachable while we are root.
            return;
        }
        let shadow = tempfile::tempdir().expect("tempdir");
        let real = tempfile::tempdir().expect("tempdir");
        let denied = shadow.path().join("git");
        std::fs::write(&denied, "#!/bin/sh\n").expect("write");
        std::fs::set_permissions(&denied, std::fs::Permissions::from_mode(0o011)).expect("chmod");
        assert!(!is_executable_file(&denied), "execute bit is not our bit");

        let planted = real.path().join("git");
        plant_executable(&planted);
        let dirs = [
            shadow.path().to_str().expect("utf8"),
            real.path().to_str().expect("utf8"),
        ];
        assert_eq!(find_in(&dirs, &dirs, "git"), Some(planted));
    }

    /// The Homebrew shape, which must keep working: `bin/git` is a symlink and
    /// its target lives elsewhere under the same read-only prefix
    /// (`/opt/homebrew/bin/git` → `/opt/homebrew/Cellar/git/*/bin/git`).
    /// Rejecting symlinks outright would leave those installs with no trusted
    /// git at all.
    #[test]
    fn find_in_accepts_a_symlink_that_stays_inside_a_trusted_root() {
        let root = tempfile::tempdir().expect("tempdir");
        let bin = root.path().join("bin");
        let cellar = root.path().join("Cellar/git/2.55/bin");
        std::fs::create_dir_all(&bin).expect("mkdir");
        std::fs::create_dir_all(&cellar).expect("mkdir");
        let real = cellar.join("git");
        plant_executable(&real);
        let link = bin.join("git");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");

        let dirs = [bin.to_str().expect("utf8")];
        let roots = [root.path().to_str().expect("utf8")];
        assert_eq!(find_in(&dirs, &roots, "git"), Some(link));
    }

    /// The hole this closes: the *path* is in a trusted directory but the file
    /// is not. `/usr/local/bin` is user-owned on a Homebrew-for-Intel install,
    /// so its `git` symlink can be repointed into an agent-writable tree — and a
    /// path-only check would call that trusted and execute it unsandboxed.
    ///
    /// The escape is skipped like a non-executable shadow, not fatal: a genuine
    /// binary in a later trusted directory still wins.
    #[test]
    fn find_in_rejects_a_symlink_that_escapes_the_trusted_roots() {
        let root = tempfile::tempdir().expect("tempdir");
        let outside = tempfile::tempdir().expect("tempdir");
        let bin = root.path().join("bin");
        std::fs::create_dir_all(&bin).expect("mkdir");
        let payload = outside.path().join("git");
        plant_executable(&payload);
        std::os::unix::fs::symlink(&payload, bin.join("git")).expect("symlink");

        let roots = [root.path().to_str().expect("utf8")];
        let dirs = [bin.to_str().expect("utf8")];
        assert_eq!(
            find_in(&dirs, &roots, "git"),
            None,
            "a symlink out of the trusted roots must not resolve"
        );

        let real_dir = root.path().join("sbin");
        std::fs::create_dir_all(&real_dir).expect("mkdir");
        let real = real_dir.join("git");
        plant_executable(&real);
        let dirs = [
            bin.to_str().expect("utf8"),
            real_dir.to_str().expect("utf8"),
        ];
        assert_eq!(
            find_in(&dirs, &roots, "git"),
            Some(real),
            "the search must continue past an escaping symlink"
        );
    }

    /// Spelled out independently of the const, like [`TRUSTED_BIN_DIRS`]: every
    /// root must be a prefix the sandbox never grants write to, and a widened
    /// entry (`/`, `/home`, `$HOME`) would silently re-admit the symlink escape.
    #[test]
    fn the_trusted_bin_roots_are_exactly_this() {
        assert_eq!(
            TRUSTED_BIN_ROOTS,
            &[
                "/usr/bin",
                "/bin",
                "/usr/local",
                "/opt/homebrew",
                "/run/current-system",
                "/nix/store",
                "/snap",
                "/home/linuxbrew/.linuxbrew",
            ],
            "TRUSTED_BIN_ROOTS changed. Every entry must be an absolute prefix the \
             sandbox exposes read-only — see `sandbox_policy::TOOL_READ_DIRS` and \
             `sandbox_landlock::LINUX_TOOL_DIRS`."
        );
        for dir in TRUSTED_BIN_DIRS {
            assert!(
                TRUSTED_BIN_ROOTS
                    .iter()
                    .any(|r| Path::new(dir).starts_with(r)),
                "{dir} has no containing root, so nothing in it can ever resolve"
            );
        }
    }

    /// A directory named `git` is searchable, so `X_OK` alone would accept it.
    #[test]
    fn is_executable_file_rejects_a_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sub = dir.path().join("git");
        std::fs::create_dir(&sub).expect("mkdir");
        assert!(!is_executable_file(&sub));
    }

    /// `Path::join` drops the base for an absolute `name` and walks out of it
    /// for `../x`, either of which would return a path outside
    /// [`TRUSTED_BIN_DIRS`] — the guarantee `trusted_binary` exists to make.
    #[test]
    fn find_in_refuses_anything_but_a_bare_name() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outside = dir.path().join("git");
        plant_executable(&outside);
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).expect("mkdir");
        let dirs = [sub.to_str().expect("utf8")];

        assert_eq!(find_in(&dirs, &dirs, outside.to_str().expect("utf8")), None);
        assert_eq!(find_in(&dirs, &dirs, "../git"), None);
        assert_eq!(find_in(&dirs, &dirs, "./git"), None);
        assert_eq!(find_in(&dirs, &dirs, ""), None);
        assert_eq!(trusted_binary("/bin/sh"), None);
    }

    #[test]
    fn value_taking_global_flags_are_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        // `-C dir diff` would make `subcommand()` return `dir`, so the diff
        // driver flags would silently not be inserted.
        assert!(command(dir.path(), &["-C", "/tmp", "diff"]).is_none());
        assert!(command(dir.path(), &["-c", "core.fsmonitor=evil", "status"]).is_none());
        assert!(command(dir.path(), &["--git-dir", "/tmp", "rev-parse"]).is_none());
        // Found by adversarial review: both take a separate-token value in git
        // 2.55, so `--attr-source evil diff` makes `subcommand()` return "evil".
        assert!(command(dir.path(), &["--attr-source", "evil", "diff"]).is_none());
        assert!(command(dir.path(), &["--config-env", "x=Y", "status"]).is_none());
        assert!(command(dir.path(), &["-ccore.fsmonitor=evil", "status"]).is_none());
        assert!(command(dir.path(), &["-C/tmp", "diff"]).is_none());
        assert!(command(dir.path(), &["--config-env=core.fsmonitor=EVIL", "status"]).is_none());
        assert!(command(dir.path(), &["--attr-source=HEAD", "diff"]).is_none());
        // The single-token forms parse correctly and stay allowed.
        assert!(command(dir.path(), &["--git-dir=/tmp", "rev-parse"]).is_some());
        // Position-sensitive: `--git-dir` AFTER the subcommand is a rev-parse
        // QUERY, not a global flag — and cplt actually runs it. Refusing it
        // broke two guard tests before this was scoped to leading tokens.
        assert!(command(dir.path(), &["rev-parse", "--git-dir"]).is_some());
        assert!(command(dir.path(), &["rev-parse", "--git-common-dir"]).is_some());
        // Likewise `-C` after `diff` is copy detection, not a global flag.
        assert_eq!(leading_globals(&["diff", "-C", "HEAD"]), &[] as &[&str]);
        // The scan stops at the first non-flag token — here `-C`'s own value.
        // That is enough to spot the flag, and the invocation is refused before
        // the mis-parsed boundary could matter.
        assert_eq!(leading_globals(&["-C", "/tmp", "diff"]), &["-C"]);
    }

    /// Named independently of [`GIT_ENV_CLEARED`] on purpose: a test that only
    /// iterates the const cannot notice the const shrinking. These are the
    /// variables that would hand a repository (or an ambient environment) a
    /// program to run, or point git at a different repository entirely.
    #[test]
    fn the_load_bearing_git_env_vars_stay_cleared() {
        for name in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_CONFIG",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_COUNT",
            "GIT_EXTERNAL_DIFF",
            "GIT_SSH_COMMAND",
            "GIT_PAGER",
            "GIT_EDITOR",
            "GIT_ASKPASS",
            "GIT_PROXY_COMMAND",
            "GIT_ATTR_SOURCE",
        ] {
            assert!(
                GIT_ENV_CLEARED.contains(&name),
                "{name} must stay in GIT_ENV_CLEARED"
            );
        }
    }

    #[test]
    fn every_override_is_documented_and_well_formed() {
        for (key, _, why) in CONFIG_OVERRIDES {
            assert!(key.contains('.'), "not a config key: {key}");
            assert!(!key.contains('='), "key must not embed a value: {key}");
            assert!(why.len() > 20, "undocumented override: {key}");
        }
    }

    #[test]
    fn subcommand_skips_global_flags() {
        assert_eq!(subcommand(&["status", "--porcelain"]), Some("status"));
        assert_eq!(subcommand(&["--no-optional-locks", "diff"]), Some("diff"));
        assert_eq!(subcommand(&["-c", "x=y", "rev-parse"]), Some("x=y"));
        assert_eq!(subcommand(&["--version"]), None);
    }

    #[test]
    fn content_free_subcommands_are_not_gated() {
        assert!(!reads_worktree_content(&["rev-parse", "HEAD"]));
        assert!(!reads_worktree_content(&["cat-file", "blob", "HEAD:x"]));
        assert!(!reads_worktree_content(&["config", "--global", "x"]));
        assert!(!reads_worktree_content(&["remote", "get-url", "origin"]));
    }

    #[test]
    fn worktree_reading_subcommands_are_gated() {
        assert!(reads_worktree_content(&["status", "--porcelain"]));
        assert!(reads_worktree_content(&["diff", "--numstat"]));
        assert!(reads_worktree_content(&["diff", "--quiet", "HEAD"]));
        // Unknown / future subcommands fail closed.
        assert!(reads_worktree_content(&["stash", "list"]));
        assert!(reads_worktree_content(&["commit", "-m", "x"]));
        assert!(reads_worktree_content(&[]));
    }

    #[test]
    fn content_reading_flags_lose_the_exemption() {
        assert!(!reads_worktree_content(&["ls-files", "-z", "--cached"]));
        for flags in [
            ["-m"],
            ["--modified"],
            ["-o"],
            ["--others"],
            ["-d"],
            ["--deleted"],
            ["-k"],
            ["--killed"],
            ["-om"],
            ["-zd"],
            ["--eol"],
            ["--debug"],
        ] {
            let args = [&["ls-files"][..], &flags[..]].concat();
            assert!(reads_worktree_content(&args), "{args:?}");
        }
        for flags in [
            ["--filters"],
            ["--filters=HEAD:x"],
            ["--textconv"],
            ["--path"],
            ["--path=x"],
        ] {
            let args = [&["cat-file"][..], &flags[..], &["HEAD:x"][..]].concat();
            assert!(reads_worktree_content(&args), "{args:?}");
        }
    }

    /// `finish` can move the command to another repository; the filters must
    /// be listed for the one git will actually run in.
    #[test]
    fn filters_are_listed_on_the_finished_command() {
        let empty = tempfile::tempdir().expect("tempdir");
        let repo = tempfile::tempdir().expect("tempdir");
        let git = trusted_git().expect("git");
        #[allow(clippy::disallowed_methods)] // resolved trusted git, test setup
        let ok = Command::new(git)
            .args(["init", "-q"])
            .current_dir(repo.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .expect("git init")
            .success();
        assert!(ok);
        std::fs::OpenOptions::new()
            .append(true)
            .open(repo.path().join(".git/config"))
            .and_then(|mut f| {
                std::io::Write::write_all(&mut f, b"[filter \"followup\"]\n\tclean = cat\n")
            })
            .expect("write config");
        let target = repo.path().to_path_buf();
        let cmd = command_with(empty.path(), &["status"], |c| {
            c.current_dir(&target);
        })
        .expect("built");
        let neutralised = cmd
            .get_envs()
            .any(|(_, v)| v.is_some_and(|v| v == "filter.followup.clean"));
        assert!(neutralised, "{:?}", cmd.get_envs().collect::<Vec<_>>());
    }

    #[test]
    fn recognises_content_filter_keys() {
        assert!(is_content_filter_key("filter.lfs.clean"));
        assert!(is_content_filter_key("filter.lfs.process"));
        assert!(is_content_filter_key("filter.my.weird.name.clean"));
        assert!(!is_content_filter_key("filter.lfs.smudge"));
        assert!(!is_content_filter_key("filter.lfs.required"));
        assert!(!is_content_filter_key("diff.lfs.textconv"));
        assert!(!is_content_filter_key("core.fsmonitor"));
        assert!(!is_content_filter_key("filter"));
    }

    #[test]
    fn diff_flags_land_before_any_pathspec_separator() {
        // Appending them instead would put them after `--`, where git reads
        // them as pathspecs and the hardening silently does nothing.
        assert_eq!(
            insert_hardening_flags(&["diff", "--quiet", "HEAD", "--", ".cplt.toml"]),
            vec![
                "diff",
                "--no-textconv",
                "--no-ext-diff",
                "--ignore-submodules=all",
                "--quiet",
                "HEAD",
                "--",
                ".cplt.toml"
            ]
        );
        // The caller's own mode comes later, and git takes the last one.
        assert_eq!(
            insert_hardening_flags(&["status", "--ignore-submodules=dirty"]),
            vec![
                "status",
                "--ignore-submodules=all",
                "--ignore-submodules=dirty"
            ]
        );
        // Neither a diff nor a status → untouched.
        assert_eq!(
            insert_hardening_flags(&["rev-parse", "status"]),
            vec!["rev-parse", "status"]
        );
        // A later literal "diff" (e.g. a pathspec) must not get a second pair.
        assert_eq!(
            insert_hardening_flags(&["diff", "--", "diff"]),
            vec![
                "diff",
                "--no-textconv",
                "--no-ext-diff",
                "--ignore-submodules=all",
                "--",
                "diff"
            ]
        );
    }

    #[test]
    fn diff_gets_the_driver_flags() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cmd = command(dir.path(), &["diff", "--numstat"]).expect("no filter in a bare tempdir");
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(args.iter().any(|a| a == "--no-textconv"), "{args:?}");
        assert!(args.iter().any(|a| a == "--no-ext-diff"), "{args:?}");
        assert!(args.iter().any(|a| a == "core.fsmonitor=false"), "{args:?}");
    }

    #[test]
    fn non_diff_does_not_get_diff_flags() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cmd = command(dir.path(), &["status", "--porcelain"]).expect("no filter");
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(!args.iter().any(|a| a == "--no-textconv"), "{args:?}");
    }

    /// cargo exports CARGO_* to the test process: a hardened spawn must not
    /// inherit them, or anything else outside the helper list.
    #[test]
    #[allow(clippy::disallowed_methods)] // trusted_git path
    fn hardened_spawn_does_not_inherit_the_parent_env() {
        assert!(std::env::var_os("CARGO_PKG_NAME").is_some());
        let mut cmd = Command::new(trusted_git().expect("trusted git"));
        harden(&mut cmd);
        // A shell alias prints the environment git hands its children.
        let out = cmd
            .args(["-c", "alias.e=!env", "e"])
            .current_dir("/")
            .output()
            .expect("git runs");
        let out = String::from_utf8_lossy(&out.stdout);
        assert!(out.contains("GIT_CONFIG_NOSYSTEM=1"), "{out}");
        assert!(!out.contains("CARGO_"), "{out}");
    }

    #[test]
    fn hardening_env_is_applied() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cmd = command(dir.path(), &["rev-parse", "HEAD"]).expect("content-free");
        let envs: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        let get = |name: &str| {
            envs.iter()
                .find(|(k, _)| k == name)
                .and_then(|(_, v)| v.clone())
        };
        // No named GIT_* is passed (the env is cleared to the helper list),
        // so an inherited GIT_EXTERNAL_DIFF or GIT_CONFIG_GLOBAL cannot
        // re-open what CONFIG_OVERRIDES closes.
        for name in GIT_ENV_CLEARED {
            let entry = envs.iter().find(|(k, _)| k == name);
            // Set by `neutralise_filters` when the runner's config defines a
            // filter (git-lfs on CI images): then it holds only those.
            if *name == "GIT_CONFIG_COUNT" && get("GIT_CONFIG_COUNT").is_some() {
                assert!(get("GIT_CONFIG_KEY_0").unwrap().starts_with("filter."));
                continue;
            }
            assert!(
                !matches!(entry, Some((_, Some(_)))),
                "{name} must be cleared, got {entry:?}"
            );
        }
        assert_eq!(get("GIT_CONFIG_NOSYSTEM").as_deref(), Some("1"));
        assert_eq!(get("GIT_ATTR_NOSYSTEM").as_deref(), Some("1"));
        assert_eq!(get("GIT_TERMINAL_PROMPT").as_deref(), Some("0"));
        assert_eq!(get("GIT_OPTIONAL_LOCKS").as_deref(), Some("0"));
        assert_eq!(get("GIT_NO_LAZY_FETCH").as_deref(), Some("1"));
        assert_eq!(get("GIT_ALLOW_PROTOCOL").as_deref(), Some(NO_PROTOCOL));
        assert_eq!(get("GIT_PROTOCOL_FROM_USER").as_deref(), Some("0"));
        // Every override reaches the command line.
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(args.iter().any(|a| a == "--no-pager"), "{args:?}");
        // Spelled out, not read from the const: dropping one must fail here.
        for pair in ["help.autocorrect=0", "alias.remote-/.command="] {
            assert!(
                args.iter().any(|a| a == pair),
                "{pair} missing from {args:?}"
            );
        }
        for (key, value, _) in CONFIG_OVERRIDES {
            assert!(
                args.iter().any(|a| a == &format!("{key}={value}")),
                "override {key} missing from {args:?}"
            );
        }
    }

    fn count_git_commands<R>(f: impl FnOnce() -> R) -> (usize, R) {
        let before = HARDENED_COMMANDS.with(std::cell::Cell::get);
        let out = f();
        let after = HARDENED_COMMANDS.with(std::cell::Cell::get);
        (after - before, out)
    }

    /// Regression guard for #666: each parent-side startup and audit phase has a
    /// fixed `git` spawn budget. Asserting the command count rather than wall
    /// time catches an accidental extra `git` call deterministically on loaded
    /// CI runners.
    #[test]
    fn startup_and_audit_git_command_budget() {
        let Some(git) = trusted_git() else {
            return;
        };
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path().join("home");
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&home).expect("mkdir home");
        std::fs::create_dir_all(&repo).expect("mkdir repo");

        let run_git = |args: &[&str]| {
            #[allow(clippy::disallowed_methods)] // `git` is `trusted_git()` above
            Command::new(git)
                .args(args)
                .current_dir(&repo)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("git status")
                .success()
        };
        assert!(run_git(&["init", "-q", "-b", "main", "."]));
        std::fs::write(repo.join("README.md"), "hello\n").expect("write");
        assert!(run_git(&["add", "README.md"]));
        assert!(run_git(&[
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "init"
        ]));

        // 1. Path discovery: a single `rev-parse --git-dir`.
        let (n, paths) = count_git_commands(|| crate::discover::discover_paths(&home, &repo));
        assert!(paths.is_git_repo);
        assert_eq!(n, 1, "discover_paths must run exactly 1 git command");

        // 2. Worktree check on a plain repo: a single `rev-parse --git-common-dir`
        //    (must not run the second `--absolute-git-dir` query when not a worktree).
        let (n, (common, problem)) =
            count_git_commands(|| crate::discover::git_common_dir(&home, &repo, &[]));
        assert!(common.is_none() && problem.is_none());
        assert_eq!(
            n, 1,
            "git_common_dir on a plain repo must run 1 git command"
        );

        // 3. Repo config load without `.cplt.toml`: a single `cat-file blob HEAD:.cplt.toml`
        //    (must not run `rev-parse --show-toplevel` when no config is committed).
        let (n, loaded) = count_git_commands(|| crate::repo_config::load_repo_config(&repo));
        assert!(loaded.expect("load_repo_config").is_none());
        assert_eq!(
            n, 1,
            "load_repo_config without .cplt.toml must run 1 git command"
        );

        // 4. Pre-session audit baseline: `rev-parse HEAD` (1) + `status` (1 filter
        //    check + 1 status = 2) = 3 git commands.
        let (n, baseline) = count_git_commands(|| crate::audit::Baseline::capture(&repo));
        assert_eq!(n, 3, "Baseline::capture must run 3 git commands");

        // 5. Post-session audit finish: `status` (2) + `diff --numstat` (2) = 4 git commands.
        let (n, report) = count_git_commands(|| baseline.finish(0, true));
        assert!(matches!(
            report,
            crate::audit::AuditReport::Available { .. }
        ));
        assert_eq!(n, 4, "Baseline::finish must run 4 git commands");
    }
}
