//! Bubblewrap namespace isolation for Linux.
//!
//! # What this actually guarantees
//!
//! Bubblewrap (`bwrap`) layers kernel **namespace** isolation on top of the
//! Landlock + seccomp-BPF sandbox. The honest guarantees are:
//!
//! - **PID namespace**: the agent cannot see or signal host processes (`ps`
//!   shows only the agent's own tree).
//! - **IPC / UTS / cgroup namespaces**: no shared SysV IPC, isolated hostname,
//!   isolated cgroup view.
//! - **User namespace**: unprivileged operation — the agent maps to the
//!   invoking UID and holds no real capabilities on the host.
//! - **Mount namespace**: the entire host filesystem is bind-mounted
//!   **read-only** (`--ro-bind / /`); writable paths are re-bound writable at
//!   their real locations. Actual *access control* is still Landlock's job
//!   (deny-by-default): the mount namespace only changes the mount topology,
//!   it does not hide arbitrary files.
//! - **Network**: the network namespace is **deliberately shared with the
//!   host** (no `--unshare-net`) so the agent can reach the host-bound cplt
//!   CONNECT proxy on `127.0.0.1`. Outbound control stays with Landlock TCP
//!   port rules (ABI v4+) and the proxy — bwrap adds nothing here.
//!
//! # Layering (how Landlock + seccomp stay enforced under bwrap)
//!
//! `bwrap` itself needs `unshare(2)`, `mount(2)` and `pivot_root(2)` to build
//! the namespaces. Our seccomp filter `EPERM`s exactly those syscalls and a
//! restrictive Landlock domain (deny-by-default, no rule for `/`) blocks the
//! bind-mount sources — so we must **not** apply either to the `bwrap` process.
//! Instead they are applied to the **agent**, after bwrap finishes its setup:
//!
//! ```text
//! cplt ──exec──▶ bwrap (namespaces only, unrestricted)
//!                  └─exec──▶ cplt re-entry helper (this module, in-namespace)
//!                              │  applies Landlock + seccomp bound to the
//!                              │  inodes visible *inside* the namespaces
//!                              └─execve──▶ agent (Landlock + seccomp enforced)
//! ```
//!
//! The re-entry helper is dispatched by an `.init_array` constructor
//! ([`bwrap_inner_entry`]) that runs before `main()`. On a normal cplt run the
//! constructor is a single `getenv` and returns immediately; it only does work
//! when this process is the bwrap-spawned helper (identified by the
//! [`ENV_INNER_POLICY`] environment variable). This lets the whole feature
//! live in the sandbox layer without any change to `main.rs`.
//!
//! Because the helper opens its Landlock `O_PATH` fds *inside* the namespaces,
//! Landlock binds to the exact inodes present there (the fresh `--proc`,
//! `--dev` and `--tmpfs /tmp` mounts and the mirrored writable binds) — making
//! the effective policy identical to the non-bwrap path. See
//! [`crate::sandbox::landlock_mod::apply_landlock_and_seccomp_now`].
//!
//! # Graceful degradation
//!
//! If `bwrap` is missing or namespace creation fails during
//! [`check_availability`]/[`test_functionality`], auto-detect falls back to
//! Landlock + seccomp only. If the wrapped process fails to signal that the
//! inner sandbox was applied (see the confirm pipe in `sandbox_exec.rs`),
//! auto-detect likewise falls back at spawn time rather than bricking the run.
//!
//! # Configuration
//!
//! Controlled by `use_bubblewrap` in `SandboxConfig`:
//! - `Some(true)`: always use bwrap (fail if unavailable)
//! - `Some(false)`: never use bwrap
//! - `None` (default): auto-detect and use if available

use std::ffi::CString;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::sandbox::landlock_mod::{
    self, CredentialLink, FileId, FsAccess, FsRule, LandlockPolicy, NetRule,
};
use crate::sandbox::policy::{
    LinuxCoverage, PROTECTED_IN_GITDIR, PROTECTED_IN_ROOT, Protected, dot_git_exists,
    reaches_entry_directly, rel_ancestors, repo_walk,
};

/// Environment variable carrying the read end of the policy pipe (a decimal fd
/// number) from which the bwrap re-entry helper reads the serialized Landlock
/// policy + agent argv. Its mere presence tells the `.init_array` constructor
/// that this process is the helper.
///
/// A pipe is used instead of a file deliberately: the namespaces mount a fresh
/// `--tmpfs /tmp`, so a policy file in the host temp dir could be invisible
/// inside; an inherited fd is immune to mount topology and leaves no policy
/// data on disk.
pub(crate) const ENV_INNER_POLICY: &str = "__CPLT_BWRAP_POLICY_FD";

/// Environment variable carrying the write end of the confirm pipe (a decimal
/// fd number). The helper writes one byte to it just before `execve`-ing the
/// agent so the parent knows the inner sandbox was applied.
pub(crate) const ENV_CONFIRM_FD: &str = "__CPLT_BWRAP_CONFIRM_FD";

// ── proxy.netns (#114): the agent's only way out is the proxy ──
//
// bwrap runs with `--unshare-net` (it brings `lo` up itself). The parent
// listens on a unix socket in the scratch dir and splices each connection to
// the host proxy; inside the namespace the helper forks a relay that listens
// on `127.0.0.1:<proxy_port>` and splices to that socket. So `HTTPS_PROXY`
// stays as it is, and every other address has no route.
//
// The relay is the agent's *parent*, not its child: it sets itself as child
// subreaper, waits until every process below it is gone, then exits with the
// agent's status. An agent that double-forks and exits keeps its network,
// and the session ends when it does today.

/// `<socket path>:<port>` for the in-namespace relay. Scrubbed before execve.
pub(crate) const ENV_NETNS: &str = "__CPLT_BWRAP_NETNS";

/// Where the host end of the bridge listens, inside the session's scratch dir.
pub(crate) fn netns_socket_path(scratch: &Path) -> PathBuf {
    scratch.join("netns").join("proxy.sock")
}

/// Copy bytes both ways; each direction half-closes its peer on EOF.
pub(crate) fn splice(tcp: std::net::TcpStream, unix: std::os::unix::net::UnixStream) {
    use std::net::Shutdown;
    let (Ok(mut tcp_r), Ok(mut unix_w)) = (tcp.try_clone(), unix.try_clone()) else {
        return;
    };
    let spawned = std::thread::Builder::new().spawn(move || {
        let _ = std::io::copy(&mut tcp_r, &mut unix_w);
        let _ = unix_w.shutdown(Shutdown::Write);
    });
    if spawned.is_err() {
        return;
    }
    let (mut tcp_w, mut unix_r) = (tcp, unix);
    let _ = std::io::copy(&mut unix_r, &mut tcp_w);
    let _ = tcp_w.shutdown(Shutdown::Write);
}

/// Start the relay if the parent asked for one. Returns `false` on failure;
/// the caller then exits without confirming, so the agent never starts.
///
/// Runs pre-`main()` and single-threaded: threads start only in the relay,
/// after the fork. The listener is bound before the fork, so the agent's
/// confirm byte also means the relay is listening.
fn start_netns_relay() -> bool {
    let Some(spec) = std::env::var_os(ENV_NETNS) else {
        return true;
    };
    scrub_env(ENV_NETNS);
    let spec = spec.to_string_lossy().into_owned();
    let Some((sock, port)) = spec
        .rsplit_once(':')
        .and_then(|(s, p)| Some((PathBuf::from(s), p.parse::<u16>().ok()?)))
    else {
        return false;
    };
    let listener = match std::net::TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cplt: proxy.netns: cannot listen on 127.0.0.1:{port}: {e}");
            return false;
        }
    };
    // Set before the fork, so no orphan of the agent can slip past it.
    if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1) } != 0 {
        return false;
    }
    // SAFETY: single-threaded pre-main, see above.
    // The relay writes one byte once its own Landlock domain is in force; the
    // agent waits for it, so it never runs beside an unconfined relay.
    let mut sync = [0i32; 2];
    if unsafe { libc::pipe2(sync.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return false;
    }
    let agent = unsafe { libc::fork() };
    if agent < 0 {
        return false;
    }
    if agent == 0 {
        // The agent: `listener` is CLOEXEC and goes away at execve.
        unsafe { libc::close(sync[1]) };
        let mut b = [0u8; 1];
        let n = loop {
            let n = unsafe { libc::read(sync[0], b.as_mut_ptr().cast(), 1) };
            if n >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                break n;
            }
        };
        unsafe { libc::close(sync[0]) };
        if n != 1 {
            eprintln!("cplt: proxy.netns: the relay could not confine itself");
        }
        return n == 1;
    }
    unsafe { libc::close(sync[0]) };
    run_relay(listener, &sock, agent, sync[1])
}

/// Connections bridged at once, per side; more are dropped.
pub(crate) const MAX_BRIDGED: usize = 512;

/// Run `f` on its own thread unless [`MAX_BRIDGED`] already run. A thread
/// that cannot be spawned, or one over the cap, drops its connection.
pub(crate) fn spawn_capped(
    live: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
    f: impl FnOnce() + Send + 'static,
) {
    use std::sync::atomic::Ordering::SeqCst;
    if live.fetch_add(1, SeqCst) >= MAX_BRIDGED {
        live.fetch_sub(1, SeqCst);
        return;
    }
    let held = live.clone();
    let spawned = std::thread::Builder::new().spawn(move || {
        f();
        held.fetch_sub(1, SeqCst);
    });
    if spawned.is_err() {
        live.fetch_sub(1, SeqCst);
    }
}

/// The relay's whole life. Never returns.
fn run_relay(listener: std::net::TcpListener, sock: &Path, agent: libc::pid_t, sync: i32) -> ! {
    // The agent's terminal signals are its own; the relay ends when its
    // children do. Not dumpable: no ptrace, no /proc/<pid>/mem.
    unsafe {
        for sig in [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGHUP] {
            libc::signal(sig, libc::SIG_IGN);
        }
        libc::prctl(libc::PR_SET_DUMPABLE, 0);
        if let Some(fd) = std::env::var_os(ENV_CONFIRM_FD)
            .and_then(|v| v.to_str().and_then(|s| s.parse::<i32>().ok()))
        {
            libc::close(fd);
        }
    }
    // Own Landlock domain: no filesystem access but the socket's directory,
    // no TCP connect at all. Same seccomp filter as the agent.
    let dir = sock.parent().unwrap_or(sock).to_path_buf();
    let rule = FsRule {
        path: dir,
        access: FsAccess {
            read: true,
            write: true,
            ..Default::default()
        },
        nofollow: false,
    };
    if landlock_mod::apply_landlock_and_seccomp_now(
        &[(rule, None)],
        &[],
        &[],
        true,
        false,
        true,
        None,
    )
    .is_err()
    {
        // Closing `sync` unwritten stops the agent before it starts.
        drop(listener);
        unsafe { libc::close(sync) };
    } else {
        let sock = sock.to_path_buf();
        let live = std::sync::Arc::default();
        let _ = std::thread::Builder::new().spawn(move || {
            for conn in listener.incoming().flatten() {
                let sock = sock.clone();
                spawn_capped(&live, move || {
                    if let Ok(up) = std::os::unix::net::UnixStream::connect(&sock) {
                        splice(conn, up);
                    }
                });
            }
        });
        unsafe {
            libc::write(sync, [1u8].as_ptr().cast(), 1);
            libc::close(sync);
        }
    }
    let mut code = 1;
    loop {
        let mut status = 0;
        let pid = unsafe { libc::waitpid(-1, &raw mut status, 0) };
        if pid == agent {
            code = if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else {
                128 + libc::WTERMSIG(status)
            };
        } else if pid < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            unsafe { libc::_exit(code) };
        }
    }
}

/// A validated Bubblewrap execution wrapper, built during `prepare()`.
#[derive(Clone)]
pub(crate) struct BubblewrapWrapper {
    /// Path to the `bwrap` binary.
    pub bwrap_path: PathBuf,
    /// Pre-built namespace/mount arguments for `bwrap` (before `-- <helper>`).
    pub bwrap_args: Vec<String>,
    /// Landlock filesystem rules, re-applied in-namespace by the helper.
    pub fs_rules: Vec<FsRule>,
    /// Landlock TCP-connect rules, re-applied in-namespace by the helper.
    pub net_rules: Vec<NetRule>,
    /// Landlock TCP-bind rules, re-applied in-namespace by the helper.
    pub bind_rules: Vec<NetRule>,
    /// Whether to restrict TCP connect at the kernel level.
    pub restrict_net_connect: bool,
    /// Whether to restrict TCP bind at the kernel level (#1017).
    pub restrict_net_bind: bool,
    /// `true` when bwrap was explicitly requested (`--use-bubblewrap` /
    /// `use_bubblewrap = true`). A spawn-time failure is then a hard error;
    /// on auto-detect it degrades gracefully to Landlock-only.
    pub strict: bool,
    /// How many deny paths these args mask. Enforcement is announced at
    /// prepare time, but bwrap can still fail to start (auto-detect then
    /// falls back to Landlock-only), which silently un-enforces them — so
    /// the fallback warning needs this to say what was lost.
    pub deny_mask_count: usize,
    /// How many built-in UNIX-socket masks these args carry. Same fallback
    /// problem as `deny_mask_count`, but a security-relevant one: without the
    /// masks the D-Bus / systemd / container sockets are reachable again and
    /// Landlock cannot substitute for them below ABI v9 (kernel 7.1).
    pub socket_mask_count: usize,
    /// The `/proc` read grant (#790) is in `fs_rules` but not in the direct
    /// policy, so a fallback must say processes lose their `/proc/self`.
    pub proc_limited_on_fallback: bool,
    /// Keyed read-only overlays bound by this wrapper; a spawn-time
    /// fallback must name them as writable (#1184).
    pub ro_overlays_on_fallback: Vec<PathBuf>,
    /// Whether egress is locked to the proxy port (`proxy.forced`). Needed
    /// in-namespace so the helper builds the same seccomp filter as the
    /// fork-based path (the UDP/raw-socket denial is gated on it).
    pub proxy_forced: bool,
    /// [`LandlockPolicy::plain_file`]: the index in `fs_rules` of the root
    /// `AGENTS.md` rule, which the helper opens with the same link and
    /// file-type checks as the fork-based path.
    pub plain_file: Option<usize>,
}

impl BubblewrapWrapper {
    /// Whether `proxy.netns` (#114) put this run in its own network namespace.
    pub(crate) fn netns(&self) -> bool {
        self.bwrap_args.iter().any(|a| a == "--unshare-net")
    }
}

/// Check if bubblewrap is available on this system.
///
/// Returns the path to the `bwrap` binary if it exists in one of
/// [`crate::git::TRUSTED_BIN_DIRS`]. **Not** a `PATH` lookup: `bwrap` is the
/// sandbox driver, executed by the unsandboxed parent, so a `bwrap` a previous
/// session planted in a write+exec grant on `PATH` (mise shims, `PNPM_HOME`,
/// `~/.bun/bin`) would be a complete bypass at the next launch. Resolving at
/// prepare time does not help — the plant happens a whole session earlier.
///
/// Cost: a `bwrap` installed outside those directories is not found, and
/// auto-detect falls back to Landlock-only with its existing warning. Every
/// distro package installs it into `/usr/bin`.
pub(crate) fn check_availability() -> Option<PathBuf> {
    crate::git::trusted_binary("bwrap")
}

/// The two mount overlays the wrapper lays over the writable binds, in the
/// order they are applied.
///
/// One struct rather than two adjacent `&[PathBuf]` parameters: they are the
/// same type and swapping them would bind the protected paths writable and the
/// pins read-only — a silent, total loss of the protection, and nothing in the
/// type system would have said so.
#[derive(Clone, Copy, Default)]
pub(crate) struct Overlays<'a> {
    /// Bound read-only, so the path's content cannot change
    /// ([`git_persistence_paths`], plus the agent's own host-persistence dirs).
    pub read_only: &'a [PathBuf],
    /// Bound read-WRITE onto themselves, so the path becomes a mountpoint and
    /// its *name* cannot be renamed or removed ([`rename_pin_paths`]).
    pub pins: &'a [PathBuf],
    /// The subset of `read_only` whose contents run on the host from a
    /// repository (git persistence, `.git/config`). A symlink at or above one
    /// of these, or above a pin holding one, refuses the launch.
    pub host_run: &'a [PathBuf],
    /// Directories in `read_only` that get an empty read-only tmpfs when they
    /// do not exist (`sandbox.mask_missing_deny_paths`), plus missing
    /// `config.worktree` files masked with `--ro-bind /dev/null <path>`, so the
    /// agent cannot create them. Empty unless the key is on.
    pub mask_missing: &'a [PathBuf],
    /// Explicit write grants inside a read-only overlay, bound writable again
    /// after it: a grant on `~/.config/fish/conf.d` under a broad `~` grant.
    pub rebind_writable: &'a [PathBuf],
}

#[cfg(test)]
thread_local! {
    /// Fails [`test_functionality`], as on a host where `bwrap` is installed
    /// but user namespaces are disabled.
    pub(crate) static FAIL_PROBE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Fails [`test_functionality`] only when its arguments include this one,
    /// as when one of the launch's own mounts is what bwrap cannot make.
    pub(crate) static FAIL_PROBE_ON: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

/// Set when an installed bwrap failed its probe and the launch fell back, so
/// the socket warning points at the namespace fix instead of an install.
pub(crate) static PROBE_FAILED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Test that bubblewrap can actually create the namespaces we use.
///
/// Runs `bwrap <production args> /bin/true`. The args come straight from
/// [`build_bwrap_args`] (plus `/bin/true`) so the probe can never drift from
/// the real invocation. Catches hardened hosts where `bwrap` exists but user
/// namespaces are disabled.
#[allow(clippy::disallowed_methods)] // bwrap_path comes from git::trusted_binary("bwrap")
pub(crate) fn test_functionality(
    bwrap_path: &Path,
    fs_rules: &[FsRule],
    overlays: Overlays<'_>,
    deny_masks: &DenyMasks,
    netns: bool,
    disable_userns: bool,
) -> Result<(), String> {
    #[cfg(test)]
    if FAIL_PROBE.get() {
        return Err("bwrap test failed: forced by test".to_string());
    }
    let mut args = build_bwrap_args(fs_rules, overlays, deny_masks);
    // Inspect names the placeholder without creating it (#1198), and whatever
    // sits at that path is not cplt's (it may be a planted link). Probe the
    // same plan with `/dev/null`, which always exists, as the file-mask source
    // and without the placeholder's self-mask, so availability is judged as a
    // launch judges it and the printed plan keeps the launch's shape.
    if let Some(ph) = deny_masks
        .placeholder
        .as_deref()
        .filter(|_| !deny_masks.placeholder_created)
    {
        let ph = ph.to_string_lossy();
        if let Some(i) = args
            .windows(3)
            .position(|w| w[0] == "--ro-bind" && w[1] == ph && w[2] == ph)
        {
            args.drain(i..i + 3);
        }
        for a in args.iter_mut().filter(|a| **a == ph) {
            *a = "/dev/null".to_string();
        }
    }
    #[cfg(test)]
    if FAIL_PROBE_ON.with_borrow(|on| on.as_ref().is_some_and(|a| args.contains(a))) {
        return Err("bwrap test failed: bwrap: forced by test".to_string());
    }
    if netns {
        args.push("--unshare-net".to_string());
    }
    if disable_userns {
        args.push("--disable-userns".to_string());
    }
    args.push("--".to_string());
    args.push("/bin/true".to_string());

    let output = crate::clean_env::helper_command(bwrap_path)
        .args(&args)
        .output()
        .map_err(|e| format!("Failed to spawn bwrap test: {e}"))?;

    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "bwrap test failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

/// Build the `bwrap` namespace/mount arguments (everything before `-- <cmd>`).
///
/// # Mount strategy
///
/// The goal is for the mount topology inside the namespaces to expose the same
/// inode at each path that the Landlock rule for that path was written for, so
/// the in-namespace Landlock application (the re-entry helper) is faithful:
///
/// 1. `--ro-bind / /` — the whole host filesystem, read-only. This covers
///    every read-only Landlock rule with zero extra arguments.
/// 2. `--proc /proc`, `--dev /dev` — fresh mounts required by the PID / user
///    namespaces. These are managed by bwrap; the helper re-opens the device
///    and `/proc/self` fds *inside* the namespace so Landlock binds to the
///    namespace's nodes, not the host's.
/// 3. `--tmpfs /tmp` — a private, empty `/tmp`. Crucially it is a plain tmpfs,
///    **not** the scratch dir. The scratch dir carries a write+exec Landlock
///    rule; overlaying it on `/tmp` would make all of `/tmp` executable and
///    break the "exec from /tmp is denied" guarantee. Keeping `/tmp` a bare
///    tmpfs preserves that guarantee (its Landlock rule grants no execute).
/// 4. For every **writable** Landlock rule, `--bind <path> <path>` at its real
///    location so writes actually reach the backing store (the read-only base
///    from step 1 would otherwise deny them). Writable paths that live under
///    `/tmp` (e.g. the scratch dir, or a `--project-dir` inside `/tmp`) are
///    bound *after* the `--tmpfs /tmp` so they shadow it and stay visible —
///    fixing the case where a project under `/tmp` vanished inside the sandbox.
///
/// Paths managed by bwrap (`/proc`, `/dev`, `/sys`) and the `/tmp` mount point
/// itself are skipped in step 4 — binding host `/tmp` back over the tmpfs would
/// re-expose host temp files and re-break the exec guarantee.
///
/// 4b. For every **non-writable** rule whose path lives under `/tmp`,
///    `--ro-bind <path> <path>`, after the tmpfs so it shadows it (#299).
///    Step 1 covers read-only rules everywhere else, but not under the private
///    tmpfs, so an `allow.read` or `allow.exec` grant naming a path there used
///    to be in the Landlock ruleset and absent from the namespace: accepted,
///    and silently doing nothing. Read-only keeps the "exec from `/tmp` is
///    denied" guarantee — the agent still cannot write a payload into `/tmp`
///    and run it; an `allow.exec` grant only reaches what already existed at
///    launch, on a mount that stays EROFS.
///
/// 4c. Any writable bind from step 4 that lives *beneath* a read-only bind from
///    step 4b is re-emitted, so the narrower write grant is not covered by the
///    broader read grant (mounts apply in argument order). Without this,
///    `--project-dir /tmp/work/repo` together with `--allow-read /tmp/work`
///    left the project dir EROFS while every diagnostic still reported it
///    writable.
///
/// 5. Finally, for every path in `ro_protect` that exists, `--ro-bind <p> <p>`
///    is emitted *after* the writable binds so it shadows them read-only. This
///    is the Finding 1 persistence mitigation: the project's `.git/hooks` lives
///    inside the writable project tree, which Landlock cannot carve a sub-deny
///    out of. A read-only bwrap mount restores parity — an agent can no longer
///    plant a hook file that runs unsandboxed on the next `git` invocation. The
///    protected set is deliberately narrow (`.git/hooks`, `.cplt.toml`) — see
///    [`git_persistence_paths`] for why `.git/config`/`.gitmodules` are left
///    writable and for the `core.hooksPath` residual. The caller appends the
///    agent's own config-dir persistence paths (`Agent::host_persistence_paths`)
///    to the same set — same mechanism, same "must already exist" caveat, which
///    bites harder there: `git init` creates `.git/hooks`, but `extensions/`
///    does not exist until the first extension is installed.
///
///    Two documented residuals: a read-only bind only protects paths that
///    already **exist** at launch — bwrap errors on a missing bind source and
///    cannot bind a nonexistent path, so a not-yet-created `.cplt.toml` can
///    still be created by the agent; and submodule hooks
///    (`.git/modules/<name>/hooks`) are not covered. Both are documented in
///    SECURITY.md.
///
/// 6. Deny-path masks last of all, so they shadow every earlier bind: file
///    masks first (`--ro-bind <placeholder> <file>` — bind sources resolve
///    against the mount tree built so far, so they must precede any tmpfs
///    that could hide a source or mount point), then directory masks
///    (`--tmpfs <dir>`; `--perms 000` is deliberately not used — it requires
///    bwrap >= 0.5.0 and the empty tmpfs already hides the content). The
///    placeholder is ro-bound over its own path before any file mask: it
///    lives inside the writable scratch bind, and without the self-mask the
///    agent (who owns the inode) could chmod it readable and write to it
///    through the scratch path. See [`build_deny_masks`].
pub(crate) fn build_bwrap_args(
    fs_rules: &[FsRule],
    overlays: Overlays<'_>,
    deny_masks: &DenyMasks,
) -> Vec<String> {
    let mut args = Vec::new();

    // ── Namespace isolation (network intentionally shared — see module docs) ──
    args.extend([
        "--unshare-pid".to_string(),
        "--unshare-ipc".to_string(),
        "--unshare-uts".to_string(),
        "--unshare-cgroup".to_string(),
        "--unshare-user".to_string(),
        "--die-with-parent".to_string(),
    ]);

    // ── Base filesystem: whole host root, read-only ──
    args.extend(["--ro-bind".to_string(), "/".to_string(), "/".to_string()]);
    args.extend(["--proc".to_string(), "/proc".to_string()]);
    args.extend(["--dev".to_string(), "/dev".to_string()]);
    // Private empty /tmp — deliberately a bare tmpfs (no exec-bearing rule).
    args.extend(["--tmpfs".to_string(), "/tmp".to_string()]);

    // ── Writable overlays, shallowest first so parents are bound before
    //    children (bwrap applies operations in order). ──
    //
    //    Canonicalized, the way `build_deny_masks` already canonicalizes its
    //    input, and for the same reason: two rules can name the same inode
    //    through different paths. `--allow-docker` grants both
    //    `/run/docker.sock` and `/var/run/docker.sock`, and on a host where
    //    `/var/run` is a symlink to `/run` those are one file. bwrap aborts the
    //    whole sandbox on the second bind, which with `--use-bubblewrap` is a
    //    hard failure and in auto-detect mode is worse: `resolve` downgrades a
    //    wrapper-build failure to one warning line and runs Landlock-only, so
    //    the socket masks, the `.git/hooks` overlay and the host-persistence
    //    overlays all silently disappear. Canonicalization also doubles as the
    //    existence check Landlock performs (it drops rules for paths that do
    //    not exist).
    let mut writable: Vec<PathBuf> = fs_rules
        .iter()
        // `create_dirs` needs the mount writable too, or `mkdir` hits EROFS
        // before Landlock — which is applied *inside* this namespace — is even
        // consulted. Landlock stays the control: its rule for a create_dirs
        // path carries only MakeDir|RemoveDir (no WriteFile/MakeReg), so a
        // writable mount is neutered to create-only, and any exec-only child
        // (e.g. Pi's `bin/`) is re-bound read-only by `ro_protect` and pinned
        // by `pin_paths` on top — the same OpenCode-proven machinery, not a
        // new per-agent exception. `bin/` is thus write-denied by BOTH Landlock
        // and the overlay, so this is not "the overlay as sole control".
        .filter(|r| r.access.write || r.access.create_dirs)
        // A `nofollow` rule is never canonicalized: `prepare()` already put
        // it at the canonical path it validated, and resolving it again here
        // would follow a link swapped in since. `resolve` refuses such a link
        // before this runs; one swapped in after is left unbound (the mount
        // stays read-only there) and refused by the helper, see
        // `open_nofollow_in_namespace` for why that check is the one that
        // finally holds.
        .filter_map(|r| {
            if r.nofollow {
                nofollow_bind_path(&r.path)
            } else {
                r.path.canonicalize().ok()
            }
        })
        // Skip bwrap-managed subtrees and the /tmp mount point itself.
        .filter(|p| {
            !(p.starts_with("/proc")
                || p.starts_with("/dev")
                || p.starts_with("/sys")
                || p == Path::new("/tmp"))
        })
        .collect();
    writable.sort();
    writable.dedup();
    writable.sort_by_key(|p| p.components().count());

    let mut bound_writable: Vec<PathBuf> = Vec::new();
    for path in writable {
        let path_str = path.to_string_lossy().into_owned();
        args.extend(["--bind".to_string(), path_str.clone(), path_str]);
        bound_writable.push(path);
    }

    // ── Read-only overlays for non-writable rules under /tmp (#299) ──
    // `--ro-bind / /` covers every read-only rule *outside* /tmp, but the
    // private `--tmpfs /tmp` above hides the host's, so a grant naming a path
    // under it was present in the Landlock ruleset and absent from the
    // namespace — accepted at the CLI, silently doing nothing. Only user
    // grants land here: `allow.read` and `allow.exec` are the sole non-writable
    // rules that can name a path under /tmp (`allow.socket` and the /tmp rule
    // itself are writable and handled above).
    //
    // Read-only, not writable, so the "exec from /tmp is denied" guarantee
    // survives intact: an agent still cannot write a payload into /tmp and run
    // it. What an `allow.exec` grant buys is exec on a path that already
    // existed at launch and stays EROFS — which is what the same grant already
    // does on macOS and on the Landlock-only Linux path, so this makes bwrap
    // agree with the other two rather than opening a new door.
    //
    // Skipped when a writable bind already covers the path: that bind makes it
    // visible, and a read-only bind on top would downgrade a write grant the
    // user also asked for.
    //
    // `bound_writable` is the set that actually got a `--bind`, not every
    // writable rule: the `/tmp` rule itself is writable and is deliberately
    // never bound, so testing against the rules would skip every path under it.
    let mut bound_readonly: Vec<&Path> = Vec::new();
    for rule in fs_rules
        .iter()
        .filter(|r| !r.access.write && !r.access.create_dirs)
    {
        let path = &rule.path;
        if !path.starts_with("/tmp") || path == Path::new("/tmp") {
            continue;
        }
        if bound_writable.iter().any(|w| path.starts_with(w)) {
            continue;
        }
        // bwrap errors on a bind source that does not exist; Landlock drops
        // such rules too, so mirror that rather than sinking the wrapper.
        if !path.exists() {
            continue;
        }
        let path_str = path.to_string_lossy().into_owned();
        args.extend(["--ro-bind".to_string(), path_str.clone(), path_str]);
        bound_readonly.push(path.as_path());
    }

    // ── Re-emit writable binds shadowed by a read-only bind above ──
    // The skip above handles a read path *inside* a writable bind. The reverse
    // nesting — a writable bind beneath a broader read grant, e.g.
    // `--project-dir /tmp/work/repo` with `--allow-read /tmp/work` — is not
    // covered by it: bwrap applies mounts in argument order, so the later
    // `--ro-bind /tmp/work` covers the earlier `--bind /tmp/work/repo` and the
    // project dir comes up EROFS. That is the same mechanic the git-persistence
    // overlays below use on purpose, and it is silent here: Landlock still
    // grants the write, `--print-profile` still reports it writable, and
    // nothing at startup says otherwise (AGENTS.md, "No silent grants").
    //
    // Re-emitting the narrower writable bind after the broader read-only one
    // restores the intended precedence: the read grant still covers the rest of
    // the tree, the write grant still wins where the user asked for it.
    // `bound_writable` is shallowest-first, so parents stay bound before
    // children here too. Still before `ro_protect` below, which must keep
    // shadowing writable binds.
    for w in &bound_writable {
        if bound_readonly.iter().any(|ro| w.starts_with(ro)) {
            let w_str = w.to_string_lossy().into_owned();
            args.extend(["--bind".to_string(), w_str.clone(), w_str]);
        }
    }

    // ── Rename pins for the protected paths' ancestors (see `rename_pin_paths`) ──
    // Read-WRITE self-binds, purely to make each path a mountpoint: Linux
    // refuses to rename or rmdir a mountpoint, which is what stops the
    // read-only binds below being walked around by moving an ancestor aside.
    // Emitted after the writable binds (so the source resolves to the real
    // directory) and before the read-only ones (so those still shadow them).
    for path in overlays.pins {
        if !path.exists() {
            continue;
        }
        let path_str = path.to_string_lossy().into_owned();
        args.extend(["--bind".to_string(), path_str.clone(), path_str]);
    }

    // ── Read-only overlays for git-persistence paths (Finding 1) ──
    // Emitted last so they shadow the writable project bind above.
    for path in overlays.read_only {
        if path.exists() {
            let path_str = path.to_string_lossy().into_owned();
            args.extend(["--ro-bind".to_string(), path_str.clone(), path_str]);
        } else if is_missing_gitdir_dir_overlay(path)
            && bound_writable.iter().any(|w| path.starts_with(w))
        {
            let path_str = path.to_string_lossy().into_owned();
            args.extend([
                "--tmpfs".to_string(),
                path_str.clone(),
                "--remount-ro".to_string(),
                path_str,
            ]);
        }
    }

    // ── Explicit grants inside a read-only overlay, writable again ──
    // Only the granted subtree: the rest of the overlay stays read-only.
    for path in overlays.rebind_writable.iter().filter(|p| p.exists()) {
        let p = path.to_string_lossy().into_owned();
        args.extend(["--bind".to_string(), p.clone(), p]);
    }

    // ── Missing host-persistence dirs (`sandbox.mask_missing_deny_paths`) ──
    // The paths arrive canonical, so the bind check compares like with like,
    // and a resolved parent outside every writable bind is never mkdir'ed.
    for path in overlays
        .mask_missing
        .iter()
        .filter(|p| is_absent_under_real_dir(p) && bound_writable.iter().any(|w| p.starts_with(w)))
    {
        emit_missing_mask(&mut args, path);
    }

    // ── Deny-path masks — emitted last so they shadow every earlier bind ──
    if let Some(placeholder) = &deny_masks.placeholder {
        let ph = placeholder.to_string_lossy().into_owned();
        // Self-mask first: the placeholder lives inside the writable scratch
        // bind, so without this the agent (who owns the inode) could chmod it
        // readable and write to it through the scratch path. The ro-bind over
        // its own path makes every route to the inode read-only (EROFS).
        args.extend(["--ro-bind".to_string(), ph.clone(), ph.clone()]);
        for file in &deny_masks.files {
            let file_str = file.to_string_lossy().into_owned();
            args.extend(["--ro-bind".to_string(), ph.clone(), file_str]);
        }
    }
    for dir in &deny_masks.dirs {
        let dir_str = dir.to_string_lossy().into_owned();
        args.extend(["--tmpfs".to_string(), dir_str]);
    }

    // ── pnpm's store lock dir, back inside the masked runtime dir (#1347) ──
    for dir in deny_masks
        .lock_dirs
        .iter()
        .filter_map(|d| nofollow_bind_path(d))
    {
        let d = dir.to_string_lossy().into_owned();
        args.extend(["--bind".to_string(), d.clone(), d]);
    }

    // ── Grants inside a masked credential directory, bound back (#551) ──
    // A per-file `allow.read ~/.ssh/known_hosts`, or the `--allow-gpg-signing`
    // files in a linked `~/.gnupg`, would otherwise vanish under the tmpfs.
    // The source is the host path, so the tmpfs does not hide it; bwrap
    // creates the mount point inside the tmpfs.
    //
    // Only a rule that enters the credential dir by its own name or its
    // resolved one, and follows no symlink outside it below that
    // ([`reaches_entry_directly`]; `config -> conf.d/work` inside is fine):
    // a link the agent planted in a writable tree must not carry a grant
    // onto the key. User allow paths arrive canonical; the loader refused
    // any whose spelling took such a hop (`credential_link_hop`). Never
    // under a user deny path.
    let mut rebinds: Vec<(PathBuf, bool)> = fs_rules
        .iter()
        .filter_map(|r| {
            let p = r.path.canonicalize().ok()?;
            let inside = deny_masks.credential_dirs.iter().any(|(named, d)| {
                p.starts_with(d) && p != *d && reaches_entry_directly(&r.path, named, d)
            });
            (inside && !deny_masks.user_denied.iter().any(|u| p.starts_with(u)))
                .then_some((p, r.access.write))
        })
        .collect();
    // Path order is by component, so a parent is bound before its children;
    // a writable rule sorts first so the dedup keeps its write.
    rebinds.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    rebinds.dedup_by(|a, b| a.0 == b.0);
    for (path, write) in &rebinds {
        let p = path.to_string_lossy().into_owned();
        let flag = if *write { "--bind" } else { "--ro-bind" };
        args.extend([flag.to_string(), p.clone(), p]);
    }

    // A re-bound directory covers every earlier mount inside it: a user deny
    // (`allow.read ~/.ssh/config.d` with `--deny-path ~/.ssh/config.d/work`),
    // a read-only overlay, a pin. Emit those again on top, in the same order.
    let under_rebind = |p: &Path| rebinds.iter().any(|(r, _)| p.starts_with(r));
    let under_writable_rebind = |p: &Path| {
        rebinds
            .iter()
            .rfind(|(r, _)| p.starts_with(r))
            .is_some_and(|(_, w)| *w)
    };
    for path in overlays
        .pins
        .iter()
        .filter(|p| under_rebind(p) && p.exists())
    {
        let p = path.to_string_lossy().into_owned();
        args.extend(["--bind".to_string(), p.clone(), p]);
    }
    for path in overlays.read_only.iter().filter(|p| under_rebind(p)) {
        if path.exists() {
            let p = path.to_string_lossy().into_owned();
            args.extend(["--ro-bind".to_string(), p.clone(), p]);
        } else if is_missing_gitdir_dir_overlay(path) && under_writable_rebind(path) {
            let p = path.to_string_lossy().into_owned();
            args.extend([
                "--tmpfs".to_string(),
                p.clone(),
                "--remount-ro".to_string(),
                p,
            ]);
        }
    }
    for path in overlays
        .mask_missing
        .iter()
        .filter(|p| under_writable_rebind(p) && is_absent_under_real_dir(p))
    {
        emit_missing_mask(&mut args, path);
    }
    if let Some(placeholder) = &deny_masks.placeholder {
        let ph = placeholder.to_string_lossy().into_owned();
        for file in deny_masks.files.iter().filter(|f| under_rebind(f)) {
            args.extend([
                "--ro-bind".to_string(),
                ph.clone(),
                file.to_string_lossy().into_owned(),
            ]);
        }
    }
    for dir in deny_masks.dirs.iter().filter(|d| under_rebind(d)) {
        args.extend(["--tmpfs".to_string(), dir.to_string_lossy().into_owned()]);
    }

    args
}

/// Mask a missing path from [`Overlays::mask_missing`]: `--ro-bind /dev/null
/// <path>` for `config.worktree` (bwrap creates the empty mountpoint file on
/// the host), or an empty read-only tmpfs for a missing directory.
fn emit_missing_mask(args: &mut Vec<String>, path: &Path) {
    let p = path.to_string_lossy().into_owned();
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name == "config.worktree"
        || crate::sandbox::policy::HOST_PERSISTENCE_MASKABLE_FILES.contains(&name)
    {
        args.extend(["--ro-bind".to_string(), "/dev/null".to_string(), p]);
    } else {
        args.extend([
            "--tmpfs".to_string(),
            p.clone(),
            "--remount-ro".to_string(),
            p,
        ]);
    }
}

/// Whether `path` is a missing `.git/remotes` or `.git/branches` directory
/// inside an existing gitdir (#747).
///
/// `git init` has not created `remotes` or `branches` for years, so `--ro-bind`
/// (which requires the source to exist) left both creatable by the agent on
/// Linux. Because git requires `remotes/<name>` or `branches/<name>` to be a
/// file inside a directory, mounting an empty read-only tmpfs at the missing
/// directory path (`--tmpfs <dir> --remount-ro <dir>`) makes `mkdir` fail with
/// `EEXIST` and any file creation inside fail with `EROFS`, while git treats
/// the empty directory identically to an absent one.
///
/// Callers additionally gate on `path` lying inside a writable bind mount
/// (`bound_writable` or a writable `rebind`): under `--ro-bind / /` or a
/// read-only bind, the parent `.git` is already `EROFS` and bwrap could not
/// create the mountpoint directory.
///
/// Requires:
/// - `path` is named `remotes` or `branches` and is truly absent on the host
///   (not a broken symlink, over which bwrap cannot create a directory mount
///   point).
/// - Its parent exists on the host as a real directory (not a missing `.git` in
///   a non-git project or a worktree `.git` pointer file).
fn is_missing_gitdir_dir_overlay(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|n| n.to_str()),
        Some("remotes" | "branches")
    ) && is_absent_under_real_dir(path)
}

/// `path` is truly absent (not even a broken symlink, over which bwrap cannot
/// create a directory mount point) and its parent is a real directory.
///
/// For `sandbox.mask_missing_deny_paths` the parent check is what keeps a mask
/// from creating anything new in HOME: with a missing parent, bwrap would
/// `mkdir -p` it on the host through the writable bind. Such a path is
/// skipped and the launch warns. The caller hands canonical paths, so a
/// symlinked parent is already resolved here.
fn is_absent_under_real_dir(path: &Path) -> bool {
    if path.symlink_metadata().is_ok() {
        return false;
    }
    path.parent()
        .and_then(|p| p.symlink_metadata().ok())
        .is_some_and(|m| m.is_dir())
}

/// Mount masks for the user's deny paths (`--deny-path` / `deny.paths`).
///
/// Landlock is grant-only — it cannot carve a deny out of an allowed subtree,
/// so deny paths inside granted roots (most commonly the project dir) were
/// previously warning-only on Linux. When Bubblewrap is active, each deny
/// target is shadowed at the mount level instead: directories get an empty
/// tmpfs, files a read-only bind of an unreadable (mode 000) placeholder.
/// The real content is unreachable either way: reads of a masked file fail
/// with EACCES; a masked dir merely reads as empty (macOS SBPL denies both
/// with EACCES). Masks cannot be removed from inside the sandbox: `mount`,
/// `umount2`, `unshare`, and `pivot_root` are all seccomp-denied.
#[derive(Debug, Default)]
pub(crate) struct DenyMasks {
    /// Canonicalized deny targets that are directories.
    dirs: Vec<PathBuf>,
    /// Canonicalized deny targets that are not directories.
    files: Vec<PathBuf>,
    /// Mode-000 empty source file bound over each entry in `files`; lives in
    /// the per-session scratch dir. `None` when `files` is empty.
    placeholder: Option<PathBuf>,
    /// Whether this plan created `placeholder`. When it only named it
    /// (inspect-only), the path is never trusted: it may be anything the agent
    /// left in the cache, so the probe swaps it out.
    placeholder_created: bool,
    /// Deny targets that could not be mount-masked (under a bwrap-managed
    /// mount or `/tmp`, no longer resolvable, or file masks with no usable
    /// placeholder). The caller warns about these when the wrapper is active.
    skipped: Vec<PathBuf>,
    /// How many of the built-in socket masks are actually covered — by their
    /// own entry, or by an ancestor directory mask that shadows them.
    socket_masks: usize,
    /// Built-in sockets that exist but got no mask (no placeholder, e.g.
    /// `--no-scratch-dir`), so they stay reachable. Ones under `/tmp` are not
    /// counted: the private `/tmp` tmpfs already hides them (#805).
    socket_unmasked: usize,
    /// How many entries came from the user's deny paths. Tracked separately so
    /// the deny-path diagnostics report only what the user asked for.
    user_masks: usize,
    /// Why the placeholder could not be created, when that is what forced
    /// file masks into `skipped`. Reported by the caller rather than warned
    /// about here: this runs before we know whether bwrap will be used at
    /// all, and under `--no-bubblewrap` the warning would be noise.
    placeholder_error: Option<String>,
    /// The kept directory masks that came from `credentials` (#551), as
    /// `(named, target)`. Grants inside one are bound back after it
    /// ([`build_bwrap_args`]).
    credential_dirs: Vec<(PathBuf, PathBuf)>,
    /// The user's deny paths, canonical. Nothing under one is bound back.
    user_denied: Vec<PathBuf>,
    /// pnpm's store lock dir when a built-in socket mask covers it, bound back
    /// after the mask.
    lock_dirs: Vec<PathBuf>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    User,
    Socket,
    Credential,
    HostState,
}

impl DenyMasks {
    /// Whether `path` (canonical) is masked, by its own entry or by a
    /// directory mask above it.
    pub(crate) fn covers(&self, path: &Path) -> bool {
        self.dirs.iter().any(|d| path.starts_with(d)) || self.files.iter().any(|f| f == path)
    }

    /// Whether cplt's own mask on `dir` hides `grant`, or the part of `grant`
    /// inside `dir`. Not when the user denied that path too, or when pnpm's
    /// lock dir is bound back there. Both paths canonical.
    pub(crate) fn hides_grant(&self, dir: &Path, grant: &Path) -> bool {
        let hidden = if grant.starts_with(dir) {
            grant
        } else if dir.starts_with(grant) {
            dir
        } else {
            return false;
        };
        self.covers(dir)
            && !self
                .user_denied
                .iter()
                .chain(&self.lock_dirs)
                .any(|p| hidden.starts_with(p))
    }

    /// Number of masks that came from the user's `--deny-path` / `deny.paths`.
    pub(crate) fn mask_count(&self) -> usize {
        self.user_masks
    }

    /// Number of masks that came from the built-in UNIX-socket set
    /// ([`crate::sandbox::policy::socket_mask_paths`]).
    pub(crate) fn socket_mask_count(&self) -> usize {
        self.socket_masks
    }

    /// Built-in sockets that exist on the host and are still reachable.
    pub(crate) fn socket_unmasked_count(&self) -> usize {
        self.socket_unmasked
    }

    pub(crate) fn skipped(&self) -> &[PathBuf] {
        &self.skipped
    }

    pub(crate) fn placeholder_error(&self) -> Option<&str> {
        self.placeholder_error.as_deref()
    }
}

/// Build mount masks from the user's deny paths.
///
/// Every input now arrives absolute: CLI and global-config paths are
/// canonicalized up front (`canonicalize_deny_paths` and `resolve_config_path`
/// both hard-fail on paths that do not resolve), and repo `.cplt.toml` paths
/// are anchored and canonicalize-if-present by `resolve_repo_path`
/// (navikt/cplt#179). So the absolute check below is a backstop, not routine
/// filtering, and re-canonicalization mainly guards races (a path deleted since
/// startup). The one case still expected here is a repo deny path naming a
/// directory that does not exist yet — enforceable on macOS, unmaskable here.
/// Entries that cannot be masked are recorded in `skipped` for the caller to
/// warn about:
///
/// - paths that fail to canonicalize (vanished since startup) or are relative
/// - paths under bwrap-managed mounts (`/proc`, `/dev`, `/sys`) and under
///   `/tmp` — host `/tmp` is already invisible behind the private tmpfs.
///   This deliberately leaves a deny subpath *inside a project dir that
///   itself lives under `/tmp`* unmasked: its mount point may not exist in
///   the private tmpfs and a failing mount would sink the whole wrapper
///
/// Dropped but *not* recorded as skipped (the ancestor mask already covers
/// them): dirs nested under another masked dir, and files under any masked
/// dir — their mount points vanish once the ancestor tmpfs is mounted (bwrap
/// would otherwise error and sink the wrapper).
///
/// `socket_masks` carries the built-in UNIX-socket set (see
/// [`crate::sandbox::policy::socket_mask_paths`]). It goes through exactly the
/// same machinery — the caller has already dropped the entries that do not
/// exist on this host; one lands in `skipped` only without a placeholder or
/// under `/tmp`, and outside `/tmp` it counts in `socket_unmasked` (#805) — and
/// is only counted separately so the deny-path diagnostics keep reporting the
/// user's own paths.
///
/// `credentials` carries the resolved credential entries inside a granted
/// tree (`landlock_mod::credential_links`, #551), counted in neither total.
/// One that cannot be masked is not put in `skipped`, which reports the
/// user's deny paths; the caller asks [`DenyMasks::covers`] and warns itself.
///
/// `lock_dirs` holds pnpm's store lock dir (#1347). One hidden only because
/// the MCP broker masks the runtime dir above it is bound back; nothing else
/// in there is.
/// Not one that holds a masked socket: the bind would show it again.
///
/// `host_state` carries directories that belong to processes outside the
/// sandbox (`policy::gradle_daemon_dirs`). Treated like the credentials, except
/// that no grant inside one is bound back.
///
/// Without `create` the placeholder is only named, never created or touched:
/// inspect-only runs write nothing to the host (#1198), and
/// [`test_functionality`] probes without it. The caller decides, because only
/// it knows whether `scratch_dir` is a real session dir (a launch, or `cplt
/// check`'s live probes) or a would-be path that may not exist,
/// where whatever already sits there must not be followed.
pub(crate) fn plan_deny_masks(
    extra_deny: &[PathBuf],
    socket_masks: &[PathBuf],
    credentials: &[CredentialLink],
    lock_dirs: &[PathBuf],
    host_state: &[PathBuf],
    scratch_dir: Option<&Path>,
    create: bool,
) -> DenyMasks {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut files: Vec<PathBuf> = Vec::new();
    let mut skipped: Vec<PathBuf> = Vec::new();
    // Canonicalized paths by origin. Kept apart (rather than one list and a
    // negation) because a path can legitimately be in both: a user
    // `--deny-path /run/docker.sock` names something the built-in socket set
    // already covers, and it must count for both, not neither.
    let mut socket_canon: Vec<PathBuf> = Vec::new();
    let mut user_canon: Vec<PathBuf> = Vec::new();
    for (path, origin) in extra_deny
        .iter()
        .map(|p| (p, Origin::User))
        .chain(socket_masks.iter().map(|p| (p, Origin::Socket)))
        .chain(credentials.iter().map(|l| (&l.target, Origin::Credential)))
        .chain(host_state.iter().map(|p| (p, Origin::HostState)))
    {
        let mut skip = |p: PathBuf| {
            if !matches!(origin, Origin::Credential | Origin::HostState) {
                skipped.push(p);
            }
        };
        if !path.is_absolute() {
            skip(path.clone());
            continue;
        }
        let Ok(canon) = path.canonicalize() else {
            skip(path.clone());
            continue;
        };
        match origin {
            Origin::User => user_canon.push(canon.clone()),
            Origin::Socket => socket_canon.push(canon.clone()),
            Origin::Credential | Origin::HostState => {}
        }
        // A socket under /tmp is masked anyway: a grant can bind its host
        // directory back over the private tmpfs, and the masks come last.
        let tmp_socket = origin == Origin::Socket && !canon.is_dir();
        if canon.starts_with("/proc")
            || canon.starts_with("/dev")
            || canon.starts_with("/sys")
            || (canon.starts_with("/tmp") && !tmp_socket)
        {
            skip(canon);
            continue;
        }
        if canon.is_dir() {
            dirs.push(canon);
        } else {
            files.push(canon);
        }
    }

    // A mask nested in another is redundant, except under a credential-only
    // mask: grants inside that one are bound back on top (#551), and a user
    // deny or socket mask below must be there to re-apply after them.
    let cred_only = |d: &PathBuf| {
        credentials.iter().any(|l| l.target == *d)
            && !user_canon.contains(d)
            && !socket_canon.contains(d)
    };
    let shadowed = |kept: &[PathBuf], p: &PathBuf| {
        kept.iter()
            .any(|k| p.starts_with(k) && (p == k || !cred_only(k)))
    };
    dirs.sort_by_key(|p| p.components().count());
    let mut kept_dirs: Vec<PathBuf> = Vec::new();
    for dir in dirs {
        if !shadowed(&kept_dirs, &dir) {
            kept_dirs.push(dir);
        }
    }
    files.retain(|f| !shadowed(&kept_dirs, f));
    files.sort();
    files.dedup();

    // A file mask needs the placeholder as its bind source; without one those
    // deny paths are unenforced, so they move to `skipped` with the reason.
    // Credential-only files do not: the caller finds them uncovered.
    let reported = |f: &PathBuf| user_canon.contains(f) || socket_canon.contains(f);
    let mut placeholder_error = None;
    let placeholder = if files.is_empty() {
        None
    } else {
        match scratch_dir.map(|s| {
            if create {
                create_mask_placeholder(s)
            } else {
                Ok(s.join(MASK_PLACEHOLDER))
            }
        }) {
            Some(Ok(path)) => Some(path),
            Some(Err(e)) => {
                placeholder_error = Some(format!("cannot create deny-mask placeholder: {e}"));
                skipped.extend(files.drain(..).filter(reported));
                None
            }
            None => {
                placeholder_error = Some("no scratch dir available".to_string());
                skipped.extend(files.drain(..).filter(reported));
                None
            }
        }
    };

    // Deduplicate before counting. `/var/run` is a symlink to `/run` on most
    // distributions, so `/var/run/docker.sock` and `/run/docker.sock`
    // canonicalize to one path; `files` already dedups, and without this the
    // message would claim two masks for one socket.
    socket_canon.sort();
    socket_canon.dedup();
    user_canon.sort();
    user_canon.dedup();

    // Counted by *coverage*, not by surviving entries: a socket mask pruned
    // because a user deny path (or another mask) already tmpfs-es its parent
    // is still masked. Counting entries would report 0 escape sockets for a
    // run that in fact covers all of them, e.g. `--deny-path /run/user/<uid>`.
    let socket_masks = socket_canon
        .iter()
        .filter(|p| kept_dirs.iter().any(|k| p.starts_with(k)) || files.contains(p))
        .count();
    let socket_unmasked = socket_canon
        .iter()
        .filter(|p| {
            // bwrap gives these fresh mounts, which hide the host socket.
            !["/proc", "/dev", "/sys"].iter().any(|m| p.starts_with(m)) && skipped.contains(p)
        })
        .count();
    // Counted by origin, not as "everything that is not a socket mask": a path
    // the user denied that also appears in the built-in set is still a deny
    // path they asked for, and subtracting it would drop the "Deny paths
    // enforced" line entirely for a run that does enforce them.
    let user_masks = kept_dirs
        .iter()
        .chain(files.iter())
        .filter(|p| user_canon.contains(*p))
        .count();
    let credential_dirs = credentials
        .iter()
        .filter(|l| kept_dirs.contains(&l.target))
        .map(|l| (l.named.clone(), l.target.clone()))
        .collect();

    let lock_dirs = lock_dirs
        .iter()
        .filter(|d| {
            kept_dirs
                .iter()
                .any(|k| d.starts_with(k) && socket_canon.contains(k))
                && !socket_canon.iter().any(|s| s.starts_with(d))
        })
        .cloned()
        .collect();

    DenyMasks {
        dirs: kept_dirs,
        files,
        placeholder_created: create && placeholder.is_some(),
        placeholder,
        skipped,
        socket_masks,
        socket_unmasked,
        user_masks,
        placeholder_error,
        credential_dirs,
        user_denied: user_canon,
        lock_dirs,
    }
}

/// [`plan_deny_masks`] for a launch, as the tests call it.
#[cfg(test)]
pub(crate) fn build_deny_masks(
    extra_deny: &[PathBuf],
    socket_masks: &[PathBuf],
    credentials: &[CredentialLink],
    scratch_dir: Option<&Path>,
) -> DenyMasks {
    plan_deny_masks(
        extra_deny,
        socket_masks,
        credentials,
        &[],
        &[],
        scratch_dir,
        true,
    )
}

const MASK_PLACEHOLDER: &str = "deny-mask";

/// Create the mode-000 empty file used as the bind source for file masks.
fn create_mask_placeholder(scratch: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = scratch.join(MASK_PLACEHOLDER);
    // Planned more than once per launch (the MCP broker check, #834, then
    // `prepare`): the earlier copy is mode 000, so write would fail. The
    // agent has not started yet, so the file is still cplt's own.
    let _ = std::fs::remove_file(&path);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o000)
        .open(&path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;
    Ok(path)
}

/// Expand a [`Protected::rel`] under `base` into the concrete paths to bind.
///
/// A literal `rel` is one path. `refs/remotes/*/HEAD` is the one entry with a
/// wildcard component, and bubblewrap binds paths, not patterns — so the `*` is
/// resolved by listing the directory **at launch**.
///
/// That leaves one remote-HEAD gap Linux cannot close and macOS does (its rule
/// is a regex, matched at syscall time): a remote created mid-session by
/// `git remote add` + `git fetch` has no `HEAD` file to bind, so its symref
/// stays writable for the rest of the run.
///
/// `packed-refs` is NOT such a gap: symbolic refs are never packed, so on the
/// `files` backend the loose `HEAD` always exists when the symref does.
///
/// The `reftable` backend (git 2.45+) is a different matter, and it defeats the
/// leaf deny on BOTH platforms: the ref is not a file there at all, it lives in
/// the binary tables under `.git/reftable/`, so there is nothing to bind on
/// Linux and nothing for the macOS regex to match. `gate_git` blocks the write
/// form of `git symbolic-ref` on `refs/remotes/*/HEAD` for that reason — a path
/// rule cannot see a ref that is not a path.
fn expand_rel(base: &Path, rel: &str) -> Vec<PathBuf> {
    // `refs/remotes/*/HEAD` has a suffix after the wildcard; `refs/remotes/*`
    // (an ancestor of it, see `rename_pin_paths`) ends at the wildcard itself.
    let (prefix, suffix) = match rel.split_once("/*/") {
        Some((prefix, suffix)) => (prefix, suffix),
        None => match rel.strip_suffix("/*") {
            Some(prefix) => (prefix, ""),
            None => return vec![base.join(rel)],
        },
    };
    // `join("")` would append a trailing separator, so the no-suffix case keeps
    // the entry path as-is.
    let dir = base.join(prefix);
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|e| {
            if suffix.is_empty() {
                e.path()
            } else {
                e.path().join(suffix)
            }
        })
        .filter(|p| p.exists())
        .collect()
}

/// Repositories nested inside the writable roots, so their protected paths get
/// the same treatment the roots' own do — read-only binds *and* rename pins.
///
/// macOS expresses the `nested` entries of [`PROTECTED_IN_ROOT`] as a regex that
/// matches at any depth. bubblewrap has no regex: it binds paths, so the paths
/// have to be found. Until they were, `<root>/x/.git/hooks` was writable on
/// Linux while the identical path was denied on macOS — and a hook planted
/// there runs **unsandboxed** on the user's next git operation in that
/// repository ([#344](https://github.com/navikt/cplt/issues/344)).
///
/// # What is bounded, and what that costs
///
/// A writable root is arbitrary — it can be a home directory or a network
/// mount — so the walk is bounded to `MAX_DEPTH` levels and [`NESTED_SCAN_LIMIT`](crate::sandbox::NESTED_SCAN_LIMIT)
/// *directories* (files are not counted: an agent should not be able to spend
/// the budget by touching files). Breadth-first, and each directory's entries
/// sorted, so the same tree yields the same set on every launch and the
/// shallowest repositories are found first.
///
/// The cap is reachable by an agent that creates enough directories, and the
/// caller says so rather than letting a silent truncation pass for coverage.
/// The limit is generous — 20 000 directories is about 40 ms on a warm cache —
/// because the failure mode of a small limit is lost protection, not lost time.
///
/// # Symlinks are not followed
///
/// `entry.file_type()` does not follow, deliberately. Following would let a
/// symlink inside a granted tree pull a repository *outside* it into the bind
/// set, and would make the walk vulnerable to cycles. It also keeps the bind
/// destinations real directories: bubblewrap refuses to mount onto a symlink
/// and fails the whole wrapper, which would downgrade the session to
/// Landlock-only — a way for one session to remove bubblewrap from the next.
///
/// Returns the repositories found, and whether the walk stopped at its cap.
pub(crate) fn nested_repo_roots(roots: &[&Path]) -> (Vec<PathBuf>, bool) {
    /// How far below a writable root a nested repository is looked for. Three
    /// covers the layouts people actually use, `~/src/<repo>` through
    /// `~/go/src/github.com/<org>/<repo>` when the grant is `~/go/src`.
    const MAX_DEPTH: usize = 3;
    repo_walk(roots, MAX_DEPTH, dot_git_exists, None)
}

/// Project-internal paths re-bound **read-only** when Bubblewrap is active, to
/// restore the macOS write-deny parity that Landlock cannot express (they live
/// inside the writable project tree, which Landlock cannot carve a sub-deny out
/// of). Only paths that exist on disk are ultimately bound (see
/// [`build_bwrap_args`]).
///
/// **The set itself is not decided here.** It is the `LinuxCoverage::Bwrap`
/// subset of [`PROTECTED_IN_ROOT`] and [`PROTECTED_IN_GITDIR`], which macOS
/// reads too; every entry those tables mark `LinuxCoverage::Gap` records, in
/// place, why Linux does not carry it. Notably `.git/config` stays writable
/// here by deliberate trade — with the residual that `core.hooksPath` can
/// still redirect hooks away from the read-only `hooks` bind. See SECURITY.md.
///
/// # Every writable root, not just the project
///
/// `write_roots` is the project directory **plus every `allow.write` grant**.
/// Before #212 only the project was protected, so a sibling repo granted with
/// `--allow-write` had a fully writable `.git/hooks` — and a hook planted there
/// runs *unsandboxed* on the user's next git operation in that repo.
///
/// # Worktrees, bare repos
///
/// In a git **worktree**, `<root>/.git` is a *file* (a gitdir pointer), so
/// `<root>/.git/hooks` does not exist and the real hooks live under the shared
/// common dir; in a **bare** repo they live at `<root>/hooks`. `git_dirs`
/// carries those resolved `.git` directories (the project's `git_common_dir`
/// plus one per granted path that needs it — see `discover::git_dir_of`), and
/// each contributes the same gitdir-relative set. Non-existent paths are
/// skipped downstream (see [`build_bwrap_args`]), and the result is
/// deduplicated, so overlapping roots never double-bind.
pub(crate) fn git_persistence_paths(write_roots: &[&Path], git_dirs: &[&Path]) -> Vec<PathBuf> {
    // Which paths are protected is decided once, in `policy::PROTECTED_IN_ROOT`
    // and `policy::PROTECTED_IN_GITDIR`. This function decides only *how*:
    // a read-only bind, for the subset Linux can carry. Entries marked
    // `LinuxCoverage::Gap` are skipped on purpose and each carries the reason.
    //
    // `<root>/.git` is one of the git directories every writable root
    // contributes, exactly as on macOS, so `.git/hooks` falls out of the gitdir
    // table rather than being named again here.
    let bwrap = |set: &'static [Protected]| {
        set.iter()
            .filter(|p| p.linux == LinuxCoverage::Bwrap)
            .map(|p| p.rel)
    };
    let under = |base: PathBuf, rel: &str| expand_rel(&base, rel);
    let mut paths: Vec<PathBuf> = Vec::new();
    for root in write_roots {
        paths.extend(bwrap(PROTECTED_IN_ROOT).flat_map(|rel| under(root.to_path_buf(), rel)));
        paths.extend(bwrap(PROTECTED_IN_GITDIR).flat_map(|rel| under(root.join(".git"), rel)));
    }
    for dir in git_dirs {
        paths.extend(bwrap(PROTECTED_IN_GITDIR).flat_map(|rel| under(dir.to_path_buf(), rel)));
    }
    paths.sort();
    paths.dedup();
    paths
}

/// Git directories, and the ancestors of every protected path — inside a
/// gitdir ([`PROTECTED_IN_GITDIR`]) and inside a writable root
/// ([`PROTECTED_IN_ROOT`]) — bind-mounted **read-write onto themselves** so
/// each becomes a mountpoint.
///
/// A read-only bind pins a path's *content*; it does not pin the path's
/// *name*. `rename(2)` and `rmdir(2)` of a directory that merely contains a
/// mount still succeed, so with only the `refs/remotes/*/HEAD` bind in place an
/// agent could move `refs/remotes` aside, create a fresh
/// `refs/remotes/origin/HEAD` — a path with no mount on it, hence writable —
/// and be done. Linux refuses to rename or remove a *mountpoint* itself
/// (`vfs_rename` / `vfs_rmdir` return `EBUSY` for `is_local_mountpoint`), so
/// self-binding each ancestor is what makes the leaf bind mean what it says.
/// This is the Linux half of the macOS `file-write-unlink` denies emitted by
/// `profile::emit_gitdir_denies` and `profile::emit_sensitive_project_denies`.
///
/// The root table has the same hole and it was worse (GHSA-39xf-9j26-f82m):
/// `.github/hooks` and `.agents/plugins` execute on the HOST in a later
/// session, and `mv .github .gh2 && echo evil > .gh2/hooks/evil.json && mv
/// .gh2 .github` planted a hook without writing a single bound path. So
/// `.github`, `.agents`, `.claude`, `.opencode` and `.pi` are pinned too — the
/// accepted cost is that renaming or removing them inside the sandbox fails
/// (docs/known-impacts.md).
///
/// The bind is read-**write**: git writes refs into these directories on every
/// fetch, and `.git` itself has to stay writable for the index and lock files.
///
/// The gitdir itself is in the set for the same reason its macOS counterpart
/// is: without it, `mv .git g2 && mkdir .git` recreates an unprotected
/// repository and every path rule below it is moot.
///
/// Costs, both accepted: `rmdir` of a pinned directory now fails with `EBUSY`,
/// so git's `try_remove_empty_parents` (after `fetch --prune`, `pack-refs`, or
/// a ref delete) leaves an empty `refs/remotes/<remote>` behind instead of
/// removing it — it ignores the error and stops, so nothing fails; and `rm -rf`
/// of a pinned directory fails inside the sandbox, which is what macOS already
/// does for `.git`.
///
/// Every name is listed whether or not it exists on disk, so the set is
/// derived from the tables and an entry added later cannot skip its ancestors.
/// Only the ones that exist at launch are actually bound — `bwrap` errors on a
/// missing bind source, and a mountpoint cannot be made on a path that is not
/// there (issue #417). So a `.github` the repo does not have yet, or a remote
/// created mid-session by `git remote add`, is unpinned for the rest of the
/// run: the same launch-time limitation already recorded on [`expand_rel`].
pub(crate) fn rename_pin_paths(write_roots: &[&Path], git_dirs: &[&Path]) -> Vec<PathBuf> {
    let ancestors = |set: &'static [Protected]| {
        set.iter()
            .filter(|p| p.linux == LinuxCoverage::Bwrap)
            .flat_map(|p| rel_ancestors(p.rel))
    };
    // The gitdir itself, plus the ancestors of the names protected inside it.
    let gitdir_pins = |base: &Path| -> Vec<PathBuf> {
        std::iter::once(base.to_path_buf())
            .chain(ancestors(PROTECTED_IN_GITDIR).flat_map(|rel| expand_rel(base, rel)))
            .collect()
    };
    let mut paths: Vec<PathBuf> = Vec::new();
    for root in write_roots {
        paths.extend(gitdir_pins(&root.join(".git")));
        // The writable root itself is not pinned — it is the tree the sandbox
        // grants — but the ancestors of the paths protected inside it are, so
        // `.github` cannot be moved aside and `.github/hooks` written under a
        // name no bind covers (GHSA-39xf-9j26-f82m).
        for rel in ancestors(PROTECTED_IN_ROOT) {
            paths.extend(expand_rel(root, rel));
        }
        // When a writable root (such as a `--repo-dir` or a nested repository)
        // sits inside an outer writable root, pin the nested root directory
        // itself and every intermediate ancestor below the outer root so the
        // whole repository directory cannot be renamed aside (`mv sub sub.bak`)
        // to replace it with a freshly initialized repo for the next session.
        let outer = write_roots
            .iter()
            .copied()
            .filter(|w| *root != *w && root.starts_with(w))
            .min_by_key(|w| w.components().count());
        if let Some(outer) = outer {
            for anc in root
                .ancestors()
                .take_while(|a| a.starts_with(outer) && *a != outer)
            {
                paths.push(anc.to_path_buf());
            }
        }
    }
    for dir in git_dirs {
        paths.extend(gitdir_pins(dir));
    }
    // Shortest first, so an outer pin is mounted before the ones beneath it.
    paths.sort();
    paths.dedup();
    paths
}

/// Resolve whether bubblewrap should wrap this run, and build the wrapper.
///
/// Single strictness-parameterised path so the `Some(true)` and `None` arms no
/// longer duplicate the availability → probe → build sequence:
/// - `Some(false)` → never wrap.
/// - `Some(true)`  → wrap, or return `Err` (caller bails).
/// - `None`        → wrap if available, else warn and fall back (`Ok(None)`).
///
/// The `fs_rules`/`net_rules` clones happen only on the arms that actually
/// build a wrapper — never on the disabled or fallback paths.
pub(crate) fn resolve(
    use_bubblewrap: Option<bool>,
    netns: bool,
    policy: &LandlockPolicy,
    overlays: Overlays<'_>,
    deny_masks: &DenyMasks,
) -> Result<Option<BubblewrapWrapper>, String> {
    // Before either arm: auto-detect turns a `build_wrapper` error into a
    // Landlock-only fallback, and a symlink swapped into a cache-exec path is
    // a refusal, not a reason to drop bubblewrap's masks.
    if use_bubblewrap != Some(false) {
        for rule in policy.fs_rules.iter().filter(|r| r.nofollow) {
            landlock_mod::nofollow_host_id(&rule.path)?;
        }
        let (refusal, warnings, _) = symlinked_overlays(&policy.fs_rules, overlays);
        if let Some(refusal) = refusal {
            return Err(refusal);
        }
        for w in warnings {
            crate::ui::warn_id("warn.bubblewrap-overlay-link", &w);
        }
    }
    match use_bubblewrap {
        Some(false) => Ok(None),
        Some(true) => build_wrapper(policy, overlays, deny_masks, true, netns)
            .map(Some)
            .map_err(|e| {
                format!(
                    "Bubblewrap explicitly requested but unavailable: {e}. \
                 Install bubblewrap or remove --use-bubblewrap."
                )
            }),
        None => match build_wrapper(policy, overlays, deny_masks, false, netns) {
            Ok(wrapper) => Ok(Some(wrapper)),
            Err(e) => {
                if e.starts_with("bwrap test failed") {
                    PROBE_FAILED.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                crate::ui::warn_id(
                    "warn.bubblewrap-unavailable",
                    &format!("Bubblewrap unavailable ({e}). Using Landlock + seccomp only."),
                );
                Ok(None)
            }
        },
    }
}

/// Checks the read-only overlays and rename pins for a symlink at or above
/// them, below the writable root that holds them.
///
/// bwrap resolves a bind destination through links. A relative link moves the
/// read-only bind onto its target and leaves the link itself replaceable; an
/// absolute one makes bwrap abort, which auto-detect would turn into a
/// Landlock-only session without any of the overlays.
///
/// For a path in [`Overlays::host_run`] (git persistence and the repository
/// files agents load, at any depth: nested repositories are in it too), or a
/// pin above one, this is a refusal: what lands there runs unsandboxed. Any
/// other overlay, such as a stow-style link to an agent's `settings.json`, is
/// bound at its resolved target by [`build_bwrap_args`] and gets a warning, so
/// existing dotfile setups keep working and bwrap never aborts on the link.
///
/// Only components below the deepest writable root holding the path are
/// checked: the agent cannot plant a link above it, and hosts and dotfile
/// setups legitimately link `/home` or a whole agent config dir. This is a
/// point-in-time check at launch; a link created later meets the bind already
/// mounted on the real directory.
///
/// Returns the refusal, if any, the warnings, and for each linked overlay the
/// vetted target to bind instead (`None`: dangling, leave the overlay out).
/// The caller binds exactly these, so the link is resolved once.
pub(crate) fn symlinked_overlays(fs_rules: &[FsRule], overlays: Overlays<'_>) -> LinkCheck {
    let roots: Vec<PathBuf> = fs_rules
        .iter()
        .filter(|r| r.access.write || r.access.create_dirs)
        .flat_map(|r| [Some(r.path.clone()), r.path.canonicalize().ok()])
        .flatten()
        // A private tmpfs in the namespace: host links there cannot be replaced.
        .filter(|p| p != Path::new("/tmp"))
        .collect();
    let mut warnings = Vec::new();
    let mut targets: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    for path in overlays.read_only.iter().chain(overlays.pins) {
        if targets.iter().any(|(l, _)| l == path) {
            continue;
        }
        // The deepest root only: a linked agent config dir (`~/.copilot` into a
        // dotfiles repo) is itself a root, and the agent cannot replace it.
        let Some(root) = roots
            .iter()
            .filter(|r| path.starts_with(r))
            .max_by_key(|r| r.components().count())
        else {
            continue;
        };
        let rel = path.strip_prefix(root).unwrap_or(Path::new(""));
        let mut cur = root.clone();
        for part in rel.components() {
            cur.push(part);
            if !std::fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
                continue;
            }
            // A pin counts when it holds a host-run path, as `.github` does.
            if overlays.host_run.iter().any(|h| h.starts_with(path)) {
                return (
                    Some(format!(
                        "`{}` is a symbolic link at or above `{}`, a path whose contents \
                         run on the host, so cplt will not launch through it. Replace the \
                         link with a copy, or for a hooks directory remove the link and \
                         point git at the shared hooks with `git config core.hooksPath <dir>`.",
                        cur.display(),
                        path.display()
                    )),
                    warnings,
                    targets,
                );
            }
            let target = match check_link_target(path, &cur, fs_rules, overlays, &roots) {
                Ok(target) => target,
                Err(why) => {
                    return (
                        Some(format!(
                            "`{}` is a symbolic link at or above `{}`, which cplt mounts \
                         read-only, and its target {why}. Replace the link with a copy.",
                            cur.display(),
                            path.display()
                        )),
                        warnings,
                        targets,
                    );
                }
            };
            warnings.push(if target.is_some() {
                format!(
                    "`{}` is a symbolic link, so the read-only mount for `{}` lands on its \
                     target and the link itself stays replaceable. Replace the link with a \
                     copy to protect it.",
                    cur.display(),
                    path.display()
                )
            } else {
                format!(
                    "`{}` is a symbolic link to nothing, so `{}` is not mounted read-only \
                     this session. Remove the link or create its target.",
                    cur.display(),
                    path.display()
                )
            });
            targets.push((path.clone(), target));
            break;
        }
    }
    (None, warnings, targets)
}

/// What [`symlinked_overlays`] found: refusal, warnings, vetted targets.
pub(crate) type LinkCheck = (Option<String>, Vec<String>, Vec<(PathBuf, Option<PathBuf>)>);

/// `paths` with each linked entry replaced by its vetted target, and dangling
/// ones dropped.
fn with_targets(paths: &[PathBuf], targets: &[(PathBuf, Option<PathBuf>)]) -> Vec<PathBuf> {
    paths
        .iter()
        .filter_map(|p| match targets.iter().find(|(l, _)| l == p) {
            Some((_, t)) => t.clone(),
            None => Some(p.clone()),
        })
        .collect()
}

/// `path` with `.` and `..` folded, without touching the filesystem.
fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            c => out.push(c),
        }
    }
    out
}

/// Where a linked overlay may be bound ([`overlay_bind_path`]). The agent can
/// retarget the link between sessions, so only a plain file or directory of
/// the user's own, away from everything else the mount plan touches, is
/// accepted: not `/`, `/proc`, `/dev`, `/sys` or `/tmp` (bwrap's own mounts),
/// not an ancestor of another bind (it would cover it), and not inside a
/// writable root (where the agent controls what sits there).
fn check_link_target(
    path: &Path,
    link: &Path,
    fs_rules: &[FsRule],
    overlays: Overlays<'_>,
    roots: &[PathBuf],
) -> Result<Option<PathBuf>, &'static str> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let Ok(target) = path.canonicalize() else {
        // Dangling: nothing to bind. Refused only where the agent could
        // create the target and have it bound next time unvetted.
        let dest = std::fs::read_link(link).map_err(|_| "cannot be read")?;
        let dest = lexical(&link.parent().unwrap_or(Path::new("/")).join(dest));
        let dest = dest.join(path.strip_prefix(link).unwrap_or(Path::new("")));
        if roots.iter().any(|r| dest.starts_with(r)) {
            return Err("is missing inside a writable grant");
        }
        return Ok(None);
    };
    if ["/proc", "/dev", "/sys", "/tmp"]
        .iter()
        .any(|m| target.starts_with(m))
        || target == Path::new("/")
    {
        return Err("is a system mount");
    }
    let mut others = fs_rules
        .iter()
        .map(|r| &r.path)
        .chain(overlays.read_only)
        .chain(overlays.pins)
        .chain(overlays.mask_missing);
    if others.any(|o| {
        o.canonicalize()
            .is_ok_and(|c| c != target && c.starts_with(&target))
    }) {
        return Err("holds another path in the mount plan");
    }
    if roots.iter().any(|r| target.starts_with(r)) {
        return Err("is inside a writable grant");
    }
    let meta = std::fs::metadata(&target).map_err(|_| "cannot be read")?;
    // SAFETY: getuid has no preconditions and cannot fail.
    let uid = unsafe { libc::getuid() };
    // Root-owned and not group- or other-writable: read-only to the agent
    // anyway (`/nix/store`, `/etc`).
    let owner_ok = meta.uid() == uid || (meta.uid() == 0 && meta.permissions().mode() & 0o022 == 0);
    if !(meta.is_file() || meta.is_dir()) || !owner_ok {
        return Err("is not a plain file or directory owned by you or root");
    }
    Ok(Some(target))
}

/// Whether this bwrap accepts `--disable-userns` (bubblewrap 0.8+).
///
/// The flag caps nested user namespaces inside the sandbox at zero, a second
/// layer behind the seccomp clone/unshare deny (#1191). Older bwrap rejects
/// unknown options, so it is passed only when `--help` lists it; without it
/// seccomp alone still refuses nested namespaces.
#[allow(clippy::disallowed_methods)] // bwrap_path comes from git::trusted_binary("bwrap")
fn supports_disable_userns(bwrap_path: &Path) -> bool {
    crate::clean_env::helper_command(bwrap_path)
        .arg("--help")
        .output()
        .is_ok_and(|o| help_lists_disable_userns(&String::from_utf8_lossy(&o.stdout)))
}

fn help_lists_disable_userns(help: &str) -> bool {
    help.split_whitespace().any(|w| w == "--disable-userns")
}

pub(crate) fn build_wrapper(
    policy: &LandlockPolicy,
    overlays: Overlays<'_>,
    deny_masks: &DenyMasks,
    strict: bool,
    netns: bool,
) -> Result<BubblewrapWrapper, String> {
    let bwrap_path = check_availability().ok_or_else(|| {
        format!(
            "bwrap not found in {}",
            crate::git::TRUSTED_BIN_DIRS.join(", ")
        )
    })?;
    // `resolve` checked already and printed the warnings; the doctor, probe
    // and post-#553 rebuild reach here directly. Each link is resolved once,
    // here, and the probe and the final args bind the same vetted targets.
    let (refusal, _, targets) = symlinked_overlays(&policy.fs_rules, overlays);
    if let Some(refusal) = refusal {
        return Err(refusal);
    }
    let read_only = with_targets(overlays.read_only, &targets);
    let pins = with_targets(overlays.pins, &targets);
    let overlays = Overlays {
        read_only: &read_only,
        pins: &pins,
        ..overlays
    };
    let bind_rules = mount_rules(policy);
    let disable_userns = supports_disable_userns(&bwrap_path);
    test_functionality(
        &bwrap_path,
        &bind_rules,
        overlays,
        deny_masks,
        netns,
        disable_userns,
    )?;
    let mut bwrap_args = build_bwrap_args(&bind_rules, overlays, deny_masks);
    if netns {
        bwrap_args.push("--unshare-net".to_string());
    }
    if disable_userns {
        bwrap_args.push("--disable-userns".to_string());
    }
    Ok(BubblewrapWrapper {
        bwrap_path,
        bwrap_args,
        fs_rules: policy.fs_rules.clone(),
        net_rules: policy.net_rules.clone(),
        bind_rules: policy.bind_rules.clone(),
        restrict_net_connect: policy.restrict_net_connect,
        restrict_net_bind: policy.restrict_net_bind,
        // proxy.netns: a spawn failure must not fall back to the shared network.
        strict: strict || netns,
        deny_mask_count: deny_masks.mask_count(),
        socket_mask_count: deny_masks.socket_mask_count(),
        proc_limited_on_fallback: false,
        ro_overlays_on_fallback: Vec::new(),
        proxy_forced: policy.proxy_forced,
        plain_file: policy.plain_file,
    })
}

/// Where to `--bind` a [`FsRule::nofollow`] rule: its own path, if that opens
/// with no symlink in any component, else nothing.
fn nofollow_bind_path(path: &Path) -> Option<PathBuf> {
    landlock_mod::open_nofollow_rule(path).ok()??;
    Some(path.to_path_buf())
}

/// Bind a file granted after [`build_wrapper`] (OpenCode v2's host prompt
/// history, #796) writable, where the writable binds go: after the base
/// mounts, before every deny mask and read-only overlay, so those still win.
pub(crate) fn bind_late_writable(args: &mut Vec<String>, path: &Path) -> Result<(), String> {
    let p = nofollow_bind_path(path).ok_or_else(|| {
        format!(
            "{} cannot be bound without following a link",
            path.display()
        )
    })?;
    let p = p.to_string_lossy().into_owned();
    let at = args
        .windows(2)
        .position(|w| w[0] == "--tmpfs" && w[1] == "/tmp")
        .map_or(args.len(), |i| i + 2);
    args.splice(at..at, ["--bind".to_string(), p.clone(), p]);
    Ok(())
}

/// The rules that shape the mounts: every rule but the root `AGENTS.md`
/// (#252). Outside /tmp that rule needs no mount (`--ro-bind / /` shows it),
/// but under the private /tmp it would get its own `--ro-bind`, decided at
/// `prepare()`, before cplt writes the file, and resolved by bwrap through
/// any symlink swapped in since. So a repository root under /tmp gets no
/// root-AGENTS.md grant under bubblewrap: the file is absent from the
/// namespace, and the Landlock rule the helper still carries opens nothing.
fn mount_rules(policy: &LandlockPolicy) -> Vec<FsRule> {
    policy
        .fs_rules
        .iter()
        .enumerate()
        .filter(|&(i, _)| policy.plain_file != Some(i))
        .map(|(_, r)| r.clone())
        .collect()
}

// ── Re-entry helper: policy transfer ───────────────────────────

#[derive(Serialize, Deserialize)]
struct InnerRule {
    path: String,
    r: bool,
    w: bool,
    x: bool,
    i: bool,
    // create-only (mkdir/rmdir). Must survive the policy transfer to the
    // re-exec'd helper, or the Landlock ruleset applied *inside* the namespace
    // would silently drop the grant and Pi's trust-store `mkdir` would fail.
    #[serde(default)]
    c: bool,
    /// [`FsRule::nofollow`], carried with the rule it belongs to.
    #[serde(default)]
    n: bool,
    /// For a `nofollow` rule, the inode the parent found at `path` on the host
    /// (`None`: absent there). The helper refuses any other inode.
    #[serde(default)]
    id: Option<FileId>,
}

impl InnerRule {
    /// Records the host inode of a `nofollow` rule, which also refuses a
    /// symlink swapped in since `prepare()`.
    fn from_fs_rule(rule: &FsRule) -> Result<Self, String> {
        Ok(Self {
            path: rule.path.to_string_lossy().into_owned(),
            r: rule.access.read,
            w: rule.access.write,
            x: rule.access.execute,
            i: rule.access.ioctl,
            c: rule.access.create_dirs,
            n: rule.nofollow,
            id: if rule.nofollow {
                landlock_mod::nofollow_host_id(&rule.path)?
            } else {
                None
            },
        })
    }

    fn to_fs_rule(&self) -> FsRule {
        FsRule {
            nofollow: self.n,
            path: PathBuf::from(&self.path),
            access: FsAccess {
                read: self.r,
                write: self.w,
                execute: self.x,
                ioctl: self.i,
                create_dirs: self.c,
            },
        }
    }
}

#[derive(Serialize, Deserialize)]
struct InnerPolicy {
    fs_rules: Vec<InnerRule>,
    net_ports: Vec<u16>,
    #[serde(default)]
    bind_ports: Vec<u16>,
    restrict_net_connect: bool,
    #[serde(default)]
    restrict_net_bind: bool,
    proxy_forced: bool,
    /// Index into `fs_rules`, carried as is so the path never goes through a
    /// string round trip to be matched.
    #[serde(default)]
    plain_file: Option<usize>,
    /// `st_dev` of the host's `/dev/pts`, so the helper can refuse to grant a
    /// devpts that is the host's (see [`private_devpts_rule`]).
    #[serde(default)]
    host_pts_dev: Option<u64>,
    /// `[agent_binary, args...]` — `execve`-ed verbatim by the helper.
    agent_argv: Vec<String>,
}

/// Serialize the Landlock policy + agent argv for transfer to the re-entry
/// helper over the policy pipe.
pub(crate) fn serialize_policy(
    wrapper: &BubblewrapWrapper,
    agent_bin: &Path,
    agent_args: &[String],
) -> std::io::Result<Vec<u8>> {
    let mut agent_argv = Vec::with_capacity(agent_args.len() + 1);
    agent_argv.push(agent_bin.to_string_lossy().into_owned());
    agent_argv.extend(agent_args.iter().cloned());

    let policy = InnerPolicy {
        fs_rules: wrapper
            .fs_rules
            .iter()
            .map(InnerRule::from_fs_rule)
            .collect::<Result<_, _>>()
            .map_err(std::io::Error::other)?,
        net_ports: wrapper.net_rules.iter().map(|r| r.port).collect(),
        bind_ports: wrapper.bind_rules.iter().map(|r| r.port).collect(),
        restrict_net_connect: wrapper.restrict_net_connect,
        restrict_net_bind: wrapper.restrict_net_bind,
        proxy_forced: wrapper.proxy_forced,
        plain_file: wrapper.plain_file,
        host_pts_dev: std::fs::metadata("/dev/pts")
            .ok()
            .map(|m| std::os::unix::fs::MetadataExt::dev(&m)),
        agent_argv,
    };
    serde_json::to_vec(&policy).map_err(std::io::Error::other)
}

// ── Re-entry helper: the .init_array constructor ───────────────

/// Constructor that runs before `main()`. Fast no-op on a normal run; only
/// does work when this process is the bwrap-spawned re-entry helper.
///
/// Registered in `.init_array` so no `main.rs` dispatch is needed. Glibc calls
/// entries with `(argc, argv, envp)`; the extra C arguments are harmless to an
/// `extern "C" fn()`.
#[used]
#[unsafe(link_section = ".init_array")]
static BWRAP_INNER_CTOR: extern "C" fn() = bwrap_inner_entry;

extern "C" fn bwrap_inner_entry() {
    if std::env::var_os(ENV_INNER_POLICY).is_none() {
        // Overwhelmingly common case: we are a normal cplt process.
        return;
    }
    run_inner();
    // `run_inner` only returns on failure; on success it `execve`-s the agent.
    // We must NOT fall through to `main()` (it would run partially sandboxed).
    // Exiting without writing the confirm byte tells the parent to fall back
    // (auto-detect) or report a hard error (explicit --use-bubblewrap).
    unsafe { libc::_exit(126) };
}

/// Apply the inner sandbox from the serialized policy, then `execve` the agent.
///
/// Returns only on failure (so the caller can `_exit`). Security-critical:
/// this is the process that becomes the agent, so Landlock + seccomp MUST be
/// enforced here before `execve`.
fn run_inner() {
    let Some(fd) = std::env::var_os(ENV_INNER_POLICY)
        .and_then(|v| v.to_str().and_then(|s| s.parse::<i32>().ok()))
    else {
        return;
    };
    let Some(data) = read_all_fd(fd) else {
        return;
    };
    let Ok(policy) = serde_json::from_slice::<InnerPolicy>(&data) else {
        return;
    };
    // An index past the rules would leave the root AGENTS.md without its
    // link checks; refuse the policy rather than guess.
    if policy
        .plain_file
        .is_some_and(|i| i >= policy.fs_rules.len())
    {
        return;
    }

    let mut fs_rules: Vec<(FsRule, Option<FileId>)> = policy
        .fs_rules
        .iter()
        .map(|r| (r.to_fs_rule(), r.id))
        .collect();
    // Only this helper, running inside bwrap's namespaces, may add the PTY
    // rule: the parent policy never carries it, so a Landlock-only fallback
    // can never grant the host devpts (#1016).
    if let Some(rule) = private_devpts_rule(policy.host_pts_dev) {
        fs_rules.push((rule, None));
    }
    let net_rules: Vec<NetRule> = policy
        .net_ports
        .iter()
        .map(|&port| NetRule { port })
        .collect();
    let bind_rules: Vec<NetRule> = policy
        .bind_ports
        .iter()
        .map(|&port| NetRule { port })
        .collect();

    // proxy.netns: fork the relay first; only the agent comes back here.
    if !start_netns_relay() {
        return;
    }

    // Bind Landlock to in-namespace inodes and install seccomp. If this fails
    // we return without signalling success — never run the agent unsandboxed.
    if let Err(e) = landlock_mod::apply_landlock_and_seccomp_now(
        &fs_rules,
        &net_rules,
        &bind_rules,
        policy.restrict_net_connect,
        policy.restrict_net_bind,
        policy.proxy_forced,
        policy.plain_file,
    ) {
        // A refused `nofollow` rule is a refusal, not a startup failure: the
        // zero byte tells the parent not to fall back to Landlock-only, or
        // whoever wins the race could switch bubblewrap off.
        if let Some(refused) = e
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<landlock_mod::NofollowRefused>())
        {
            let msg = format!("cplt: {refused}\n");
            unsafe { libc::write(2, msg.as_ptr().cast(), msg.len()) };
            if let Some(fd) = std::env::var_os(ENV_CONFIRM_FD)
                .and_then(|v| v.to_str().and_then(|s| s.parse::<i32>().ok()))
            {
                unsafe { libc::write(fd, [0u8].as_ptr().cast(), 1) };
            }
        }
        return;
    }

    // Signal the parent that the sandbox is in force and wait for its ack byte
    // before handing off to the agent (#588). If the parent timed out on the
    // confirm handshake and closed its end of the socketpair, the ack read sees
    // EOF/ECONNRESET and we exit without calling `execve` — preventing double
    // execution on auto-mode fallback.
    let Some(confirm_fd) = std::env::var_os(ENV_CONFIRM_FD)
        .and_then(|v| v.to_str().and_then(|s| s.parse::<i32>().ok()))
    else {
        return;
    };
    if !super::exec::confirm_and_wait_for_ack(confirm_fd) {
        return;
    }

    // Scrub our private env before handing off to the agent.
    scrub_env(ENV_INNER_POLICY);
    scrub_env(ENV_CONFIRM_FD);

    exec_agent(&policy.agent_argv);
    // `exec_agent` only returns if `execve` failed.
}

/// The `/dev/pts` grant for PTY users (Claude Code `--bg`, `script`, tmux),
/// or `None` unless `/dev/pts` is provably a private devpts instance (#1016).
///
/// Security-critical. On the host, `/dev/pts/N` are other terminals' slaves
/// (GHSA-q3p2-6x2x-8w8w), so the grant is safe only on bwrap's `--dev /dev`
/// devpts, a `newinstance` mount holding just the sandbox's own PTYs. Fail
/// closed on every doubt:
/// * `/dev/pts` must be devpts (`statfs`), not a tmpfs or bind of anything else;
/// * its `st_dev` must differ from the host `/dev/pts` the parent saw, so a
///   bind of the host devpts (the same superblock, the same device id) is
///   refused even though it is devpts too.
///
/// `TIOCSTI`/`TIOCLINUX` stay denied by seccomp on every fd, so an ioctl
/// grant here cannot inject keystrokes even into the sandbox's own PTYs.
///
/// No host `st_dev` (the parent's stat failed) means the comparison cannot be
/// made, so no grant (#1211).
fn private_devpts_rule(host_pts_dev: Option<u64>) -> Option<FsRule> {
    is_private_devpts(c"/dev/pts", host_pts_dev?).then(devpts_grant)
}

/// True only if `path` is devpts and its device id differs from `host_dev`.
fn is_private_devpts(path: &std::ffi::CStr, host_dev: u64) -> bool {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    // 0x1cd1 is DEVPTS_SUPER_MAGIC, a bare literal because f_type's width varies by libc.
    if unsafe { libc::statfs(path.as_ptr(), &raw mut fs) } != 0 || fs.f_type != 0x1cd1 {
        return false;
    }
    let p = std::path::Path::new(std::ffi::OsStr::from_bytes(path.to_bytes()));
    std::fs::symlink_metadata(p).is_ok_and(|m| m.dev() != host_dev)
}

fn devpts_grant() -> FsRule {
    FsRule {
        nofollow: false,
        path: PathBuf::from("/dev/pts"),
        access: FsAccess {
            read: true,
            write: true,
            ioctl: true,
            ..Default::default()
        },
    }
}

/// Read the whole policy pipe until EOF, then close the fd.
///
/// Runs pre-`main()` in the freshly exec'd helper — single-threaded, so plain
/// blocking reads and allocation are fine. Returns `None` on any read error.
fn read_all_fd(fd: i32) -> Option<Vec<u8>> {
    let mut data = Vec::with_capacity(16 * 1024);
    let mut buf = [0u8; 4096];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            unsafe { libc::close(fd) };
            return None;
        }
        if n == 0 {
            break;
        }
        #[allow(clippy::cast_sign_loss)]
        data.extend_from_slice(&buf[..n as usize]);
    }
    unsafe { libc::close(fd) };
    Some(data)
}

fn scrub_env(name: &str) {
    if let Ok(cname) = CString::new(name) {
        unsafe {
            libc::unsetenv(cname.as_ptr());
        }
    }
}

/// `execve` the agent, inheriting the current (namespace) environment.
fn exec_agent(argv: &[String]) {
    let Some(bin) = argv.first() else {
        return;
    };
    let Ok(path) = CString::new(bin.as_bytes()) else {
        return;
    };
    let mut cargs: Vec<CString> = Vec::with_capacity(argv.len());
    for arg in argv {
        let Ok(c) = CString::new(arg.as_bytes()) else {
            return;
        };
        cargs.push(c);
    }
    let mut ptrs: Vec<*const libc::c_char> = cargs.iter().map(|c| c.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    unsafe {
        libc::execv(path.as_ptr(), ptrs.as_ptr());
    }
    // Only reached if execv failed.
}

#[cfg(test)]
mod tests {
    /// #1211: no host `st_dev` means no grant, whatever `/dev/pts` is.
    #[test]
    fn devpts_rule_fails_closed_without_host_dev() {
        assert!(super::private_devpts_rule(None).is_none());
    }

    /// #1211: the host devpts itself (same `st_dev`) is refused.
    #[test]
    fn devpts_same_dev_as_host_is_refused() {
        use std::os::unix::fs::MetadataExt;
        let Ok(m) = std::fs::symlink_metadata("/dev/pts") else {
            return;
        };
        assert!(!super::is_private_devpts(c"/dev/pts", m.dev()));
        // Sanity: with another host id the same mount passes, so the
        // assertion above rests on the st_dev guard, not the magic check.
        let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c"/dev/pts".as_ptr(), &raw mut fs) } == 0 && fs.f_type == 0x1cd1 {
            assert!(super::is_private_devpts(c"/dev/pts", m.dev() ^ 1));
        }
    }

    /// #1211: a non-devpts filesystem is refused even with a distinct `st_dev`.
    #[test]
    fn devpts_non_devpts_fs_is_refused() {
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::tempdir().unwrap();
        let dev = std::fs::metadata(tmp.path()).unwrap().dev();
        let c = std::ffi::CString::new(tmp.path().as_os_str().as_encoded_bytes()).unwrap();
        assert!(!super::is_private_devpts(&c, dev ^ 1));
    }

    /// #796: a late writable file lands among the writable binds, before
    /// the deny masks and overlays that must still cover it.
    #[test]
    fn late_writable_bind_goes_before_masks() {
        let tmp = tempfile::tempdir().unwrap();
        let f = std::fs::canonicalize(tmp.path()).unwrap().join("h.jsonl");
        std::fs::write(&f, "").unwrap();
        let f = f.to_string_lossy().into_owned();
        let mut args: Vec<String> = [
            "--ro-bind",
            "/",
            "/",
            "--tmpfs",
            "/tmp",
            "--ro-bind",
            "m",
            "x",
        ]
        .map(String::from)
        .into();
        bind_late_writable(&mut args, Path::new(&f)).unwrap();
        assert_eq!(args[5..8], ["--bind".to_string(), f.clone(), f]);
        assert_eq!(args[8], "--ro-bind");
        assert!(bind_late_writable(&mut args, &tmp.path().join("missing")).is_err());
    }

    use super::*;

    /// #1191: `--disable-userns` is passed only to a bwrap that lists it.
    #[test]
    fn disable_userns_detected_from_help() {
        let new = "    --unshare-user               Create new user namespace\n    \
                   --disable-userns             Disable further use of user namespaces inside sandbox\n";
        assert!(help_lists_disable_userns(new));
        let old = "    --unshare-user               Create new user namespace\n    \
                   --unshare-user-try           Create new user namespace if possible\n";
        assert!(!help_lists_disable_userns(old));
        assert!(!help_lists_disable_userns("--disable-userns-x"));
    }

    fn writable_rule(path: &str) -> FsRule {
        FsRule {
            nofollow: false,
            path: PathBuf::from(path),
            access: FsAccess {
                read: true,
                write: true,
                execute: true,
                ioctl: false,
                create_dirs: false,
            },
        }
    }

    fn test_policy(fs_rules: Vec<FsRule>, plain_file: Option<usize>) -> LandlockPolicy {
        LandlockPolicy {
            fs_rules,
            net_rules: vec![],
            bind_rules: vec![],
            restrict_net_connect: true,
            restrict_net_bind: false,
            proxy_forced: false,
            home_dir: PathBuf::from("/nonexistent-home"),
            precreate_dirs: vec![],
            plain_file,
        }
    }

    fn read_rule(path: &Path) -> FsRule {
        FsRule {
            nofollow: false,
            path: path.to_path_buf(),
            access: FsAccess {
                read: true,
                write: false,
                execute: false,
                ioctl: false,
                create_dirs: false,
            },
        }
    }

    /// #252: a root AGENTS.md under the private /tmp gets no `--ro-bind`. The
    /// bind would be decided before cplt writes the file and resolved by bwrap
    /// through a symlink swapped in since. A user `allow.read` naming the same
    /// file is its own rule and keeps its bind.
    #[test]
    fn root_agents_md_under_tmp_is_not_bound() {
        let dir = tempfile::TempDir::new_in("/tmp").expect("tempdir under /tmp");
        let file = dir.path().join("AGENTS.md");
        std::fs::write(&file, "x").unwrap();
        let f = file.to_string_lossy().into_owned();
        let bound = |policy: &LandlockPolicy| {
            build_bwrap_args(
                &mount_rules(policy),
                Overlays::default(),
                &DenyMasks::default(),
            )
            .windows(3)
            .filter(|w| w[0] == "--ro-bind" && w[1] == f)
            .count()
        };

        assert_eq!(bound(&test_policy(vec![read_rule(&file)], Some(0))), 0);
        let user_too = test_policy(vec![read_rule(&file), read_rule(&file)], Some(1));
        assert_eq!(bound(&user_too), 1, "the user's own grant lost its bind");
    }

    /// The helper finds the root AGENTS.md rule by index after the policy
    /// crosses the pipe. If it lost the rule, the helper would open it without
    /// the link checks; if it pointed elsewhere, another rule would get them.
    #[test]
    fn plain_file_index_survives_the_policy_transfer() {
        let file = PathBuf::from("/repo/AGENTS.md");
        let policy = test_policy(
            vec![writable_rule("/repo/apps/web"), read_rule(&file)],
            Some(1),
        );
        let wrapper = BubblewrapWrapper {
            bwrap_path: PathBuf::from("/usr/bin/bwrap"),
            bwrap_args: vec![],
            fs_rules: policy.fs_rules.clone(),
            net_rules: vec![],
            bind_rules: vec![],
            restrict_net_connect: true,
            restrict_net_bind: false,
            strict: false,
            deny_mask_count: 0,
            socket_mask_count: 0,
            proc_limited_on_fallback: false,
            ro_overlays_on_fallback: Vec::new(),
            proxy_forced: false,
            plain_file: policy.plain_file,
        };
        let bytes = serialize_policy(&wrapper, Path::new("/bin/true"), &[]).unwrap();
        let inner: InnerPolicy = serde_json::from_slice(&bytes).unwrap();
        let i = inner.plain_file.expect("plain_file lost in transfer");
        assert_eq!(inner.fs_rules[i].to_fs_rule().path, file);
    }

    fn nofollow_rule(path: &Path) -> FsRule {
        FsRule {
            nofollow: true,
            ..writable_rule(&path.to_string_lossy())
        }
    }

    #[test]
    fn the_broker_makes_bubblewrap_strict_or_refuses() {
        use super::super::{BusEndpoints, mcp_backstop};
        let socket = Path::new("/tmp/cplt-mcp-x/m");
        let none = BusEndpoints::default();
        let mut w = wrapper_for(vec![]);
        assert!(!w.strict, "premise: auto-detect");
        mcp_backstop(socket, Some(&mut w), &DenyMasks::default(), &[], &none).unwrap();
        assert!(w.strict, "no Landlock-only fallback while the broker runs");
        let err = mcp_backstop(socket, None, &DenyMasks::default(), &[], &none).unwrap_err();
        assert!(err.contains("Bubblewrap"), "{err}");
    }

    fn wrapper_for(fs_rules: Vec<FsRule>) -> BubblewrapWrapper {
        BubblewrapWrapper {
            bwrap_path: PathBuf::from("/usr/bin/bwrap"),
            bwrap_args: vec![],
            fs_rules,
            net_rules: vec![],
            bind_rules: vec![],
            restrict_net_connect: true,
            restrict_net_bind: false,
            strict: false,
            deny_mask_count: 0,
            socket_mask_count: 0,
            proc_limited_on_fallback: false,
            ro_overlays_on_fallback: Vec::new(),
            proxy_forced: false,
            plain_file: None,
        }
    }

    /// `~/.cache/pnpm -> elsewhere` for a `pnpm/dlx` grant, and a link at the
    /// entry itself.
    fn linked_cache() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir_all(elsewhere.join("dlx")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.join("pnpm")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.join("ms-playwright")).unwrap();
        (
            dir,
            elsewhere,
            root.join("pnpm/dlx"),
            root.join("ms-playwright"),
        )
    }

    /// The helper checks a `nofollow` rule against the inode the parent found
    /// on the host, so both the flag and that inode have to cross the pipe with
    /// the rule. A path that became a symlink by then stops the transfer.
    #[test]
    fn nofollow_rule_crosses_the_pipe_with_its_host_inode() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        std::fs::create_dir(&cache).unwrap();
        let wrapper = wrapper_for(vec![writable_rule("/repo"), nofollow_rule(&cache)]);
        let bytes = serialize_policy(&wrapper, Path::new("/bin/true"), &[]).unwrap();
        let inner: InnerPolicy = serde_json::from_slice(&bytes).unwrap();
        assert!(!inner.fs_rules[0].n && inner.fs_rules[0].id.is_none());
        assert!(inner.fs_rules[1].to_fs_rule().nofollow);
        assert_eq!(
            inner.fs_rules[1].id,
            landlock_mod::nofollow_host_id(&cache).unwrap()
        );
        assert!(inner.fs_rules[1].id.is_some());

        let (_dir, _, intermediate, final_link) = linked_cache();
        for linked in [intermediate, final_link] {
            let wrapper = wrapper_for(vec![nofollow_rule(&linked)]);
            let Err(e) = serialize_policy(&wrapper, Path::new("/bin/true"), &[]) else {
                panic!(
                    "{}: a symlinked nofollow rule crossed the pipe",
                    linked.display()
                );
            };
            assert!(e.to_string().contains("a symlink appeared"), "{e}");
        }
    }

    /// bwrap binds by path, so a `nofollow` rule whose path runs through a
    /// symlink, at the entry or above it, must not be bound at the link's
    /// target, as `canonicalize` would have done. An ordinary rule still is.
    #[test]
    fn symlinked_nofollow_rule_gets_no_writable_bind() {
        let (_dir, elsewhere, intermediate, final_link) = linked_cache();
        for (linked, target) in [
            (intermediate, elsewhere.join("dlx")),
            (final_link, elsewhere.clone()),
        ] {
            let binds = |rule: FsRule| {
                build_bwrap_args(&[rule], Overlays::default(), &DenyMasks::default())
                    .windows(2)
                    .filter(|w| w[0] == "--bind")
                    .map(|w| w[1].clone())
                    .collect::<Vec<_>>()
            };
            assert!(
                binds(nofollow_rule(&linked)).is_empty(),
                "{}",
                linked.display()
            );
            assert_eq!(
                binds(writable_rule(&linked.to_string_lossy())),
                vec![target.to_string_lossy().into_owned()]
            );
        }
    }

    /// A symlinked `nofollow` rule is a hard refusal in `resolve`, not a
    /// wrapper-build failure auto-detect would downgrade to Landlock-only.
    #[test]
    fn resolve_refuses_a_symlinked_nofollow_rule_in_every_mode() {
        let (_dir, _, intermediate, final_link) = linked_cache();
        for linked in [intermediate, final_link] {
            let policy = test_policy(vec![nofollow_rule(&linked)], None);
            for mode in [None, Some(true)] {
                let Err(e) = resolve(
                    mode,
                    false,
                    &policy,
                    Overlays::default(),
                    &DenyMasks::default(),
                ) else {
                    panic!("{mode:?}: {} was not refused", linked.display());
                };
                assert!(e.contains("a symlink appeared"), "{mode:?}: {e}");
            }
            assert!(
                resolve(
                    Some(false),
                    false,
                    &policy,
                    Overlays::default(),
                    &DenyMasks::default()
                )
                .unwrap()
                .is_none()
            );
        }
    }

    #[test]
    fn args_isolate_expected_namespaces() {
        let args = build_bwrap_args(&[], Overlays::default(), &DenyMasks::default());
        assert!(args.contains(&"--unshare-pid".to_string()));
        assert!(args.contains(&"--unshare-ipc".to_string()));
        assert!(args.contains(&"--unshare-uts".to_string()));
        assert!(args.contains(&"--unshare-cgroup".to_string()));
        assert!(args.contains(&"--unshare-user".to_string()));
        assert!(args.contains(&"--die-with-parent".to_string()));
        // Network namespace is intentionally shared (proxy runs on the host).
        assert!(!args.contains(&"--unshare-net".to_string()));
    }

    #[test]
    fn args_set_up_base_mounts() {
        let args = build_bwrap_args(&[], Overlays::default(), &DenyMasks::default());
        assert!(args.windows(3).any(|w| w == ["--ro-bind", "/", "/"]));
        assert!(args.windows(2).any(|w| w == ["--proc", "/proc"]));
        assert!(args.windows(2).any(|w| w == ["--dev", "/dev"]));
        // /tmp is a bare tmpfs, never the scratch dir (exec-from-/tmp guarantee).
        assert!(args.windows(2).any(|w| w == ["--tmpfs", "/tmp"]));
    }

    #[test]
    fn tmp_is_never_bind_mounted_from_host() {
        // A writable /tmp rule must NOT re-bind host /tmp over the tmpfs, which
        // would re-expose host temp files and grant exec through /tmp.
        let rules = vec![FsRule {
            nofollow: false,
            path: PathBuf::from("/tmp"),
            access: FsAccess {
                read: true,
                write: true,
                execute: false,
                ioctl: false,
                create_dirs: false,
            },
        }];
        let args = build_bwrap_args(&rules, Overlays::default(), &DenyMasks::default());
        let tmp_bind = args
            .windows(3)
            .any(|w| w[0] == "--bind" && w[1] == "/tmp" && w[2] == "/tmp");
        assert!(!tmp_bind, "/tmp must stay a private tmpfs, not a host bind");
    }

    #[test]
    fn writable_paths_under_tmp_survive_the_tmp_shadow() {
        // Regression: a scratch dir or --project-dir under /tmp must survive
        // the --tmpfs /tmp shadow via an explicit writable bind emitted AFTER
        // the tmpfs (bwrap applies mount operations in argument order).
        let dir = tempfile::tempdir().expect("tempdir");
        let dir_str = dir.path().to_string_lossy().into_owned();
        assert!(
            dir.path().starts_with(tempfile::env::temp_dir()),
            "test premise: tempdir lives under the system temp dir"
        );
        let rules = vec![writable_rule(&dir_str)];
        let args = build_bwrap_args(&rules, Overlays::default(), &DenyMasks::default());

        let tmpfs_idx = args.iter().position(|a| a == "--tmpfs").expect("tmpfs");
        let bind_idx = args
            .windows(3)
            .position(|w| w[0] == "--bind" && w[1] == dir_str && w[2] == dir_str)
            .expect("writable path under /tmp must be bound (project-under-/tmp regression)");
        assert!(
            bind_idx > tmpfs_idx,
            "writable bind under /tmp must come after --tmpfs /tmp to shadow it"
        );
    }

    #[test]
    fn a_read_only_bind_does_not_shadow_a_writable_bind_beneath_it() {
        // #305 regression: the ro-bind loop skipped a read path *inside* a
        // writable bind, but not the reverse nesting — a writable bind beneath
        // a broader read grant. bwrap applies mounts in argument order, so
        // `--ro-bind /tmp/work` after `--bind /tmp/work/repo` covers the
        // project dir and it comes up EROFS, silently: Landlock and
        // --print-profile both still call it writable.
        //
        // `writable_paths_under_tmp_survive_the_tmp_shadow` does not catch this:
        // it passes a single writable rule with no read rule above it, so no
        // ro-bind is ever emitted and there is nothing to shadow the write.
        let base = tempfile::TempDir::new_in("/tmp").expect("tempdir under /tmp");
        let project = base.path().join("repo");
        std::fs::create_dir(&project).expect("mkdir repo");

        let base_str = base.path().to_string_lossy().into_owned();
        let proj_str = project.to_string_lossy().into_owned();
        let rules = vec![
            writable_rule(&proj_str),
            FsRule {
                nofollow: false,
                path: base.path().to_path_buf(),
                access: FsAccess {
                    read: true,
                    write: false,
                    execute: false,
                    ioctl: false,
                    create_dirs: false,
                },
            },
        ];
        let args = build_bwrap_args(&rules, Overlays::default(), &DenyMasks::default());

        let last_ro = args
            .windows(3)
            .rposition(|w| w[0] == "--ro-bind" && w[1] == base_str && w[2] == base_str)
            .expect("the read grant must still be bound back over the tmpfs (#299)");
        let last_rw = args
            .windows(3)
            .rposition(|w| w[0] == "--bind" && w[1] == proj_str && w[2] == proj_str)
            .expect("the writable path must be bound");
        assert!(
            last_rw > last_ro,
            "a writable bind nested under a read-only bind must be re-emitted after it, \
             or the write grant is silently downgraded to EROFS: {args:?}"
        );
    }

    #[test]
    fn read_only_rules_under_tmp_are_bound_back() {
        // #299: the private --tmpfs /tmp hid the host's, so a non-writable rule
        // under /tmp (allow.read, and allow.exec since #295) was in the policy
        // and absent from the namespace. It must get a --ro-bind, after the
        // tmpfs so it shadows it.
        let dir = tempfile::TempDir::new_in("/tmp").expect("tempdir under /tmp");
        let granted = dir.path().to_path_buf();
        let rules = vec![FsRule {
            nofollow: false,
            path: granted.clone(),
            access: FsAccess {
                read: true,
                write: false,
                execute: true,
                ioctl: false,
                create_dirs: false,
            },
        }];
        let args = build_bwrap_args(&rules, Overlays::default(), &DenyMasks::default());

        let g = granted.to_string_lossy().into_owned();
        let bind_idx = args
            .windows(3)
            .position(|w| w[0] == "--ro-bind" && w[1] == g && w[2] == g)
            .expect("a non-writable rule under /tmp must be bound back read-only");
        let tmpfs_idx = args
            .windows(2)
            .position(|w| w == ["--tmpfs", "/tmp"])
            .expect("tmpfs");
        assert!(
            bind_idx > tmpfs_idx,
            "the bind must come after --tmpfs /tmp to shadow it"
        );
        assert!(
            !args
                .windows(3)
                .any(|w| w[0] == "--bind" && w[1] == g && w[2] == g),
            "a read/exec grant must never be bound writable"
        );
    }

    #[test]
    fn read_only_rules_outside_tmp_are_not_bound_back() {
        // `--ro-bind / /` already covers them; emitting a bind per read rule
        // would be hundreds of redundant arguments.
        let dir = non_tmp_tempdir();
        let granted = dir.path().to_path_buf();
        let rules = vec![FsRule {
            nofollow: false,
            path: granted.clone(),
            access: FsAccess {
                read: true,
                write: false,
                execute: false,
                ioctl: false,
                create_dirs: false,
            },
        }];
        let args = build_bwrap_args(&rules, Overlays::default(), &DenyMasks::default());
        let g = granted.to_string_lossy().into_owned();
        assert!(
            !args.windows(3).any(|w| w[1] == g && w[2] == g),
            "a read-only rule outside /tmp needs no bind of its own"
        );
    }

    #[test]
    fn a_writable_bind_under_tmp_is_not_downgraded_to_read_only() {
        // A read grant nested inside a write grant must not produce a ro-bind
        // over the writable one — the user asked for both.
        let dir = tempfile::TempDir::new_in("/tmp").expect("tempdir under /tmp");
        let writable = dir.path().to_path_buf();
        let nested = writable.join("nested");
        std::fs::create_dir(&nested).expect("nested dir");
        let rules = vec![
            FsRule {
                nofollow: false,
                path: writable.clone(),
                access: FsAccess {
                    read: true,
                    write: true,
                    execute: false,
                    ioctl: false,
                    create_dirs: false,
                },
            },
            FsRule {
                nofollow: false,
                path: nested.clone(),
                access: FsAccess {
                    read: true,
                    write: false,
                    execute: false,
                    ioctl: false,
                    create_dirs: false,
                },
            },
        ];
        let args = build_bwrap_args(&rules, Overlays::default(), &DenyMasks::default());
        let n = nested.to_string_lossy().into_owned();
        assert!(
            !args
                .windows(3)
                .any(|w| w[0] == "--ro-bind" && w[1] == n && w[2] == n),
            "a path already covered by a writable bind must not be re-bound read-only"
        );
    }

    #[test]
    fn nothing_shadows_tmp_mount_point() {
        // SECURITY (exec-from-/tmp guarantee): /tmp inside the namespace must
        // be the bare tmpfs — in particular the scratch dir (whose Landlock
        // rule always grants write+exec) must never be mounted AT /tmp. If it
        // were, files created via /tmp would carry the scratch rule's exec
        // right and `cp payload /tmp/x && /tmp/x` would run, which every
        // non-bwrap configuration kernel-denies by default.
        let dir = tempfile::tempdir().expect("tempdir");
        let scratch_like = writable_rule(&dir.path().to_string_lossy());
        let args = build_bwrap_args(&[scratch_like], Overlays::default(), &DenyMasks::default());

        // No mount operation may target /tmp as its destination other than the
        // tmpfs itself.
        let tmp_dest = args
            .windows(3)
            .any(|w| (w[0] == "--bind" || w[0] == "--ro-bind") && w[2] == "/tmp");
        assert!(!tmp_dest, "no bind may target the /tmp mount point");
        assert!(args.windows(2).any(|w| w == ["--tmpfs", "/tmp"]));
    }

    #[test]
    fn writable_rules_naming_the_same_file_are_bound_once() {
        // Regression: `--allow-docker` grants both /run/docker.sock and
        // /var/run/docker.sock, one file on any host where /var/run is a
        // symlink to /run. Two --bind ops for one inode make bwrap abort the
        // whole sandbox, and in auto-detect mode `resolve` turns that abort
        // into a warning + Landlock-only — the bubblewrap layer vanishes
        // silently. Any two rules that canonicalize to the same path must
        // collapse into a single bind.
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("real");
        std::fs::create_dir(&real).expect("create real dir");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let canon = real.canonicalize().expect("canonicalize");
        let canon_str = canon.to_string_lossy().into_owned();

        let rules = vec![
            writable_rule(&link.to_string_lossy()),
            writable_rule(&real.to_string_lossy()),
        ];
        let args = build_bwrap_args(&rules, Overlays::default(), &DenyMasks::default());

        let binds = args
            .windows(3)
            .filter(|w| w[0] == "--bind" && w[1] == canon_str && w[2] == canon_str)
            .count();
        assert_eq!(binds, 1, "aliased writable rules must produce one bind");
        assert!(
            !args.iter().any(|a| *a == link.to_string_lossy()),
            "the symlinked alias must not get a bind of its own"
        );
    }

    #[test]
    fn nonexistent_writable_paths_are_skipped() {
        let rules = vec![writable_rule("/definitely/not/a/real/path/xyzzy")];
        let args = build_bwrap_args(&rules, Overlays::default(), &DenyMasks::default());
        assert!(!args.iter().any(|a| a.contains("xyzzy")));
    }

    #[test]
    fn bwrap_managed_subtrees_are_not_rebound() {
        let rules = vec![
            writable_rule("/dev/tty"),
            writable_rule("/proc/self"),
            writable_rule("/sys/fs/cgroup"),
        ];
        let args = build_bwrap_args(&rules, Overlays::default(), &DenyMasks::default());
        assert!(
            !args
                .windows(3)
                .any(|w| w[0] == "--bind" && w[1] == "/dev/tty")
        );
        assert!(
            !args
                .windows(3)
                .any(|w| w[0] == "--bind" && w[1] == "/proc/self")
        );
        assert!(
            !args
                .windows(3)
                .any(|w| w[0] == "--bind" && w[1] == "/sys/fs/cgroup")
        );
    }

    #[test]
    fn resolve_disabled_returns_none() {
        assert!(
            resolve(
                Some(false),
                false,
                &test_policy(vec![], None),
                Overlays::default(),
                &DenyMasks::default()
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn git_hooks_are_rebound_read_only_after_writable_project() {
        // Finding 1: an existing project/.git/hooks inside the writable project
        // tree must be re-bound read-only, and AFTER the writable project bind so
        // the read-only mount shadows it (bwrap applies mounts in argument order).
        let proj = tempfile::tempdir().expect("tempdir");
        let hooks = proj.path().join(".git/hooks");
        std::fs::create_dir_all(&hooks).expect("create .git/hooks");
        let proj_str = proj.path().to_string_lossy().into_owned();
        let hooks_str = hooks.to_string_lossy().into_owned();

        let rules = vec![writable_rule(&proj_str)];
        let ro = git_persistence_paths(&[proj.path()], &[]);
        let args = build_bwrap_args(
            &rules,
            Overlays {
                read_only: &ro,
                pins: &[],
                host_run: &[],
                mask_missing: &[],
                rebind_writable: &[],
            },
            &DenyMasks::default(),
        );

        let proj_bind_idx = args
            .windows(3)
            .position(|w| w[0] == "--bind" && w[1] == proj_str && w[2] == proj_str)
            .expect("writable project must be bound");
        let hooks_ro_idx = args
            .windows(3)
            .position(|w| w[0] == "--ro-bind" && w[1] == hooks_str && w[2] == hooks_str)
            .expect(".git/hooks must be re-bound read-only");
        assert!(
            hooks_ro_idx > proj_bind_idx,
            "read-only .git/hooks bind must come AFTER the writable project bind"
        );
    }

    #[test]
    fn copilot_package_dirs_are_rebound_read_only_after_their_writable_parents() {
        // #328: the whole point is ordering. `~/.copilot` is bound writable for
        // Copilot and `~/.cache` is bound writable by HOME_TOOL_DIRS, so the
        // package dirs inside them are only protected if their read-only binds
        // land AFTER both — mounts apply in argument order.
        let home = tempfile::tempdir().expect("tempdir");
        let copilot = home.path().join(".copilot");
        let cache = home.path().join(".cache");
        std::fs::create_dir_all(copilot.join("pkg")).expect("create .copilot/pkg");
        std::fs::create_dir_all(cache.join("copilot/pkg")).expect("create cache pkg");

        let rules = vec![
            writable_rule(&copilot.to_string_lossy()),
            writable_rule(&cache.to_string_lossy()),
        ];
        let ro = crate::sandbox::copilot_ro_protect_paths(
            crate::agent::Agent::Copilot,
            home.path(),
            &|_| None,
            &[],
        );
        let args = build_bwrap_args(
            &rules,
            Overlays {
                read_only: &ro,
                pins: &[],
                host_run: &[],
                mask_missing: &[],
                rebind_writable: &[],
            },
            &DenyMasks::default(),
        );

        let idx = |flag: &str, p: &std::path::Path| {
            let s = p.to_string_lossy().into_owned();
            args.windows(3)
                .position(|w| w[0] == flag && w[1] == s && w[2] == s)
        };

        let copilot_bind = idx("--bind", &copilot).expect("~/.copilot must be bound writable");
        let cache_bind = idx("--bind", &cache).expect("~/.cache must be bound writable");
        let copilot_pkg_ro = idx("--ro-bind", &copilot.join("pkg"))
            .expect("~/.copilot/pkg must be re-bound read-only");
        let cache_pkg_ro = idx("--ro-bind", &cache.join("copilot/pkg"))
            .expect("~/.cache/copilot/pkg must be re-bound read-only");

        assert!(
            copilot_pkg_ro > copilot_bind,
            "the ~/.copilot/pkg read-only bind must come AFTER the writable ~/.copilot bind"
        );
        assert!(
            cache_pkg_ro > cache_bind,
            "the ~/.cache/copilot/pkg read-only bind must come AFTER the writable ~/.cache bind"
        );
    }

    /// The read-only bind on `refs/remotes/<remote>/HEAD` pins that file's
    /// content, not its path: an agent that renames `refs/remotes` aside can
    /// create a fresh, unmounted `refs/remotes/origin/HEAD` and write it. The
    /// gitdir and every ancestor of a protected name are therefore bound
    /// read-WRITE onto themselves — Linux refuses to rename or rmdir a
    /// mountpoint (EBUSY), and the directories have to stay writable because
    /// git writes refs into them on every fetch.
    #[test]
    fn git_pins_make_the_gitdir_and_ref_ancestors_unrenameable() {
        let proj = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(proj.path().join(".git/refs/remotes/origin"))
            .expect("create refs/remotes/origin");
        std::fs::create_dir_all(proj.path().join(".git/refs/remotes/upstream"))
            .expect("create refs/remotes/upstream");
        std::fs::create_dir_all(proj.path().join(".git/info")).expect("create .git/info");
        std::fs::write(proj.path().join(".git/info/exclude"), "").expect("create exclude");
        std::fs::write(proj.path().join(".git/refs/remotes/origin/HEAD"), "")
            .expect("create remote HEAD");

        let pins = rename_pin_paths(&[proj.path()], &[]);
        let expected: Vec<PathBuf> = [
            // `PROTECTED_IN_ROOT`'s ancestors are pinned for every root too
            // (GHSA-39xf-9j26-f82m); a literal is listed whether or not it
            // exists, and `build_bwrap_args` skips the missing ones.
            ".agents",
            ".claude",
            ".git",
            ".git/info",
            ".git/refs",
            ".git/refs/remotes",
            ".git/refs/remotes/origin",
            ".git/refs/remotes/upstream",
            ".github",
            ".opencode",
            ".pi",
        ]
        .iter()
        .map(|r| proj.path().join(r))
        .collect();
        assert_eq!(
            pins, expected,
            "every remote's directory is pinned, not only the one that has a HEAD — \
             an unpinned one can be renamed aside and recreated with a decoy HEAD"
        );

        let rules = vec![writable_rule(&proj.path().to_string_lossy())];
        let ro = git_persistence_paths(&[proj.path()], &[]);
        let args = build_bwrap_args(
            &rules,
            Overlays {
                read_only: &ro,
                pins: &pins,
                host_run: &[],
                mask_missing: &[],
                rebind_writable: &[],
            },
            &DenyMasks::default(),
        );
        let idx = |flag: &str, p: &Path| {
            let p = p.to_string_lossy().into_owned();
            args.windows(3)
                .position(|w| w[0] == flag && w[1] == p && w[2] == p)
        };

        let project_bind = idx("--bind", proj.path()).expect("the project is bound writable");
        // Only the pins that EXIST are bound: bwrap errors on a missing bind
        // source, so `build_bwrap_args` skips those (issue #417 — a path absent
        // at launch is unpinned, and unprotected, until it exists). This
        // fixture creates none of the `PROTECTED_IN_ROOT` directories, so they
        // are listed in `pins` and correctly absent from the args.
        for pin in pins.iter().filter(|p| p.exists()) {
            let at = idx("--bind", pin)
                .unwrap_or_else(|| panic!("{} must be bound read-write", pin.display()));
            assert!(
                at > project_bind,
                "{} must be pinned AFTER the writable project bind, or the bind replaces it",
                pin.display()
            );
        }
        // Ordering is what makes both halves hold: the pins are plain writable
        // binds, so a pin emitted after the HEAD read-only bind would re-expose
        // the file it protects.
        let head = idx(
            "--ro-bind",
            &proj.path().join(".git/refs/remotes/origin/HEAD"),
        )
        .expect("the remote HEAD is bound read-only");
        let last_pin = pins
            .iter()
            .filter_map(|p| idx("--bind", p))
            .max()
            .expect("pins are emitted");
        assert!(
            last_pin < head,
            "every pin must precede the read-only binds it protects"
        );
    }

    /// GHSA-39xf-9j26-f82m: the read-only bind on `.github/hooks` pins that
    /// directory's content, not its name. With `.github` unpinned an agent
    /// could `mv .github .gh2`, write `.gh2/hooks/evil.json` — a path with no
    /// mount on it — and `mv .gh2 .github` back; the hook then runs on the HOST
    /// in the next session. Every ancestor in `PROTECTED_IN_ROOT` is therefore
    /// a read-WRITE self-bind, i.e. a mountpoint, which Linux refuses to
    /// rename or rmdir (EBUSY). The directories stay writable — `.github/
    /// workflows` and `.claude/` session state are ordinary content.
    #[test]
    fn root_protected_ancestors_are_pinned_against_rename() {
        let proj = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(proj.path().join(".github/hooks")).expect("create .github/hooks");
        std::fs::create_dir_all(proj.path().join(".agents/plugins")).expect("create plugins");
        std::fs::create_dir_all(proj.path().join(".claude")).expect("create .claude");
        std::fs::write(proj.path().join(".claude/settings.json"), "").expect("create settings");

        let pins = rename_pin_paths(&[proj.path()], &[]);
        for rel in [".github", ".agents", ".claude", ".opencode", ".pi"] {
            assert!(
                pins.contains(&proj.path().join(rel)),
                "{rel} must be pinned — derived from PROTECTED_IN_ROOT, so a new \
                 entry cannot skip its ancestors"
            );
        }
        assert!(
            !pins.contains(&proj.path().join(".github/hooks")),
            "only the ancestors are pinned; the protected leaf itself is bound \
             read-only, and a read-write pin would re-expose it"
        );

        let rules = vec![writable_rule(&proj.path().to_string_lossy())];
        let ro = git_persistence_paths(&[proj.path()], &[]);
        let args = build_bwrap_args(
            &rules,
            Overlays {
                read_only: &ro,
                pins: &pins,
                host_run: &[],
                mask_missing: &[],
                rebind_writable: &[],
            },
            &DenyMasks::default(),
        );
        let idx = |flag: &str, p: &Path| {
            let p = p.to_string_lossy().into_owned();
            args.windows(3)
                .position(|w| w[0] == flag && w[1] == p && w[2] == p)
        };

        let project_bind = idx("--bind", proj.path()).expect("the project is bound writable");
        let github = idx("--bind", &proj.path().join(".github"))
            .expect(".github must be bound read-write onto itself");
        assert!(
            github > project_bind,
            "the pin must come AFTER the writable project bind, or the bind replaces it"
        );
        let hooks = idx("--ro-bind", &proj.path().join(".github/hooks"))
            .expect(".github/hooks must be bound read-only");
        assert!(
            github < hooks,
            "the pin must precede the read-only bind it protects, or the \
             read-write self-bind re-exposes the hooks directory"
        );
        // Never bound at launch, so never pinned — the same launch-time
        // limitation recorded on `expand_rel`.
        assert!(
            idx("--bind", &proj.path().join(".opencode")).is_none(),
            "a pin whose source does not exist must be skipped, not passed to bwrap"
        );
    }

    /// macOS expresses the `nested` entries of `PROTECTED_IN_ROOT` as an
    /// any-depth regex; bubblewrap binds paths, so they have to be found. Until
    /// #344's last gap was closed, `<root>/x/.git/hooks` was writable on Linux
    /// and denied on macOS — and a hook planted there runs unsandboxed on the
    /// user's next git operation in that repository.
    #[test]
    fn a_repository_nested_in_a_writable_root_gets_the_same_protection() {
        let root = tempfile::tempdir().expect("tempdir");
        let nested = root.path().join("libs").join("model");
        std::fs::create_dir_all(nested.join(".git/hooks")).expect("nested hooks");
        std::fs::write(nested.join(".cplt.toml"), "[deny]\n").expect("nested config");

        let (repos, capped) = nested_repo_roots(&[root.path()]);
        assert!(!capped, "a three-directory tree is not near the cap");
        let mut roots = vec![root.path()];
        roots.extend(repos.iter().map(PathBuf::as_path));
        let paths = git_persistence_paths(&roots, &[]);

        assert!(
            paths.contains(&nested.join(".git/hooks")),
            "a nested repository's hooks must be bound read-only: {paths:?}"
        );
        assert!(
            paths.contains(&nested.join(".cplt.toml")),
            "and its cplt config, which steers the NEXT session: {paths:?}"
        );
    }

    /// `rename_pin_paths` treats a nested repository exactly like a root, which
    /// is what makes the leaf binds mean something: a read-only bind pins
    /// content, not the name.
    ///
    /// This covers the path arithmetic only. Whether the caller actually passes
    /// the nested set to it is the thing that was broken (#498 review), and
    /// that is asserted in `sandbox.rs` —
    /// `a_nested_repository_reaches_both_the_binds_and_the_pins`.
    #[test]
    fn rename_pins_treat_a_nested_repository_like_a_root() {
        let root = tempfile::tempdir().expect("tempdir");
        let nested = root.path().join("libs").join("model");
        std::fs::create_dir_all(nested.join(".git/hooks")).expect("nested hooks");
        std::fs::create_dir_all(nested.join(".claude")).expect("nested claude");
        std::fs::write(nested.join(".claude/settings.json"), "{}").expect("settings");

        let (repos, _) = nested_repo_roots(&[root.path()]);
        let mut roots = vec![root.path()];
        roots.extend(repos.iter().map(PathBuf::as_path));
        let pins = rename_pin_paths(&roots, &[]);

        assert!(
            pins.contains(&nested.join(".git")),
            "the nested .git must be a mountpoint, or the hooks bind is walk-aroundable: {pins:?}"
        );
        assert!(
            pins.contains(&nested.join(".claude")),
            "same for the agent config directory: {pins:?}"
        );
    }

    /// The bounds are the security property here — a repository the scan misses
    /// is one whose hooks stay writable — so they are asserted rather than
    /// assumed, and the depth boundary is pinned at the exact level.
    #[test]
    fn the_scan_bounds_are_where_they_claim_to_be() {
        let root = tempfile::tempdir().expect("tempdir");
        let mk = |rel: &str| {
            let p = root.path().join(rel);
            std::fs::create_dir_all(p.join(".git/hooks")).expect("repo");
            p
        };
        let level1 = mk("one");
        let level3 = mk("a/b/three");
        let level4 = mk("a/b/c/four");
        // Not descended into, but still tested: `~/src/dist` may be a checkout.
        let skipped_itself = mk("dist");
        let inside_skipped = mk("node_modules/pkg");

        let (repos, capped) = nested_repo_roots(&[root.path()]);
        assert!(!capped);

        assert!(repos.contains(&level1), "level 1: {repos:?}");
        assert!(
            repos.contains(&level3),
            "level 3 is the deepest kept: {repos:?}"
        );
        assert!(
            !repos.contains(&level4),
            "level 4 is past the bound: {repos:?}"
        );
        assert!(
            repos.contains(&skipped_itself),
            "a skipped NAME is still tested for being a repository: {repos:?}"
        );
        assert!(
            !repos.contains(&inside_skipped),
            "but nothing inside it is walked: {repos:?}"
        );
    }

    /// Symlinks are not followed. Following one would pull a repository outside
    /// the granted tree into the bind set, and bubblewrap refuses to mount onto
    /// a symlink — which fails the whole wrapper and downgrades the session to
    /// Landlock-only, i.e. one session could remove bubblewrap from the next.
    #[test]
    fn a_symlinked_directory_is_not_walked() {
        let outside = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(outside.path().join("secret/.git/hooks")).expect("outside repo");
        let root = tempfile::tempdir().expect("tempdir");
        std::os::unix::fs::symlink(outside.path(), root.path().join("link")).expect("symlink");

        let (repos, _) = nested_repo_roots(&[root.path()]);
        assert!(
            repos.is_empty(),
            "a symlink must not pull a tree outside the grant into the bind set: {repos:?}"
        );
    }

    /// The cap is reachable by an agent that creates directories, so the caller
    /// has to be told. Silence would read as "nothing nested here".
    #[test]
    fn hitting_the_cap_is_reported() {
        let root = tempfile::tempdir().expect("tempdir");
        for i in 0..20_050 {
            std::fs::create_dir(root.path().join(format!("d{i:05}"))).expect("mkdir");
        }
        let (_, capped) = nested_repo_roots(&[root.path()]);
        assert!(capped, "a truncated walk must say so");
    }

    #[test]
    fn ro_protect_set_is_narrow_and_leaves_git_config_writable() {
        // The protected set is deliberately narrow: exactly the
        // `LinuxCoverage::Bwrap` entries of `PROTECTED_IN_ROOT` and
        // `PROTECTED_IN_GITDIR` — .git/hooks, .git/info/exclude, .cplt.toml,
        // .agents/plugins, .github/hooks, and the H-11 agent auto-exec paths
        // (.opencode/{plugin,plugins,tool,tools}, opencode.json(c), .claude/settings*.json,
        // .claude-plugin, .mcp.json, .pi/extensions, .pi/settings.json).
        // .git/config / .gitmodules must stay writable so legit in-sandbox git
        // config/remote/submodule ops (and their lock files) are not broken —
        // even when those files exist on disk. Only paths that EXIST at launch
        // are bound, so each H-11 path is created below to prove it reaches the
        // bind. (Nested repositories are covered too now, three levels down —
        // see `a_repository_nested_in_a_writable_root_gets_the_same_protection`.)
        let proj = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(proj.path().join(".git/hooks")).expect("create .git/hooks");
        std::fs::create_dir_all(proj.path().join(".agents/plugins")).expect("create plugins");
        std::fs::create_dir_all(proj.path().join(".github/hooks")).expect("create .github/hooks");
        for d in [
            ".opencode/plugins",
            ".opencode/plugin",
            ".opencode/tools",
            ".opencode/tool",
        ] {
            std::fs::create_dir_all(proj.path().join(d)).expect("create opencode dir");
        }
        std::fs::create_dir_all(proj.path().join(".claude-plugin")).expect("create claude-plugin");
        std::fs::create_dir_all(proj.path().join(".pi/extensions")).expect("create pi ext");
        std::fs::create_dir_all(proj.path().join(".claude")).expect("create .claude");
        for f in [
            ".claude/settings.json",
            ".claude/settings.local.json",
            ".mcp.json",
            "opencode.json",
            "opencode.jsonc",
            ".pi/settings.json",
        ] {
            std::fs::write(proj.path().join(f), "").expect("create H-11 file");
        }
        std::fs::create_dir_all(proj.path().join(".git/refs/remotes/origin"))
            .expect("create refs/remotes/origin");
        std::fs::write(proj.path().join(".git/refs/remotes/origin/HEAD"), "")
            .expect("create remote HEAD");
        std::fs::write(proj.path().join(".git/refs/remotes/origin/main"), "")
            .expect("create remote branch");
        std::fs::create_dir_all(proj.path().join(".git/info")).expect("create .git/info");
        std::fs::write(proj.path().join(".git/info/exclude"), "").expect("create info/exclude");
        for d in [".git/remotes", ".git/branches"] {
            std::fs::create_dir_all(proj.path().join(d)).expect("create legacy remote dir");
        }
        std::fs::write(proj.path().join(".git/config"), "").expect("create .git/config");
        std::fs::write(proj.path().join(".gitmodules"), "").expect("create .gitmodules");
        std::fs::write(proj.path().join(".cplt.toml"), "").expect("create .cplt.toml");

        let proj_str = proj.path().to_string_lossy().into_owned();
        let rules = vec![writable_rule(&proj_str)];
        let ro = git_persistence_paths(&[proj.path()], &[]);
        let args = build_bwrap_args(
            &rules,
            Overlays {
                read_only: &ro,
                pins: &[],
                host_run: &[],
                mask_missing: &[],
                rebind_writable: &[],
            },
            &DenyMasks::default(),
        );

        // .git/hooks and .cplt.toml are re-bound read-only.
        assert!(
            args.windows(2)
                .any(|w| w[0] == "--ro-bind"
                    && w[1] == proj.path().join(".git/hooks").to_string_lossy()),
            ".git/hooks must be re-bound read-only"
        );
        assert!(
            args.windows(2)
                .any(|w| w[0] == "--ro-bind"
                    && w[1] == proj.path().join(".cplt.toml").to_string_lossy()),
            ".cplt.toml must be re-bound read-only"
        );
        // #743: the legacy remote directories, where they exist.
        for d in [".git/remotes", ".git/branches"] {
            assert!(
                args.windows(2)
                    .any(|w| w[0] == "--ro-bind" && w[1] == proj.path().join(d).to_string_lossy()),
                "{d} must be re-bound read-only"
            );
        }
        // #267: goose auto-spawns MCP servers declared here on the next host
        // run. It is `LinuxCoverage::Bwrap`, so the bind must actually reach
        // `build_bwrap_args` — this is the end-to-end pin for the table.
        assert!(
            args.windows(2).any(|w| w[0] == "--ro-bind"
                && w[1] == proj.path().join(".agents/plugins").to_string_lossy()),
            ".agents/plugins must be re-bound read-only"
        );
        // #339: a Copilot hook load path in the writable project dir, running
        // unsandboxed on the next session in this repo.
        assert!(
            args.windows(2).any(|w| w[0] == "--ro-bind"
                && w[1] == proj.path().join(".github/hooks").to_string_lossy()),
            ".github/hooks must be re-bound read-only"
        );
        // #341: writing it hides whatever the agent plants from `git status`.
        assert!(
            args.windows(2).any(|w| w[0] == "--ro-bind"
                && w[1] == proj.path().join(".git/info/exclude").to_string_lossy()),
            ".git/info/exclude must be re-bound read-only"
        );
        // H-11: every agent auto-exec path is `LinuxCoverage::Bwrap`, so each
        // must reach `build_bwrap_args` as a read-only bind — the end-to-end pin
        // that the table additions are enforced on Linux too (bubblewrap only,
        // never Landlock).
        for rel in [
            ".opencode/plugins",
            ".opencode/plugin",
            ".opencode/tools",
            ".opencode/tool",
            "opencode.json",
            "opencode.jsonc",
            ".claude/settings.json",
            ".claude/settings.local.json",
            ".claude-plugin",
            ".mcp.json",
            ".pi/extensions",
            ".pi/settings.json",
        ] {
            let path = proj.path().join(rel).to_string_lossy().into_owned();
            assert!(
                args.windows(3)
                    .any(|w| w[0] == "--ro-bind" && w[1] == path && w[2] == path),
                "{rel} must be re-bound read-only (source and dest both {path})"
            );
        }
        // GHSA-cm6f-3wjh-x9qx: the remote HEAD symref names the branch the push
        // guard protects, and it is re-read at every launch. The `*` component is
        // resolved by listing `refs/remotes` at launch (see `expand_rel`).
        assert!(
            args.windows(2).any(|w| w[0] == "--ro-bind"
                && w[1]
                    == proj
                        .path()
                        .join(".git/refs/remotes/origin/HEAD")
                        .to_string_lossy()),
            "refs/remotes/origin/HEAD must be re-bound read-only"
        );
        // ...and only HEAD: `git fetch` has to keep writing the remote-tracking
        // branches next to it.
        assert!(
            !args
                .iter()
                .any(|a| a.ends_with("/refs/remotes/origin/main")),
            "remote-tracking branches must stay writable (git fetch)"
        );
        // .git/config and .gitmodules are NOT re-bound (stay writable), even
        // though both exist on disk — the narrowing, not the exists-check, is
        // what leaves them out.
        assert!(
            !args.iter().any(|a| a.ends_with("/.git/config")),
            ".git/config must NOT be re-bound read-only (would break git config/remote ops)"
        );
        assert!(
            !args.iter().any(|a| a.ends_with("/.gitmodules")),
            ".gitmodules must NOT be re-bound read-only (would break git submodule add)"
        );
    }

    fn write_rule(path: &Path) -> FsRule {
        FsRule {
            path: path.to_path_buf(),
            access: FsAccess {
                write: true,
                ..FsAccess::default()
            },
            nofollow: false,
        }
    }

    /// `Err` for a refusal, `Ok(warnings)` otherwise. Every path given is
    /// host-run, as git persistence paths are.
    fn check_links(
        rules: &[FsRule],
        read_only: &[PathBuf],
        pins: &[PathBuf],
    ) -> Result<Vec<String>, String> {
        let host_run: Vec<PathBuf> = read_only.iter().chain(pins).cloned().collect();
        check_links_with(rules, read_only, pins, &host_run)
    }

    fn check_links_with(
        rules: &[FsRule],
        read_only: &[PathBuf],
        pins: &[PathBuf],
        host_run: &[PathBuf],
    ) -> Result<Vec<String>, String> {
        match symlinked_overlays(
            rules,
            Overlays {
                read_only,
                pins,
                host_run,
                mask_missing: &[],
                rebind_writable: &[],
            },
        ) {
            (Some(refusal), _, _) => Err(refusal),
            (None, warnings, _) => Ok(warnings),
        }
    }

    /// A stow-style link to an agent config file keeps working: warned, not refused.
    #[test]
    fn symlinked_agent_config_file_warns() {
        // Not under /tmp: a link into /tmp is refused.
        let t = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("tempdir");
        let base = t.path().canonicalize().unwrap();
        let cfg = base.join(".claude");
        std::fs::create_dir(&cfg).unwrap();
        std::fs::write(base.join("dotfiles-settings.json"), "{}").unwrap();
        let settings = cfg.join("settings.json");
        std::os::unix::fs::symlink(base.join("dotfiles-settings.json"), &settings).unwrap();
        let warnings = check_links_with(
            &[write_rule(&cfg)],
            std::slice::from_ref(&settings),
            &[],
            &[],
        )
        .expect("agent config links must not refuse the launch");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("settings.json"), "{warnings:?}");
    }

    /// A warn-class link the agent could retarget is refused when its target
    /// would disturb the mount plan or is not the user's own plain file.
    #[test]
    fn linked_overlay_with_unsafe_target_is_refused() {
        let t = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("tempdir");
        let base = t.path().canonicalize().unwrap();
        let cfg = base.join("cfg");
        std::fs::create_dir(&cfg).unwrap();
        std::fs::write(cfg.join("inside.json"), "{}").unwrap();
        let tmp = tempfile::NamedTempFile::new_in("/tmp").unwrap();
        let link = cfg.join("settings.json");
        #[allow(unused_mut)]
        let mut cases: Vec<(PathBuf, &str)> = vec![
            (PathBuf::from("/"), "system mount"),
            (PathBuf::from("/proc/self/status"), "system mount"),
            (PathBuf::from("/dev/null"), "system mount"),
            (tmp.path().to_path_buf(), "system mount"),
            (base.clone(), "another path"),
            (cfg.join("inside.json"), "writable grant"),
        ];
        let fifo = base.join("fifo");
        let fifo_c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        let sock = base.join("sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        cases.push((PathBuf::from("/sys/kernel"), "system mount"));
        cases.push((fifo, "plain file"));
        cases.push((sock, "plain file"));
        for (target, why) in cases {
            if !target.exists() {
                continue;
            }
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let err = check_links_with(&[write_rule(&cfg)], std::slice::from_ref(&link), &[], &[])
                .expect_err(&format!("{target:?} must be refused"));
            assert!(err.contains(why), "{target:?}: {err}");
            std::fs::remove_file(&link).unwrap();
        }
    }

    /// A warned link, absolute included, is bound at its resolved target: bwrap
    /// never sees the link as a destination, so it cannot abort on it.
    #[test]
    fn linked_overlay_is_bound_at_its_target() {
        let t = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("tempdir");
        let base = t.path().canonicalize().unwrap();
        let cfg = base.join("cfg");
        std::fs::create_dir(&cfg).unwrap();
        let target = base.join("dotfiles-settings.json");
        std::fs::write(&target, "{}").unwrap();
        let link = cfg.join("settings.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let overlays = Overlays {
            read_only: std::slice::from_ref(&link),
            pins: std::slice::from_ref(&link),
            host_run: &[],
            mask_missing: &[],
            rebind_writable: &[],
        };
        let (refusal, _, targets) = symlinked_overlays(&[write_rule(&cfg)], overlays);
        assert_eq!(refusal, None);
        assert_eq!(targets, vec![(link.clone(), Some(target.clone()))]);
        let ro = with_targets(overlays.read_only, &targets);
        let pins = with_targets(overlays.pins, &targets);
        let args = build_bwrap_args(
            &[],
            Overlays {
                read_only: &ro,
                pins: &pins,
                ..overlays
            },
            &DenyMasks::default(),
        );
        let t = target.to_string_lossy().into_owned();
        assert!(
            args.windows(3)
                .any(|w| w == ["--ro-bind", t.as_str(), t.as_str()]),
            "{args:?}"
        );
        assert!(
            args.windows(3)
                .any(|w| w == ["--bind", t.as_str(), t.as_str()]),
            "{args:?}"
        );
        assert!(
            !args.iter().any(|a| *a == link.to_string_lossy()),
            "{args:?}"
        );
    }

    /// Root-owned, not group- or other-writable targets are accepted
    /// (home-manager's `/nix/store`, `/etc`); a dangling link is skipped with
    /// a warning unless its target would be inside a writable grant.
    #[test]
    fn linked_overlay_root_targets_and_dangling_links() {
        use std::os::unix::fs::MetadataExt;
        let t = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("tempdir");
        let base = t.path().canonicalize().unwrap();
        let cfg = base.join("cfg");
        std::fs::create_dir(&cfg).unwrap();
        let link = cfg.join("settings.json");
        let rules = [write_rule(&cfg)];
        let run = |link: &PathBuf| {
            symlinked_overlays(
                &rules,
                Overlays {
                    read_only: std::slice::from_ref(link),
                    ..Overlays::default()
                },
            )
        };
        let etc = Path::new("/etc/hostname");
        if let Ok(m) = std::fs::metadata(etc)
            && m.uid() == 0
            && m.mode() & 0o022 == 0
        {
            std::os::unix::fs::symlink(etc, &link).unwrap();
            let (refusal, _, targets) = run(&link);
            assert_eq!(refusal, None);
            assert_eq!(targets[0].1.as_deref(), Some(etc));
            std::fs::remove_file(&link).unwrap();
        }
        std::os::unix::fs::symlink(base.join("missing.json"), &link).unwrap();
        let (refusal, warnings, targets) = run(&link);
        assert_eq!(refusal, None);
        assert_eq!(targets, vec![(link.clone(), None)]);
        assert!(warnings[0].contains("to nothing"), "{warnings:?}");
        assert!(with_targets(std::slice::from_ref(&link), &targets).is_empty());
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("missing.json", &link).unwrap();
        let (refusal, _, _) = run(&link);
        assert!(refusal.is_some_and(|r| r.contains("missing inside a writable grant")));
    }

    /// 0e740624: a linked agent config dir that is a writable root of its own is
    /// not checked from a broader root above it.
    #[test]
    fn linked_root_is_checked_only_below_itself() {
        let t = tempfile::tempdir().expect("tempdir");
        let base = t.path().canonicalize().unwrap();
        std::fs::create_dir_all(base.join("dotfiles/copilot/.git/hooks")).unwrap();
        std::fs::create_dir(base.join("home")).unwrap();
        let link = base.join("home/.copilot");
        std::os::unix::fs::symlink(base.join("dotfiles/copilot"), &link).unwrap();
        let hooks = link.join(".git/hooks");
        let rules = [write_rule(&base), write_rule(&link)];
        assert_eq!(
            check_links(&rules, std::slice::from_ref(&hooks), &[]),
            Ok(vec![])
        );
        // Without the deeper root the link sits below a writable root and refuses.
        assert!(check_links(&rules[..1], std::slice::from_ref(&hooks), &[]).is_err());
    }

    /// 221b672e: `/tmp` is a private tmpfs in the namespace, never a root here.
    #[test]
    fn tmp_is_not_a_root_for_the_link_check() {
        let t = tempfile::tempdir_in("/tmp").expect("tempdir");
        let base = t.path().to_path_buf();
        std::fs::create_dir_all(base.join("elsewhere/hooks")).unwrap();
        std::os::unix::fs::symlink(base.join("elsewhere"), base.join(".github")).unwrap();
        let hooks = base.join(".github/hooks");
        let tmp = [write_rule(Path::new("/tmp"))];
        assert_eq!(
            check_links(&tmp, std::slice::from_ref(&hooks), &[]),
            Ok(vec![])
        );
        assert!(check_links(&[write_rule(&base)], std::slice::from_ref(&hooks), &[]).is_err());
    }

    #[test]
    fn symlinked_protected_paths_are_refused() {
        let proj = tempfile::tempdir().expect("tempdir");
        let root = proj.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join(".github")).unwrap();
        std::fs::create_dir_all(root.join("elsewhere")).unwrap();
        let rules = [FsRule {
            path: root.clone(),
            access: FsAccess {
                write: true,
                ..FsAccess::default()
            },
            nofollow: false,
        }];
        let hooks = root.join(".github/hooks");
        let check = |read_only: &[PathBuf], pins: &[PathBuf]| check_links(&rules, read_only, pins);
        std::fs::create_dir(&hooks).unwrap();
        assert!(check(std::slice::from_ref(&hooks), &[]).is_ok());
        std::fs::remove_dir(&hooks).unwrap();
        for target in [PathBuf::from("../elsewhere"), root.join("elsewhere")] {
            std::os::unix::fs::symlink(&target, &hooks).unwrap();
            let err = check(std::slice::from_ref(&hooks), &[]).unwrap_err();
            assert!(err.contains(".github/hooks"), "{err}");
            assert!(check(&[], std::slice::from_ref(&hooks)).is_err());
            std::fs::remove_file(&hooks).unwrap();
        }
        // A linked ancestor redirects the bind just the same.
        std::fs::remove_dir(root.join(".github")).unwrap();
        std::fs::create_dir(root.join("elsewhere/hooks")).unwrap();
        std::os::unix::fs::symlink("elsewhere", root.join(".github")).unwrap();
        assert!(check(std::slice::from_ref(&hooks), &[]).is_err());
    }

    #[test]
    fn nonexistent_git_persistence_paths_are_skipped() {
        // A read-only bind of a missing path would make bwrap error (failing the
        // probe) and cannot protect a not-yet-created file anyway — skip it.
        let proj = tempfile::tempdir().expect("tempdir");
        // No .git/hooks or .cplt.toml created.
        let ro = git_persistence_paths(&[proj.path()], &[]);
        let args = build_bwrap_args(
            &[],
            Overlays {
                read_only: &ro,
                pins: &[],
                host_run: &[],
                mask_missing: &[],
                rebind_writable: &[],
            },
            &DenyMasks::default(),
        );
        assert!(
            !args
                .iter()
                .any(|a| a.contains(".git/hooks") || a.contains(".cplt.toml")),
            "missing git-persistence paths must not be bound"
        );
    }

    #[test]
    fn worktree_common_dir_hooks_are_protected() {
        // In a git worktree, <project>/.git is a FILE pointing at the shared
        // gitdir, so <project>/.git/hooks does not exist and the real hooks live
        // under git_common_dir/hooks (which the sandbox grants write access to).
        // The ro_protect set MUST include the common-dir hooks so the
        // persistence-escape mitigation does not miss them.
        let common = tempfile::tempdir().expect("tempdir"); // shared .git dir
        let common_hooks = common.path().join("hooks");
        std::fs::create_dir_all(&common_hooks).expect("create common hooks");

        let proj = tempfile::tempdir().expect("tempdir"); // worktree checkout
        let ro = git_persistence_paths(&[proj.path()], &[common.path()]);

        assert!(
            ro.contains(&common_hooks),
            "worktree common-dir hooks must be in the ro_protect set"
        );

        // And once bound they are re-bound read-only (they exist on disk).
        let args = build_bwrap_args(
            &[],
            Overlays {
                read_only: &ro,
                pins: &[],
                host_run: &[],
                mask_missing: &[],
                rebind_writable: &[],
            },
            &DenyMasks::default(),
        );
        let common_hooks_str = common_hooks.to_string_lossy().into_owned();
        assert!(
            args.windows(3).any(|w| w[0] == "--ro-bind"
                && w[1] == common_hooks_str
                && w[2] == common_hooks_str),
            "worktree common-dir hooks must be re-bound read-only"
        );
    }

    #[test]
    fn regular_repo_does_not_double_bind_git_dir() {
        // Defensive guard: if git_common_dir were ever `Some(<project>/.git)`
        // (a non-worktree), it must NOT be added a second time — the standard
        // <project>/.git/hooks entry already covers it.
        let proj = tempfile::tempdir().expect("tempdir");
        let git_dir = proj.path().join(".git");
        let ro = git_persistence_paths(&[proj.path()], &[&git_dir]);
        let hooks = proj.path().join(".git/hooks");
        assert_eq!(
            ro.iter().filter(|p| **p == hooks).count(),
            1,
            "the project's .git/hooks must appear exactly once"
        );
    }

    #[test]
    fn granted_sibling_repo_hooks_are_protected() {
        // #212: a repo granted via `allow.write` is a second writable root. Its
        // .git/hooks must be re-bound read-only too — a hook planted there runs
        // OUTSIDE the sandbox on the user's next git operation in that repo.
        let proj = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(proj.path().join(".git/hooks")).expect("project hooks");
        let sibling = tempfile::tempdir().expect("tempdir");
        let sibling_hooks = sibling.path().join(".git/hooks");
        std::fs::create_dir_all(&sibling_hooks).expect("sibling hooks");

        let ro = git_persistence_paths(&[proj.path(), sibling.path()], &[]);
        assert!(
            ro.contains(&sibling_hooks),
            "a granted repo's .git/hooks must be in the ro_protect set"
        );

        let rules = vec![
            writable_rule(&proj.path().to_string_lossy()),
            writable_rule(&sibling.path().to_string_lossy()),
        ];
        let args = build_bwrap_args(
            &rules,
            Overlays {
                read_only: &ro,
                pins: &[],
                host_run: &[],
                mask_missing: &[],
                rebind_writable: &[],
            },
            &DenyMasks::default(),
        );
        let hooks_str = sibling_hooks.to_string_lossy().into_owned();
        let sibling_bind_idx = args
            .windows(2)
            .position(|w| w[0] == "--bind" && w[1] == sibling.path().to_string_lossy())
            .expect("granted sibling must be bound writable");
        let hooks_ro_idx = args
            .windows(3)
            .position(|w| w[0] == "--ro-bind" && w[1] == hooks_str && w[2] == hooks_str)
            .expect("granted repo hooks must be re-bound read-only");
        assert!(
            hooks_ro_idx > sibling_bind_idx,
            "the read-only hooks bind must come AFTER the writable grant"
        );
    }

    // Deny masks are skipped under /tmp, so their tests need a base outside it.
    //
    // Only CARGO_TARGET_DIR is guarded; the CARGO_MANIFEST_DIR fallback is not.
    // A CI checkout under /tmp would put the fallback base under /tmp too and
    // silently void every test using this helper (they would assert on paths
    // the /tmp skip removes). Not worth a guard until a runner does that.
    fn non_tmp_tempdir() -> tempfile::TempDir {
        // A CARGO_TARGET_DIR under /tmp (a common build-speed setup) falls
        // back to the manifest's target/ — a /tmp base would void these tests.
        let base = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .filter(|d| {
                std::fs::create_dir_all(d).is_ok()
                    && d.canonicalize().is_ok_and(|c| !c.starts_with("/tmp"))
            })
            .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("target"));
        std::fs::create_dir_all(&base).expect("create tempdir base");
        assert!(
            !base
                .canonicalize()
                .expect("canonicalize base")
                .starts_with("/tmp"),
            "test premise: no usable target dir outside /tmp"
        );
        tempfile::tempdir_in(base).expect("tempdir in target dir")
    }

    #[test]
    fn deny_mask_dir_is_empty_tmpfs_after_everything_else() {
        let base = non_tmp_tempdir();
        let secret = base.path().join("secrets");
        std::fs::create_dir(&secret).expect("create secrets");
        let hooks_proj = base.path().join("proj");
        std::fs::create_dir_all(hooks_proj.join(".git/hooks")).expect("hooks");

        let masks = build_deny_masks(std::slice::from_ref(&secret), &[], &[], None);
        assert_eq!(masks.mask_count(), 1);

        let rules = [writable_rule(&base.path().to_string_lossy())];
        let ro = git_persistence_paths(&[&hooks_proj], &[]);
        let args = build_bwrap_args(
            &rules,
            Overlays {
                read_only: &ro,
                pins: &[],
                host_run: &[],
                mask_missing: &[],
                rebind_writable: &[],
            },
            &masks,
        );

        let canon = secret
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        // Plain --tmpfs, deliberately without --perms (needs bwrap >= 0.5.0).
        let tmpfs_pos = args
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == canon)
            .expect("dir mask must be emitted as --tmpfs over the target");
        assert!(
            !args.iter().any(|a| a == "--perms"),
            "--perms must not be emitted — it requires bwrap >= 0.5.0"
        );
        let last_bind_pos = args
            .iter()
            .rposition(|a| a == "--bind" || a == "--ro-bind")
            .expect("binds present");
        assert!(
            tmpfs_pos > last_bind_pos,
            "dir masks must come after every bind so they shadow them"
        );
    }

    /// Inspect-only plans name the placeholder in the would-be scratch dir but
    /// create nothing there, even when that dir already exists, and print the
    /// same arguments a launch would.
    #[test]
    fn deny_mask_plan_without_create_writes_nothing() {
        let base = non_tmp_tempdir();
        let secret = base.path().join("token.txt");
        std::fs::write(&secret, "s").expect("write");
        let scratch = base.path().join("scratch");
        std::fs::create_dir(&scratch).expect("scratch");

        let planned = plan_deny_masks(
            std::slice::from_ref(&secret),
            &[],
            &[],
            &[],
            &[],
            Some(&scratch),
            false,
        );
        assert_eq!(planned.mask_count(), 1);
        assert_eq!(planned.placeholder, Some(scratch.join(MASK_PLACEHOLDER)));
        assert!(!planned.placeholder_created);
        assert_eq!(
            std::fs::read_dir(&scratch).unwrap().count(),
            0,
            "an inspect-only plan must create nothing"
        );

        let launched = build_deny_masks(std::slice::from_ref(&secret), &[], &[], Some(&scratch));
        assert_eq!(
            build_bwrap_args(&[], Overlays::default(), &planned),
            build_bwrap_args(&[], Overlays::default(), &launched),
            "the plan must print what a launch builds"
        );
    }

    /// Whatever sits at the would-be scratch path is agent-controlled: a link
    /// there, or at the placeholder name, must not be written through.
    #[test]
    fn deny_mask_plan_without_create_ignores_planted_links() {
        use std::os::unix::fs::symlink;
        let base = non_tmp_tempdir();
        let secret = base.path().join("token.txt");
        std::fs::write(&secret, "s").expect("write");
        let target = base.path().join("elsewhere");
        std::fs::create_dir(&target).expect("target");

        let scratch = base.path().join("scratch");
        symlink(&target, &scratch).expect("planted dir link");
        let masks = plan_deny_masks(
            std::slice::from_ref(&secret),
            &[],
            &[],
            &[],
            &[],
            Some(&scratch),
            false,
        );
        assert!(masks.placeholder.is_some());
        assert_eq!(
            std::fs::read_dir(&target).unwrap().count(),
            0,
            "nothing may be created through a planted scratch link"
        );

        let scratch2 = base.path().join("scratch2");
        std::fs::create_dir(&scratch2).expect("scratch2");
        let victim = base.path().join("victim");
        std::fs::write(&victim, "keep").expect("victim");
        symlink(&victim, scratch2.join(MASK_PLACEHOLDER)).expect("planted file link");
        plan_deny_masks(
            std::slice::from_ref(&secret),
            &[],
            &[],
            &[],
            &[],
            Some(&scratch2),
            false,
        );
        assert!(
            scratch2
                .join(MASK_PLACEHOLDER)
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink(),
            "the planted link must be left alone"
        );
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
    }

    #[test]
    fn deny_mask_file_binds_unreadable_placeholder() {
        let base = non_tmp_tempdir();
        let secret = base.path().join("token.txt");
        std::fs::write(&secret, "s").expect("write");
        let scratch = base.path().join("scratch");
        std::fs::create_dir(&scratch).expect("scratch");

        let masks = build_deny_masks(std::slice::from_ref(&secret), &[], &[], Some(&scratch));
        assert_eq!(masks.mask_count(), 1);
        let placeholder = masks.placeholder.clone().expect("placeholder created");
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&placeholder)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0, "placeholder must be mode 000");

        let args = build_bwrap_args(&[], Overlays::default(), &masks);
        let ph = placeholder.to_string_lossy().into_owned();
        let target = secret
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(
            args.windows(3)
                .any(|w| w[0] == "--ro-bind" && w[1] == ph && w[2] == target),
            "file mask must bind the placeholder over the target"
        );

        // Self-mask: the placeholder sits in the writable scratch bind, so it
        // must be ro-bound over its own path (before any file mask) or the
        // agent could chmod/write its inode through the scratch path.
        let self_mask = args
            .windows(3)
            .position(|w| w[0] == "--ro-bind" && w[1] == ph && w[2] == ph)
            .expect("placeholder must be ro-bound over itself");
        let target_mask = args
            .windows(3)
            .position(|w| w[0] == "--ro-bind" && w[1] == ph && w[2] == target)
            .expect("target mask present");
        assert!(self_mask < target_mask, "self-mask must precede file masks");
    }

    #[test]
    fn deny_mask_file_without_scratch_is_dropped() {
        let base = non_tmp_tempdir();
        let secret = base.path().join("token.txt");
        std::fs::write(&secret, "s").expect("write");
        let masks = build_deny_masks(std::slice::from_ref(&secret), &[], &[], None);
        assert_eq!(masks.mask_count(), 0, "no scratch dir → no file mask");
        assert!(masks.placeholder.is_none());
        // The unmaskable file is reported rather than silently dropped, and
        // the reason travels with it for the caller to warn about — this runs
        // before we know whether bwrap will be used at all.
        assert_eq!(masks.skipped(), [secret.canonicalize().unwrap()]);
        assert_eq!(masks.placeholder_error(), Some("no scratch dir available"));
    }

    #[test]
    fn resolved_repo_deny_path_is_masked_not_skipped() {
        // Issue #179, Linux half: a relative `.cplt.toml` deny path used to
        // arrive here verbatim and land in `skipped` (see the test below).
        // apply_repo_config now anchors it to the repo root, so it masks.
        let base = non_tmp_tempdir();
        let secret = base.path().join("secrets");
        std::fs::create_dir(&secret).expect("create secrets");

        let mut resolved = crate::config::Config::default()
            .merge(crate::config::CliFlags::default())
            .expect("merge");
        let repo_config = crate::repo_config::RepoConfig {
            deny: crate::repo_config::DenySection {
                paths: vec!["secrets".to_string()],
                env: vec![],
                ..Default::default()
            },
            ..Default::default()
        };
        resolved.apply_repo_config(&repo_config, base.path(), &[]);

        let masks = build_deny_masks(&resolved.deny_paths, &[], &[], None);
        assert!(
            masks.skipped().is_empty(),
            "an anchored repo deny path must not be skipped: {:?}",
            masks.skipped()
        );
        assert_eq!(masks.mask_count(), 1);
    }

    #[test]
    fn deny_mask_skips_relative_missing_and_tmp_paths() {
        // Deliberately under the REAL /tmp — tempfile::tempdir() honors
        // TMPDIR, which may point elsewhere (e.g. a cplt scratch dir).
        let under_tmp = tempfile::tempdir_in("/tmp").expect("tempdir in /tmp");
        let masks = build_deny_masks(
            &[
                PathBuf::from("relative/secrets"),
                PathBuf::from("/nonexistent/cplt-test-path"),
                under_tmp.path().to_path_buf(),
            ],
            &[],
            &[],
            None,
        );
        assert_eq!(masks.mask_count(), 0);
        assert_eq!(
            masks.skipped().len(),
            3,
            "unmaskable deny paths must be recorded for the caller's warning"
        );
    }

    #[test]
    fn socket_mask_under_tmp_is_still_applied() {
        // A grant can bind a /tmp directory back over the private tmpfs, so a
        // bus socket there needs its mask like any other.
        let under_tmp = tempfile::tempdir_in("/tmp").expect("tempdir in /tmp");
        let bus = under_tmp.path().join("bus");
        std::fs::write(&bus, "").expect("bus");
        let base = non_tmp_tempdir();
        let scratch = base.path().join("scratch");
        std::fs::create_dir(&scratch).expect("scratch");
        let masks = build_deny_masks(&[], std::slice::from_ref(&bus), &[], Some(&scratch));
        assert!(masks.covers(&bus.canonicalize().unwrap()));
        assert_eq!(masks.socket_unmasked_count(), 0);
    }

    #[test]
    fn deny_mask_symlink_masks_resolved_target() {
        let base = non_tmp_tempdir();
        let real = base.path().join("real-secrets");
        std::fs::create_dir(&real).expect("create");
        let link = base.path().join("link-secrets");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");

        let masks = build_deny_masks(&[link], &[], &[], None);
        assert_eq!(masks.dirs, vec![real.canonicalize().unwrap()]);
    }

    #[test]
    fn deny_mask_nested_entries_coalesce_into_ancestor() {
        // A child mask's mount point vanishes once the ancestor tmpfs is
        // mounted; bwrap would error and sink the whole wrapper. The ancestor
        // already hides everything beneath it, so children must be dropped.
        let base = non_tmp_tempdir();
        let parent = base.path().join("secrets");
        let child = parent.join("inner");
        std::fs::create_dir_all(&child).expect("create");
        let file_under = parent.join("pw.txt");
        std::fs::write(&file_under, "s").expect("write");
        let scratch = base.path().join("scratch");
        std::fs::create_dir(&scratch).expect("scratch");

        let masks = build_deny_masks(
            &[child, parent.clone(), file_under],
            &[],
            &[],
            Some(&scratch),
        );
        assert_eq!(masks.dirs, vec![parent.canonicalize().unwrap()]);
        assert!(
            masks.files.is_empty(),
            "file under masked dir must be dropped"
        );
        assert!(
            masks.skipped().is_empty(),
            "coalesced entries are covered, not skipped"
        );
    }

    #[test]
    fn deny_mask_files_emitted_before_dirs() {
        // Bind sources resolve against the mount tree built so far — a tmpfs
        // mask emitted first could hide a later file-bind's mount point.
        let base = non_tmp_tempdir();
        let dir = base.path().join("d");
        std::fs::create_dir(&dir).expect("create");
        let file = base.path().join("f.txt");
        std::fs::write(&file, "s").expect("write");
        let scratch = base.path().join("scratch");
        std::fs::create_dir(&scratch).expect("scratch");

        let masks = build_deny_masks(&[dir.clone(), file], &[], &[], Some(&scratch));
        let args = build_bwrap_args(&[], Overlays::default(), &masks);
        let file_pos = args.iter().position(|a| a.ends_with("f.txt")).unwrap();
        let dir_canon = dir.canonicalize().unwrap().to_string_lossy().into_owned();
        let dir_pos = args
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == dir_canon)
            .unwrap();
        assert!(file_pos < dir_pos, "file masks must precede dir masks");
    }

    #[test]
    fn a_second_plan_still_masks_files() {
        // #834: the MCP broker check plans the masks before `prepare` does.
        let base = non_tmp_tempdir();
        let scratch = base.path().join("scratch");
        std::fs::create_dir(&scratch).expect("scratch");
        let bus = base.path().join("bus");
        std::fs::write(&bus, "").expect("bus");
        let bus = bus.canonicalize().unwrap();
        for _ in 0..2 {
            let masks = build_deny_masks(&[], std::slice::from_ref(&bus), &[], Some(&scratch));
            assert!(masks.covers(&bus), "{:?}", masks.placeholder_error);
        }
    }

    #[test]
    fn socket_masks_are_counted_apart_from_deny_paths() {
        // The two sets go through the same machinery but mean different things
        // to the user: "your --deny-path was enforced" must not be inflated by
        // masks cplt added on its own, and the fallback warning about losing
        // the socket masks must not fire for a run with no deny paths at all.
        let base = non_tmp_tempdir();
        let scratch = base.path().join("scratch");
        std::fs::create_dir(&scratch).expect("scratch");
        let denied = base.path().join("secret.txt");
        std::fs::write(&denied, "s").expect("write");
        let sock_dir = base.path().join("runtime");
        std::fs::create_dir(&sock_dir).expect("runtime");
        let sock_file = base.path().join("bus");
        std::fs::write(&sock_file, "").expect("bus");

        let masks = build_deny_masks(
            std::slice::from_ref(&denied),
            &[sock_dir, sock_file],
            &[],
            Some(&scratch),
        );
        assert_eq!(masks.mask_count(), 1, "one user deny path");
        assert_eq!(
            masks.socket_mask_count(),
            2,
            "one socket dir + one socket file"
        );

        // With no deny paths at all the socket masks still apply, and the
        // deny-path count stays zero.
        // A fresh scratch dir: the mode-000 placeholder from the call above
        // cannot be rewritten in place.
        let scratch2 = base.path().join("scratch2");
        std::fs::create_dir(&scratch2).expect("scratch2");
        let only_sockets =
            build_deny_masks(&[], std::slice::from_ref(&denied), &[], Some(&scratch2));
        assert_eq!(only_sockets.mask_count(), 0);
        assert_eq!(only_sockets.socket_mask_count(), 1);
        assert_eq!(only_sockets.socket_unmasked_count(), 0);
    }

    #[test]
    fn a_socket_left_unmasked_is_counted_as_reachable() {
        // No scratch dir means no placeholder, so a file socket gets no mask.
        // The launch line must not read that as "no socket exists" (#805).
        let base = non_tmp_tempdir();
        let sock = base.path().join("bus");
        std::fs::write(&sock, "").expect("bus");
        let masks = build_deny_masks(&[], &[sock], &[], None);
        assert_eq!(masks.socket_mask_count(), 0);
        assert_eq!(masks.socket_unmasked_count(), 1);
    }

    #[test]
    fn socket_mask_count_dedups_aliases_and_keeps_user_deny_paths() {
        // Two entries, one inode: `/var/run` is a symlink to `/run` on most
        // distributions, so the built-in list's `/var/run/docker.sock` and
        // `/run/docker.sock` canonicalize together. Reported as 2, the message
        // would overstate what is masked.
        let base = non_tmp_tempdir();
        let scratch = base.path().join("scratch");
        std::fs::create_dir(&scratch).expect("scratch");
        let real = base.path().join("run");
        std::fs::create_dir(&real).expect("run");
        let sock = real.join("docker.sock");
        std::fs::write(&sock, "").expect("sock");
        let alias = base.path().join("var-run");
        std::os::unix::fs::symlink(&real, &alias).expect("symlink");

        let masks = build_deny_masks(
            &[],
            &[sock.clone(), alias.join("docker.sock")],
            &[],
            Some(&scratch),
        );
        assert_eq!(
            masks.socket_mask_count(),
            1,
            "two aliases of one socket are one mask"
        );

        // A user deny path that names the same socket is still their deny
        // path: it must not vanish from the deny-path count just because the
        // built-in set covers it too, or the "Deny paths enforced" line never
        // prints for a run that does enforce it.
        let scratch2 = base.path().join("scratch2");
        std::fs::create_dir(&scratch2).expect("scratch2");
        let both = build_deny_masks(
            std::slice::from_ref(&sock),
            std::slice::from_ref(&sock),
            &[],
            Some(&scratch2),
        );
        assert_eq!(both.mask_count(), 1, "the user asked for this deny path");
        assert_eq!(both.socket_mask_count(), 1, "and it is a socket mask too");
    }

    #[test]
    fn socket_masks_covered_by_an_ancestor_still_count() {
        // A user deny path over the runtime dir prunes the nested socket
        // entries (their mount points vanish under the tmpfs), but they are
        // still masked. Counting surviving entries would report "0 escape
        // sockets masked" for the run that covers them most thoroughly.
        let base = non_tmp_tempdir();
        let scratch = base.path().join("scratch");
        std::fs::create_dir(&scratch).expect("scratch");
        let run_user = base.path().join("run-user");
        std::fs::create_dir(&run_user).expect("run-user");
        let bus = run_user.join("bus");
        std::fs::write(&bus, "").expect("bus");
        let systemd = run_user.join("systemd");
        std::fs::create_dir(&systemd).expect("systemd");

        let masks = build_deny_masks(
            std::slice::from_ref(&run_user),
            &[bus, systemd],
            &[],
            Some(&scratch),
        );
        assert_eq!(masks.mask_count(), 1, "the user's one deny path");
        assert_eq!(
            masks.socket_mask_count(),
            2,
            "both sockets are covered by the ancestor tmpfs"
        );
    }

    /// #1347: the MCP broker masks the whole runtime dir. pnpm's lock dirs are
    /// bound back after that mask; nothing else in it is, a lock dir holding a
    /// masked socket is not, and neither is one swapped for a link.
    #[test]
    fn pnpm_lock_dirs_are_bound_back_after_the_runtime_dir_mask() {
        let base = non_tmp_tempdir();
        let rt = base.path().canonicalize().unwrap().join("rt");
        let locks = [rt.join("store"), rt.join("dir")];
        let grant = rt.join("user-grant");
        for d in locks.iter().chain([&grant]) {
            std::fs::create_dir_all(d).unwrap();
        }
        let rules: Vec<FsRule> = locks
            .iter()
            .chain([&grant])
            .map(|d| writable_rule(&d.to_string_lossy()))
            .collect();
        // Paths mounted after the runtime dir's tmpfs.
        let after = |user: &[PathBuf], sockets: &[PathBuf]| {
            let masks = plan_deny_masks(user, sockets, &[], &locks, &[], None, false);
            let args = build_bwrap_args(&rules, Overlays::default(), &masks);
            let rt = rt.to_string_lossy();
            let at = args
                .windows(2)
                .rposition(|w| w[0] == "--tmpfs" && w[1] == rt)
                .expect("the runtime dir is masked");
            args[at + 2..].to_vec()
        };
        let bind = |d: &Path| {
            let d = d.to_string_lossy().into_owned();
            ["--bind".to_string(), d.clone(), d]
        };
        let sockets = [rt.clone()];
        assert_eq!(
            after(&[], &sockets),
            [bind(&locks[0]), bind(&locks[1])].concat()
        );
        assert!(
            after(std::slice::from_ref(&rt), &[]).is_empty(),
            "only cplt's own mask is opened"
        );

        let bus = locks[0].join("bus");
        std::fs::write(&bus, "").unwrap();
        assert_eq!(after(&[], &[rt.clone(), bus]), bind(&locks[1]));

        std::fs::remove_dir(&locks[1]).unwrap();
        std::os::unix::fs::symlink(&grant, &locks[1]).unwrap();
        assert_eq!(after(&[], &sockets), bind(&locks[0]));
    }

    /// #1383: a grant the broker's runtime dir mask hides is named, and one
    /// that works, or that something else blocks, is not.
    #[test]
    fn grants_hidden_by_the_brokers_runtime_dir_mask_are_named() {
        let base = non_tmp_tempdir();
        let base = base.path().canonicalize().unwrap();
        let rt = base.join("rt");
        let lock = rt.join("lock");
        let granted = rt.join("granted");
        let beside = base.join("rt-beside");
        for d in [&lock, &granted, &beside] {
            std::fs::create_dir_all(d).unwrap();
        }
        let rt_link = base.join("rt-link");
        std::os::unix::fs::symlink(&rt, &rt_link).unwrap();
        let run = |grant: &Path, dirs: &[PathBuf], masks: &DenyMasks, broker| {
            super::super::broker_hidden_grants_warnings(
                &[("allow.read", &[]), ("allow.write", &[grant.to_path_buf()])],
                dirs,
                masks,
                broker,
            )
        };
        let warnings =
            |grant: &Path, dirs: &[PathBuf], masks: &DenyMasks| run(grant, dirs, masks, true);
        let rts = std::slice::from_ref(&rt);
        let plan = |user: &[PathBuf], locks: &[PathBuf]| {
            plan_deny_masks(user, rts, &[], locks, &[], None, false)
        };
        let masks = plan(&[], std::slice::from_ref(&lock));

        // Inside, the dir itself, a parent, through a symlink, not there yet.
        for grant in [
            granted.clone(),
            rt.clone(),
            base.clone(),
            rt_link.join("granted"),
            rt.join("missing/file"),
        ] {
            let w = warnings(&grant, rts, &masks);
            assert_eq!(w.len(), 1, "{}: {w:?}", grant.display());
            assert!(
                w[0].contains(&format!("runtime dir {} from", rt.display()))
                    && w[0].contains(&format!("run: allow.write {}. ", grant.display())),
                "{w:?}"
            );
        }
        // The runtime dir spelled through a symlink, and both spellings: once.
        for dirs in [vec![rt_link.clone()], vec![rt.clone(), rt_link]] {
            assert_eq!(warnings(&granted, &dirs, &masks).len(), 1);
        }

        let none = Vec::<String>::new();
        assert_eq!(run(&granted, rts, &masks, false), none, "no broker");
        assert_eq!(warnings(&beside, rts, &masks), none, "a sibling");
        assert_eq!(warnings(&lock.join("x"), rts, &masks), none, "bound back");
        assert_eq!(
            warnings(&lock, rts, &plan(&[], &[])).len(),
            1,
            "a lock dir that is not bound back"
        );
        let unmasked = plan_deny_masks(&[], &[], &[], &[], &[], None, false);
        assert_eq!(warnings(&granted, rts, &unmasked), none, "no mask");
        let denied = plan(rts, &[]);
        assert_eq!(warnings(&granted, rts, &denied), none, "a user deny");
        assert_eq!(warnings(&base, rts, &denied), none, "a user deny below");
    }

    #[test]
    fn socket_masks_reach_the_bwrap_args() {
        // A mask that never makes it into the argv is a mask that does nothing.
        let base = non_tmp_tempdir();
        let scratch = base.path().join("scratch");
        std::fs::create_dir(&scratch).expect("scratch");
        let bus = base.path().join("bus");
        std::fs::write(&bus, "").expect("bus");
        let systemd = base.path().join("systemd");
        std::fs::create_dir(&systemd).expect("systemd");

        let masks = build_deny_masks(&[], &[bus.clone(), systemd.clone()], &[], Some(&scratch));
        // A grant on the masked dir itself, as `--allow-write` would add.
        let rules = [writable_rule(&systemd.to_string_lossy())];
        let args = build_bwrap_args(&rules, Overlays::default(), &masks);

        let bus_str = bus.canonicalize().unwrap().to_string_lossy().into_owned();
        let systemd_str = systemd
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        // `--ro-bind <placeholder> <target>` is three argv entries, so the
        // masked path is the third one.
        assert!(
            args.windows(3)
                .any(|w| w[0] == "--ro-bind" && w[2] == bus_str),
            "socket file must be shadowed by the placeholder bind: {args:?}"
        );
        let tmpfs = args
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == systemd_str)
            .unwrap_or_else(|| panic!("socket dir must be shadowed by a tmpfs: {args:?}"));
        let bind = args
            .windows(3)
            .position(|w| w[0] == "--bind" && w[2] == systemd_str)
            .expect("the writable grant must be bound");
        assert!(tmpfs > bind, "a grant must not re-open the mask: {args:?}");
    }

    /// Every strict ancestor of `path` below `root` that is missing from `pins`.
    ///
    /// A read-only bind pins content, not a name: with an ancestor left
    /// unpinned the whole protected subtree can be renamed aside, rebuilt
    /// under a name no bind covers, and moved back. Only the ancestors *below*
    /// the writable root are candidates — the root's own parent is on the
    /// `--ro-bind / /` base mount, so it cannot hold a new sibling name and the
    /// rename has nowhere to land. That is the Linux spelling of the same stop
    /// condition the macOS walk applies at the nearest enclosing write grant.
    fn unpinned_ancestors(ro: &[PathBuf], pins: &[PathBuf], root: &Path) -> Vec<String> {
        let mut out = Vec::new();
        for path in ro {
            let mut cur = path.parent();
            while let Some(p) = cur {
                if p == root {
                    break;
                }
                if !pins.iter().any(|pin| pin == p) {
                    out.push(format!(
                        "{} is bound read-only, but its ancestor {} is not pinned",
                        path.display(),
                        p.display()
                    ));
                }
                cur = p.parent();
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// The Linux half of the rename-pin invariant enforced on macOS by
    /// `profile::tests::rename_pin_invariant`: every path bubblewrap binds
    /// read-only must have every ancestor between it and the writable root
    /// bound read-write onto itself, so none of them can be renamed or removed.
    ///
    /// It covers the two path tables — `PROTECTED_IN_ROOT` and
    /// `PROTECTED_IN_GITDIR` — because those are the read-only set built here,
    /// out of plain paths. The rest of `sandbox::ro_protect_paths` (mise's
    /// `shims`/`installs`, Copilot's two `pkg` dirs) is NOT walked: its
    /// enclosing writable grant is a Landlock `FsRule` assembled elsewhere, not
    /// a path in this list, so there is nothing here to compute a stop
    /// condition from. Those entries are pinned by derivation instead — see
    /// `sandbox::pin_paths`, which takes the parent of every Copilot package
    /// dir — and their `~/.local/share` / `$HOME` parents are on the read-only
    /// base mount, so the rename has nowhere to land.
    #[test]
    fn every_read_only_bind_has_its_ancestors_pinned() {
        let proj = tempfile::tempdir().expect("tempdir");
        for dir in [
            ".git/refs/remotes/origin",
            ".git/refs/remotes/upstream",
            ".git/info",
            ".github/hooks",
            ".agents/plugins",
            ".claude",
            ".opencode/plugins",
            ".pi/extensions",
        ] {
            std::fs::create_dir_all(proj.path().join(dir)).expect("create fixture dir");
        }
        std::fs::write(proj.path().join(".git/refs/remotes/origin/HEAD"), "").expect("HEAD");

        let ro = git_persistence_paths(&[proj.path()], &[]);
        let pins = rename_pin_paths(&[proj.path()], &[]);
        assert!(!ro.is_empty() && !pins.is_empty(), "test premise");

        let missing = unpinned_ancestors(&ro, &pins, proj.path());
        assert!(
            missing.is_empty(),
            "{} read-only bind(s) have a renameable ancestor. Renaming it moves \
             the protected tree out from under the bind (GHSA-39xf-9j26-f82m). \
             Add the ancestor to `rename_pin_paths`.\n{}",
            missing.len(),
            missing.join("\n")
        );

        // Non-vacuity: drop one pin and the walk must say so. Without this the
        // assertion above passes just as happily on an empty `ro`.
        let gitdir = proj.path().join(".git");
        let thinned: Vec<PathBuf> = pins.iter().filter(|p| **p != gitdir).cloned().collect();
        let found = unpinned_ancestors(&ro, &thinned, proj.path());
        assert!(
            found.iter().any(|m| m.contains(".git is not pinned")),
            "removing the gitdir pin must be reported: {found:?}"
        );
    }

    /// #551: `~/.ssh -> ~/dotfiles/ssh` with `~/dotfiles` granted is masked at
    /// the resolved path, and a per-file `allow.read ~/.ssh/known_hosts` (which
    /// arrives canonical) is bound back on top of the mask. The key is not.
    /// A user deny path over the same dir wins over the re-bind, and a link to
    /// a target that does not exist yields no mask.
    #[test]
    fn a_linked_credential_dir_is_masked_and_its_overrides_bound_back() {
        use std::os::unix::fs::symlink;
        let base = non_tmp_tempdir();
        let home = base.path().canonicalize().unwrap();
        let ssh = home.join("dotfiles/ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::write(ssh.join("id_ed25519"), "key").unwrap();
        std::fs::write(ssh.join("known_hosts"), "hosts").unwrap();
        symlink(&ssh, home.join(".ssh")).unwrap();
        symlink(home.join("dotfiles/aws"), home.join(".aws")).unwrap();
        let known_hosts = ssh.join("known_hosts");
        let rules = [
            writable_rule(&home.join("dotfiles").to_string_lossy()),
            read_rule(&known_hosts),
        ];

        let links = crate::sandbox::landlock_mod::credential_links(&home, &rules);
        assert_eq!(links.len(), 1, "only the existing link: {links:?}");
        assert_eq!(
            (links[0].rel, &links[0].target, &links[0].grant),
            (".ssh", &ssh, &home.join("dotfiles"))
        );
        let targets = links.clone();

        let masks = build_deny_masks(&[], &[], &targets, None);
        assert!(masks.covers(&ssh.join("id_ed25519")));
        assert_eq!((masks.mask_count(), masks.socket_mask_count()), (0, 0));
        let args = build_bwrap_args(&rules, Overlays::default(), &masks);
        let s = |p: &Path| p.to_string_lossy().into_owned();
        let tmpfs = args
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == s(&ssh))
            .expect("the resolved ~/.ssh must be masked");
        let rebind = args
            .windows(3)
            .position(|w| w == ["--ro-bind", &s(&known_hosts), &s(&known_hosts)])
            .expect("the known_hosts override must be bound back");
        assert!(rebind > tmpfs, "the re-bind must come after the mask");
        assert!(
            !args.iter().any(|a| a.ends_with("id_ed25519")),
            "the key must not be bound: {args:?}"
        );

        let denied = build_deny_masks(std::slice::from_ref(&ssh), &[], &targets, None);
        let args = build_bwrap_args(&rules, Overlays::default(), &denied);
        assert!(
            !args.iter().any(|a| *a == s(&known_hosts)),
            "a user deny path must not be re-opened: {args:?}"
        );
    }

    /// A host state directory is hidden whole: nothing inside is bound back,
    /// even for a grant naming it, and it is not reported as a user deny path.
    #[test]
    fn a_host_state_dir_is_masked_and_grants_inside_stay_hidden() {
        let base = non_tmp_tempdir();
        let daemon = base.path().canonicalize().unwrap().join(".gradle/daemon");
        std::fs::create_dir_all(daemon.join("8.14")).unwrap();
        let registry = daemon.join("8.14/registry.bin");
        std::fs::write(&registry, "x").unwrap();
        let rules = [
            writable_rule(&daemon.parent().unwrap().to_string_lossy()),
            read_rule(&registry),
        ];
        let missing = daemon.join("missing");
        let masks = plan_deny_masks(&[], &[], &[], &[], &[daemon.clone(), missing], None, true);
        assert!(masks.covers(&registry));
        assert_eq!((masks.mask_count(), masks.skipped.len()), (0, 0));

        let args = build_bwrap_args(&rules, Overlays::default(), &masks);
        let s = |p: &Path| p.to_string_lossy().into_owned();
        let tmpfs = args
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == s(&daemon))
            .expect("the directory must be masked");
        assert!(
            !args[tmpfs..].contains(&s(&registry)),
            "nothing inside may be bound back: {args:?}"
        );
    }

    /// #551 review: only a rule that enters the masked dir by `~/.ssh` or by
    /// its resolved name is bound back. A link planted in the writable tree
    /// (`docs/hosts -> ../ssh/id_ed25519`) is not, and neither does one onto a
    /// linked `~/.npmrc` lift that file's mask. A link inside the entry
    /// (`config -> conf.d/work`) is the user's and is bound back at its
    /// target; one there that leads on through the planted link (`out ->
    /// ../docs/hosts`) is not.
    #[test]
    fn a_rule_reaching_a_credential_through_a_planted_link_is_not_bound_back() {
        use std::os::unix::fs::symlink;
        let base = non_tmp_tempdir();
        let home = base.path().canonicalize().unwrap();
        let dotfiles = home.join("dotfiles");
        let ssh = dotfiles.join("ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::create_dir_all(dotfiles.join("docs")).unwrap();
        std::fs::write(ssh.join("id_ed25519"), "key").unwrap();
        std::fs::write(ssh.join("known_hosts"), "hosts").unwrap();
        std::fs::write(dotfiles.join("npmrc"), "token").unwrap();
        symlink(&ssh, home.join(".ssh")).unwrap();
        symlink(dotfiles.join("npmrc"), home.join(".npmrc")).unwrap();
        symlink("../ssh/id_ed25519", dotfiles.join("docs/hosts")).unwrap();
        symlink("../npmrc", dotfiles.join("docs/npmrc")).unwrap();
        std::fs::create_dir_all(ssh.join("conf.d")).unwrap();
        std::fs::write(ssh.join("conf.d/work"), "c").unwrap();
        symlink("conf.d/work", ssh.join("config")).unwrap();
        symlink("../docs/hosts", ssh.join("out")).unwrap();
        let rules = [
            writable_rule(&dotfiles.to_string_lossy()),
            read_rule(&dotfiles.join("docs/hosts")),
            read_rule(&dotfiles.join("docs/npmrc")),
            read_rule(&home.join(".ssh/known_hosts")),
            read_rule(&home.join(".ssh/config")),
            read_rule(&home.join(".ssh/out")),
        ];

        let links = crate::sandbox::landlock_mod::credential_links(&home, &rules);
        let rels: Vec<_> = links.iter().map(|l| l.rel).collect();
        assert!(
            rels.contains(&".ssh") && rels.contains(&".npmrc"),
            "a planted link must not exempt a credential from its mask: {rels:?}"
        );
        let masks = build_deny_masks(&[], &[], &links, None);
        let args = build_bwrap_args(&rules, Overlays::default(), &masks);
        let kh = ssh.join("known_hosts").to_string_lossy().into_owned();
        assert!(
            args.windows(3).any(|w| w == ["--ro-bind", &kh, &kh]),
            "~/.ssh/known_hosts is spelled through the entry and is bound back: {args:?}"
        );
        let work = ssh.join("conf.d/work").to_string_lossy().into_owned();
        assert!(
            args.windows(3).any(|w| w == ["--ro-bind", &work, &work]),
            "~/.ssh/config -> conf.d/work stays inside the entry and is bound back: {args:?}"
        );
        assert!(
            !args.iter().any(|a| a.ends_with("id_ed25519")),
            "the key must not be bound back through docs/hosts: {args:?}"
        );

        // The rule naming the resolved file itself is on purpose.
        let direct = [
            writable_rule(&dotfiles.to_string_lossy()),
            read_rule(&dotfiles.join("npmrc")),
        ];
        let links = crate::sandbox::landlock_mod::credential_links(&home, &direct);
        assert!(!links.iter().any(|l| l.rel == ".npmrc"), "{links:?}");
    }

    /// #551 review: a re-bound directory would cover the masks inside it, so
    /// a user deny path (and a read-only overlay) under it is emitted again
    /// after the re-bind.
    #[test]
    fn a_rebound_credential_dir_keeps_the_user_deny_inside_it() {
        use std::os::unix::fs::symlink;
        let base = non_tmp_tempdir();
        let home = base.path().canonicalize().unwrap();
        let dotfiles = home.join("dotfiles");
        let ssh = dotfiles.join("ssh");
        let config_d = ssh.join("config.d");
        std::fs::create_dir_all(&config_d).unwrap();
        std::fs::write(config_d.join("work"), "work").unwrap();
        std::fs::write(config_d.join("home"), "home").unwrap();
        let scratch = home.join("scratch");
        std::fs::create_dir(&scratch).unwrap();
        symlink(&ssh, home.join(".ssh")).unwrap();
        let work = config_d.join("work");
        let ro = config_d.join("home");
        let rules = [
            writable_rule(&dotfiles.to_string_lossy()),
            writable_rule(&home.join(".ssh/config.d").to_string_lossy()),
        ];
        let links = crate::sandbox::landlock_mod::credential_links(&home, &rules);
        let masks = build_deny_masks(std::slice::from_ref(&work), &[], &links, Some(&scratch));
        let overlays = Overlays {
            read_only: std::slice::from_ref(&ro),
            pins: &[],
            host_run: &[],
            mask_missing: &[],
            rebind_writable: &[],
        };
        let args = build_bwrap_args(&rules, overlays, &masks);
        let s = |p: &Path| p.to_string_lossy().into_owned();
        let last = |flag: &str, dest: &Path| {
            args.windows(3)
                .rposition(|w| w[0] == flag && w[2] == s(dest))
                .unwrap_or_else(|| panic!("no {flag} onto {}: {args:?}", dest.display()))
        };
        let rebind = last("--bind", &config_d);
        let ph = s(masks.placeholder.as_ref().unwrap());
        let mask = args
            .windows(3)
            .rposition(|w| w == ["--ro-bind", &ph, &s(&work)])
            .expect("user deny mask");
        assert!(
            mask > rebind,
            "the deny must come after the re-bind: {args:?}"
        );
        assert!(last("--ro-bind", &ro) > rebind, "{args:?}");
    }

    /// #747: missing `.git/remotes` and `.git/branches` inside a writable bound
    /// git repository are synthesized as read-only tmpfs mounts (`--tmpfs <dir>
    /// --remount-ro <dir>`), while missing plain files (`.git/info/exclude`) or
    /// paths outside any writable bind are skipped.
    #[test]
    fn missing_gitdir_dir_overlays_get_readonly_tmpfs_when_under_bound_tree() {
        let base = non_tmp_tempdir();
        let repo = base.path().canonicalize().unwrap().join("repo");
        let git = repo.join(".git");
        std::fs::create_dir_all(git.join("hooks")).unwrap();

        let overlays_vec = git_persistence_paths(&[repo.as_path()], &[]);
        let remotes = git.join("remotes");
        let branches = git.join("branches");
        let info_exclude = git.join("info/exclude");
        assert!(overlays_vec.contains(&remotes));
        assert!(overlays_vec.contains(&branches));
        assert!(overlays_vec.contains(&info_exclude));

        let rules = [writable_rule(&repo.to_string_lossy())];
        let overlays = Overlays {
            read_only: &overlays_vec,
            pins: &[],
            host_run: &[],
            mask_missing: &[],
            rebind_writable: &[],
        };
        let args = build_bwrap_args(&rules, overlays, &DenyMasks::default());
        let s = |p: &Path| p.to_string_lossy().into_owned();
        for dir in [&remotes, &branches] {
            let d = s(dir);
            assert!(
                args.windows(4)
                    .any(|w| w == ["--tmpfs", &d, "--remount-ro", &d]),
                "missing {} must get --tmpfs + --remount-ro: {args:?}",
                dir.display()
            );
        }
        assert!(
            !args.iter().any(|a| a == &s(&info_exclude)),
            "missing plain file .git/info/exclude must stay skipped: {args:?}"
        );

        let ro_args = build_bwrap_args(&[read_rule(&repo)], overlays, &DenyMasks::default());
        assert!(
            !ro_args.iter().any(|a| a == &s(&remotes)),
            "missing .git/remotes under a read-only rule must not be mounted: {ro_args:?}"
        );

        let unbound = build_bwrap_args(&[], overlays, &DenyMasks::default());
        assert!(
            !unbound.iter().any(|a| a == &s(&remotes)),
            "missing .git/remotes outside any bound tree must not be mounted: {unbound:?}"
        );

        let canon_base = base.path().canonicalize().unwrap();
        let masks = DenyMasks {
            dirs: vec![canon_base.clone()],
            credential_dirs: vec![(canon_base.clone(), canon_base)],
            ..Default::default()
        };
        let rebind_args = build_bwrap_args(&rules, overlays, &masks);
        let first_bind = rebind_args
            .windows(3)
            .position(|w| w == ["--bind", &s(&repo), &s(&repo)])
            .expect("expected phase-1 writable bind of repo");
        let rebind_pos = rebind_args
            .windows(3)
            .rposition(|w| w == ["--bind", &s(&repo), &s(&repo)])
            .expect("expected phase-3 writable rebind of repo");
        assert!(
            rebind_pos > first_bind,
            "phase-3 must emit a second --bind after the credential mask: {rebind_args:?}"
        );
        let tmpfs_pos = rebind_args
            .windows(4)
            .rposition(|w| w == ["--tmpfs", &s(&remotes), "--remount-ro", &s(&remotes)])
            .expect("expected phase-3 read-only tmpfs on missing .git/remotes");
        assert!(
            tmpfs_pos > rebind_pos,
            "phase-3 read-only tmpfs on .git/remotes must follow the writable rebind: {rebind_args:?}"
        );
    }

    /// `sandbox.mask_missing_deny_paths`: a missing directory listed in
    /// `mask_missing` gets an empty read-only tmpfs; with the list empty (key
    /// off) it is skipped as before. An existing one is still `--ro-bind`ed, and
    /// one whose parent is missing is never masked.
    #[test]
    fn mask_missing_masks_absent_persistence_dir_only_when_listed() {
        let base = non_tmp_tempdir();
        let home = base.path().canonicalize().unwrap();
        let copilot = home.join(".copilot");
        std::fs::create_dir_all(copilot.join("hooks")).unwrap();
        let agents = copilot.join("agents");
        let hooks = copilot.join("hooks");
        let orphan = home.join(".pi/agent/extensions");
        let ro = vec![agents.clone(), hooks.clone(), orphan.clone()];
        let rules = [writable_rule(&home.to_string_lossy())];
        let s = |p: &Path| p.to_string_lossy().into_owned();
        let tmpfs = |args: &[String], p: &Path| {
            args.windows(4)
                .any(|w| w == ["--tmpfs", &s(p), "--remount-ro", &s(p)])
        };

        let off = build_bwrap_args(
            &rules,
            Overlays {
                read_only: &ro,
                pins: &[],
                host_run: &[],
                mask_missing: &[],
                rebind_writable: &[],
            },
            &DenyMasks::default(),
        );
        assert!(!tmpfs(&off, &agents), "key off keeps today's argv: {off:?}");

        let on = build_bwrap_args(
            &rules,
            Overlays {
                read_only: &ro,
                pins: &[],
                host_run: &[],
                mask_missing: &ro,
                rebind_writable: &[],
            },
            &DenyMasks::default(),
        );
        assert!(
            tmpfs(&on, &agents),
            "missing agents/ must be masked: {on:?}"
        );
        assert!(
            on.windows(3)
                .any(|w| w == ["--ro-bind", &s(&hooks), &s(&hooks)]),
            "an existing dir stays a read-only bind: {on:?}"
        );
        assert!(!tmpfs(&on, &hooks));
        assert!(
            !on.iter().any(|a| *a == s(&orphan)),
            "a missing parent must not be created by a mask: {on:?}"
        );
    }

    #[test]
    fn mask_missing_worktree_config_key_off_is_byte_identical() {
        let base = non_tmp_tempdir();
        let root = base.path().canonicalize().unwrap();
        let home = root.join("home");
        let repo = root.join("repo");
        let git = repo.join(".git");
        let wt = git.join("worktrees/wt");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&wt).unwrap();
        std::fs::write(
            git.join("config"),
            "[extensions]\n\tworktreeConfig = true\n",
        )
        .unwrap();

        let mut config = crate::sandbox::tests::test_config(&home, &[]);
        config.project_dir = &repo;
        config.git_common_dir = Some(&git);
        config.allow_git_config_write = false;
        config.mask_missing_deny_paths = false;

        let ro = crate::sandbox::ro_protect_paths(&config, &[], &[]).unwrap();
        let pins = crate::sandbox::pin_paths(&config, &[], &[]).unwrap();
        let masks = crate::sandbox::missing_dir_masks(&config, false);
        assert!(masks.is_empty());

        let rules = [writable_rule(&repo.to_string_lossy())];
        let baseline = build_bwrap_args(
            &rules,
            Overlays {
                read_only: &ro,
                pins: &pins,
                host_run: &[],
                mask_missing: &[],
                rebind_writable: &[],
            },
            &DenyMasks::default(),
        );
        let key_off = build_bwrap_args(
            &rules,
            Overlays {
                read_only: &ro,
                pins: &pins,
                host_run: &[],
                mask_missing: &masks,
                rebind_writable: &[],
            },
            &DenyMasks::default(),
        );
        assert_eq!(key_off, baseline);
    }

    /// Bubblewrap binds writable only what Landlock grants write: the Gradle
    /// and Maven cache subdirs, never their roots, where host-run init
    /// scripts and settings live.
    #[test]
    fn bwrap_binds_only_gradle_and_maven_cache_subdirs_writable() {
        let base = non_tmp_tempdir();
        let home = base.path().canonicalize().unwrap();
        for d in [".gradle/caches", ".gradle/init.d", ".m2/repository"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        let config = crate::sandbox::tests::test_config(&home, &[]);
        let policy = crate::sandbox::landlock_mod::generate_policy(&config);
        let args = build_bwrap_args(&policy.fs_rules, Overlays::default(), &DenyMasks::default());
        let binds: Vec<&str> = args
            .windows(2)
            .filter(|w| w[0] == "--bind")
            .map(|w| w[1].as_str())
            .collect();
        let s = |rel: &str| home.join(rel).to_string_lossy().into_owned();
        assert!(binds.contains(&s(".gradle/caches").as_str()), "{binds:?}");
        assert!(binds.contains(&s(".m2/repository").as_str()), "{binds:?}");
        for root in [".gradle", ".gradle/init.d", ".m2"] {
            assert!(
                !binds.contains(&s(root).as_str()),
                "{root} bound writable: {binds:?}"
            );
        }
    }

    #[test]
    fn mask_missing_worktree_config_binds_dev_null_when_enabled() {
        let base = non_tmp_tempdir();
        let root = base.path().canonicalize().unwrap();
        let home = root.join("home");
        let repo = root.join("repo");
        let git = repo.join(".git");
        let wt_missing = git.join("worktrees/wt_missing");
        let wt_existing = git.join("worktrees/wt_existing");
        let orphan_cw = git.join("worktrees/missing_parent/config.worktree");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&wt_missing).unwrap();
        std::fs::create_dir_all(&wt_existing).unwrap();
        std::fs::write(
            git.join("config"),
            "[extensions]\n\tworktreeConfig = true\n",
        )
        .unwrap();
        std::fs::write(wt_existing.join("config.worktree"), "[core]\n").unwrap();

        let mut config = crate::sandbox::tests::test_config(&home, &[]);
        config.project_dir = &repo;
        config.git_common_dir = Some(&git);
        config.allow_git_config_write = false;
        config.mask_missing_deny_paths = true;

        let ro = crate::sandbox::ro_protect_paths(&config, &[], &[]).unwrap();
        let pins = crate::sandbox::pin_paths(&config, &[], &[]).unwrap();
        let mut masks = crate::sandbox::missing_dir_masks(&config, false);
        masks.push(orphan_cw.clone());

        let rules = [writable_rule(&repo.to_string_lossy())];
        let args = build_bwrap_args(
            &rules,
            Overlays {
                read_only: &ro,
                pins: &pins,
                host_run: &[],
                mask_missing: &masks,
                rebind_writable: &[],
            },
            &DenyMasks::default(),
        );
        let s = |p: &Path| p.to_string_lossy().into_owned();
        let dev_null_bound = |p: &Path| {
            args.windows(3)
                .any(|w| w == ["--ro-bind", "/dev/null", &s(p)])
        };
        let root_cw = git.join("config.worktree");
        let wt_missing_cw = wt_missing.join("config.worktree");
        let wt_existing_cw = wt_existing.join("config.worktree");

        assert!(dev_null_bound(&root_cw), "{args:?}");
        assert!(dev_null_bound(&wt_missing_cw), "{args:?}");
        assert!(!dev_null_bound(&wt_existing_cw), "{args:?}");
        assert!(
            args.windows(3)
                .any(|w| w == ["--ro-bind", &s(&wt_existing_cw), &s(&wt_existing_cw)]),
            "{args:?}"
        );
        assert!(
            !args.iter().any(|a| *a == s(&orphan_cw)),
            "missing parent must be skipped: {args:?}"
        );
    }

    #[test]
    fn mask_missing_worktree_config_absent_emits_no_mask() {
        let base = non_tmp_tempdir();
        let root = base.path().canonicalize().unwrap();
        let home = root.join("home");
        let repo = root.join("repo");
        let git = repo.join(".git");
        let wt = git.join("worktrees/wt");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&wt).unwrap();
        std::fs::write(git.join("config"), "[core]\n\tbare = false\n").unwrap();

        let mut config = crate::sandbox::tests::test_config(&home, &[]);
        config.project_dir = &repo;
        config.git_common_dir = Some(&git);
        config.allow_git_config_write = false;
        config.mask_missing_deny_paths = true;

        let ro = crate::sandbox::ro_protect_paths(&config, &[], &[]).unwrap();
        let pins = crate::sandbox::pin_paths(&config, &[], &[]).unwrap();
        let masks = crate::sandbox::missing_dir_masks(&config, false);
        let rules = [writable_rule(&repo.to_string_lossy())];
        let args = build_bwrap_args(
            &rules,
            Overlays {
                read_only: &ro,
                pins: &pins,
                host_run: &[],
                mask_missing: &masks,
                rebind_writable: &[],
            },
            &DenyMasks::default(),
        );
        assert!(
            !args.iter().any(|a| a.ends_with("config.worktree")),
            "worktreeConfig absent must emit no mask: {args:?}"
        );
    }

    #[test]
    fn nested_repo_roots_in_rename_pin_paths_pins_root_and_intermediate_ancestors() {
        let base = tempfile::tempdir().expect("tempdir");
        let project = base.path().join("tilleggsstonader");
        let direct = project.join("sak");
        let deep = project.join("apps/frontend");
        let sibling = base.path().join("other");
        std::fs::create_dir_all(project.join(".git")).unwrap();
        std::fs::create_dir_all(direct.join(".git")).unwrap();
        std::fs::create_dir_all(deep.join(".git")).unwrap();
        std::fs::create_dir_all(sibling.join(".git")).unwrap();

        let roots = [
            project.as_path(),
            direct.as_path(),
            deep.as_path(),
            sibling.as_path(),
        ];
        let pins = rename_pin_paths(&roots, &[]);
        assert!(
            pins.contains(&direct),
            "nested direct child root must be pinned: {pins:?}"
        );
        assert!(
            pins.contains(&deep),
            "nested deep child root must be pinned: {pins:?}"
        );
        assert!(
            pins.contains(&project.join("apps")),
            "intermediate ancestor between outer writable root and nested root must be pinned: {pins:?}"
        );
        assert!(
            !pins.contains(&project),
            "outer project root itself is already a mount point and not a nested child: {pins:?}"
        );
        assert!(
            !pins.contains(&sibling),
            "sibling root outside outer writable tree is not nested: {pins:?}"
        );
    }
}
