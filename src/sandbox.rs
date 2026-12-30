//! Sandbox profile generation, environment hardening, and execution.
//!
//! # Architecture
//!
//! The sandbox uses different kernel enforcement mechanisms per platform:
//! - **macOS**: Seatbelt/SBPL via `sandbox-exec`
//! - **Linux**: Landlock LSM + seccomp-BPF, optionally wrapped in Bubblewrap
//!   namespace isolation (see `bubblewrap` module for the layering)
//!
//! The public API is platform-agnostic:
//! - [`prepare()`] validates configuration and compiles it into a [`PreparedSandbox`]
//! - [`describe()`] returns a human-readable representation of the policy
//! - [`preflight()`] verifies the sandbox mechanism works on this system
//! - [`exec_sandboxed()`] runs a command inside the sandbox
//!
//! Platform-specific details are handled by internal modules:
//! - `profile`: SBPL profile generation (macOS — also compiled cross-platform for testing)
//! - `exec`: sandbox-exec (macOS) / Landlock+seccomp (Linux) invocation
//! - `landlock_mod`: Landlock rule generation (cross-platform) and application (Linux)
//! - `bubblewrap`: optional namespace isolation layer (Linux only)
//!
//! # Submodule layout
//!
//! Submodules use `#[path]` because the sandbox blocks directory creation.
//! To reorganize to standard `src/sandbox/mod.rs` layout, move the files
//! into `src/sandbox/` and remove the `#[path]` attributes.

use std::path::{Path, PathBuf};

use crate::agent::{Agent, AgentDir};
#[cfg(target_os = "linux")]
use crate::ui;

#[cfg(target_os = "linux")]
#[path = "sandbox_bubblewrap.rs"]
mod bubblewrap;
pub(crate) use policy::SCRATCH_DIR_ENV_VARS;
/// The bounded nested-repository walk, shared with the session-end `.git`
/// check in `audit` (#576) so both look at the same set.
pub(crate) use policy::{NESTED_SCAN_LIMIT, WalkExtras, has_dot_git_or_is_bare, repo_walk};
pub use policy::{gh_config_dir, gh_data_dir, scratch_base_grant};
#[path = "sandbox_env.rs"]
mod env;

/// The two bubblewrap probes `cplt doctor` reports from — the same trusted
/// lookup and the same `bwrap … /bin/true` the launch runs, with the launch's
/// own mounts, so "installed" and "usable for this run" stay two answers.
#[cfg(target_os = "linux")]
pub(crate) mod bubblewrap_probe {
    pub(crate) use super::bubblewrap::check_availability;

    /// The wrapper `prepare` would build for `config` — same rules, overlays
    /// and deny masks, through the same `build_wrapper` — probed and dropped.
    /// `Ok` is exactly when auto-detect wraps the launch instead of falling
    /// back to Landlock + seccomp only — for the session paths `config`
    /// carries. What doctor's config leaves out is listed on
    /// [`crate::doctor::bubblewrap_state`].
    ///
    /// `grants` are the canonical cache-exec and Cypress grants from
    /// [`super::launch_grants`]. Doctor validates them once and reports a
    /// failure as its own finding (#602); with none, the probe checks the
    /// rest with the paths as generated.
    pub(crate) fn test_launch(
        config: &super::SandboxConfig,
        grants: &[(std::path::PathBuf, std::path::PathBuf)],
    ) -> Result<(), String> {
        let git_dirs = super::launch_git_dirs(config)?;
        if let Some(e) = super::git_dir_link_refusal(config) {
            return Err(e);
        }
        let plan = super::bwrap_plan(config, &git_dirs, grants, &std::cell::OnceCell::new(), true);
        if let Some(e) = plan.refusal {
            return Err(e);
        }
        super::bubblewrap::build_wrapper(
            &plan.policy,
            super::bubblewrap::Overlays {
                read_only: &plan.ro_protect,
                pins: &plan.pins,
                host_run: &plan.host_run,
                mask_missing: &super::missing_dir_masks(config, true),
                rebind_writable: &super::host_persistence_exempt_grants(config),
            },
            &plan.deny_masks,
            false,
            config.netns,
        )
        .map(|_| ())
    }

    /// The configured deny paths that exist but get no mask in the wrapper
    /// `prepare` would build for `config` (#386): the exact set a launch with
    /// `sandbox.refuse_unenforced` refuses on, placeholder failures included.
    pub(crate) fn unmasked_user_denies(
        config: &super::SandboxConfig,
        grants: &[(std::path::PathBuf, std::path::PathBuf)],
    ) -> Vec<std::path::PathBuf> {
        let git_dirs = super::launch_git_dirs(config).unwrap_or_default();
        let plan = super::bwrap_plan(config, &git_dirs, grants, &std::cell::OnceCell::new(), true);
        config
            .extra_deny
            .iter()
            .filter(|d| !super::deny_path_absent(d))
            .filter(|d| {
                let canon = d.canonicalize().unwrap_or_else(|_| (*d).clone());
                plan.deny_masks
                    .skipped()
                    .iter()
                    .any(|p| *p == canon || p == *d)
            })
            .cloned()
            .collect()
    }
}
#[path = "sandbox_exec.rs"]
mod exec;
pub use exec::{
    GH_TOKEN_DIR_ENV, SCRATCH_DIR_ENV, install_signal_forwarding, opencode_handover_planned,
    reraise_early_stop, stop_exit_code,
};
#[path = "sandbox_landlock.rs"]
pub(crate) mod landlock_mod;

/// The project's bubblewrap protection lists for one more root, reused for
/// managed worktrees created mid-session (#965). No copy of the tables.
#[cfg(target_os = "linux")]
pub(crate) mod bubblewrap_paths {
    use std::path::{Path, PathBuf};
    pub(crate) fn persistence(root: &Path) -> Vec<PathBuf> {
        super::bubblewrap::git_persistence_paths(&[root], &[])
    }
    pub(crate) fn rename_pins(root: &Path) -> Vec<PathBuf> {
        super::bubblewrap::rename_pin_paths(&[root], &[])
    }
    /// The protected subtrees (not files) under `root` that bwrap covers.
    pub(crate) fn protected_trees(root: &Path) -> Vec<PathBuf> {
        super::policy::PROTECTED_IN_ROOT
            .iter()
            .filter(|p| p.tree && p.linux == super::policy::LinuxCoverage::Bwrap)
            .filter(|p| !p.rel.contains('*'))
            .map(|p| root.join(p.rel))
            .collect()
    }
}
#[path = "sandbox_policy.rs"]
mod policy;
#[path = "sandbox_profile.rs"]
mod profile;

// ── Re-exports: shared policy types and constants ──────────────
//
// These are platform-agnostic and used by tests, discover, config, etc.

pub use policy::{
    AppDir, AppDirKind, BUILD_CREDENTIAL_FILES, CLONE_CACHE_DIRS, CPLT_STATE_DIR, CacheEnv,
    DENIED_DOTFILES, DENIED_FILES, DENIED_HOME_SUBPATHS, DockerAccess, ENV_ALLOWLIST,
    ENV_PREFIX_ALLOWLIST, EXEC_IN_WRITABLE, ExecInWritable, HARDENING_ENV_VARS, HOME_TOOL_DIRS,
    HOST_EXEC_APP_DIRS, HOST_EXEC_TOOL_PATHS, HOST_PERSISTENCE_PATHS, HOST_TOOL_RO_OVERLAYS,
    HardeningCategory, HardeningEnvVar, HomeToolDir, HostExec, HostExecPath, LinuxCoverage,
    OAUTH_CALLBACK_PORT, PLAYWRIGHT_SOCKET_BASE_MAX_BYTES, PLAYWRIGHT_SOCKET_DIR_PREFIX,
    PLAYWRIGHT_SOCKET_PATH_LIMIT, PLAYWRIGHT_SOCKET_ROOT, PLAYWRIGHT_SOCKET_WORST_CASE_SUFFIX,
    PROTECTED_IN_GITDIR, PROTECTED_IN_ROOT, PathBinDir, PersistenceGrant, Protected,
    READONLY_HOST_TOOL_TWINS, ResolvedToolDir, SENSITIVE_KEY_FILE_EXTENSION_PATTERNS,
    SENSITIVE_PROJECT_PATTERNS, TOOL_PATH_ENV_VARS, TOOL_READ_DIRS, ToolPathEnvVar,
    ToolPathOverride, ToolRoot, XDG_PINNED_MARKER, active_tool_dirs, app_dirs, app_root_warning,
    apply_readonly_host_tool_paths, build_credential_grants, copilot_default_pkg_dir,
    copilot_pkg_dir, copilot_pkg_dirs, copilot_ro_protect_paths, cplt_exe_no_exec_dir,
    cplt_state_ancestor_grant, cplt_state_dir, cplt_state_dir_grant, cplt_state_file,
    credential_link_hop, current_uid, cypress_app_data_dir, cypress_app_data_dir_with_env,
    cypress_runtime_intent, dir_overlaps_credentials, ensure_split_tool_dirs, env_dir_move_fix,
    env_tool_dir_allowed, env_tool_dir_hint_ok, env_tool_path_protected,
    env_tool_path_readonly_host, env_tool_temp_roots, exec_write_conflicts,
    first_party_read_target, gradle_home_writable_warning, gradle_loopback_hint, grant_is_refused,
    home_config_link_targets, home_tool_dirs, host_persistence_candidates, host_persistence_grant,
    host_tool_ro_overlay_links, host_tool_ro_overlays, host_tool_ro_overlays_unenforced_warning,
    linux_docker_socket_paths, linux_rootless_socket_paths, linux_runtime_dirs,
    mise_ro_protect_paths, missing_split_tool_dirs, missing_wrapper_dist_hint, nested_alternation,
    no_cache_env, no_exec_temp_dir_over, no_exec_tool_dir_over, passwd_state_dir, path_bin_dirs,
    pin_legacy_state_dir_if_inside, playwright_runtime_intent, process_env,
    readonly_wrapper_lock_files, refused_writable_app_root, relocatable_tool_prefix,
    report_state_pinned, shim_ro_protect_paths, socket_mask_paths, state_pinned_message,
    tool_override_path_is_safe, tool_path_env_overrides, validate_playwright_socket_dir,
    validate_sbpl_path, wrapper_lock_files, xdg_runtime_dir_env, xdg_state_dir,
};

// SBPL profile generation — kept public for unit tests.
// The SBPL module is pure string manipulation with no macOS dependencies,
// so tests run cross-platform even though the output is macOS-specific.
#[cfg(all(test, target_os = "macos"))]
pub(crate) use profile::MCP_CHILD_MACH_SERVICES;
pub(crate) use profile::mcp_child_profile;
pub use profile::{
    ReadDenies, V2_GRANTS, generate_profile, generate_profile_with_playwright_socket_dir,
};

// Environment construction — already platform-agnostic.
pub use env::{
    SandboxEnv, build_sandbox_env, copilot_sandbox_support_overridden, npmrc_explicitly_allowed,
    npmrc_userconfig_override, npmrc_userconfig_stale_variants, otlp_vendor_auth_present,
    playwright_mcp_sandbox_disabled, playwright_sockets_dir_override,
};

// The in-process PATH lookup. Re-exported (rather than opening the whole `exec`
// module) for `discover::which_resolved`, which must not spawn `which`.
pub(crate) use exec::which_binary;

// Landlock policy types — cross-platform for testing.
pub use landlock_mod::{
    FsAccess, FsRule, LandlockPolicy, NetRule, blocked_syscall_names, describe_policy,
    ensure_runtime_state_dirs, generate_policy, missing_runtime_state_dirs,
};
// Kernel capability probe — used by integration tests (securityfs is
// root-only on some hosts, so tests cannot read abi_version from there).
#[cfg(target_os = "linux")]
pub use landlock_mod::available_abi_version;

// ── Platform-agnostic sandbox API ──────────────────────────────

/// Platform-agnostic sandbox configuration.
///
/// Captures all policy decisions (filesystem access, network ports,
/// tool directories, scratch dir) needed to construct a sandbox.
/// Use [`prepare()`] to validate and compile this into a
/// platform-specific [`PreparedSandbox`].
///
/// This struct borrows all data from the caller — no allocations needed
/// to construct it. Owned copies are made inside [`prepare()`] for the
/// fields that [`PreparedSandbox`] needs at execution time.
#[derive(Clone)]
pub struct SandboxConfig<'a> {
    pub project_dir: &'a Path,
    /// Repositories named with `--repo-dir` / `sandbox.repo_dirs`.
    ///
    /// Project-grade roots: read, write and execute, with the same protected
    /// paths as the project directory. That is what distinguishes them from an
    /// `allow.write` grant, which is deliberately non-executable (#319) — a
    /// repository the user named is a place to build and test, exactly as the
    /// project directory is.
    ///
    /// A root nested inside `project_dir` already inherits the project grant,
    /// so naming it adds no file access; listing it here is still load-bearing,
    /// because the protected-path tables and the bubblewrap read-only binds are
    /// emitted per root and a nested repository's `.git` was covered only by
    /// the macOS-only nested regex before.
    pub named_roots: &'a [PathBuf],
    /// The real `.git` of each named root whose repository data does NOT live
    /// at `<root>/.git` — a linked worktree, a bare checkout, or a root that
    /// points inside a repository.
    ///
    /// Granted read+write for the same reason [`Self::git_common_dir`] is for
    /// the project: without it `git status` in that root fails with `not a git
    /// repository`, because the tree is reachable and the directory holding its
    /// objects and refs is not. Resolved parent-side by
    /// [`crate::sandbox::named_root_git_dirs`], so a surface that builds a
    /// policy cannot forget it (#447).
    pub named_root_git_dirs: &'a [PathBuf],
    /// The managed worktree root (#531), also present in `named_roots`.
    /// `Some` adds the macOS pins that only matter with the key on: the root's
    /// name, and each `<gitdir>/worktrees/<name>/commondir` against rewrite.
    pub managed_worktree_root: Option<&'a Path>,
    /// The broker socket for `cplt worktree add` (#531), granted outbound as
    /// one exact path. `Some` only with the managed root on, and only from
    /// `assemble_sandbox` after the broker has bound it. On Linux this is
    /// `fd:<n>`, an inherited descriptor, and grants nothing (#965).
    pub worktree_socket: Option<&'a Path>,
    /// The MCP broker socket for `cplt mcp-stdio` (#824), granted outbound as
    /// one exact path, like `worktree_socket`. macOS only.
    pub mcp_socket: Option<&'a Path>,
    /// Whether the MCP broker holds/guards the fixed OAuth loopback callback
    /// port (`OAUTH_CALLBACK_PORT`) for this session (#1017). Only then does
    /// Landlock handle `AccessNet::BindTcp` and Seatbelt deny binding the
    /// port, so dev servers and OpenCode v2's service can bind any port in
    /// all other sessions.
    pub restrict_oauth_bind: bool,
    /// Whether the broker's guard already holds the OAuth port at launch.
    /// Landlock grants ephemeral `bind(0)` only then: a port-0 grant lets the
    /// kernel hand out any port, 62471 included, while the guard still waits
    /// for another holder to release it. Ignored unless `restrict_oauth_bind`.
    pub oauth_port_claimed: bool,
    pub home_dir: &'a Path,
    pub extra_read: &'a [PathBuf],
    pub extra_write: &'a [PathBuf],
    /// Trees the agent may execute binaries from (`allow.exec` / `--allow-exec`).
    /// Read + execute, never write; see [`validate_exec_grants`].
    pub extra_exec: &'a [PathBuf],
    pub extra_socket: &'a [PathBuf],
    pub extra_deny: &'a [PathBuf],
    /// If `Some`, only include these home tool dirs (tighter profile via discovery,
    /// with relocated tool homes such as `CARGO_HOME` already resolved).
    /// If `None`, all known home tool dirs are included at their defaults.
    pub existing_home_tool_dirs: Option<&'a [ResolvedToolDir]>,
    /// If `Some`, only include these app dirs (tighter profile via discovery).
    /// If `None`, all known app dirs are included.
    pub existing_app_dirs: Option<&'a [String]>,
    pub extra_ports: &'a [u16],
    pub localhost_ports: &'a [u16],
    pub proxy_port: Option<u16>,
    /// Force all egress through the proxy: restrict kernel-level egress to the
    /// proxy port only, dropping the default `*:443` allowance (#53). Consumed
    /// by the Landlock net-rule builder.
    pub proxy_forced: bool,
    pub allow_env_files: bool,
    pub allow_localhost_any: bool,
    pub scratch_dir: Option<&'a Path>,
    /// Validated cplt-owned macOS directory for Playwright control sockets.
    /// Always `None` on non-macOS platforms and for caller-owned overrides.
    pub playwright_socket_dir: Option<&'a Path>,
    pub allow_tmp_exec: bool,
    /// Copilot CLI package directory (resolved from the binary location).
    pub copilot_install_dir: Option<&'a Path>,
    /// Where the Copilot cache variables are read from (#374):
    /// [`process_env`] for a real launch, [`no_cache_env`] for a policy that
    /// should cover only the default SEA cache.
    pub copilot_cache_env: &'a CacheEnv<'a>,
    /// JAVA_HOME directory — grants JDK read + dylib loading.
    pub java_home: Option<&'a Path>,
    /// DOTNET_ROOT directory — grants .NET SDK read + dylib loading.
    pub dotnet_root: Option<&'a Path>,
    /// Global git hooks directory from `core.hooksPath`.
    pub git_hooks_path: Option<&'a Path>,
    /// Hooks directories the repositories of the writable roots configure with
    /// `core.hooksPath` (`discover::repo_hooks_dirs`). Write-denied like
    /// `<gitdir>/hooks`: git runs hooks from here instead.
    pub repo_hooks_dirs: &'a [PathBuf],
    /// Roots whose `core.hooksPath` could not be read in time. A launch
    /// refuses ([`refuse_unreadable_hooks_path`]): the directory git would run
    /// hooks from is unknown, so it cannot be protected.
    pub repo_hooks_unreadable: &'a [String],
    /// Shared .git directory for git worktrees.
    pub git_common_dir: Option<&'a Path>,
    /// `AGENTS.md` at the repository root when `--project-dir` is a
    /// subdirectory and `sandbox.agents_md` is on (#252). cplt writes its
    /// managed block there, and the project grant does not reach it, so both
    /// backends grant read on this one file — never write, never the root.
    /// `None` when the file is inside `project_dir` already.
    pub root_agents_md: Option<&'a Path>,
    pub allow_gpg_signing: bool,
    pub deny_clipboard: bool,
    /// `proxy.deny_dns` under `proxy.forced` (#653): close the resolver
    /// socket and the dnssd Mach services. macOS only.
    pub deny_dns: bool,
    /// `proxy.netns` (#114): bwrap gets `--unshare-net`. Linux only.
    pub netns: bool,
    /// `sandbox.deny_nested_git` (#576): deny creating a `.git` entry below a
    /// writable root. macOS only; Linux has no way to express it.
    pub deny_nested_git: bool,
    /// `sandbox.readonly_host_tool_paths` (default off, #264): the
    /// [`HOST_TOOL_RO_OVERLAYS`] are write-denied (SBPL) or bound read-only
    /// (Bubblewrap). The tool-dir twins are applied in the probe instead.
    pub readonly_host_tool_paths: bool,
    /// `sandbox.refuse_cache_exec_links`: refuse a cache-exec entry reached
    /// through a symlink inside `~/.cache` rather than grant its target with a
    /// warning. Linux only; see [`validate_cache_exec_dirs`].
    pub refuse_cache_exec_links: bool,
    /// `sandbox.refuse_unenforced` (#386): refuse a launch whose configured
    /// deny paths this host cannot enforce, instead of warning. Linux only.
    pub refuse_unenforced: bool,
    /// The proxy is configured on (`proxy.enabled`, forced or observe mode),
    /// whether or not this run started it. Inspection never starts it, so
    /// the #386 network check reads this there instead of `proxy_port`.
    pub proxy_enabled: bool,
    /// `sandbox.deny_key_files_by_extension`: deny key files by extension
    /// ([`SENSITIVE_KEY_FILE_EXTENSION_PATTERNS`]), not only files named exactly `.pem`.
    /// macOS only; Linux has no name-pattern denies.
    pub deny_key_files_by_extension: bool,
    /// `sandbox.strict_macos_reads`: named preference domains only, the
    /// per-user temp and cache dirs instead of all of `/private/var/folders`,
    /// and the personal-app cache denies placed after the user's grants.
    /// macOS only.
    pub strict_macos_reads: bool,
    /// `sandbox.protect_pnpm_config`: pnpm's XDG config dir is read-only and
    /// its token files (`auth.ini`, `rc`) are denied, on both backends.
    pub protect_pnpm_config: bool,
    /// `sandbox.deny_copilot_dir_exec` (#324). The grant itself is withdrawn
    /// in `agent_dirs` before this config is built; the flag is here so the
    /// Linux launch can warn about what Landlock unions back in.
    pub deny_copilot_dir_exec: bool,
    /// `sandbox.allow_copilot_host_persistence` (#906): keep
    /// [`crate::agent::COPILOT_PERSISTENCE_OPT_OUT`] writable.
    pub allow_copilot_host_persistence: bool,
    /// The [`Agent::host_persistence_denies`] entries this launch leaves out
    /// ([`crate::agent::antigravity_persistence_skip`]). Read once, so every
    /// use of this config agrees.
    pub persistence_skip: &'static [&'static str],
    /// `sandbox.mask_missing_deny_paths`: on Linux, mask a missing
    /// host-persistence directory with an empty read-only mount.
    pub mask_missing_deny_paths: bool,
    /// Allow JVM Attach API unix sockets in /tmp (.java_pid* pattern only).
    pub allow_jvm_attach: bool,
    /// Allow MSBuild worker-node unix sockets in /tmp (MSBuild<pid> pattern only).
    pub allow_msbuild: bool,
    /// Allow Docker/Colima/OrbStack access (daemon socket + ~/.docker read).
    pub allow_docker: bool,
    /// Allow only the rootless Docker/Podman sockets under `$XDG_RUNTIME_DIR`
    /// (Linux only, #782). Ignored when `allow_docker` is set.
    pub allow_rootless_docker: bool,
    /// Electron app bundle Contents directory (macOS only, ignored on Linux).
    pub electron_app_dir: Option<&'a Path>,
    /// Which AI coding agent is being sandboxed.
    pub agent: Agent,
    /// Agent-specific directories that need sandbox access.
    pub agent_dirs: &'a [AgentDir],
    /// Specific ~/Library/Caches subdirs where process-exec is allowed.
    pub allow_cache_exec: &'a [String],
    /// Allow process-exec from all of ~/Library/Caches.
    pub allow_cache_exec_any: bool,
    /// Let the sandboxed agent launch ANY application outside the sandbox.
    ///
    /// Granted for OAuth code flows, but Launch Services starts the target
    /// through launchd, outside the Seatbelt profile. Cannot be scoped: SBPL's
    /// `lsopen` takes no filter, and LSOpenCFURLRef() reaches it without the
    /// `open` binary (#251).
    pub allow_browser: bool,
    /// The credential this agent can use *instead of* the login Keychain, if
    /// any (#242). On macOS, `Some` drops the Keychain grant from the profile
    /// and, for an env-var substitute, forwards that variable into the sandbox;
    /// those two derive from this one field so they cannot disagree, and `None`
    /// keeps the grant and forwards nothing extra. On Linux, for Copilot, `Some`
    /// carries the token read from Secret Service with `secret-tool` and sets
    /// `COPILOT_GITHUB_TOKEN`; inert for other agents on Linux.
    pub keychain_substitute: Option<crate::agent::KeychainSubstitute>,
    /// Use Bubblewrap for namespace isolation (Linux only).
    /// - `Some(true)`: Always use bwrap (fail if unavailable)
    /// - `Some(false)`: Never use bwrap (Landlock+seccomp only)
    /// - `None`: Auto-detect and use if available (graceful degradation)
    pub use_bubblewrap: Option<bool>,
    /// `sandbox.allow_git_config_write` (#386). Linux only: `false` binds
    /// every `<gitdir>/config` read-only and refuses to launch without
    /// bubblewrap. macOS denies the write either way.
    pub allow_git_config_write: bool,
}

/// A validated, platform-specific sandbox ready for execution.
///
/// Created by [`prepare()`]. On macOS this contains the compiled SBPL
/// profile text. On Linux it contains the Landlock ruleset configuration.
///
/// Use [`describe()`] for a human-readable representation,
/// [`preflight()`] to verify the mechanism works, and
/// [`exec_sandboxed()`] to run a command inside the sandbox.
pub struct PreparedSandbox {
    project_dir: PathBuf,
    home_dir: PathBuf,
    /// macOS: SBPL profile text.
    /// Linux: human-readable Landlock policy summary.
    profile_text: String,
    scratch_dir: Option<PathBuf>,
    pnpm_shadow_dir: Option<PathBuf>,
    /// Exact automatic Playwright socket base authorized by the macOS profile.
    playwright_socket_dir: Option<PathBuf>,
    /// Explicit `ms-playwright` opt-in, the same intent that gates the browser
    /// runtime rules. Chromium cannot nest its own sandbox inside cplt's, so
    /// this also turns off Playwright MCP's nested sandbox for the child.
    playwright_runtime: bool,
    /// `allow_cache_exec` covers `ms-playwright/puppeteer`: the whole
    /// `ms-playwright` tree or that subdir, not a pinned browser dir (#742).
    puppeteer_cache_exec: bool,
    proxy_port: Option<u16>,
    /// A write grant reaches cplt's state dir (warned, not refused). On Linux
    /// the launcher then quarantines what the session adds to `managed.d`.
    state_exposed: bool,
    /// Why the OpenCode handover must not read `auth.json` this session
    /// (#1057), judged against this session's policy.
    pub(crate) opencode_auth_refused: Option<String>,
    /// Bubblewrap masks `/run/WSL` on a WSL host, so no Windows program can
    /// start (#1349).
    wsl_interop_hidden: bool,
    /// Directories [`PreparedSandbox::create_placeholder_dirs`] creates at
    /// launch where missing (see [`planned_protected_ancestors`]).
    placeholder_dirs: Vec<PathBuf>,
    agent: Agent,
    /// Specific localhost ports the user has explicitly opened.
    allow_localhost: Vec<u16>,
    /// Whether all localhost ports are open (`--allow-localhost-any`).
    allow_localhost_any: bool,
    /// Whether the user explicitly re-allowed `$HOME/.npmrc` via `allow.read`.
    /// Suppresses the `NPM_CONFIG_USERCONFIG` redirect (see #180).
    npmrc_allowed: bool,
    /// The user's `--deny-path`/`deny.paths`; a denied pnpm store is not named
    /// to pnpm (#637).
    extra_deny: Vec<PathBuf>,
    /// The credential forwarded into the sandbox in place of the Keychain
    /// grant, if any (#242). `None` on every run where the trade did not apply.
    pub(crate) keychain_substitute: Option<crate::agent::KeychainSubstitute>,
    /// The no-exec dir the cplt binary sits under (#1158): the wrappers that
    /// would exec it are written as an explanation instead.
    pub(crate) cplt_exec_denied: Option<PathBuf>,
    /// Exported to the child as `CPLT_WORKTREE_ROOT` (#531). Set by the
    /// launcher with [`Self::set_worktree_root`] after `prepare`; the grant
    /// itself comes from `SandboxConfig::named_roots`.
    worktree_root: Option<PathBuf>,
    /// Exported to the child as `CPLT_WORKTREE_SOCKET`, set by the launcher
    /// with [`Self::set_worktree_socket`].
    worktree_socket: Option<PathBuf>,
    /// The MCP broker socket, for the `open_url` shims (#910). Set with
    /// [`Self::set_mcp_socket`].
    pub(crate) mcp_socket: Option<PathBuf>,
    /// The fix from the launch's HTTPS push hint (#1144), repeated by a last-resort git
    /// credential helper when the push actually fails. Set with
    /// [`Self::set_push_hint`].
    pub(crate) push_hint: Option<String>,
    /// Hosts the `open_url` shims accept.
    pub(crate) open_url_hosts: Vec<String>,
    /// Set on the child last, after the sandbox environment (OpenCode v2, #710).
    extra_env: Vec<(String, String)>,
    /// Variables whose user value never reaches the child; what cplt sets
    /// does. Set with [`Self::set_drop_user_env`].
    drop_user_env: Vec<String>,
    /// An OpenCode v2 session (#710): no gh handover via OPENCODE_AUTH_CONTENT.
    opencode_v2: bool,
    /// The rules `precomputed` was built from, kept so an OpenCode v2 session
    /// can take files out of them (#719).
    #[cfg(target_os = "linux")]
    policy: landlock_mod::LandlockPolicy,
    /// Landlock + seccomp pre-computed sandbox data (Linux only).
    /// Built in the parent process; applied in pre_exec.
    #[cfg(target_os = "linux")]
    precomputed: landlock_mod::PrecomputedSandbox,
    /// Bubblewrap execution wrapper (Linux only).
    /// If Some, bwrap is used to wrap the execution.
    #[cfg(target_os = "linux")]
    bwrap_wrapper: Option<bubblewrap::BubblewrapWrapper>,
}

/// Every path an `(allow …)` rule with a `file-write*` operation names with `(subpath "…")` or
/// `(literal "…")`, whatever the write kind (`file-write-data` included).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn write_grant_paths(sbpl: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for line in sbpl.lines() {
        // The operation list runs from `allow` to the first filter:
        // `(allow file-read* file-write* (literal ..))` grants write too.
        let Some(rest) = line.trim_start().strip_prefix("(allow ") else {
            continue;
        };
        let ops = rest.split('(').next().unwrap_or("");
        if !ops
            .split_whitespace()
            .any(|op| op.starts_with("file-write"))
        {
            continue;
        }
        for kind in ["(subpath \"", "(literal \""] {
            for rest in line.split(kind).skip(1) {
                if let Some(path) = rest.split('"').next() {
                    out.push(PathBuf::from(path));
                }
            }
        }
    }
    out
}

impl PreparedSandbox {
    /// Every recursive write grant the macOS profile emits, read back from
    /// its text: grants the Landlock policy model does not carry (a relocated
    /// pnpm store, `/private/tmp`). Empty on Linux, where the policy is the
    /// profile.
    ///
    /// Read from the final grants, so late ones (OpenCode v2's prompt
    /// history) count: macOS every `(allow file-write…` subpath and literal,
    /// any write kind; Linux the wrapper's rules, which `add_opencode_v2`
    /// extends after assembly. Regex grants are not modelled.
    pub fn emitted_write_roots(&self) -> Vec<PathBuf> {
        #[cfg(target_os = "macos")]
        {
            write_grant_paths(&self.profile_text)
        }
        #[cfg(target_os = "linux")]
        {
            self.bwrap_wrapper
                .iter()
                .flat_map(|w| w.fs_rules.iter())
                .chain(self.policy.fs_rules.iter())
                .filter(|r| r.access.write)
                .map(|r| r.path.clone())
                .collect()
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        Vec::new()
    }
}

impl PreparedSandbox {
    /// Create the missing directories above the protected project paths
    /// (see [`planned_protected_ancestors`]). Only the launcher calls this,
    /// right before the agent starts; `prepare` writes nothing. They are left
    /// in place afterwards: a process the session detached could still rely
    /// on them, and no exit check can rule that out.
    pub fn create_placeholder_dirs(&self) {
        // Test-only seam, absent from release builds: suites that launch with
        // the checkout as the project would otherwise leave these there.
        #[cfg(debug_assertions)]
        if std::env::var_os("CPLT_TEST_NO_PLACEHOLDERS").is_some_and(|v| !v.is_empty()) {
            return;
        }
        create_missing_dirs(&self.placeholder_dirs);
    }

    /// On Linux, when a write grant reaches cplt's state dir, the snapshot of
    /// `managed.d` to check once the session is over. macOS denies the dir.
    #[must_use]
    pub fn guard_managed(&self) -> Option<crate::config::ManagedSnapshot> {
        (cfg!(target_os = "linux") && self.state_exposed)
            .then(crate::config::account_home)
            .flatten()
            .map(|h| crate::config::ManagedSnapshot::take(&h))
    }

    /// The project directory this sandbox is configured for.
    pub fn project_dir(&self) -> &Path {
        &self.project_dir
    }

    /// The home directory this sandbox is configured for.
    pub fn home_dir(&self) -> &Path {
        &self.home_dir
    }

    /// Whether this run hides the socket WSL starts Windows programs through.
    pub fn wsl_interop_hidden(&self) -> bool {
        self.wsl_interop_hidden
    }

    /// What stands in for the Keychain grant this run, for the startup summary.
    pub fn keychain_substitute(&self) -> Option<&crate::agent::KeychainSubstitute> {
        self.keychain_substitute.as_ref()
    }

    /// The per-session scratch dir, when one is in use.
    pub fn scratch_dir(&self) -> Option<&Path> {
        self.scratch_dir.as_deref()
    }

    /// Name the managed worktree root to the child as `CPLT_WORKTREE_ROOT`.
    ///
    /// Environment only: the root must already be among the policy's named
    /// roots, or the variable would name a directory the agent cannot use.
    pub fn set_worktree_root(&mut self, root: Option<&Path>) {
        self.worktree_root = root.map(Path::to_path_buf);
    }

    /// Set `vars` on the child last, after the sandbox environment (#732).
    pub fn add_env(&mut self, vars: impl IntoIterator<Item = (String, String)>) {
        self.extra_env.extend(vars);
    }

    /// Keep the user's own value of `names` from the child.
    pub fn set_drop_user_env(&mut self, names: &[String]) {
        self.drop_user_env = names.to_vec();
    }

    /// Name the broker socket to the child as `CPLT_WORKTREE_SOCKET`. Only
    /// meaningful with the root set: the profile grants the socket and the
    /// managed root together.
    pub fn set_worktree_socket(&mut self, socket: Option<&Path>) {
        self.worktree_socket = socket.map(Path::to_path_buf);
    }

    /// Where the `open`/`xdg-open` shims are written, when they are.
    pub fn open_url_shim_dir(&self) -> Option<PathBuf> {
        self.mcp_socket.as_ref()?;
        Some(self.scratch_dir.as_deref()?.join("open-url-bin"))
    }

    /// Install the push-hint credential helper in the child (#1144).
    pub fn set_push_hint(&mut self, fix: String) {
        self.push_hint = Some(fix);
    }

    /// The MCP broker socket the `open`/`xdg-open` shims forward to.
    pub fn set_mcp_socket(&mut self, socket: &Path, hosts: &[String]) {
        self.mcp_socket = Some(socket.to_path_buf());
        self.open_url_hosts = hosts.to_vec();
    }

    /// The agent's precomputed Landlock rules, for the worktree broker (#965).
    #[cfg(target_os = "linux")]
    pub(crate) fn precomputed_rules(&self) -> &landlock_mod::PrecomputedSandbox {
        &self.precomputed
    }

    /// Deny-path masks bubblewrap applies (#965: the broker refuses them).
    #[cfg(target_os = "linux")]
    pub(crate) fn bwrap_deny_masks(&self) -> usize {
        self.bwrap_wrapper.as_ref().map_or(0, |w| w.deny_mask_count)
    }

    /// Whether this launch runs under bubblewrap (#965).
    #[cfg(target_os = "linux")]
    pub fn uses_bubblewrap(&self) -> bool {
        self.bwrap_wrapper.is_some()
    }

    /// The final Landlock rules, for the worktree broker's git (#965).
    #[cfg(target_os = "linux")]
    pub(crate) fn landlock_policy(&self) -> &landlock_mod::LandlockPolicy {
        &self.policy
    }

    /// Reapply after late agent-specific grants, before capturing the broker's
    /// read policy. Same-user staging privacy comes from Seatbelt, not mode 0700.
    #[cfg(target_os = "macos")]
    pub(crate) fn protect_worktree_staging(&mut self) {
        if let Some(root) = &self.worktree_root {
            profile::protect_worktree_staging(&mut self.profile_text, root);
        }
    }

    /// Add an OpenCode v2 session (#710): its rules go at the end of the
    /// profile, where they win, and its variables are set on the child last.
    /// On Linux the host service files leave the Landlock rules and the
    /// session port joins the connect allowlist (#719), in both the direct
    /// and the bubblewrap rules.
    /// `proxy.netns` (#114): run the agent in its own network namespace, or
    /// say why not and how to fix it. The launch refuses on `Err`.
    #[cfg(target_os = "linux")]
    pub fn check_netns(&self) -> Result<(), String> {
        const OFF: &str = "or run `cplt config set --force proxy.netns false` (weakens the \
            sandbox; if this checkout sets it, `cplt config unset --local proxy.netns`)";
        if self.bwrap_wrapper.as_ref().is_none_or(|w| !w.netns()) {
            let fix = if bubblewrap::check_availability().is_none() {
                format!("Install it ({})", crate::doctor::BWRAP_INSTALL_HINT)
            } else {
                crate::doctor::apparmor_fix()
                    .unwrap_or_else(|| "Run `cplt doctor` to see what blocks it".to_string())
            };
            return Err(format!(
                "proxy.netns needs Bubblewrap with a network namespace, and this run has \
                 none. {fix}, {OFF}."
            ));
        }
        if self.proxy_port.is_none() {
            return Err(format!(
                "proxy.netns needs the proxy: it is the only way out of the namespace. \
                 Turn the proxy on, {OFF}."
            ));
        }
        if self.scratch_dir.is_none() {
            return Err(format!(
                "proxy.netns needs the scratch dir for its proxy socket. \
                 Run `cplt config set sandbox.scratch_dir true` (if this checkout turns it off, \
                 `cplt config unset --local sandbox.scratch_dir`; drop --no-scratch-dir), {OFF}."
            ));
        }
        Ok(())
    }

    pub fn add_opencode_v2(&mut self, session: crate::opencode_v2::Session) -> Result<(), String> {
        // File grants go before the denies, so every deny still wins.
        #[cfg(target_os = "macos")]
        {
            let Some(at) = self.profile_text.find(profile::V2_GRANTS) else {
                return Err("the sandbox profile has no place for the OpenCode v2 grants".into());
            };
            self.profile_text
                .insert_str(at, &session.sbpl_before_denies);
            self.profile_text.push_str(&session.sbpl);
        }
        #[cfg(target_os = "linux")]
        {
            let port = landlock_mod::NetRule { port: session.port };
            // v2's service is a child of the client, so the `/proc/self`
            // grant (the agent's pid) does not reach it, and Bun aborts at
            // startup without `/proc`. Only bubblewrap's pid namespace keeps
            // that read to the session's own processes, so v2 needs it.
            let Some(w) = &mut self.bwrap_wrapper else {
                return Err(opencode_v2_needs_bwrap());
            };
            let read = landlock_mod::FsAccess {
                read: true,
                ..landlock_mod::FsAccess::default()
            };
            let extra: Vec<landlock_mod::FsRule> = session
                .reads
                .iter()
                .map(PathBuf::as_path)
                // The project is readable already, and the agent can plant there.
                .filter(|p| !p.starts_with(&self.project_dir))
                .map(|path| landlock_mod::FsRule {
                    path: path.to_path_buf(),
                    access: read,
                    nofollow: false,
                })
                .collect();
            // The host prompt history, the one host state file v2 keeps (#796).
            let extra: Vec<landlock_mod::FsRule> = extra
                .into_iter()
                .chain(session.writes.iter().map(|path| landlock_mod::FsRule {
                    path: path.clone(),
                    access: landlock_mod::FsAccess {
                        read: true,
                        write: true,
                        ..landlock_mod::FsAccess::default()
                    },
                    nofollow: true,
                }))
                .collect();
            // The wrapper's mounts were built before this file was granted;
            // without a bind it stays read-only under `--ro-bind / /`.
            for path in &session.writes {
                bubblewrap::bind_late_writable(&mut w.bwrap_args, path)?;
            }
            w.fs_rules.extend(extra.iter().cloned());
            w.fs_rules.push(landlock_mod::FsRule {
                path: PathBuf::from("/proc"),
                access: read,
                nofollow: false,
            });
            landlock_mod::hide_files(&mut w.fs_rules, &mut w.plain_file, &session.hidden)?;
            w.net_rules.push(port);
            // With the OAuth guard on, BindTcp is handled and v2's service
            // binds this explicit port, so it needs a bind grant too (#1017).
            let bind = self.policy.restrict_net_bind && session.port != OAUTH_CALLBACK_PORT;
            if bind {
                w.bind_rules.push(port);
            }
            let p = &mut self.policy;
            if bind {
                p.bind_rules.push(port);
            }
            p.fs_rules.extend(extra.iter().cloned());
            landlock_mod::hide_files(&mut p.fs_rules, &mut p.plain_file, &session.hidden)?;
            p.net_rules.push(port);
            self.precomputed.reload(&self.policy)?;
            if self.policy.restrict_net_connect
                && landlock_mod::available_abi_version().is_some_and(|abi| abi < 4)
            {
                ui::warn(
                    "OpenCode v2: this kernel cannot filter TCP ports (Landlock ABI < 4, \
                     kernel < 6.7), so every loopback port is reachable, including a host \
                     OpenCode service on 49374 (protected by its password only).",
                );
            }
        }
        self.extra_env = session.env;
        self.opencode_v2 = true;
        #[cfg(target_os = "macos")]
        self.protect_worktree_staging();
        Ok(())
    }

    /// Withdraw the read grant on the root `AGENTS.md` (#252).
    ///
    /// The grant is built before cplt writes the managed block, so it assumes
    /// the write will land. When it did not (ambiguous markers, a failed
    /// write), the file holds nothing cplt put there and the agent has no
    /// reason to read outside its project, so the launch drops the grant.
    pub fn revoke_root_agents_md(&mut self, file: &Path) {
        // The macOS profile is the enforced text itself; the Linux text is the
        // `describe()` summary, kept in step with the rules removed below.
        #[cfg(target_os = "macos")]
        let chunk = profile::root_agents_md_sbpl(file);
        #[cfg(target_os = "linux")]
        let chunk = landlock_mod::root_agents_md_description(file);
        // A refused path (`grant_is_refused`) was never emitted: nothing to
        // withdraw. On Linux the rule index is the truth, since the text may
        // already omit a grant bubblewrap does not give.
        #[cfg(target_os = "macos")]
        if !self.profile_text.contains(&chunk) {
            return;
        }
        #[cfg(target_os = "linux")]
        if self.precomputed.deferred_plain_file.take().is_none() {
            return;
        }
        #[cfg(target_os = "linux")]
        if let Some(i) = self.policy.plain_file.take() {
            self.policy.fs_rules.remove(i);
        }
        self.profile_text = self.profile_text.replacen(&chunk, "", 1);
        #[cfg(target_os = "linux")]
        {
            if let Some(w) = &mut self.bwrap_wrapper
                && let Some(i) = w.plain_file.take()
            {
                w.fs_rules.remove(i);
            }
        }
    }
}

/// The refusal for `sandbox.allow_git_worktrees` without bubblewrap (#965).
#[cfg(target_os = "linux")]
pub fn worktrees_need_bwrap() -> String {
    format!(
        "sandbox.allow_git_worktrees needs Bubblewrap on Linux: only inside its namespace can \
         cplt make each worktree's .git pointer, admin links and protected files read-only. \
         Install it (e.g. `sudo apt install bubblewrap`) and do not pass --no-bubblewrap \
         (`cplt config set sandbox.use_bubblewrap true` makes a failure loud), or turn the key \
         off: `cplt config set sandbox.allow_git_worktrees false`. If it is installed but \
         fails, {}.",
        crate::doctor::USERNS_HINT
    )
}

/// Why OpenCode v2 does not run on Linux without bubblewrap, and how to fix it.
#[cfg(target_os = "linux")]
pub(crate) fn opencode_v2_needs_bwrap() -> String {
    format!(
        "OpenCode v2 on Linux needs Bubblewrap: its service needs /proc, and without \
         a pid namespace /proc shows the command lines of all your processes. Install \
         bubblewrap (e.g. apt install bubblewrap) and do not pass --no-bubblewrap; \
         if it is installed but fails, {}.",
        crate::doctor::USERNS_HINT
    )
}

/// Validate configuration and compile it into a platform-specific sandbox.
///
/// On macOS, this generates an SBPL profile and validates all paths for
/// SBPL injection safety. On Linux, this builds a Landlock policy.
///
/// Returns an error if:
/// - A path contains characters that could cause profile injection (macOS)
/// - A Playwright socket directory is supplied on a non-macOS platform
/// - The platform does not support sandboxing
pub fn prepare(config: &SandboxConfig) -> Result<PreparedSandbox, String> {
    prepare_with_pnpm_shadow(config, None, false, true)
}

/// Validate and compile a sandbox with a cplt-owned pnpm shadow.
///
/// `inspect_only` is for callers that print or check the policy and never
/// launch it (`--print-profile`, `cplt check`): it keeps prepare from writing
/// to the host, and the profile lists what a launch would create instead.
///
/// `create_mask_placeholder` says whether `config.scratch_dir` is a real
/// session dir the deny-mask placeholder may be created in. Inspect-only runs
/// pass a would-be path that may not exist, so only a launch or
/// `cplt check`'s live probes set it.
pub fn prepare_with_pnpm_shadow(
    config: &SandboxConfig,
    pnpm_shadow_dir: Option<&Path>,
    inspect_only: bool,
    create_mask_placeholder: bool,
) -> Result<PreparedSandbox, String> {
    crate::env_read_lock(|| {
        prepare_locked(
            config,
            pnpm_shadow_dir,
            inspect_only,
            create_mask_placeholder,
        )
    })
}

/// Prints, once per launch, where the OAuth callback port guard (#1017) cannot
/// hold under Landlock: no `BindTcp` before ABI v4, and no ephemeral binds
/// while the broker still waits for the port. Returns the warnings for tests.
#[cfg(target_os = "linux")]
fn warn_oauth_bind_gaps(config: &SandboxConfig, abi: Option<u32>) -> Vec<String> {
    let mut out = Vec::new();
    if abi.is_none_or(|abi| abi < 4) {
        out.push(format!(
            "MCP OAuth: this kernel cannot filter TCP bind (Landlock ABI < 4, kernel < 6.7), \
             so the agent can bind the OAuth callback port {OAUTH_CALLBACK_PORT} if the broker \
             loses it. See SECURITY.md."
        ));
    }
    if !config.oauth_port_claimed {
        out.push(format!(
            "MCP OAuth: port {OAUTH_CALLBACK_PORT} is held by another process; ephemeral \
             bind(0) is denied for this session."
        ));
    }
    for w in &out {
        ui::warn(w);
    }
    out
}

fn prepare_locked(
    config: &SandboxConfig,
    pnpm_shadow_dir: Option<&Path>,
    inspect_only: bool,
    create_mask_placeholder: bool,
) -> Result<PreparedSandbox, String> {
    validate_playwright_socket_capability(config.playwright_socket_dir)?;
    validate_hard_denied_grants(config)?;
    refuse_trees_in_scratch_base(config)?;
    validate_pnpm_tool_dirs(config)?;
    // No silent grants: an explicit grant on a login or autostart path wins
    // over the built-in protection, so say so.
    for w in host_persistence_explicit_warnings(config) {
        crate::ui::warn(&w);
    }
    if !inspect_only {
        refuse_unreadable_hooks_path(config)?;
        #[cfg(target_os = "linux")]
        if let Some(link) = symlink_on_hooks_path(config) {
            return Err(format!(
                "core.hooksPath runs through the symlink {} inside a writable root. Linux \
                 cannot pin a symlink, so it could be re-pointed at an unprotected \
                 directory. Replace the link with the directory itself, or point \
                 core.hooksPath at the real path.",
                crate::audit::escape_path(&link.to_string_lossy())
            ));
        }
    }
    #[cfg(target_os = "linux")]
    if config.restrict_oauth_bind && !inspect_only {
        warn_oauth_bind_gaps(config, landlock_mod::available_abi_version());
    }
    // Inspect-only callers (`--print-profile`, `cplt mcp status`) never
    // launch, so nothing can forge the state; they report instead.
    let mut exposed = None;
    if !inspect_only {
        exposed = keep_cplt_state_out_of_grants(config)?;
    }
    // One policy for every check below and the bubblewrap plan, generated on
    // first use: generating can warn, and a warning should print once (#602).
    let base = std::cell::OnceCell::new();
    if !inspect_only && let Some(home) = crate::config::account_home() {
        let policy = base.get_or_init(|| landlock_mod::generate_policy(config));
        let found = refuse_policy_write_into_state(config, policy, &home.join(CPLT_STATE_DIR))?;
        exposed = exposed.or(found);
    }
    if let Some(line) = &exposed {
        warn_state_exposed(line);
    }
    // Only now is the state dir known to sit outside every grant.
    if !inspect_only {
        maintain_cplt_state(config)?;
    }
    let mut canonical_grants = validate_cache_exec_dirs(config, &base)?;
    validate_exec_grants(config)?;
    canonical_grants.extend(prepare_cypress_app_data(config, inspect_only, &base)?);
    validate_copilot_cache_env(config)?;
    if !inspect_only {
        create_default_copilot_pkg_dir(config)?;
    }
    if let Some(shadow) = pnpm_shadow_dir
        && !config.extra_exec.iter().any(|path| path == shadow)
    {
        return Err(format!(
            "pnpm shadow {} is not present in the executable grants",
            shadow.display()
        ));
    }
    let git_dirs = launch_git_dirs(config)?;
    let mut prepared = prepare_impl(
        config,
        &git_dirs,
        pnpm_shadow_dir,
        inspect_only,
        create_mask_placeholder,
        &canonical_grants,
        &base,
    )?;
    prepared.state_exposed = exposed.is_some();
    if cfg!(target_os = "macos") && !inspect_only {
        prepared.placeholder_dirs = planned_protected_ancestors(config);
    }
    if config.agent == Agent::OpenCode && !inspect_only {
        let policy = base.get_or_init(|| landlock_mod::generate_policy(config));
        prepared.opencode_auth_refused =
            crate::agent::opencode_auth_store_refusal(config.home_dir, |p| {
                crate::check::writable_tree_on_path(policy, config.home_dir, p).map(|(_, t)| t)
            });
    }
    Ok(prepared)
}

/// The cache-exec and Cypress grants a launch would make, validated exactly
/// as `prepare` validates them, without creating anything. `Err` is the error
/// the launch refuses to start with, which `cplt doctor` reports (#602).
/// `policy` is the caller's `generate_policy(config)`, reused rather than
/// generated again.
pub fn launch_grants(
    config: &SandboxConfig,
    policy: &LandlockPolicy,
) -> Result<Vec<(PathBuf, PathBuf)>, String> {
    let base = std::cell::OnceCell::from(policy.clone());
    let mut grants = validate_cache_exec_dirs(config, &base)?;
    grants.extend(prepare_cypress_app_data(config, true, &base)?);
    Ok(grants)
}

/// The directories strictly between the writable root holding each hooks
/// directory and that directory, outermost first. A hooks directory outside
/// every root has none.
pub(crate) fn repo_hooks_ancestors(hooks_dirs: &[PathBuf], roots: &[&Path]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir in hooks_dirs {
        let Some(root) = roots
            .iter()
            .filter(|r| dir.starts_with(r) && dir != *r)
            .min_by_key(|r| r.components().count())
        else {
            continue;
        };
        let mut anc: Vec<PathBuf> = dir
            .ancestors()
            .skip(1)
            .take_while(|a| a != root)
            .map(Path::to_path_buf)
            .collect();
        anc.reverse();
        out.extend(anc);
    }
    out
}

/// The names a git directory is reached through, strictly inside a writable
/// root: the directories above it, and each entry, symlinks included, on the
/// path its `.git` file or link and `commondir` spell out. The denies on
/// `hooks` and `config` name paths, so they hold while these names stay put.
/// Everything else in those directories stays writable.
pub(crate) fn git_dir_path_pins(
    config: &SandboxConfig,
    extra_git_dirs: &[PathBuf],
) -> Vec<PathBuf> {
    let mut roots: Vec<&Path> = std::iter::once(config.project_dir)
        .chain(config.named_roots.iter().map(PathBuf::as_path))
        .chain(config.extra_write.iter().map(PathBuf::as_path))
        .collect();
    let walked = git_dir_entries(&roots);
    // The shared directory of a linked worktree is writable too.
    roots.extend(config.git_common_dir);
    let dirs: Vec<PathBuf> = config
        .git_common_dir
        .map(Path::to_path_buf)
        .into_iter()
        .chain(extra_git_dirs.iter().cloned())
        .collect();
    let mut pins = repo_hooks_ancestors(&dirs, &roots);
    pins.extend(
        walked
            .into_iter()
            .filter(|e| roots.iter().any(|r| e.starts_with(r) && e != r)),
    );
    pins.retain(|p| validate_sbpl_path(p).is_ok());
    pins.sort();
    pins.dedup();
    pins
}

/// Every directory entry on the way from each root to its git directory. The
/// parent is resolved: a `.git` file can spell the root in another letter case,
/// and callers compare with the root.
fn git_dir_entries(roots: &[&Path]) -> Vec<PathBuf> {
    roots
        .iter()
        .flat_map(|root| crate::discover::git_dir_spellings(root))
        .flat_map(|path| resolution_entries(&path))
        .map(|entry| {
            let parent = entry.parent().and_then(|p| p.canonicalize().ok());
            match (parent, entry.file_name()) {
                (Some(parent), Some(name)) => parent.join(name),
                _ => entry,
            }
        })
        .collect()
}

/// Fail closed when a root's `core.hooksPath` could not be read: launching
/// would leave the hooks directory git uses writable.
fn refuse_unreadable_hooks_path(config: &SandboxConfig) -> Result<(), String> {
    match config.repo_hooks_unreadable.first() {
        None => Ok(()),
        Some(problem) => Err(format!(
            "could not read core.hooksPath in {problem}, so the hooks directory that \
             repository uses cannot be write-protected. Check that its git config is a \
             regular file (`git config --show-origin --get-all core.hooksPath`), then \
             launch again."
        )),
    }
}

/// The first symlink on a `core.hooksPath` spelling strictly below the
/// writable root holding it. macOS pins the link's name; a bind mount cannot,
/// so Linux refuses such a launch.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn symlink_on_hooks_path(config: &SandboxConfig) -> Option<PathBuf> {
    let roots: Vec<&Path> = std::iter::once(config.project_dir)
        .chain(config.named_roots.iter().map(PathBuf::as_path))
        .chain(config.extra_write.iter().map(PathBuf::as_path))
        .collect();
    for dir in config.repo_hooks_dirs {
        let Some(root) = roots.iter().find(|r| dir.starts_with(r)) else {
            continue;
        };
        if let Some(link) = dir
            .ancestors()
            .take_while(|a| a != root)
            .find(|a| a.symlink_metadata().is_ok_and(|m| m.is_symlink()))
        {
            return Some(link.to_path_buf());
        }
    }
    None
}

/// Create, empty, each missing directory above a protected project path, and
/// return what was created.
///
/// macOS pins these directories against rename and rmdir
/// (`file-write-unlink`), which only holds once they exist. A missing one can
/// be created by renaming or cloning a tree built elsewhere onto its name,
/// carrying `.opencode/plugins/` or `.claude/settings.json` with it, and
/// Seatbelt has no rule that refuses that rename but allows a plain `mkdir`.
/// An existing directory cannot be replaced that way. Git does not track empty
/// directories, so they are left in place. Covers each writable root's
/// `PROTECTED_IN_ROOT` ancestors and the directories between a root and a
/// `core.hooksPath` directory inside it. A tree renamed in below a new
/// subdirectory is not covered (SECURITY.md).
fn placeholder_roots<'a>(config: &SandboxConfig<'a>) -> Vec<&'a Path> {
    std::iter::once(config.project_dir)
        .chain(config.named_roots.iter().map(PathBuf::as_path))
        .chain(config.extra_write.iter().map(PathBuf::as_path))
        .filter(|r| r.symlink_metadata().is_ok_and(|m| m.is_dir()))
        .collect()
}

fn planned_protected_ancestors(config: &SandboxConfig) -> Vec<PathBuf> {
    let roots = placeholder_roots(config);
    let mut wanted: Vec<PathBuf> = Vec::new();
    for root in &roots {
        for p in policy::PROTECTED_IN_ROOT {
            wanted.extend(policy::rel_ancestors(p.rel).iter().map(|a| root.join(a)));
        }
    }
    wanted.extend(repo_hooks_ancestors(config.repo_hooks_dirs, &roots));
    wanted
}

/// Create each directory of `wanted` that does not exist; return those created.
fn create_missing_dirs(wanted: &[PathBuf]) -> Vec<PathBuf> {
    let mut created: Vec<PathBuf> = Vec::new();
    for dir in wanted {
        if created.contains(dir) || dir.symlink_metadata().is_ok() {
            continue;
        }
        match std::fs::create_dir(dir) {
            Ok(()) => created.push(dir.clone()),
            Err(e) => crate::ui::warn(&format!(
                "could not create {}: {e}; the paths below it can be moved into place this session",
                crate::audit::escape_path(&dir.to_string_lossy())
            )),
        }
    }
    created
}

/// The gitdirs a launch protects beyond each root's own `.git`.
///
/// Those found on disk count even when git reports none or another one: git
/// answers for a repository it can read, and one it cannot read may be
/// repaired during the session. An error is a `.git` entry that leads nowhere
/// (`discover::try_git_dir_of`).
///
/// The named roots' resolved gitdirs join the write grants' here: they are
/// granted (see `named_root_git_dirs`) and therefore need the same
/// persistence denies and the same bubblewrap read-only binds.
pub fn launch_git_dirs(config: &SandboxConfig) -> Result<Vec<PathBuf>, String> {
    let mut git_dirs = try_extra_git_dirs(config.extra_write, crate::discover::try_git_dir_of)?;
    for dir in config.named_root_git_dirs {
        if !git_dirs.contains(dir) {
            git_dirs.push(dir.clone());
        }
    }
    let roots: Vec<&Path> = std::iter::once(config.project_dir)
        .chain(config.named_roots.iter().map(PathBuf::as_path))
        .chain(config.extra_write.iter().map(PathBuf::as_path))
        .collect();
    for root in &roots {
        let mut on_disk = crate::discover::git_dirs_on_disk(root);
        if on_disk.is_empty() && root.join(".git").symlink_metadata().is_ok() {
            on_disk.extend(crate::discover::try_git_dir_of(root)?);
        }
        // Read from files a session may have written, so only denies inside
        // what this launch makes writable, and never a path that stops it.
        git_dirs.extend(on_disk.into_iter().filter(|dir| {
            *dir != root.join(".git")
                && roots.iter().any(|r| dir.starts_with(r))
                && validate_sbpl_path(dir).is_ok()
        }));
    }
    git_dirs.sort();
    git_dirs.dedup();
    Ok(git_dirs)
}

/// The git directories [`launch_git_dirs`] leaves out, and the names on the way
/// to one that [`git_dir_path_pins`] leaves out, because no sandbox rule can
/// hold them. The caller warns.
pub fn unnameable_git_dirs(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = roots
        .iter()
        .flat_map(|root| crate::discover::git_dirs_on_disk(root))
        .chain(git_dir_entries(
            &roots.iter().map(PathBuf::as_path).collect::<Vec<_>>(),
        ))
        .filter(|dir| roots.iter().any(|r| dir.starts_with(r)) && validate_sbpl_path(dir).is_err())
        .collect();
    dirs.sort();
    dirs.dedup();
    dirs
}

fn validate_pnpm_tool_dirs(config: &SandboxConfig) -> Result<(), String> {
    let tool_dirs = policy::active_tool_dirs(config.home_dir, config.existing_home_tool_dirs);
    for package_store in tool_dirs.iter().filter(|dir| {
        Path::new(dir.dir.path)
            .file_name()
            .is_some_and(|name| name == "package-manager-store")
    }) {
        let resolved = crate::config::canonicalize_deepest(&package_store.path);
        let expected = package_store
            .path
            .strip_prefix(config.home_dir)
            .map_or_else(
                |_| package_store.path.clone(),
                |relative| crate::config::canonicalize_deepest(config.home_dir).join(relative),
            );
        if resolved != expected {
            return Err(format!(
                "pnpm package-manager-store {} resolves through a symlink to {}. \
                 cplt refuses a writable executable store whose target differs from its \
                 configured path.",
                package_store.path.display(),
                resolved.display()
            ));
        }
        for writable in tool_dirs
            .iter()
            .filter(|dir| dir.dir.write && dir.path != package_store.path)
        {
            if package_store.path.starts_with(&writable.path)
                || writable.path.starts_with(&package_store.path)
            {
                return Err(format!(
                    "pnpm package-manager-store {} overlaps writable tool directory {}. \
                     A nested writable executable store would let the agent drop and run \
                     a binary; move PNPM_HOME outside writable cache trees: {}",
                    package_store.path.display(),
                    writable.path.display(),
                    policy::env_dir_move_fix("PNPM_HOME")
                ));
            }
        }
    }
    Ok(())
}

/// Refuse malformed cache-exec entries everywhere, and on Linux resolve each
/// grant to the canonical path Landlock will be given.
///
/// Landlock binds a rule to the inode its path opens, so a symlink decides
/// where write and execute land. Linux therefore grants the canonical path,
/// and the launch opens it with `RESOLVE_NO_SYMLINKS` (see
/// [`landlock_mod::FsRule::nofollow`]), so a link swapped in after this check
/// stops the launch instead of moving the grant. What is checked here is where
/// a link that exists *now* may point:
///
/// - A link at or below an entry lives inside `~/.cache`, which the sandbox
///   *can* write: an earlier session could have planted or re-pointed it.
///   Nothing about the target proves it was not, so it is refused under
///   `sandbox.refuse_cache_exec_links`. That key is off by default because
///   refusing breaks setups that relocate a single cache on purpose, which
///   worked before (#264 staged rollout). With it off the target must pass
///   [`cache_exec_target_refusal`], and the launch warns where the grant went.
///   A linked entry's target is never created (see `prepare_impl`).
/// - `~/.cache` itself sits in `$HOME`, which the sandbox cannot write, so
///   only the user can have linked it. It is refused under the same key, and
///   otherwise its target must pass the same checks.
///
/// Returns `(path as generated, canonical path)` for each grant, empty on
/// macOS. Seatbelt matches the resolved path against rules on the literal
/// cache path, so there a link grants nothing extra.
fn validate_cache_exec_dirs(
    config: &SandboxConfig,
    base: &std::cell::OnceCell<LandlockPolicy>,
) -> Result<Vec<(PathBuf, PathBuf)>, String> {
    for subdir in config.allow_cache_exec {
        if !policy::cache_exec_subdir_is_safe(subdir) {
            return Err(format!(
                "allow_cache_exec subdir {subdir:?} must be a non-empty relative cache path \
                 without `.` or `..` components"
            ));
        }
    }
    if cfg!(target_os = "macos")
        || (config.allow_cache_exec.is_empty() && !config.allow_cache_exec_any)
    {
        return Ok(Vec::new());
    }

    let cache_base = config.home_dir.join(".cache");
    let resolved_base = std::fs::canonicalize(config.home_dir)
        .map_err(|e| format!("Cannot resolve HOME {}: {e}", config.home_dir.display()))?
        .join(".cache");
    let actual_base = crate::config::canonicalize_deepest(&cache_base);
    // The other rules the policy grants, for the overlap check. Generated at
    // most once (`base`): generating warns, and one warning per use is noise.
    let rules = || {
        &base
            .get_or_init(|| landlock_mod::generate_policy(config))
            .fs_rules
    };
    if actual_base != resolved_base {
        if config.refuse_cache_exec_links {
            return Err(format!(
                "Cache-exec root {} resolves through a symlink to {}. \
                 sandbox.refuse_cache_exec_links is set, so cplt refuses to grant writable \
                 executable cache access through a redirected root. Replace the symlink with a \
                 real directory.",
                cache_base.display(),
                actual_base.display()
            ));
        }
        if let Some(why) = cache_exec_target_refusal(config, rules(), &actual_base, &actual_base) {
            return Err(format!(
                "Cache-exec root {} resolves through a symlink to {}, and cplt will not grant \
                 write and execute there: {why}. Point ~/.cache at a dedicated directory, or \
                 replace the symlink with a real directory.",
                cache_base.display(),
                actual_base.display()
            ));
        }
    }

    let mut granted = vec![(cache_base.clone(), actual_base.clone())];
    for subdir in config.allow_cache_exec {
        let named = cache_base.join(subdir);
        let resolved = crate::config::canonicalize_deepest(&named);
        let linked = resolved != actual_base.join(subdir);
        // Before the app-root drop: with the key set, a link stops the launch.
        if linked && config.refuse_cache_exec_links {
            return Err(format!(
                "allow_cache_exec path {} resolves through a symlink inside ~/.cache to \
                 {}. sandbox.refuse_cache_exec_links is set, so cplt refuses a link the \
                 sandbox could have planted. Replace the symlink with a real directory.",
                named.display(),
                resolved.display()
            ));
        }
        if let Some(root) = policy::under_refused_app_root(config.home_dir, &named) {
            return Err(format!(
                "allow_cache_exec path {} is inside {}, which resolves through a symlink to \
                 {}. cplt never grants a writable application directory through a symlink, \
                 so it cannot grant this entry either. If you made the link, replace it with \
                 a real directory; otherwise remove it, or drop {} from allow_cache_exec.",
                named.display(),
                root.display(),
                crate::config::canonicalize_deepest(&root).display(),
                named.strip_prefix(&cache_base).unwrap_or(&named).display()
            ));
        }
        if linked {
            if let Some(why) = cache_exec_target_refusal(config, rules(), &resolved, &actual_base) {
                return Err(format!(
                    "allow_cache_exec path {} resolves through a symlink to {}, and cplt will \
                     not grant write and execute there: {why}. The link sits inside ~/.cache, \
                     which the sandbox can write, so check who made it before replacing it \
                     with a real directory.",
                    named.display(),
                    resolved.display()
                ));
            }
            let missing = if resolved.exists() {
                ""
            } else {
                " It does not exist, and cplt will not create a linked entry's target, so \
                 the grant is skipped until you create it."
            };
            crate::ui::warn(&format!(
                "allow_cache_exec path {} resolves through a symlink to {}, so that is where \
                 the agent gets write and execute. The link sits inside ~/.cache, which the \
                 sandbox can write: a session could have planted or re-pointed it. If you did \
                 not set it up, remove it. Set sandbox.refuse_cache_exec_links = true to \
                 refuse such links.{missing}",
                named.display(),
                resolved.display()
            ));
        }
        granted.push((named, resolved));
    }
    Ok(granted)
}

/// Why `target` is a place the host itself loads or runs code from, so a
/// write+execute grant there would outlive the session, or `None`.
///
/// A path rule rather than a list of known autostart locations, which are too
/// many and too varied to enumerate: `$HOME`'s dot directories other than
/// `~/.cache` (systemd user units, XDG autostart, shell `conf.d` and
/// `.bashrc.d`, `environment.d`, editor, IDE and agent configuration,
/// `~/.local/bin`), `~/bin`, which stock shell profiles put on `PATH`, and the
/// shared runtime and temp trees `/run`, `/var/tmp` and `/dev/shm`. A
/// deliberate relocation targets a data disk or an ordinary directory, which
/// this leaves alone. `home` must be canonical, as `target` is.
fn host_loaded_target(target: &Path, home: &Path) -> Option<&'static str> {
    if let Ok(rel) = target.strip_prefix(home)
        && let Some(std::path::Component::Normal(first)) = rel.components().next()
    {
        if first == "bin" {
            return Some("it is inside ~/bin, which host shells put on PATH");
        }
        if first != ".cache" && first.as_encoded_bytes().starts_with(b".") {
            return Some(
                "it is inside a dot directory in $HOME other than ~/.cache, where the host \
                 keeps startup, service, shell, editor and agent configuration",
            );
        }
    }
    ["/run", "/var/tmp", "/dev/shm"]
        .iter()
        .any(|root| target.starts_with(root))
        .then_some("it is inside /run, /var/tmp or /dev/shm, which host services share")
}

/// Why `target`, the canonical path a symlinked cache-exec grant resolves to,
/// cannot be made writable and executable, or `None` if it can.
///
/// Refused: an unsafe root (exactly `/`, `/tmp`, `$HOME`, a parent of `$HOME`,
/// or one of the system roots `is_unsafe_root` names, such as `/usr` or
/// `/etc`, but not a path below one); a place the host loads code from
/// ([`host_loaded_target`]); anything overlapping cplt's state, a credential
/// directory or a hard-denied file; anything overlapping a writable tree
/// (write+execute is a binary-drop path, the rule `allow.exec` follows) or any
/// other path the policy grants (`rules`: tool prefixes, `allow.exec`, system
/// directories, the host's read-only config files), which the host runs or
/// reads; and anything strictly containing the cache. Writable trees inside
/// `cache_base` are exempt: the cache is writable by design, and every
/// cache-exec grant sits in it.
fn cache_exec_target_refusal(
    config: &SandboxConfig,
    rules: &[landlock_mod::FsRule],
    target: &Path,
    cache_base: &Path,
) -> Option<String> {
    use crate::config::canonicalize_deepest;
    let home = config.home_dir;
    let overlaps = |p: &Path| target.starts_with(p) || p.starts_with(target);
    // A writable path that is part of the cache, which is writable by design
    // and holds every cache-exec grant. For an entry that is anything
    // resolving into the canonical cache. For a linked `~/.cache` itself,
    // whose target *is* the canonical cache, only what is named inside
    // `~/.cache`: a project or `allow.write` tree that merely resolves there
    // is not the cache.
    let home_cache = home.join(".cache");
    let in_cache = |literal: &Path, canonical: &Path| {
        if target == cache_base {
            literal.starts_with(&home_cache)
        } else {
            canonical.starts_with(cache_base)
        }
    };
    if !policy::tool_override_path_is_safe(target, home) {
        return Some("it is /, /tmp, $HOME, a parent of $HOME or a system root".into());
    }
    if let Some(why) = host_loaded_target(target, &canonicalize_deepest(home)) {
        return Some(why.into());
    }
    if target != cache_base && cache_base.starts_with(target) {
        return Some(format!("it contains the cache {}", cache_base.display()));
    }
    if let Some(dir) = policy::cplt_state_dir_grant(home, target) {
        return Some(format!("it is inside cplt's state {}", dir.display()));
    }
    // Directories: neither inside nor around the target. Files, and the
    // config directory `CPLT_CONFIG` may move anywhere: not inside it.
    let dirs = policy::DENIED_DOTFILES.iter().map(|d| (home.join(d), true));
    let files = policy::DENIED_FILES.iter().map(|f| (home.join(f), false));
    let config_dir = crate::config::config_dir().map(|d| (d, false));
    for (path, is_dir) in dirs.chain(files).chain(config_dir) {
        let path = canonicalize_deepest(&path);
        if path.starts_with(target) || (is_dir && target.starts_with(&path)) {
            return Some(format!(
                "it overlaps {}, which cplt keeps from the agent",
                path.display()
            ));
        }
    }
    for (literal, why) in writable_trees(config) {
        let tree = canonicalize_deepest(&literal);
        if !in_cache(&literal, &tree) && overlaps(&tree) {
            return Some(format!("it overlaps {why} {}", tree.display()));
        }
    }
    // Every other generated rule too. Application directories such as
    // `~/.cache/pnpm` are writable without being in `writable_trees`, and a
    // read-only or execute-only grant (`~/.config/git/config`, a tool prefix
    // such as `/home/linuxbrew/.linuxbrew`) names something the host trusts.
    // Writable rules inside the cache are the cache itself. For a linked
    // `~/.cache`, so is any rule named inside it: a read-only tool directory
    // such as `~/.cache/fnm` is part of what the link relocates. The
    // cache-exec rules are skipped: they resolve to the target by definition.
    for rule in rules {
        let path = canonicalize_deepest(&rule.path);
        let cache = in_cache(&rule.path, &path)
            && (target == cache_base || rule.access.write || rule.access.create_dirs);
        // Only the cache-exec and Cypress rules are skipped; writable AppDir
        // roots are `nofollow` too but are grants a target must not overlap.
        let cache_exec_rule = rule.nofollow
            && (rule.path.starts_with(&home_cache)
                || rule.path
                    == policy::cypress_app_data_dir_with_env(home, config.copilot_cache_env));
        if !cache_exec_rule && !cache && overlaps(&path) {
            return Some(format!(
                "it overlaps {}, which the sandbox already grants",
                path.display()
            ));
        }
    }
    None
}

/// Validate Cypress's persistent state before either backend grants it write.
///
/// Landlock follows symlinks and unions rules, so a link into any executable
/// tree would turn the state grant into write+execute. Creating the fixed path
/// here also ensures Bubblewrap sees it while constructing writable bind mounts.
///
/// Returns `(path as generated, canonical path)` for the grant, which is the
/// path Linux opens without following symlinks.
fn prepare_cypress_app_data(
    config: &SandboxConfig,
    inspect_only: bool,
    base: &std::cell::OnceCell<LandlockPolicy>,
) -> Result<Option<(PathBuf, PathBuf)>, String> {
    if !policy::cypress_runtime_intent(config.allow_cache_exec, config.allow_cache_exec_any) {
        return Ok(None);
    }

    let named = policy::cypress_app_data_dir_with_env(config.home_dir, config.copilot_cache_env);
    let expected = if let Ok(relative) = named.strip_prefix(config.home_dir) {
        std::fs::canonicalize(config.home_dir)
            .map_err(|e| format!("Cannot resolve HOME {}: {e}", config.home_dir.display()))?
            .join(relative)
    } else {
        named.clone()
    };
    let resolved = crate::config::canonicalize_deepest(&named);
    if resolved != expected {
        return Err(format!(
            "Cypress app state {} resolves through a symlink to {}. cplt refuses to grant \
             persistent write access where another rule may also grant execution. Replace the \
             symlink with a real directory.",
            named.display(),
            resolved.display()
        ));
    }

    let parent = resolved
        .parent()
        .expect("Cypress app state must have a parent");
    for (writable, source) in canonical_writable_trees(config) {
        if parent.starts_with(&writable) {
            return Err(format!(
                "Cypress app state parent {} is inside {source} {}. A sandboxed process could \
                 replace the state directory with a symlink after validation and combine its \
                 write grant with execution elsewhere. Narrow the writable path so it does not \
                 include Cypress's application-support parent.",
                parent.display(),
                writable.display()
            ));
        }
    }

    let mut executable: Vec<PathBuf> = base
        .get_or_init(|| landlock_mod::generate_policy(config))
        .fs_rules
        .iter()
        .filter(|rule| rule.access.execute)
        .map(|rule| rule.path.clone())
        .collect();
    executable.extend(config.electron_app_dir.map(Path::to_path_buf));

    for path in executable {
        let path = crate::config::canonicalize_deepest(&path);
        if resolved.starts_with(&path) || path.starts_with(&resolved) {
            return Err(format!(
                "Cypress app state {} overlaps executable tree {}. Landlock unions filesystem \
                 permissions, so this would make writable browser state executable. Move the \
                 project or executable path away from Cypress's application-support directory.",
                named.display(),
                path.display()
            ));
        }
    }

    if !inspect_only {
        std::fs::create_dir_all(&named).map_err(|e| {
            format!(
                "Cannot create Cypress app state directory {}: {e}",
                named.display()
            )
        })?;
        let created = std::fs::canonicalize(&named).map_err(|e| {
            format!(
                "Cannot resolve Cypress app state directory {} after creating it: {e}",
                named.display()
            )
        })?;
        if created != expected {
            return Err(format!(
                "Cypress app state {} changed to resolve to {} while cplt prepared it. Refusing \
                 to grant persistent write access.",
                named.display(),
                created.display()
            ));
        }
    }

    Ok(Some((named, expected)))
}

/// Refuse to launch when a grant names a hard-denied file or a credential
/// directory.
///
/// [`policy::DENIED_FILES`] is documented as not overridable, unlike
/// [`policy::DENIED_HOME_SUBPATHS`], which `allow.read` is meant to reopen.
/// A hard error rather than a dropped rule and a warning: the grant is written
/// in config, it will be read back as fact, and a user who believes a rule is
/// in force when it is not is exactly the failure this list exists to prevent.
/// It also lands on both backends at once — silently ineffective on macOS,
/// silently effective on Linux, which is how #207 stayed invisible.
///
/// cplt's own state directory is refused as a whole *subtree*
/// ([`policy::cplt_state_dir_grant`]), which is the one place the per-file
/// override below does not apply: every file in it — config, trust store,
/// blocklist cache, per-repo local files — decides what the next run is
/// allowed to do, so a grant on any of them is self-perpetuating.
///
/// [`policy::DENIED_DOTFILES`] directories are refused for the same reason
/// pointing the other way (#291): the grant was silently ineffective on macOS
/// and silently *effective* on Linux, where it opened `~/.ssh` wholesale. The
/// error names the per-file grant, which is supported on both backends, so the
/// Linux behaviour change arrives as a message with its own fix rather than as
/// a rule that quietly stopped applying. Only the directory itself matches —
/// a grant on a file inside it is the supported override and still works.
fn validate_hard_denied_grants(config: &SandboxConfig) -> Result<(), String> {
    for (key, paths) in [
        ("allow.read", config.extra_read),
        ("allow.write", config.extra_write),
        ("allow.exec", config.extra_exec),
        ("allow.socket", config.extra_socket),
    ] {
        for p in paths {
            validate_grant_path(key, p, config.home_dir)?;
        }
    }
    for p in config.extra_deny {
        refuse_filesystem_root("deny path", p)?;
    }
    // A keyed overlay deny the profile cannot name would be dropped while the
    // launch claims it holds: refuse instead.
    if cfg!(target_os = "macos") {
        for p in host_tool_ro_overlays(config.home_dir, config.readonly_host_tool_paths) {
            validate_sbpl_path(&p).map_err(|e| {
                format!(
                    "sandbox.readonly_host_tool_paths cannot make {} read-only: {}. Rename it \
                     (or the symlink target) to a path without ( ) \" ; or \\, or turn the key off.",
                    p.display(),
                    e.replace('\n', " ")
                )
            })?;
        }
    }
    Ok(())
}

/// Refuse a rule on `/`, checked on the final resolved path every source
/// (CLI, user config, `.cplt.toml`) feeds into. String checks upstream miss
/// spellings such as `/.nofollow/.nofollow` or a symlink to `/`; a deny on
/// `/` kills the launch and an allow on it is no sandbox at all.
pub fn refuse_filesystem_root(key: &str, p: &Path) -> Result<(), String> {
    if p == Path::new("/") {
        return Err(format!(
            "{key} {} resolves to the filesystem root, which cplt refuses. \
             Name a specific path instead.",
            p.display()
        ));
    }
    // The data-volume root has no short spelling to map to, and Seatbelt
    // matches the canonical `/...` paths, so a rule on it matches nothing (#1156).
    if cfg!(target_os = "macos") && p == Path::new("/System/Volumes/Data") {
        return Err(format!(
            "{key} {} resolves to /System/Volumes/Data, the macOS data-volume firmlink root. \
             A rule there matches nothing, because macOS matches paths under `/`. \
             Name the path without the prefix, such as /Users/<you>/<dir>.",
            p.display()
        ));
    }
    Ok(())
}

const NAMED_GIT_DIR_SOURCE: &str = "the named repository's git directory";

/// The refusal for a writable tree that holds cplt's state dir, with a remedy
/// that fits where the tree came from: telling someone to narrow `allow.write`
/// when the tree is their project sends them looking for a grant they never
/// wrote. An env-set tool dir never gets here: #1104 grants one only under a
/// root that is itself a grant, and the state dir is pinned out of those.
fn state_ancestor_refusal(what: &str, p: &Path, dir: &Path, home: &Path) -> String {
    let remedy = if dir.starts_with(p) {
        match what {
            "allow.write" => format!(
                "Grant only the subdirectory you need: `cplt config set allow.write {}/<tool>`.",
                tilde(p, home)
            ),
            "the allow.write grant" => layer_remedy(p, home, None),
            "the project directory" | "the named repository" if home.starts_with(p) => {
                "HOME lies inside the project. Point HOME outside the project.".to_string()
            }
            "the project directory" | "the named repository" => "Launch cplt from inside \
                the repository, not from ~/.config, $HOME or a directory that contains them."
                .to_string(),
            "the writable agent directory" | "the writable agent file" => "The agent's \
                directory comes from its environment (XDG_CONFIG_HOME, XDG_DATA_HOME or the \
                agent's own config-dir variable). Point that variable elsewhere."
                .to_string(),
            NAMED_GIT_DIR_SOURCE => "Point that repository's git dir outside ~/.config \
                and $HOME's top level, or remove the named root."
                .to_string(),
            "the writable tool directory" => "Tool directories follow their environment \
                variables (XDG_CACHE_HOME and friends). Point that variable elsewhere."
                .to_string(),
            _ => "Make sure that tree does not contain cplt's state directory.".to_string(),
        }
    } else {
        // Only a symlink on the way to the state dir puts it inside `p`.
        format!(
            "{} is a symlink into that tree (a stow-style dotfiles link). Move the cplt \
             directory out of it, so the state directory is not reachable through it.",
            dir.display()
        )
    };
    exposure_line(what, p, home, dir, &remedy)
}

/// The one warning line for a write grant at or above cplt's state dir. Warn,
/// not refuse (#1096 follow-up): such setups launched before, and must again.
/// macOS keeps the state dir denied inside the grant (and its ancestors
/// pinned against rename); Landlock cannot deny below a granted tree, so on
/// Linux the session ignores the managed layer and the parent quarantines what
/// it adds to `managed.d` (see [`ManagedSnapshot`]).
///
/// The scratch base is named too when the grant covers it. It is not carved
/// out: Landlock cannot, so the two platforms would differ.
fn exposure_line(what: &str, p: &Path, home: &Path, dir: &Path, remedy: &str) -> String {
    let grant = format!("{what} {}", p.display());
    let scratch = if policy::covers_scratch_base(home, p) {
        format!(
            "It also makes {} writable, where every cplt session keeps its temporary \
             files and guard wrappers. ",
            crate::scratch::ScratchDir::base(home).display()
        )
    } else {
        String::new()
    };
    if cfg!(target_os = "macos") {
        format!(
            "{grant} covers cplt's state directory {}. The sandbox still denies writes \
             there, but narrow the grant. {scratch}{remedy}",
            dir.display()
        )
    } else {
        format!(
            "{grant} makes cplt's state directory {} writable in the sandbox, so this \
             session ignores the managed config and cplt quarantines anything it adds to \
             managed.d. {scratch}{remedy}",
            dir.display()
        )
    }
}

/// Print the state-exposure warning once per process: the layer-aware line
/// from `main` and the backstops in `prepare` can all find the same grant.
pub fn warn_state_exposed(line: &str) {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        crate::ui::warn(line);
    }
}

/// The config layer an `allow.write` grant came from, so a refusal names the
/// command that actually removes it: `cplt config unset allow.write` does
/// nothing to a grant in the local file or an approved `.cplt.toml` (#1095).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantLayer {
    Global,
    Local,
    Repo,
    Cli,
}

/// `~/x` for a path under `$HOME`, so an example is short and copy-pasteable.
fn tilde(p: &Path, home: &Path) -> String {
    match p.strip_prefix(home) {
        Ok(rel) if rel.as_os_str().is_empty() => "~".to_string(),
        Ok(rel) => format!("~/{}", rel.display()),
        Err(_) => p.display().to_string(),
    }
}

fn layer_remedy(p: &Path, home: &Path, layer: Option<GrantLayer>) -> String {
    let t = tilde(p, home);
    let narrow = format!("`cplt config set allow.write {t}/<tool>`");
    match layer {
        Some(GrantLayer::Global) => format!(
            "Remove the broad grant with `cplt config unset allow.write {t}`, then add the \
             subdirectory you need: {narrow}."
        ),
        Some(GrantLayer::Local) => format!(
            "The grant is in this repository's local config. Remove it with \
             `cplt config unset --local allow.write {t}`, then add the subdirectory you \
             need: `cplt config set --local allow.write {t}/<tool>`."
        ),
        Some(GrantLayer::Repo) => format!(
            "The grant is proposed by this repository's .cplt.toml. Remove it with \
             `cplt config unset --repo allow.write {t}`, commit .cplt.toml, and approve \
             the change with `cplt trust accept --all`."
        ),
        Some(GrantLayer::Cli) => {
            format!("Drop `--allow-write {t}` from the command line (flags go before `exec`).")
        }
        None => format!(
            "Remove the broad grant from wherever it is set (`cplt config unset allow.write \
             {t}`, `--local`, `--repo`, or `--allow-write {t}`), then add the subdirectory \
             you need: {narrow}."
        ),
    }
}

/// Refuse an explicit `allow.write` grant over cplt's state directory, naming
/// the layer it came from. Runs before [`prepare`], whose refusal cannot tell.
///
/// # Errors
/// The refusal text, ready to print.
pub fn state_ancestor_layers_warning(
    layers: &[(PathBuf, GrantLayer)],
    home: &Path,
) -> Option<String> {
    for (p, _) in layers {
        if let Some(dir) = policy::cplt_state_ancestor_grant(home, p)
            && dir.starts_with(p)
        {
            // One remedy per layer that sets the path: the same grant can sit in
            // several, and launch keeps failing until every one is removed.
            let mut seen = Vec::new();
            let remedies: Vec<String> = layers
                .iter()
                .filter(|(q, l)| {
                    q == p && !seen.contains(l) && {
                        seen.push(*l);
                        true
                    }
                })
                .map(|(_, l)| layer_remedy(p, home, Some(*l)))
                .collect();
            return Some(exposure_line(
                "allow.write",
                p,
                home,
                &dir,
                &remedies.join(" "),
            ));
        }
    }
    None
}

/// The warning `cplt config set` prints for a write grant at or above cplt's
/// state dir. Accepted, like at launch: see [`exposure_line`]. The grant is
/// already saved in `layer` and array `set` appends, so the remedy is that
/// layer's unset-then-set; a symlink alias keeps its own advice.
#[must_use]
pub fn state_ancestor_warning(
    key: &str,
    p: &Path,
    home_dir: &Path,
    layer: GrantLayer,
) -> Option<String> {
    let dir = (key == "allow.write")
        .then(|| policy::cplt_state_ancestor_grant(home_dir, p))
        .flatten()?;
    Some(if dir.starts_with(p) {
        exposure_line(
            key,
            p,
            home_dir,
            &dir,
            &layer_remedy(p, home_dir, Some(layer)),
        )
    } else {
        state_ancestor_refusal(key, p, &dir, home_dir)
    })
}

fn scratch_base_refusal(what: &str, base: &Path, instead: &str) -> String {
    format!(
        "{what} is in cplt's scratch directory {}, which holds the temporary files of every \
         session, so cplt does not give a session access to it. {instead}",
        base.display()
    )
}

/// Refuse a session whose project, or another tree it may write, is at or
/// inside the scratch base. Grants are refused in [`validate_grant_path`].
fn refuse_trees_in_scratch_base(config: &SandboxConfig) -> Result<(), String> {
    for (tree, why) in writable_trees(config) {
        if let Some(base) = policy::scratch_base_grant(config.home_dir, &tree) {
            return Err(scratch_base_refusal(
                &format!("{why} {}", tree.display()),
                &base,
                "Move it to a directory outside, or point cplt at another one.",
            ));
        }
    }
    Ok(())
}

/// Refuse one grant that no launch can honour, with the reason.
///
/// Shared with `cplt config set` (#306). The tool used to accept
/// `allow.read ~/.netrc` at write time and refuse it at every launch after —
/// the same question answered in two places, differently, which is the actual
/// defect. One predicate now, so a check added here reaches both.
///
/// Only the checks that need nothing but the path and `$HOME` live here.
/// Whether an exec grant overlaps a writable tree depends on the resolved
/// config (tool dirs, `allow.write`, named repositories), so it stays in
/// [`validate_exec_grants`] and `config set` approximates it separately.
///
/// # Errors
/// The refusal text, ready to print.
pub fn validate_grant_path(key: &str, p: &Path, home_dir: &Path) -> Result<(), String> {
    refuse_filesystem_root(key, p)?;
    // A socket grant writes the path itself, outside the writable-tree lists
    // the managed loader and the macOS state pins draw from, so the
    // warn-instead-of-refuse treatment for ancestor grants cannot cover it.
    // A socket is a file; naming a directory above cplt's state is refused.
    // Here, not only at launch, so `cplt config set` refuses it too.
    if key == "allow.socket"
        && let Some(dir) = policy::cplt_state_ancestor_grant(home_dir, p)
    {
        return Err(format!(
            "allow.socket names {}, which is cplt's state directory {} or contains it. \
             Name the socket file itself, outside that directory.",
            p.display(),
            dir.display()
        ));
    }
    // zsh caches next to a protected rc file stay denied under any grant;
    // an explicit grant on one would be accepted and do nothing.
    if key == "allow.write" && policy::is_zsh_sibling_of_home(home_dir, p) {
        return Err(format!(
            "allow.write names {}: cplt does not allow explicit write grants for zsh caches. \
             Grant the rc file or ~/.cache instead.",
            p.display()
        ));
    }
    // Read and exec too: they show a session the others' directories, and
    // Landlock does not cover `chmod` on what it finds there.
    if let Some(base) = policy::scratch_base_grant(home_dir, p) {
        return Err(scratch_base_refusal(
            &format!("{key} {}", p.display()),
            &base,
            "A session can already use its own directory there, $TMPDIR. To share files \
             between sessions, grant a directory outside it.",
        ));
    }
    if let Some(dir) = policy::cplt_state_dir_grant(home_dir, p) {
        return Err(format!(
            "{key} names {} — inside cplt's own state directory ({}). Nothing in there \
             can be granted, not even a single file: it holds the config, the trust \
             store, the blocklist cache and the per-repo local files, which decide what \
             the next launch allows. Reading them tells an agent exactly which \
             protections to work around; writing them lets it approve its own next \
             launch. Remove it from your config or command line.",
            p.display(),
            dir.display()
        ));
    }
    if let Some(file) = policy::hard_denied_file(home_dir, p) {
        return Err(format!(
            "{key} names {} (~/{file}), which is on the hard-deny list and cannot be granted explicitly. Remove it from your config or command line.",
            p.display()
        ));
    }
    if let Some(dir) = policy::denied_dotfile_dir(home_dir, p) {
        return Err(format!(
            "{key} names {} (~/{dir}), a credential directory that cannot be granted \
             whole: macOS denies it whatever the grant says, so honouring it on Linux \
             alone would mean the same config opens every key in it on one platform \
             and nothing on the other. Name the specific path you need inside it \
             instead, e.g. ~/{dir}/<file> — that grant works on both.",
            p.display()
        ));
    }
    Ok(())
}

/// With `sandbox.strict_macos_reads` on, the refusal for a grant naming a
/// personal-app cache: the key keeps those denied after user grants, so the
/// grant would do nothing. Shared by the launch, `config set` and
/// `config validate` (#306). Always `None` off macOS, where the key is inert.
#[must_use]
pub fn strict_cache_refusal(home_dir: &Path, p: &Path) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let prefix = policy::denied_cache_prefix(home_dir, p)?;
        Some(format!(
            "{} is a personal-app cache (~/Library/Caches/{prefix}*), which \
             sandbox.strict_macos_reads keeps denied. Remove the grant, or set \
             sandbox.strict_macos_reads = false.",
            p.display()
        ))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (home_dir, p);
        None
    }
}

/// Refuse an exec grant that is unbounded or that overlaps a writable tree.
///
/// `allow.exec` is the one grant that hands the agent *execute* rights on a
/// tree of its own choosing, so two things are refused outright:
///
/// 1. `/`, `$HOME`, and any ancestor of `$HOME`
///    ([`policy::tool_override_path_is_safe`]) — an exec grant that wide is
///    indistinguishable from no sandbox.
/// 2. Any overlap, in either direction, with a writable tree: the project
///    directory or an `allow.write` grant (including the ones
///    `merge_tool_path_env_overrides` derives from `CARGO_HOME` and friends —
///    this runs after that merge, which is why the check lives here and not in
///    `Config::resolve`).
///
/// Overlap is a hard error rather than a warning or a narrowed rule because a
/// tree that is both agent-writable and executable is a binary-drop staging
/// path: the agent writes a binary and runs it, which is the class of hole the
/// non-executable cache and tmp defaults exist to close.
///
/// It cannot be mitigated instead of refused. Landlock is additive: a write
/// rule on an ancestor unions with an exec rule on a child and there is no way
/// to subtract it, so on Linux the only alternatives are refusing or a
/// bubblewrap `ro_protect` mount — and bubblewrap is absent on any host without
/// user namespaces, which would make the control silently missing exactly where
/// it is needed. Refusing is also the only answer that is identical on macOS
/// and Linux; a control that holds on one backend and not the other is how #207
/// survived for months.
fn validate_exec_grants(config: &SandboxConfig) -> Result<(), String> {
    for exec in config.extra_exec {
        if !policy::tool_override_path_is_safe(exec, config.home_dir) {
            return Err(format!(
                "allow.exec names {} \u{2014} an unsafe root cannot be granted execute \
                 rights: `/`, `/tmp`, `$HOME` and any parent of `$HOME`, and the platform \
                 system directories. A grant that wide defeats the sandbox. Name the \
                 specific tool prefix instead, e.g. ~/.linuxbrew.",
                exec.display()
            ));
        }
        for (write, source) in writable_trees(config) {
            let write = write.as_path();
            if !(exec.starts_with(write) || write.starts_with(exec)) {
                continue;
            }
            // The temp dirs cannot be narrowed — they are writable with no
            // grant to withdraw — so that case needs its own remedy or the
            // message tells the user to do something impossible.
            #[cfg(not(target_os = "macos"))]
            let shm = source == SHM_SOURCE;
            #[cfg(target_os = "macos")]
            let shm = false;
            let remedy = if shm {
                "/dev/shm is writable for POSIX shared memory and there is no grant to \
                 withdraw. Use the scratch dir, which is write+exec by design."
            } else if source == TEMP_DIR_SOURCE {
                "Move the tree somewhere the sandbox does not make writable, or use the \
                 scratch dir, which is write+exec by design. `--allow-tmp-exec` opens \
                 execute on all of temp if that is really what you want."
            } else {
                "Narrow one of the two so they do not overlap \u{2014} exec grants belong \
                 on read-only tool prefixes."
            };
            return Err(format!(
                "allow.exec {} overlaps {source} {}: a tree that is both writable and \
                 executable lets the agent drop a binary and run it. Neither backend can \
                 subtract the write grant from the exec grant, so cplt refuses the pair \
                 instead of pretending to. {remedy}",
                exec.display(),
                write.display()
            ));
        }
    }
    Ok(())
}

/// cplt's state root moved by `XDG_CONFIG_HOME` (#830) must not lie in a tree
/// the agent can write: it could forge `opencode-snapshot-clean` and skip the
/// The guarantee behind the hand-kept lists above (#1095): no write-capable
/// rule of the generated policy may be, contain, or lie inside `state` (the
/// passwd home's `~/.config/cplt`, which holds the trusted `managed.d`).
/// The early checks give better messages; this one sees every rule, including
/// the env-derived ones (XDG_RUNTIME_DIR sockets, XDG_DATA_HOME app dirs,
/// `--allow-socket`) the lists miss. Both backends draw their write grants
/// from the same config, so the Landlock rule set stands in for macOS too.
pub(crate) fn refuse_policy_write_into_state(
    config: &SandboxConfig,
    policy: &landlock_mod::LandlockPolicy,
    state: &Path,
) -> Result<Option<String>, String> {
    let writes = || {
        policy
            .fs_rules
            .iter()
            .filter(|r| r.access.write || r.access.create_dirs)
    };
    // A rule at or inside the state dir is refused; one above it only warns
    // (see `exposure_line`), the same split as `keep_cplt_state_out_of_grants`.
    // The state dir itself counts as inside: only a strict ancestor warns.
    let below = |p: &Path, s: &Path| p.starts_with(s);
    let inside = |p: &Path| {
        below(p, state)
            || below(
                &crate::config::canonicalize_deepest(p),
                &crate::config::canonicalize_deepest(state),
            )
    };
    let Some(rule) = writes().find(|r| inside(&r.path)) else {
        // Not the system temp dir: a `$HOME` under it (test fakes) is no grant
        // to warn about, as in `keep_cplt_state_out_of_grants`.
        let trees = writable_trees(config);
        let temp = |p: &Path| {
            trees
                .iter()
                .any(|(t, why)| *why == TEMP_DIR_SOURCE && p.starts_with(t))
        };
        let found = writes().find(|r| overlaps_state(&r.path, state) && !temp(&r.path));
        return Ok(found.map(|r| {
            exposure_line(
                "The write grant on",
                &r.path,
                config.home_dir,
                state,
                "Narrow the grant that covers it.",
            )
        }));
    };
    let source = writable_trees(config)
        .into_iter()
        .find(|(t, _)| rule.path.starts_with(t))
        .map_or(
            "a write grant derived from the environment (XDG_RUNTIME_DIR, XDG_DATA_HOME, \
             --allow-socket or a tool's own variable)",
            |(_, why)| why,
        );
    Err(format!(
        "{source} {} would let the sandbox write cplt's state directory {}, which holds \
         the trusted managed config. Point that path outside {}.",
        rule.path.display(),
        state.display(),
        state.display()
    ))
}

/// `path` is `state`, an ancestor of it, or inside it: lexically, and again
/// with symlinks resolved where the paths exist.
#[must_use]
pub fn overlaps_state(path: &Path, state: &Path) -> bool {
    let hit = |p: &Path, s: &Path| p.starts_with(s) || s.starts_with(p);
    hit(path, state)
        || hit(
            &crate::config::canonicalize_deepest(path),
            &crate::config::canonicalize_deepest(state),
        )
}

/// audit scan. When it does, state stays in the legacy `~/.config/cplt`, a
/// denied dotfile, for this launch. `main` pins this before any state read;
/// this is the backstop with the fully resolved grants.
///
/// When the legacy root is exposed too (linked into a granted tree), there is
/// nowhere safe to keep state, and the launch is refused.
fn keep_cplt_state_out_of_grants(config: &SandboxConfig) -> Result<Option<String>, String> {
    let mut warning = None;
    // macOS pins each name on the way to the state dir; one the profile cannot
    // spell cannot be pinned, so the dir could be swapped. Refuse that layout.
    if cfg!(target_os = "macos")
        && let Some(bad) = state_chain_pins(config)
            .into_iter()
            .find(|e| policy::validate_sbpl_path(e).is_err())
    {
        return Err(format!(
            "{} lies on the path to cplt's state directory inside a writable grant, and \
             the macOS sandbox profile cannot name it (it contains one of \" ( ) ; \\). \
             Rename it, or narrow the grant so it does not cover it.",
            bad.display()
        ));
    }
    // Every writable tree, env-derived agent and tool dirs included, not just
    // `allow.write`: none may be cplt's state dir or an ancestor of it (#1095).
    // Not the system temp dir: a `$HOME` under it (test fakes) is no grant to
    // refuse, and the managed loader refuses a file in a writable tree anyway.
    for (tree, why) in writable_trees(config)
        .into_iter()
        .filter(|(_, why)| *why != TEMP_DIR_SOURCE)
    {
        if let Some(dir) = policy::cplt_state_ancestor_grant(config.home_dir, &tree) {
            warning
                .get_or_insert_with(|| state_ancestor_refusal(why, &tree, &dir, config.home_dir));
            continue;
        }
        // A writable tree inside the state dir lets the agent plant files there,
        // `$HOME`'s or the passwd home's (which holds the trusted managed.d).
        let canon_tree = crate::config::canonicalize_deepest(&tree);
        if let Some(state) = [
            Some(config.home_dir.join(CPLT_STATE_DIR)),
            policy::passwd_state_dir(config.home_dir),
        ]
        .into_iter()
        .flatten()
        .map(|d| crate::config::canonicalize_deepest(&d))
        .find(|s| canon_tree.starts_with(s))
        {
            return Err(format!(
                "{why} {} lies inside cplt's state directory {}, so the sandbox could \
                 write there. Move it out of that directory.",
                tree.display(),
                state.display()
            ));
        }
    }
    let trees: Vec<PathBuf> = canonical_writable_trees(config)
        .into_iter()
        .map(|(t, _)| t)
        .collect();
    if let Some((dir, tree)) = policy::pin_legacy_state_dir_if_inside(config.home_dir, &trees) {
        policy::report_state_pinned(&dir, &tree);
    }
    let state = policy::cplt_state_dir(config.home_dir);
    let legacy = config.home_dir.join(CPLT_STATE_DIR);
    // Only after a pin: without XDG this is the long-standing layout, which
    // the dotfile-link checks handle.
    if state == legacy && policy::xdg_state_dir(config.home_dir).is_some() {
        let resolved = crate::config::canonicalize_deepest(&legacy);
        if let Some(tree) = trees
            .iter()
            .find(|t| resolved != legacy && resolved.starts_with(t))
        {
            return Err(format!(
                "cplt's state directory {} resolves to {}, inside {}, which is writable \
                 in the sandbox. Move it out of that tree.",
                legacy.display(),
                resolved.display(),
                tree.display()
            ));
        }
    }
    Ok(warning)
}

/// Flush the pinned state record and prune launch records. Call only after
/// every refusal (writable trees and the generated policy) has passed: pruning
/// walks the state dir, which an unvalidated grant could have redirected.
fn maintain_cplt_state(config: &SandboxConfig) -> Result<(), String> {
    policy::flush_state_pinned(config.home_dir, config.project_dir)?;
    crate::launch_state::prune(config.home_dir);
    Ok(())
}

/// The known persistence paths ([`host_persistence_candidates`]) that a
/// *broader* user `allow.write` grant covers, at their spelled path and, for
/// a link, at its target. Both backends protect exactly these, so a launch
/// without such a grant is unchanged.
///
/// Left out: an entry with an explicit grant equal to or inside it (the
/// user's choice, see [`host_persistence_explicit_grants`]), and a path at,
/// inside or around a project or named root, which are writable by design (a
/// dotfiles repo opened as the project keeps working).
pub(crate) fn host_persistence_protect_paths(config: &SandboxConfig) -> Vec<PathBuf> {
    host_persistence_protected(config)
        .into_iter()
        .map(|(p, _)| p)
        .collect()
}

/// [`host_persistence_protect_paths`] with the broader grant that covers each.
fn host_persistence_protected(config: &SandboxConfig) -> Vec<(PathBuf, PathBuf)> {
    let roots: Vec<&Path> = std::iter::once(config.project_dir)
        .chain(config.named_roots.iter().map(PathBuf::as_path))
        .collect();
    let mut out: Vec<(PathBuf, PathBuf)> = Vec::new();
    for (named, _) in host_persistence_candidates(config.home_dir) {
        let target = crate::config::canonicalize_deepest(&named);
        let pair = [named, target];
        // A grant equal to the entry (either spelling) opts that entry out. A
        // grant inside it exempts only its own subtree
        // ([`host_persistence_exempt`]); the rest stays protected.
        if pair.iter().any(|p| config.extra_write.contains(p)) {
            continue;
        }
        for p in pair {
            if roots.iter().any(|r| p.starts_with(r) || r.starts_with(&p)) {
                continue;
            }
            if let Some(w) = config
                .extra_write
                .iter()
                .filter(|w| p.starts_with(w))
                .min_by_key(|w| w.components().count())
            {
                out.push((p, w.clone()));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Explicit grants strictly inside a protected path, with that path: the
/// granted subtree stays writable, the rest of the entry does not.
pub(crate) fn host_persistence_exempt(config: &SandboxConfig) -> Vec<(PathBuf, PathBuf)> {
    let protected = host_persistence_protect_paths(config);
    let mut out: Vec<(PathBuf, PathBuf)> = config
        .extra_write
        .iter()
        .filter_map(|w| {
            protected
                .iter()
                .find(|p| w.starts_with(p) && w != *p)
                .map(|p| (w.clone(), p.clone()))
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The grants of [`host_persistence_exempt`], for bubblewrap to bind
/// writable again on top of the entry's read-only bind.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn host_persistence_exempt_grants(config: &SandboxConfig) -> Vec<PathBuf> {
    host_persistence_exempt(config)
        .into_iter()
        .map(|(w, _)| w)
        .collect()
}

/// The directories strictly between each protected path and the grant that
/// covers it. Pinned against rename and unlink, so the agent cannot move
/// `~/.local` or `~/Library` aside and recreate the entry under a fresh tree.
pub(crate) fn host_persistence_pin_dirs(config: &SandboxConfig) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = host_persistence_protected(config)
        .into_iter()
        .flat_map(|(p, w)| {
            p.ancestors()
                .skip(1)
                .take_while(|a| *a != w.as_path() && a.starts_with(&w))
                .map(Path::to_path_buf)
                .collect::<Vec<_>>()
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The dirs whose zsh rc files are protected: their `.zwc` and
/// `.zcompdump*` siblings are protected too (zsh loads a newer `.zwc` in
/// place of the rc file, and sources the completion dump).
pub(crate) fn host_persistence_zsh_dirs(config: &SandboxConfig) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = host_persistence_protect_paths(config)
        .into_iter()
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| policy::ZSH_RC_FILES.contains(&n))
        })
        .filter_map(|p| p.parent().map(Path::to_path_buf))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Launch warnings for explicit `allow.write` grants on known persistence
/// paths: what is exempt from the built-in protection, exactly.
pub(crate) fn host_persistence_explicit_warnings(config: &SandboxConfig) -> Vec<String> {
    let exempt = host_persistence_exempt(config);
    config
        .extra_write
        .iter()
        .filter(|w| host_persistence_grant(config.home_dir, w) == Some(PersistenceGrant::Explicit))
        .map(|w| match exempt.iter().find(|(g, _)| g == w) {
            Some((_, entry)) => format!(
                "allow.write {} is inside the known login or autostart path {}. {} is \
                 writable as granted, and code the agent puts there runs on the host outside \
                 the sandbox; the rest of {} stays read-only.",
                w.display(),
                entry.display(),
                w.display(),
                entry.display()
            ),
            None => format!(
                "allow.write {} is a known login or autostart path. It is writable as \
                 granted, and code the agent puts there runs on the host outside the sandbox.",
                w.display()
            ),
        })
        .collect()
}

/// [`writable_trees`] canonicalized, for matching against the canonical paths
/// a dotfiles link or a cache variable resolves to. `canonicalize_deepest`, as
/// on that side, so a missing `allow.write` path under a symlinked ancestor
/// still matches what lies under it.
fn canonical_writable_trees(config: &SandboxConfig) -> Vec<(PathBuf, &'static str)> {
    writable_trees(config)
        .into_iter()
        .map(|(t, why)| (crate::config::canonicalize_deepest(&t), why))
        .collect()
}

/// Copilot's SEA `pkg` directories for `os` (`policy::copilot_pkg_dirs`). A
/// refused cache variable leaves only the default, and
/// [`validate_copilot_cache_env`] stops that launch.
fn copilot_pkg_grants(config: &SandboxConfig, os: &str) -> Vec<PathBuf> {
    policy::granted_copilot_pkg_dirs(
        config.copilot_cache_env,
        config.home_dir,
        os,
        &canonical_writable_trees(config),
    )
}

/// #374: stop on a Copilot cache variable cplt refuses, unsafe or inside a
/// writable tree. Copilot would still extract into that directory, and the
/// preflight runs `copilot` from it outside the sandbox, after this check.
fn validate_copilot_cache_env(config: &SandboxConfig) -> Result<(), String> {
    if !config.agent.needs_copilot_dir() {
        return Ok(());
    }
    let os = if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    };
    let dirs = policy::copilot_pkg_dirs(
        config.copilot_cache_env,
        config.home_dir,
        os,
        &canonical_writable_trees(config),
    )?;
    // A moved `pkg` gets its own read allow on macOS, emitted after the user's
    // denies, so it would reopen one that covers it (SBPL: last match wins).
    // The default is left out: it is a tool dir with its own handling.
    let denies: Vec<PathBuf> = config
        .extra_deny
        .iter()
        .flat_map(|d| [d.clone(), crate::config::canonicalize_deepest(d)])
        .collect();
    for dir in dirs.iter().skip(1) {
        if let Some(deny) = profile::overlapping_deny(&denies, dir) {
            return Err(format!(
                "cplt refuses the Copilot cache {}: it overlaps the deny path {}. \
                 Copilot must read the runtime it extracts there. Move the cache \
                 out of the denied path, or drop the deny.",
                dir.display(),
                deny.display()
            ));
        }
    }
    Ok(())
}

/// Create the default Copilot `pkg` directory, and `copilot` above it, as real
/// directories before the sandbox starts.
///
/// The write deny and rename pin name that path, and bubblewrap skips a
/// missing one, so they only hold once it exists. Missing, it sits in a
/// writable cache (`~/Library/Caches`, `~/.cache`): the agent could
/// `ln -s <its dir> ~/Library/Caches/copilot` mid-session, and Copilot's
/// loader searches the default for a newer runtime even when a cache variable
/// moved extraction, so a later host `copilot` would run what it planted. The
/// preflight creates only the extraction directory, and not at all for a
/// project-local binary or an unsupported arch, so this runs regardless.
///
/// `mkdir` never follows a final symlink, so a link planted between the
/// check and the call fails the launch instead of being used. An existing
/// entry is left alone: `validate_copilot_cache_env` has already refused a
/// symlink the agent could re-point.
fn create_default_copilot_pkg_dir(config: &SandboxConfig) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    if !config.agent.needs_copilot_dir() {
        return Ok(());
    }
    let os = if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    };
    let pkg = policy::copilot_default_pkg_dir(config.home_dir, os);
    let copilot = pkg.parent().expect("pkg has a parent");
    let fail = |dir: &Path, e: std::io::Error| {
        format!(
            "Failed to create the Copilot cache directory {}: {e}. cplt protects it \
             from the sandbox, which needs it to exist before launch.",
            dir.display()
        )
    };
    if let Some(caches) = copilot.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(caches)
            .map_err(|e| fail(caches, e))?;
    }
    for dir in [copilot, pkg.as_path()] {
        if std::fs::symlink_metadata(dir).is_ok() {
            continue;
        }
        match std::fs::DirBuilder::new().mode(0o700).create(dir) {
            // A concurrent launch created it between the check and the call.
            // Accept only a real directory: a symlink planted in that window
            // still fails the launch.
            Err(e)
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    && std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) => {}
            r => r.map_err(|e| fail(dir, e))?,
        }
    }
    Ok(())
}

/// The dotfiles `targets` that sit inside a writable tree, with that tree's
/// description (#524). On Linux these are read-only only under Bubblewrap and
/// the caller warns when it is absent; on macOS one the profile cannot name is
/// refused at launch.
fn home_config_targets_in_writable_trees(
    config: &SandboxConfig,
    targets: Vec<PathBuf>,
) -> Vec<(PathBuf, &'static str)> {
    let trees = canonical_writable_trees(config);
    targets
        .into_iter()
        .filter_map(|t| {
            let (_, why) = trees.iter().find(|(tree, _)| t.starts_with(tree))?;
            Some((t, *why))
        })
        .collect()
}

/// The directories above each dotfiles target that must keep their names
/// (#524): a deny or read-only bind on the target holds only while its path
/// still leads to it, and `mv dotfiles d2 && mkdir dotfiles` would leave
/// `~/.gitconfig` resolving to a fresh, writable file.
///
/// Only the directories strictly inside the outermost writable tree holding
/// the target are returned — those are the ones the agent can rename. That
/// tree's root is left out, and so is everything above it. Moving the root
/// away is harmless: recreating it needs write on its parent, and that parent
/// lies in no writable tree (if it did, that tree would hold the target and be
/// the outermost one). So the link dangles at a path the agent cannot create.
/// Pinning the root would instead stop the user moving or deleting their own
/// project, `--repo-dir` root or `allow.write` grant inside the sandbox.
fn home_config_target_pins(config: &SandboxConfig, targets: &[PathBuf]) -> Vec<PathBuf> {
    let trees: Vec<PathBuf> = canonical_writable_trees(config)
        .into_iter()
        // A self-bind pin under the private `/tmp` would be what exposed it.
        .filter(|(t, why)| cfg!(target_os = "macos") || !bwrap_private(t, why))
        .map(|(t, _)| t)
        .collect();
    let mut pins = Vec::new();
    for target in targets {
        let Some(root) = trees
            .iter()
            .filter(|r| target.starts_with(r))
            .min_by_key(|r| r.components().count())
        else {
            continue;
        };
        pins.extend(
            target
                .ancestors()
                .skip(1)
                .take_while(|a| a.starts_with(root) && a != root)
                .map(Path::to_path_buf),
        );
    }
    pins
}

/// Pins for the user's own deny paths (macOS), stricter than
/// [`home_config_target_pins`]: every ancestor up to and including the root of
/// the outermost writable tree (`trees`, every recursive write grant the
/// profile emits) holding the path, plus the ancestors that do
/// not exist yet, to refuse creating.
///
/// The root is pinned too. Renaming it, or swapping it with
/// `RENAME_SWAP`, needs only a writable destination, and any other writable
/// tree is one, so the denied content would land where the deny no longer
/// names it. Above the outermost root nothing is writable, so the chain stops
/// there. Pinning the root means a tree that holds a deny path cannot itself
/// be moved inside the sandbox.
///
/// A missing ancestor (only a repo `.cplt.toml` deny path can have one,
/// `canonicalize_deepest` keeps its tail) could be created as a symlink to
/// somewhere else, redirecting the deny; those names get a create deny.
pub(crate) fn user_deny_pins(
    trees: &[PathBuf],
    targets: &[PathBuf],
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let (mut unlink, mut create) = (Vec::new(), Vec::new());
    for target in targets {
        let Some(root) = trees
            .iter()
            .filter(|r| target.starts_with(r))
            .min_by_key(|r| r.components().count())
        else {
            continue;
        };
        for a in target
            .ancestors()
            .skip(1)
            .take_while(|a| a.starts_with(root))
        {
            if std::fs::symlink_metadata(a).is_ok() {
                unlink.push(a.to_path_buf());
            } else {
                create.push(a.to_path_buf());
            }
        }
    }
    (unlink, create)
}

/// Every directory entry the kernel walks to reach `path`, each spelled as
/// its canonical parent plus its own name: the lexical hops (`~/.config`,
/// `~/.config/cplt`) and every symlink hop on the way. A missing tail is
/// listed lexically. The state dir's deny holds only while each of these names
/// still leads there, so each one is pinned against unlink, rename and
/// re-creation when it sits inside a writable tree.
pub(crate) fn resolution_entries(path: &Path) -> Vec<PathBuf> {
    use std::path::Component;
    let mut todo: std::collections::VecDeque<std::ffi::OsString> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_os_string()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        })
        .collect();
    let mut cur = PathBuf::from("/");
    let mut out = Vec::new();
    let mut hops = 0;
    let mut missing = false;
    while let Some(name) = todo.pop_front() {
        if name == ".." {
            cur.pop();
            continue;
        }
        let entry = cur.join(&name);
        out.push(entry.clone());
        if !missing
            && let Ok(m) = std::fs::symlink_metadata(&entry)
            && m.file_type().is_symlink()
            && hops < 40
            && let Ok(link) = std::fs::read_link(&entry)
        {
            hops += 1;
            if link.is_absolute() {
                cur = PathBuf::from("/");
            }
            for c in link.components().rev() {
                match c {
                    Component::Normal(n) => todo.push_front(n.to_os_string()),
                    Component::ParentDir => todo.push_front("..".into()),
                    _ => {}
                }
            }
            continue;
        }
        missing = missing || std::fs::symlink_metadata(&entry).is_err();
        cur = entry;
    }
    out
}

/// The entries on the way to cplt's state dir (`$HOME`'s and the passwd
/// home's) that sit strictly inside a writable tree: the names the macOS
/// profile pins so the dir cannot be moved, swapped or re-linked.
pub(crate) fn state_chain_pins(config: &SandboxConfig) -> Vec<PathBuf> {
    let trees: Vec<PathBuf> = canonical_writable_trees(config)
        .into_iter()
        .filter(|(t, why)| cfg!(target_os = "macos") || !bwrap_private(t, why))
        .map(|(t, _)| t)
        .collect();
    let home = config.home_dir;
    let mut pins: Vec<PathBuf> = std::iter::once(home.join(CPLT_STATE_DIR))
        .chain(policy::passwd_state_dir(home))
        .flat_map(|d| resolution_entries(&d))
        .filter(|e| trees.iter().any(|t| e.starts_with(t) && e != t))
        .collect();
    pins.sort();
    pins.dedup();
    pins
}

/// A writable tree that is not the host's under Bubblewrap: it gives the
/// sandbox a private `/tmp` and `/dev/shm`, so nothing of the host's is
/// reachable there.
fn bwrap_private(tree: &Path, why: &str) -> bool {
    why == TEMP_DIR_SOURCE || tree == Path::new("/dev/shm")
}

/// A missing home Git config target to create empty: the `git` directory
/// under a linked `~/.config` when that is missing too, then the file.
#[cfg(any(target_os = "linux", test))]
type MissingConfig = (Option<PathBuf>, PathBuf);

/// The home Git config files a link points at inside a writable tree but that
/// do not exist yet (#553): what to create, or why not.
///
/// Bubblewrap cannot bind a file that does not exist, so without this the
/// agent could create `config` behind a linked `~/.config/git` (or the target
/// of a dangling `~/.gitconfig`) and set `core.fsmonitor` for the host's next
/// git command. Once the file exists, `home_config_link_targets` resolves it
/// and it gets the same read-only bind and rename pins as any other target.
///
/// The tree the file lands in holds content the agent, or whoever wrote the
/// repo, controls, so that content must not choose where: [`creation_path`]
/// follows only the user's own link in `$HOME` and links outside every
/// writable tree, and a path inside a gitdir is refused (an empty
/// `index.lock` breaks git). A directory is created only for `git` under a
/// linked `~/.config`. The private `/tmp` and `/dev/shm` are skipped: a file
/// created there on the host protects nothing inside the sandbox.
#[cfg(any(target_os = "linux", test))]
fn plan_missing_home_config_targets(config: &SandboxConfig) -> Vec<Result<MissingConfig, String>> {
    let trees = canonical_writable_trees(config);
    let all: Vec<PathBuf> = trees.iter().map(|(t, _)| t.clone()).collect();
    let home = config.home_dir;
    policy::read_only_home_config()
        .filter_map(|rel| {
            let named = home.join(rel);
            if std::fs::canonicalize(&named).is_ok() {
                return None;
            }
            let refuse = |why: String| Some(Err(format!("{} ({why})", named.display())));
            let leaf = match creation_path(home, Path::new(rel), &all) {
                Ok(Some(leaf)) => leaf,
                Ok(None) => return None,
                Err(why) => return refuse(why),
            };
            if !trees
                .iter()
                .any(|(t, why)| leaf.starts_with(t) && !bwrap_private(t, why))
            {
                return None;
            }
            if leaf.ancestors().any(is_gitdir) {
                return refuse(format!("{} is inside a git directory", leaf.display()));
            }
            let missing = leaf
                .ancestors()
                .take_while(|a| a.symlink_metadata().is_err())
                .last()?;
            if missing == leaf {
                return Some(Ok((None, leaf)));
            }
            // A tool's dir under a linked `~/.config` (#881): the one directory
            // cplt creates, so the agent cannot plant a config there.
            let tool_under_linked_config = ["git", "mise", "yarn"].iter().any(|tool| {
                Path::new(rel).starts_with(Path::new(".config").join(tool))
                    && missing.file_name() == Some(std::ffi::OsStr::new(tool))
            }) && home.join(".config").is_symlink()
                && leaf.parent() == Some(missing);
            if !tool_under_linked_config {
                return refuse(format!("{} does not exist", missing.display()));
            }
            Some(Ok((Some(missing.to_path_buf()), leaf)))
        })
        .collect()
}

/// Where `rel` under `home` resolves, following a symlink only when it is the
/// first one on the way (the user's own link in `$HOME`) or lies outside
/// every writable tree. `Ok(None)` when no link was followed: the file is not
/// behind a link, so it is `$HOME`'s and read-only already.
///
/// Every existing component of the result was checked with `lstat` on the
/// way down, so it holds no symlink.
#[cfg(any(target_os = "linux", test))]
fn creation_path(home: &Path, rel: &Path, trees: &[PathBuf]) -> Result<Option<PathBuf>, String> {
    use std::path::Component;
    let mut cur = std::fs::canonicalize(home).map_err(|e| e.to_string())?;
    let mut todo: std::collections::VecDeque<PathBuf> = rel
        .components()
        .map(|c| PathBuf::from(c.as_os_str()))
        .collect();
    let mut followed = 0u32;
    while let Some(part) = todo.pop_front() {
        match part.components().next() {
            Some(Component::RootDir) => cur = PathBuf::from("/"),
            Some(Component::ParentDir) => {
                cur.pop();
            }
            Some(Component::Normal(name)) => {
                let next = cur.join(name);
                if !next.is_symlink() {
                    cur = next;
                    continue;
                }
                if followed > 0 && trees.iter().any(|t| next.starts_with(t)) {
                    return Err(format!(
                        "{} is a symlink inside a writable tree",
                        next.display()
                    ));
                }
                followed += 1;
                if followed > 40 {
                    return Err("too many levels of symbolic links".to_string());
                }
                let target = std::fs::read_link(&next).map_err(|e| e.to_string())?;
                for c in target.components().rev() {
                    todo.push_front(PathBuf::from(c.as_os_str()));
                }
            }
            _ => {}
        }
    }
    Ok((followed > 0).then_some(cur))
}

/// A `.git` directory, or one laid out like a gitdir (a bare repo, a
/// worktree's common dir).
#[cfg(any(target_os = "linux", test))]
fn is_gitdir(dir: &Path) -> bool {
    dir.file_name() == Some(std::ffi::OsStr::new(".git"))
        || (dir.join("HEAD").is_file() && dir.join("objects").is_dir())
}

/// Create `file` empty, and `dir`, its parent, first when given.
///
/// Every component is resolved with `RESOLVE_NO_SYMLINKS`, so a link swapped
/// into the path after [`creation_path`] checked it fails the call instead of
/// steering it. Kernels before 5.6 have no `openat2`, and there only the leaf
/// is guarded ([`create_empty_config_leaf_only`]).
#[cfg(target_os = "linux")]
fn create_empty_config(dir: Option<&Path>, file: &Path) -> std::io::Result<Vec<PathBuf>> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    let base = dir
        .unwrap_or(file)
        .parent()
        .ok_or(std::io::ErrorKind::InvalidInput)?;
    let parent = match openat2_no_symlinks(
        libc::AT_FDCWD,
        base,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        0,
    ) {
        Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => {
            return create_empty_config_leaf_only(dir, file);
        }
        r => r?,
    };
    let mut made = Vec::new();
    if let Some(d) = dir {
        let name = std::ffi::CString::new(d.file_name().unwrap_or_default().as_bytes())?;
        // SAFETY: `parent` is an open directory fd and `name` is NUL-terminated.
        if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o755) } == 0 {
            made.push(d.to_path_buf());
        } else {
            // EEXIST: an earlier file in the same directory created it. A
            // symlink there fails the `openat2` below.
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EEXIST) {
                return Err(e);
            }
        }
    }
    let rel = file.strip_prefix(base).map_err(std::io::Error::other)?;
    openat2_no_symlinks(
        parent.as_raw_fd(),
        rel,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0o644,
    )?;
    made.push(file.to_path_buf());
    Ok(made)
}

/// `openat2(2)` with `RESOLVE_NO_SYMLINKS`, which the `libc` crate has no
/// wrapper for.
#[cfg(target_os = "linux")]
pub(crate) fn openat2_no_symlinks(
    dirfd: libc::c_int,
    path: &Path,
    flags: libc::c_int,
    mode: u32,
) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: `open_how` is three integers, and all-zero is valid for each.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = u64::try_from(flags).map_err(std::io::Error::other)?;
    how.mode = u64::from(mode);
    how.resolve = libc::RESOLVE_NO_SYMLINKS;
    // SAFETY: `path` is NUL-terminated, `how` outlives the call, and the size
    // is that of the struct passed.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dirfd,
            path.as_ptr(),
            &raw const how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fd = libc::c_int::try_from(fd).map_err(std::io::Error::other)?;
    // SAFETY: the kernel just returned this fd and nothing else owns it.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

#[cfg(all(test, not(target_os = "linux")))]
fn create_empty_config(dir: Option<&Path>, file: &Path) -> std::io::Result<Vec<PathBuf>> {
    create_empty_config_leaf_only(dir, file)
}

/// The fallback without `openat2`: `create_new` is `O_CREAT|O_EXCL`, which
/// never follows a symlink at the leaf, and `O_NOFOLLOW` says so explicitly.
/// A directory above the leaf swapped for a link after [`creation_path`]
/// checked it is followed.
#[cfg(any(target_os = "linux", test))]
fn create_empty_config_leaf_only(dir: Option<&Path>, file: &Path) -> std::io::Result<Vec<PathBuf>> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut made = Vec::new();
    if let Some(d) = dir {
        match std::fs::create_dir(d) {
            Ok(()) => made.push(d.to_path_buf()),
            // An earlier file in the same directory created it.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && d.is_dir() => {}
            Err(e) => return Err(e),
        }
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(file)?;
    made.push(file.to_path_buf());
    Ok(made)
}

/// Every tree the sandbox makes writable, paired with a name for the error.
///
/// The `allow.write` grants include the ones `merge_tool_path_env_overrides`
/// derives from `CARGO_HOME` and friends, since that merge happens before
/// `prepare`. The home tool dirs are here because several of them (`~/.gradle`,
/// `~/.m2`, `~/.cache`) are writable by design, and an exec grant on one of them
/// would be the same write+exec pair by a different route — the route
/// `--allow-cache-exec` exists to handle deliberately.
fn writable_trees(config: &SandboxConfig) -> Vec<(PathBuf, &'static str)> {
    let mut trees = vec![(config.project_dir.to_path_buf(), "the project directory")];
    // Project-grade, so write+exec by design and never a tree an `allow.exec`
    // grant may overlap — the same rule the project directory carries.
    trees.extend(
        config
            .named_roots
            .iter()
            .map(|r| (r.clone(), "the named repository")),
    );
    trees.extend(
        config
            .extra_write
            .iter()
            .map(|w| (w.clone(), "the allow.write grant")),
    );
    match config.existing_home_tool_dirs {
        Some(dirs) => trees.extend(
            dirs.iter()
                .filter(|d| d.dir.write)
                .map(|d| (d.path.clone(), "the writable tool directory")),
        ),
        None => trees.extend(
            policy::HOME_TOOL_DIRS
                .iter()
                .filter(|d| d.write)
                .map(|d| (config.home_dir.join(d.path), "the writable tool directory")),
        ),
    }
    // The agent's own data dirs are writable by the same construction as the
    // tool dirs, and they were missing here: `~/.local/share/opencode`,
    // `~/.claude`, `~/.pi/agent` and friends are granted write by
    // `emit_home_access` and `generate_policy`, not by config, so an
    // `allow.exec` on an ancestor (`~/.local`, the pipx layout) passed
    // validation and then unioned with them under Landlock into exactly the
    // writable-and-executable tree this function exists to refuse. On macOS
    // `emit_exec_write_denies` runs last and takes the write back, so the same
    // config broke loudly there and silently held on Linux — the #207 shape.
    for dir in config.agent_dirs {
        if dir.write {
            trees.push((dir.path.clone(), "the writable agent directory"));
        }
        // A file-level write grant inside a read-only agent dir (OpenCode's
        // `auth.json`) is a writable path too, just a one-entry one.
        trees.extend(
            dir.write_files
                .iter()
                .map(|f| (dir.path.join(f), "the writable agent file")),
        );
    }
    if policy::cypress_runtime_intent(config.allow_cache_exec, config.allow_cache_exec_any) {
        trees.push((
            policy::cypress_app_data_dir_with_env(config.home_dir, config.copilot_cache_env),
            "the writable Cypress state directory",
        ));
    }
    // A worktree's or bare repo's real `.git` is granted write so git can
    // update refs and the index from inside the sandbox.
    if let Some(p) = config.git_common_dir {
        trees.push((p.to_path_buf(), "the git common directory"));
    }
    // Both backends grant a named root's separate git dir recursive write
    // (`emit_git_worktree`, `generate_policy`), so it is a writable tree too.
    trees.extend(
        config
            .named_root_git_dirs
            .iter()
            .map(|p| (p.clone(), NAMED_GIT_DIR_SOURCE)),
    );
    // The system temp dirs are made writable by the backends themselves, not by
    // config, which is why they were missing here (#299). An exec grant under
    // one is the same writable-plus-executable staging pair as a grant under
    // `~/.cache`, and the three code paths disagree about it today: on macOS
    // the grant wins (`emit_user_allows` runs after `emit_temp_rules`, and
    // last-match-wins), on Linux without bubblewrap it unions with the
    // always-writable `/tmp` rule into exactly the binary-drop pair this
    // function exists to refuse, and under bubblewrap the private `/tmp` tmpfs
    // hides it so the grant does nothing at all. Refusing is the one answer
    // that is the same on all three.
    trees.extend(
        SYSTEM_TEMP_DIRS
            .iter()
            .map(|d| (PathBuf::from(d), TEMP_DIR_SOURCE)),
    );
    // `/dev/shm` is the same class as `/tmp`: Landlock seeds it read+write for
    // POSIX shared memory, so an exec grant over it is the same binary-drop
    // pair. It is only reachable with `--no-bubblewrap` — bubblewrap's
    // `--dev /dev` replaces it with a fresh devtmpfs and the grant does nothing
    // at all — and refusing is the one answer that is identical in both modes.
    #[cfg(not(target_os = "macos"))]
    trees.push((PathBuf::from("/dev/shm"), SHM_SOURCE));
    trees
}

/// Every tree a session can write, for callers that need the answer **before**
/// a [`SandboxConfig`] exists.
///
/// `writable_trees` is the full version and runs at profile build time. The
/// proxy starts earlier than that and has to know the same thing: a domain list
/// file inside any of these is one the agent can rewrite between reloads
/// (#426). Kept next to `writable_trees` so the two cannot drift on the trees
/// that are writable by construction rather than by config — the system temp
/// dirs and `/dev/shm`, which no grant creates and none can withdraw.
#[must_use]
pub fn session_writable_roots(
    project_dir: &Path,
    named_roots: &[PathBuf],
    allow_write: &[PathBuf],
    scratch_bases: &[PathBuf],
) -> Vec<PathBuf> {
    let mut roots = vec![project_dir.to_path_buf()];
    roots.extend(named_roots.iter().cloned());
    roots.extend(allow_write.iter().cloned());
    roots.extend(scratch_bases.iter().cloned());
    roots.extend(always_writable_roots());
    #[cfg(not(target_os = "macos"))]
    roots.push(PathBuf::from("/tmp"));
    roots
}

/// The trees writable by construction rather than by config, for callers that
/// run before a [`SandboxConfig`] exists: the writable tool dirs (env-relocated
/// ones and their symlink targets included), the app dirs' write paths, the
/// Cypress state dir, the git common dir, and the system temp dirs. A
/// hook/MCP script reached through one of these keeps no exec-only grant
/// (`agent::drop_script_grants_under`); the agent could rewrite the link (#714).
///
/// A superset of what a given launch grants (Cypress and every app dir are
/// included unconditionally): over-including only drops a script grant.
#[must_use]
pub fn home_and_temp_writable_roots(
    home: &Path,
    tool_dirs: &[policy::ResolvedToolDir],
    git_common_dir: Option<&Path>,
) -> Vec<PathBuf> {
    // Vetted like the profile does: a refused target (`~/.cache -> $HOME`)
    // must not turn all of home into a "writable root" here.
    let mut roots: Vec<PathBuf> = policy::active_tool_dirs(home, Some(tool_dirs))
        .into_iter()
        .filter(|d| d.dir.write)
        .flat_map(|d| std::iter::once(d.path).chain(d.target))
        .collect();
    roots.extend(policy::app_dirs().iter().flat_map(|d| d.write_paths(home)));
    roots.push(policy::cypress_app_data_dir_with_env(home, &process_env));
    roots.extend(git_common_dir.map(Path::to_path_buf));
    roots.extend(always_writable_roots());
    roots
}

/// The system temp dirs and, off macOS, `/dev/shm`: writable with no grant
/// behind them. Shared by every writable-tree list so they cannot drift.
fn always_writable_roots() -> Vec<PathBuf> {
    let roots = SYSTEM_TEMP_DIRS.iter().map(PathBuf::from);
    #[cfg(not(target_os = "macos"))]
    let roots = roots.chain(std::iter::once(PathBuf::from("/dev/shm")));
    roots.collect()
}

/// Names the temp-dir collision in the refusal, and selects its remedy: a temp
/// dir is writable with no grant to withdraw, so "narrow one of the two" is not
/// advice a user can act on there.
const TEMP_DIR_SOURCE: &str = "the always-writable system temp dir";

/// Same idea for `/dev/shm`, which `--allow-tmp-exec` does not cover, so it
/// needs its own remedy rather than the temp dir's.
#[cfg(not(target_os = "macos"))]
const SHM_SOURCE: &str = "the always-writable shared-memory dir";

/// Temp roots the backends grant write on unconditionally: Landlock seeds a
/// read+write rule for `/tmp`, and the SBPL profile does the same for
/// `/private/tmp` and `/private/var/folders` (the canonical form of the macOS
/// `TMPDIR`). Grants reach [`validate_exec_grants`] canonicalized, so the
/// macOS entries are the `/private` forms.
#[cfg(target_os = "macos")]
const SYSTEM_TEMP_DIRS: &[&str] = &["/private/tmp", "/private/var/folders"];
#[cfg(not(target_os = "macos"))]
const SYSTEM_TEMP_DIRS: &[&str] = &["/tmp"];

/// Resolve the real `.git` directory of every writable granted path whose repo
/// data does NOT live at `<path>/.git` — a worktree, a bare repo, or a grant
/// that points *inside* a repo (#212).
///
/// The `<path>/.git/...` denies the backends emit unconditionally already cover
/// the ordinary case, so anything resolving to `<path>/.git` is dropped here.
/// A path that is not a repository at all resolves to `None` and is skipped —
/// a no-op, never an error.
///
/// This spawns `git rev-parse --git-common-dir` once per granted path, in the
/// PARENT process, with the granted repo's config in scope — so it routes
/// through the hardened invoker (`git::command`, #211) like every other
/// parent-side git invocation.
fn try_extra_git_dirs(
    roots: &[PathBuf],
    git_dir_of: fn(&Path) -> Result<Option<PathBuf>, String>,
) -> Result<Vec<PathBuf>, String> {
    let mut dirs = Vec::new();
    for root in roots {
        let Some(dir) = git_dir_of(root)? else {
            continue;
        };
        // Ordinary repo — already covered by the `<root>/.git` denies.
        if dir != root.join(".git") {
            dirs.push(dir);
        }
    }
    // The same repo can be granted twice, and two grants can share one `.git`
    // (two worktrees of one repo); duplicate denies are harmless but noisy.
    dirs.sort();
    dirs.dedup();
    Ok(dirs)
}

#[cfg(test)]
fn extra_git_dirs(roots: &[PathBuf]) -> Vec<PathBuf> {
    try_extra_git_dirs(roots, crate::discover::try_git_dir_of).expect("extra_git_dirs")
}

/// The real `.git` of every named root that does not keep it at `<root>/.git`.
///
/// The same resolution `try_extra_git_dirs` performs for write grants, exposed
/// because the answer is *granted* for a named root rather than only denied:
/// a linked worktree's objects and refs live in the main checkout's gitdir, and
/// without it `git` inside the named root fails with `not a git repository`.
/// Callers build the policy from it, so it is resolved once, parent-side,
/// through the hardened invoker, and only a directory git confirms is granted.
/// Fails closed if `git` times out on a root and git-free fallback finds no
/// gitdir.
pub fn named_root_git_dirs(roots: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    try_extra_git_dirs(roots, crate::discover::try_confirmed_git_dir_of)
}

/// The credential that stands in for the login Keychain this run, if any
/// (#242). `None` keeps the grant. Always `None` when
/// [`keychain_substitute_enabled`] is false. A failed or empty `gh auth token`
/// also yields `None`, so an existing user falls back to the grant.
///
/// `Agent::credential_outside_keychain_on` answers from what the parent already
/// has. This adds the Copilot case it cannot see (#277): a user signed in
/// through `gh` who exported nothing. cplt runs `gh auth token` (trusted path,
/// github.com pinned) and hands the result over as the first token var the
/// repo's `deny.env` does not strip.
pub fn keychain_substitute(
    agent: Agent,
    home: &Path,
    deny_env: &[String],
    setting: Option<bool>,
    writable: &[PathBuf],
) -> Option<crate::agent::KeychainSubstitute> {
    // Every stored-token lookup this process makes is checked against these.
    let _ = crate::discover::GH_LOOKUP_WRITABLE.set(writable.to_vec());
    if cfg!(target_os = "linux") {
        return secret_service_substitute(
            agent,
            home,
            deny_env,
            keychain_substitute_enabled(agent, setting),
            || {
                let hosts = exec::gh_hosts_yml()?;
                anchored_gh_login(&hosts, writable).unwrap_or_else(|()| {
                    let _ = SECRET_SERVICE_SKIP.set(SecretServiceSkip::GhHostsWritable(hosts));
                    None
                })
            },
            || {
                let found = crate::git::trusted_binary("secret-tool").is_some();
                if !found {
                    let _ = SECRET_SERVICE_SKIP.set(SecretServiceSkip::SecretToolMissing);
                }
                found
            },
            secret_tool_lookup,
        );
    }
    keychain_substitute_with(
        agent,
        home,
        deny_env,
        keychain_substitute_enabled(agent, setting),
        cfg!(target_os = "macos"),
        || {
            // Maintainer call: never switch identity silently. gh signed in as
            // someone other than Copilot's own login keeps the grant (#696).
            if agent == Agent::Copilot {
                // Fail closed (#1052, #1053): an agent-writable hosts.yml, or a
                // Keychain answer cplt cannot pin to one account, keeps the grant.
                let hosts = exec::gh_hosts_yml();
                if let Err(why) =
                    copilot_account_check(hosts.as_deref(), writable, copilot_keychain_acct)
                {
                    let _ = ACCOUNT_MISMATCH.set(why);
                    return None;
                }
            }
            exec::extract_gh_token()
        },
    )
}

/// gh is logged in on the host (its `hosts.yml` exists), so the sandbox will
/// carry its token for `gh` and OpenCode (#693, #695).
pub fn gh_configured() -> bool {
    exec::gh_hosts_yml().is_some_and(|p| exec::is_regular_file(&p))
}

/// Why the substitute was skipped for an account mismatch, for the launch
/// summary to say why the grant stayed.
pub static ACCOUNT_MISMATCH: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub(crate) const COPILOT_CONFIG_LIMIT: u64 = 64 * 1024;

/// Selected Copilot account from `~/.copilot/config.json`, shaped `<host>:<login>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopilotConfigAccount {
    /// Missing file or no stored Copilot account.
    None,
    /// Unambiguous `<host>:<login>` selection from `lastLoggedInUser` or a single `loggedInUsers` entry.
    Selected(String),
    /// Unreadable or non-regular file, malformed JSON, or ambiguous multi-account state.
    Ambiguous(String),
}

/// Read `~/.copilot/config.json` without following symlinks or blocking on a
/// planted FIFO (`untrusted::read_untrusted`), and resolve the active Copilot
/// `<host>:<login>` selection.
///
/// Because `~/.copilot` is writable inside the sandbox, callers must never use
/// this result to re-enable a sandbox grant such as `~/Library/Keychains`.
#[must_use]
pub fn copilot_config_account(home: &Path) -> CopilotConfigAccount {
    let path = home.join(".copilot/config.json");
    let text = match crate::untrusted::read_untrusted(&path, COPILOT_CONFIG_LIMIT) {
        Ok(Some(t)) => t,
        Ok(None) => {
            return CopilotConfigAccount::Ambiguous(
                "Copilot config.json is not a regular file or exceeds 64 KiB".to_string(),
            );
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return CopilotConfigAccount::None,
        Err(_) => {
            return CopilotConfigAccount::Ambiguous(
                "Copilot config.json could not be read".to_string(),
            );
        }
    };
    parse_copilot_config_account(&text)
}

/// Whether `~/.copilot/config.json` records a native Copilot login or an
/// ambiguous state that prevents falling back cleanly to `gh`.
#[must_use]
pub fn copilot_has_native_login(home: &Path) -> bool {
    !matches!(copilot_config_account(home), CopilotConfigAccount::None)
}

fn parse_copilot_user(v: &serde_json::Value) -> Option<String> {
    let raw_host = v.get("host")?.as_str()?;
    let raw_login = v.get("login")?.as_str()?;
    if raw_host.chars().any(char::is_control) || raw_login.chars().any(char::is_control) {
        return None;
    }
    let host = raw_host.trim().trim_end_matches('/');
    let login = raw_login.trim();
    (!host.is_empty() && !login.is_empty()).then(|| format!("{host}:{login}"))
}

fn parse_copilot_config_account(text: &str) -> CopilotConfigAccount {
    // Copilot 1.0.101 writes `//` comment lines above the JSON. Drop whole
    // comment lines only, so `//` inside values (https://) is untouched.
    let text: String = text
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return CopilotConfigAccount::Ambiguous("Copilot config.json is malformed".to_string());
    };
    let Some(obj) = v.as_object() else {
        return CopilotConfigAccount::Ambiguous("Copilot config.json is malformed".to_string());
    };
    let last = match obj.get("lastLoggedInUser") {
        None | Some(serde_json::Value::Null) => None,
        Some(u) => match parse_copilot_user(u) {
            Some(acct) => Some(acct),
            None => {
                return CopilotConfigAccount::Ambiguous(
                    "Copilot lastLoggedInUser is malformed".to_string(),
                );
            }
        },
    };
    let users = match obj.get("loggedInUsers") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(acct) = parse_copilot_user(item) else {
                    return CopilotConfigAccount::Ambiguous(
                        "Copilot loggedInUsers is malformed".to_string(),
                    );
                };
                out.push(acct);
            }
            out
        }
        Some(_) => {
            return CopilotConfigAccount::Ambiguous(
                "Copilot loggedInUsers is malformed".to_string(),
            );
        }
    };
    match last {
        Some(last) => {
            if !users.is_empty() && !users.iter().any(|u| u.eq_ignore_ascii_case(&last)) {
                CopilotConfigAccount::Ambiguous(format!(
                    "Copilot lastLoggedInUser ({last}) is not in loggedInUsers"
                ))
            } else {
                CopilotConfigAccount::Selected(last)
            }
        }
        None if users.is_empty() => CopilotConfigAccount::None,
        None => {
            if users.iter().all(|u| u.eq_ignore_ascii_case(&users[0])) {
                CopilotConfigAccount::Selected(users.into_iter().next().unwrap())
            } else {
                CopilotConfigAccount::Ambiguous(
                    "Copilot config.json has multiple loggedInUsers without lastLoggedInUser"
                        .to_string(),
                )
            }
        }
    }
}

/// gh's github.com login from `hosts`, only when the agent cannot have
/// written it: neither the path as named nor its real path inside a tree in
/// `writable`. `GH_CONFIG_DIR` or `XDG_CONFIG_HOME` can point gh into a
/// writable tree, and this login is the anchor that stops the sandboxed agent
/// from choosing whose stored token cplt reads (#787 review). `Err` is that
/// refusal; a path that does not resolve gives no login (fail closed). The
/// path is resolved once, and the check and the read both use that result.
fn anchored_gh_login(hosts: &Path, writable: &[PathBuf]) -> Result<Option<String>, ()> {
    let real = resolve_unwritable(hosts, writable)?;
    // A hard link inside a writable tree shares the inode: no path check sees it.
    if std::fs::symlink_metadata(&real).is_ok_and(|m| std::os::unix::fs::MetadataExt::nlink(&m) > 1)
    {
        return Err(());
    }
    let text = crate::untrusted::read_untrusted(&real, COPILOT_CONFIG_LIMIT);
    Ok(text.ok().flatten().as_deref().and_then(gh_login))
}

/// Resolve `path` one symlink hop at a time. `Err` when any path on the way
/// (the name, every ancestor, every hop and the hop's parent) lies in a tree
/// in `writable`, or the chain exceeds 40 links. Checking only the name and
/// the final target misses `/safe -> <writable>/hop -> /other`: the agent
/// re-points the hop to another account's config or a FIFO (#1080 review).
/// A missing tail is appended lexically, after its existing prefix resolved.
pub(crate) fn resolve_unwritable(path: &Path, writable: &[PathBuf]) -> Result<PathBuf, ()> {
    use std::path::Component;
    let inside = |p: &Path| hosts_agent_writable(p, p, writable);
    let mut todo: std::collections::VecDeque<std::ffi::OsString> =
        path.iter().map(ToOwned::to_owned).collect();
    let mut cur = PathBuf::new();
    let mut hops = 0;
    let mut missing = false;
    while let Some(part) = todo.pop_front() {
        match Path::new(&part).components().next() {
            Some(Component::RootDir | Component::Prefix(_)) => cur = PathBuf::from(&part),
            Some(Component::ParentDir) => {
                cur.pop();
                // `cur` held only resolved dirs before the missing name, so
                // its parent exists: resume checking links (#1080 review).
                missing = std::fs::symlink_metadata(&cur).is_err();
            }
            Some(Component::Normal(_)) => {
                let next = cur.join(&part);
                if inside(&next) {
                    return Err(());
                }
                if !missing {
                    match std::fs::symlink_metadata(&next) {
                        Ok(m) if m.file_type().is_symlink() => {
                            hops += 1;
                            let target = std::fs::read_link(&next).map_err(|_| ())?;
                            if hops > 40 {
                                return Err(());
                            }
                            for c in target.iter().rev() {
                                todo.push_front(c.to_owned());
                            }
                            continue;
                        }
                        Ok(_) => {}
                        Err(_) => missing = true,
                    }
                }
                cur = next;
            }
            _ => {}
        }
    }
    if inside(&cur) { Err(()) } else { Ok(cur) }
}

/// The agent could have written `hosts`: the path as named (a link the agent
/// could re-point) or `real`, where it resolved, lies in a tree in `writable`.
/// A dotfile-manager link to a tree the agent cannot write (stow, chezmoi,
/// home-manager) stays usable.
pub(crate) fn hosts_agent_writable(hosts: &Path, real: &Path, writable: &[PathBuf]) -> bool {
    use std::os::unix::fs::MetadataExt;
    let id = |m: std::fs::Metadata| (m.dev(), m.ino());
    // Identity, not spelling: on case-insensitive or normalising APFS
    // `<root>/PROJ` and an NFD name are the same dir as `<root>/Proj` (#1080).
    let roots: Vec<_> = writable
        .iter()
        .filter_map(|w| std::fs::metadata(w).ok().map(id))
        .collect();
    let inside = |p: &Path| {
        writable
            .iter()
            .any(|w| p.starts_with(w) || p.starts_with(canonical_prefix(w)))
            || std::fs::symlink_metadata(p).is_ok_and(|m| roots.contains(&id(m)))
            || p.ancestors()
                .skip(1)
                .any(|a| std::fs::metadata(a).is_ok_and(|m| roots.contains(&id(m))))
    };
    inside(hosts) || inside(real)
}

/// `p` with its longest existing prefix canonicalised and the missing tail
/// appended, so a not-yet-created root under `/tmp` still matches `/private/tmp`.
fn canonical_prefix(p: &Path) -> PathBuf {
    let mut tail = Vec::new();
    let mut a = p;
    loop {
        if let Ok(c) = std::fs::canonicalize(a) {
            return tail
                .iter()
                .rev()
                .fold(c, |c, t: &&std::ffi::OsStr| c.join(t));
        }
        match (a.parent(), a.file_name()) {
            (Some(parent), Some(name)) => {
                tail.push(name);
                a = parent;
            }
            _ => return p.to_path_buf(),
        }
    }
}

/// The github.com `user:` from gh's `hosts.yml`.
fn gh_login(hosts_yml: &str) -> Option<String> {
    let mut in_github = false;
    for line in hosts_yml.lines() {
        if !line.starts_with(' ') {
            in_github = line.trim_end() == "github.com:";
        } else if in_github
            && let Some(u) = line
                .strip_prefix("    user:")
                .or_else(|| line.strip_prefix("  user:"))
            && let Some(u) = Some(u.trim().trim_matches(['"', '\''])).filter(|u| !u.is_empty())
        {
            return Some(u.to_string());
        }
    }
    None
}

/// `Err(reason)` unless gh's login is anchored and matches Copilot's single
/// Keychain account. An agent-writable `hosts.yml` or an unreadable or
/// ambiguous Keychain answer fails closed (#1052, #1053).
fn copilot_account_check(
    hosts: Option<&Path>,
    writable: &[PathBuf],
    keychain: impl FnOnce() -> Result<Option<String>, String>,
) -> Result<(), String> {
    let gh = match hosts.map(|p| anchored_gh_login(p, writable)) {
        Some(Err(())) => return Err("gh's hosts.yml is writable from the sandbox".into()),
        gh => gh.and_then(Result::ok).flatten(),
    };
    let acct = keychain()?;
    account_mismatch(gh.as_deref(), acct.as_deref()).map_or(Ok(()), Err)
}

/// The `acct` attribute of Copilot CLI's own Keychain item (`copilot-cli`),
/// shaped `https://github.com:<login>`. Read on the host from item attributes
/// only (`dump-keychain` without `-d`), so the secret is never read and nothing
/// prompts. Unlike `~/.copilot/config.json`, the sandboxed agent cannot
/// rewrite this without the Keychain grant it is about to lose.
///
/// `Ok(None)` when there is no item. `Err` when `security` fails, outlives
/// 1 s, or there are items for several accounts: cplt cannot tell which one
/// Copilot uses, so the caller keeps the grant (#1053).
fn copilot_keychain_acct() -> Result<Option<String>, String> {
    copilot_keychain_acct_via(Path::new("/usr/bin/security"))
}

/// [`copilot_keychain_acct`] with the `security` binary named, so a test can
/// stub it.
fn copilot_keychain_acct_via(security: &Path) -> Result<Option<String>, String> {
    if !cfg!(target_os = "macos") {
        return Ok(None);
    }
    let mut cmd = crate::clean_env::helper_command(security);
    cmd.arg("dump-keychain");
    let out = exec::bounded_stdout(cmd, std::time::Duration::from_secs(1))
        .ok_or("`security dump-keychain` failed or did not answer within 1 s")?;
    copilot_keychain_accts(&String::from_utf8_lossy(&out))
}

const MULTIPLE_COPILOT_ACCOUNTS_PREFIX: &str = "the Keychain holds ";
const MULTIPLE_COPILOT_ACCOUNTS_SUFFIX: &str =
    " Copilot accounts and cplt cannot tell which one Copilot uses";

/// Whether a [`keychain_kept_reason`] string came from multiple `copilot-cli`
/// Keychain items, so `cplt doctor` can attach a targeted fix hint without
/// matching an unshared prose fragment.
#[must_use]
pub fn is_multiple_copilot_accounts_reason(why: &str) -> bool {
    why.strip_prefix(MULTIPLE_COPILOT_ACCOUNTS_PREFIX)
        .and_then(|rest| rest.split_once(MULTIPLE_COPILOT_ACCOUNTS_SUFFIX))
        .is_some_and(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The single Copilot account in `security dump-keychain` output.
fn copilot_keychain_accts(out: &str) -> Result<Option<String>, String> {
    let mut accts: Vec<String> = Vec::new();
    for item in out.split("keychain: ").skip(1) {
        // `security` prints a service in hex only when it is not plain ASCII,
        // so a hex `svce` is never `copilot-cli`: skip it.
        if !item
            .lines()
            .any(|l| l.trim() == "\"svce\"<blob>=\"copilot-cli\"")
        {
            continue;
        }
        let Some(a) = keychain_acct(item) else {
            return Err("the Keychain lists a Copilot item whose account cplt cannot parse".into());
        };
        if !accts.contains(&a) {
            accts.push(a);
        }
    }
    match accts.len() {
        0 | 1 => Ok(accts.pop()),
        n => Err(format!(
            "{MULTIPLE_COPILOT_ACCOUNTS_PREFIX}{n}{MULTIPLE_COPILOT_ACCOUNTS_SUFFIX}"
        )),
    }
}

/// The `"acct"<blob>="..."` value from `security find-generic-password` output.
fn keychain_acct(out: &str) -> Option<String> {
    out.lines().find_map(|l| {
        let v = l
            .trim()
            .strip_prefix("\"acct\"<blob>=\"")?
            .strip_suffix('"')?;
        (!v.chars().any(char::is_control)).then(|| v.to_string())
    })
}

/// `Some(reason)` when gh's github.com login differs from Copilot's Keychain
/// account (another user, an unknown gh login, or a non-github.com host such
/// as GitHub Enterprise), so the substitute must not switch identity. `None`
/// (proceed) on a match or when Copilot's account is unknown.
fn account_mismatch(gh: Option<&str>, copilot_acct: Option<&str>) -> Option<String> {
    let acct = copilot_acct?;
    let Some(gh) = gh else {
        return Some(match acct.strip_prefix("https://github.com:") {
            Some(cp) => format!("gh account is unknown, Copilot is {cp}"),
            None => format!(
                "gh uses github.com, Copilot is on {}",
                acct.rsplit_once(':').map_or(acct, |(h, _)| h)
            ),
        });
    };
    match acct.strip_prefix("https://github.com:") {
        Some(cp) if cp.eq_ignore_ascii_case(gh) => None,
        Some(cp) => Some(format!("gh is {gh}, Copilot is {cp}")),
        None => Some(format!(
            "gh is {gh} on github.com, Copilot is on {}",
            acct.rsplit_once(':').map_or(acct, |(h, _)| h)
        )),
    }
}

/// Why Copilot keeps the Keychain grant with the key on, so the launch summary
/// and `cplt doctor` give the same reason (#277). `None` when the key is off
/// or the agent is not Copilot. Read after [`keychain_substitute`] has run,
/// since it consults [`ACCOUNT_MISMATCH`].
#[must_use]
pub fn keychain_kept_reason(
    agent: Agent,
    setting: Option<bool>,
    deny_env: &[String],
) -> Option<String> {
    if agent != Agent::Copilot || !keychain_substitute_enabled(agent, setting) {
        return None;
    }
    let all_denied = agent
        .keychain_substitute_env_vars()
        .iter()
        .all(|v| deny_env.iter().any(|d| d == v));
    Some(if let Some(why) = ACCOUNT_MISMATCH.get() {
        format!("{why}: kept to avoid switching account")
    } else if all_denied {
        "no token: deny.env strips every token variable".to_string()
    } else {
        "no token: gh auth token failed, or gh is not in a trusted bin dir".to_string()
    })
}

/// `sandbox.keychain_substitute` as it applies to `agent`. Unset is on for
/// Copilot and Claude: Copilot's `gh auth token` path and Claude's
/// `CLAUDE_CODE_OAUTH_TOKEN` are proven, and both keep the grant when there is
/// no credential. Other agents stay opt-in, since a misjudged trade strands
/// them at a login they cannot reach from inside the sandbox.
#[must_use]
pub fn keychain_substitute_enabled(agent: Agent, setting: Option<bool>) -> bool {
    setting.unwrap_or(matches!(agent, Agent::Copilot | Agent::Claude))
}

/// `cplt check` advice for a Claude user on macOS who still gets the
/// whole-Keychain grant: mint a long-lived token so the grant can go (#695).
/// `None` when the key is off, for other agents, or when `has_token` (a
/// usable `CLAUDE_CODE_OAUTH_TOKEN` reaches the sandbox).
#[must_use]
pub fn claude_keychain_nudge(
    agent: Agent,
    setting: Option<bool>,
    has_token: bool,
    macos: bool,
) -> Option<&'static str> {
    (macos && agent == Agent::Claude && keychain_substitute_enabled(agent, setting) && !has_token)
        .then_some(
            "Claude can read login Keychain items whose ACL lets it. Run `claude setup-token` \
             and export the token as CLAUDE_CODE_OAUTH_TOKEN; cplt then drops the Keychain grant.",
        )
}

/// [`keychain_substitute`] with the platform and the `gh` call as parameters,
/// so tests can drive both without a host `gh`.
pub(crate) fn keychain_substitute_with(
    agent: Agent,
    home: &Path,
    deny_env: &[String],
    enabled: bool,
    macos: bool,
    extract: impl FnOnce() -> Option<String>,
) -> Option<crate::agent::KeychainSubstitute> {
    if let Some(found) = agent.credential_outside_keychain_on(home, deny_env, enabled, macos) {
        return Some(found);
    }
    if !enabled || !macos || agent != Agent::Copilot {
        return None;
    }
    let var = exec::GH_TOKEN_VARS
        .iter()
        .find(|v| !deny_env.iter().any(|d| d == *v))?;
    Some(crate::agent::KeychainSubstitute::GhToken {
        var,
        token: crate::agent::SecretToken::new(extract()?),
    })
}

/// Linux, Copilot only (#600): Copilot's own login from the Secret Service,
/// read on the host because the sandbox masks the session bus. Skipped when a
/// token variable already reaches Copilot (it wins over the keyring), when
/// `COPILOT_GITHUB_TOKEN` is denied, and when `~/.copilot/config.json` names no
/// single account or one that differs from gh's: that file is writable inside
/// the sandbox, so it must not pick another stored login. Any failure keeps
/// today's behaviour; `cplt doctor` names the fix.
pub(crate) fn secret_service_substitute(
    agent: Agent,
    home: &Path,
    deny_env: &[String],
    enabled: bool,
    gh: impl FnOnce() -> Option<String>,
    has_secret_tool: impl FnOnce() -> bool,
    lookup: impl FnOnce(&str) -> Option<String>,
) -> Option<crate::agent::KeychainSubstitute> {
    if !enabled || agent != Agent::Copilot {
        return None;
    }
    let permitted = |v: &&&str| !deny_env.iter().any(|d| d == **v);
    if !permitted(&&"COPILOT_GITHUB_TOKEN")
        || agent
            .keychain_substitute_env_vars()
            .iter()
            .filter(permitted)
            .any(|v| std::env::var(v).is_ok_and(|t| !t.trim().is_empty()))
    {
        return None;
    }
    let CopilotConfigAccount::Selected(acct) = copilot_config_account(home) else {
        return None;
    };
    // Before the gh comparison, so a Copilot-only login still hears it is missing (#901).
    if !has_secret_tool() {
        return None;
    }
    if account_mismatch(gh().as_deref(), Some(&acct)).is_some() {
        return None;
    }
    let token = lookup(&acct)?;
    let token = token.trim();
    (!token.is_empty() && !token.chars().any(char::is_control)).then(|| {
        crate::agent::KeychainSubstitute::SecretService(crate::agent::SecretToken::new(
            token.to_string(),
        ))
    })
}

/// A Linux keyring skip with a specific fix, recorded where it happens (like
/// [`SECRET_TOOL_TIMED_OUT`]) so the launch and `cplt doctor` name it without
/// probing again. Only reached once `~/.copilot/config.json` selects a login
/// and no token variable is set, so nobody else sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretServiceSkip {
    /// No `secret-tool` in a trusted bin dir.
    SecretToolMissing,
    /// gh's `hosts.yml` (named or real path) is in a tree the agent can write.
    GhHostsWritable(PathBuf),
}

impl SecretServiceSkip {
    /// The reason and its fix, paths in `~/` form.
    #[must_use]
    pub fn reason(&self, home: &Path) -> String {
        match self {
            Self::SecretToolMissing => "`secret-tool` is not installed in a trusted bin dir; \
                 install libsecret-tools (e.g. `sudo apt install libsecret-tools`)"
                .to_string(),
            Self::GhHostsWritable(p) => format!(
                "gh's login file {} is in a path the agent can write, so cplt does not trust \
                 the account it names; move gh's config out of the writable paths",
                crate::doctor::tilde(p, home)
            ),
        }
    }
}

/// Set by the first [`SecretServiceSkip`] of this run.
pub static SECRET_SERVICE_SKIP: std::sync::OnceLock<SecretServiceSkip> = std::sync::OnceLock::new();

/// Why [`secret_service_substitute`] gave no token, for `cplt doctor`. A
/// recorded [`SECRET_SERVICE_SKIP`] wins; otherwise only the skips decided
/// before the lookup are told apart and the rest is one bucket.
#[must_use]
pub fn secret_service_skip_reason(
    setting: Option<bool>,
    deny_env: &[String],
    home: &Path,
) -> String {
    if let Some(skip) = SECRET_SERVICE_SKIP.get() {
        return skip.reason(home);
    }
    if !keychain_substitute_enabled(Agent::Copilot, setting) {
        "sandbox.keychain_substitute is off, so no lookup ran".into()
    } else if deny_env.iter().any(|d| d == "COPILOT_GITHUB_TOKEN") {
        "deny.env strips COPILOT_GITHUB_TOKEN, so no lookup ran".into()
    } else {
        "no single account in ~/.copilot/config.json matching gh's github.com login (or gh \
         is not logged in), or the `secret-tool` lookup found nothing"
            .into()
    }
}

/// `secret-tool` arguments for Copilot's item: `service=copilot-cli`,
/// `username=<host>:<login>` (probed on Copilot 1.0.26 and 1.0.101, #600).
fn secret_tool_args(acct: &str) -> [&str; 5] {
    ["lookup", "service", "copilot-cli", "username", acct]
}

/// Set when the lookup hit its cap, so the launch can warn unless `--quiet`.
pub static SECRET_TOOL_TIMED_OUT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// One `secret-tool lookup` from a trusted bin dir, no shell, 1 s cap. A
/// locked keyring may wait on an unlock prompt; the cap kills it.
fn secret_tool_lookup(acct: &str) -> Option<String> {
    let Some(bin) = crate::git::trusted_binary("secret-tool") else {
        let _ = SECRET_SERVICE_SKIP.set(SecretServiceSkip::SecretToolMissing);
        return None;
    };
    #[allow(clippy::disallowed_methods)] // resolved into a trusted bin root
    let mut cmd = crate::clean_env::helper_command(bin);
    cmd.args(secret_tool_args(acct));
    let cap = std::time::Duration::from_secs(1);
    let start = std::time::Instant::now();
    let out = exec::bounded_stdout(cmd, cap);
    if out.is_none() && start.elapsed() >= cap {
        SECRET_TOOL_TIMED_OUT.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    String::from_utf8(out?).ok()
}

/// Human-readable representation of the sandbox policy.
///
/// On macOS, returns the SBPL profile text (useful for `--print-profile`).
/// On Linux, returns a formatted Landlock rule summary.
pub fn describe(sandbox: &PreparedSandbox) -> &str {
    &sandbox.profile_text
}

/// Verify the sandbox mechanism works on this system.
///
/// On macOS, runs `/usr/bin/true` inside `sandbox-exec`, with the profile
/// passed inline (`-p`), to confirm enforcement is active.
///
/// On Linux, this is a no-op (ABI checks happen during prepare).
pub fn preflight(sandbox: &PreparedSandbox) -> Result<(), String> {
    exec::preflight(sandbox)
}

/// Execute a command inside the sandbox, forwarding signals to the child.
///
/// Handles platform-specific sandbox setup internally:
/// - macOS: invokes `sandbox-exec` with the SBPL profile passed inline (`-p`)
/// - Linux: applies Landlock ruleset + seccomp filter via `pre_exec`
///
/// Environment handling is controlled by `extra_pass_env`, `inherit_env`,
/// and `disabled_categories` — see [`build_sandbox_env()`] for details.
/// `deny_env` contains additional env vars to strip (from repo config [deny] section).
/// `repo_dirs` are the validated `--repo-dir` roots — first-class repositories
/// alongside the launch one, whose identity the gh guard's scope set is built from.
/// `on_launch` runs after the launch-time notices and just before the spawn,
/// so a caller's banner follows them (#666). On the Bubblewrap path it runs once
/// the namespace helper confirms, so fallback warnings come first too.
#[allow(clippy::too_many_arguments)]
pub fn exec_sandboxed(
    sandbox: &PreparedSandbox,
    copilot_bin: &Path,
    copilot_args: &[String],
    launch_dir: &Path,
    repo_dirs: &[PathBuf],
    extra_pass_env: &[String],
    inherit_env: bool,
    disabled_categories: &[HardeningCategory],
    deny_env: &[String],
    gh_guard: &crate::config::GhGuardPolicy,
    git_guard: &crate::config::GitGuardPolicy,
    quiet: bool,
    on_launch: &dyn Fn(),
) -> u8 {
    if let Some(code) = exec::begin_launch() {
        return code;
    }
    exec::exec(
        sandbox,
        copilot_bin,
        copilot_args,
        launch_dir,
        repo_dirs,
        extra_pass_env,
        inherit_env,
        disabled_categories,
        deny_env,
        gh_guard,
        git_guard,
        quiet,
        on_launch,
    )
}

pub(crate) fn install_supervised_signal_forwarding() -> std::io::Result<()> {
    exec::install_supervised_signal_forwarding()
}

// ── Platform-specific prepare implementations ─────────────────

/// Builds outside cplt are kept apart from the sandbox, but not fully with
/// `allow_localhost_any`. Says so when a host Gradle daemon runs at launch;
/// `note` is added to the same warning.
fn host_gradle_warning(
    config: &SandboxConfig,
    dirs: &[PathBuf],
    note: impl FnOnce() -> String,
) -> Option<String> {
    // Under netns the sandbox has a loopback of its own (Linux only).
    if !config.allow_localhost_any || (cfg!(target_os = "linux") && config.netns) {
        return None;
    }
    let running = crate::gradle_init::running_daemons(dirs);
    if running.is_empty() {
        return None;
    }
    let mut versions: Vec<_> = running.into_iter().flatten().collect();
    let which = match versions.len() {
        0 => "",
        1 => " with that version",
        _ => " with each of those versions",
    };
    if versions.len() > 5 {
        versions.truncate(5);
        versions.push("...".into());
    }
    let versions = match versions.join(", ") {
        v if v.is_empty() => v,
        v => format!(" (Gradle {v})"),
    };
    Some(format!(
        "A Gradle daemon started outside cplt is running{versions}. With \
         allow_localhost_any on, builds outside cplt are not fully kept apart from the \
         sandbox. Run `gradle --stop`{which} outside cplt first.{}",
        note()
    ))
}

#[cfg(target_os = "macos")]
fn prepare_impl(
    config: &SandboxConfig,
    extra_git_dirs: &[PathBuf],
    pnpm_shadow_dir: Option<&Path>,
    inspect_only: bool,
    _create_mask_placeholder: bool,
    _canonical_grants: &[(PathBuf, PathBuf)],
    _base: &std::cell::OnceCell<LandlockPolicy>,
) -> Result<PreparedSandbox, String> {
    validate_config_paths(config)?;
    if !inspect_only {
        let dirs = policy::gradle_daemon_dirs(config.home_dir);
        if let Some(w) = host_gradle_warning(config, &dirs, String::new) {
            crate::ui::warn(&w);
        }
    }
    // Interpolated into the profile like every other path — same injection check.
    for p in extra_git_dirs {
        policy::validate_sbpl_path(p).map_err(|e| format!("Granted repo .git dir: {e}"))?;
    }
    let playwright_socket_dir =
        policy::playwright_runtime_intent(config.allow_cache_exec, config.allow_cache_exec_any)
            .then_some(config.playwright_socket_dir)
            .flatten();

    let profile_text = profile::generate_profile_with_playwright_socket_dir(
        config,
        extra_git_dirs,
        playwright_socket_dir,
    );

    let cplt_exec_denied = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .ok()
        .and_then(|exe| {
            policy::cplt_exe_no_exec_dir(
                &exe,
                config.home_dir,
                config.allow_cache_exec,
                config.allow_cache_exec_any,
                config.allow_tmp_exec,
            )
        });
    Ok(PreparedSandbox {
        project_dir: config.project_dir.to_path_buf(),
        home_dir: config.home_dir.to_path_buf(),
        profile_text,
        scratch_dir: config.scratch_dir.map(Path::to_path_buf),
        pnpm_shadow_dir: pnpm_shadow_dir.map(Path::to_path_buf),
        playwright_socket_dir: playwright_socket_dir.map(Path::to_path_buf),
        playwright_runtime: policy::playwright_runtime_intent(
            config.allow_cache_exec,
            config.allow_cache_exec_any,
        ),
        puppeteer_cache_exec: config
            .allow_cache_exec
            .iter()
            .any(|e| e == "ms-playwright" || e == "ms-playwright/puppeteer"),
        proxy_port: config.proxy_port,
        state_exposed: false,
        opencode_auth_refused: None,
        wsl_interop_hidden: false,
        placeholder_dirs: Vec::new(),
        agent: config.agent,
        allow_localhost: config.localhost_ports.to_vec(),
        allow_localhost_any: config.allow_localhost_any,
        npmrc_allowed: env::npmrc_explicitly_allowed(config.home_dir, config.extra_read),
        extra_deny: config.extra_deny.to_vec(),
        keychain_substitute: config.keychain_substitute.clone(),
        cplt_exec_denied,
        worktree_root: None,
        worktree_socket: None,
        mcp_socket: None,
        push_hint: None,
        open_url_hosts: Vec::new(),
        extra_env: Vec::new(),
        drop_user_env: Vec::new(),
        opencode_v2: false,
    })
}

/// The container-socket line for the launch banner and `cplt doctor` (#782):
/// which rootless and rootful sockets exist and whether the agent reaches
/// them. `blocked` answers per socket, from the masks actually emitted (or
/// ABI v9), so a mask bubblewrap dropped is never reported as present.
#[cfg(target_os = "linux")]
pub fn container_socket_line(
    home: &Path,
    allow_docker: bool,
    allow_rootless_docker: bool,
    blocked: &dyn Fn(&Path) -> bool,
) -> Option<String> {
    policy::container_socket_line(
        home,
        policy::current_uid(),
        policy::xdg_runtime_dir_env().as_deref(),
        policy::DockerAccess::from_flags(allow_docker, allow_rootless_docker),
        blocked,
    )
}

/// Report which of the three UNIX-socket regimes this run lands in.
///
/// Pathname UNIX sockets are the one part of the Linux policy where the
/// protection depends on *both* the kernel version and whether bubblewrap
/// wrapped the run, and the three outcomes are genuinely different:
///
/// | Kernel      | bwrap | Outcome                                          |
/// |-------------|-------|--------------------------------------------------|
/// | >= 7.1 (v9) | any   | `connect(2)` is kernel-mediated: only granted paths |
/// | < 7.1       | yes   | listed sockets are mount-masked; others reachable |
/// | < 7.1       | no    | no restriction at all                             |
///
/// Kernel 7.1 lands mid-2026, so the third row is the common case today and
/// the message must not pretend otherwise. This mirrors the style of the other
/// Linux enforceability notes above rather than adding a new surface.
#[cfg(target_os = "linux")]
fn report_unix_socket_regime(
    config: &SandboxConfig,
    masks: Option<&bubblewrap::DenyMasks>,
    socket_masks: usize,
) {
    use landlock::ABI;

    let bwrap_active = masks.is_some();
    let v9 = landlock_mod::check_availability().is_ok_and(|abi| abi >= ABI::V9);
    let blocked =
        |p: &Path| v9 || masks.is_some_and(|m| p.canonicalize().is_ok_and(|c| m.covers(&c)));
    let bus = env_bus_endpoints();
    if bus.other
        || (bus.abstract_socket && !landlock_mod::check_availability().is_ok_and(|a| a >= ABI::V6))
    {
        crate::ui::warn(
            "A D-Bus address in the environment names an endpoint that cannot be masked \
             (abstract socket below Landlock ABI v6, a non-unix transport, or a malformed \
             entry): the agent may reach that bus.",
        );
    }
    if let Some(line) = container_socket_line(
        config.home_dir,
        config.allow_docker,
        config.allow_rootless_docker,
        &blocked,
    ) {
        ui::info(&line);
    }
    if v9 {
        ui::info(
            "UNIX-socket connect is kernel-enforced (Landlock ABI v9+): the agent can \
             only reach sockets the policy grants.",
        );
    } else if let Some(n) = masks
        .map(bubblewrap::DenyMasks::socket_unmasked_count)
        .filter(|&n| n > 0)
    {
        // A present socket that got no mask (#805): say so, never "0 masked".
        crate::ui::warn(&format!(
            "UNIX-socket connect is NOT kernel-enforced (needs Landlock ABI v9 / kernel 7.1), \
             and {n} known escape socket(s) (D-Bus, systemd, WSL interop, container runtimes) could \
             not be masked{}: the agent can reach them.",
            masks
                .and_then(bubblewrap::DenyMasks::placeholder_error)
                .map(|e| format!(" ({e})"))
                .unwrap_or_default()
        ));
    } else if bwrap_active && socket_masks == 0 {
        // Only sockets that exist get a mask, so zero means none of the paths
        // this run would mask exist or are visible to this user (#805). Docker
        // sockets a docker key allows are not in that set; the container line
        // above reports them.
        ui::info(
            "UNIX-socket connect is NOT kernel-enforced (needs Landlock ABI v9 / kernel 7.1). \
             Bubblewrap masks no escape sockets: none of the ones it would mask (D-Bus, \
             systemd, WSL interop, container runtimes not allowed by a docker key) exist or are visible \
             to this user. Any other pathname socket on the host stays reachable.",
        );
    } else if bwrap_active {
        ui::info(&format!(
            "UNIX-socket connect is NOT kernel-enforced (needs Landlock ABI v9 / kernel 7.1). \
             Bubblewrap masks {socket_masks} known escape socket(s) (D-Bus, systemd, \
             WSL interop, container runtimes); any other pathname socket on the host stays reachable."
        ));
    } else {
        crate::ui::warn(&unix_sockets_unrestricted(
            bubblewrap::PROBE_FAILED.load(std::sync::atomic::Ordering::Relaxed),
        ));
    }
}

/// Why the MCP broker (#834) cannot serve a launch with `config`, or `None`.
///
/// The broker's point is that the agent cannot reach the server's credential.
/// On Linux that credential sits behind the D-Bus Secret Service, and below
/// Landlock ABI v9 only bubblewrap's bus masks keep the agent off the bus
/// (SECURITY.md, Linux limitation 3). So the broker runs only where the
/// launch's own wrapper builds and masks every bus endpoint that exists.
/// Probed with the launch's rules, as `cplt doctor` does.
#[cfg(target_os = "linux")]
pub fn mcp_broker_refusal(config: &SandboxConfig, create_mask_placeholder: bool) -> Option<String> {
    if let Some(why) = mcp_flag_conflict(config.allow_gpg_signing, config.allow_rootless_docker) {
        return Some(why);
    }
    let (wrapper, plan) = mcp_wrapper(config, create_mask_placeholder);
    mcp_refusal_text(
        wrapper,
        &plan.deny_masks,
        &plan.policy.fs_rules,
        &mcp_bus_endpoints(),
    )
}

/// Why the broker run's own Bubblewrap wrapper does not build here (bwrap
/// missing, turned off, or its probe with the launch's rules failing), or
/// `None` when it does. The re-check after a host fix.
#[cfg(target_os = "linux")]
#[must_use]
pub fn mcp_wrapper_error(config: &SandboxConfig) -> Option<String> {
    mcp_wrapper(config, true).0.err()
}

#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn mcp_wrapper_error(_: &SandboxConfig) -> Option<String> {
    None
}

#[cfg(target_os = "linux")]
fn mcp_wrapper(
    config: &SandboxConfig,
    create_mask_placeholder: bool,
) -> (Result<(), String>, BwrapPlan) {
    // Planned as the launch will be: with a broker socket, so with its masks.
    let probe_socket = Path::new("/tmp/cplt-mcp-probe/m");
    let config = &SandboxConfig {
        mcp_socket: Some(probe_socket),
        ..config.clone()
    };
    let base = std::cell::OnceCell::new();
    let grants = launch_grants(
        config,
        base.get_or_init(|| landlock_mod::generate_policy(config)),
    )
    .unwrap_or_default();
    let git_dirs = launch_git_dirs(config).unwrap_or_default();
    let plan = bwrap_plan(config, &git_dirs, &grants, &base, create_mask_placeholder);
    let wrapper = if config.use_bubblewrap == Some(false) {
        Err("it is turned off".to_string())
    } else if let Some(e) = &plan.refusal {
        Err(e.clone())
    } else {
        bubblewrap::build_wrapper(
            &plan.policy,
            bubblewrap::Overlays {
                read_only: &plan.ro_protect,
                pins: &plan.pins,
                host_run: &plan.host_run,
                mask_missing: &missing_dir_masks(config, true),
                rebind_writable: &host_persistence_exempt_grants(config),
            },
            &plan.deny_masks,
            false,
            config.netns,
        )
        .map(|_| ())
    };
    (wrapper, plan)
}

#[cfg(not(target_os = "linux"))]
pub fn mcp_broker_refusal(_: &SandboxConfig, _: bool) -> Option<String> {
    None
}

/// The refusal line for [`mcp_broker_refusal`] and the backstop in
/// `prepare`: `wrapper` is whether bubblewrap wraps the run.
#[cfg(target_os = "linux")]
fn mcp_refusal_text(
    wrapper: Result<(), String>,
    masks: &bubblewrap::DenyMasks,
    rules: &[landlock_mod::FsRule],
    bus: &BusEndpoints,
) -> Option<String> {
    const FIX: &str = "Run `cplt doctor`, or set sandbox.mcp_broker = false";
    if let Err(e) = wrapper {
        let fix = if bubblewrap::check_availability().is_none() {
            format!("Install it: {}.", crate::doctor::BWRAP_INSTALL_HINT)
        } else if let Some(fix) = crate::doctor::apparmor_fix() {
            fix
        } else {
            "Run `cplt doctor` to see what blocks it.".to_string()
        };
        return Some(format!(
            "the MCP broker needs Bubblewrap on Linux, and Bubblewrap is not usable ({}): \
             without its bus masks the agent could read the server's credential over D-Bus. \
             {fix}\nOr set sandbox.mcp_broker = false",
            strip_control(&e)
        ));
    }
    if bus.other {
        return Some(format!(
            "DBUS_SESSION_BUS_ADDRESS names a transport other than a unix socket, which \
             bubblewrap cannot mask. {FIX}"
        ));
    }
    if bus.abstract_socket
        && !landlock_mod::check_availability().is_ok_and(|abi| abi >= landlock::ABI::V6)
    {
        return Some(format!(
            "DBUS_SESSION_BUS_ADDRESS names an abstract socket, which only Landlock ABI v6 \
             (kernel 6.12) can keep from the agent. {FIX}"
        ));
    }
    let open: Vec<String> = bus
        .paths
        .iter()
        .filter(|p| {
            p.canonicalize()
                .is_ok_and(|c| !masks.covers(&c) && !hidden_by_private_mount(&c, rules))
        })
        .map(|p| strip_control(&p.display().to_string()))
        .collect();
    (!open.is_empty()).then(|| {
        format!(
            "the MCP broker needs Bubblewrap to hide every D-Bus endpoint, and {} is not \
             masked. {FIX}",
            open.join(", ")
        )
    })
}

/// `prepare`'s half of the broker's fail-closed rule: refuse unless
/// bubblewrap wraps the run with every bus endpoint hidden and the socket
/// itself unmasked, then make that bubblewrap strict, so a spawn-time
/// failure stops the run instead of falling back to Landlock alone.
#[cfg(target_os = "linux")]
fn mcp_backstop(
    socket: &Path,
    wrapper: Option<&mut bubblewrap::BubblewrapWrapper>,
    masks: &bubblewrap::DenyMasks,
    rules: &[landlock_mod::FsRule],
    bus: &BusEndpoints,
) -> Result<(), String> {
    let resolved = wrapper
        .as_ref()
        .map(|_| ())
        .ok_or_else(|| "it did not resolve".to_string());
    if let Some(e) = mcp_refusal_text(resolved, masks, rules, bus) {
        return Err(e);
    }
    // A user deny path over the socket would leave the shim nothing to
    // reach, silently.
    if masks.covers(socket) {
        return Err(format!(
            "a deny path masks the MCP broker socket {}; set sandbox.mcp_broker = false",
            socket.display()
        ));
    }
    if let Some(w) = wrapper {
        w.strict = true;
    }
    Ok(())
}

/// bwrap's own `--tmpfs /tmp`, `--dev` and `--proc` hide the host's copy of
/// a path under them, unless a grant there binds it back in (#838). Read-only
/// grants count: bwrap binds those under /tmp too (#299), and a read-only
/// bind does not stop `connect(2)`.
#[cfg(target_os = "linux")]
fn hidden_by_private_mount(path: &Path, rules: &[landlock_mod::FsRule]) -> bool {
    ["/tmp", "/dev", "/proc", "/sys"]
        .iter()
        .any(|m| path.starts_with(m))
        && !rules
            .iter()
            .filter(|r| r.path != Path::new("/tmp"))
            .any(|r| path.starts_with(&r.path))
}

/// `allow.exec` grants for Windows programs, which cannot start while
/// bubblewrap hides the WSL interop sockets (#1349).
///
/// shortcut: finds grants on `/mnt/<drive>` and `.exe` files, not a directory
/// elsewhere that holds one. Look inside when someone reports it.
#[cfg(any(target_os = "linux", test))]
fn windows_exec_grants_warning(exec: &[PathBuf], interop_hidden: bool) -> Option<String> {
    if !interop_hidden {
        return None;
    }
    let grants: Vec<String> = exec
        .iter()
        .filter(|p| {
            // The join makes a grant of the drive itself, `/mnt/c`, count.
            crate::agent::is_windows_interop_path(&p.join("x"))
                || p.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        })
        .map(|p| strip_control(&p.display().to_string()))
        .collect();
    (!grants.is_empty()).then(|| {
        format!(
            "allow.exec cannot start Windows programs in this run: {}. Bubblewrap hides the \
             WSL interop socket they need. Run them from a terminal outside cplt. See \
             docs/known-impacts.md.",
            grants.join(", ")
        )
    })
}

/// One warning per runtime dir whose MCP broker mask hides `allow.*` grants
/// (#1383).
#[cfg(target_os = "linux")]
fn broker_hidden_grants_warnings(
    grants: &[(&str, &[PathBuf])],
    runtime_dirs: &[PathBuf],
    masks: &bubblewrap::DenyMasks,
    broker_active: bool,
) -> Vec<String> {
    if !broker_active {
        return Vec::new();
    }
    let mut dirs: Vec<PathBuf> = runtime_dirs
        .iter()
        .map(|d| crate::config::canonicalize_deepest(d))
        .collect();
    dirs.sort();
    dirs.dedup();
    dirs.iter()
        .filter_map(|dir| {
            let hidden: Vec<String> = grants
                .iter()
                .flat_map(|(key, paths)| paths.iter().map(move |p| (key, p)))
                .filter(|(_, p)| masks.hides_grant(dir, &crate::config::canonicalize_deepest(p)))
                .map(|(key, p)| format!("{key} {}", strip_control(&p.display().to_string())))
                .collect();
            (!hidden.is_empty()).then(|| {
                format!(
                    "The MCP broker hides the runtime dir {} from the sandbox, so these grants \
                     have no effect inside it in this run: {}. To use them, pass \
                     --no-mcp-broker <id> for each brokered server, or set \
                     sandbox.mcp_broker = false.",
                    strip_control(&dir.display().to_string()),
                    hidden.join(", ")
                )
            })
        })
        .collect()
}

/// Env-derived text (paths, bwrap's error) without control characters, for
/// a line printed to the terminal.
#[cfg(any(target_os = "linux", test))]
fn strip_control(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// The broker hides the runtime dirs, where the gpg-agent and rootless
/// container sockets live, so a run asking for those keeps the flag and
/// goes without the broker (#838).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn mcp_flag_conflict(gpg: bool, rootless_docker: bool) -> Option<String> {
    let flags: Vec<&str> = [
        (gpg, "--allow-gpg-signing"),
        (rootless_docker, "--allow-rootless-docker"),
    ]
    .into_iter()
    .filter_map(|(on, f)| on.then_some(f))
    .collect();
    (!flags.is_empty()).then(|| {
        format!(
            "{} needs sockets in the runtime dir, which the MCP broker hides from the \
             sandbox. Keep the flag and pass --no-mcp-broker <id>, or drop the flag to use \
             the broker",
            flags.join(" and ")
        )
    })
}

/// Where a D-Bus bus can be reached, for the MCP broker's masks (#834).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Default, PartialEq, Eq)]
pub struct BusEndpoints {
    /// Masked whole: every runtime dir (the session bus, systemd, keyring
    /// sockets), `/run/dbus`, and each `unix:path=`/`unix:dir=` the session
    /// address names.
    pub paths: Vec<PathBuf>,
    /// `unix:abstract=` or `unix:tmpdir=` (abstract on Linux): no path to mask.
    abstract_socket: bool,
    /// A non-unix transport (tcp, ...).
    other: bool,
    /// A pathname the address names but bubblewrap cannot mask exactly
    /// (bad escape, not UTF-8).
    unmaskable_path: bool,
}

/// Under bubblewrap a bus socket that cannot be masked refuses the launch:
/// a warning would leave the bus reachable.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn bus_mask_refusal(bus: &BusEndpoints) -> Option<String> {
    bus.unmaskable_path.then(|| {
        "a D-Bus address in DBUS_SESSION_BUS_ADDRESS or DBUS_SYSTEM_BUS_ADDRESS names a \
         socket path Bubblewrap cannot mask (bad %XX escape or not UTF-8). Fix the address \
         or the socket path, or unset the variable."
            .to_string()
    })
}

#[cfg(target_os = "linux")]
fn mcp_bus_endpoints() -> BusEndpoints {
    let mut bus = std::env::var("DBUS_SESSION_BUS_ADDRESS")
        .map(|a| parse_dbus_address(&a))
        .unwrap_or_default();
    let mut paths = policy::linux_runtime_dirs(
        policy::current_uid(),
        policy::xdg_runtime_dir_env().as_deref(),
    );
    paths.push(PathBuf::from("/run/dbus"));
    paths.append(&mut bus.paths);
    bus.paths = paths;
    bus
}

/// Every bus the environment names (`DBUS_SESSION_BUS_ADDRESS`,
/// `DBUS_SYSTEM_BUS_ADDRESS`): a bus may listen anywhere, not only under the
/// runtime dir, so each pathname endpoint gets its own mask.
#[cfg(target_os = "linux")]
fn env_bus_endpoints() -> BusEndpoints {
    let mut out = BusEndpoints::default();
    for var in ["DBUS_SESSION_BUS_ADDRESS", "DBUS_SYSTEM_BUS_ADDRESS"] {
        if let Ok(a) = std::env::var(var) {
            let mut b = parse_dbus_address(&a);
            out.paths.append(&mut b.paths);
            out.abstract_socket |= b.abstract_socket;
            out.other |= b.other;
            out.unmaskable_path |= b.unmaskable_path;
        }
    }
    out
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// The endpoints in a D-Bus address list (`unix:path=/x;unix:abstract=y`).
pub fn parse_dbus_address(addr: &str) -> BusEndpoints {
    let mut out = BusEndpoints::default();
    for entry in addr.split(';').filter(|e| !e.trim().is_empty()) {
        let Some(keys) = entry.trim().strip_prefix("unix:") else {
            out.other = true;
            continue;
        };
        let mut known = false;
        for field in keys.split(',') {
            let Some((k, v)) = field.split_once('=') else {
                out.other = true;
                continue;
            };
            match k {
                // Fail closed: a path in a malformed entry is still masked.
                "path" | "dir" if !v.is_empty() => {
                    if let Some(p) = dbus_unescape(v) {
                        out.paths.push(PathBuf::from(p));
                        known = true;
                    } else {
                        // Bubblewrap takes UTF-8 arguments, so this one cannot be masked.
                        out.other = true;
                        out.unmaskable_path = true;
                    }
                }
                "abstract" | "tmpdir" => {
                    out.abstract_socket = true;
                    known = true;
                }
                // `$XDG_RUNTIME_DIR/bus`, already masked with the runtime dirs.
                "runtime" => known = true,
                "guid" => {}
                _ => out.other = true,
            }
        }
        // Nothing to mask, so report it rather than drop it.
        out.other |= !known;
    }
    out
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// D-Bus address values escape bytes as `%XX`. `None` for a bad escape or
/// bytes that are not UTF-8: the path cannot be named exactly.
fn dbus_unescape(v: &str) -> Option<String> {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            out.push(u8::from_str_radix(v.get(i + 1..i + 3)?, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The no-bubblewrap socket warning; `probe_failed` means bwrap is installed
/// but could not create its namespaces, so installing it is not the fix.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn unix_sockets_unrestricted(probe_failed: bool) -> String {
    format!(
        "UNIX sockets are NOT restricted in this run: Landlock cannot gate connect(2) \
         below ABI v9 (kernel 7.1) and Bubblewrap is not active, so nothing masks them. \
         An agent can reach the D-Bus session bus, a container daemon socket or, on WSL2, \
         the interop socket that starts Windows programs, and execute code outside the \
         sandbox. {}",
        if probe_failed {
            "Bubblewrap is installed but its probe failed; run `cplt doctor` for the user \
             namespace / AppArmor fix that closes the known paths."
        } else {
            "Install bubblewrap to close the known paths."
        }
    )
}

/// Every path the bubblewrap overlay must re-bind read-only.
///
/// Extracted from the Linux `prepare_impl` so the whole set is assertable in
/// one place. It was not, and it mattered: a mutation that deleted the Copilot
/// entry from the caller passed Linux CI green, because each helper had a test
/// and the wiring that consumes them had none.
/// The writable roots and git directories both bubblewrap path sets are keyed
/// on. Shared so `ro_protect_paths` and `pin_paths` cannot drift apart — a
/// gitdir missing from the pin set silently re-opens the rename walk-around
/// that the read-only binds depend on being closed.
#[cfg(any(target_os = "linux", test))]
fn git_roots<'a>(
    config: &'a SandboxConfig,
    extra_git_dirs: &'a [PathBuf],
) -> (Vec<&'a Path>, Vec<&'a Path>) {
    let mut write_roots: Vec<&Path> = vec![config.project_dir];
    write_roots.extend(config.named_roots.iter().map(PathBuf::as_path));
    write_roots.extend(config.extra_write.iter().map(PathBuf::as_path));
    let mut git_dirs: Vec<&Path> = config.git_common_dir.into_iter().collect();
    git_dirs.extend(extra_git_dirs.iter().map(PathBuf::as_path));
    (write_roots, git_dirs)
}

/// Every git directory (`<write_root>/.git` and `git_dirs`) for a launch.
#[cfg(any(target_os = "linux", test))]
fn all_git_dirs<'a>(write_roots: &'a [&'a Path], git_dirs: &'a [&'a Path]) -> Vec<PathBuf> {
    write_roots
        .iter()
        .map(|r| r.join(".git"))
        .chain(git_dirs.iter().map(|d| d.to_path_buf()))
        .collect()
}

/// The worktrees directory (`<gitdir>/worktrees`) and each linked worktree
/// directory (`<gitdir>/worktrees/<name>`) under `write_roots` and `git_dirs`
/// that must be rename-pinned when `allow_git_config_write` is false (#386).
#[cfg(any(target_os = "linux", test))]
fn linked_worktree_pin_paths(
    write_roots: &[&Path],
    git_dirs: &[&Path],
) -> Result<Vec<PathBuf>, String> {
    let mut pins = Vec::new();
    for dir in all_git_dirs(write_roots, git_dirs) {
        let linked = linked_worktree_dirs(&dir)?;
        if !linked.is_empty() {
            pins.push(dir.join("worktrees"));
        }
        pins.extend(linked);
    }
    Ok(pins)
}

/// Paths bind-mounted read-write onto themselves so they become mountpoints and
/// can no longer be renamed or removed. See `bubblewrap::rename_pin_paths`.
#[cfg(target_os = "linux")]
fn pin_paths(
    config: &SandboxConfig,
    extra_git_dirs: &[PathBuf],
    nested_repos: &[PathBuf],
) -> Result<Vec<PathBuf>, String> {
    let (mut write_roots, git_dirs) = git_roots(config, extra_git_dirs);
    // A nested repository is pinned exactly as a root is. Without this the
    // read-only binds on its `.git/hooks` and `.claude/settings.json` are
    // walk-aroundable by `mv .git g2 && mkdir .git`.
    write_roots.extend(nested_repos.iter().map(PathBuf::as_path));
    let mut pins = bubblewrap::rename_pin_paths(&write_roots, &git_dirs);
    // The dirs between a broad grant and a protected login or autostart path.
    pins.extend(host_persistence_pin_dirs(config));
    // The directories between a root and a `core.hooksPath` directory bound
    // in `ro_protect_paths` (`.husky` above `.husky/_`).
    pins.extend(repo_hooks_ancestors(config.repo_hooks_dirs, &write_roots));
    // The directories a git directory is reached through. A mount cannot pin a
    // symlink, so only real directories; see `git_dir_link_refusal`.
    pins.extend(
        git_dir_path_pins(config, extra_git_dirs)
            .into_iter()
            .filter(|p| p.symlink_metadata().is_ok_and(|m| m.is_dir())),
    );
    // #386: the ancestors of the `config.worktree` binds in `ro_protect_paths`.
    if !config.allow_git_config_write {
        pins.extend(linked_worktree_pin_paths(&write_roots, &git_dirs)?);
    }
    // GHSA-8qmv-wxp3-526v, Linux half. A read-only bind pins a path's content,
    // not its name: `~/.cache/copilot` sits inside the writable `~/.cache`
    // grant, so moving it aside left `pkg` writable under a name no bind
    // covered. Self-binding the parent makes it a mountpoint, and `rename`/
    // `rmdir` of a mountpoint return `EBUSY`. Derived from the read-only set
    // rather than spelled out, so a package dir added there cannot arrive
    // unpinned. Empty for every agent but Copilot.
    //
    // The first two entries are the fixed defaults, whose parents sit directly
    // in a writable grant. A directory a cache variable moved lies outside
    // every writable tree (`copilot_pkg_grants`), so it gets the same
    // "strictly inside the outermost writable tree" pins as a dotfiles
    // target: none today, and never a project or `allow.write` root.
    let copilot = copilot_ro_protect_paths(
        config.agent,
        config.home_dir,
        config.copilot_cache_env,
        &canonical_writable_trees(config),
    );
    let (defaults, moved) = copilot.split_at(copilot.len().min(2));
    pins.extend(
        defaults
            .iter()
            .filter_map(|p| p.parent().map(Path::to_path_buf)),
    );
    pins.extend(home_config_target_pins(config, moved));
    // GHSA-7mcc-xg5v-hv8v, Linux half — the same reasoning one class over, for
    // the exec-only agent grants the read-only overlay covers above.
    // OpenCode's `~/.cache/opencode/bin` is read-only bound, but its parent
    // sits in the writable `~/.cache` grant, so moving `~/.cache/opencode`
    // aside left `bin` writable under a name no bind covers. Derived from the
    // same filter as that overlay entry, so a future exec-only grant is pinned
    // with it. `~/.cache/opencode` itself stays writable.
    pins.extend(
        config
            .agent_dirs
            .iter()
            .filter(|d| !d.write && d.process_exec)
            .filter_map(|d| d.path.parent().map(Path::to_path_buf)),
    );
    // #524: the read-only bind on a dotfiles target pins its content, not
    // its name — `mv git git.old && mkdir git` would leave `~/.gitconfig`
    // resolving to a fresh, writable file. Same set as the macOS unlink denies.
    pins.extend(home_config_target_pins(
        config,
        &home_config_link_targets(config.home_dir),
    ));
    // #514: the read-only bind on the shim dir pins its content, not its
    // name, so `mv cplt cplt.old && mkdir -p cplt/bin` under a writable
    // ancestor would leave PATH naming a fresh, writable directory.
    pins.extend(home_config_target_pins(
        config,
        &shim_ro_protect_paths(config.home_dir)
            .into_iter()
            .map(|d| std::fs::canonicalize(&d).unwrap_or(d))
            .collect::<Vec<_>>(),
    ));
    pins.sort();
    pins.dedup();
    Ok(pins)
}

/// The refusal when `.git/config` must be read-only but bubblewrap does not
/// wrap the run (#386).
#[cfg(target_os = "linux")]
const GIT_CONFIG_NEEDS_BWRAP: &str = "sandbox.allow_git_config_write = false needs \
     Bubblewrap to make .git/config read-only, and Bubblewrap is not in use. Run \
     `cplt doctor` to see why, or run `cplt config set sandbox.allow_git_config_write \
     true` to let the agent write .git/config.";

/// The refusal when `.git/config` must be read-only and a symlink below a
/// writable root is on the way to the git directory: a mount cannot hold a
/// link in place, so the binds would protect a directory git no longer uses
/// once the link is replaced. With the key on, `.git/config` is writable
/// anyway and the launch goes on.
#[cfg(target_os = "linux")]
fn git_dir_link_refusal(config: &SandboxConfig) -> Option<String> {
    if config.allow_git_config_write || config.use_bubblewrap == Some(false) {
        return None;
    }
    let mut roots: Vec<&Path> = placeholder_roots(config);
    let entries = git_dir_entries(&roots);
    roots.extend(config.git_common_dir);
    let link = entries
        .into_iter()
        .find(|e| e.is_symlink() && roots.iter().any(|r| e.starts_with(r) && e != r))?;
    let shown = |p: &Path| crate::audit::escape_path(&p.to_string_lossy());
    let fix = if link.ends_with(".git") {
        format!(
            "Replace the link with a regular file named .git that holds the line \
             `gitdir: {}`.",
            shown(&crate::config::canonicalize_deepest(&link))
        )
    } else {
        format!(
            "Change the .git file (or the commondir file in the git directory) to name \
             the real path, which goes through {}, or replace the link with that \
             directory.",
            shown(&crate::config::canonicalize_deepest(&link))
        )
    };
    Some(format!(
        "{} is a symbolic link on the way to a git directory. Bubblewrap cannot keep a \
         link in place, so it cannot make the git config behind it read-only as \
         sandbox.allow_git_config_write = false asks. {fix} To start without this \
         protection, run `cplt config set sandbox.allow_git_config_write true`.",
        shown(&link)
    ))
}

/// Open `dir` with no symlink followed below the outermost of `roots` that
/// holds it. The way to that root is outside what a session can write.
#[cfg(target_os = "linux")]
fn open_below_root(dir: &Path, roots: &[&Path]) -> std::io::Result<std::os::fd::OwnedFd> {
    let root = roots
        .iter()
        .filter(|r| dir.starts_with(r))
        .min_by_key(|r| r.components().count())
        .ok_or(std::io::ErrorKind::InvalidInput)?;
    let below = dir.strip_prefix(root).unwrap_or(Path::new(""));
    landlock_mod::open_no_symlinks_walk(&root.canonicalize()?.join(below))
}

/// Why a new `commondir` in `git_dir`, a repository's main git directory, would
/// change how git treats that repository, or `None` when it would not.
///
/// While the file exists git ignores `core.bare` and `core.worktree` in the
/// `config` beside it, and the reftable ref storage takes the directory for a
/// linked worktree and cannot commit. git reads the values here, included files
/// too. It exits 1 for a missing key and also for a file it cannot open, where
/// only the message on stderr tells them apart. It runs from `/`, so that git
/// does not open the repository itself and stop at a setting it has.
#[cfg(any(target_os = "linux", test))]
fn commondir_changes_git(git_dir: &Path) -> Option<&'static str> {
    const UNREADABLE: &str = "git could not read its config";
    let config = git_dir.join("config");
    let Some(config) = config.to_str() else {
        return Some(UNREADABLE);
    };
    let get = |ty: &str, key: &str| {
        let args = ["config", "--file", config, "--includes", ty, "--get", key];
        match crate::git::try_output(Path::new("/"), &args) {
            Ok(out) if out.stderr.is_empty() && matches!(out.status.code(), Some(0 | 1)) => {
                let value = String::from_utf8_lossy(&out.stdout).trim_end().to_string();
                Ok(out.status.success().then_some(value))
            }
            _ => Err(UNREADABLE),
        }
    };
    let reason = || {
        if get("--type=bool", "core.bare")?.is_some_and(|v| v != "false") {
            return Ok(Some("its config sets core.bare = true"));
        }
        if get("--no-type", "core.worktree")?.is_some() {
            return Ok(Some("its config sets core.worktree"));
        }
        if get("--no-type", "extensions.refStorage")?.is_some_and(|v| v != "files") {
            return Ok(Some("its config sets extensions.refStorage"));
        }
        Ok(None)
    };
    reason().unwrap_or_else(Some)
}

/// Create the missing `commondir` of every git directory this launch protects,
/// and return what was made, or with `inspect_only`, what a launch would make.
///
/// git takes `hooks` and `config` from the directory `commondir` names, so with
/// `sandbox.allow_git_config_write = false` it is bound read-only like them,
/// and a bind needs a file. The content is what git assumes without one: `.`,
/// the directory itself, or `../..` for a linked worktree. An empty file or a
/// `/dev/null` mask would make every git command fail. Where the file would
/// change the repository ([`commondir_changes_git`]) none is made: the launch
/// warns and goes on without that bind.
///
/// The file stays: another session may have it mounted, and removing it on the
/// host would drop that session's bind.
#[cfg(target_os = "linux")]
fn create_missing_commondir(
    config: &SandboxConfig,
    extra_git_dirs: &[PathBuf],
    nested_repos: &[PathBuf],
    inspect_only: bool,
) -> Result<Vec<PathBuf>, String> {
    use std::io::Write as _;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let (mut made, mut left_out) = (Vec::new(), Vec::new());
    if config.allow_git_config_write {
        return Ok(made);
    }
    let (mut write_roots, git_dirs) = git_roots(config, extra_git_dirs);
    write_roots.extend(nested_repos.iter().map(PathBuf::as_path));
    let main = all_git_dirs(&write_roots, &git_dirs);
    let mut linked = Vec::new();
    for dir in &main {
        linked.extend(linked_worktree_dirs(dir)?);
    }
    let roots: Vec<&Path> = write_roots.iter().chain(&git_dirs).copied().collect();
    for (dir, is_linked) in main
        .iter()
        .map(|d| (d.clone(), crate::discover::worktree_main(d).is_some()))
        .chain(linked.into_iter().map(|d| (d, true)))
    {
        let file = dir.join("commondir");
        let Ok(meta) = dir.symlink_metadata() else {
            continue;
        };
        if !meta.is_dir()
            || made.contains(&file)
            || left_out.contains(&file)
            || file.symlink_metadata().is_ok()
        {
            continue;
        }
        if let Some(why) = (!is_linked).then(|| commondir_changes_git(&dir)).flatten() {
            ui::warn(&format!(
                "commondir in the git directory {} is not held this session: {why}, and \
                 creating the file could change how git treats the repository. The agent \
                 can create it, and git then takes hooks and config from the directory it \
                 names.",
                crate::audit::escape_path(&dir.to_string_lossy())
            ));
            left_out.push(file);
            continue;
        }
        if inspect_only {
            made.push(file);
            continue;
        }
        // Written beside it and moved into place, so git on the host never
        // reads a partial file, and never over one that appeared meanwhile.
        let mut mine = true;
        let result = open_below_root(&dir, &roots).and_then(|opened| {
            let opened = std::fs::File::from(opened);
            mine = opened.metadata()?.uid() == unsafe { libc::getuid() };
            let held = PathBuf::from(format!("/proc/self/fd/{}", opened.as_raw_fd()));
            let mut tmp = tempfile::Builder::new()
                .prefix(".cplt-commondir-")
                .permissions(std::fs::Permissions::from_mode(0o666))
                .tempfile_in(&held)?;
            tmp.write_all(if is_linked { b"../..\n" } else { b".\n" })?;
            tmp.persist_noclobber(held.join("commondir"))
                .map_err(|e| e.error)
        });
        match result {
            Ok(_) => made.push(file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => made.push(file),
            // Nothing in the session can create it either.
            Err(e) if e.kind() == std::io::ErrorKind::ReadOnlyFilesystem => {}
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && !mine => {}
            Err(e) => {
                return Err(format!(
                    "could not create {}: {e}. git reads it to find its hooks and config, and \
                     sandbox.allow_git_config_write = false keeps it read-only, which needs \
                     the file to exist. Make that directory writable for you, then launch \
                     again.",
                    crate::audit::escape_path(&file.to_string_lossy())
                ));
            }
        }
    }
    if !inspect_only && !made.is_empty() {
        let list: Vec<String> = made
            .iter()
            .map(|p| crate::audit::escape_path(&p.to_string_lossy()))
            .collect();
        ui::info(&format!(
            "Created {} so Bubblewrap can bind it read-only. It names the directory git \
             already uses. While the file exists, git ignores core.bare and core.worktree \
             in the config beside it. Delete it before you set one of those, when no cplt \
             session runs.",
            list.join(", ")
        ));
    }
    Ok(made)
}

/// `<gitdir>/worktrees/<name>` for each linked worktree (#386). Its
/// `config.worktree` is bound read-only, and both it and `worktrees/` are
/// rename-pinned so `mv .git/worktrees/wt …` cannot walk around the bind.
/// Kept here rather than as a `PROTECTED_IN_GITDIR` row because it applies
/// only with `sandbox.allow_git_config_write = false`; macOS already denies it.
///
/// A list that cannot be read is a refusal, not an empty list: the binds would
/// leave out worktrees that are there. No `worktrees`, or a `.git` file, which
/// holds none, is empty.
#[cfg(any(target_os = "linux", test))]
fn linked_worktree_dirs(git_dir: &Path) -> Result<Vec<PathBuf>, String> {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    let dir = git_dir.join("worktrees");
    let list = std::fs::read_dir(&dir).and_then(|it| it.map(|e| Ok(e?.path())).collect());
    match list {
        Err(e) if matches!(e.kind(), NotFound | NotADirectory) => Ok(Vec::new()),
        Err(e) => Err(format!(
            "could not list {}: {e}. sandbox.allow_git_config_write = false keeps the git \
             config of every linked worktree read-only, which needs that list. Make the \
             directory yours to read (`chmod u+rwx` on it), then launch again.",
            crate::audit::escape_path(&dir.to_string_lossy())
        )),
        Ok(list) => Ok(list),
    }
}

#[cfg(target_os = "linux")]
fn ro_protect_paths(
    config: &SandboxConfig,
    extra_git_dirs: &[PathBuf],
    nested_repos: &[PathBuf],
) -> Result<Vec<PathBuf>, String> {
    let mut ro_protect = host_run_paths(config, extra_git_dirs, nested_repos)?;
    agent_and_tool_ro_paths(config, &mut ro_protect);
    ro_protect.sort();
    ro_protect.dedup();
    Ok(ro_protect)
}

/// The part of [`ro_protect_paths`] whose contents git or an agent runs on the
/// host from a repository: git persistence paths and `.git/config`. A symlink
/// at or above one of these refuses the launch
/// (`bubblewrap::symlinked_overlays`).
#[cfg(target_os = "linux")]
fn host_run_paths(
    config: &SandboxConfig,
    extra_git_dirs: &[PathBuf],
    nested_repos: &[PathBuf],
) -> Result<Vec<PathBuf>, String> {
    // Finding 1: Landlock cannot deny subpaths inside the writable project tree,
    // so the project's .git/hooks (and other git-persistence files) stay
    // writable — a persistence-escape vector. When Bubblewrap is active we
    // re-bind those pre-existing paths read-only to restore macOS parity. In a
    // git worktree the real hooks live under the shared git_common_dir (which
    // the sandbox grants write access to), so pass it through to cover them too.
    //
    // #212: every writable granted path is a candidate too — a sibling repo's
    // .git/hooks was fully writable before, and hooks run unsandboxed.
    let (mut write_roots, git_dirs) = git_roots(config, extra_git_dirs);
    // Nested repositories are ordinary roots to this table: macOS matches them
    // with an any-depth regex, and bubblewrap needs the paths named.
    write_roots.extend(nested_repos.iter().map(PathBuf::as_path));
    let mut ro_protect = bubblewrap::git_persistence_paths(&write_roots, &git_dirs);
    // A `core.hooksPath` directory replaces `.git/hooks`, so it is bound
    // read-only like it. Only one that exists at launch can be bound.
    ro_protect.extend(
        config
            .repo_hooks_dirs
            .iter()
            .filter(|d| d.is_dir())
            .cloned(),
    );
    // #386: `.git/config` read-only, as on macOS, unless the user opted in.
    // git writes `config.lock` beside it and renames it over; the rename onto
    // a bind fails with EBUSY and git removes the lock itself, so no stale
    // lock is left. Missing paths are skipped like every other entry.
    //
    // Also bound: a `.git` gitdir pointer file (a worktree or `--separate-git-dir`
    // checkout), which would otherwise repoint the repository at a gitdir the
    // agent wrote, and every `config.worktree`, which git reads with
    // `extensions.worktreeConfig`. Only files that exist at launch are covered
    // here; with `sandbox.mask_missing_deny_paths` on and `extensions.worktreeConfig`
    // enabled in the gitdir's `config`, [`missing_dir_masks`] masks missing
    // `config.worktree` candidates with `/dev/null`.
    if !config.allow_git_config_write {
        for root in &write_roots {
            let dot_git = root.join(".git");
            if dot_git.is_file() {
                ro_protect.push(dot_git);
            }
        }
        for dir in all_git_dirs(&write_roots, &git_dirs) {
            ro_protect.push(dir.join("config"));
            ro_protect.push(dir.join("config.worktree"));
            // Names the directory git takes `hooks` and `config` from. A
            // missing one is created first (`create_missing_commondir`).
            ro_protect.push(dir.join("commondir"));
            ro_protect.extend(
                linked_worktree_dirs(&dir)?
                    .into_iter()
                    .flat_map(|w| [w.join("config.worktree"), w.join("commondir")]),
            );
        }
        ro_protect.sort();
        ro_protect.dedup();
    }
    Ok(ro_protect)
}

/// The agent's [`host_persistence_paths_with`] entries to bind or mask.
///
/// A link to another entry is left out: that entry gets its own bind, and
/// `check_link_target` refuses a launch when a linked overlay ends inside a
/// writable grant. Antigravity leaves such a link, `antigravity-cli/plugins` to
/// `config/plugins`, when it moves its plugins.
///
/// [`host_persistence_paths_with`]: crate::agent::Agent::host_persistence_paths_with
#[cfg(any(target_os = "linux", test))]
fn agent_persistence_binds(config: &SandboxConfig) -> Vec<PathBuf> {
    let paths = config.agent.host_persistence_paths_with(
        config.agent_dirs,
        config.allow_copilot_host_persistence,
        config.persistence_skip,
    );
    let resolve = |p: &Path| crate::config::canonicalize_deepest(p);
    // Real entries only, so two links to one place are not both left out.
    let real: Vec<PathBuf> = paths
        .iter()
        .filter(|p| !p.is_symlink())
        .map(|p| resolve(p))
        .collect();
    paths
        .into_iter()
        .filter(|p| !(p.is_symlink() && real.contains(&resolve(p))))
        .collect()
}

/// The agent-config and tool-dir part of [`ro_protect_paths`].
#[cfg(target_os = "linux")]
fn agent_and_tool_ro_paths(config: &SandboxConfig, ro_protect: &mut Vec<PathBuf>) {
    // #237: same class, different tree — the agent's own config dir is granted
    // writable, and some files in it auto-execute on the host the next time the
    // agent runs outside cplt (Claude hooks, Pi extensions). macOS
    // emits these as SBPL write-denies; Landlock cannot carve a sub-deny out of
    // an allowed tree, so the bwrap read-only overlay is the only mechanism here
    // — WITHOUT bwrap this is unenforced on Linux.
    //
    // A path that does not exist cannot be `--ro-bind`ed (bwrap needs a
    // source). `extensions/` or `~/.copilot/agents/` often does not exist yet,
    // so for an unset `sandbox.mask_missing_deny_paths` (existing configs) that
    // deny is nominal: the agent can create the directory and a later host
    // session loads it. With the key on (new configs), [`missing_dir_masks`]
    // hands the directory entries to `build_bwrap_args`, which mounts an empty
    // read-only tmpfs there: `mkdir` fails with EEXIST and a write inside with
    // EROFS. The agent sees an empty directory instead of none, and bwrap
    // leaves the empty mountpoint directory on the host. Missing
    // `config.worktree` files (when `extensions.worktreeConfig` is set and
    // `allow_git_config_write` is false) are masked the same way with
    // `--ro-bind /dev/null <path>`. Still open: a missing agent config *file*
    // entry (`settings.json`, `hooks.json`), which would need a placeholder
    // file that the agent then reads as an empty config, and a path whose
    // parent is missing (see `is_absent_under_real_dir`; the launch warns).
    // SECURITY.md.
    ro_protect.extend(agent_persistence_binds(config));

    // H-13/H-05: an agent's exec-only grant that sits inside a writable tree.
    // macOS denies the write for exactly these dirs in
    // `emit_host_persistence_denies` (the `exec_only` chain at the tail of the
    // profile); this is that rule's Linux half. The write comes from an
    // ancestor Landlock cannot subtract, so the bwrap bind is the only
    // mechanism — and, as everywhere in this list, WITHOUT bwrap it is absent.
    //
    // OpenCode's `~/.cache/opencode/bin` is the entry that needs it: the
    // writable ancestor is `~/.cache` from HOME_TOOL_DIRS, granted to every
    // agent, so narrowing OpenCode's own cache grant would take nothing away —
    // the same shape as `~/.cache/copilot/pkg` below.
    //
    // For Pi this bind IS the control, not belt-and-braces — the comment here
    // said the opposite until #449. Pi's root carries a create-only grant so it
    // can take its trust lock, and `MakeDir | RemoveDir` on a parent is
    // sufficient for a *same-directory* rename (Landlock does not require
    // `Refer` for one). So `mv bin bin.old; mv tmp bin` is permitted by the
    // ruleset alone; what stops it is that this bind makes `bin/` a mountpoint,
    // and rename of a mountpoint is `EBUSY`. Measured, not argued: removing
    // this extend makes `pi_trust_lock_works_under_bwrap_and_bin_cannot_be_renamed`
    // fail with the rename succeeding.
    //
    // Which is also why the create-only grant is withheld on Linux when
    // bubblewrap is unavailable: without this bind there is nothing left.
    ro_protect.extend(
        config
            .agent_dirs
            .iter()
            .filter(|d| !d.write && d.process_exec)
            .map(|d| d.path.clone()),
    );

    // #238: mise's `shims/` and `installs/` are PATH-resolved binary drop
    // points sitting inside the mise data dir, which stays writable for the
    // rest of mise's state. The other PATH-resolved dirs (~/.bun/bin,
    // ~/.deno/bin, $PNPM_HOME) need nothing here: HOME_TOOL_DIRS grants write
    // to their sibling caches rather than to the parent, so Landlock enforces
    // them on its own, with or without bwrap. Same "must already exist" caveat
    // as everything else in this list.
    ro_protect.extend(mise_ro_protect_paths(config.home_dir));

    // #514: cplt's own PATH shims, when the user opted in. Same class as the
    // mise shims above: what the user's next unsandboxed launch runs.
    ro_protect.extend(shim_ro_protect_paths(config.home_dir));

    // sandbox.readonly_host_tool_paths: their parent tool dirs stay writable,
    // so only the bind can take the write back. Missing paths are skipped.
    ro_protect.extend(host_tool_ro_overlays(
        config.home_dir,
        config.readonly_host_tool_paths,
    ));

    // #328: Copilot's package dirs. macOS write-denies both in the profile;
    // Landlock cannot — `~/.copilot` is granted write wholesale, and
    // `~/.cache/copilot/pkg`'s execute rule unions with the `~/.cache` write
    // grant from HOME_TOOL_DIRS, leaving the SEA runtime writable AND
    // executable. Only the bwrap overlay can take the write back. Empty for
    // every other agent.
    ro_protect.extend(copilot_ro_protect_paths(
        config.agent,
        config.home_dir,
        config.copilot_cache_env,
        &canonical_writable_trees(config),
    ));

    // #524: a dotfiles-managed `~/.gitconfig` resolves to its target, and the
    // target can sit inside the writable project. Landlock follows the link
    // for the read grant and cannot subtract the write the project grant
    // gives, so this bind is the only thing keeping the config read-only —
    // and without bwrap nothing does (`prepare_impl` warns at launch).
    ro_protect.extend(home_config_link_targets(config.home_dir));

    // Host login and autostart files: Landlock cannot subtract them from a
    // user `allow.write` on `~` or `~/.config`, so the bind is the control.
    // Without bwrap nothing applies. Missing ones too: `build_bwrap_args`
    // binds what exists when it runs, and the probe launch can create a
    // masked path's mountpoint first.
    ro_protect.extend(host_persistence_protect_paths(config));
    // Their `.zwc` and `.zcompdump*` siblings, those that exist: bwrap takes
    // no patterns, so one created later is a stated gap (SECURITY.md).
    for dir in host_persistence_zsh_dirs(config) {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        ro_protect.extend(
            entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| is_zsh_sibling(p)),
        );
    }
}

#[cfg(any(target_os = "linux", test))]
use policy::is_zsh_sibling;

/// Launch warnings for the credential entries a symlink moves into a grant
/// and no mount mask covers (#551): which entry, where it resolves, which
/// grant. `masks` is `None` when bubblewrap is not active, and then every
/// link is exposed: Landlock cannot deny inside a grant.
#[cfg(target_os = "linux")]
fn unmasked_credential_warnings(
    links: &[landlock_mod::CredentialLink],
    masks: Option<&bubblewrap::DenyMasks>,
) -> Vec<String> {
    let (why, fix) = if masks.is_some() {
        ("Bubblewrap could not mask it there", "Move")
    } else {
        (
            "Landlock cannot deny a path inside a grant, and Bubblewrap is not active",
            "Install bubblewrap, or move",
        )
    };
    links
        .iter()
        .filter(|l| !masks.is_some_and(|m| m.covers(&l.target)))
        .map(|l| {
            format!(
                "~/{} resolves to {}, inside the granted {}. {why}, so the agent can \
                 read it, and write it if that grant is writable. {fix} the credential \
                 out of that tree.",
                l.rel,
                l.target.display(),
                l.grant.display()
            )
        })
        .collect()
}

/// What the Gradle warning adds when the sandbox can still read the host's
/// daemon state: Landlock has no deny below the granted Gradle user home.
#[cfg(target_os = "linux")]
fn unmasked_gradle_note(
    dirs: &[PathBuf],
    rules: &[landlock_mod::FsRule],
    masks: Option<&bubblewrap::DenyMasks>,
) -> String {
    let readable = |dir: &Path| {
        rules.iter().any(|r| {
            r.access.read && std::fs::canonicalize(&r.path).is_ok_and(|p| dir.starts_with(p))
        })
    };
    let fix = if masks.is_some() {
        "Bubblewrap could not mask it there."
    } else {
        "Install bubblewrap to hide it."
    };
    dirs.iter()
        .filter(|d| std::fs::read_dir(d).is_ok_and(|mut e| e.next().is_some()))
        .filter(|d| readable(d) && !masks.is_some_and(|m| m.covers(d)))
        .map(|d| {
            format!(
                " Its state in {} is readable in this run. {fix}",
                d.display()
            )
        })
        .collect()
}

/// Create the planned missing home Git config files (#553) and return what
/// was made, or with `inspect_only`, what a launch would make.
#[cfg(target_os = "linux")]
fn create_missing_home_config(config: &SandboxConfig, inspect_only: bool) -> Vec<PathBuf> {
    let mut made = Vec::new();
    for planned in plan_missing_home_config_targets(config) {
        let result = planned.and_then(|(dir, file)| {
            if inspect_only {
                return Ok(dir.into_iter().chain([file]).collect());
            }
            create_empty_config(dir.as_deref(), &file)
                .map_err(|e| format!("{} ({e})", file.display()))
        });
        match result {
            Ok(paths) => made.extend(paths),
            Err(what) => ui::warn(&format!(
                "Could not create {what}. Git or yarn on the host reads it through your \
                 home config symlink once it exists, and it sits in a writable tree, so the \
                 agent can create it in this run."
            )),
        }
    }
    if !inspect_only && !made.is_empty() {
        let list: Vec<String> = made.iter().map(|p| p.display().to_string()).collect();
        ui::info(&format!(
            "Created empty {} so Bubblewrap can bind it read-only: git or yarn on the \
             host reads it through your home config symlink, and it sits in a writable \
             tree. Both read an empty one the same as a missing one, but `git config \
             --global` writes to ~/.config/git/config once it exists and ~/.gitconfig \
             does not.",
            list.join(", ")
        ));
    }
    made
}

/// Everything `bubblewrap::resolve` is handed, computed in one place so the
/// launch and `cplt doctor`'s probe ([`bubblewrap_probe::test_launch`]) build
/// the same wrapper: a probe against fewer mounts than the launch uses can
/// pass where the launch's fails and falls back to Landlock only.
#[cfg(target_os = "linux")]
struct BwrapPlan {
    policy: LandlockPolicy,
    nested_repos: Vec<PathBuf>,
    nested_capped: bool,
    credential_links: Vec<landlock_mod::CredentialLink>,
    /// Resolved credentials and `host_gradle_dirs`: what the pins keep in place.
    credential_targets: Vec<PathBuf>,
    host_gradle_dirs: Vec<PathBuf>,
    ro_protect: Vec<PathBuf>,
    pins: Vec<PathBuf>,
    host_run: Vec<PathBuf>,
    /// Why the three lists above are empty: a launch that wraps stops on it.
    refusal: Option<String>,
    deny_masks: bubblewrap::DenyMasks,
}

#[cfg(target_os = "linux")]
fn bwrap_plan(
    config: &SandboxConfig,
    extra_git_dirs: &[PathBuf],
    canonical_grants: &[(PathBuf, PathBuf)],
    base: &std::cell::OnceCell<LandlockPolicy>,
    create_mask_placeholder: bool,
) -> BwrapPlan {
    let mut policy = base
        .get_or_init(|| landlock_mod::generate_policy(config))
        .clone();
    // The cache-exec and Cypress state rules name the canonical paths
    // validation checked, and are opened without following any symlink.
    // A cache-exec entry whose link sits inside `~/.cache` is never
    // precreated: the agent can plant that link, and creating its target
    // would let it make a directory the host loads from (`~/.config/systemd/
    // user`) for a later session to fill.
    let cache_base = config.home_dir.join(".cache");
    let actual_cache = crate::config::canonicalize_deepest(&cache_base);
    for rule in policy.fs_rules.iter_mut().filter(|r| r.nofollow) {
        if let Some((_, real)) = canonical_grants
            .iter()
            .find(|(named, _)| *named == rule.path)
        {
            let linked_entry = rule
                .path
                .strip_prefix(&cache_base)
                .is_ok_and(|rel| *real != actual_cache.join(rel));
            if linked_entry {
                policy.precreate_dirs.retain(|dir| *dir != rule.path);
            }
            for dir in &mut policy.precreate_dirs {
                if *dir == rule.path {
                    dir.clone_from(real);
                }
            }
            rule.path.clone_from(real);
        }
    }
    // Repositories nested inside a writable root, found once and given to BOTH
    // path sets. The leaf binds and the rename pins have to see the same list:
    // a read-only bind pins content, not the name, so a nested `.git` that is
    // bound but not pinned can be renamed aside and recreated writable —
    // GHSA-39xf-9j26-f82m one directory down (#498 review).
    let (nested_repos, nested_capped) = {
        let (write_roots, _) = git_roots(config, extra_git_dirs);
        bubblewrap::nested_repo_roots(&write_roots)
    };
    // #551: a credential entry linked into a granted tree (`~/.ssh ->
    // ~/dotfiles/ssh` with the dotfiles repo as the project) is readable at
    // its target, and Landlock cannot take that back. Bubblewrap masks it
    // there, and pins the directories above it so `mv ssh ssh2 && mkdir ssh`
    // cannot swap in a fresh one under the link.
    let credential_links = landlock_mod::credential_links(config.home_dir, &policy.fs_rules);
    let host_gradle_dirs: Vec<PathBuf> = policy::gradle_daemon_dirs(config.home_dir)
        .iter()
        .filter_map(|d| std::fs::canonicalize(d).ok())
        .collect();
    let credential_targets: Vec<PathBuf> = credential_links
        .iter()
        .map(|l| l.target.clone())
        .chain(host_gradle_dirs.iter().cloned())
        .collect();
    let ((ro_protect, pins, host_run), refusal) =
        match overlay_paths(config, extra_git_dirs, &nested_repos, &credential_targets) {
            Ok(paths) => (paths, None),
            Err(e) => (Default::default(), Some(e)),
        };

    // Deny-path masks: Landlock cannot deny subpaths within allowed
    // directories, but Bubblewrap can shadow them at the mount level — denied
    // files read as EACCES, denied dirs read as empty (macOS gives EACCES for
    // both; the content is unreachable either way).
    // Built-in UNIX-socket masks (Finding A): D-Bus, systemd's private socket,
    // WSL's interop sockets and — unless --allow-docker — the container-runtime sockets. Each is an
    // escape *out of* the sandbox, and below kernel 7.1 Landlock cannot gate
    // connect(2) to a pathname socket at all, so a bwrap mount mask is the only
    // thing that can take them away. Non-existent entries are dropped here so
    // they never show up in the "could not be mount-masked" warning; the masks
    // are only ever applied when bwrap actually wraps the run.
    let socket_masks: Vec<PathBuf> = policy::socket_mask_paths(
        config.home_dir,
        policy::current_uid(),
        policy::xdg_runtime_dir_env().as_deref(),
        policy::DockerAccess::from_flags(config.allow_docker, config.allow_rootless_docker),
    )
    .into_iter()
    // Sockets only: a `dir=` entry names a listen directory, not a socket.
    .chain(env_bus_endpoints().paths.into_iter().filter(|p| {
        use std::os::unix::fs::FileTypeExt;
        std::fs::metadata(p).is_ok_and(|m| m.file_type().is_socket())
    }))
    .chain(if config.mcp_socket.is_some() {
        mcp_bus_endpoints().paths
    } else {
        Vec::new()
    })
    .filter(|p| p.exists())
    .collect();
    let deny_masks = bubblewrap::plan_deny_masks(
        config.extra_deny,
        &socket_masks,
        &credential_links,
        &landlock_mod::pnpm_lock_dirs(config),
        &host_gradle_dirs,
        config.scratch_dir,
        create_mask_placeholder,
    );
    BwrapPlan {
        policy,
        nested_repos,
        nested_capped,
        credential_links,
        credential_targets,
        host_gradle_dirs,
        ro_protect,
        pins,
        host_run,
        refusal,
        deny_masks,
    }
}

/// Cap on `<gitdir>/config` reads (`untrusted::read_untrusted`): the project
/// and linked worktree dirs are agent-writable.
#[cfg(any(target_os = "linux", test))]
const GIT_CONFIG_LIMIT: u64 = 64 * 1024;

#[cfg(any(target_os = "linux", test))]
fn strip_git_config_comment(s: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, b) in s.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_quotes => escaped = true,
            b'"' => in_quotes = !in_quotes,
            b'#' | b';' if !in_quotes => return &s[..i],
            _ => {}
        }
    }
    s
}

/// Whether a git config file text enables `extensions.worktreeConfig`.
///
/// Parsed leniently and case-insensitively: `[extensions]` (without a
/// subsection) followed by `worktreeConfig` as a bare boolean or set to
/// `true` / `yes` / `on` / non-zero integer. Later entries in the file
/// override earlier ones, matching git.
#[cfg(any(target_os = "linux", test))]
fn parse_worktree_config(text: &str) -> bool {
    let mut in_extensions = false;
    let mut enabled = false;
    for raw_line in text.lines() {
        if !raw_line
            .trim_end()
            .bytes()
            .rev()
            .take_while(|&b| b == b'\\')
            .count()
            .is_multiple_of(2)
        {
            return true;
        }
        let mut line = strip_git_config_comment(raw_line).trim();
        while let Some(rest) = line.strip_prefix('[') {
            let Some((header, after)) = rest.split_once(']') else {
                break;
            };
            in_extensions = header.trim().eq_ignore_ascii_case("extensions");
            line = after.trim();
        }
        if !in_extensions || line.is_empty() {
            continue;
        }
        let (key, val) = match line.split_once('=') {
            Some((k, v)) => (k.trim(), Some(v.trim().trim_matches('"').trim())),
            None => (line, None),
        };
        if key.eq_ignore_ascii_case("worktreeconfig") {
            enabled = match val {
                None => true,
                Some(v) => {
                    v.eq_ignore_ascii_case("true")
                        || v.eq_ignore_ascii_case("yes")
                        || v.eq_ignore_ascii_case("on")
                        || v.parse::<i64>().is_ok_and(|n| n != 0)
                }
            };
        }
    }
    enabled
}

#[cfg(any(target_os = "linux", test))]
fn git_config_enables_worktree_config(git_dir: &Path) -> bool {
    if !git_dir.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return false;
    }
    let config = git_dir.join("config");
    match crate::untrusted::read_untrusted(&config, GIT_CONFIG_LIMIT) {
        Ok(Some(text)) => parse_worktree_config(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        // Oversize, symlink, FIFO or unreadable: fail closed when `config` exists.
        Ok(None) | Err(_) => config.symlink_metadata().is_ok(),
    }
}

/// `config.worktree` candidates (root gitdir and each existing linked worktree
/// dir) for gitdirs whose `config` enables `extensions.worktreeConfig`.
#[cfg(any(target_os = "linux", test))]
fn missing_worktree_config_masks(
    write_roots: &[&Path],
    git_dirs: &[&Path],
) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    for dir in all_git_dirs(write_roots, git_dirs) {
        if !git_config_enables_worktree_config(&dir) {
            continue;
        }
        out.push(crate::config::canonicalize_deepest(
            &dir.join("config.worktree"),
        ));
        if dir
            .join("worktrees")
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir())
        {
            for wt in linked_worktree_dirs(&dir)? {
                if wt.symlink_metadata().is_ok_and(|m| m.is_dir()) {
                    out.push(crate::config::canonicalize_deepest(
                        &wt.join("config.worktree"),
                    ));
                }
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// The agent's host-persistence directories that `build_bwrap_args` masks
/// with an empty read-only tmpfs when they are missing, plus missing
/// `config.worktree` candidates masked with `/dev/null` when
/// `allow_git_config_write` is false and `extensions.worktreeConfig` is set
/// (`sandbox.mask_missing_deny_paths`). Empty while the key is off.
///
/// Empty with `inspect_only` (`--print-profile`, `cplt check`, the doctor
/// probe): bwrap creates each masked mountpoint on the host, and an
/// inspection must not write to HOME or the project.
#[cfg(any(target_os = "linux", test))]
fn missing_dir_masks(config: &SandboxConfig, inspect_only: bool) -> Vec<PathBuf> {
    let git_dirs = launch_git_dirs(config).unwrap_or_default();
    missing_dir_masks_with(config, &git_dirs, &[], inspect_only).unwrap_or_default()
}

#[cfg(any(target_os = "linux", test))]
fn missing_dir_masks_with(
    config: &SandboxConfig,
    extra_git_dirs: &[PathBuf],
    nested_repos: &[PathBuf],
    inspect_only: bool,
) -> Result<Vec<PathBuf>, String> {
    if inspect_only {
        return Ok(Vec::new());
    }
    // Not behind `mask_missing_deny_paths`: these masks exist only under a
    // broad `allow.write`, which already changes this launch.
    let persist = host_persistence_missing_masks(config);
    if !config.mask_missing_deny_paths {
        return Ok(persist);
    }
    // Resolved, because the writable binds `build_bwrap_args` compares
    // against are canonical: an agent root reached through `XDG_*`,
    // `CLAUDE_CONFIG_DIR` or a symlinked `~/.copilot` would otherwise never
    // match and the mask would be skipped.
    let mut masks: Vec<PathBuf> = agent_persistence_binds(config)
        .into_iter()
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| !crate::agent::HOST_PERSISTENCE_FILES.contains(&n))
        })
        .map(|p| crate::config::canonicalize_deepest(&p))
        .collect();
    if !config.allow_git_config_write {
        let (mut write_roots, git_dirs) = git_roots(config, extra_git_dirs);
        write_roots.extend(nested_repos.iter().map(PathBuf::as_path));
        masks.extend(missing_worktree_config_masks(&write_roots, &git_dirs)?);
    }
    masks.extend(persist);
    Ok(masks)
}

/// The missing host login and autostart paths under a broad `allow.write`
/// that bubblewrap can mask: directories with an empty read-only tmpfs,
/// [`policy::HOST_PERSISTENCE_MASKABLE_FILES`] with `/dev/null`. bwrap leaves
/// the empty mountpoint on the host.
#[cfg(any(target_os = "linux", test))]
fn host_persistence_missing_masks(config: &SandboxConfig) -> Vec<PathBuf> {
    let covered = host_persistence_protect_paths(config);
    host_persistence_candidates(config.home_dir)
        .into_iter()
        .filter(|(_, e)| {
            policy::host_persistence_is_dir(e)
                || policy::HOST_PERSISTENCE_MASKABLE_FILES.contains(e)
        })
        .map(|(p, _)| crate::config::canonicalize_deepest(&p))
        .filter(|p| p.symlink_metadata().is_err())
        .filter(|p| covered.contains(p))
        .collect()
}

/// What a broad `allow.write` leaves writable among the host login and
/// autostart paths: all of them without bubblewrap (Landlock cannot subtract
/// from a grant), and with it the missing ones no mask covers.
#[cfg(any(target_os = "linux", test))]
fn host_persistence_unprotected(
    config: &SandboxConfig,
    bwrap_args: Option<&[String]>,
) -> Vec<PathBuf> {
    let paths = host_persistence_protect_paths(config);
    let Some(args) = bwrap_args else {
        return paths;
    };
    let missing: Vec<PathBuf> = paths
        .into_iter()
        .filter(|p| p.symlink_metadata().is_err())
        .collect();
    unmasked_missing_dirs(&missing, args)
}

#[cfg(any(target_os = "linux", test))]
fn host_persistence_warning(config: &SandboxConfig, unprotected: &[PathBuf]) -> Option<String> {
    if unprotected.is_empty() {
        return None;
    }
    let grants: Vec<String> = config
        .extra_write
        .iter()
        .filter(|w| unprotected.iter().any(|p| p.starts_with(w)))
        .map(|w| w.display().to_string())
        .collect();
    let paths: Vec<String> = unprotected
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    Some(format!(
        "allow.write {} covers host login and autostart paths that stay writable on this \
         host: {}. Landlock cannot subtract them from the grant; only Bubblewrap can, and \
         only for paths that exist or can be masked. Narrow the grant, or install bubblewrap.",
        grants.join(", "),
        paths.join(", ")
    ))
}

/// The masks [`missing_dir_masks`] asked for that the wrapper did not
/// emit: still missing at launch, but with a missing parent or outside every
/// writable bind. Said once at launch rather than skipped silently.
#[cfg(any(target_os = "linux", test))]
fn unmasked_missing_dirs(masks: &[PathBuf], bwrap_args: &[String]) -> Vec<PathBuf> {
    masks
        .iter()
        .filter(|p| p.symlink_metadata().is_err())
        .filter(|p| {
            let s = p.to_string_lossy();
            !bwrap_args
                .windows(2)
                .any(|w| w[0] == "--tmpfs" && w[1] == s.as_ref())
                && !bwrap_args
                    .windows(3)
                    .any(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2] == s.as_ref())
        })
        .cloned()
        .collect()
}

/// The read-only binds, the rename pins, and the binds that refuse a symlink.
#[cfg(target_os = "linux")]
type OverlayPaths = (Vec<PathBuf>, Vec<PathBuf>, Vec<PathBuf>);

/// The read-only binds and the rename pins. Built again after #553 creates
/// files, since both sets only cover paths that exist.
#[cfg(target_os = "linux")]
fn overlay_paths(
    config: &SandboxConfig,
    extra_git_dirs: &[PathBuf],
    nested_repos: &[PathBuf],
    credential_targets: &[PathBuf],
) -> Result<OverlayPaths, String> {
    let ro_protect = ro_protect_paths(config, extra_git_dirs, nested_repos)?;
    let host_run = host_run_paths(config, extra_git_dirs, nested_repos)?;
    let mut pins = pin_paths(config, extra_git_dirs, nested_repos)?;
    pins.extend(home_config_target_pins(config, credential_targets));
    pins.sort();
    pins.dedup();
    Ok((ro_protect, pins, host_run))
}

/// #705: remove the Claude hook-script grants (`claude_hook_script_grants`,
/// the only read+execute, non-write Claude agent dirs) from the direct-path
/// `policy`: only bubblewrap's read-only bind keeps `settings.json`, which
/// names these files, out of the agent's reach.
/// Returns the dropped paths. Keeps `plain_file` pointing at its rule.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn drop_claude_hook_grants(
    config: &SandboxConfig,
    policy: &mut landlock_mod::LandlockPolicy,
) -> Vec<String> {
    if config.agent != Agent::Claude {
        return vec![];
    }
    let mut dropped = Vec::new();
    for hook in config
        .agent_dirs
        .iter()
        .filter(|d| !d.write && d.process_exec)
    {
        // The last match: `generate_policy` emits agent dirs after the user's
        // `allow.exec`, so an identical user rule earlier on stays.
        let Some(i) = policy
            .fs_rules
            .iter()
            .rposition(|r| r.path == hook.path && r.access.execute && !r.access.write)
        else {
            continue;
        };
        policy.fs_rules.remove(i);
        if let Some(p) = policy.plain_file.as_mut().filter(|p| i < **p) {
            *p -= 1;
        }
        dropped.push(hook.path.display().to_string());
    }
    dropped
}

/// #705: bubblewrap re-binds `settings.json` read-only only when it exists
/// (a bind needs a source). A missing one could be created by the agent in
/// the writable Claude root, and its hooks would be granted read+execute on
/// the next launch. Seed it with `{}` (Claude's own default) so the read-only
/// bind always covers it. Never overwrites.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn seed_claude_settings(config: &SandboxConfig) {
    if config.agent != Agent::Claude {
        return;
    }
    for dir in config
        .agent_dirs
        .iter()
        .filter(|d| d.write && d.path.is_dir())
    {
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.path.join("settings.json"))
            .and_then(|mut f| std::io::Write::write_all(&mut f, b"{}\n"));
    }
}

/// Said at launch, when the `/proc` grant (#790) is withheld because nothing
/// hides the host's processes.
#[cfg(target_os = "linux")]
pub(crate) fn proc_self_limit_warning() -> String {
    proc_self_limit_text(
        if bubblewrap::PROBE_FAILED.load(std::sync::atomic::Ordering::Relaxed) {
            ProcAdvice::ProbeFailed
        } else {
            ProcAdvice::Install
        },
    )
}

/// What to tell the user to do about the missing Bubblewrap.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) enum ProcAdvice {
    Install,
    ProbeFailed,
    /// bwrap passed its probe but failed at spawn time (fallback).
    SpawnFailed,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn proc_self_limit_text(advice: ProcAdvice) -> String {
    format!(
        "Without Bubblewrap only the agent's first process can read its own /proc/self \
         (cmdline, stat, status); processes it starts get EACCES, so tools such as podman \
         fail with \"cannot retrieve cmd line\". Granting /proc would expose every host \
         process's command line. {}, or pass --allow-read /proc if that is acceptable.",
        match advice {
            ProcAdvice::Install => "Install bubblewrap",
            ProcAdvice::ProbeFailed => {
                "Bubblewrap is installed but its probe failed: run `cplt doctor` for the fix"
            }
            ProcAdvice::SpawnFailed => {
                "Bubblewrap could not start this run: run `cplt doctor` for the fix"
            }
        }
    )
}

/// Whether this run sends egress through the proxy (#386). A launch knows
/// the port it started; inspection never starts the proxy, so it goes by the
/// configured intent and `--print-profile` refuses exactly when a launch does.
/// Not the net rules: `extra_ports` and `localhost_ports` add non-443 rules too.
#[cfg(target_os = "linux")]
fn proxy_routes_egress(config: &SandboxConfig, inspect_only: bool) -> bool {
    config.proxy_port.is_some() || (inspect_only && config.proxy_enabled)
}

/// A deny path that is certainly not there, so it denies nothing (#386).
/// Only `NotFound` counts: any other error (EACCES on a mode-000 parent,
/// say) may hide a real path the agent could later reach.
#[cfg(target_os = "linux")]
fn deny_path_absent(path: &Path) -> bool {
    path.symlink_metadata()
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

/// The #386 check: the configured deny paths this launch cannot enforce,
/// each with its reason, as the refusal text. `None` when all are enforced.
/// A path that does not exist denies nothing, so it never refuses; only a
/// repo `.cplt.toml` can name one (global and CLI entries must exist at load).
/// The stated-gap warning for `sandbox.strict_macos_reads` on Linux.
#[cfg(any(target_os = "linux", test))]
fn strict_macos_reads_linux_warning(config: &SandboxConfig) -> Option<&'static str> {
    config.strict_macos_reads.then_some(
        "sandbox.strict_macos_reads has no effect on Linux: it narrows macOS-only \
         rules (preference domains, /private/var/folders, ~/Library/Caches).",
    )
}

#[cfg(target_os = "linux")]
fn unenforced_refusal(
    config: &SandboxConfig,
    bwrap_active: bool,
    masks: &bubblewrap::DenyMasks,
) -> Option<String> {
    let mut lines = Vec::new();
    for deny in config.extra_deny {
        let shown = strip_control(&deny.display().to_string());
        if deny_path_absent(deny) {
            crate::ui::warn(&format!(
                "deny path {shown} (from .cplt.toml) does not exist, so it denies nothing."
            ));
            continue;
        }
        let canon = deny.canonicalize().unwrap_or_else(|_| deny.clone());
        let why = if !bwrap_active {
            "Landlock alone cannot deny a subpath of an allowed directory".to_string()
        } else if !masks.skipped().iter().any(|p| *p == canon || p == deny) {
            continue;
        } else if ["/proc", "/dev", "/sys", "/tmp"]
            .iter()
            .any(|r| canon.starts_with(r))
        {
            "Bubblewrap cannot mask a path under /proc, /dev, /sys or /tmp".to_string()
        } else {
            masks
                .placeholder_error()
                .unwrap_or("Bubblewrap could not mask it")
                .to_string()
        };
        lines.push(format!("  {shown} (deny.paths or --deny-path): {why}"));
    }
    if lines.is_empty() {
        return None;
    }
    let fix = if bwrap_active {
        "Remove the path from deny.paths.".to_string()
    } else if config.use_bubblewrap == Some(false) {
        "Run `cplt config unset sandbox.use_bubblewrap` (if this checkout sets it, \
         `cplt config unset --local sandbox.use_bubblewrap`; drop --no-bubblewrap) so \
         Bubblewrap masks it."
            .to_string()
    } else if bubblewrap::check_availability().is_none() {
        format!("Install bubblewrap: {}.", crate::doctor::BWRAP_INSTALL_HINT)
    } else if let Some(fix) = crate::doctor::apparmor_fix() {
        fix
    } else {
        "Bubblewrap is installed but not usable; run `cplt doctor` to see why.".to_string()
    };
    Some(format!(
        "Refusing to launch: these deny paths cannot be enforced on this host:\n{}\n{fix}\n\
         Or launch with a warning instead: cplt config set sandbox.refuse_unenforced false (weakens the sandbox)",
        lines.join("\n")
    ))
}

#[cfg(target_os = "linux")]
fn prepare_impl(
    config: &SandboxConfig,
    extra_git_dirs: &[PathBuf],
    pnpm_shadow_dir: Option<&Path>,
    inspect_only: bool,
    create_mask_placeholder: bool,
    canonical_grants: &[(PathBuf, PathBuf)],
    base: &std::cell::OnceCell<LandlockPolicy>,
) -> Result<PreparedSandbox, String> {
    // Warn about config options that Linux cannot enforce at kernel level.
    // (Deny paths are handled after bwrap resolution below — with Bubblewrap
    // they ARE enforced, via mount masks.)
    if !config.allow_env_files {
        crate::ui::warn(
            "allow_env_files=false is not fully enforceable on Linux: \
             Landlock grants the project directory full read access, so .env files \
             within it remain readable. Differs from macOS Seatbelt behavior.",
        );
    }
    // Landlock network rules are port-based, not address-based — localhost
    // cannot be distinguished from remote hosts at the kernel level.
    if config.proxy_port.is_none()
        && (!config.localhost_ports.is_empty() || config.allow_localhost_any)
    {
        crate::ui::warn(
            "Localhost protection limited on Linux without proxy: \
             Landlock cannot distinguish localhost from remote hosts. \
             Use --with-proxy for localhost SSRF protection.",
        );
    }
    // proxy.forced now denies every non-TCP IP socket at the seccomp layer.
    // Without this line the failure is a bare "Operation not permitted" from
    // socket(2) with nothing naming cplt, which is a miserable thing to debug.
    if config.proxy_forced {
        ui::info(
            "proxy.forced also blocks non-TCP IP sockets (UDP, raw, SCTP): they would \
             bypass the proxy entirely. Anything that opens one gets EPERM from \
             socket() — a UDP tool reached via --allow-localhost, and also code that \
             merely enumerates network interfaces through an AF_INET datagram socket \
             (the JDK's SIOCGIFCONF path, so Gradle). seccomp cannot see the \
             destination address, so there is no loopback exemption.",
        );
    }
    // A restriction the user asked for and cannot have is said out loud, not
    // dropped (AGENTS.md "No silent grants").
    if config.deny_nested_git {
        crate::ui::warn(
            "sandbox.deny_nested_git has no effect on Linux: Landlock cannot deny a \
             path inside a tree it allows, and bubblewrap only protects paths that \
             exist at launch. A .git created during the session is reported when it \
             ends, not blocked.",
        );
    }
    if let Some(e) = git_dir_link_refusal(config) {
        return Err(e);
    }
    if config.deny_key_files_by_extension {
        crate::ui::warn(
            "sandbox.deny_key_files_by_extension has no effect on Linux: Landlock \
             cannot deny files by name pattern, so key files such as server.pem, \
             tls.key or release.keystore in the project stay readable.",
        );
    }
    if let Some(w) = strict_macos_reads_linux_warning(config) {
        crate::ui::warn(w);
    }
    if config.allow_docker {
        crate::ui::warn(
            "--allow-docker on Linux grants the Docker/Podman daemon sockets and \
             exempts them from the Bubblewrap socket masks — daemon socket access is \
             effectively host root. ~/.docker is readable (not writable), including \
             any registry credentials stored inline in config.json and, unlike macOS, \
             ~/.docker/trust/private: Landlock cannot deny a subpath of a granted \
             directory.",
        );
    } else if config.allow_rootless_docker {
        crate::ui::warn(
            "--allow-rootless-docker on Linux grants the rootless Docker/Podman sockets \
             under $XDG_RUNTIME_DIR. A rootless container runs as you, outside the \
             sandbox, and can mount your home directory. Rootful sockets stay masked \
             only where Bubblewrap is active or Landlock is ABI v9+.",
        );
    }
    // Finding 2: on Linux, allow_localhost_any drops EVERY Landlock TCP-connect
    // rule (any host, any port), not just localhost — Landlock is port-based and
    // cannot express "all localhost ports only". This disables kernel network
    // restriction entirely; an agent can raw-socket to any remote host:port.
    // macOS still pins localhost at the kernel level, so this is Linux-specific.
    // proxy.forced supersedes it (reconciled earlier) and is the safe choice.
    if config.allow_localhost_any {
        crate::ui::warn(
            "--allow-localhost-any DISABLES kernel network restriction entirely on Linux: \
             Landlock is port-based and cannot allow 'all localhost ports' without allowing \
             the same ports on every remote host, so ALL Landlock TCP-connect rules are dropped \
             (an agent can then connect to any host:port directly). macOS still pins localhost. \
             Prefer --proxy-forced (which supersedes this flag) or specific --allow-localhost <PORT>.",
        );
    }

    let BwrapPlan {
        mut policy,
        nested_repos,
        nested_capped,
        credential_links,
        credential_targets,
        host_gradle_dirs,
        mut ro_protect,
        mut pins,
        mut host_run,
        refusal,
        deny_masks,
    } = {
        if !inspect_only {
            seed_claude_settings(config);
        }
        bwrap_plan(
            config,
            extra_git_dirs,
            canonical_grants,
            base,
            create_mask_placeholder,
        )
    };
    // #790: the `/proc/self` rule binds to the first child's `/proc/<pid>`,
    // so every process it starts gets EACCES on its own `/proc/self/*`
    // (podman: "cannot retrieve cmd line"). Under bubblewrap `/proc` is a
    // fresh mount of a new pid namespace and lists only sandbox processes,
    // so read on all of it exposes nothing from the host. Pushed last, so
    // the Landlock-only path below can pop it again before anything else
    // touches the rule indices.
    let proc_grant =
        !config.allow_jvm_attach && !config.extra_read.iter().any(|p| p == Path::new("/proc"));
    if proc_grant {
        policy.fs_rules.push(landlock_mod::proc_read_rule());
    }
    let mut profile_text = landlock_mod::describe_policy(&policy);
    // Rebuilt below if the hook grants are dropped on a Landlock-only host.
    let policy_text_len = profile_text.len();

    // A withdrawn grant another rule quietly gives back is said out loud
    // (#324). Resolved the way `canonicalize_agent_dirs` resolves the rule.
    if config.deny_copilot_dir_exec && config.agent.needs_copilot_dir() {
        let copilot = config.home_dir.join(".copilot");
        let copilot = std::fs::canonicalize(&copilot).unwrap_or(copilot);
        for w in landlock_mod::copilot_dir_exec_residuals(
            &policy.fs_rules,
            &copilot,
            config.copilot_install_dir,
        ) {
            ui::warn(&w);
        }
    }
    if config.protect_pnpm_config {
        for w in landlock_mod::pnpm_config_residuals(&policy.fs_rules, config.home_dir) {
            ui::warn(&w);
        }
    }

    // Decide bubblewrap wrapping before `precompute()` consumes `policy`.
    // `resolve()` only clones `fs_rules`/`net_rules` on the arms that actually
    // build a wrapper (explicit-on, or auto-detect with bwrap available) — the
    // disabled and fallback arms borrow and clone nothing.
    let mask_missing = missing_dir_masks_with(config, extra_git_dirs, &nested_repos, inspect_only)?;
    let mut bwrap_wrapper = bubblewrap::resolve(
        config.use_bubblewrap,
        config.netns,
        &policy,
        bubblewrap::Overlays {
            read_only: &ro_protect,
            pins: &pins,
            host_run: &host_run,
            mask_missing: &mask_missing,
            rebind_writable: &host_persistence_exempt_grants(config),
        },
        &deny_masks,
    )?;
    // Stated gap: without Bubblewrap the keyed overlays stay writable (#1184).
    if bwrap_wrapper.is_none()
        && let Some(w) = host_tool_ro_overlays_unenforced_warning(&host_tool_ro_overlays(
            config.home_dir,
            config.readonly_host_tool_paths,
        ))
    {
        ui::warn(&w);
    }
    // No silent grants: say which login and autostart paths stay writable.
    let unprotected = host_persistence_unprotected(
        config,
        bwrap_wrapper.as_ref().map(|w| w.bwrap_args.as_slice()),
    );
    if let Some(w) = host_persistence_warning(config, &unprotected) {
        ui::warn(&w);
    }
    if let Some(w) = &bwrap_wrapper {
        for p in unmasked_missing_dirs(&mask_missing, &w.bwrap_args)
            .into_iter()
            .filter(|p| !unprotected.contains(p))
        {
            ui::warn(&format!(
                "sandbox.mask_missing_deny_paths: {} is missing and could not be masked \
                 (its parent is missing or outside the writable grant), so the agent may \
                 create it",
                p.display()
            ));
        }
    }

    if bwrap_wrapper.is_some()
        && let Some(e) = bus_mask_refusal(&env_bus_endpoints())
    {
        return Err(e);
    }

    // #834: the launch checked this before starting the broker
    // (`mcp_broker_refusal`); this is the backstop. Strict, so a spawn-time
    // bwrap failure stops the run instead of falling back to plain Landlock
    // with the bus reachable.
    if let Some(socket) = config.mcp_socket {
        mcp_backstop(
            socket,
            bwrap_wrapper.as_mut(),
            &deny_masks,
            &policy.fs_rules,
            &mcp_bus_endpoints(),
        )?;
    }

    // #386: only bubblewrap can make `.git/config` read-only. Strict, so a
    // spawn-time bwrap failure stops the run instead of falling back.
    if !config.allow_git_config_write {
        let Some(w) = bwrap_wrapper.as_mut() else {
            return Err(GIT_CONFIG_NEEDS_BWRAP.to_string());
        };
        if let Some(e) = refusal {
            return Err(e);
        }
        w.strict = true;
    }

    // #553: a home Git config file a link points at inside a writable tree,
    // but which does not exist yet, gets no bind, so the agent could create
    // it. Only once Bubblewrap has passed its probe and will wrap this run:
    // created any earlier, a probe failure would fall back to Landlock, which
    // cannot protect the file inside the tree. The warning further down
    // covers that case. The wrapper is then rebuilt, probe included, so the
    // read-only bind and the rename pins cover the new files. A call that
    // only inspects the policy creates nothing and says what a launch would.
    if let Some(strict) = bwrap_wrapper.as_ref().map(|w| w.strict) {
        let made = create_missing_home_config(config, inspect_only);
        let commondirs =
            create_missing_commondir(config, extra_git_dirs, &nested_repos, inspect_only)?;
        if inspect_only && !commondirs.is_empty() {
            use std::fmt::Write as _;
            profile_text.push_str("## Would create at launch (git commondir for its bind)\n");
            for p in &commondirs {
                let _ = writeln!(profile_text, "  {}", p.display());
            }
            profile_text.push('\n');
        }
        if inspect_only && !made.is_empty() {
            use std::fmt::Write as _;
            let (agents, git): (Vec<_>, Vec<_>) =
                made.iter().partition(|p| p.ends_with(".copilot/agents"));
            if !git.is_empty() {
                profile_text.push_str(
                    "## Would create empty at launch (home Git config link targets, #553)\n",
                );
                for p in &git {
                    let _ = writeln!(profile_text, "  {}", p.display());
                }
            }
            if !agents.is_empty() {
                profile_text.push_str(
                    "## Would create empty at launch (Copilot agents dir for its bind, #906)\n",
                );
                for p in &agents {
                    let _ = writeln!(profile_text, "  {}", p.display());
                }
            }
            profile_text.push('\n');
        } else if !inspect_only && (!made.is_empty() || !commondirs.is_empty()) {
            (ro_protect, pins, host_run) =
                overlay_paths(config, extra_git_dirs, &nested_repos, &credential_targets)?;
            let overlays = bubblewrap::Overlays {
                read_only: &ro_protect,
                pins: &pins,
                host_run: &host_run,
                mask_missing: &mask_missing,
                rebind_writable: &host_persistence_exempt_grants(config),
            };
            let rebuilt =
                bubblewrap::build_wrapper(&policy, overlays, &deny_masks, strict, config.netns)
                    .map_err(|e| {
                        format!(
                            "Bubblewrap failed after cplt created the missing git config files \
                         it binds read-only: {e}. Not starting without that bind."
                        )
                    })?;
            bwrap_wrapper = Some(rebuilt);
        }
    }

    // Under bubblewrap a root AGENTS.md below the private /tmp gets no mount
    // (`mount_rules`), so the launch gives no grant: do not print one.
    if bwrap_wrapper.is_some()
        && let Some(rule) = policy.plain_file.map(|i| &policy.fs_rules[i])
        && rule.path.starts_with("/tmp")
    {
        profile_text =
            profile_text.replacen(&landlock_mod::root_agents_md_description(&rule.path), "", 1);
    }

    // Said only where it is true: without bubblewrap none of these binds exist,
    // so warning about a bounded scan there would imply a protection the host
    // does not have. With bubblewrap, a truncated scan means a `.git/hooks`
    // deeper in that tree really did stay writable, and that is worth a line.
    if nested_capped && bwrap_wrapper.is_some() {
        ui::warn(&format!(
            "Stopped looking for repositories nested inside the writable roots after {} \
             directories, so a repository deeper in one of them gets none of the \
             protections a nested repository should have: .git/hooks, .cplt.toml, \
             .github/hooks and the agent auto-exec paths all stay writable there. Name the \
             repositories you work in with --repo-dir, or grant a narrower tree.",
            policy::NESTED_SCAN_LIMIT
        ));
    }

    // #551: Landlock alone cannot deny inside a grant, so a credential linked
    // into one stays readable unless bubblewrap masked it. Say so per entry.
    let masks = bwrap_wrapper.is_some().then_some(&deny_masks);
    for w in unmasked_credential_warnings(&credential_links, masks) {
        ui::warn(&w);
    }
    if !inspect_only
        && let Some(w) = host_gradle_warning(config, &host_gradle_dirs, || {
            unmasked_gradle_note(&host_gradle_dirs, &policy.fs_rules, masks)
        })
    {
        ui::warn(&w);
    }

    // #524: the read-only bind on a dotfiles target is bwrap's; Landlock
    // alone leaves it writable through the tree it sits in. Say so rather
    // than let SECURITY.md's "read-only" stand for this run.
    if bwrap_wrapper.is_none() {
        for (target, tree) in
            home_config_targets_in_writable_trees(config, home_config_link_targets(config.home_dir))
        {
            ui::warn(&format!(
                "{} is the target of a home Git config symlink and sits inside {tree}. \
                 cplt keeps that config read-only only with Bubblewrap, which is not active, \
                 so the agent can edit it in this run. Install bubblewrap, or move the file \
                 out of the writable tree.",
                target.display()
            ));
        }
        // #553: one that does not exist yet can be created, with the same
        // effect on the host's next git command.
        for (target, tree) in home_config_targets_in_writable_trees(
            config,
            policy::missing_home_config_link_targets(config.home_dir),
        ) {
            ui::warn(&format!(
                "{} is where a home Git config symlink points, inside {tree}, and does not \
                 exist yet. Without Bubblewrap cplt cannot stop the agent creating it in \
                 this run, and git on the host would read it. Install bubblewrap, or point \
                 the link out of the writable tree.",
                target.display()
            ));
        }
    }

    // `AgentDir::create_dirs` (Pi's mkdir-based trust lock) needs
    // MakeDir|RemoveDir on the parent, and Landlock cannot scope those to a
    // name. Same-directory rename needs exactly those two rights and nothing
    // else (`current_check_refer_path` in security/landlock/fs.c: REFER is only
    // consulted when the parents differ), so on a plain-Landlock host the grant
    // would let the agent `mv bin bin.old; mv tmp bin` — the H-13/H-05 escape
    // the read-only root exists to close. Under bubblewrap it holds: every
    // exec-only child and writable sibling is a mountpoint (`ro_protect`,
    // `pins`, the writable binds), and rename/rmdir of a mountpoint is EBUSY.
    // So the grant is kept only when bubblewrap actually resolved; otherwise
    // the root stays read-only and Pi does not start, which `cplt doctor`
    // explains. Cleared here, after `resolve` consumed the rules, so the
    // writable bind it needs is still emitted when bwrap IS active.
    //
    // #705: the Claude hook-script grants go from the direct-path policy
    // always. A wrapper carries its own copy of the rules, so they still apply
    // under bubblewrap, but an exec-time fallback to plain Landlock does not
    // get them.
    // Without bubblewrap `/proc` lists every host process, and Landlock's
    // ptrace scoping hides `environ`/`mem` but not `cmdline`/`stat`, so the
    // grant is withdrawn and the limit said out loud.
    // Popped from the direct-path policy always: the wrapper already holds its
    // own copy, and a spawn-time fallback to plain Landlock runs this one.
    let proc_dropped = proc_grant && policy.fs_rules.pop().is_some();
    if let Some(w) = bwrap_wrapper.as_mut() {
        w.proc_limited_on_fallback = proc_dropped;
        w.ro_overlays_on_fallback =
            host_tool_ro_overlays(config.home_dir, config.readonly_host_tool_paths);
    }
    let dropped = drop_claude_hook_grants(config, &mut policy);
    if bwrap_wrapper.is_none() {
        if proc_dropped {
            ui::warn(&proc_self_limit_warning());
        }
        if proc_dropped && dropped.is_empty() {
            profile_text =
                landlock_mod::describe_policy(&policy) + &profile_text[policy_text_len..];
        }
        let mut cleared = Vec::new();
        for rule in policy.fs_rules.iter_mut().filter(|r| r.access.create_dirs) {
            rule.access.create_dirs = false;
            cleared.push(rule.path.display().to_string());
        }
        if !dropped.is_empty() {
            // `--print-profile` / `cplt check` must not list the dropped grant.
            profile_text =
                landlock_mod::describe_policy(&policy) + &profile_text[policy_text_len..];
            ui::warn(&format!(
                "Claude hook script grant on {} is NOT applied without Bubblewrap: \
                 Landlock alone leaves settings.json writable, so the agent could \
                 name any file there. Hooks that run these scripts may fail. Install \
                 bubblewrap to enable it.",
                dropped.join(", ")
            ));
        }
        if !cleared.is_empty() {
            ui::warn(&format!(
                "Create-only grant on {} is NOT applied without Bubblewrap: Landlock \
                 cannot stop a same-directory rename, so it would make the exec-only \
                 child replaceable. The directory stays read-only; the agent may fail \
                 to start. Install bubblewrap to enable it.",
                cleared.join(", ")
            ));
        }
    }

    // UNIX-socket reachability has three distinct regimes and they are not
    // interchangeable, so say which one this run is in rather than implying the
    // hole is closed (or that it is still open when it is not).
    report_unix_socket_regime(
        config,
        bwrap_wrapper.is_some().then_some(&deny_masks),
        deny_masks.socket_mask_count(),
    );
    let wsl_interop_hidden = bwrap_wrapper.is_some()
        && crate::agent::is_wsl()
        && deny_masks.covers(Path::new("/run/WSL"));
    if let Some(warning) = windows_exec_grants_warning(config.extra_exec, wsl_interop_hidden) {
        ui::warn(&warning);
    }
    // A broker run always has bubblewrap: `mcp_backstop` refused it otherwise.
    for warning in broker_hidden_grants_warnings(
        &[
            ("allow.read", config.extra_read),
            ("allow.write", config.extra_write),
            ("allow.exec", config.extra_exec),
            ("allow.socket", config.extra_socket),
        ],
        &policy::linux_runtime_dirs(
            policy::current_uid(),
            policy::xdg_runtime_dir_env().as_deref(),
        ),
        &deny_masks,
        config.mcp_socket.is_some(),
    ) {
        ui::warn(&warning);
    }

    // #386: a configured deny the backend cannot honour refuses the launch
    // when `sandbox.refuse_unenforced` is on (new configs); unset keeps the
    // warnings below. Built-in controls are not counted here.
    if config.refuse_unenforced {
        if let Some(refusal) = unenforced_refusal(config, bwrap_wrapper.is_some(), &deny_masks) {
            return Err(refusal);
        }
        // Strict, so a spawn-time bwrap failure stops the run instead of
        // falling back to Landlock and dropping the masks it just vouched for.
        if let Some(w) = bwrap_wrapper.as_mut()
            && config.extra_deny.iter().any(|d| !deny_path_absent(d))
        {
            w.strict = true;
        }
    }
    // #386: Landlock below ABI v4 cannot filter TCP, so without the proxy the
    // configured port/domain restriction would be dropped (the "UNRESTRICTED"
    // warning in `sandbox_landlock`).
    if config.refuse_unenforced
        && policy.restrict_net_connect
        && !proxy_routes_egress(config, inspect_only)
        && landlock_mod::check_availability().is_ok_and(|abi| abi < landlock::ABI::V4)
    {
        return Err(
            "Refusing to launch: Landlock below ABI v4 (kernel < 6.7) cannot \
             restrict outbound connections, and no proxy is configured, so the network \
             restriction would not apply. Enable the proxy (--with-proxy) or upgrade to \
             kernel 6.7+, or launch with a warning instead: \
             cplt config set sandbox.refuse_unenforced false (weakens the sandbox)"
                .to_string(),
        );
    }

    if !config.extra_deny.is_empty() {
        if bwrap_wrapper.is_some() {
            let masked = deny_masks.mask_count();
            if masked > 0 {
                ui::info(&format!(
                    "Deny paths enforced via Bubblewrap mount masks ({masked} masked)."
                ));
            }
            let skipped = deny_masks.skipped();
            if !skipped.is_empty() {
                let list = skipped
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                ui::warn(&format!(
                    "{} deny path(s) could not be mount-masked and are NOT \
                     enforced: {list}",
                    skipped.len()
                ));
                if let Some(reason) = deny_masks.placeholder_error() {
                    ui::warn(&format!("File deny paths were skipped: {reason}."));
                }
            }
        } else {
            ui::warn(
                "Deny paths are NOT enforced without Bubblewrap: Landlock cannot \
                 deny subpaths within allowed directories. Proxy and env hardening \
                 provide defense-in-depth.",
            );
            for file in
                policy::unenforced_build_credential_denies(config.home_dir, config.extra_deny)
            {
                ui::warn(&format!(
                    "{} stays readable and writable despite the deny: it sits inside \
                     a granted tool directory, and without Bubblewrap nothing can take \
                     it back.",
                    file.display()
                ));
            }
        }
    }

    // Pre-compute everything in the parent process.
    // ABI check, BPF construction, and all allocation happens here.
    // The pre_exec hook only makes raw syscalls.
    let precomputed = landlock_mod::precompute(policy.clone())?;

    Ok(PreparedSandbox {
        project_dir: config.project_dir.to_path_buf(),
        home_dir: config.home_dir.to_path_buf(),
        profile_text,
        scratch_dir: config.scratch_dir.map(Path::to_path_buf),
        pnpm_shadow_dir: pnpm_shadow_dir.map(Path::to_path_buf),
        // The automatic capability is macOS-only; direct Linux callers cannot
        // introduce a new /tmp path lifecycle or child environment override.
        playwright_socket_dir: None,
        // Chromium's nested sandbox is unavailable on both platforms: seccomp
        // denies the namespace syscalls it needs here, Seatbelt refuses the
        // reinitialization there. The opt-in signal is the same.
        playwright_runtime: policy::playwright_runtime_intent(
            config.allow_cache_exec,
            config.allow_cache_exec_any,
        ),
        puppeteer_cache_exec: config
            .allow_cache_exec
            .iter()
            .any(|e| e == "ms-playwright" || e == "ms-playwright/puppeteer"),
        proxy_port: config.proxy_port,
        state_exposed: false,
        opencode_auth_refused: None,
        wsl_interop_hidden,
        placeholder_dirs: Vec::new(),
        agent: config.agent,
        allow_localhost: config.localhost_ports.to_vec(),
        allow_localhost_any: config.allow_localhost_any,
        npmrc_allowed: env::npmrc_explicitly_allowed(config.home_dir, config.extra_read),
        extra_deny: config.extra_deny.to_vec(),
        keychain_substitute: config.keychain_substitute.clone(),
        cplt_exec_denied: None,
        worktree_root: None,
        worktree_socket: None,
        mcp_socket: None,
        push_hint: None,
        open_url_hosts: Vec::new(),
        extra_env: Vec::new(),
        drop_user_env: Vec::new(),
        opencode_v2: false,
        policy,
        precomputed,
        bwrap_wrapper,
    })
}

// ── Internal helpers (macOS only) ──────────────────────────────

/// Validate all paths in a [`SandboxConfig`] for backend-specific injection.
///
/// On macOS, SBPL profiles use string interpolation — paths containing
/// `"`, `;`, `(`, etc. could inject malicious rules. This validates every
/// path that will be interpolated into the profile.
///
/// Linux uses Landlock's fd-based API which is immune to path injection.
#[cfg(target_os = "macos")]
fn validate_config_paths(config: &SandboxConfig) -> Result<(), String> {
    validate_config_paths_with(config, profile::darwin_user_dirs)
}

#[cfg(target_os = "macos")]
fn validate_config_paths_with(
    config: &SandboxConfig,
    darwin_dirs: impl FnOnce() -> Option<Vec<String>>,
) -> Result<(), String> {
    // With the key on, the personal-app cache denies follow the user's
    // grants. A grant naming such a cache would do nothing, so refuse it.
    if config.strict_macos_reads {
        // Fail closed: without this user's temp and cache dirs the profile
        // would keep all of /private/var/folders open, a restriction the user
        // asked for that would not apply.
        if darwin_dirs().is_none() {
            return Err(
                "sandbox.strict_macos_reads: could not resolve this user's temp and \
                 cache dirs (confstr), so /private/var/folders cannot be narrowed. Set \
                 sandbox.strict_macos_reads = false to launch without it."
                    .to_string(),
            );
        }
        for p in config.extra_read.iter().chain(config.extra_write) {
            if let Some(e) = strict_cache_refusal(config.home_dir, p) {
                return Err(e);
            }
        }
    }
    policy::validate_sbpl_path(config.project_dir).map_err(|e| format!("Project dir: {e}"))?;
    for root in config.named_roots {
        policy::validate_sbpl_path(root).map_err(|e| format!("Named repository: {e}"))?;
    }
    for dir in config.named_root_git_dirs {
        policy::validate_sbpl_path(dir).map_err(|e| format!("Named repository .git dir: {e}"))?;
    }
    policy::validate_sbpl_path(config.home_dir).map_err(|e| format!("Home dir: {e}"))?;
    // #524: the profile keeps a dotfiles target read-only only with a rule
    // naming it. One the profile cannot name inside a writable tree would stay
    // writable, so refuse, as for every other path here. Outside a writable
    // tree nothing grants the write, so the missing rule costs nothing.
    let targets = policy::home_config_link_targets(config.home_dir)
        .into_iter()
        .chain(policy::missing_home_config_link_targets(config.home_dir))
        .collect();
    for (target, _) in home_config_targets_in_writable_trees(config, targets) {
        policy::validate_sbpl_path(&target)
            .map_err(|e| format!("Home Git config symlink target: {e}"))?;
    }

    // Checked on its own, not only as one of `named_roots`: the profile
    // interpolates it into the managed-root rules as well (#574).
    if let Some(root) = config.managed_worktree_root {
        policy::validate_sbpl_path(root).map_err(|e| format!("Managed worktree root: {e}"))?;
        // The staging deny names the canonical base, a separate spelling.
        if let Some(base) = root.parent().and_then(|b| std::fs::canonicalize(b).ok()) {
            policy::validate_sbpl_path(&base).map_err(|e| format!("Managed worktree base: {e}"))?;
        }
    }
    if let Some(socket) = config.worktree_socket {
        policy::validate_sbpl_path(socket).map_err(|e| format!("Worktree broker socket: {e}"))?;
    }
    if let Some(socket) = config.mcp_socket {
        policy::validate_sbpl_path(socket).map_err(|e| format!("MCP broker socket: {e}"))?;
    }
    if let Some(dir) = config.copilot_install_dir {
        policy::validate_sbpl_path(dir).map_err(|e| format!("Copilot install dir: {e}"))?;
    }
    if let Some(dir) = config.java_home {
        policy::validate_sbpl_path(dir).map_err(|e| format!("JAVA_HOME: {e}"))?;
    }
    if let Some(dir) = config.dotnet_root {
        policy::validate_sbpl_path(dir).map_err(|e| format!("DOTNET_ROOT: {e}"))?;
    }
    for d in config.existing_home_tool_dirs.unwrap_or(&[]) {
        policy::validate_sbpl_path(&d.path).map_err(|e| format!("Tool dir: {e}"))?;
    }
    if let Some(p) = config.git_hooks_path {
        policy::validate_sbpl_path(p).map_err(|e| format!("Git hooks path: {e}"))?;
    }
    for p in config.repo_hooks_dirs {
        policy::validate_sbpl_path(p).map_err(|e| format!("core.hooksPath: {e}"))?;
    }
    if let Some(p) = config.git_common_dir {
        policy::validate_sbpl_path(p).map_err(|e| format!("Git common dir: {e}"))?;
    }
    if let Some(p) = config.root_agents_md {
        policy::validate_sbpl_path(p).map_err(|e| format!("Root AGENTS.md: {e}"))?;
    }
    if let Some(dir) = config.electron_app_dir {
        policy::validate_sbpl_path(dir).map_err(|e| format!("Electron app path: {e}"))?;
    }
    if let Some(dir) = config.scratch_dir {
        policy::validate_sbpl_path(dir).map_err(|e| format!("Scratch dir: {e}"))?;
    }
    for ad in config.agent_dirs {
        policy::validate_sbpl_path(&ad.path).map_err(|e| format!("Agent dir: {e}"))?;
    }
    for p in config.extra_read {
        policy::validate_sbpl_path(p).map_err(|e| format!("--allow-read path: {e}"))?;
    }
    for p in config.extra_write {
        policy::validate_sbpl_path(p).map_err(|e| format!("--allow-write path: {e}"))?;
    }
    for p in config.extra_exec {
        policy::validate_sbpl_path(p).map_err(|e| format!("--allow-exec path: {e}"))?;
    }
    for p in config.extra_socket {
        policy::validate_sbpl_path(p).map_err(|e| format!("--allow-socket path: {e}"))?;
    }
    for p in config.extra_deny {
        policy::validate_sbpl_path(p).map_err(|e| format!("--deny-path path: {e}"))?;
    }
    // `sandbox.protect_pnpm_config`: a deny the profile cannot name would be
    // dropped, leaving the tokens to any grant that covers them. Refuse.
    if config.protect_pnpm_config {
        let dirs = policy::pnpm_config_dirs(config.home_dir);
        for p in dirs
            .iter()
            .cloned()
            .chain(policy::pnpm_credential_files(config.home_dir))
        {
            for s in [p.clone(), crate::config::canonicalize_deepest(&p)] {
                policy::validate_sbpl_path(&s).map_err(|e| {
                    format!(
                        "sandbox.protect_pnpm_config: {e}\n\
                             pnpm's config dir comes from XDG_CONFIG_HOME (default ~/.config). \
                             Point it at a path without those characters, or run \
                             `cplt config set sandbox.protect_pnpm_config false` (weakens the sandbox)."
                    )
                })?;
            }
        }
    }

    // allow_cache_exec subdirs are interpolated into SBPL string literals — validate here
    // as a second line of defence (config::merge already validates, but SandboxConfig can
    // be constructed directly by callers who bypass that path).
    for subdir in config.allow_cache_exec {
        if subdir.trim().is_empty() {
            return Err(
                "allow_cache_exec subdir must not be empty (would grant exec to all of ~/Library/Caches)"
                    .to_string(),
            );
        }
        for c in ['"', ')', '(', ';', '\\', '\n', '\r', '\0'] {
            if subdir.contains(c) {
                return Err(format!(
                    "allow_cache_exec subdir {subdir:?} contains unsafe characters"
                ));
            }
        }
        for component in subdir.trim_matches('/').split('/') {
            if component == ".." || component == "." {
                return Err(format!(
                    "allow_cache_exec subdir {subdir:?} contains path traversal"
                ));
            }
        }
    }

    // #830: the profile names the state root. An unusable XDG one falls back
    // to the legacy root (`policy::xdg_state_dir`); the root in use, and its
    // resolved target, must still be nameable, or a link out of
    // `~/.config/cplt` would drop its deny.
    let state = policy::cplt_state_dir(config.home_dir);
    for p in [state.clone(), crate::config::canonicalize_deepest(&state)] {
        policy::validate_sbpl_path(&p).map_err(|e| format!("cplt state dir: {e}"))?;
    }
    Ok(())
}

/// Validate the platform-specific automatic Playwright socket capability.
///
/// macOS rechecks both the path shape and the created directory before adding
/// its narrow SBPL rules. Other platforms fail closed instead of accepting a
/// path whose lifecycle and policy grant they do not implement.
#[cfg(target_os = "macos")]
fn validate_playwright_socket_capability(path: Option<&Path>) -> Result<(), String> {
    if let Some(path) = path {
        policy::validate_playwright_socket_dir(path)
            .map_err(|e| format!("Playwright socket dir: {e}"))?;
        validate_created_playwright_socket_dir(path)?;
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn validate_playwright_socket_capability(path: Option<&Path>) -> Result<(), String> {
    if path.is_some() {
        return Err(
            "Playwright socket directories are supported only on macOS; refusing configured path"
                .to_string(),
        );
    }
    Ok(())
}

/// Recheck the filesystem object represented by the automatic capability.
///
/// Shape validation prevents SBPL interpolation/path widening; this check
/// prevents a direct library caller or stale guard from authorizing a symlink,
/// caller-owned replacement, or permissive pre-existing directory.
#[cfg(target_os = "macos")]
fn validate_created_playwright_socket_dir(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    let metadata = path
        .symlink_metadata()
        .map_err(|_| "Playwright socket dir does not exist".to_string())?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("Playwright socket dir must be a real directory".to_string());
    }
    if metadata.uid() != policy::current_uid() {
        return Err("Playwright socket dir must be owned by the current user".to_string());
    }
    if metadata.mode() & 0o777 != 0o700 {
        return Err("Playwright socket dir must have mode 0700".to_string());
    }
    let canonical = std::fs::canonicalize(path)
        .map_err(|_| "Playwright socket dir cannot be canonicalized".to_string())?;
    if canonical != path {
        return Err("Playwright socket dir must not resolve through a symlink".to_string());
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // test code: no unsandboxed parent to protect (#239)
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn supervised_preflight_requires_spawn_authorization() {
        use crate::supervisor::{authorize, test_hooks::isolated};

        isolated(
            "sandbox::tests::supervised_preflight_requires_spawn_authorization",
            || {
                let home = tempfile::tempdir().unwrap();
                let project = tempfile::tempdir().unwrap();
                let mut config = test_config(home.path(), &[]);
                config.project_dir = project.path();
                let sandbox = prepare(&config).unwrap();
                let result = authorize(|| preflight(&sandbox)).unwrap();
                assert_eq!(
                    result.unwrap_err(),
                    "Failed to run sandbox-exec: supervised launch cancelled"
                );
            },
        );
    }

    /// The entry is there before the session starts, also for a HOME that no
    /// earlier lookup in the launch wrote it for. Reads Apple's cache file and
    /// runs no shim, so a failure starts no `xcodebuild` in the sandbox.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_session_starts_with_a_licence_entry_for_apples_shims() {
        // A lookup in another process can drop the entry, so try three times,
        // each in a new process: a supervised process starts one session.
        let child = std::env::var_os("CPLT_SUPERVISOR_UNIT_TEST").is_some();
        let renewed = (1..=if child { 1 } else { 3 }).any(|attempt| {
            let result = std::panic::catch_unwind(|| {
                crate::supervisor::test_hooks::isolated(
                    "sandbox::tests::a_session_starts_with_a_licence_entry_for_apples_shims",
                    session_starts_with_a_licence_entry,
                );
            });
            if let Err(cause) = &result {
                use std::io::Write;
                let cause = cause.downcast_ref::<String>().map_or("", String::as_str);
                // Not `eprintln!`: the harness hides that when a retry passes.
                let _ = writeln!(
                    std::io::stderr(),
                    "licence entry: try {attempt} failed: {cause}"
                );
            }
            result.is_ok()
        });
        assert!(renewed, "no session started with a licence entry");
    }

    #[cfg(target_os = "macos")]
    fn session_starts_with_a_licence_entry() {
        let dir = std::process::Command::new("/usr/bin/xcode-select")
            .arg("-p")
            .output();
        let dir = String::from_utf8(dir.unwrap().stdout).unwrap();
        if !Path::new(dir.trim()).join("usr/bin/xcodebuild").exists() {
            eprintln!("needs a full Xcode: the command line tools keep no such entry");
            return;
        }
        let cache = Path::new(&profile::darwin_user_dirs().unwrap()[0]).join("xcrun_db");
        // Looked up before HOME changes, so only the renewal sees the new one.
        assert_ne!(crate::git::trusted_git(), Some(Path::new("/usr/bin/git")));
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().starts_with("XDG_") {
                // SAFETY: `isolated` runs this test alone in its own process.
                unsafe { std::env::remove_var(k) };
            }
        }
        // SAFETY: as above.
        unsafe { std::env::set_var("HOME", home.path()) };
        let mut config = test_config(home.path(), &[]);
        config.project_dir = project.path();
        let sandbox = prepare(&config).unwrap();
        let entry = format!("|{}|", home.path().display());
        let found = std::cell::Cell::new(false);
        let code = exec_sandboxed(
            &sandbox,
            Path::new("/usr/bin/true"),
            &[],
            project.path(),
            &[],
            &[],
            false,
            &[],
            &[],
            &crate::config::GhGuardPolicy::default(),
            &crate::config::GitGuardPolicy::default(),
            true,
            &|| {
                let db = std::fs::read(&cache).unwrap_or_default();
                found.set(String::from_utf8_lossy(&db).contains(&entry));
            },
        );
        assert_eq!(code, 0);
        assert!(found.get(), "no licence entry for the session's HOME");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn keychain_probe_gets_only_the_helper_env() {
        let before = crate::clean_env::helper_env_calls();
        // A stub, never the real keychain.
        assert_eq!(
            copilot_keychain_acct_via(Path::new("/usr/bin/true")),
            Ok(None)
        );
        assert_eq!(crate::clean_env::helper_env_calls(), before + 1);
    }

    /// #1164: literal and data-only write grants count, not only subpaths.
    #[test]
    fn write_grant_paths_reads_literals_and_every_write_kind() {
        let sbpl = "(allow file-write* (subpath \"/a\"))\n\
                    (allow file-write-data (literal \"/h/.konan/dependencies/cache/.lock\"))\n\
                    (allow file-write* (literal \"/h/.local/state/opencode/prompt-history.jsonl\"))\n\
                    (allow file-read* file-write* (literal \"/h/two-ops\"))\n\
                    (deny file-write* (subpath \"/b\"))\n\
                    (allow file-read* (subpath \"/c\"))";
        assert_eq!(
            write_grant_paths(sbpl),
            vec![
                PathBuf::from("/a"),
                PathBuf::from("/h/.konan/dependencies/cache/.lock"),
                PathBuf::from("/h/.local/state/opencode/prompt-history.jsonl"),
                PathBuf::from("/h/two-ops"),
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_unmasked_bus_refuses_the_broker() {
        // Outside /tmp, so bwrap's private /tmp does not hide it.
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let bus_path = dir.path().join("session-bus");
        std::fs::write(&bus_path, "").unwrap();
        let bus = BusEndpoints {
            paths: vec![bus_path.clone()],
            ..Default::default()
        };
        let masks = bubblewrap::DenyMasks::default();
        let why = mcp_refusal_text(Ok(()), &masks, &[], &bus).expect("refused");
        assert!(why.contains("session-bus"), "{why}");
        assert!(
            mcp_refusal_text(Err("no".into()), &masks, &[], &BusEndpoints::default()).is_some()
        );
        assert_eq!(
            mcp_refusal_text(Ok(()), &masks, &[], &BusEndpoints::default()),
            None
        );
        // Masked: accepted.
        let scratch = dir.path().join("scratch");
        std::fs::create_dir(&scratch).unwrap();
        let canon = bus_path.canonicalize().unwrap();
        let masks =
            bubblewrap::build_deny_masks(&[], std::slice::from_ref(&canon), &[], Some(&scratch));
        assert_eq!(mcp_refusal_text(Ok(()), &masks, &[], &bus), None);
        // A session bus named only by DBUS_SESSION_BUS_ADDRESS is one of the
        // endpoints checked.
        assert_eq!(
            parse_dbus_address("unix:path=/var/tmp/session-bus").paths,
            [PathBuf::from("/var/tmp/session-bus")]
        );
        assert!(hidden_by_private_mount(Path::new("/tmp/x"), &[]));
        assert!(!hidden_by_private_mount(
            Path::new("/var/tmp/session-bus"),
            &[]
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_bus_under_the_private_tmp_counts_as_hidden() {
        use landlock_mod::{FsAccess, FsRule};
        let rule = |p: &str, write: bool| FsRule {
            nofollow: false,
            path: PathBuf::from(p),
            access: FsAccess {
                read: true,
                write,
                execute: false,
                ioctl: false,
                create_dirs: false,
            },
        };
        let tmp_rule = [rule("/tmp", true)];
        assert!(hidden_by_private_mount(
            Path::new("/tmp/dbus-x/bus"),
            &tmp_rule
        ));
        assert!(hidden_by_private_mount(Path::new("/dev/shm/bus"), &[]));
        assert!(!hidden_by_private_mount(Path::new("/run/user/1/bus"), &[]));
        // Bound back in by a writable grant: reachable again.
        let back = [rule("/tmp", true), rule("/tmp/proj", true)];
        assert!(!hidden_by_private_mount(Path::new("/tmp/proj/bus"), &back));
        // So does a read-only one: bwrap binds it, and connect ignores ro.
        assert!(!hidden_by_private_mount(
            Path::new("/tmp/ro/bus"),
            &[rule("/tmp/ro", false)]
        ));
        assert_eq!(strip_control("a\x1b[31mb\nc"), "a?[31mb?c");
    }

    #[test]
    fn windows_exec_grants_are_named_only_while_interop_is_hidden() {
        let grants = |p: &[&str]| p.iter().map(PathBuf::from).collect::<Vec<_>>();
        for path in ["/mnt/c", "/mnt/c/tools", "/opt/tool.exe", "/opt/TOOL.EXE"] {
            let exec = grants(&["/opt/homebrew", path]);
            let warning = windows_exec_grants_warning(&exec, true).unwrap();
            assert!(warning.contains(&format!("run: {path}. ")), "{warning}");
            assert_eq!(windows_exec_grants_warning(&exec, false), None);
        }
        let ordinary = grants(&["/mnt/data/tools", "/mnt/wsl/tools", "/opt/exe"]);
        assert_eq!(windows_exec_grants_warning(&ordinary, true), None);
    }

    #[test]
    fn gpg_and_rootless_docker_turn_the_broker_off() {
        assert_eq!(mcp_flag_conflict(false, false), None);
        let gpg = mcp_flag_conflict(true, false).unwrap();
        assert!(gpg.starts_with("--allow-gpg-signing needs"), "{gpg}");
        assert!(gpg.contains("--no-mcp-broker <id>"), "{gpg}");
        let both = mcp_flag_conflict(true, true).unwrap();
        assert!(
            both.contains("--allow-gpg-signing and --allow-rootless-docker"),
            "{both}"
        );
        let json = crate::mcp_broker::status_json(
            &crate::mcp_broker::Detected::default(),
            None,
            false,
            false,
            false,
            Some(&both),
            &[],
            &crate::mcp_broker::GithubMcp::default(),
        );
        assert_eq!(json["platform_supported"], false);
        assert_eq!(json["off_reason"], both.as_str());
    }

    #[test]
    fn dbus_addresses_name_their_endpoints() {
        use super::{BusEndpoints, parse_dbus_address};
        use std::path::PathBuf;
        assert_eq!(
            parse_dbus_address("unix:path=/run/user/1000/bus"),
            BusEndpoints {
                paths: vec![PathBuf::from("/run/user/1000/bus")],
                ..Default::default()
            }
        );
        let off = parse_dbus_address("unix:path=/var/x%20y/bus,guid=1;unix:dir=/srv/d");
        assert_eq!(
            off.paths,
            [PathBuf::from("/var/x y/bus"), PathBuf::from("/srv/d")]
        );
        assert!(!off.abstract_socket && !off.other);
        assert!(parse_dbus_address("unix:abstract=/tmp/dbus-XYZ,guid=1").abstract_socket);
        assert!(parse_dbus_address("unix:tmpdir=/tmp").abstract_socket);
        assert!(parse_dbus_address("tcp:host=localhost,port=1").other);
        assert_eq!(parse_dbus_address(""), BusEndpoints::default());
        let rt = parse_dbus_address("unix:runtime=yes");
        assert!(rt.paths.is_empty() && !rt.other && !rt.abstract_socket);
        let list = parse_dbus_address("unix:abstract=/x;unix:path=/home/u/b%2cus");
        assert_eq!(list.paths, [PathBuf::from("/home/u/b,us")]);
        assert!(list.abstract_socket);
        for bad in [
            "unix:path",
            "unix:path=",
            "unix:guid=1",
            "garbage",
            "unix:path=/x%FF",
            "unix:path=/x%2",
        ] {
            let b = parse_dbus_address(bad);
            assert!(b.paths.is_empty() && b.other, "{bad}");
        }
        for bad in ["unix:path=/x%FF", "unix:path=/x%2"] {
            assert!(
                super::bus_mask_refusal(&parse_dbus_address(bad)).is_some(),
                "{bad}"
            );
        }
        for warn_only in [
            "unix:abstract=/x",
            "tcp:host=h,port=1",
            "unix:path=/b,broken",
        ] {
            assert!(super::bus_mask_refusal(&parse_dbus_address(warn_only)).is_none());
        }
        // A malformed field is reported, and the path it came with still masked.
        let half = parse_dbus_address("unix:path=/home/u/bus,broken");
        assert_eq!(half.paths, [PathBuf::from("/home/u/bus")]);
        assert!(half.other);
        assert!(parse_dbus_address("unix:path=/home/u/bus,foo=1").other);
    }

    #[test]
    fn keychain_kept_reason_is_copilot_only_and_names_deny_env() {
        assert_eq!(keychain_kept_reason(Agent::Claude, None, &[]), None);
        assert_eq!(keychain_kept_reason(Agent::Copilot, Some(false), &[]), None);
        let all: Vec<String> = ["GH_TOKEN", "GITHUB_TOKEN", "COPILOT_GITHUB_TOKEN"]
            .map(String::from)
            .to_vec();
        if ACCOUNT_MISMATCH.get().is_none() {
            assert_eq!(
                keychain_kept_reason(Agent::Copilot, None, &all).as_deref(),
                Some("no token: deny.env strips every token variable")
            );
            assert!(
                keychain_kept_reason(Agent::Copilot, None, &all[..2])
                    .unwrap()
                    .contains("gh auth token failed")
            );
        }
    }

    #[test]
    fn claude_keychain_nudge_only_without_token() {
        let n = claude_keychain_nudge;
        assert!(n(Agent::Claude, None, false, true).is_some());
        assert!(n(Agent::Claude, None, true, true).is_none());
        assert!(n(Agent::Claude, Some(false), false, true).is_none());
        assert!(n(Agent::Claude, None, false, false).is_none());
        assert!(n(Agent::Copilot, None, false, true).is_none());
    }

    // Fake homes live under /fake, not /home: /home is an automount on
    // macOS, and every lookup of a missing name there costs tens of
    // milliseconds. Policy generation resolves dozens of home paths per call,
    // which made this module take minutes on the macOS CI runner.

    /// #551: without bubblewrap a credential linked into a grant is named at
    /// launch with its target and the grant; under bubblewrap only one the
    /// masks do not cover is, and with a reason that says so.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_linked_credential_warns_unless_bubblewrap_masked_it() {
        let base = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let dotfiles = base.path().canonicalize().unwrap();
        let ssh = dotfiles.join("ssh");
        std::fs::create_dir(&ssh).unwrap();
        let links = [landlock_mod::CredentialLink {
            rel: ".ssh",
            named: dotfiles.join(".ssh"),
            target: ssh.clone(),
            grant: dotfiles.clone(),
        }];

        let w = unmasked_credential_warnings(&links, None);
        assert_eq!(w.len(), 1, "{w:?}");
        for part in [
            "~/.ssh".to_string(),
            format!("resolves to {}", ssh.display()),
            format!("granted {}", dotfiles.display()),
            "Bubblewrap is not active".to_string(),
        ] {
            assert!(w[0].contains(&part), "missing {part:?} in {}", w[0]);
        }

        let masked = bubblewrap::build_deny_masks(&[], &[], &links, None);
        assert!(unmasked_credential_warnings(&links, Some(&masked)).is_empty());

        let unmasked = bubblewrap::build_deny_masks(&[], &[], &[], None);
        let w = unmasked_credential_warnings(&links, Some(&unmasked));
        assert!(w.len() == 1 && w[0].contains("could not mask"), "{w:?}");
    }

    #[test]
    fn host_gradle_warning_needs_a_shared_loopback_and_a_running_daemon() {
        let base = tempfile::tempdir().unwrap();
        let home = base.path().canonicalize().unwrap();
        let dirs = [home.join(".gradle/daemon")];
        std::fs::create_dir_all(dirs[0].join("8.14.8")).unwrap();
        let daemon = crate::gradle_init::tests::Process::start(&[
            "org.gradle.launcher.daemon.bootstrap.GradleDaemon",
        ]);
        let log = format!("8.14.8/daemon-{}.out.log", daemon.0.id());
        std::fs::write(dirs[0].join(log), "").unwrap();

        let mut config = test_config(&home, &[]);
        let warning = |c: &SandboxConfig| host_gradle_warning(c, &dirs, || " NOTE".into());
        let off = warning(&config);
        config.allow_localhost_any = true;
        let on = warning(&config);
        config.netns = true;
        let netns = warning(&config);
        config.netns = false;
        let add = |version: &str| {
            let dir = dirs[0].join(version);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(format!("daemon-{}.out.log", daemon.0.id())), "").unwrap();
        };
        add("9.2.1");
        let two = warning(&config).unwrap();
        ["7.1", "7.2", "7.3", "7.4"].into_iter().for_each(add);
        let many = warning(&config).unwrap();
        std::fs::remove_dir_all(&dirs[0]).unwrap();
        add("a name in words");
        let unnamed = warning(&config).unwrap();
        drop(daemon);
        let ended = warning(&config);

        assert_eq!(off, None, "allow_localhost_any is off");
        let on = on.expect("a daemon is running");
        assert!(
            on.contains("(Gradle 8.14.8)") && on.ends_with(" NOTE"),
            "{on}"
        );
        assert!(on.contains("`gradle --stop` with that version"), "{on}");
        assert!(
            two.contains("(Gradle 8.14.8, 9.2.1)") && two.contains("with each of those versions"),
            "{two}"
        );
        assert!(many.contains("7.4, 8.14.8, ...)"), "{many}");
        assert!(
            unnamed.contains("is running. With") && unnamed.contains("`gradle --stop` outside"),
            "{unnamed}"
        );
        assert_eq!(netns.is_none(), cfg!(target_os = "linux"), "{netns:?}");
        assert_eq!(ended, None, "only files left behind");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn readable_gradle_daemon_state_is_noted_unless_masked() {
        let base = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let home = base.path().canonicalize().unwrap();
        let dirs = [home.join(".gradle/daemon")];
        std::fs::create_dir_all(&dirs[0]).unwrap();
        let rules = [landlock_mod::FsRule {
            nofollow: false,
            path: home.join(".gradle"),
            access: landlock_mod::FsAccess {
                read: true,
                write: false,
                execute: false,
                ioctl: false,
                create_dirs: false,
            },
        }];
        let masks =
            |host: &[PathBuf]| bubblewrap::plan_deny_masks(&[], &[], &[], &[], host, None, true);

        assert!(
            unmasked_gradle_note(&dirs, &rules, None).is_empty(),
            "nothing to note before Gradle has run on the host"
        );
        std::fs::create_dir(dirs[0].join("8.14")).unwrap();
        let w = unmasked_gradle_note(&dirs, &rules, None);
        assert!(w.contains("Install bubblewrap"), "{w:?}");
        let w = unmasked_gradle_note(&dirs, &rules, Some(&masks(&[])));
        assert!(w.contains("could not mask"), "{w:?}");
        assert!(unmasked_gradle_note(&dirs, &rules, Some(&masks(&dirs))).is_empty());
        assert!(unmasked_gradle_note(&dirs, &[], None).is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn validates_only_a_live_created_playwright_socket_capability() {
        let guard = crate::scratch::SessionSocketDir::create().expect("create socket dir");
        let path = guard.path().to_path_buf();

        validate_playwright_socket_capability(Some(&path)).expect("live capability must validate");
        drop(guard);

        assert_eq!(
            validate_playwright_socket_capability(Some(&path)).unwrap_err(),
            "Playwright socket dir does not exist"
        );
    }

    /// An inspection (`--print-profile`, `cplt check`, the doctor probe) gets
    /// no missing-dir masks, because bwrap would create their mountpoints in
    /// HOME. A launch with the key on gets them, fish's `conf.d` included.
    #[test]
    fn missing_dir_masks_are_empty_when_inspecting() {
        let home = tempfile::tempdir().unwrap();
        let dirs = Agent::shell_config_dirs(
            "fish",
            &home.path().join(".config"),
            &home.path().join(".local/share"),
        );
        let mut config = test_config(home.path(), &[]);
        config.agent = Agent::Shell;
        config.agent_dirs = &dirs;
        config.mask_missing_deny_paths = true;
        let launch = missing_dir_masks(&config, false);
        assert!(launch.iter().any(|p| p.ends_with("conf.d")), "{launch:?}");
        assert!(!launch.iter().any(|p| p.ends_with("config.fish")));
        assert!(missing_dir_masks(&config, true).is_empty());
        config.mask_missing_deny_paths = false;
        assert!(missing_dir_masks(&config, false).is_empty());
    }

    /// Antigravity leaves `antigravity-cli/plugins` as a link to
    /// `config/plugins`. Only the target is bound or masked; a link that ends
    /// anywhere else stays in the list.
    #[test]
    fn a_link_to_another_persistence_path_is_not_bound() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        let new = home.join(".gemini/config/plugins");
        let old = home.join(".gemini/antigravity-cli/plugins");
        std::fs::create_dir_all(new.parent().unwrap()).unwrap();
        std::fs::create_dir_all(old.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&new, &old).unwrap();
        let dirs = Agent::Antigravity.config_dirs(&home);
        let mut config = test_config(&home, &[]);
        config.agent = Agent::Antigravity;
        config.agent_dirs = &dirs;
        config.mask_missing_deny_paths = true;

        let masks = missing_dir_masks(&config, false);
        assert_eq!(masks.iter().filter(|p| **p == new).count(), 1, "{masks:?}");
        for missing in [true, false] {
            if !missing {
                std::fs::create_dir(&new).unwrap();
            }
            let binds = agent_persistence_binds(&config);
            assert!(binds.contains(&new), "missing {missing}: {binds:?}");
            assert!(!binds.contains(&old), "missing {missing}: {binds:?}");
        }

        std::fs::remove_file(&old).unwrap();
        std::fs::create_dir(home.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(home.join("elsewhere"), &old).unwrap();
        assert!(agent_persistence_binds(&config).contains(&old));
    }

    #[test]
    fn missing_dir_masks_worktree_config_candidates_and_untrusted_config() {
        let base = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(base.path()).unwrap();
        let home = root.join("home");
        let project = root.join("repo");
        let git = project.join(".git");
        let wt = git.join("worktrees/wt");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&wt).unwrap();
        // A non-directory entry under `worktrees/` is not a worktree parent.
        std::fs::write(git.join("worktrees/not_a_dir"), "").unwrap();

        let mut config = test_config(&home, &[]);
        config.project_dir = &project;
        config.allow_git_config_write = false;
        config.mask_missing_deny_paths = true;

        // `worktreeConfig` absent: no `config.worktree` candidate.
        std::fs::write(git.join("config"), "[core]\n\tbare = false\n").unwrap();
        assert!(
            !missing_dir_masks(&config, false)
                .iter()
                .any(|p| p.ends_with("config.worktree"))
        );

        // Enabled (case-insensitive section/key, comments, bare boolean, override,
        // and fail-closed on unescaped trailing backslash continuation).
        for (cfg_text, expected) in [
            ("[Extensions]\n\tWorktreeConfig = TRUE ; comment\n", true),
            ("[ extensions ] worktreeConfig\n", true),
            ("[extensions]\nworktreeConfig = 1\n", true),
            ("[extensions]\nworktreeConfig = tr\\\nue\n", true),
            ("[extensions]\nworktreeConfig = tr\\   \nue\n", true),
            ("[exten\\\nsions]\nworktreeConfig = false\n", true),
            (
                "[extensions]\nother = \"a\\\\\"\nworktreeConfig = false\n",
                false,
            ),
            (
                "[extensions]\nworktreeConfig = true\nworktreeConfig = false\n",
                false,
            ),
            ("[extensions \"sub\"]\nworktreeConfig = true\n", false),
        ] {
            std::fs::write(git.join("config"), cfg_text).unwrap();
            assert_eq!(
                git_config_enables_worktree_config(&git),
                expected,
                "{cfg_text}"
            );
        }

        std::fs::write(
            git.join("config"),
            "[extensions]\n\tworktreeConfig = true\n",
        )
        .unwrap();
        let masks = missing_dir_masks(&config, false);
        let root_cw = git.join("config.worktree");
        let wt_cw = wt.join("config.worktree");
        assert!(masks.contains(&root_cw), "{masks:?}");
        assert!(masks.contains(&wt_cw), "{masks:?}");
        assert!(
            !masks
                .iter()
                .any(|p| p == &git.join("worktrees/not_a_dir/config.worktree")),
            "{masks:?}"
        );

        // Main-worktree launch (`git_common_dir = None`): `pin_paths`,
        // `ro_protect_paths` and `missing_dir_masks` all cover `.git/worktrees/wt`.
        assert!(config.git_common_dir.is_none());
        let (write_roots, git_dirs) = super::git_roots(&config, &[]);
        let wt_pins = super::linked_worktree_pin_paths(&write_roots, &git_dirs).unwrap();
        assert!(wt_pins.contains(&git.join("worktrees")), "{wt_pins:?}");
        assert!(wt_pins.contains(&wt), "{wt_pins:?}");
        #[cfg(target_os = "linux")]
        {
            let pins = super::pin_paths(&config, &[], &[]).unwrap();
            assert!(pins.contains(&git.join("worktrees")), "{pins:?}");
            assert!(pins.contains(&wt), "{pins:?}");
            let ro = super::ro_protect_paths(&config, &[], &[]).unwrap();
            assert!(ro.contains(&wt_cw), "{ro:?}");
        }

        // Key off, inspect_only, or allow_git_config_write = true: no mask.
        config.mask_missing_deny_paths = false;
        assert!(missing_dir_masks(&config, false).is_empty());
        config.mask_missing_deny_paths = true;
        assert!(missing_dir_masks(&config, true).is_empty());
        config.allow_git_config_write = true;
        assert!(
            !missing_dir_masks(&config, false)
                .iter()
                .any(|p| p.ends_with("config.worktree"))
        );
        config.allow_git_config_write = false;

        // `unmasked_missing_dirs` recognizes `--ro-bind /dev/null <path>`.
        let cw_str = root_cw.to_string_lossy().into_owned();
        let args = vec!["--ro-bind".to_string(), "/dev/null".to_string(), cw_str];
        assert!(unmasked_missing_dirs(std::slice::from_ref(&root_cw), &args).is_empty());

        // Missing `.git/config`: not enabled.
        std::fs::remove_file(git.join("config")).unwrap();
        assert!(!git_config_enables_worktree_config(&git));

        // Symlink, FIFO and oversize `.git/config` are not read (`read_untrusted`),
        // and fail closed (treated as enabled so `config.worktree` stays masked).
        let real_cfg = root.join("outside_config");
        std::fs::write(&real_cfg, "[core]\nbare = false\n").unwrap();
        std::os::unix::fs::symlink(&real_cfg, git.join("config")).unwrap();
        assert!(git_config_enables_worktree_config(&git));

        std::fs::remove_file(git.join("config")).unwrap();
        crate::untrusted::tests::mkfifo(&git.join("config"));
        let git_cl = git.clone();
        assert!(crate::untrusted::tests::bounded(move || {
            git_config_enables_worktree_config(&git_cl)
        }));

        std::fs::remove_file(git.join("config")).unwrap();
        let oversize = format!(
            "[core]\nbare = false\n# {}",
            "x".repeat(usize::try_from(GIT_CONFIG_LIMIT).unwrap())
        );
        std::fs::write(git.join("config"), oversize).unwrap();
        assert!(git_config_enables_worktree_config(&git));
        let masks = missing_dir_masks(&config, false);
        assert!(
            masks.contains(&root_cw) && masks.contains(&wt_cw),
            "{masks:?}"
        );
    }

    /// A keyed overlay whose target the macOS profile cannot name refuses the
    /// launch instead of dropping the deny.
    #[cfg(target_os = "macos")]
    #[test]
    fn readonly_host_tool_paths_refuses_an_unnameable_overlay_target() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir_all(home.join(".cache/uv(real)")).unwrap();
        std::os::unix::fs::symlink(home.join(".cache/uv(real)"), home.join(".cache/uv")).unwrap();
        crate::with_env_lock_no_xdg(|| {
            let mut config = test_config(&home, &[]);
            assert_eq!(validate_hard_denied_grants(&config), Ok(()));
            config.readonly_host_tool_paths = true;
            let err = validate_hard_denied_grants(&config).unwrap_err();
            assert!(err.contains("uv(real)"), "{err}");
        });
    }

    #[test]
    fn host_persistence_paths_protected_only_under_a_write_grant() {
        let home = Path::new("/h");
        let mut config = test_config(home, &[]);
        assert!(host_persistence_protect_paths(&config).is_empty());
        let profile = generate_profile(&config, &[]);
        assert!(!profile.contains("Host login and autostart"), "{profile}");

        let grant = [PathBuf::from("/h")];
        config.extra_write = &grant;
        let paths = host_persistence_protect_paths(&config);
        for p in [
            "/h/.zshrc",
            "/h/Library/LaunchAgents",
            "/h/.config/systemd/user",
        ] {
            assert!(paths.contains(&PathBuf::from(p)), "{p}: {paths:?}");
        }
        let profile = generate_profile(&config, &[]);
        let deny = "(deny file-write* (subpath \"/h/.zshrc\"))";
        let allow = "(allow file-write* (subpath \"/h\"))";
        assert!(
            profile.find(allow).unwrap() < profile.find(deny).unwrap(),
            "deny must follow the user allow: {profile}"
        );

        // A narrower grant protects only what it covers.
        let grant = [PathBuf::from("/h/.config")];
        config.extra_write = &grant;
        let paths = host_persistence_protect_paths(&config);
        assert!(
            paths.contains(&PathBuf::from("/h/.config/fish")),
            "{paths:?}"
        );
        assert!(!paths.contains(&PathBuf::from("/h/.zshrc")), "{paths:?}");

        // A project inside a persistence path stays writable.
        let grant = [PathBuf::from("/h")];
        config.extra_write = &grant;
        config.project_dir = Path::new("/h/bin/tool");
        assert!(!host_persistence_protect_paths(&config).contains(&PathBuf::from("/h/bin")));
    }

    #[test]
    fn host_persistence_missing_paths_are_masked_or_warned() {
        let home = tempfile::tempdir().unwrap();
        let h = std::fs::canonicalize(home.path()).unwrap();
        std::fs::write(h.join(".zshrc"), "").unwrap();
        let grant = [h.clone()];
        let mut config = test_config(&h, &[]);
        config.extra_write = &grant;
        let masks = host_persistence_missing_masks(&config);
        assert!(masks.contains(&h.join(".bashrc")), "{masks:?}");
        assert!(masks.contains(&h.join("bin")), "{masks:?}");
        assert!(!masks.contains(&h.join(".zshrc")), "exists: {masks:?}");
        assert!(!masks.contains(&h.join(".bash_profile")), "{masks:?}");
        assert!(!masks.contains(&h.join(".ssh/rc")), "{masks:?}");

        // Without bubblewrap every covered path is named in the warning.
        let all = host_persistence_unprotected(&config, None);
        assert!(all.contains(&h.join(".zshrc")), "{all:?}");
        let w = host_persistence_warning(&config, &all).unwrap();
        assert!(
            w.contains(&h.display().to_string()) && w.contains(".zshrc"),
            "{w}"
        );

        // With it, only missing paths no mask covers remain.
        let args: Vec<String> = ["--ro-bind", "/dev/null"]
            .iter()
            .map(std::string::ToString::to_string)
            .chain([h.join(".bashrc").display().to_string()])
            .collect();
        let left = host_persistence_unprotected(&config, Some(&args));
        assert!(!left.contains(&h.join(".bashrc")), "{left:?}");
        assert!(!left.contains(&h.join(".zshrc")), "{left:?}");
        assert!(left.contains(&h.join(".bash_profile")), "{left:?}");

        config.extra_write = &[];
        assert!(
            host_persistence_warning(&config, &host_persistence_unprotected(&config, None))
                .is_none()
        );
    }

    #[test]
    fn host_persistence_grant_classifies_broader_and_explicit() {
        let home = Path::new("/h");
        let broader = Some(PersistenceGrant::Broader);
        let explicit = Some(PersistenceGrant::Explicit);
        for p in ["/", "/h", "/h/Library", "/h/.config", "/h/.local"] {
            assert_eq!(host_persistence_grant(home, Path::new(p)), broader, "{p}");
        }
        for p in [
            "/h/Library/LaunchAgents",
            "/h/.config/fish/conf.d",
            "/h/bin",
        ] {
            assert_eq!(host_persistence_grant(home, Path::new(p)), explicit, "{p}");
        }
        for p in ["/h/Repos", "/h/.cache", "/opt"] {
            assert_eq!(host_persistence_grant(home, Path::new(p)), None, "{p}");
        }
        // A symlinked spelling of home, and a grant on an entry's link target.
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let real = root.join("home");
        std::fs::create_dir(&real).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(host_persistence_grant(&real, &link), broader);
        let dots = root.join("dotfiles/fish");
        std::fs::create_dir_all(&dots).unwrap();
        std::fs::create_dir_all(real.join(".config")).unwrap();
        std::os::unix::fs::symlink(&dots, real.join(".config/fish")).unwrap();
        assert_eq!(host_persistence_grant(&real, &dots), explicit);
    }

    #[test]
    fn host_persistence_explicit_grant_wins_and_ancestors_are_pinned() {
        let home = Path::new("/h");
        let mut config = test_config(home, &[]);
        let grants = [PathBuf::from("/h"), PathBuf::from("/h/.local/bin")];
        config.extra_write = &grants;
        let paths = host_persistence_protect_paths(&config);
        assert!(
            !paths.contains(&PathBuf::from("/h/.local/bin")),
            "{paths:?}"
        );
        assert!(paths.contains(&PathBuf::from("/h/.zshrc")), "{paths:?}");
        let w = host_persistence_explicit_warnings(&config);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("/h/.local/bin is a known"), "{w:?}");
        let profile = generate_profile(&config, &[]);
        assert!(
            !profile.contains("(subpath \"/h/.local/bin\"))\n(deny"),
            "{profile}"
        );
        assert!(
            !profile.contains("(deny file-write* (subpath \"/h/.local/bin\"))"),
            "{profile}"
        );

        let pins = host_persistence_pin_dirs(&config);
        for d in [
            "/h/Library",
            "/h/.config",
            "/h/.config/systemd",
            "/h/.local/share/systemd",
        ] {
            assert!(pins.contains(&PathBuf::from(d)), "{d}: {pins:?}");
        }
        assert!(!pins.contains(&PathBuf::from("/h")), "{pins:?}");
        assert!(
            profile.contains("(deny file-write-unlink (literal \"/h/.config/systemd\"))"),
            "{profile}"
        );
        assert!(profile.contains("zcompdump"), "{profile}");
    }

    #[test]
    fn host_persistence_inner_grant_exempts_only_its_subtree() {
        let home = Path::new("/h");
        let mut config = test_config(home, &[]);
        let grants = [PathBuf::from("/h"), PathBuf::from("/h/.config/fish/conf.d")];
        config.extra_write = &grants;
        assert!(
            host_persistence_protect_paths(&config).contains(&PathBuf::from("/h/.config/fish"))
        );
        assert_eq!(
            host_persistence_exempt_grants(&config),
            [PathBuf::from("/h/.config/fish/conf.d")]
        );
        let profile = generate_profile(&config, &[]);
        assert!(
            profile.contains(
                "(deny file-write* (require-all (subpath \"/h/.config/fish\") (require-not (subpath \"/h/.config/fish/conf.d\"))))"
            ),
            "{profile}"
        );
        let w = host_persistence_explicit_warnings(&config);
        assert!(
            w[0].contains("the rest of /h/.config/fish stays read-only"),
            "{w:?}"
        );

        // An explicit ~/.zshrc keeps the other rc files and the siblings denied.
        let grants = [PathBuf::from("/h"), PathBuf::from("/h/.zshrc")];
        config.extra_write = &grants;
        let paths = host_persistence_protect_paths(&config);
        assert!(!paths.contains(&PathBuf::from("/h/.zshrc")), "{paths:?}");
        assert!(paths.contains(&PathBuf::from("/h/.zprofile")), "{paths:?}");
        assert_eq!(host_persistence_zsh_dirs(&config), [PathBuf::from("/h")]);
    }

    #[test]
    fn zsh_siblings_are_recognised() {
        assert!(is_zsh_sibling(Path::new("/h/.zshrc.zwc")));
        assert!(is_zsh_sibling(Path::new("/h/.zcompdump-host-5.9")));
        assert!(!is_zsh_sibling(Path::new("/h/.zshrc")));
        assert!(!is_zsh_sibling(Path::new("/h/other.zwc")));
    }

    /// The missing directories above the protected paths and above a
    /// `core.hooksPath` directory are planned, and creating them leaves an
    /// existing one alone.
    #[test]
    fn protected_ancestors_are_planned_and_created_when_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("p");
        std::fs::create_dir_all(project.join(".github")).unwrap();
        let hooks = [project.join("tools/hooks/_")];
        let config = SandboxConfig {
            project_dir: &project,
            repo_hooks_dirs: &hooks,
            ..test_config(tmp.path(), &[])
        };
        let created = create_missing_dirs(&planned_protected_ancestors(&config));
        for d in [
            ".opencode",
            ".agents",
            ".pi",
            ".claude",
            "tools",
            "tools/hooks",
        ] {
            assert!(created.contains(&project.join(d)), "{d}: {created:?}");
            assert!(project.join(d).is_dir());
        }
        assert!(!created.contains(&project.join(".github")));
        assert!(!project.join("tools/hooks/_").exists());
    }

    /// An unreadable `core.hooksPath` refuses the launch, with what to do.
    #[test]
    fn unreadable_hooks_path_refuses_the_launch() {
        let tmp = tempfile::tempdir().unwrap();
        let problem = ["/p: timed out".to_string()];
        let config = SandboxConfig {
            repo_hooks_unreadable: &problem,
            ..test_config(tmp.path(), &[])
        };
        let err = refuse_unreadable_hooks_path(&config).unwrap_err();
        assert!(
            err.contains("/p: timed out") && err.contains("launch again"),
            "{err}"
        );
        assert!(refuse_unreadable_hooks_path(&test_config(tmp.path(), &[])).is_ok());
    }

    /// The git directory a root's own `.git` file names is protected whether
    /// or not git can read it, unless it lies outside every writable root. A
    /// `.git` file that leads nowhere refuses the launch.
    #[test]
    fn launch_git_dirs_come_from_disk_when_git_cannot_read_them() {
        crate::with_env_lock_no_xdg(|| {
            let tmp = tempfile::tempdir().unwrap();
            let base = std::fs::canonicalize(tmp.path()).unwrap();
            let project = base.join("p");
            for d in ["p/.bare/refs", "p/objects", "outside/refs"] {
                std::fs::create_dir_all(base.join(d)).unwrap();
            }
            let config = SandboxConfig {
                project_dir: &project,
                ..test_config(&base, &[])
            };
            assert_eq!(launch_git_dirs(&config), Ok(vec![]), "no repository");
            std::fs::write(project.join(".git"), "gitdir: .bare\n").unwrap();
            assert_eq!(launch_git_dirs(&config), Ok(vec![project.join(".bare")]));
            std::fs::write(project.join(".git"), "gitdir: ../outside\n").unwrap();
            assert_eq!(launch_git_dirs(&config), Ok(vec![]), "outside every root");
            std::fs::write(project.join(".git"), "gitdir: .gone\n").unwrap();
            let err = launch_git_dirs(&config).unwrap_err();
            assert!(err.contains("does not lead to a git directory"), "{err}");
            std::fs::create_dir(project.join("a\"b")).unwrap();
            std::fs::write(project.join(".git"), "gitdir: a\"b\n").unwrap();
            assert_eq!(
                launch_git_dirs(&config),
                Ok(vec![]),
                "a name no rule can hold"
            );
            let roots = std::slice::from_ref(&project);
            assert_eq!(unnameable_git_dirs(roots), [project.join("a\"b")]);
            std::fs::write(project.join(".git"), "gitdir: .bare\n").unwrap();
            assert_eq!(unnameable_git_dirs(roots), Vec::<PathBuf>::new());
            // A bare repository with only its `config` left.
            std::fs::remove_file(project.join(".git")).unwrap();
            let config_text = "[core]\n\trepositoryformatversion = 0\n";
            std::fs::write(project.join("config"), config_text).unwrap();
            assert_eq!(launch_git_dirs(&config), Ok(vec![project.clone()]));
        });
    }

    /// The pins of `project` alone, relative to it.
    fn git_pins(config: &SandboxConfig) -> Vec<String> {
        let git_dirs = launch_git_dirs(config).unwrap();
        git_dir_path_pins(config, &git_dirs)
            .iter()
            .map(|p| {
                let base = config.home_dir;
                p.strip_prefix(base).unwrap().display().to_string()
            })
            .collect()
    }

    /// Every name on the way to a git directory is kept in place, as the
    /// `.git` file spells it and as it resolves; nothing beside it is.
    #[test]
    fn names_on_the_way_to_a_git_directory_are_pinned() {
        crate::with_env_lock_no_xdg(|| {
            let tmp = tempfile::tempdir().unwrap();
            let base = std::fs::canonicalize(tmp.path()).unwrap();
            let project = base.join("p");
            for d in ["p/d/e/.bare", "p/r/s/gd", "p/other", "p/shared/x/refs"] {
                std::fs::create_dir_all(base.join(d)).unwrap();
            }
            let config = SandboxConfig {
                project_dir: &project,
                ..test_config(&base, &[])
            };
            assert!(git_pins(&config).is_empty(), "no repository");

            std::fs::write(project.join(".git"), "gitdir: d/e/.bare\n").unwrap();
            assert_eq!(git_pins(&config), ["p/.git", "p/d", "p/d/e", "p/d/e/.bare"]);

            // The resolved directory alone, when nothing on disk leads to it.
            let bare = [project.join("d/e/.bare")];
            std::fs::remove_file(project.join(".git")).unwrap();
            assert_eq!(
                git_dir_path_pins(&config, &bare),
                [project.join("d"), project.join("d/e")]
            );

            // A link in the pointer path, itself reached through a link.
            std::os::unix::fs::symlink("m", project.join("l")).unwrap();
            std::os::unix::fs::symlink("r/s", project.join("m")).unwrap();
            std::fs::write(project.join(".git"), "gitdir: l/gd\n").unwrap();
            assert_eq!(
                git_pins(&config),
                ["p/.git", "p/l", "p/m", "p/r", "p/r/s", "p/r/s/gd"]
            );

            // A `commondir` through a link.
            std::os::unix::fs::symlink("shared", project.join("c")).unwrap();
            std::fs::write(project.join("r/s/gd/commondir"), "../../../c/x\n").unwrap();
            let pins = git_pins(&config);
            for want in ["p/c", "p/shared", "p/shared/x", "p/l", "p/r/s"] {
                assert!(pins.iter().any(|p| p == want), "{want}: {pins:?}");
            }
            assert!(!pins.iter().any(|p| p == "p/other"), "{pins:?}");

            // A name no rule can hold is left out and reported.
            std::os::unix::fs::symlink("r/s", project.join("q\"q")).unwrap();
            std::fs::write(project.join(".git"), "gitdir: q\"q/gd\n").unwrap();
            assert!(!git_pins(&config).iter().any(|p| p.contains('"')));
            assert_eq!(
                unnameable_git_dirs(std::slice::from_ref(&project)),
                [project.join("q\"q")]
            );
        });
    }

    /// An ordinary repository gets no extra pins, and a repository below or
    /// around another writable root is covered from the outermost one.
    #[test]
    fn git_directory_pins_follow_every_writable_root() {
        crate::with_env_lock_no_xdg(|| {
            let tmp = tempfile::tempdir().unwrap();
            let base = std::fs::canonicalize(tmp.path()).unwrap();
            let project = base.join("p");
            for d in [
                "p/.git/refs",
                "p/libs/x/gits/.bare",
                "w/a/store/.bare",
                "w/a/tree/src",
                "main/.git/worktrees/wt",
            ] {
                std::fs::create_dir_all(base.join(d)).unwrap();
            }
            let named = [base.join("p/libs/x")];
            let config = SandboxConfig {
                project_dir: &project,
                named_roots: &named,
                ..test_config(&base, &[])
            };
            assert!(git_pins(&config).is_empty(), "ordinary repositories");

            std::fs::write(named[0].join(".git"), "gitdir: gits/.bare\n").unwrap();
            assert_eq!(
                git_pins(&config),
                [
                    "p/libs",
                    "p/libs/x",
                    "p/libs/x/.git",
                    "p/libs/x/gits",
                    "p/libs/x/gits/.bare"
                ]
            );

            // The project sits inside an `allow.write` root, below the
            // directory that holds the `.git` file.
            let write = [base.join("w")];
            let src = base.join("w/a/tree/src");
            std::fs::write(base.join("w/a/tree/.git"), "gitdir: ../store/.bare\n").unwrap();
            let config = SandboxConfig {
                project_dir: &src,
                extra_write: &write,
                ..test_config(&base, &[])
            };
            let pins = git_pins(&config);
            for want in ["w/a", "w/a/tree", "w/a/tree/.git", "w/a/store"] {
                assert!(pins.iter().any(|p| p == want), "{want}: {pins:?}");
            }

            // A linked worktree: the shared directory is writable, so the
            // worktree's own directory inside it keeps its name.
            let wt = base.join("wt");
            std::fs::create_dir(&wt).unwrap();
            let admin = base.join("main/.git/worktrees/wt");
            std::fs::write(wt.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
            std::fs::write(admin.join("commondir"), "../..\n").unwrap();
            let common = base.join("main/.git");
            let config = SandboxConfig {
                project_dir: &wt,
                git_common_dir: Some(&common),
                ..test_config(&base, &[])
            };
            assert_eq!(
                git_pins(&config),
                ["main/.git/worktrees", "main/.git/worktrees/wt", "wt/.git"]
            );
        });
    }

    /// On a case-insensitive volume a `.git` file can spell the root itself in
    /// another letter case.
    #[cfg(target_os = "macos")]
    #[test]
    fn git_directory_pins_follow_a_root_in_another_letter_case() {
        crate::with_env_lock_no_xdg(|| {
            let tmp = tempfile::tempdir().unwrap();
            let base = std::fs::canonicalize(tmp.path()).unwrap();
            let project = base.join("p");
            std::fs::create_dir_all(project.join("r/gd")).unwrap();
            if !base.join("P").exists() {
                return; // case-sensitive volume
            }
            std::os::unix::fs::symlink("r", project.join("l")).unwrap();
            let pointer = format!("gitdir: {}/P/l/gd\n", base.display());
            std::fs::write(project.join(".git"), pointer).unwrap();
            let config = SandboxConfig {
                project_dir: &project,
                ..test_config(&base, &[])
            };
            assert_eq!(git_pins(&config), ["p/.git", "p/l", "p/r", "p/r/gd"]);
        });
    }

    /// Bubblewrap binds the directories; a link cannot be a mountpoint.
    #[cfg(target_os = "linux")]
    #[test]
    fn bubblewrap_pins_the_directories_above_a_git_directory() {
        crate::with_env_lock_no_xdg(|| {
            let tmp = tempfile::tempdir().unwrap();
            let base = std::fs::canonicalize(tmp.path()).unwrap();
            let project = base.join("p");
            std::fs::create_dir_all(project.join("r/s/gd/refs")).unwrap();
            std::os::unix::fs::symlink("r", project.join("l")).unwrap();
            std::fs::write(project.join(".git"), "gitdir: l/s/gd\n").unwrap();
            let config = SandboxConfig {
                project_dir: &project,
                ..test_config(&base, &[])
            };
            let pins = pin_paths(&config, &launch_git_dirs(&config).unwrap(), &[]).unwrap();
            assert!(pins.contains(&project.join("r")), "{pins:?}");
            assert!(pins.contains(&project.join("r/s")), "{pins:?}");
            assert!(!pins.contains(&project.join("l")), "{pins:?}");
        });
    }

    /// No list is a refusal, unless there is nothing to list.
    #[test]
    fn linked_worktree_dirs_refuses_a_list_it_cannot_read() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let git = dir.path().join(".git");
        assert_eq!(linked_worktree_dirs(&git), Ok(vec![]));
        std::fs::write(&git, "gitdir: elsewhere\n").unwrap();
        assert_eq!(linked_worktree_dirs(&git), Ok(vec![]));
        std::fs::remove_file(&git).unwrap();
        let list = git.join("worktrees");
        std::fs::create_dir_all(list.join("wt")).unwrap();
        assert_eq!(linked_worktree_dirs(&git), Ok(vec![list.join("wt")]));
        std::fs::set_permissions(&list, std::fs::Permissions::from_mode(0o000)).unwrap();
        let got = linked_worktree_dirs(&git);
        std::fs::set_permissions(&list, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(got.unwrap_err().contains("could not list"));
    }

    /// A git directory made with `git init`, with `more` added to its config.
    fn git_dir_with_config(base: &Path, more: &str) -> PathBuf {
        use std::io::Write as _;
        std::fs::create_dir_all(base).unwrap();
        let out = crate::git::try_output(base, &["init", "--quiet"]);
        let init = out.unwrap_or_else(|_| panic!("git init"));
        assert!(init.status.success(), "{init:?}");
        let git_dir = base.join(".git");
        let mut config = std::fs::OpenOptions::new()
            .append(true)
            .open(git_dir.join("config"))
            .unwrap();
        write!(config, "{more}").unwrap();
        git_dir
    }

    /// What `git init` writes, `core.bare = false` included, and a directory
    /// with no config, read the same with a `commondir`.
    #[test]
    fn commondir_changes_nothing_in_an_ordinary_repository() {
        let dir = tempfile::tempdir().unwrap();
        for (name, more) in [
            ("plain", ""),
            ("files", "[extensions]\n\trefStorage = files\n"),
            ("missing-include", "[include]\n\tpath = nowhere\n"),
        ] {
            let git_dir = git_dir_with_config(&dir.path().join(name), more);
            let config = std::fs::read_to_string(git_dir.join("config")).unwrap();
            assert!(config.contains("bare = false"), "{config}");
            assert_eq!(commondir_changes_git(&git_dir), None, "{name}");
        }
        assert_eq!(commondir_changes_git(dir.path()), None);
    }

    #[test]
    fn commondir_changes_a_repository_with_core_bare() {
        let dir = tempfile::tempdir().unwrap();
        for (i, more) in [
            "[core]\n\tbare = true\n",
            "[CORE]\n\tBare\n",
            "[core]\nbare=1\n",
        ]
        .iter()
        .enumerate()
        {
            let git_dir = git_dir_with_config(&dir.path().join(i.to_string()), more);
            let got = commondir_changes_git(&git_dir);
            assert!(
                got.is_some_and(|w| w.contains("core.bare")),
                "{more}: {got:?}"
            );
        }
    }

    #[test]
    fn commondir_changes_a_repository_with_core_worktree() {
        let dir = tempfile::tempdir().unwrap();
        let git_dir = git_dir_with_config(dir.path(), "[core]\n\tworktree = ../../other\n");
        let got = commondir_changes_git(&git_dir);
        assert!(got.is_some_and(|w| w.contains("core.worktree")), "{got:?}");
    }

    #[test]
    fn commondir_changes_a_repository_with_another_ref_storage() {
        let dir = tempfile::tempdir().unwrap();
        let git_dir = git_dir_with_config(dir.path(), "[extensions]\n\trefStorage = reftable\n");
        let got = commondir_changes_git(&git_dir);
        assert!(got.is_some_and(|w| w.contains("refStorage")), "{got:?}");
    }

    #[test]
    fn commondir_reads_the_included_config_too() {
        let dir = tempfile::tempdir().unwrap();
        let git_dir = git_dir_with_config(dir.path(), "[include]\n\tpath = more\n");
        std::fs::write(git_dir.join("more"), "[core]\n\tworktree = ../../other\n").unwrap();
        let got = commondir_changes_git(&git_dir);
        assert!(got.is_some_and(|w| w.contains("core.worktree")), "{got:?}");
    }

    /// A config git fails on, and one it cannot open, which git reports with
    /// the same exit code as a missing key.
    #[test]
    fn commondir_is_left_out_when_the_config_cannot_be_read() {
        let dir = tempfile::tempdir().unwrap();
        let broken = git_dir_with_config(&dir.path().join("broken"), "[core\n");
        let unopened = dir.path().join("unopened");
        std::fs::create_dir_all(unopened.join("config")).unwrap();
        for git_dir in [broken, unopened] {
            let got = commondir_changes_git(&git_dir);
            assert!(
                got.is_some_and(|w| w.contains("could not read")),
                "{git_dir:?}: {got:?}"
            );
        }
    }

    /// `commondir` is created only in the git directory itself, never through
    /// a link that took the place of a directory above it.
    #[cfg(target_os = "linux")]
    #[test]
    fn commondir_is_not_created_through_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let (project, elsewhere) = (base.join("p"), base.join("elsewhere"));
        std::fs::create_dir_all(project.join(".git")).unwrap();
        std::fs::create_dir_all(elsewhere.join("wt")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, project.join(".git/worktrees")).unwrap();
        let config = SandboxConfig {
            project_dir: &project,
            allow_git_config_write: false,
            ..test_config(&base, &[])
        };
        let got = create_missing_commondir(&config, &[], &[], false);
        assert!(!elsewhere.join("wt/commondir").exists());
        assert!(got.unwrap_err().contains("could not create"));
    }

    pub(super) fn test_config<'a>(home_dir: &'a Path, grants: &'a [PathBuf]) -> SandboxConfig<'a> {
        SandboxConfig {
            project_dir: Path::new("/project"),
            home_dir,
            extra_read: grants,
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
            keychain_substitute: None,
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
            agent: Agent::Copilot,
            agent_dirs: &[],
            allow_cache_exec: &[],
            allow_cache_exec_any: false,
            allow_browser: false,
            use_bubblewrap: None,
            allow_git_config_write: true,
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn late_opencode_grants_cannot_reopen_broker_staging() {
        let temp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(temp.path()).unwrap();
        let mut config = test_config(&home, &[]);
        let root = home.join(".cplt-worktrees/repo");
        std::fs::create_dir_all(&root).unwrap();
        config.managed_worktree_root = Some(&root);
        let mut sandbox = prepare(&config).unwrap();
        sandbox.set_worktree_root(Some(&root));
        let grant = format!(
            "(allow file-read* file-write* (subpath \"{}\"))\n",
            home.display()
        );
        sandbox
            .add_opencode_v2(crate::opencode_v2::Session {
                env: Vec::new(),
                port: 50123,
                model: Err(()),
                tui: Vec::new(),
                sbpl_before_denies: String::new(),
                sbpl: grant.clone(),
            })
            .unwrap();
        let text = describe(&sandbox);
        assert!(text.rfind(";; Broker staging is private").unwrap() > text.rfind(&grant).unwrap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn caller_loss_between_bwrap_and_landlock_prevents_fallback_spawn() {
        use crate::{session_summary, supervisor};
        supervisor::test_hooks::isolated(
            "sandbox::tests::caller_loss_between_bwrap_and_landlock_prevents_fallback_spawn",
            || {
                let temp = tempfile::tempdir().unwrap();
                let home = temp.path();
                let project = home.join("project");
                std::fs::create_dir(&project).unwrap();
                let mut sandbox = prepare(&SandboxConfig {
                    project_dir: &project,
                    use_bubblewrap: Some(false),
                    agent: Agent::Shell,
                    ..test_config(home, &[])
                })
                .unwrap();
                sandbox.bwrap_wrapper = Some(bubblewrap::BubblewrapWrapper {
                    bwrap_path: home.join("absent-bwrap"),
                    bwrap_args: Vec::new(),
                    fs_rules: Vec::new(),
                    net_rules: Vec::new(),
                    bind_rules: Vec::new(),
                    restrict_net_connect: false,
                    restrict_net_bind: false,
                    strict: false,
                    deny_mask_count: 0,
                    socket_mask_count: 0,
                    proc_limited_on_fallback: false,
                    ro_overlays_on_fallback: Vec::new(),
                    proxy_forced: false,
                    plain_file: None,
                });
                let path = home.join("summary.json");
                session_summary::begin("shell");
                session_summary::set_path(session_summary::Target::open(&path).unwrap());
                let fallback = std::cell::Cell::new(false);
                let code = super::exec::exec(
                    &sandbox,
                    Path::new("/bin/sh"),
                    &["-c".into(), "exit 7".into()],
                    &project,
                    &[],
                    &[],
                    false,
                    &[],
                    &[],
                    &crate::config::GhGuardPolicy::default(),
                    &crate::config::GitGuardPolicy::default(),
                    true,
                    &|| {
                        assert!(!fallback.replace(true));
                        supervisor::test_hooks::lose_caller();
                    },
                );
                assert!(fallback.get(), "the dispatcher must try the Landlock path");
                assert_eq!(code, 143);
                session_summary::write_if_requested();
                let value: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
                assert!(
                    value.get("startup_ms").is_none(),
                    "Landlock spawned: {value}"
                );
            },
        );
    }

    /// #1017: with the OAuth guard on, v2's explicit service port is bindable.
    #[cfg(target_os = "linux")]
    #[test]
    fn opencode_v2_session_port_is_bindable_under_oauth_guard() {
        let temp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(temp.path()).unwrap();
        let mut config = test_config(&home, &[]);
        config.use_bubblewrap = Some(false);
        config.restrict_oauth_bind = true;
        config.oauth_port_claimed = true;
        let mut sandbox = prepare(&config).unwrap();
        assert!(sandbox.policy.restrict_net_bind);
        sandbox.bwrap_wrapper = Some(bubblewrap::BubblewrapWrapper {
            bwrap_path: PathBuf::from("/usr/bin/bwrap"),
            bwrap_args: vec![],
            fs_rules: vec![],
            net_rules: vec![],
            bind_rules: sandbox.policy.bind_rules.clone(),
            restrict_net_connect: true,
            restrict_net_bind: true,
            strict: false,
            deny_mask_count: 0,
            socket_mask_count: 0,
            proc_limited_on_fallback: false,
            ro_overlays_on_fallback: Vec::new(),
            proxy_forced: false,
            plain_file: None,
        });
        sandbox
            .add_opencode_v2(crate::opencode_v2::Session {
                env: Vec::new(),
                port: 50123,
                model: Err(()),
                tui: Vec::new(),
                hidden: Vec::new(),
                reads: Vec::new(),
                writes: Vec::new(),
            })
            .unwrap();
        let w = sandbox.bwrap_wrapper.as_ref().unwrap();
        for ports in [
            w.bind_rules.iter().map(|r| r.port).collect::<Vec<u16>>(),
            sandbox
                .precomputed
                .bind_rules
                .iter()
                .map(|r| r.port)
                .collect(),
        ] {
            assert!(ports.contains(&50123), "{ports:?}");
            assert!(!ports.contains(&OAUTH_CALLBACK_PORT), "{ports:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn oauth_bind_gaps_warn_on_old_abi_and_unclaimed_port() {
        let temp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(temp.path()).unwrap();
        let mut config = test_config(&home, &[]);
        config.restrict_oauth_bind = true;
        config.oauth_port_claimed = true;
        assert!(warn_oauth_bind_gaps(&config, Some(4)).is_empty());
        let old = warn_oauth_bind_gaps(&config, Some(3));
        assert_eq!(old.len(), 1);
        assert!(old[0].contains("ABI < 4"));
        config.oauth_port_claimed = false;
        let pending = warn_oauth_bind_gaps(&config, Some(6));
        assert_eq!(pending.len(), 1);
        assert!(pending[0].contains("bind(0) is denied"));
    }

    /// #719: v2's port joins the allowlist; /proc requires bubblewrap.
    #[cfg(target_os = "linux")]
    #[test]
    fn opencode_v2_session_port_is_allowed_and_the_host_port_is_not() {
        let temp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(temp.path()).unwrap();
        let mut config = test_config(&home, &[]);
        config.use_bubblewrap = Some(false);
        let mut sandbox = prepare(&config).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let history = std::fs::canonicalize(tmp.path())
            .unwrap()
            .join("prompt-history.jsonl");
        std::fs::write(&history, "").unwrap();
        let session = || crate::opencode_v2::Session {
            env: Vec::new(),
            port: 50123,
            model: Err(()),
            tui: Vec::new(),
            hidden: Vec::new(),
            reads: Vec::new(),
            writes: vec![history.clone()],
        };
        let err = sandbox.add_opencode_v2(session()).unwrap_err();
        assert!(err.contains("needs Bubblewrap"), "{err}");
        sandbox.bwrap_wrapper = Some(bubblewrap::BubblewrapWrapper {
            bwrap_path: PathBuf::from("/usr/bin/bwrap"),
            bwrap_args: vec![],
            fs_rules: vec![],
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
        });
        sandbox.add_opencode_v2(session()).unwrap();
        let w = sandbox.bwrap_wrapper.as_ref().unwrap();
        for ports in [
            w.net_rules.iter().map(|r| r.port).collect::<Vec<u16>>(),
            sandbox
                .precomputed
                .net_rules
                .iter()
                .map(|r| r.port)
                .collect(),
        ] {
            assert!(ports.contains(&50123), "{ports:?}");
            assert!(!ports.contains(&49374), "{ports:?}");
        }
        let proc =
            |rules: &[landlock_mod::FsRule]| rules.iter().any(|r| r.path == Path::new("/proc"));
        assert!(proc(&w.fs_rules));
        assert!(!proc(&sandbox.policy.fs_rules));
        // #796: the history file is granted read-write, in both rule sets.
        for rules in [&w.fs_rules, &sandbox.policy.fs_rules] {
            assert!(
                rules
                    .iter()
                    .any(|r| r.path.ends_with("prompt-history.jsonl")
                        && r.access.write
                        && r.nofollow)
            );
        }
        let h = history.to_string_lossy();
        assert!(
            w.bwrap_args
                .windows(3)
                .any(|a| a[0] == "--bind" && a[1] == h && a[2] == h)
        );
    }

    /// #252: revoking the root AGENTS.md grant removes exactly that rule, on
    /// both backends and in the text `describe()` prints. A user `allow.read`
    /// naming the same file is a separate grant and survives the revoke.
    #[test]
    fn revoke_root_agents_md_removes_only_the_tagged_rule() {
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let file = root.join("AGENTS.md");
        std::fs::write(&file, "x").unwrap();
        let user = [file.clone()];
        let mut config = test_config(&home, &user);
        config.root_agents_md = Some(&file);
        config.use_bubblewrap = Some(false);
        let mut sandbox = prepare(&config).unwrap();

        #[cfg(target_os = "macos")]
        let chunk = profile::root_agents_md_sbpl(&file);
        #[cfg(target_os = "linux")]
        let chunk = landlock_mod::root_agents_md_description(&file);
        assert!(describe(&sandbox).contains(&chunk), "not granted");

        // prepare() ran Landlock-only; stand in the wrapper resolve() builds
        // when bwrap is present, the user's rule and the tagged one side by side.
        #[cfg(target_os = "linux")]
        {
            assert!(sandbox.precomputed.deferred_plain_file.is_some());
            let rule = |path: &Path| landlock_mod::FsRule {
                nofollow: false,
                path: path.to_path_buf(),
                access: landlock_mod::FsAccess {
                    read: true,
                    write: false,
                    execute: false,
                    ioctl: false,
                    create_dirs: false,
                },
            };
            // A cache-exec rule after the removed one: its flag must move with
            // it, as an index list pointing at 2 would not.
            let cache = landlock_mod::FsRule {
                nofollow: true,
                ..rule(&root.join("cache"))
            };
            sandbox.bwrap_wrapper = Some(bubblewrap::BubblewrapWrapper {
                bwrap_path: PathBuf::from("/usr/bin/bwrap"),
                bwrap_args: vec![],
                fs_rules: vec![rule(&file), rule(&file), cache],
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
                plain_file: Some(1),
            });
        }

        sandbox.revoke_root_agents_md(&file);
        let text = describe(&sandbox);
        assert!(!text.contains(&chunk), "grant still described");
        assert!(
            text.contains(&file.display().to_string()),
            "the user's own allow.read went with it"
        );
        #[cfg(target_os = "linux")]
        {
            assert!(sandbox.precomputed.deferred_plain_file.is_none());
            let w = sandbox.bwrap_wrapper.as_ref().unwrap();
            assert!(w.plain_file.is_none());
            let kept: Vec<_> = w
                .fs_rules
                .iter()
                .map(|r| (r.path.clone(), r.nofollow))
                .collect();
            assert_eq!(
                kept,
                vec![(file.clone(), false), (root.join("cache"), true)],
                "user rule removed, tagged rule kept, or nofollow misaligned"
            );
        }
    }

    /// A refused root AGENTS.md is never emitted, yet the launch still revokes
    /// it when the block is not written. That must be a no-op, not a panic.
    #[test]
    fn revoke_root_agents_md_of_a_refused_path_is_a_no_op() {
        let temp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(temp.path()).unwrap();
        let refused = home.join(".netrc");
        let mut config = test_config(&home, &[]);
        config.root_agents_md = Some(&refused);
        config.use_bubblewrap = Some(false);
        let mut sandbox = prepare(&config).unwrap();
        let before = describe(&sandbox).to_string();
        sandbox.revoke_root_agents_md(&refused);
        assert_eq!(describe(&sandbox), before);
    }

    fn pnpm_tool_dir(path: &str) -> &'static HomeToolDir {
        HOME_TOOL_DIRS
            .iter()
            .find(|dir| dir.path == path)
            .expect("pnpm tool dir")
    }

    #[test]
    fn pnpm_package_manager_store_must_not_overlap_a_writable_store() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        let store = home.join(".local/share/pnpm/store");
        let package_store = store.join("custom/package-manager-store");
        std::fs::create_dir_all(&package_store).unwrap();
        let dirs = [
            ResolvedToolDir {
                path: store,
                target: None,
                dir: pnpm_tool_dir(".local/share/pnpm/store"),
            },
            ResolvedToolDir {
                path: package_store,
                target: None,
                dir: pnpm_tool_dir(".local/share/pnpm/package-manager-store"),
            },
        ];
        let mut config = test_config(home, &[]);
        config.existing_home_tool_dirs = Some(&dirs);

        let error = validate_pnpm_tool_dirs(&config).expect_err("overlap must be refused");
        assert!(error.contains("overlaps writable tool directory"));
    }

    #[test]
    fn pnpm_package_manager_store_must_not_resolve_through_a_symlink() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let target = temp.path().join("target");
        std::fs::create_dir_all(home.join(".local/share/pnpm")).unwrap();
        std::fs::create_dir(&target).unwrap();
        let package_store = home.join(".local/share/pnpm/package-manager-store");
        symlink(&target, &package_store).unwrap();
        let dirs = [ResolvedToolDir {
            path: package_store,
            target: None,
            dir: pnpm_tool_dir(".local/share/pnpm/package-manager-store"),
        }];
        let mut config = test_config(&home, &[]);
        config.existing_home_tool_dirs = Some(&dirs);

        let error = validate_pnpm_tool_dirs(&config).expect_err("symlink must be refused");
        assert!(error.contains("resolves through a symlink"));
    }

    #[test]
    fn claude_settings_seeded_only_when_missing() {
        let home = tempfile::tempdir().unwrap();
        let claude = home.path().join(".claude");
        std::fs::create_dir(&claude).unwrap();
        let dirs = [AgentDir {
            is_file: false,
            path: claude.clone(),
            write: true,
            map_exec: false,
            process_exec: true,
            write_files: vec![],
            create_dirs: vec![],
            via: vec![],
        }];
        let mut config = test_config(home.path(), &[]);
        config.agent_dirs = &dirs;
        config.agent = Agent::Copilot;
        seed_claude_settings(&config);
        assert!(!claude.join("settings.json").exists());
        config.agent = Agent::Claude;
        seed_claude_settings(&config);
        assert_eq!(
            std::fs::read_to_string(claude.join("settings.json")).unwrap(),
            "{}\n"
        );
        std::fs::write(claude.join("settings.json"), "{\"a\":1}").unwrap();
        seed_claude_settings(&config);
        assert_eq!(
            std::fs::read_to_string(claude.join("settings.json")).unwrap(),
            "{\"a\":1}"
        );
    }

    #[test]
    fn claude_hook_grants_are_dropped_and_plain_file_follows() {
        // #705: without bubblewrap the hook-script grant goes; the Claude
        // root grant and the plain-file rule stay, the index still on it.
        let home = Path::new("/h");
        let hook = AgentDir {
            is_file: false,
            path: PathBuf::from("/x/gate.py"),
            write: false,
            map_exec: false,
            process_exec: true,
            write_files: vec![],
            create_dirs: vec![],
            via: vec![],
        };
        let root = AgentDir {
            is_file: false,
            path: home.join(".claude"),
            write: true,
            ..hook.clone()
        };
        let dirs = [root, hook];
        let mut config = test_config(home, &[]);
        config.agent = Agent::Claude;
        config.agent_dirs = &dirs;
        let rule = |p: &str, write| landlock_mod::FsRule {
            path: PathBuf::from(p),
            access: landlock_mod::FsAccess {
                read: true,
                write,
                execute: true,
                ioctl: false,
                create_dirs: false,
            },
            nofollow: false,
        };
        let mut policy = landlock_mod::generate_policy(&config);
        // An identical user `allow.exec` rule comes first and must stay.
        policy.fs_rules = vec![
            rule("/x/gate.py", false),
            rule("/x/gate.py", false),
            rule("/h/.claude", true),
            rule("/p", false),
        ];
        policy.plain_file = Some(3);
        let mut other = policy.clone();
        assert_eq!(
            drop_claude_hook_grants(&config, &mut policy),
            ["/x/gate.py"]
        );
        assert_eq!(policy.fs_rules.len(), 3);
        assert_eq!(policy.fs_rules[0].path, Path::new("/x/gate.py"));
        assert_eq!(
            policy.fs_rules[policy.plain_file.unwrap()].path,
            Path::new("/p")
        );
        config.agent = Agent::Copilot;
        assert!(drop_claude_hook_grants(&config, &mut other).is_empty());
    }

    #[test]
    fn ordinary_exec_grant_is_not_treated_as_a_pnpm_shadow() {
        // A real home: `prepare` creates the Copilot cache in it.
        let (_guard, root) = copilot_cache_tree();
        let home = root.join("home");
        let project = home.join("project");
        let grant = home.join(".cplt-pnpm-shadow/user-selected");
        let grants = [grant];
        let mut config = test_config(&home, &[]);
        config.project_dir = &project;
        config.extra_exec = &grants;

        let prepared = prepare(&config).expect("ordinary grant must prepare");
        assert_eq!(prepared.pnpm_shadow_dir, None);
    }

    /// Finding A: the agent's own writable data dirs are granted by the
    /// backends, not by config, so an `allow.exec` over an ancestor of one was
    /// accepted and then unioned with the write grant by Landlock into the
    /// binary-drop pair `validate_exec_grants` exists to refuse. The concrete
    /// case is `allow.exec = ["~/.local"]` — the pipx layout — with OpenCode,
    /// whose data dir is `~/.local/share/opencode`.
    #[test]
    fn exec_grant_over_an_agent_data_dir_is_refused() {
        let home = Path::new("/fake/test");
        let agent_dirs = [AgentDir {
            is_file: false,
            path: home.join(".local/share/opencode"),
            write: true,
            map_exec: false,
            process_exec: false,
            write_files: vec![],
            create_dirs: vec![],
            via: vec![],
        }];
        let exec = [home.join(".local")];
        let mut config = test_config(home, &[]);
        // No tool dirs, so the refusal can only come from the agent dir.
        config.existing_home_tool_dirs = Some(&[]);
        config.agent_dirs = &agent_dirs;
        config.extra_exec = &exec;

        let error = validate_exec_grants(&config).expect_err("the overlap must be refused");
        assert!(error.contains(".local/share/opencode"), "{error}");
        assert!(error.contains("writable agent directory"), "{error}");
    }

    #[test]
    fn exec_grant_over_cypress_app_data_is_refused() {
        let home = Path::new("/fake/test");
        let allow_cache_exec = ["Cypress".to_string()];
        let app_data = policy::cypress_app_data_dir_with_env(home, &policy::no_cache_env);
        let exec = [app_data
            .parent()
            .expect("Cypress app data must have a parent")
            .to_path_buf()];
        let mut config = test_config(home, &[]);
        config.existing_home_tool_dirs = Some(&[]);
        config.allow_cache_exec = &allow_cache_exec;
        config.extra_exec = &exec;

        let error = validate_exec_grants(&config).expect_err("the overlap must be refused");
        assert!(error.contains(&app_data.display().to_string()), "{error}");
        assert!(
            error.contains("writable Cypress state directory"),
            "{error}"
        );
    }

    /// Prepare a cache-exec launch whose `ms-playwright` entry (or, with
    /// `any`, the whole cache root) is a symlink into the project.
    fn prepare_with_symlinked_cache_exec(any: bool) -> (String, Result<PreparedSandbox, String>) {
        let (_guard, root) = copilot_cache_tree();
        let home = root.join("home");
        let project = root.join("project");
        let cache = if cfg!(target_os = "macos") {
            home.join("Library/Caches")
        } else {
            home.join(".cache")
        };
        let link = if any {
            cache.clone()
        } else {
            cache.join("ms-playwright")
        };
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&project, &link).unwrap();
        let allow_cache_exec = ["ms-playwright".to_string()];
        let mut config = test_config(&home, &[]);
        config.project_dir = &project;
        config.existing_home_tool_dirs = Some(&[]);
        if any {
            config.allow_cache_exec_any = true;
        } else {
            config.allow_cache_exec = &allow_cache_exec;
        }
        config.use_bubblewrap = Some(false);
        (project.display().to_string(), prepare(&config))
    }

    /// A link into the project would make it writable and executable, and a
    /// symlinked cache root is refused outright.
    #[cfg(target_os = "linux")]
    #[test]
    fn symlinked_cache_exec_is_refused_on_linux() {
        for (any, why) in [(false, "allow_cache_exec path"), (true, "Cache-exec root")] {
            let (project, result) = prepare_with_symlinked_cache_exec(any);
            let Err(error) = result else {
                panic!("symlinked cache-exec (any={any}) must be refused");
            };
            assert!(error.contains(why), "{error}");
            assert!(error.contains(&project), "{error}");
        }
    }

    /// An `allow_cache_exec` entry below a symlinked writable app root
    /// (`~/.cache/pnpm -> elsewhere`) gets no Landlock rule and refuses the
    /// launch, with or without `sandbox.refuse_cache_exec_links`.
    #[test]
    fn cache_exec_under_a_refused_app_root_is_refused() {
        crate::with_env_lock_no_xdg(|| {
            let (_guard, root) = copilot_cache_tree();
            let home = root.join("home");
            let elsewhere = root.join("elsewhere");
            std::fs::create_dir_all(elsewhere.join("dlx")).unwrap();
            std::fs::create_dir_all(home.join(".cache")).unwrap();
            std::os::unix::fs::symlink(&elsewhere, home.join(".cache/pnpm")).unwrap();
            let allow_cache_exec = ["pnpm/dlx".to_string()];
            let mut config = test_config(&home, &[]);
            config.existing_home_tool_dirs = Some(&[]);
            config.allow_cache_exec = &allow_cache_exec;
            let named = home.join(".cache/pnpm/dlx");
            assert!(policy::under_refused_app_root(&home, &named).is_some());
            let lp = landlock_mod::generate_policy(&config);
            assert!(!lp.fs_rules.iter().any(|r| r.path == named
                || r.path.starts_with(&elsewhere)
                || (r.access.write
                    && r.access.execute
                    && named.starts_with(&r.path)
                    && r.path != home.join(".cache"))));
            if cfg!(target_os = "linux") {
                // An explicit entry is refused, never silently dropped.
                let base = std::cell::OnceCell::from(lp);
                let err = validate_cache_exec_dirs(&config, &base).unwrap_err();
                assert!(err.contains("replace it with a real directory"), "{err}");

                // With sandbox.refuse_cache_exec_links set, the link still stops the launch.
                config.refuse_cache_exec_links = true;
                let base = std::cell::OnceCell::new();
                let err = validate_cache_exec_dirs(&config, &base).unwrap_err();
                assert!(
                    err.contains("sandbox.refuse_cache_exec_links is set"),
                    "{err}"
                );
            }
        });
    }

    /// Seatbelt matches the resolved path, so a relocated cache is harmless
    /// there and must keep working.
    #[cfg(target_os = "macos")]
    #[test]
    fn symlinked_cache_exec_is_accepted_on_macos() {
        for any in [false, true] {
            let (_, result) = prepare_with_symlinked_cache_exec(any);
            if let Err(error) = result {
                panic!("symlinked cache-exec (any={any}) must launch on macOS: {error}");
            }
        }
    }

    /// With `sandbox.refuse_cache_exec_links` off, a link inside `~/.cache`
    /// may still not aim write+execute anywhere the host loads code from.
    /// Every example here was reproduced as persistent host code execution
    /// before this check existed, the systemd one end to end.
    #[test]
    fn cache_exec_link_targets_the_host_loads_from_are_refused() {
        let (_guard, root) = copilot_cache_tree();
        let home = root.join("home");
        let mut config = test_config(&home, &[]);
        config.existing_home_tool_dirs = Some(&[]);
        let rules = landlock_mod::generate_policy(&config).fs_rules;
        let cache = home.join(".cache");
        let refused = [
            home.join(".config/systemd/user"),
            home.join(".config/autostart"),
            home.join(".config/fish/conf.d"),
            home.join(".bashrc.d"),
            home.join(".config/environment.d"),
            home.join("bin"),
            home.join(".local/bin"),
            home.join(".config/nvim"),
            home.join(".vscode/extensions"),
            home.join(".config/Code/User"),
            home.join(".claude"),
            home.join(".config/opencode"),
            home.join(".copilot"),
            PathBuf::from("/run/user/1000/systemd"),
            PathBuf::from("/var/tmp/x"),
            PathBuf::from("/dev/shm/x"),
        ];
        for target in &refused {
            let why = cache_exec_target_refusal(&config, &rules, target, &cache);
            assert!(
                why.as_deref().is_some_and(|w| w.contains("dot directory")
                    || w.contains("~/bin")
                    || w.contains("/run, /var/tmp or /dev/shm")),
                "{}: {why:?}",
                target.display()
            );
        }
        let accepted = [
            PathBuf::from("/data/pw"),
            PathBuf::from("/mnt/disk/pw"),
            home.join("elsewhere/pw"),
            home.join("binaries/pw"),
            home.join(".cache/other"),
        ];
        for target in &accepted {
            let why = cache_exec_target_refusal(&config, &rules, target, &cache);
            assert!(why.is_none(), "{}: {why:?}", target.display());
        }
    }

    /// #386: without bubblewrap a configured deny path refuses the launch
    /// when `refuse_unenforced` is on, naming both fixes; off, it launches.
    #[cfg(target_os = "linux")]
    #[test]
    fn unenforced_deny_path_refuses_only_when_opted_in() {
        let (_guard, root) = copilot_cache_tree();
        let home = root.join("home");
        let project = root.join("project");
        let deny = [home.join("secret")];
        std::fs::write(&deny[0], "x").unwrap();
        let mut config = test_config(&home, &[]);
        config.project_dir = &project;
        config.existing_home_tool_dirs = Some(&[]);
        config.extra_deny = &deny;
        config.use_bubblewrap = Some(false);
        assert!(prepare(&config).is_ok(), "unset keeps today's warning");
        config.refuse_unenforced = true;
        let Err(error) = prepare(&config) else {
            panic!("an unenforceable deny path must refuse the launch");
        };
        assert!(
            error.contains("cplt config unset sandbox.use_bubblewrap"),
            "{error}"
        );
        assert!(error.contains("sandbox.refuse_unenforced false"), "{error}");
        // `cplt check` / `--print-profile` refuse exactly when a launch does.
        let Err(inspected) = prepare_with_pnpm_shadow(&config, None, true, false) else {
            panic!("inspect must refuse like the launch");
        };
        assert_eq!(inspected, error);
    }

    /// #386: a deny path that does not exist (only a repo `.cplt.toml` can
    /// name one) denies nothing, so it warns and never refuses.
    #[cfg(target_os = "linux")]
    #[test]
    fn missing_deny_path_never_refuses() {
        let (_guard, root) = copilot_cache_tree();
        let home = root.join("home");
        let project = root.join("project");
        let deny = [project.join("not-there")];
        for bwrap in [Some(false), None] {
            if bwrap.is_none() && bubblewrap::check_availability().is_none() {
                continue;
            }
            let mut config = test_config(&home, &[]);
            config.project_dir = &project;
            config.existing_home_tool_dirs = Some(&[]);
            config.extra_deny = &deny;
            config.use_bubblewrap = bwrap;
            config.refuse_unenforced = true;
            let r = prepare(&config);
            assert!(
                r.as_ref()
                    .err()
                    .is_none_or(|e| !e.contains("refuse_unenforced")),
                "{bwrap:?}: {:?}",
                r.err()
            );
        }
    }

    /// #386: only `NotFound` exempts a deny path. EACCES (a mode-000 parent)
    /// may hide a real path, so it still counts as one to enforce.
    #[cfg(target_os = "linux")]
    #[test]
    fn only_not_found_exempts_a_deny_path() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        assert!(deny_path_absent(&dir.path().join("not-there")));
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("secret"), "x").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let hidden = locked.join("secret");
        let readable = hidden.symlink_metadata().is_ok();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        if !readable {
            assert!(!deny_path_absent(&hidden), "EACCES must not exempt");
        }
    }

    /// #386: the ABI v1-v3 network check goes by the proxy, not by non-443
    /// net rules (`extra_ports` / `localhost_ports` add those), and
    /// inspection goes by the configured intent since it never starts it.
    #[cfg(target_os = "linux")]
    #[test]
    fn proxy_routes_egress_ignores_port_rules_and_inspects_intent() {
        let home = PathBuf::from("/home/u");
        let ports = [8443];
        let mut config = test_config(&home, &[]);
        config.extra_ports = &ports;
        config.localhost_ports = &[3000];
        assert!(
            !proxy_routes_egress(&config, false),
            "port rules are no proxy"
        );
        assert!(!proxy_routes_egress(&config, true));
        config.proxy_enabled = true;
        assert!(
            proxy_routes_egress(&config, true),
            "inspect: configured intent"
        );
        assert!(
            !proxy_routes_egress(&config, false),
            "a launch counts the proxy it started"
        );
        config.proxy_port = Some(8080);
        assert!(proxy_routes_egress(&config, false));
    }

    /// The reproduced attack: a planted `~/.cache/ms-playwright` aimed at a
    /// missing `~/.config/systemd/user`. Refused, and nothing is created.
    #[cfg(target_os = "linux")]
    #[test]
    fn cache_exec_link_into_systemd_user_is_refused_and_not_created() {
        let (_guard, root) = copilot_cache_tree();
        let home = root.join("home");
        let target = home.join(".config/systemd/user");
        std::fs::create_dir_all(home.join(".cache")).unwrap();
        std::os::unix::fs::symlink(&target, home.join(".cache/ms-playwright")).unwrap();
        let allow_cache_exec = ["ms-playwright".to_string()];
        let project = root.join("project");
        let mut config = test_config(&home, &[]);
        config.project_dir = &project;
        config.existing_home_tool_dirs = Some(&[]);
        config.allow_cache_exec = &allow_cache_exec;
        config.use_bubblewrap = Some(false);
        let Err(error) = prepare(&config) else {
            panic!("a link into ~/.config/systemd/user must be refused");
        };
        assert!(error.contains("dot directory"), "{error}");
        assert!(!target.exists(), "the refused target must not be created");
    }

    /// A linked entry's missing target is never created, even where it may
    /// be granted: only the unlinked entry is precreated.
    #[cfg(target_os = "linux")]
    #[test]
    fn linked_cache_exec_target_is_not_precreated() {
        let (_guard, root) = copilot_cache_tree();
        let home = root.join("home");
        let target = root.join("data/pw");
        std::fs::create_dir_all(home.join(".cache")).unwrap();
        std::os::unix::fs::symlink(&target, home.join(".cache/ms-playwright")).unwrap();
        let allow_cache_exec = ["ms-playwright".to_string(), "real".to_string()];
        let project = root.join("project");
        let mut config = test_config(&home, &[]);
        config.project_dir = &project;
        config.existing_home_tool_dirs = Some(&[]);
        config.allow_cache_exec = &allow_cache_exec;
        config.use_bubblewrap = Some(false);
        prepare(&config).expect("a link to a data directory must prepare");
        assert!(
            !target.exists(),
            "a linked entry's target must not be created"
        );
        assert!(
            home.join(".cache/real").is_dir(),
            "an unlinked entry is created"
        );
    }

    /// `~/.cache` itself linked: `$HOME` is not writable in the sandbox, so
    /// only the user made the link. Granted at a safe target with the key off
    /// (as with `--no-scratch-dir` before cache-exec was hardened); refused
    /// under the key or at a target the entries could not have either.
    #[cfg(target_os = "linux")]
    #[test]
    fn symlinked_cache_root_follows_the_key_and_the_target_checks() {
        for (target, key, refused) in [
            ("data/cache", false, None),
            (
                "data/cache",
                true,
                Some("sandbox.refuse_cache_exec_links is set"),
            ),
            ("home/.config/cache", false, Some("dot directory")),
        ] {
            let (_guard, root) = copilot_cache_tree();
            let home = root.join("home");
            let target = root.join(target);
            std::fs::create_dir_all(&target).unwrap();
            std::os::unix::fs::symlink(&target, home.join(".cache")).unwrap();
            let project = root.join("project");
            let mut config = test_config(&home, &[]);
            config.project_dir = &project;
            config.existing_home_tool_dirs = Some(&[]);
            config.allow_cache_exec_any = true;
            config.refuse_cache_exec_links = key;
            config.use_bubblewrap = Some(false);
            match (prepare(&config), refused) {
                (Ok(_), None) => {}
                (Err(error), Some(why)) => {
                    assert!(error.contains("Cache-exec root"), "{error}");
                    assert!(error.contains(why), "{error}");
                }
                (Ok(_), Some(why)) => panic!("{}: must be refused ({why})", target.display()),
                (Err(error), None) => panic!("{}: must prepare: {error}", target.display()),
            }
        }
    }

    #[test]
    fn cypress_app_data_is_created_before_backend_preparation() {
        let (_guard, root) = copilot_cache_tree();
        let home = root.join("home");
        let project = root.join("project");
        let allow_cache_exec = ["Cypress".to_string()];
        let mut config = test_config(&home, &[]);
        config.project_dir = &project;
        config.existing_home_tool_dirs = Some(&[]);
        config.allow_cache_exec = &allow_cache_exec;
        config.use_bubblewrap = Some(false);
        let app_data = policy::cypress_app_data_dir_with_env(&home, &policy::no_cache_env);

        prepare_with_pnpm_shadow(&config, None, true, false).expect("inspection must validate");
        assert!(!app_data.exists(), "inspection must not create app state");

        prepare(&config).expect("launch must prepare app state");
        assert!(app_data.is_dir(), "launch must create app state");
    }

    #[test]
    fn cypress_app_data_symlink_is_refused() {
        let (_guard, root) = copilot_cache_tree();
        let home = root.join("home");
        let project = root.join("project");
        let allow_cache_exec = ["Cypress".to_string()];
        let app_data = policy::cypress_app_data_dir_with_env(&home, &policy::no_cache_env);
        std::fs::create_dir_all(app_data.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&project, &app_data).unwrap();
        let mut config = test_config(&home, &[]);
        config.project_dir = &project;
        config.existing_home_tool_dirs = Some(&[]);
        config.allow_cache_exec = &allow_cache_exec;
        config.use_bubblewrap = Some(false);

        let Err(error) = prepare(&config) else {
            panic!("symlinked state must be refused");
        };
        assert!(error.contains("resolves through a symlink"), "{error}");
        assert!(error.contains(&project.display().to_string()), "{error}");
        // `cplt doctor` reports the launch's own refusal, word for word (#602).
        let policy = landlock_mod::generate_policy(&config);
        assert_eq!(launch_grants(&config, &policy), Err(error));
    }

    #[test]
    fn writable_cypress_app_data_parent_is_refused() {
        let (_guard, root) = copilot_cache_tree();
        let home = root.join("home");
        let project = root.join("project");
        let allow_cache_exec = ["Cypress".to_string()];
        let app_data = policy::cypress_app_data_dir_with_env(&home, &policy::no_cache_env);
        let writes = [app_data.parent().unwrap().to_path_buf()];
        let mut config = test_config(&home, &[]);
        config.project_dir = &project;
        config.extra_write = &writes;
        config.existing_home_tool_dirs = Some(&[]);
        config.allow_cache_exec = &allow_cache_exec;
        config.use_bubblewrap = Some(false);

        let Err(error) = prepare(&config) else {
            panic!("writable parent must be refused");
        };
        // The parent is `~/.config` (Linux) or `~/Library/Application Support`
        // (macOS). On Linux it also contains cplt's state dir, and that earlier
        // refusal (#1095) wins.
        assert!(
            error.contains("could replace the state directory")
                || error.contains("would make cplt's state directory"),
            "{error}"
        );
        assert!(error.contains(&writes[0].display().to_string()), "{error}");
    }

    /// The ro_protect set the bwrap overlay consumes, end to end.
    ///
    /// A nested repository must reach BOTH assembled sets — the read-only binds
    /// and the rename pins. A bind without a pin is walk-aroundable: a
    /// read-only bind pins content, not the name, so `mv .git g2 && mkdir .git`
    /// gives back a writable `.git/hooks` under a name no bind covers.
    ///
    /// Asserted on the assembled sets, not on the helpers: the first version of
    /// this feature had correct helpers and passed the nested list to only one
    /// of them (#498 review), and a test that calls `rename_pin_paths` directly
    /// cannot see that — mine did not, which is why this one exists here.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_nested_repository_reaches_both_the_binds_and_the_pins() {
        let repo = tempfile::tempdir().expect("tempdir");
        let nested = repo.path().join("libs/model");
        std::fs::create_dir_all(nested.join(".git/hooks")).expect("nested hooks");
        let home = Path::new("/fake/test");
        let config = test_config(home, &[]);

        let binds = super::ro_protect_paths(&config, &[], std::slice::from_ref(&nested)).unwrap();
        assert!(
            binds.contains(&nested.join(".git/hooks")),
            "nested hooks must be bound read-only: {binds:?}"
        );

        let pins = super::pin_paths(&config, &[], std::slice::from_ref(&nested)).unwrap();
        assert!(
            pins.contains(&nested.join(".git")),
            "and its .git must be a mountpoint, or the bind can be renamed around: {pins:?}"
        );
    }

    /// The helpers each had a test; the wiring that assembles them did not, and
    /// a mutation deleting the Copilot line from the caller passed Linux CI
    /// green. This asserts the assembled set, which is what the overlay
    /// actually re-binds.
    /// #306: the same question must not be answered twice, differently.
    /// `cplt config set allow.read ~/.netrc` used to succeed and then be
    /// refused at every launch, so the user found out later, about a line they
    /// had forgotten writing. One predicate serves both now.
    #[test]
    fn a_grant_no_launch_can_honour_is_refused_by_one_predicate() {
        let home = Path::new("/fake/test");

        for (key, path) in [
            ("allow.read", home.join(".netrc")),
            ("allow.write", home.join(".ssh")),
            ("allow.read", home.join(".config/cplt/config.toml")),
        ] {
            let err =
                super::validate_grant_path(key, &path, home).expect_err("{path:?} must be refused");
            assert!(err.contains(key), "the refusal names the key: {err}");
        }

        super::validate_grant_path("allow.read", Path::new("/opt/homebrew"), home)
            .expect("an ordinary grant is the point of the feature");
    }

    /// `sandbox.readonly_host_tool_paths`: the overlays reach the bwrap
    /// read-only set only with the key on.
    #[cfg(target_os = "linux")]
    #[test]
    fn ro_protect_set_carries_host_tool_overlays_only_with_the_key() {
        let home = Path::new("/fake/test");
        let mut config = test_config(home, &[]);
        let overlays: Vec<PathBuf> = HOST_TOOL_RO_OVERLAYS.iter().map(|p| home.join(p)).collect();
        let paths = super::ro_protect_paths(&config, &[], &[]).unwrap();
        assert!(overlays.iter().all(|o| !paths.contains(o)), "{paths:?}");
        config.readonly_host_tool_paths = true;
        let paths = super::ro_protect_paths(&config, &[], &[]).unwrap();
        assert!(overlays.iter().all(|o| paths.contains(o)), "{paths:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ro_protect_set_carries_the_copilot_package_dirs_for_copilot_only() {
        let home = Path::new("/fake/test");
        let mut config = test_config(home, &[]);
        config.agent = Agent::Copilot;
        let paths = super::ro_protect_paths(&config, &[], &[]).unwrap();
        for expected in [home.join(".copilot/pkg"), home.join(".cache/copilot/pkg")] {
            assert!(
                paths.contains(&expected),
                "{} must be in the bwrap read-only set, got {paths:?}",
                expected.display()
            );
        }

        config.agent = Agent::Claude;
        let paths = super::ro_protect_paths(&config, &[], &[]).unwrap();
        assert!(
            !paths.iter().any(|p| p.starts_with(home.join(".copilot"))),
            "no Copilot package binds for a non-Copilot agent, got {paths:?}"
        );
    }

    /// #514, Linux half: once the PATH shim dir exists it is bound read-only,
    /// and the directories between it and a writable ancestor grant are pinned
    /// against rename. Absent until then, so the policy does not change for a
    /// user who never opted in.
    #[test]
    fn shim_dir_is_read_only_protected_once_it_exists() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(tmp.path()).expect("canonical home");
        let shims = home.join(".local/share/cplt/bin");
        assert!(super::shim_ro_protect_paths(&home).is_empty());
        std::fs::create_dir_all(&shims).expect("mkdir shims");
        assert_eq!(super::shim_ro_protect_paths(&home), vec![shims.clone()]);

        #[cfg(target_os = "linux")]
        {
            let grants = [home.join(".local")];
            let mut config = test_config(&home, &[]);
            config.extra_write = &grants;
            let ro = super::ro_protect_paths(&config, &[], &[]).unwrap();
            assert!(ro.contains(&shims), "shim dir missing from {ro:?}");
            let pins = super::pin_paths(&config, &[], &[]).unwrap();
            for pinned in [home.join(".local/share/cplt"), home.join(".local/share")] {
                assert!(
                    pins.contains(&pinned),
                    "{} missing from {pins:?}",
                    pinned.display()
                );
            }
            assert!(!pins.contains(&home.join(".local")), "{pins:?}");
        }
    }

    /// `~/.gitconfig -> <project>/dotfiles/gitconfig`: a dotfiles repo being
    /// edited as the project (#524). Returns a canonical `(home, project,
    /// target)` and keeps the tempdirs alive.
    fn dotfiles_in_project() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let home = root.join("home");
        let project = root.join("project");
        let target = project.join("dotfiles/gitconfig");
        std::fs::create_dir_all(&home).expect("mkdir home");
        std::fs::create_dir_all(target.parent().unwrap()).expect("mkdir dotfiles");
        std::fs::write(&target, "[user]\n\tname = cplt\n").expect("write target");
        std::os::unix::fs::symlink(&target, home.join(".gitconfig")).expect("symlink");
        (tmp, home, project, target)
    }

    /// The launch warning's predicate: a target inside the project is
    /// reported as the project's, and stops being so once the project moves.
    #[test]
    fn home_config_target_in_the_project_is_reported_as_writable() {
        let (_tmp, home, project, target) = dotfiles_in_project();
        let mut config = test_config(&home, &[]);
        config.project_dir = &project;
        assert_eq!(
            super::home_config_targets_in_writable_trees(&config, home_config_link_targets(&home)),
            vec![(target, "the project directory")]
        );

        // The tempdir is itself under a system temp dir, which is a writable
        // tree too, so only the project attribution can be checked here.
        config.project_dir = Path::new("/elsewhere");
        let found =
            super::home_config_targets_in_writable_trees(&config, home_config_link_targets(&home));
        assert!(
            found.iter().all(|(_, why)| *why != "the project directory"),
            "{found:?}"
        );
    }

    /// Linux half of #524: Landlock cannot take the project's write back from
    /// a file inside it, so the bwrap overlay must bind the target read-only
    /// and pin the directory between it and the root against a rename.
    #[cfg(target_os = "linux")]
    #[test]
    fn ro_protect_set_carries_a_symlinked_home_git_config_target() {
        let (_tmp, home, project, target) = dotfiles_in_project();
        let mut config = test_config(&home, &[]);
        config.project_dir = &project;
        let ro = super::ro_protect_paths(&config, &[], &[]).unwrap();
        assert!(ro.contains(&target), "target missing from {ro:?}");
        let pins = super::pin_paths(&config, &[], &[]).unwrap();
        assert!(
            pins.contains(&project.join("dotfiles")),
            "dotfiles dir missing from {pins:?}"
        );
        assert!(!pins.contains(&project), "the root is not pinned: {pins:?}");

        // A linked `~/.config/git`: an existing `config` there is bound
        // read-only too, or the agent could plant `core.fsmonitor` in it.
        let xdg = project.join("xdg-git");
        std::fs::create_dir_all(&xdg).expect("mkdir xdg");
        std::fs::write(xdg.join("config"), "").expect("write xdg config");
        std::fs::create_dir_all(home.join(".config")).expect("mkdir .config");
        std::os::unix::fs::symlink(&xdg, home.join(".config/git")).expect("symlink");
        let ro = super::ro_protect_paths(&config, &[], &[]).unwrap();
        assert!(
            ro.contains(&xdg.join("config")),
            "xdg config missing from {ro:?}"
        );

        // Any writable tree counts, not only the project and grants: here the
        // writable `~/.cache` tool dir.
        let cached = home.join(".cache/dots/local");
        std::fs::create_dir_all(cached.parent().unwrap()).expect("mkdir cache dots");
        std::fs::write(&cached, "").expect("write cached");
        std::os::unix::fs::symlink(&cached, home.join(".gitconfig.local")).expect("symlink");
        let pins = super::pin_paths(&config, &[], &[]).unwrap();
        assert!(
            pins.contains(&home.join(".cache/dots")),
            "cache dots dir missing from {pins:?}"
        );
        assert!(!pins.contains(&home.join(".cache")), "{pins:?}");
    }

    /// `sandbox.strict_macos_reads` keeps the personal-app cache denies after
    /// the user's grants, so a grant naming one is refused, not left inert.
    /// A broader grant (`~`, `~/Library/Caches`) and a dev cache stay fine.
    #[cfg(target_os = "macos")]
    #[test]
    fn strict_macos_reads_refuses_a_grant_on_a_personal_app_cache() {
        let home = Path::new("/Users/test");
        let caches = home.join("Library/Caches");
        let bad = [caches.join("com.Brave.Browser/Default")];
        let mut config = test_config(home, &bad);
        assert!(
            super::validate_config_paths(&config).is_ok(),
            "off: accepted"
        );
        config.strict_macos_reads = true;
        let err = super::validate_config_paths(&config).expect_err("must refuse");
        assert!(err.contains("sandbox.strict_macos_reads"), "{err}");
        for ok in [
            home.to_path_buf(),
            caches.clone(),
            caches.join("go-build"),
            caches.join("com.apple.dt.Xcode"),
        ] {
            let grants = [ok];
            let mut config = test_config(home, &grants);
            config.strict_macos_reads = true;
            assert!(super::validate_config_paths(&config).is_ok(), "{grants:?}");
        }
    }

    /// The key is inert on Linux, so the launch says so (stated gap).
    #[test]
    fn strict_macos_reads_warns_that_linux_ignores_it() {
        let home = Path::new("/home/test");
        let mut config = test_config(home, &[]);
        assert_eq!(super::strict_macos_reads_linux_warning(&config), None);
        config.strict_macos_reads = true;
        let w = super::strict_macos_reads_linux_warning(&config).expect("warns");
        assert!(w.contains("no effect on Linux"), "{w}");
    }

    /// `config validate` and `config set` refuse the pair at write time.
    #[cfg(target_os = "macos")]
    #[test]
    fn strict_macos_reads_cache_grant_refused_at_validate_time() {
        crate::with_env_lock_no_xdg(|| {
            let home = std::env::var("HOME").expect("HOME");
            let grant = format!("read = [\"{home}/Library/Caches/com.brave.Browser\"]\n");
            let off = format!("[allow]\n{grant}");
            assert!(
                crate::config::validate_config(&off).is_empty(),
                "off: accepted"
            );
            let on = format!("[sandbox]\nstrict_macos_reads = true\n[allow]\n{grant}");
            let d = crate::config::validate_config(&on);
            assert!(
                d.iter()
                    .any(|d| d.message.contains("sandbox.strict_macos_reads")),
                "{d:?}"
            );
            let table: toml::Table = off.parse().unwrap();
            assert_eq!(
                crate::config::strict_cache_grant_refusals(&table, true).len(),
                1
            );
        });
    }

    /// With `sandbox.strict_macos_reads` on, a `confstr` failure must fail
    /// closed rather than silently leaving `/private/var/folders` open.
    #[cfg(target_os = "macos")]
    #[test]
    fn strict_macos_reads_refuses_when_confstr_fails() {
        let home = Path::new("/Users/test");
        let mut config = test_config(home, &[]);
        assert!(
            super::validate_config_paths_with(&config, || None).is_ok(),
            "off: confstr is not consulted"
        );
        config.strict_macos_reads = true;
        let err = super::validate_config_paths_with(&config, || None)
            .expect_err("must refuse when confstr returns None");
        assert!(err.contains("confstr"), "{err}");
        assert!(err.contains("sandbox.strict_macos_reads = false"), "{err}");
        assert!(
            super::validate_config_paths_with(&config, || Some(vec![
                "/private/var/folders/aa/bb/T".to_string(),
                "/private/var/folders/aa/bb/C".to_string(),
            ]))
            .is_ok(),
            "resolving both dirs passes"
        );
    }

    /// A target the profile cannot name inside a writable tree would get no
    /// deny and stay writable, so launch is refused, as for every other path
    /// the profile interpolates.
    #[cfg(target_os = "macos")]
    #[test]
    fn unnameable_home_config_target_in_the_project_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let home = root.join("home");
        let project = root.join("project");
        let target = project.join("dot(files)/gitconfig");
        std::fs::create_dir_all(&home).expect("mkdir home");
        std::fs::create_dir_all(target.parent().unwrap()).expect("mkdir dotfiles");
        std::fs::write(&target, "").expect("write target");
        std::os::unix::fs::symlink(&target, home.join(".gitconfig")).expect("symlink");
        let mut config = test_config(&home, &[]);
        config.project_dir = &project;
        let err = super::validate_config_paths(&config).expect_err("must refuse");
        assert!(err.contains("Home Git config symlink target"), "{err}");
    }

    /// #574 review item 7: the managed worktree root is interpolated into the
    /// profile, so it is validated in its own right, not only when it is also
    /// one of `named_roots`.
    #[cfg(target_os = "macos")]
    #[test]
    fn unnameable_managed_worktree_root_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let root = home.join(".cplt-worktrees/a\"b");
        let mut config = test_config(&home, &[]);
        config.managed_worktree_root = Some(&root);
        let err = super::validate_config_paths(&config).expect_err("must refuse");
        assert!(err.contains("Managed worktree root"), "{err}");

        // A clean spelling whose base resolves to an unnameable directory.
        let real = home.join("b\"q");
        std::fs::create_dir_all(&real).expect("mkdir");
        std::os::unix::fs::symlink(&real, home.join("link")).expect("symlink");
        let root = home.join("link/fp");
        config.managed_worktree_root = Some(&root);
        let err = super::validate_config_paths(&config).expect_err("must refuse");
        assert!(err.contains("Managed worktree base"), "{err}");
    }

    /// A gh config dir SBPL cannot name launches without the gh grant instead
    /// of refusing: such paths launched before the grant existed.
    #[cfg(target_os = "macos")]
    #[test]
    fn unnameable_gh_config_dir_launches_without_grant() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let gh = home.join("g(h);");
        temp_env::with_vars(
            [
                ("GH_CONFIG_DIR", Some(gh.as_os_str())),
                ("XDG_CONFIG_HOME", None),
            ],
            || {
                assert!(policy::gh_config_files_elsewhere(&home).is_empty());
                assert!(super::validate_config_paths(&test_config(&home, &[])).is_ok());
            },
        );
    }

    /// `sandbox.protect_pnpm_config` with an `XDG_CONFIG_HOME` the profile
    /// cannot name refuses the launch rather than dropping the token denies.
    #[cfg(target_os = "macos")]
    #[test]
    fn unnameable_pnpm_config_dir_is_refused_with_protect_pnpm_config() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let xdg = home.join("x\"dg");
        temp_env::with_var("XDG_CONFIG_HOME", Some(&xdg), || {
            let mut config = test_config(&home, &[]);
            // #830: an unnameable XDG state root falls back, so key off is fine.
            assert!(super::validate_config_paths(&config).is_ok());
            config.protect_pnpm_config = true;
            let err = super::validate_config_paths(&config).expect_err("must refuse");
            assert!(err.contains("sandbox.protect_pnpm_config"), "{err}");
            assert!(err.contains("XDG_CONFIG_HOME"), "names the source: {err}");
            assert!(
                err.contains("cplt config set sandbox.protect_pnpm_config false"),
                "names the way out: {err}"
            );
        });
    }

    /// `cplt doctor` must probe the wrapper the launch builds, not an empty
    /// one: a mount only the launch has (here a deny mask) can fail the
    /// launch's probe, which auto mode answers by falling back to Landlock,
    /// while the empty probe passes and doctor would say "active".
    #[cfg(target_os = "linux")]
    #[test]
    fn doctor_bubblewrap_state_probes_the_launch_mounts() {
        let Some(bwrap) = bubblewrap::check_availability() else {
            eprintln!("skipped: bwrap not installed");
            return;
        };
        let tmp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let home = root.join("home");
        let project = root.join("project");
        let secret = project.join("secret");
        std::fs::create_dir_all(&home).expect("mkdir home");
        std::fs::create_dir_all(&secret).expect("mkdir secret");
        let deny = [secret.clone()];
        let mut config = test_config(&home, &[]);
        config.project_dir = &project;
        config.extra_deny = &deny;

        assert!(
            crate::doctor::bubblewrap_state(None, false, &config, &[]).active(),
            "control: bwrap must work here for this test to mean anything"
        );
        bubblewrap::FAIL_PROBE_ON.set(Some(secret.to_string_lossy().into_owned()));
        let empty = bubblewrap::test_functionality(
            &bwrap,
            &[],
            bubblewrap::Overlays::default(),
            &bubblewrap::DenyMasks::default(),
            false,
            false,
        );
        let state = crate::doctor::bubblewrap_state(None, false, &config, &[]);
        let launch = prepare(&config).expect("prepare");
        bubblewrap::FAIL_PROBE_ON.set(None);

        assert!(empty.is_ok(), "the empty probe does not see the mask");
        assert!(launch.bwrap_wrapper.is_none(), "the launch falls back");
        assert_eq!(
            state,
            crate::doctor::Bubblewrap::Unusable {
                path: bwrap,
                reason: "bwrap: forced by test".to_string(),
            },
            "doctor must agree with the launch"
        );
    }

    /// A file deny mask needs the session scratch dir for its placeholder, and
    /// doctor's config has none. The probe must make one, or it never sees the
    /// launch's file masks — and must leave nothing behind.
    #[cfg(target_os = "linux")]
    #[test]
    fn doctor_bubblewrap_state_probes_file_deny_masks() {
        let Some(bwrap) = bubblewrap::check_availability() else {
            eprintln!("skipped: bwrap not installed");
            return;
        };
        let tmp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let home = root.join("home");
        let project = root.join("project");
        let secret = project.join(".netrc");
        std::fs::create_dir_all(&home).expect("mkdir home");
        std::fs::create_dir_all(&project).expect("mkdir project");
        std::fs::write(&secret, "machine x").expect("write secret");
        let deny = [secret.clone()];
        let mut config = test_config(&home, &[]);
        config.project_dir = &project;
        config.extra_deny = &deny;

        bubblewrap::FAIL_PROBE_ON.set(Some(secret.to_string_lossy().into_owned()));
        let no_scratch = crate::doctor::bubblewrap_state(None, false, &config, &[]);
        let state = crate::doctor::bubblewrap_state(None, true, &config, &[]);
        bubblewrap::FAIL_PROBE_ON.set(None);

        assert!(
            no_scratch.active(),
            "control: with scratch off the launch drops file masks too"
        );
        assert_eq!(
            state,
            crate::doctor::Bubblewrap::Unusable {
                path: bwrap,
                reason: "bwrap: forced by test".to_string(),
            },
            "the file mask must reach doctor's probe"
        );
        for dir in [".cache", ".cplt-scratch"] {
            assert!(
                !home.join(dir).exists(),
                "the probe removes the directories it made: {dir}"
            );
        }
    }

    /// #553: files are created only once Bubblewrap will wrap the run. With
    /// `bwrap` installed but failing its probe, auto mode falls back to
    /// Landlock, which cannot protect a file inside the writable tree, so
    /// nothing is created and the launch warns that the target is missing.
    #[cfg(target_os = "linux")]
    #[test]
    fn missing_home_config_is_not_created_when_bwrap_falls_back() {
        if bubblewrap::check_availability().is_none() {
            eprintln!("skipped: bwrap not installed");
            return;
        }
        let tmp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let home = root.join("home");
        let project = root.join("project");
        std::fs::create_dir_all(&home).expect("mkdir home");
        std::fs::create_dir_all(&project).expect("mkdir project");
        let target = project.join("gitconfig");
        std::os::unix::fs::symlink(&target, home.join(".gitconfig")).expect("symlink");
        let mut config = test_config(&home, &[]);
        config.project_dir = &project;

        bubblewrap::FAIL_PROBE.set(true);
        let prepared = prepare(&config);
        bubblewrap::FAIL_PROBE.set(false);
        assert!(prepared.expect("prepare").bwrap_wrapper.is_none());
        assert!(!target.exists(), "created without a wrapper");
        // What the "does not exist yet" launch warning iterates.
        assert_eq!(
            home_config_targets_in_writable_trees(
                &config,
                policy::missing_home_config_link_targets(&home)
            )
            .len(),
            1
        );

        // Control: with a working probe the same setup does create it.
        let prepared = prepare(&config).expect("prepare");
        assert!(prepared.bwrap_wrapper.is_some() && target.is_file());
    }

    /// #790: `/proc` read goes to the bwrap helper only. The direct policy —
    /// what a spawn-time fallback to plain Landlock runs — must not carry it,
    /// and the wrapper must know to warn on that fallback.
    #[cfg(target_os = "linux")]
    #[test]
    fn proc_grant_reaches_the_wrapper_and_not_the_fallback() {
        if bubblewrap::check_availability().is_none() {
            eprintln!("skipped: bwrap not installed");
            return;
        }
        let tmp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("tempdir");
        let home = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let config = test_config(&home, &[]);
        let proc_rule = |r: &landlock_mod::FsRule| r.path == Path::new("/proc");

        let prepared = prepare(&config).expect("prepare");
        let w = prepared.bwrap_wrapper.as_ref().expect("bwrap active");
        assert!(w.fs_rules.iter().any(proc_rule), "helper gets /proc");
        assert!(w.proc_limited_on_fallback);
        assert!(
            !prepared.policy.fs_rules.iter().any(proc_rule),
            "the fallback policy must not grant /proc"
        );
    }

    /// #1252: `ro_overlays_on_fallback` reaches the bwrap wrapper after
    /// `prepare` when `readonly_host_tool_paths` is on, so a spawn-time
    /// fallback to plain Landlock still warns about every overlay path.
    #[cfg(target_os = "linux")]
    #[test]
    fn ro_overlays_on_fallback_reaches_the_wrapper() {
        if bubblewrap::check_availability().is_none() {
            assert!(
                std::env::var("CPLT_TEST_REQUIRE_SANDBOX").as_deref() != Ok("1"),
                "sandbox required by CPLT_TEST_REQUIRE_SANDBOX but bwrap is unavailable"
            );
            eprintln!("skipped: bwrap not installed");
            return;
        }
        let tmp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("tempdir");
        let home = std::fs::canonicalize(tmp.path()).expect("canonicalize");

        let off = test_config(&home, &[]);
        let prepared_off = prepare(&off).expect("prepare");
        let w_off = prepared_off.bwrap_wrapper.as_ref().expect("bwrap active");
        assert!(
            w_off.ro_overlays_on_fallback.is_empty(),
            "key off must not populate ro_overlays_on_fallback"
        );

        let mut on = test_config(&home, &[]);
        on.readonly_host_tool_paths = true;
        let prepared_on = prepare(&on).expect("prepare");
        let w_on = prepared_on.bwrap_wrapper.as_ref().expect("bwrap active");
        let expected = crate::env_read_lock(|| host_tool_ro_overlays(&home, true));
        assert!(!expected.is_empty());
        assert_eq!(w_on.ro_overlays_on_fallback, expected);
    }

    /// What a launch under Bubblewrap does with the plan: create each entry,
    /// and return what was made alongside what was refused.
    fn create_missing(config: &SandboxConfig) -> (Vec<PathBuf>, Vec<String>) {
        let (mut made, mut refused) = (Vec::new(), Vec::new());
        for planned in super::plan_missing_home_config_targets(config) {
            match planned {
                Ok((dir, file)) => {
                    made.extend(super::create_empty_config(dir.as_deref(), &file).expect("create"));
                }
                Err(why) => refused.push(why),
            }
        }
        made.sort();
        (made, refused)
    }

    /// #553: a home Git config file a link points at, missing and inside a
    /// writable tree, is created empty; one outside every writable tree is
    /// left alone, and an existing one is not touched.
    #[test]
    fn missing_home_config_targets_are_created_only_inside_a_writable_tree() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let tmp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let home = root.join("home");
        let project = root.join("project");
        let xdg = project.join("xdg-git");
        let dotfiles = project.join("dotfiles");
        let outside = root.join("outside");
        for d in [
            home.join(".config"),
            xdg.clone(),
            dotfiles.clone(),
            outside.clone(),
        ] {
            std::fs::create_dir_all(d).expect("mkdir");
        }
        std::fs::write(xdg.join("ignore"), "keep\n").expect("write ignore");
        symlink(&xdg, home.join(".config/git")).expect("symlink");
        // Dangling: the targets do not exist yet.
        symlink(dotfiles.join("gitconfig"), home.join(".gitconfig")).expect("symlink");
        symlink(outside.join("ignore"), home.join(".gitignore_global")).expect("symlink");
        let mut config = test_config(&home, &[]);
        config.project_dir = &project;

        let (created, refused) = create_missing(&config);
        assert!(refused.is_empty(), "{refused:?}");
        assert_eq!(
            created,
            vec![
                dotfiles.join("gitconfig"),
                xdg.join("attributes"),
                xdg.join("config"),
            ]
        );
        for f in &created {
            let meta = f.symlink_metadata().expect("created");
            assert!(meta.is_file() && meta.len() == 0, "{f:?} must be empty");
            assert_eq!(meta.permissions().mode() & 0o7133, 0, "{f:?} mode");
        }
        assert_eq!(
            std::fs::read_to_string(xdg.join("ignore")).unwrap(),
            "keep\n"
        );
        assert!(
            !outside.join("ignore").exists(),
            "outside every writable tree"
        );
        assert!(
            super::plan_missing_home_config_targets(&config).is_empty(),
            "a second launch has nothing left to create"
        );

        // Once they exist, the Linux overlay binds and pins them.
        #[cfg(target_os = "linux")]
        {
            let ro = super::ro_protect_paths(&config, &[], &[]).unwrap();
            let pins = super::pin_paths(&config, &[], &[]).unwrap();
            for f in &created {
                assert!(ro.contains(f), "{f:?} missing from {ro:?}");
            }
            assert!(pins.contains(&xdg) && pins.contains(&dotfiles), "{pins:?}");
        }
    }

    /// `~/.config` itself links into the project and has no `git` directory:
    /// the directory is created, then the three files in it.
    #[test]
    fn missing_git_dir_under_a_linked_config_is_created_with_its_files() {
        let tmp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let home = root.join("home");
        let project = root.join("project");
        let dot_config = project.join("dot-config");
        std::fs::create_dir_all(&home).expect("mkdir home");
        std::fs::create_dir_all(&dot_config).expect("mkdir dot-config");
        std::os::unix::fs::symlink(&dot_config, home.join(".config")).expect("symlink");
        let mut config = test_config(&home, &[]);
        config.project_dir = &project;

        let (created, refused) = create_missing(&config);
        let git = dot_config.join("git");
        let yarn = dot_config.join("yarn");
        let mise = dot_config.join("mise");
        assert_eq!(
            created,
            vec![
                git.clone(),
                git.join("attributes"),
                git.join("config"),
                git.join("ignore"),
                mise.clone(),
                mise.join("config.toml"),
                yarn.clone(),
                yarn.join("config"),
            ]
        );
        assert!(refused.is_empty(), "{refused:?}");
        assert!(git.symlink_metadata().unwrap().is_dir());
        assert!(yarn.symlink_metadata().unwrap().is_dir());
    }

    /// A dangling `~/.gitconfig` whose directory is missing gets no directory:
    /// only `git` under a linked `~/.config` is ever created. Nor does a link
    /// into a missing `git` directory that `~/.config/git` itself is.
    #[test]
    fn a_missing_directory_is_created_only_for_git_under_a_linked_config() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let home = root.join("home");
        let project = root.join("project");
        std::fs::create_dir_all(home.join(".config")).expect("mkdir home");
        std::fs::create_dir_all(&project).expect("mkdir project");
        symlink(project.join("sub/gitconfig"), home.join(".gitconfig")).expect("symlink");
        symlink(project.join("git"), home.join(".config/git")).expect("symlink");
        let mut config = test_config(&home, &[]);
        config.project_dir = &project;

        let (created, refused) = create_missing(&config);
        assert!(created.is_empty(), "{created:?}");
        assert_eq!(refused.len(), 4, "{refused:?}");
        assert!(!project.join("sub").exists() && !project.join("git").exists());
    }

    /// #553 review: the repo must not choose where the file lands. A
    /// committed `gitconfig` that is itself a dangling link is not followed,
    /// wherever it points; only the user's own link in `$HOME` is.
    #[test]
    fn a_symlink_inside_the_writable_tree_is_not_followed() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let home = root.join("home");
        let project = root.join("project");
        std::fs::create_dir_all(&home).expect("mkdir home");
        std::fs::create_dir_all(project.join(".git")).expect("mkdir .git");
        std::fs::create_dir_all(project.join("elsewhere")).expect("mkdir");
        symlink(project.join("gitconfig"), home.join(".gitconfig")).expect("symlink");
        symlink(project.join("elsewhere/x"), project.join("gitconfig")).expect("symlink");
        symlink(project.join("gitignore"), home.join(".gitignore_global")).expect("symlink");
        symlink(".git/index.lock", project.join("gitignore")).expect("symlink");
        let mut config = test_config(&home, &[]);
        config.project_dir = &project;

        let (created, refused) = create_missing(&config);
        assert!(created.is_empty(), "{created:?}");
        assert_eq!(refused.len(), 2, "{refused:?}");
        assert!(
            refused
                .iter()
                .all(|r| r.contains("symlink inside a writable tree")),
            "{refused:?}"
        );
        assert!(!project.join("elsewhere/x").exists());
        assert!(!project.join(".git/index.lock").exists());
    }

    /// A target inside a gitdir is refused even when the user's own link
    /// points there directly.
    #[test]
    fn a_target_inside_a_gitdir_is_not_created() {
        let tmp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let home = root.join("home");
        let project = root.join("project");
        std::fs::create_dir_all(home.join(".config")).expect("mkdir home");
        std::fs::create_dir_all(project.join(".git")).expect("mkdir .git");
        std::os::unix::fs::symlink(project.join(".git"), home.join(".config/git"))
            .expect("symlink");
        let mut config = test_config(&home, &[]);
        config.project_dir = &project;

        let (created, refused) = create_missing(&config);
        assert!(created.is_empty(), "{created:?}");
        assert_eq!(refused.len(), 3, "{refused:?}");
        assert!(refused.iter().all(|r| r.contains("inside a git directory")));
    }

    /// Bubblewrap gives the sandbox a private `/tmp`, so a target under the
    /// host's system temp dir is not created: nothing in the sandbox could
    /// reach it, and the file would only litter the host.
    #[test]
    fn a_target_under_the_system_temp_dir_is_not_created() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let home = root.join("home");
        let dotfiles = root.join("dotfiles");
        std::fs::create_dir_all(&home).expect("mkdir home");
        std::fs::create_dir_all(&dotfiles).expect("mkdir dotfiles");
        std::os::unix::fs::symlink(dotfiles.join("gitconfig"), home.join(".gitconfig"))
            .expect("symlink");
        let config = test_config(&home, &[]);
        assert!(
            super::canonical_writable_trees(&config)
                .iter()
                .any(|(t, _)| root.starts_with(t)),
            "the fixture must sit in a system temp dir"
        );

        let plan = super::plan_missing_home_config_targets(&config);
        assert!(plan.is_empty(), "{plan:?}");
    }

    /// The creation never follows a symlink at the leaf.
    #[test]
    fn creating_a_missing_home_config_refuses_a_symlink_at_the_leaf() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let leaf = root.join("config");
        let elsewhere = root.join("elsewhere");
        std::os::unix::fs::symlink(&elsewhere, &leaf).expect("symlink");
        super::create_empty_config(None, &leaf).expect_err("symlink at the leaf");
        assert!(!elsewhere.exists(), "the link target must not be created");
    }

    /// Only a real link counts. A `$HOME` reached through a symlinked parent
    /// (`/var/folders` on macOS, `/home -> /var/home`) canonicalizes elsewhere
    /// without any of its files being links; a symlinked directory inside
    /// `$HOME` does make its files links.
    #[test]
    fn home_config_link_targets_needs_a_link_inside_home() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let real_home = root.join("real/home");
        std::fs::create_dir_all(&real_home).expect("mkdir home");
        std::fs::write(real_home.join(".gitconfig"), "").expect("write gitconfig");
        std::os::unix::fs::symlink(root.join("real"), root.join("alias")).expect("symlink");
        let home = root.join("alias/home");
        assert_eq!(home_config_link_targets(&home), Vec::<PathBuf>::new());

        let dots = root.join("dots");
        std::fs::create_dir_all(dots.join("git")).expect("mkdir dots");
        std::fs::write(dots.join("git/config"), "").expect("write config");
        std::os::unix::fs::symlink(&dots, real_home.join(".config")).expect("symlink");
        assert_eq!(
            home_config_link_targets(&home),
            vec![dots.join("git/config")]
        );
    }

    /// The agent's own `host_persistence_denies` must reach the overlay too.
    ///
    /// `ro_protect_paths` extends with `host_persistence_paths(agent_dirs)`,
    /// and that line had no test for any agent — the assembly test above uses
    /// a config with `agent_dirs: &[]`, so it never exercised it. Both agents
    /// with a writable config-dir grant are checked here, so the composition
    /// is asserted rather than inferred: the denies each agent declares, the
    /// grant they are joined onto, and the overlay set they end up in.
    #[cfg(target_os = "linux")]
    #[test]
    fn ro_protect_set_carries_the_agent_config_dir_denies() {
        temp_env::with_var_unset("CLAUDE_CONFIG_DIR", || {
            let home = Path::new("/fake/test");
            for (agent, dir) in [
                (Agent::Claude, home.join(".claude")),
                (Agent::Copilot, home.join(".copilot")),
            ] {
                let agent_dirs = agent.config_dirs(home);
                let mut config = test_config(home, &[]);
                config.agent = agent;
                config.agent_dirs = &agent_dirs;

                let paths = super::ro_protect_paths(&config, &[], &[]).unwrap();
                for sub in agent.host_persistence_denies() {
                    let expected = dir.join(sub);
                    assert!(
                        paths.contains(&expected),
                        "{} must be in the bwrap read-only set, got {paths:?}",
                        expected.display()
                    );
                }
            }
        });
    }

    /// H-13/H-05: an agent's exec-only grant must reach the overlay too.
    ///
    /// OpenCode's `~/.cache/opencode/bin` holds the managed `rg`/`fd` it runs,
    /// and its writable ancestor is `~/.cache` from `HOME_TOOL_DIRS` — granted
    /// to every agent, so narrowing OpenCode's own cache grant would take
    /// nothing away. Landlock cannot subtract, macOS denies the write in
    /// `emit_host_persistence_denies`, and this bind is the Linux half.
    #[cfg(target_os = "linux")]
    #[test]
    fn ro_protect_set_carries_the_exec_only_agent_dirs() {
        crate::with_env_lock_no_xdg(|| {
            let home = Path::new("/fake/test");
            let agent_dirs = Agent::OpenCode.config_dirs(home);
            let mut config = test_config(home, &[]);
            config.agent = Agent::OpenCode;
            config.agent_dirs = &agent_dirs;

            let paths = super::ro_protect_paths(&config, &[], &[]).unwrap();
            assert!(
                paths.contains(&home.join(".cache/opencode/bin")),
                "the managed-binary dir must be re-bound read-only, got {paths:?}"
            );
        });
    }

    /// Same class, the file-level half: OpenCode's `auth.json` is a write grant
    /// inside an otherwise read-only agent dir.
    #[test]
    fn exec_grant_over_a_writable_agent_file_is_refused() {
        let home = Path::new("/fake/test");
        let agent_dirs = [AgentDir {
            is_file: false,
            path: home.join(".config/opencode"),
            write: false,
            map_exec: false,
            process_exec: false,
            write_files: vec!["auth.json"],
            create_dirs: vec![],
            via: vec![],
        }];
        let exec = [home.join(".config/opencode")];
        let mut config = test_config(home, &[]);
        config.existing_home_tool_dirs = Some(&[]);
        config.agent_dirs = &agent_dirs;
        config.extra_exec = &exec;

        let error = validate_exec_grants(&config).expect_err("the overlap must be refused");
        assert!(error.contains("auth.json"), "{error}");
    }

    /// Same class again: a worktree's real `.git` is granted write so git can
    /// update refs from inside the sandbox.
    #[test]
    fn exec_grant_over_the_git_common_dir_is_refused() {
        let home = Path::new("/fake/test");
        let common = home.join("repo/.git");
        let exec = [home.join("repo")];
        let mut config = test_config(home, &[]);
        config.existing_home_tool_dirs = Some(&[]);
        config.git_common_dir = Some(&common);
        config.extra_exec = &exec;

        let error = validate_exec_grants(&config).expect_err("the overlap must be refused");
        assert!(error.contains("git common directory"), "{error}");
    }

    /// `/dev/shm` is seeded read+write by the Landlock policy exactly as `/tmp`
    /// is, so an exec grant over it is the same pair. Bubblewrap's `--dev /dev`
    /// replaces it and the grant does nothing at all there; refusing is the one
    /// answer that is the same in both modes.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn exec_grant_over_dev_shm_is_refused() {
        let home = Path::new("/fake/test");
        let exec = [PathBuf::from("/dev/shm")];
        let mut config = test_config(home, &[]);
        config.existing_home_tool_dirs = Some(&[]);
        config.extra_exec = &exec;

        let error = validate_exec_grants(&config).expect_err("the overlap must be refused");
        assert!(error.contains("/dev/shm"), "{error}");
        assert!(error.contains("shared memory"), "{error}");
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn prepare_rejects_playwright_socket_capability_off_macos() {
        let mut config = test_config(Path::new("/fake/test"), &[]);
        config.playwright_socket_dir = Some(Path::new(
            "/private/tmp/cplt-pw-0123456789abcdef0123456789abcdef",
        ));

        let error = prepare(&config).err().expect("non-macOS must fail closed");
        assert_eq!(
            error,
            "Playwright socket directories are supported only on macOS; refusing configured path"
        );
    }

    /// `DENIED_FILES` is documented as not overridable. A grant naming one is a
    /// config error, not a rule to drop quietly — see
    /// [`validate_hard_denied_grants`]. Same answer on both backends (#207).
    #[test]
    fn prepare_rejects_a_grant_on_a_hard_denied_file() {
        let home = Path::new("/fake/test");
        for &file in policy::DENIED_FILES {
            let granted = vec![home.join(file)];

            let mut config = test_config(home, &granted);
            let error = prepare(&config).err().expect("allow.read must be refused");
            assert!(error.contains("allow.read"), "{error}");
            assert!(error.contains(file), "{error}");

            config.extra_read = &[];
            config.extra_write = &granted;
            let error = prepare(&config).err().expect("allow.write must be refused");
            assert!(error.contains("allow.write"), "{error}");

            config.extra_write = &[];
            config.extra_socket = &granted;
            let error = prepare(&config)
                .err()
                .expect("allow.socket must be refused");
            assert!(error.contains("allow.socket"), "{error}");
        }
    }

    /// A socket grant on `~/.config` or `$HOME` writes that path itself, which
    /// neither the managed loader's writable set nor the macOS state pins see,
    /// so it is refused rather than warned like an ancestor write grant.
    #[test]
    fn prepare_rejects_a_socket_grant_over_the_state_dir() {
        let home = Path::new("/fake/test");
        for granted in [home.join(".config"), home.to_path_buf()] {
            let granted = vec![granted];
            let mut config = test_config(home, &[]);
            config.extra_socket = &granted;
            let error = prepare(&config)
                .err()
                .expect("allow.socket must be refused");
            assert!(error.contains("allow.socket"), "{error}");
        }
    }

    /// A grant naming a `DENIED_DOTFILES` directory is refused on every key and
    /// on both backends (#291).
    ///
    /// It was never honoured on macOS — the generic allow is emitted before the
    /// subpath deny and loses to it — while Linux granted it for real. Refusing
    /// is what makes the two the same; the error has to name the per-file grant,
    /// because that is the route that still works.
    #[test]
    fn prepare_rejects_a_grant_on_a_denied_dotfile_directory() {
        let home = Path::new("/fake/test");
        for &dir in policy::DENIED_DOTFILES {
            let granted = vec![home.join(dir)];

            let mut config = test_config(home, &granted);
            let error = prepare(&config).err().expect("allow.read must be refused");
            assert!(error.contains("allow.read"), "{error}");
            assert!(error.contains(dir), "{error}");
            // cplt's own state directory has no per-file grant to point at —
            // it is refused as a whole subtree and says so instead.
            if dir == policy::CPLT_STATE_DIR {
                assert!(error.contains("state directory"), "{error}");
                assert!(!error.contains("Name the specific path"), "{error}");
            } else {
                assert!(
                    error.contains("Name the specific path"),
                    "the error must point at the grant that does work: {error}"
                );
            }

            config.extra_read = &[];
            config.extra_write = &granted;
            let error = prepare(&config).err().expect("allow.write must be refused");
            assert!(error.contains("allow.write"), "{error}");

            config.extra_write = &[];
            config.extra_socket = &granted;
            let error = prepare(&config)
                .err()
                .expect("allow.socket must be refused");
            assert!(error.contains("allow.socket"), "{error}");

            config.extra_socket = &[];
            config.extra_exec = &granted;
            let error = prepare(&config).err().expect("allow.exec must be refused");
            assert!(error.contains("allow.exec"), "{error}");
        }
    }

    /// The per-file grant is the supported route and must survive: refusing it
    /// would close the only door SSH has left on macOS, `~/.ssh/known_hosts`
    /// included.
    ///
    /// `~/.nav-pilot` is in the list for a different reason and the same rule
    /// carries it: the directory is refused because the consent record and the
    /// pinned revisions in it decide what the next launch does, but a Tier 2
    /// nav-pilot launch hands cplt `--allow-read` on the one pinned payload it
    /// is about to run, and that grant has to reach the ruleset
    /// (navikt/copilot#858).
    #[test]
    fn prepare_accepts_a_grant_inside_a_denied_dotfile_directory() {
        let home = Path::new("/fake/test");
        let granted = vec![
            home.join(".ssh/id_ed25519"),
            home.join(".ssh/known_hosts"),
            home.join(".config/gcloud/application_default_credentials.json"),
            home.join(".nav-pilot/pakker/nais-pilot/abc123/copilot/full"),
        ];

        let mut config = test_config(home, &granted);
        assert_eq!(validate_hard_denied_grants(&config), Ok(()));
        config.extra_read = &[];
        config.extra_write = &granted;
        assert_eq!(validate_hard_denied_grants(&config), Ok(()));
    }

    /// #830: a state root moved into a writable tree by XDG_CONFIG_HOME is
    /// detected, so the launch keeps state in `~/.config/cplt`; the agent
    /// could forge `opencode-snapshot-clean` there. Checked without pinning:
    /// the pin is process-wide (see tests/state_pin.rs).
    #[test]
    fn a_state_root_inside_the_project_is_detected() {
        let home = Path::new("/fake/test");
        let config = test_config(home, &[]);
        let trees: Vec<PathBuf> = canonical_writable_trees(&config)
            .into_iter()
            .map(|(t, _)| t)
            .collect();
        temp_env::with_var("XDG_CONFIG_HOME", Some("/project/xdg"), || {
            let (dir, tree) = policy::xdg_state_dir_inside(home, &trees).expect("inside");
            assert_eq!(dir, Path::new("/project/xdg/cplt"));
            assert!(dir.starts_with(&tree), "{tree:?}");
            let line = policy::state_pinned_message(&dir, &tree);
            assert!(
                line.starts_with("cplt state stays in ~/.config/cplt"),
                "{line}"
            );
        });
        assert_eq!(
            policy::state_pinned_message(Path::new("/a\x1b[2Jb"), Path::new("/a")),
            policy::state_pinned_message(Path::new("/a\u{fffd}[2Jb"), Path::new("/a")),
            "control characters are replaced"
        );
    }

    /// #830: a safe XDG_CONFIG_HOME whose state root is a symlink to an
    /// unsafe target leaves state in `~/.config/cplt`: the deny would name
    /// only the safe path.
    #[cfg(target_os = "macos")]
    #[test]
    fn state_root_linked_to_an_unsafe_target_falls_back() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let bad = root.join("b\"ad");
        std::fs::create_dir_all(&bad).unwrap();
        let xdg = root.join("xdg");
        std::fs::create_dir_all(&xdg).unwrap();
        std::os::unix::fs::symlink(&bad, xdg.join("cplt")).unwrap();
        let config = test_config(&root, &[]);
        temp_env::with_var("XDG_CONFIG_HOME", Some(&xdg), || {
            assert_eq!(policy::xdg_state_dir(&root), None);
            assert_eq!(policy::cplt_state_dir(&root), root.join(CPLT_STATE_DIR));
            assert!(validate_config_paths(&config).is_ok());
        });
    }

    /// #830: XDG_CONFIG_HOME is interpolated into the profile, so one with an
    /// SBPL payload is ignored and state stays in `~/.config/cplt`.
    /// #830 review: with XDG unset, a legacy `~/.config/cplt` linked to an
    /// unsafe target is still refused, as before: its deny would be dropped.
    #[cfg(target_os = "macos")]
    #[test]
    fn legacy_state_root_linked_to_an_unsafe_target_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let bad = root.join("cp)lt");
        std::fs::create_dir_all(&bad).unwrap();
        std::fs::create_dir_all(root.join(".config")).unwrap();
        std::os::unix::fs::symlink(&bad, root.join(CPLT_STATE_DIR)).unwrap();
        let config = test_config(&root, &[]);
        let error = temp_env::with_var_unset("XDG_CONFIG_HOME", || {
            validate_config_paths(&config).expect_err("must be refused")
        });
        assert!(error.contains("cp)lt"), "{error}");
    }

    #[test]
    fn home_inside_project_remedy_says_move_home() {
        let p = Path::new("/w/proj");
        let home = p.join("home");
        let err = state_ancestor_refusal(
            "the project directory",
            p,
            &home.join(CPLT_STATE_DIR),
            &home,
        );
        assert!(err.contains("Point HOME outside the project"), "{err}");
    }

    /// #1095 guarantee: every write-capable rule of the generated policy is
    /// checked against the passwd state dir, so the env-derived grants the
    /// hand-kept lists miss are refused too, and the default config is not.
    #[test]
    fn policy_write_into_state_dir_is_refused() {
        let home = Path::new("/nonexistent-cplt-1095/home");
        let state = home.join(CPLT_STATE_DIR);
        let refused = |config: &SandboxConfig, env: &[(&str, Option<PathBuf>)]| {
            temp_env::with_vars(env, || {
                let policy = landlock_mod::generate_policy(config);
                refuse_policy_write_into_state(config, &policy, &state)
            })
        };
        let unset: Vec<(&str, Option<PathBuf>)> =
            vec![("XDG_RUNTIME_DIR", None), ("XDG_DATA_HOME", None)];
        assert_eq!(refused(&test_config(home, &[]), &unset), Ok(None));

        // XDG_RUNTIME_DIR under managed.d with docker/podman/gpg sockets.
        let mut c = test_config(home, &[]);
        c.allow_docker = true;
        c.allow_gpg_signing = true;
        let run = vec![
            ("XDG_RUNTIME_DIR", Some(state.join("managed.d/run"))),
            ("XDG_DATA_HOME", None),
        ];
        if cfg!(target_os = "linux") {
            assert!(refused(&c, &run).is_err());
        }
        // XDG_DATA_HOME inside the state dir, normal and relocated HOME.
        let data = vec![
            ("XDG_RUNTIME_DIR", None),
            ("XDG_DATA_HOME", Some(state.join("data"))),
        ];
        let mut c = test_config(home, &[]);
        c.agent = Agent::OpenCode;
        assert!(refused(&c, &data).is_err());
        let moved = Path::new("/nonexistent-cplt-1095/moved");
        let mut c = test_config(moved, &[]);
        c.agent = Agent::OpenCode;
        assert!(refused(&c, &data).is_err());
        // --allow-socket ~/.config: above the state dir, so warned, not refused.
        let sock = [home.join(".config")];
        let mut c = test_config(home, &[]);
        c.extra_socket = &sock;
        assert!(matches!(refused(&c, &unset), Ok(Some(_))));
        // A named root's git dir inside the state dir.
        let git = [state.join("x.git")];
        let mut c = test_config(home, &[]);
        c.named_root_git_dirs = &git;
        let err = refused(&c, &unset).unwrap_err();
        assert!(err.contains(NAMED_GIT_DIR_SOURCE), "{err}");
    }

    /// zsh caches cannot be granted: they stay denied, so a grant would be inert.
    #[test]
    fn write_grant_on_zsh_cache_is_refused() {
        let h = Path::new("/h");
        for f in [".zshrc.zwc", ".zcompdump", ".zcompdump-host-5.9"] {
            let err = validate_grant_path("allow.write", &h.join(f), h).unwrap_err();
            assert!(
                err.contains("cplt does not allow explicit write grants for zsh caches"),
                "{err}"
            );
        }
        assert!(validate_grant_path("allow.read", &h.join(".zshrc.zwc"), h).is_ok());
        assert!(validate_grant_path("allow.write", &h.join("x/.zshrc.zwc"), h).is_ok());
        let mut config = test_config(h, &[]);
        let grants = [h.join(".zcompdump")];
        config.extra_write = &grants;
        assert!(host_persistence_explicit_warnings(&config).is_empty());
    }

    /// #1095: a write grant on cplt's state dir or an ancestor (`~/.config`,
    /// `$HOME`) is refused, at config-set time and for every writable tree at
    /// launch; read grants and unrelated write grants are not.
    #[test]
    fn write_grant_on_state_dir_ancestor_is_refused() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        // At or above: accepted with a warning. Inside: still refused.
        for p in [h.to_path_buf(), h.join(".config")] {
            assert!(validate_grant_path("allow.write", &p, h).is_ok(), "{p:?}");
            assert!(
                state_ancestor_warning("allow.write", &p, h, GrantLayer::Global).is_some(),
                "{p:?}"
            );
        }
        assert!(validate_grant_path("allow.write", &h.join(".config/cplt"), h).is_err());
        assert!(
            state_ancestor_warning("allow.write", &h.join(".config/gh"), h, GrantLayer::Global)
                .is_none()
        );
        assert!(validate_grant_path("allow.write", &h.join(".config/gh"), h).is_ok());
        assert!(validate_grant_path("allow.read", &h.join(".config"), h).is_ok());
        // An env-derived writable tree (agent dir) at launch.
        let agent = [crate::agent::AgentDir {
            path: h.join(".config"),
            write: true,
            map_exec: false,
            process_exec: false,
            write_files: vec![],
            create_dirs: vec![],
            via: vec![],
            is_file: false,
        }];
        let mut config = test_config(h, &[]);
        config.agent_dirs = &agent;
        let warn = keep_cplt_state_out_of_grants(&config).unwrap().unwrap();
        assert!(warn.contains("cplt's state directory"), "{warn}");
    }

    #[test]
    fn a_grant_in_the_scratch_base_is_refused() {
        let home = tempfile::tempdir().unwrap();
        let h = std::fs::canonicalize(home.path()).unwrap();
        let base = h.join(".cplt-scratch");
        std::fs::create_dir_all(base.join("s")).unwrap();
        std::fs::create_dir_all(h.join("work")).unwrap();
        std::os::unix::fs::symlink(&base, h.join("link")).unwrap();
        for p in [
            base.clone(),
            base.join("s"),
            base.join("not-there-yet"),
            h.join("link/s"),
            h.join("work/../.cplt-scratch/s"),
        ] {
            for key in ["allow.read", "allow.write", "allow.exec", "allow.socket"] {
                let err = validate_grant_path(key, &p, &h).unwrap_err();
                assert!(err.contains("scratch directory"), "{key} {p:?}: {err}");
                assert!(err.contains("grant a directory outside"), "{err}");
            }
        }
        for key in ["allow.read", "allow.write", "allow.exec"] {
            assert!(validate_grant_path(key, &h.join("work"), &h).is_ok());
            assert!(validate_grant_path(key, &h.join(".cplt-scratch-x"), &h).is_ok());
        }
    }

    #[test]
    fn a_project_in_the_scratch_base_is_refused() {
        let home = tempfile::tempdir().unwrap();
        let h = std::fs::canonicalize(home.path()).unwrap();
        let project = h.join(".cplt-scratch/s/proj");
        std::fs::create_dir_all(&project).unwrap();
        let link = h.join("link");
        std::os::unix::fs::symlink(&project, &link).unwrap();
        for dir in [&project, &link] {
            let mut config = test_config(&h, &[]);
            config.project_dir = dir;
            let err = prepare(&config).err().expect("must be refused");
            assert!(err.contains("the project directory"), "{err}");
            assert!(err.contains("scratch directory"), "{err}");
        }
    }

    #[test]
    fn a_grant_that_covers_the_scratch_base_says_so() {
        let home = tempfile::tempdir().unwrap();
        let h = std::fs::canonicalize(home.path()).unwrap();
        let warn = |p: &Path| state_ancestor_warning("allow.write", p, &h, GrantLayer::Global);
        assert!(validate_grant_path("allow.write", &h, &h).is_ok());
        assert!(warn(&h).unwrap().contains(".cplt-scratch writable"));
        assert!(!warn(&h.join(".config")).unwrap().contains(".cplt-scratch"));
    }

    /// #1095 review: each source of a state-dir ancestor gets its own remedy,
    /// and the launch-time check refuses project, tool-dir, env and symlink
    /// sources, not only agent dirs.
    #[test]
    fn state_ancestor_refusal_names_a_remedy_per_source() {
        let home = tempfile::tempdir().unwrap();
        let h = std::fs::canonicalize(home.path()).unwrap();
        let cfg = h.join(".config");
        std::fs::create_dir_all(cfg.join("cplt")).unwrap();
        let refuse = |config: &SandboxConfig| {
            temp_env::with_vars_unset(["XDG_CONFIG_HOME", "GOCACHE"], || {
                match keep_cplt_state_out_of_grants(config) {
                    Err(e) | Ok(Some(e)) => e,
                    Ok(None) => panic!("neither refused nor warned"),
                }
            })
        };

        // allow.write at config-set time: the grant is saved and `set`
        // appends, so the remedy unsets it in the layer it went to (OKb5).
        let err = state_ancestor_warning("allow.write", &cfg, &h, GrantLayer::Global).unwrap();
        assert!(
            err.contains("`cplt config unset allow.write ~/.config`")
                && err.contains("`cplt config set allow.write ~/.config/<tool>`"),
            "global set must name unset-then-set: {err}"
        );
        let err = state_ancestor_warning("allow.write", &h, &h, GrantLayer::Local).unwrap();
        assert!(
            err.contains("`cplt config unset --local allow.write ~`")
                && err.contains("`cplt config set --local allow.write ~/<tool>`"),
            "--local set must name the local layer: {err}"
        );

        // Each explicit layer names the command that removes the grant there.
        for (layer, want) in [
            (
                GrantLayer::Global,
                "`cplt config unset allow.write ~/.config`",
            ),
            (
                GrantLayer::Local,
                "`cplt config unset --local allow.write ~/.config`",
            ),
            (
                GrantLayer::Repo,
                "`cplt config unset --repo allow.write ~/.config`",
            ),
            (GrantLayer::Cli, "Drop `--allow-write ~/.config`"),
        ] {
            let err = temp_env::with_vars_unset(["GOCACHE"], || {
                state_ancestor_layers_warning(&[(cfg.clone(), layer)], &h).unwrap()
            });
            assert!(err.contains(want), "{layer:?}: {err}");
        }
        // The same grant in two layers names both removals.
        let err = temp_env::with_vars_unset(["GOCACHE"], || {
            state_ancestor_layers_warning(
                &[
                    (cfg.clone(), GrantLayer::Global),
                    (cfg.clone(), GrantLayer::Local),
                ],
                &h,
            )
            .unwrap()
        });
        assert!(
            err.contains("`cplt config unset allow.write ~/.config`"),
            "{err}"
        );
        assert!(
            err.contains("`cplt config unset --local allow.write ~/.config`"),
            "{err}"
        );
        assert!(
            state_ancestor_layers_warning(&[(cfg.join("gh"), GrantLayer::Local)], &h).is_none()
        );
        let writes = [cfg.clone()];
        let mut config = test_config(&h, &[]);
        config.extra_write = &writes;
        let err = refuse(&config);
        assert!(err.contains("Remove the broad grant"), "{err}");

        // Project directory = ~/.config.
        let mut config = test_config(&h, &[]);
        config.project_dir = &cfg;
        let err = refuse(&config);
        assert!(err.contains("the project directory"), "{err}");
        assert!(
            err.contains("Launch cplt from inside the repository"),
            "{err}"
        );

        // A writable tool directory at ~/.config.
        let tools = [policy::ResolvedToolDir {
            path: cfg.clone(),
            target: None,
            dir: policy::HOME_TOOL_DIRS.iter().find(|d| d.write).unwrap(),
        }];
        let mut config = test_config(&h, &[]);
        config.existing_home_tool_dirs = Some(&tools);
        let err = refuse(&config);
        assert!(err.contains("the writable tool directory"), "{err}");
        assert!(err.contains("Point that variable elsewhere"), "{err}");
        assert!(!err.contains("allow.write"), "{err}");

        // A named root whose separate git dir is ~/.config, or inside the
        // state dir: both backends grant it recursive write.
        let inside = cfg.join("cplt").join("x");
        for git_dir in [cfg.clone(), inside] {
            let dirs = [git_dir];
            let mut config = test_config(&h, &[]);
            config.named_root_git_dirs = &dirs;
            let err = refuse(&config);
            assert!(err.contains(NAMED_GIT_DIR_SOURCE), "{err}");
        }
        let dirs = [cfg.clone()];
        let mut config = test_config(&h, &[]);
        config.named_root_git_dirs = &dirs;
        assert!(refuse(&config).contains("remove the named root"));

        // A stow-style ~/.config/cplt link into the project.
        let home2 = tempfile::tempdir().unwrap();
        let h2 = std::fs::canonicalize(home2.path()).unwrap();
        let project = h2.join("dotfiles");
        std::fs::create_dir_all(project.join("cplt")).unwrap();
        std::fs::create_dir_all(h2.join(".config")).unwrap();
        std::os::unix::fs::symlink(project.join("cplt"), h2.join(CPLT_STATE_DIR)).unwrap();
        let mut config = test_config(&h2, &[]);
        config.project_dir = &project;
        let err = refuse(&config);
        assert!(err.contains("is a symlink into that tree"), "{err}");
        assert!(err.contains("Move the cplt directory out"), "{err}");
    }

    /// #1095: with `$HOME` relocated, the passwd home's state dir is still
    /// refused as a grant target and denied in the profile.
    #[test]
    fn passwd_home_state_dir_is_protected_when_home_is_relocated() {
        let fake = tempfile::tempdir().unwrap();
        let real = crate::config::account_home().unwrap();
        let state = real.join(CPLT_STATE_DIR);
        assert_eq!(policy::passwd_state_dir(fake.path()), Some(state.clone()));
        assert!(
            state_ancestor_warning("allow.write", &real, fake.path(), GrantLayer::Global).is_some()
        );
        assert!(validate_grant_path("allow.write", &state.join("managed.d"), fake.path()).is_err());
        #[cfg(target_os = "macos")]
        {
            let profile = generate_profile(&test_config(fake.path(), &[]), &[]);
            let canon = crate::config::canonicalize_deepest(&state);
            assert!(
                profile.contains(&format!(
                    "(deny file-write* (subpath \"{}\"))",
                    canon.display()
                )),
                "{profile}"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn sbpl_injection_via_xdg_config_home_falls_back() {
        let home = Path::new("/fake/test");
        let config = test_config(home, &[]);
        let payload = "/x\")) (allow file-write* (subpath \"/";
        let (checked, profile) = temp_env::with_var("XDG_CONFIG_HOME", Some(payload), || {
            assert_eq!(policy::xdg_state_dir(home), None);
            (
                validate_config_paths(&config),
                generate_profile(&config, &[]),
            )
        });
        assert!(checked.is_ok(), "{checked:?}");
        assert!(!profile.contains(payload), "payload reached the profile");
        assert!(!profile.contains("(allow file-write* (subpath \"/\"))"));
    }

    /// cplt's own state directory is the exception to the per-file override:
    /// every file in it decides what the *next* run may do — the trust store
    /// approves a repo's `.cplt.toml [propose]`, the config carries the grants,
    /// the blocklist cache carries the egress policy — so a grant on any of
    /// them is self-perpetuating. Refused as a subtree, on every grant key,
    /// including a path that does not exist yet (naming a file before creating
    /// it would otherwise walk straight through a canonicalize-only check).
    #[test]
    fn prepare_rejects_a_grant_inside_the_cplt_state_directory() {
        let home = Path::new("/fake/test");
        let state = home.join(policy::CPLT_STATE_DIR);
        for tail in ["", "trust", "local", "config.toml", "not/created/yet"] {
            let granted = vec![if tail.is_empty() {
                state.clone()
            } else {
                state.join(tail)
            }];
            let mut config = test_config(home, &granted);

            for key in ["allow.read", "allow.write", "allow.exec", "allow.socket"] {
                config.extra_read = &[];
                config.extra_write = &[];
                config.extra_exec = &[];
                config.extra_socket = &[];
                match key {
                    "allow.read" => config.extra_read = &granted,
                    "allow.write" => config.extra_write = &granted,
                    "allow.exec" => config.extra_exec = &granted,
                    _ => config.extra_socket = &granted,
                }
                let error = prepare(&config)
                    .err()
                    .unwrap_or_else(|| panic!("{key} on {tail:?} must be refused"));
                assert!(error.contains(key), "{error}");
                assert!(error.contains(".config/cplt"), "{error}");
                assert!(
                    error.contains("state directory"),
                    "the error must name the reason: {error}"
                );
            }
        }
    }

    /// The subtree rule is cplt's own directory, not `~/.config` at large.
    #[test]
    fn a_grant_on_another_config_subdirectory_is_untouched() {
        let home = Path::new("/fake/test");
        let granted = vec![home.join(".config/foo"), home.join(".config/cpltish")];
        let config = test_config(home, &granted);
        assert_eq!(validate_hard_denied_grants(&config), Ok(()));
    }

    /// `CPLT_CONFIG` moves the real files, so the refusal has to move with
    /// them — the state directory is wherever the config actually lives.
    #[test]
    fn a_grant_inside_a_relocated_state_directory_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("elsewhere");
        std::fs::create_dir_all(&dir).unwrap();
        let granted = vec![dir.join("trust")];

        temp_env::with_var("CPLT_CONFIG", Some(dir.join("config.toml")), || {
            let config = test_config(Path::new("/fake/test"), &granted);
            let error = validate_hard_denied_grants(&config)
                .expect_err("a grant in the relocated state dir must be refused");
            assert!(error.contains("state directory"), "{error}");
        });
    }

    /// `--allow-docker` grants `~/.docker` read-only, and `~/.docker` is a
    /// `DENIED_DOTFILES` entry. It is a first-party rule the backends emit, not
    /// a user grant, so the #291 refusal must not be able to see it — otherwise
    /// the flag would refuse every run it is set on.
    #[test]
    fn prepare_does_not_refuse_the_allow_docker_dotfile_grant() {
        let (_guard, root) = copilot_cache_tree();
        let home = root.join("home");
        let mut config = test_config(&home, &[]);
        config.allow_docker = true;

        assert_eq!(validate_hard_denied_grants(&config), Ok(()));
        assert!(
            prepare(&config).is_ok(),
            "--allow-docker must not be caught by the denied-dotfile refusal"
        );
    }

    /// A tree for the #374 launch checks, outside the system temp dir (itself
    /// a writable tree): `<t>/home`, `<t>/project` and `<t>/w`.
    fn copilot_cache_tree() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir_in(concat!(env!("CARGO_MANIFEST_DIR"), "/target")).unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        for d in ["home", "project", "w"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        (tmp, root)
    }

    /// `prepare` for Copilot in that tree with `var=value` and `write` as
    /// the `allow.write` grants.
    fn prepare_with_copilot_cache(
        root: &Path,
        var: &str,
        value: &Path,
        write: &[PathBuf],
    ) -> Result<(), String> {
        let (home, project) = (root.join("home"), root.join("project"));
        let (var, value) = (var.to_owned(), value.as_os_str().to_owned());
        let env = move |k: &str| (k == var).then(|| value.clone());
        let mut config = test_config(&home, &[]);
        config.project_dir = &project;
        config.extra_write = write;
        config.copilot_cache_env = &env;
        config.use_bubblewrap = Some(false);
        prepare(&config).map(drop)
    }

    /// #374: a Copilot cache variable in a writable tree stops the launch in
    /// `prepare`, before the preflight runs `copilot` from that directory
    /// outside the sandbox.
    #[test]
    fn prepare_refuses_a_copilot_cache_in_a_writable_tree() {
        let (_guard, root) = copilot_cache_tree();
        let write = [root.join("w")];
        let mut cases = vec![
            ("COPILOT_CACHE_HOME", root.join("project/.cache")),
            ("COPILOT_PKG_CACHE_HOME", root.join("w/cache")),
            (
                "COPILOT_CACHE_HOME",
                PathBuf::from("/tmp/cplt-copilot-cache"),
            ),
        ];
        if cfg!(target_os = "linux") {
            cases.push(("XDG_CACHE_HOME", root.join("project/.cache")));
        }
        for (var, value) in cases {
            let error = prepare_with_copilot_cache(&root, var, &value, &write)
                .expect_err("the launch must stop");
            for part in [
                format!("cplt refuses {var}={}: ", value.display()),
                "which the sandbox can write".into(),
                format!("Unset {var}, or point it"),
                "outside the project and every writable path".into(),
            ] {
                assert!(error.contains(&part), "{part:?} missing from: {error}");
            }
        }
    }

    /// A value spelled through the project is refused even when it resolves
    /// outside every tree: the agent can re-point the link before extraction.
    #[test]
    fn prepare_refuses_a_copilot_cache_linked_from_the_project() {
        let (_guard, root) = copilot_cache_tree();
        std::fs::create_dir_all(root.join("outside")).unwrap();
        std::os::unix::fs::symlink(root.join("outside"), root.join("project/x")).unwrap();
        let value = root.join("project/x");
        prepare_with_copilot_cache(&root, "COPILOT_CACHE_HOME", &root.join("outside"), &[])
            .expect("the target itself is outside every tree");
        let error = prepare_with_copilot_cache(&root, "COPILOT_CACHE_HOME", &value, &[])
            .expect_err("a project link must stop the launch");
        assert!(
            error.contains("the project directory")
                && error.contains("which the sandbox can write"),
            "{error}"
        );
    }

    /// `<home>` with Copilot's default `pkg` directories on both platforms.
    fn copilot_cache_home(root: &Path) -> PathBuf {
        let home = root.join("home");
        for d in [".cache/copilot/pkg", "Library/Caches/copilot/pkg"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        home
    }

    /// The platform default spelled out is the directory cplt already
    /// protects, so it launches even though `~/.cache` and `~/Library/Caches`
    /// are writable tool trees. `XDG_CACHE_HOME=$HOME/.cache` is a common
    /// explicit setting on Linux.
    #[test]
    fn prepare_accepts_a_copilot_cache_spelled_as_the_default() {
        let (_guard, root) = copilot_cache_tree();
        let home = copilot_cache_home(&root);
        let slashed = |rel: &str| PathBuf::from(format!("{}/{rel}/", home.display()));
        let cases = if cfg!(target_os = "macos") {
            vec![
                ("COPILOT_CACHE_HOME", home.join("Library/Caches/copilot")),
                ("COPILOT_CACHE_HOME", slashed("Library/Caches/copilot")),
            ]
        } else {
            vec![
                ("XDG_CACHE_HOME", home.join(".cache")),
                ("XDG_CACHE_HOME", slashed(".cache")),
                ("COPILOT_CACHE_HOME", home.join(".cache/copilot")),
            ]
        };
        for (var, value) in cases {
            prepare_with_copilot_cache(&root, var, &value, &[])
                .unwrap_or_else(|e| panic!("{var}={} must launch: {e}", value.display()));
        }
    }

    /// `prepare` creates the default `copilot/pkg` as real directories, with a
    /// cache variable set or not: the preflight creates only the extraction
    /// directory, and nothing at all for a project-local binary, so this is
    /// what keeps the agent from planting a `copilot` symlink mid-session. A
    /// call that only inspects the policy creates nothing.
    #[test]
    fn prepare_creates_the_default_copilot_cache() {
        use std::os::unix::fs::PermissionsExt;
        for var in ["COPILOT_PKG_CACHE_HOME", "UNSET"] {
            let (_guard, root) = copilot_cache_tree();
            let home = root.join("home");
            let os = if cfg!(target_os = "macos") {
                "macos"
            } else {
                "linux"
            };
            let pkg = policy::copilot_default_pkg_dir(&home, os);
            let moved = root.join("moved");
            let (var_s, value) = (var.to_owned(), moved.clone().into_os_string());
            let env = move |k: &str| (k == var_s).then(|| value.clone());
            let project = root.join("project");
            let mut config = test_config(&home, &[]);
            config.project_dir = &project;
            config.copilot_cache_env = &env;
            config.use_bubblewrap = Some(false);

            prepare_with_pnpm_shadow(&config, None, true, false).unwrap();
            assert!(!pkg.parent().unwrap().exists(), "{var}: inspect wrote");

            prepare(&config).unwrap_or_else(|e| panic!("{var}: {e}"));
            for dir in [pkg.parent().unwrap(), pkg.as_path()] {
                let meta = std::fs::symlink_metadata(dir).unwrap();
                assert!(meta.is_dir(), "{var}: {} must be a real dir", dir.display());
                assert_eq!(meta.permissions().mode() & 0o777, 0o700, "{var}");
            }
            assert!(!moved.exists(), "{var}: the override is Copilot's to make");
        }
    }

    /// The default reached through a link in its writable cache
    /// (`~/.cache/copilot -> ~/copilot`, or at `pkg`) is refused, set or
    /// unset: the agent can re-point that link, and the host runs Copilot
    /// from wherever it leads. Same stance as for an override (#570).
    #[test]
    fn prepare_refuses_the_default_copilot_cache_behind_a_writable_link() {
        for linked in ["copilot", "copilot/pkg"] {
            let (_guard, root) = copilot_cache_tree();
            let home = root.join("home");
            std::fs::create_dir_all(home.join("real/pkg")).unwrap();
            for d in [".cache", "Library/Caches"] {
                let at = home.join(d).join(linked);
                std::fs::create_dir_all(at.parent().unwrap()).unwrap();
                let to = home.join(if linked == "copilot" {
                    "real"
                } else {
                    "real/pkg"
                });
                std::os::unix::fs::symlink(to, at).unwrap();
            }
            let (var, value) = if cfg!(target_os = "macos") {
                ("COPILOT_CACHE_HOME", home.join("Library/Caches/copilot"))
            } else {
                ("XDG_CACHE_HOME", home.join(".cache"))
            };
            for var in [var, "UNSET"] {
                let error = prepare_with_copilot_cache(&root, var, &value, &[])
                    .expect_err("a linked default must stop the launch");
                assert!(
                    error.contains("the writable tool directory")
                        && error.contains("which the sandbox can write"),
                    "{linked} with {var}: {error}"
                );
            }
        }
    }

    /// A symlinked `~/Library/Caches` whose target the profile cannot name
    /// stops the launch: Seatbelt matches the resolved path, so the default
    /// cache would get no exec carve-out, write deny or pin.
    #[cfg(target_os = "macos")]
    #[test]
    fn prepare_refuses_a_default_copilot_cache_it_cannot_name() {
        let (_guard, root) = copilot_cache_tree();
        let target = root.join("bad\"caches");
        std::fs::create_dir_all(target.join("copilot/pkg")).unwrap();
        std::fs::create_dir_all(root.join("home/Library")).unwrap();
        std::os::unix::fs::symlink(&target, root.join("home/Library/Caches")).unwrap();
        let error = prepare_with_copilot_cache(&root, "UNSET", Path::new("/"), &[])
            .expect_err("an unnameable default must stop the launch");
        assert!(
            error.contains("the sandbox profile cannot name") && error.contains("bad\"caches"),
            "{error}"
        );
    }

    /// Reaching the default through a symlink outside every writable tree is
    /// the default too: nothing the agent can write decides where it points.
    #[test]
    fn prepare_accepts_a_copilot_cache_linked_to_the_default_from_outside() {
        let (_guard, root) = copilot_cache_tree();
        let home = copilot_cache_home(&root);
        let default = if cfg!(target_os = "macos") {
            home.join("Library/Caches/copilot")
        } else {
            home.join(".cache/copilot")
        };
        std::os::unix::fs::symlink(&default, root.join("alias")).unwrap();
        prepare_with_copilot_cache(&root, "COPILOT_CACHE_HOME", &root.join("alias"), &[])
            .expect("an outside link to the default must launch");
    }

    /// A link inside a writable tree is refused even when it points at the
    /// default: the agent can re-point it before Copilot extracts. That holds
    /// for a project link reached through an outside link, too.
    #[test]
    fn prepare_refuses_a_project_link_to_the_default_copilot_cache() {
        let (_guard, root) = copilot_cache_tree();
        let home = copilot_cache_home(&root);
        let link = |to: PathBuf, at: &str| std::os::unix::fs::symlink(to, root.join(at)).unwrap();
        link(home.join(".cache"), "project/x");
        link(home.join("Library/Caches"), "project/y");
        link(root.join("project"), "hop");
        link(root.join("project/y/copilot"), "chain");
        let mut cases = vec![
            ("COPILOT_CACHE_HOME", root.join("project/x/copilot")),
            ("COPILOT_CACHE_HOME", root.join("project/y/copilot")),
            ("COPILOT_CACHE_HOME", root.join("hop/y/copilot")),
            ("COPILOT_CACHE_HOME", root.join("chain")),
        ];
        if cfg!(target_os = "linux") {
            cases.push(("XDG_CACHE_HOME", root.join("project/x")));
        }
        for (var, value) in cases {
            let error = prepare_with_copilot_cache(&root, var, &value, &[])
                .expect_err("a project link must stop the launch");
            assert!(
                error.contains("the project directory")
                    && error.contains("which the sandbox can write"),
                "{var}={}: {error}",
                value.display()
            );
        }
    }

    /// A moved cache under a user deny path is refused: its read allow comes
    /// after the deny in the profile and would reopen it.
    #[test]
    fn prepare_refuses_a_copilot_cache_under_a_deny_path() {
        let (_guard, root) = copilot_cache_tree();
        let (home, project) = (root.join("home"), root.join("project"));
        let env = |k: &str| (k == "COPILOT_CACHE_HOME").then(|| "/opt/cplt-copilot-cache".into());
        for (deny, refused) in [
            ("/opt", true),
            ("/opt/cplt-copilot-cache/pkg/darwin-arm64", true),
            ("/opt/other", false),
        ] {
            let denies = [PathBuf::from(deny)];
            let mut config = test_config(&home, &[]);
            config.project_dir = &project;
            config.extra_deny = &denies;
            config.copilot_cache_env = &env;
            config.use_bubblewrap = Some(false);
            match prepare(&config) {
                Err(e) if refused => assert!(
                    e.contains("overlaps the deny path") && e.contains(deny),
                    "{e}"
                ),
                Ok(_) if !refused => {}
                other => panic!("deny {deny}: {:?}", other.map(drop)),
            }
        }
    }

    /// An override outside every writable tree still launches.
    #[test]
    fn prepare_accepts_a_copilot_cache_under_opt() {
        let (_guard, root) = copilot_cache_tree();
        let value = Path::new("/opt/cplt-copilot-cache");
        prepare_with_copilot_cache(&root, "COPILOT_CACHE_HOME", value, &[root.join("w")])
            .expect("/opt must be accepted");
    }

    /// #374: a missing `allow.write` path under a symlinked ancestor is
    /// canonicalized the way the cache value is, so the overlap is still seen.
    #[test]
    fn prepare_refuses_a_copilot_cache_under_a_missing_symlinked_grant() {
        let (_guard, root) = copilot_cache_tree();
        std::fs::create_dir_all(root.join("real")).unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("link")).unwrap();
        let value = root.join("real/missing/cache");
        let write = [root.join("link/missing")];
        let error = prepare_with_copilot_cache(&root, "COPILOT_CACHE_HOME", &value, &write)
            .expect_err("the missing grant must still be matched");
        assert!(
            error.contains("COPILOT_CACHE_HOME") && error.contains("the allow.write grant"),
            "{error}"
        );
    }

    /// `/` and `$HOME` are refused: an exec grant that wide is not a sandbox.
    /// `$HOME`'s ancestors go with it — granting `/home` reaches every user.
    #[test]
    fn prepare_refuses_an_unbounded_exec_grant() {
        let home = Path::new("/fake/test");
        for wide in ["/", "/tmp", "/fake/test"] {
            let granted = vec![PathBuf::from(wide)];
            let mut config = test_config(home, &[]);
            config.extra_exec = &granted;

            let error = prepare(&config)
                .err()
                .unwrap_or_else(|| panic!("allow.exec {wide} must be refused"));
            assert!(error.contains("allow.exec"), "{error}");
            if wide == "/" {
                assert!(error.contains("resolves to the filesystem root"), "{error}");
            } else {
                assert!(error.contains("defeats the sandbox"), "{error}");
            }
        }
    }

    /// The system temp dirs are writable without any `allow.write`, so an exec
    /// grant under one is the same write+exec staging pair (#299). It has to be
    /// refused rather than honoured because the three code paths otherwise
    /// disagree: macOS honours it (the user allow is emitted after
    /// `emit_temp_rules`), Linux without bubblewrap honours it *and* unions it
    /// with the always-writable `/tmp` rule, and Linux under bubblewrap drops it
    /// silently behind the private tmpfs.
    ///
    /// The roots are spelled out rather than read from `SYSTEM_TEMP_DIRS`, so
    /// emptying that constant fails this test instead of vacuously passing it.
    #[test]
    fn prepare_refuses_an_exec_grant_under_the_system_temp_dir() {
        #[cfg(target_os = "macos")]
        let roots = ["/private/tmp", "/private/var/folders"];
        #[cfg(not(target_os = "macos"))]
        let roots = ["/tmp"];

        let home = Path::new("/fake/test");
        for root in roots {
            let exec = Path::new(root).join("build-xyz/bin");
            let exec_paths = vec![exec.clone()];
            let mut config = test_config(home, &[]);
            config.extra_exec = &exec_paths;

            let error = prepare(&config).err().unwrap_or_else(|| {
                panic!("allow.exec under {root} must be refused, not silently honoured")
            });
            assert!(error.contains("allow.exec"), "{error}");
            assert!(
                error.contains(&exec.display().to_string()),
                "the refusal must name the grant: {error}"
            );
            assert!(
                error.contains(root),
                "the refusal must name the temp dir it collides with: {error}"
            );
            // "Narrow one of the two" is not actionable for a tree that is
            // writable with no grant to withdraw — the message must say where
            // to put the binaries instead.
            assert!(
                error.contains("Move the tree") && error.contains("scratch dir"),
                "the refusal must tell the user what to do instead: {error}"
            );
        }
    }

    /// A grant on a sibling path that merely *starts with* the temp root's name
    /// is not under it, and must still be accepted.
    #[test]
    fn prepare_accepts_an_exec_grant_beside_the_system_temp_dir() {
        let (_guard, root) = copilot_cache_tree();
        let home = root.join("home");
        let exec_paths = vec![PathBuf::from("/tmpfoo/bin")];
        let mut config = test_config(&home, &[]);
        config.extra_exec = &exec_paths;
        assert!(
            prepare(&config).is_ok(),
            "/tmpfoo is not under /tmp and must not be refused"
        );
    }

    /// The overlap refusal, in both directions and against both sources of
    /// write: an `allow.write` grant and the project directory.
    ///
    /// Not a warning and not a narrowed rule. Landlock unions a write rule on
    /// an ancestor with an exec rule on a child and cannot subtract it, so an
    /// overlapping pair really is writable + executable — a binary-drop staging
    /// path — on the one backend where it cannot be mitigated without
    /// bubblewrap. Refusing is the only answer both backends give alike.
    #[test]
    fn prepare_refuses_an_exec_grant_overlapping_a_writable_tree() {
        let home = Path::new("/fake/test");
        let cases: [(&str, &str); 5] = [
            // exec inside the writable grant, and the reverse
            ("/fake/test/tools/bin", "/fake/test/tools"),
            ("/fake/test/tools", "/fake/test/tools/bin"),
            // the same tree granted twice
            ("/fake/test/tools", "/fake/test/tools"),
            // exec inside the project directory
            ("/project/vendor/bin", "/project"),
            // exec inside a writable HOME_TOOL_DIRS entry — the same write+exec
            // pair by another route; `--allow-cache-exec` is the way in there.
            ("/fake/test/.cache/ms-playwright", "/fake/test/.cache"),
        ];
        for (exec, write) in cases {
            let exec_paths = vec![PathBuf::from(exec)];
            let write_paths = vec![PathBuf::from(write)];
            let mut config = test_config(home, &[]);
            config.extra_exec = &exec_paths;
            // "/project" is `test_config`'s project dir and `~/.cache` a
            // writable HOME_TOOL_DIRS entry; both are writable without any
            // `allow.write` at all.
            if write != "/project" && !write.starts_with("/fake/test/.cache") {
                config.extra_write = &write_paths;
            }

            let error = prepare(&config).err().unwrap_or_else(|| {
                panic!("allow.exec {exec} over writable {write} must be refused")
            });
            assert!(error.contains("allow.exec"), "{error}");
            assert!(error.contains(exec), "{error}");
            assert!(error.contains(write), "{error}");
            assert!(
                error.contains("writable and") && error.contains("executable"),
                "the error must say why, not just no: {error}"
            );
        }
    }

    /// The case from #202: a relocated Homebrew prefix under `$HOME`. It is not
    /// `$HOME`, not an ancestor of it, and overlaps nothing writable, so it is
    /// accepted — this is the grant that makes the reporter's
    /// `~/.linuxbrew/bin/git` runnable.
    #[test]
    fn prepare_accepts_a_relocated_tool_prefix_exec_grant() {
        let home = Path::new("/fake/test");
        let granted = vec![home.join(".linuxbrew")];
        let mut config = test_config(home, &[]);
        config.extra_exec = &granted;

        assert_eq!(validate_exec_grants(&config), Ok(()));
    }

    /// The overridable list keeps working: refusing these would be a regression.
    #[test]
    fn prepare_accepts_a_grant_on_an_overridable_credential_file() {
        let home = Path::new("/fake/test");
        let granted: Vec<PathBuf> = policy::DENIED_HOME_SUBPATHS
            .iter()
            .map(|f| home.join(f))
            .collect();

        let config = test_config(home, &granted);
        assert_eq!(validate_hard_denied_grants(&config), Ok(()));
    }

    /// The invariant behind [`crate::git::TRUSTED_BIN_DIRS`], not just its
    /// contents: every directory cplt resolves a parent-side binary from must be
    /// one the sandbox grants **read** access to and nothing more. A directory
    /// the sandbox also granted write to would be planted into exactly as easily
    /// as a `PATH` directory, and the whole fix would be theatre.
    ///
    /// Lives here rather than in `git.rs` because both grant lists are private
    /// to this module, and one test reaching in is cheaper than opening them to
    /// the crate.
    ///
    /// Checked against both platform lists because the resolver is shared; each
    /// entry only has to be covered by one of them (`/opt/homebrew/bin` is
    /// macOS-only, `/run/current-system/sw/bin` NixOS-only).
    ///
    /// Scope, so the name does not promise more than it checks: this asserts
    /// membership in the read-only tool-dir grants, and it only covers the
    /// **built-in** grant lists. It does not scan those for a write overlap
    /// because every built-in write grant is `$HOME`-relative or a per-tool
    /// config dir, so none of them can name an absolute system bin dir; if a
    /// built-in absolute write grant is ever added, extend this.
    ///
    /// User configuration is outside that scope. `allow.write` paths go through
    /// `resolve_config_path`, which accepts an absolute path as-is, so a user
    /// can grant write on `/usr/local/bin` and overlap a trusted directory. No
    /// test can see that from here — it is a property of the running config, not
    /// of the constants.
    #[test]
    fn every_trusted_dir_is_covered_by_a_tool_read_grant() {
        let granted: Vec<&str> = policy::TOOL_READ_DIRS
            .iter()
            .chain(landlock_mod::LINUX_TOOL_DIRS)
            .copied()
            .collect();
        for dir in crate::git::TRUSTED_BIN_DIRS {
            assert!(
                Path::new(dir).is_absolute(),
                "{dir} must be an absolute path"
            );
            assert!(
                granted.iter().any(|g| Path::new(dir).starts_with(g)),
                "{dir} is not covered by a read-only tool dir grant — either it is \
                 unreachable from the sandbox's own view or, worse, it is writable"
            );
        }
    }

    /// Linux only, and it actually runs in CI: `bwrap` is the sandbox driver,
    /// executed by the unsandboxed parent, so it must never come off `PATH`.
    ///
    /// Asserting only "the result is inside TRUSTED_BIN_DIRS" does not test
    /// anything: every distro installs bwrap to `/usr/bin`, which is itself
    /// trusted, so a `PATH` lookup satisfies it on every ordinary host. This
    /// plants a decoy `bwrap` first on `PATH` instead — a `PATH` lookup returns
    /// the decoy, trusted resolution cannot, whether or not a real bwrap exists.
    #[cfg(target_os = "linux")]
    #[test]
    fn bwrap_is_never_resolved_from_path() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().expect("tempdir");
        let decoy = tmp.path().join("bwrap");
        std::fs::write(&decoy, "#!/bin/sh\nexit 0\n").expect("write decoy");
        std::fs::set_permissions(&decoy, std::fs::Permissions::from_mode(0o755))
            .expect("chmod decoy");

        let path = format!(
            "{}:{}",
            tmp.path().display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let found = temp_env::with_var("PATH", Some(&path), bubblewrap::check_availability);

        assert_ne!(
            found.as_deref(),
            Some(decoy.as_path()),
            "bwrap was resolved from PATH — a planted binary would drive the sandbox"
        );
        assert!(
            found.as_ref().is_none_or(|p| crate::git::TRUSTED_BIN_DIRS
                .iter()
                .any(|d| p.starts_with(d))),
            "bwrap resolved to {found:?}, outside TRUSTED_BIN_DIRS"
        );
    }

    /// `extra_git_dirs` is the wiring between `prepare()` and the profile: the
    /// emitter test proves the denies get written, this proves the right
    /// directories reach it. Without it, making this function return an empty
    /// Vec kills the whole #212 fix with every host-independent suite green —
    /// only the seatbelt-gated e2e tests catch that, and they never run on
    /// Linux CI.
    ///
    /// Same shape as `discover::git_dir_of_resolves_every_repo_shape`, one
    /// layer up.
    #[test]
    fn extra_git_dirs_resolves_only_the_roots_that_need_it() {
        let tmp = tempfile::tempdir().expect("tempdir");
        // Canonicalized the way `main.rs` canonicalizes every granted path: the
        // `dir != root.join(".git")` filter compares against the RESOLVED dir,
        // so an uncanonicalized root would slip past it (a harmless duplicate
        // deny, but the filter itself would go untested).
        let base = std::fs::canonicalize(tmp.path()).expect("canonicalize base");
        let git = |args: &[&str], cwd: &Path| {
            let ok = std::process::Command::new(crate::git::trusted_git().expect("trusted git"))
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

        let repo = base.join("repo");
        std::fs::create_dir(&repo).unwrap();
        git(&["init", "--quiet"], &repo);
        git(&["commit", "--quiet", "--allow-empty", "-m", "x"], &repo);
        let repo_git = repo.join(".git");

        let wt = base.join("wt");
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

        let bare = base.join("bare.git");
        std::fs::create_dir(&bare).unwrap();
        git(&["init", "--bare", "--quiet"], &bare);

        let plain = base.join("plain");
        std::fs::create_dir(&plain).unwrap();

        // An ordinary repo root resolves to <root>/.git, which the path-shaped
        // denies already cover — filtered out, not emitted twice.
        assert!(
            extra_git_dirs(std::slice::from_ref(&repo)).is_empty(),
            "an ordinary repo root must be dropped by dir != root.join(\".git\")"
        );
        // A non-repo grant is a no-op, never an error. (Guarded: a tempdir
        // inside a checkout would make git walk up and find that repo.)
        if crate::discover::git_dir_of(&base).is_none() {
            assert!(
                extra_git_dirs(&[plain.clone(), base.join("gone")]).is_empty(),
                "a non-repo and a missing path must contribute nothing"
            );
        }
        // A worktree needs the MAIN repo's .git; a bare repo needs itself.
        // Neither is reachable through the <root>/.git rules.
        assert_eq!(
            extra_git_dirs(&[wt.clone(), bare.clone()]),
            vec![bare.clone(), repo_git.clone()],
            "worktree must resolve to the main repo's .git, bare repo to itself (sorted)"
        );
        // Every shape at once, with the worktree granted twice: deduplicated.
        assert_eq!(
            extra_git_dirs(&[wt.clone(), repo, plain, bare.clone(), wt]),
            vec![bare, repo_git],
            "overlapping and repeated grants must not emit duplicate denies"
        );
    }
}

#[cfg(test)]
mod account_tests {
    use super::{
        COPILOT_CONFIG_LIMIT, CopilotConfigAccount, ProcAdvice, SecretServiceSkip,
        account_mismatch, anchored_gh_login, copilot_account_check, copilot_config_account,
        copilot_has_native_login, copilot_keychain_accts, gh_login, hosts_agent_writable,
        keychain_acct, proc_self_limit_text, resolve_unwritable, secret_service_substitute,
        secret_tool_args, unix_sockets_unrestricted,
    };

    #[test]
    fn reads_gh_login_and_keychain_acct() {
        let hosts = "ghe.example:\n    user: other\ngithub.com:\n    users:\n        alice:\n    git_protocol: ssh\n    user: alice\n";
        assert_eq!(gh_login(hosts).as_deref(), Some("alice"));
        assert_eq!(gh_login("ghe.example:\n    user: other\n"), None);
        assert_eq!(
            gh_login("github.com:\n  users:\n    alice:\n  user: alice\n").as_deref(),
            Some("alice")
        );
        let out = "keychain: \"/x\"\nattributes:\n    \"acct\"<blob>=\"https://github.com:Bob\"\n    \"svce\"<blob>=\"copilot-cli\"\n";
        assert_eq!(
            keychain_acct(out).as_deref(),
            Some("https://github.com:Bob")
        );
        assert_eq!(
            keychain_acct("    \"acct\"<blob>=\"https://github.com:bob\x1b[2J\"\n"),
            None
        );
        assert_eq!(keychain_acct(""), None);
    }

    #[test]
    fn several_copilot_keychain_accounts_are_ambiguous() {
        let item = |a: &str, svce: &str| {
            format!(
                "keychain: \"/k\"\nattributes:\n    \"acct\"<blob>=\"https://github.com:{a}\"\n    \"svce\"<blob>=\"{svce}\"\n"
            )
        };
        let one =
            item("alice", "copilot-cli") + &item("alice", "copilot-cli") + &item("x", "other");
        assert_eq!(
            copilot_keychain_accts(&one).unwrap().as_deref(),
            Some("https://github.com:alice")
        );
        assert_eq!(copilot_keychain_accts(&item("x", "other")), Ok(None));
        let two = item("alice", "copilot-cli") + &item("alice-work", "copilot-cli");
        assert!(copilot_keychain_accts(&two).is_err());
        // An unparsable account or service on a possible Copilot item is ambiguous.
        let hex_acct = "keychain: \"/k\"\n    \"acct\"<blob>=0x68747470  \"https\"\n    \"svce\"<blob>=\"copilot-cli\"\n";
        assert!(copilot_keychain_accts(&(item("alice", "copilot-cli") + hex_acct)).is_err());
        let no_acct = "keychain: \"/k\"\n    \"svce\"<blob>=\"copilot-cli\"\n";
        assert!(copilot_keychain_accts(no_acct).is_err());
        let hex_svce = "keychain: \"/k\"\n    \"acct\"<blob>=\"x\"\n    \"svce\"<blob>=0x636F70\n";
        assert_eq!(copilot_keychain_accts(hex_svce), Ok(None));
        let mixed = item("alice", "copilot-cli") + hex_svce;
        assert_eq!(
            copilot_keychain_accts(&mixed).unwrap().as_deref(),
            Some("https://github.com:alice")
        );
        let null_svce = "keychain: \"/k\"\n    \"svce\"<blob>=<NULL>\n";
        assert_eq!(copilot_keychain_accts(null_svce), Ok(None));
    }

    #[test]
    fn copilot_account_check_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let rw = tmp.path().join("rw");
        std::fs::create_dir(&rw).unwrap();
        let hosts = rw.join("hosts.yml");
        std::fs::write(&hosts, "github.com:\n    user: alice\n").unwrap();
        let alice = || Ok(Some("https://github.com:alice".to_string()));
        assert_eq!(copilot_account_check(Some(&hosts), &[], alice), Ok(()));
        // Agent-writable hosts.yml no longer degrades to "unknown, proceed".
        assert!(
            copilot_account_check(Some(&hosts), std::slice::from_ref(&rw), || Ok(None)).is_err()
        );
        // A Keychain timeout or ambiguity keeps the grant.
        assert!(copilot_account_check(Some(&hosts), &[], || Err("timeout".into())).is_err());
        assert!(copilot_account_check(None, &[], || Err("2 accounts".into())).is_err());
    }

    #[test]
    fn mismatch_decision() {
        assert_eq!(
            account_mismatch(Some("alice"), Some("https://github.com:alice")),
            None
        );
        assert_eq!(
            account_mismatch(Some("Alice"), Some("https://github.com:aLICE")),
            None
        );
        assert_eq!(
            account_mismatch(Some("alice"), None),
            None,
            "unknown proceeds"
        );
        assert_eq!(account_mismatch(None, None), None, "both unknown proceeds");
        assert!(account_mismatch(Some("alice"), Some("https://github.com:bob")).is_some());
        assert_eq!(
            account_mismatch(None, Some("https://github.com:bob")).as_deref(),
            Some("gh account is unknown, Copilot is bob")
        );
        let ghe = account_mismatch(Some("alice"), Some("https://ghe.example:alice")).unwrap();
        assert!(ghe.contains("https://ghe.example"));
        let ghe_no_gh = account_mismatch(None, Some("https://ghe.example:alice")).unwrap();
        assert!(ghe_no_gh.contains("https://ghe.example"));
    }

    #[test]
    fn copilot_config_account_selection_and_ambiguity() {
        let home = tempfile::tempdir().unwrap();
        assert_eq!(
            copilot_config_account(home.path()),
            CopilotConfigAccount::None
        );
        assert!(!copilot_has_native_login(home.path()));

        let dir = home.path().join(".copilot");
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("config.json");

        std::fs::write(&cfg, r#"{"loggedInUsers":[]}"#).unwrap();
        assert_eq!(
            copilot_config_account(home.path()),
            CopilotConfigAccount::None
        );
        assert!(!copilot_has_native_login(home.path()));

        // Multi-user roster with explicit lastLoggedInUser selects that user.
        std::fs::write(
            &cfg,
            r#"{"lastLoggedInUser":{"host":"https://github.com/","login":"bob"},"loggedInUsers":[{"host":"https://github.com","login":"alice"},{"host":"https://github.com","login":"Bob"}]}"#,
        )
        .unwrap();
        assert_eq!(
            copilot_config_account(home.path()),
            CopilotConfigAccount::Selected("https://github.com:bob".into())
        );
        assert!(copilot_has_native_login(home.path()));

        // Single user in loggedInUsers without lastLoggedInUser is unambiguous.
        std::fs::write(
            &cfg,
            r#"{"loggedInUsers":[{"host":"https://ghe.example.com","login":"alice"}]}"#,
        )
        .unwrap();
        assert_eq!(
            copilot_config_account(home.path()),
            CopilotConfigAccount::Selected("https://ghe.example.com:alice".into())
        );

        // lastLoggedInUser missing from a non-empty loggedInUsers roster is refused.
        std::fs::write(
            &cfg,
            r#"{"lastLoggedInUser":{"host":"https://github.com","login":"charlie"},"loggedInUsers":[{"host":"https://github.com","login":"alice"},{"host":"https://github.com","login":"bob"}]}"#,
        )
        .unwrap();
        assert!(matches!(
            copilot_config_account(home.path()),
            CopilotConfigAccount::Ambiguous(ref s) if s.contains("not in loggedInUsers")
        ));

        // Multiple users without lastLoggedInUser is refused.
        std::fs::write(
            &cfg,
            r#"{"loggedInUsers":[{"host":"https://github.com","login":"alice"},{"host":"https://github.com","login":"bob"}]}"#,
        )
        .unwrap();
        assert!(matches!(
            copilot_config_account(home.path()),
            CopilotConfigAccount::Ambiguous(ref s) if s.contains("multiple loggedInUsers")
        ));

        // Malformed JSON, missing fields, or control characters are refused.
        for bad in [
            "{not json",
            r#"{"lastLoggedInUser":{"host":"","login":"alice"}}"#,
            r#"{"loggedInUsers":[{"host":"https://github.com"}]}"#,
            r#"{"lastLoggedInUser":{"host":"https://github.com","login":"alice\u001b[2J"}}"#,
            r#"{"loggedInUsers":[{"host":"https://github.com\n","login":"alice"}]}"#,
        ] {
            std::fs::write(&cfg, bad).unwrap();
            assert!(matches!(
                copilot_config_account(home.path()),
                CopilotConfigAccount::Ambiguous(ref s) if !s.chars().any(char::is_control)
            ));
        }
    }

    #[test]
    fn copilot_config_account_refuses_symlink_fifo_and_oversize() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(".copilot");
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("config.json");

        // Planted symlink is refused without reading target.
        let target = home.path().join("target.json");
        std::fs::write(
            &target,
            r#"{"lastLoggedInUser":{"host":"https://github.com","login":"alice"}}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(&target, &cfg).unwrap();
        assert!(matches!(
            copilot_config_account(home.path()),
            CopilotConfigAccount::Ambiguous(_)
        ));
        std::fs::remove_file(&cfg).unwrap();

        // Planted FIFO is refused without blocking.
        crate::untrusted::tests::mkfifo(&cfg);
        let p = home.path().to_path_buf();
        assert!(matches!(
            crate::untrusted::tests::bounded(move || copilot_config_account(&p)),
            CopilotConfigAccount::Ambiguous(_)
        ));
        std::fs::remove_file(&cfg).unwrap();

        // Oversized file (> 64 KiB) is refused.
        std::fs::write(&cfg, " ".repeat((COPILOT_CONFIG_LIMIT + 1) as usize)).unwrap();
        assert!(matches!(
            copilot_config_account(home.path()),
            CopilotConfigAccount::Ambiguous(_)
        ));
    }

    #[test]
    fn copilot_config_with_comment_header_parses() {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(home.path().join(".copilot")).unwrap();
        std::fs::write(
            home.path().join(".copilot/config.json"),
            "// User settings belong in settings.json.\n// This file is managed automatically.\n{\n  \"lastLoggedInUser\": {\"host\": \"https://github.com\", \"login\": \"alice\"}\n}\n",
        )
        .unwrap();
        assert_eq!(
            copilot_config_account(home.path()),
            CopilotConfigAccount::Selected("https://github.com:alice".to_string())
        );
    }

    #[test]
    fn gh_login_anchor_refuses_agent_writable_hosts_yml() {
        let tmp = tempfile::tempdir().unwrap();
        let ro = tmp.path().join("ro");
        let rw = tmp.path().join("rw");
        std::fs::create_dir_all(&ro).unwrap();
        std::fs::create_dir_all(&rw).unwrap();
        let yml = "github.com:\n    user: alice\n";
        let good = ro.join("hosts.yml");
        std::fs::write(&good, yml).unwrap();
        let planted = rw.join("hosts.yml");
        std::fs::write(&planted, yml).unwrap();
        let link = ro.join("link.yml");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        let writable = vec![rw.clone()];
        assert_eq!(
            anchored_gh_login(&good, &writable).unwrap().as_deref(),
            Some("alice")
        );
        // A dotfile-manager link to a non-writable target is accepted.
        assert_eq!(
            anchored_gh_login(&link, &writable).unwrap().as_deref(),
            Some("alice")
        );
        // Inside a writable tree, a link into one, a link placed in one, or
        // missing: no anchor.
        assert!(!matches!(
            anchored_gh_login(&planted, &writable),
            Ok(Some(_))
        ));
        let into = ro.join("into.yml");
        std::os::unix::fs::symlink(&planted, &into).unwrap();
        assert!(!matches!(anchored_gh_login(&into, &writable), Ok(Some(_))));
        let placed = rw.join("placed.yml");
        std::os::unix::fs::symlink(&good, &placed).unwrap();
        assert!(!matches!(
            anchored_gh_login(&placed, &writable),
            Ok(Some(_))
        ));
        assert!(!matches!(
            anchored_gh_login(&ro.join("nope.yml"), &writable),
            Ok(Some(_))
        ));
        // A symlinked parent into the writable tree is caught via the real path.
        let via = tmp.path().join("via");
        std::os::unix::fs::symlink(&rw, &via).unwrap();
        assert!(!matches!(
            anchored_gh_login(&via.join("hosts.yml"), &writable),
            Ok(Some(_))
        ));
        // The refusals that doctor and launch name, and not a missing file.
        for p in [&planted, &into, &placed, &via.join("hosts.yml")] {
            assert_eq!(anchored_gh_login(p, &writable), Err(()), "{}", p.display());
        }
        // Resolution failure refuses (no login), without a writable verdict.
        assert_eq!(anchored_gh_login(&ro.join("nope.yml"), &writable), Ok(None));
        let dangling = ro.join("dangling.yml");
        std::os::unix::fs::symlink(ro.join("gone.yml"), &dangling).unwrap();
        assert_eq!(anchored_gh_login(&dangling, &writable), Ok(None));
        // An intermediate hop inside the writable tree: the agent can re-point it.
        let hop = rw.join("hop");
        std::os::unix::fs::symlink(&good, &hop).unwrap();
        let chain = ro.join("chain.yml");
        std::os::unix::fs::symlink(&hop, &chain).unwrap();
        assert_eq!(anchored_gh_login(&chain, &writable), Err(()));
        // A loop is refused, not followed forever.
        let lp = ro.join("loop.yml");
        std::os::unix::fs::symlink(&lp, &lp).unwrap();
        assert_eq!(anchored_gh_login(&lp, &writable), Err(()));
        // The check runs on the real path it is given, not a fresh resolution.
        assert!(hosts_agent_writable(&good, &planted, &writable));
        assert!(!hosts_agent_writable(&good, &good, &writable));
        // A missing name then `..` resumes link checks: alias -> rw is seen.
        std::os::unix::fs::symlink(&rw, ro.join("alias")).unwrap();
        let back = ro.join("missing/../alias/hosts.yml");
        assert_eq!(anchored_gh_login(&back, &writable), Err(()));
        // A hard link from the writable tree shares the inode.
        let hard = ro.join("hard.yml");
        std::fs::write(&hard, yml).unwrap();
        std::fs::hard_link(&hard, rw.join("hard.yml")).unwrap();
        assert_eq!(anchored_gh_login(&hard, &writable), Err(()));
    }

    /// A writable root and the gh path may spell one dir differently: case on
    /// case-insensitive APFS, NFC against NFD (#1080 review).
    #[test]
    fn gh_login_anchor_compares_writable_roots_by_identity() {
        let tmp = tempfile::tempdir().unwrap();
        let yml = "github.com:\n    user: mallory\n";
        for (made, spelled) in [("Proj", "PROJ"), ("caf\u{e9}", "cafe\u{301}")] {
            let root = tmp.path().join(made);
            std::fs::create_dir_all(root.join("gh")).unwrap();
            std::fs::write(root.join("gh/hosts.yml"), yml).unwrap();
            let other = tmp.path().join(spelled).join("gh/hosts.yml");
            if !other.exists() {
                eprintln!("skip {spelled}: volume tells the spellings apart");
                continue;
            }
            assert_eq!(
                resolve_unwritable(&other, std::slice::from_ref(&root)),
                Err(())
            );
            assert_eq!(anchored_gh_login(&other, &[root]), Err(()));
        }
    }

    /// A writable root that does not exist yet, under a symlinked ancestor.
    #[test]
    fn missing_writable_root_under_symlinked_ancestor_still_counts() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        std::fs::create_dir_all(&real).unwrap();
        let via = tmp.path().join("via");
        std::os::unix::fs::symlink(&real, &via).unwrap();
        let writable = vec![via.join("new")];
        let p = std::fs::canonicalize(&real).unwrap().join("new/hosts.yml");
        assert!(hosts_agent_writable(&p, &p, &writable));
        assert_eq!(resolve_unwritable(&p, &writable), Err(()));
    }

    /// #1156: the macOS data-volume root and spellings of it match nothing,
    /// so grants and denies on it are refused, not emitted.
    #[test]
    #[cfg(target_os = "macos")]
    fn firmlink_root_is_refused_for_grants_and_denies() {
        let home = std::path::Path::new("/Users/nobody-cplt");
        for spelled in [
            "/System/Volumes/Data",
            "/System/Volumes/Data/.",
            "/System/Volumes/Data/",
        ] {
            let p = crate::config::canonicalize_strict(std::path::Path::new(spelled)).unwrap();
            for key in ["allow.read", "allow.write"] {
                let e = super::validate_grant_path(key, &p, home).unwrap_err();
                assert!(e.contains("firmlink"), "{spelled} {key}: {e}");
            }
            let e = super::refuse_filesystem_root("deny path", &p).unwrap_err();
            assert!(e.contains("firmlink"), "{spelled}: {e}");
        }
        assert!(
            super::refuse_filesystem_root("deny path", std::path::Path::new("/System/Volumes"))
                .is_ok()
        );
    }

    #[test]
    fn secret_service_skip_reasons_name_the_fix() {
        let home = std::path::Path::new("/home/u");
        assert_eq!(
            SecretServiceSkip::SecretToolMissing.reason(home),
            "`secret-tool` is not installed in a trusted bin dir; install libsecret-tools \
             (e.g. `sudo apt install libsecret-tools`)"
        );
        let hosts = SecretServiceSkip::GhHostsWritable(home.join("proj/.gh/hosts.yml"));
        assert_eq!(
            hosts.reason(home),
            "gh's login file ~/proj/.gh/hosts.yml is in a path the agent can write, so cplt \
             does not trust the account it names; move gh's config out of the writable paths"
        );
    }

    #[test]
    fn proc_warning_tells_probe_failure_from_missing_bwrap() {
        assert!(proc_self_limit_text(ProcAdvice::Install).contains("Install bubblewrap, or pass"));
        let failed = proc_self_limit_text(ProcAdvice::ProbeFailed);
        assert!(!failed.contains("Install bubblewrap"));
        assert!(failed.contains(
            "Bubblewrap is installed but its probe failed: run `cplt doctor` for the fix, or \
             pass --allow-read /proc"
        ));
    }

    #[test]
    fn unix_socket_warning_tells_probe_failure_from_missing_bwrap() {
        let missing = unix_sockets_unrestricted(false);
        assert!(missing.ends_with("Install bubblewrap to close the known paths."));
        assert!(missing.contains("on WSL2, the interop socket"), "{missing}");
        let failed = unix_sockets_unrestricted(true);
        assert!(!failed.contains("Install bubblewrap"));
        assert!(failed.ends_with(
            "Bubblewrap is installed but its probe failed; run `cplt doctor` for the user \
             namespace / AppArmor fix that closes the known paths."
        ));
    }

    #[test]
    fn secret_tool_args_name_copilots_item() {
        assert_eq!(
            secret_tool_args("https://github.com:alice"),
            [
                "lookup",
                "service",
                "copilot-cli",
                "username",
                "https://github.com:alice"
            ]
        );
    }

    #[test]
    fn secret_service_substitute_paths() {
        use crate::agent::{Agent, KeychainSubstitute};
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(home.path().join(".copilot")).unwrap();
        let cfg = home.path().join(".copilot/config.json");
        std::fs::write(
            &cfg,
            r#"{"lastLoggedInUser":{"host":"https://github.com/","login":"alice"}}"#,
        )
        .unwrap();
        let h = home.path();
        let alice = || Some("alice".to_string());
        let ok = |acct: &str| {
            assert_eq!(acct, "https://github.com:alice");
            Some("gho_x\n".to_string())
        };
        let yes = || true;
        let never = |_: &str| -> Option<String> { panic!("lookup must not run") };
        let vars = [
            ("COPILOT_GITHUB_TOKEN", None::<&str>),
            ("GH_TOKEN", None),
            ("GITHUB_TOKEN", None),
        ];
        temp_env::with_vars(vars, || {
            // Happy path: token trimmed, set as COPILOT_GITHUB_TOKEN.
            let sub =
                secret_service_substitute(Agent::Copilot, h, &[], true, alice, yes, ok).unwrap();
            assert_eq!(
                sub.env_value(),
                Some(("COPILOT_GITHUB_TOKEN", "gho_x".to_string()))
            );
            assert!(matches!(sub, KeychainSubstitute::SecretService(_)));
            assert!(!format!("{sub:?}{sub}").contains("gho_x"));
            // Off, other agent, denied var: no lookup.
            assert!(
                secret_service_substitute(Agent::Copilot, h, &[], false, alice, yes, never)
                    .is_none()
            );
            assert!(
                secret_service_substitute(Agent::Claude, h, &[], true, alice, yes, never).is_none()
            );
            let deny = ["COPILOT_GITHUB_TOKEN".to_string()];
            assert!(
                secret_service_substitute(Agent::Copilot, h, &deny, true, alice, yes, never)
                    .is_none()
            );
            // gh is someone else, or unknown: refused.
            let bob = || Some("bob".to_string());
            assert!(
                secret_service_substitute(Agent::Copilot, h, &[], true, bob, yes, never).is_none()
            );
            assert!(
                secret_service_substitute(Agent::Copilot, h, &[], true, || None, yes, never)
                    .is_none()
            );
            // No gh login and no secret-tool: skipped before gh is asked.
            assert!(
                secret_service_substitute(
                    Agent::Copilot,
                    h,
                    &[],
                    true,
                    || panic!("gh must not run"),
                    || false,
                    never
                )
                .is_none()
            );
            // Missing, locked or empty item: fallback.
            assert!(
                secret_service_substitute(Agent::Copilot, h, &[], true, alice, yes, |_| None)
                    .is_none()
            );
            assert!(
                secret_service_substitute(Agent::Copilot, h, &[], true, alice, yes, |_| Some(
                    " \n".into()
                ))
                .is_none()
            );
        });
        // An exported token wins: skip.
        temp_env::with_var("GH_TOKEN", Some("t"), || {
            assert!(
                secret_service_substitute(Agent::Copilot, h, &[], true, alice, yes, never)
                    .is_none()
            );
        });
        // Ambiguous config: refused.
        std::fs::write(
            &cfg,
            r#"{"loggedInUsers":[{"host":"https://github.com","login":"alice"},{"host":"https://github.com","login":"bob"}]}"#,
        )
        .unwrap();
        temp_env::with_vars(vars, || {
            assert!(
                secret_service_substitute(Agent::Copilot, h, &[], true, alice, yes, never)
                    .is_none()
            );
        });
    }
}
