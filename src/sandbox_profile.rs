//! macOS SBPL sandbox profile generation.
//!
//! Builds a Seatbelt Profile Language string from [`SandboxConfig`],
//! encoding filesystem, network, and process rules for `sandbox-exec`.

use std::fmt::Write;
use std::path::{Path, PathBuf};

use crate::agent::{Agent, AgentDir};

/// Write an SBPL line to a String buffer. Uses `expect` because writing to
/// String is infallible — a panic here would indicate a logic error, not I/O.
macro_rules! sbpl {
    ($sb:expr) => {
        writeln!($sb).expect("write to String")
    };
    ($sb:expr, $($arg:tt)*) => {
        writeln!($sb, $($arg)*).expect("write to String")
    };
}

use super::SandboxConfig;
use super::policy::PROVISIONED_TOOLCHAINS;
use super::policy::{
    CLONE_CACHE_DIRS, CacheEnv, DENIED_CACHE_PREFIXES, DENIED_DOTFILES, DENIED_FILES,
    DENIED_HOME_SUBPATHS, DEPENDENCY_SOURCE_TREES, EXEC_IN_WRITABLE, GPG_SIGNING_ALLOW_FILES,
    HOME_CONFIG_FILES, HomeToolDir, OAUTH_CALLBACK_PORT, PROTECTED_IN_GITDIR, PROTECTED_IN_ROOT,
    PathBinDir, Protected, ResolvedToolDir, SENSITIVE_KEY_FILE_EXTENSION_PATTERNS,
    SENSITIVE_PROJECT_PATTERNS, SSH_PRIVATE_KEY_NAMES, STRICT_CACHE_PREFIXES,
    STRICT_PREFERENCE_DOMAINS, SYSTEM_READ_FILES, TOOL_READ_DIRS, XCODE_SELECT_LINK,
    YARN_CONFIG_DIR, active_tool_dirs, ancestor_alternation, app_dirs, colima_socket_paths,
    copilot_default_pkg_dir, current_uid, cypress_app_data_dir_with_env, cypress_runtime_intent,
    escape_regex, first_party_read_target, gradle_daemon_dirs, grant_is_refused,
    home_config_link_targets, host_tool_ro_overlays, is_readonly_wrapper_lock_path,
    missing_home_config_link_targets, nested_alternation, path_bin_dirs, playwright_runtime_intent,
    pnpm_config_dirs, pnpm_credential_files, read_only_home_config, rel_is_glob, rel_regex,
    validate_playwright_socket_dir, validate_sbpl_path,
};

/// Device nodes a sandboxed process may open for writing, by exact path.
///
/// None of these can name another process's terminal. Anything not listed here
/// (most importantly `/dev/ttysNNN`, the PTY slaves of the user's other
/// terminal windows) is left to `(deny default)`. See `emit_process_rules`.
const DEV_WRITE_LITERALS: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
    "/dev/ptmx",
];

/// Generate a complete SBPL sandbox profile from the given options.
///
/// Sections are emitted in a fixed order — SBPL uses last-match-wins semantics,
/// so deny rules must come after their corresponding allows. Each `emit_*` helper
/// writes a contiguous block; their call order must not be changed.
pub fn generate_profile(config: &SandboxConfig, extra_git_dirs: &[PathBuf]) -> String {
    generate_profile_with_playwright_socket_dir(config, extra_git_dirs, None)
}

/// Generate an SBPL profile with one validated, cplt-owned Playwright socket base.
///
/// The path is kept separate from [`SandboxConfig`] because it is ephemeral per
/// process. It is honored only for exact Playwright runtime intent; callers must
/// validate it with `validate_playwright_socket_dir` before interpolation.
///
/// `extra_git_dirs` is the other macOS-only input `prepare` computes rather than
/// the caller supplying it: the resolved `.git` directories of writable grants
/// whose repo data does not live at `<grant>/.git` — a worktree, a bare repo, or
/// a grant pointing inside a repo (`discover::git_dir_of`). Deny-only: the
/// profile never *grants* access to them, it only places the protected-path
/// denies there so a sibling repo cannot be used for hook persistence (#212).
///
/// # Every path here is interpolated, not validated
///
/// This function does no SBPL-injection checking, on `extra_git_dirs` or on any
/// path in `config`. That is the module contract and predates this signature:
/// `sandbox::prepare` runs `validate_config_paths` and `validate_sbpl_path` over
/// every path — `extra_git_dirs` included — *before* calling in, and it is the
/// only production caller. Re-checking here cannot improve on that, because the
/// return type is a `String` with no error channel: a rejected path could only
/// be dropped silently, which fails open and is worse than not checking. Call
/// `prepare` rather than this directly; the `pub` is for unit tests that assert
/// on profile text.
pub fn generate_profile_with_playwright_socket_dir(
    config: &SandboxConfig,
    extra_git_dirs: &[PathBuf],
    playwright_socket_dir: Option<&Path>,
) -> String {
    crate::env_read_lock(|| profile_locked(config, extra_git_dirs, playwright_socket_dir))
}

fn profile_locked(
    config: &SandboxConfig,
    extra_git_dirs: &[PathBuf],
    playwright_socket_dir: Option<&Path>,
) -> String {
    let mut sb = String::with_capacity(4096);
    let home = config.home_dir.to_string_lossy();
    let project = config.project_dir.to_string_lossy();
    let project_roots = project_roots(config);

    // Detect Chromium browser runtime: the user has opted in to executing
    // Playwright's Chromium binaries from ~/Library/Caches/ via allow_cache_exec.
    // When true, extra system-level permissions (syscall*, system-socket,
    // iokit-open-user-client, mach-register) are emitted for Chromium startup.
    // cplt also injects PLAYWRIGHT_MCP_SANDBOX=false for this explicit runtime
    // intent because Chromium cannot nest its own sandbox inside cplt's.
    //
    // Detection matches "ms-playwright" exactly or any subpath entry whose first
    // component is "ms-playwright" (e.g. "ms-playwright/chromium-<version>"). This
    // covers users who pin a specific versioned subdirectory in allow_cache_exec.
    // Substring matching (e.g. contains("playwright")) is intentionally avoided:
    // matching on the first path component prevents a rogue agent from escalating
    // privileges by creating a directory like "evil-ms-playwright-hook/".
    //
    // allow_cache_exec_any does NOT trigger these rules: it grants process-exec
    // broadly, but Chromium's extra IPC/syscall permissions should only be
    // emitted when the user explicitly signals browser testing intent.
    let allow_chromium_runtime =
        playwright_runtime_intent(config.allow_cache_exec, config.allow_cache_exec_any);
    let allow_cypress_runtime =
        cypress_runtime_intent(config.allow_cache_exec, config.allow_cache_exec_any);
    let playwright_socket_dir =
        playwright_socket_dir.filter(|path| validate_playwright_socket_dir(path).is_ok());

    emit_header(&mut sb, &project);
    emit_process_rules(&mut sb);
    emit_project_access(&mut sb, &project_roots);
    emit_home_access(
        &mut sb,
        &home,
        config.agent,
        config.agent_dirs,
        config.keychain_substitute.is_some(),
    );
    sbpl!(sb, "{V2_GRANTS}");
    emit_git_hooks(&mut sb, config.git_hooks_path);
    emit_git_worktree(&mut sb, config.git_common_dir, config.named_root_git_dirs);
    emit_root_agents_md(&mut sb, config.home_dir, config.root_agents_md);
    emit_system_access(
        &mut sb,
        &home,
        config.allow_browser,
        allow_chromium_runtime,
        allow_cypress_runtime,
        config.deny_clipboard,
        config.deny_dns,
        config.strict_macos_reads,
    );
    emit_tool_dirs(
        &mut sb,
        config.home_dir,
        config.existing_home_tool_dirs,
        config.existing_app_dirs,
        config.agent,
        config.allow_cache_exec,
        config.allow_cache_exec_any,
        Path::new(XCODE_SELECT_LINK),
        config.protect_pnpm_config,
    );
    emit_agent_exec_carveouts(&mut sb, config.agent_dirs);
    emit_copilot_install(&mut sb, config.copilot_install_dir);
    emit_toolchain_exec(&mut sb, &home);
    emit_java_home(&mut sb, config.java_home);
    emit_dotnet_root(&mut sb, config.dotnet_root);
    emit_electron_app(&mut sb, config.electron_app_dir);
    emit_system_files(&mut sb);
    emit_temp_rules(
        &mut sb,
        config.allow_tmp_exec,
        config.allow_jvm_attach,
        config.allow_msbuild,
        config.scratch_dir,
        allow_chromium_runtime,
        allow_chromium_runtime
            .then_some(playwright_socket_dir)
            .flatten(),
        config
            .strict_macos_reads
            .then(darwin_user_dirs)
            .flatten()
            .as_deref(),
    );
    // A temporary HOME puts Copilot's extracted SEA cache under /var/folders.
    // Restore exec only for its pinned, write-denied pkg tree after the broad
    // temp deny; the existing user-deny and write-deny rules still follow.
    if config.agent.needs_copilot_dir()
        && ["/private/tmp", "/private/var/folders"]
            .iter()
            .any(|root| config.home_dir.starts_with(root))
    {
        for pkg in copilot_default_pkg_spellings(config.home_dir) {
            emit_copilot_pkg_exec(&mut sb, &pkg);
        }
    }
    // The wrapper lock grants are files in a read-only tree: `literal`, so the
    // agent cannot swap one for a directory and fill it.
    let wrapper_locks: Vec<PathBuf> = match config.existing_home_tool_dirs {
        Some(dirs) if config.readonly_host_tool_paths => config
            .extra_write
            .iter()
            .filter(|p| is_readonly_wrapper_lock_path(dirs, p))
            .cloned()
            .collect(),
        _ => Vec::new(),
    };
    emit_user_allows(
        &mut sb,
        config.extra_read,
        config.extra_write,
        config.extra_exec,
        &wrapper_locks,
    );
    // This deny must follow user exec grants so Cypress's persistent writable
    // state cannot become executable through a broader allow.exec ancestor.
    emit_cypress_app_data(
        &mut sb,
        config.home_dir,
        config.copilot_cache_env,
        allow_cypress_runtime,
    );
    emit_deny_rules(&mut sb, config, &home);
    emit_registry_config_overrides(
        &mut sb,
        &home,
        config.extra_read,
        config.extra_deny,
        config.protect_pnpm_config,
    );
    emit_denied_dotfile_overrides(
        &mut sb,
        &home,
        config.extra_read,
        config.extra_write,
        config.extra_exec,
        config.extra_deny,
    );
    emit_gpg_signing_rules(&mut sb, &home, config.allow_gpg_signing, config.extra_deny);
    emit_docker_rules(&mut sb, &home, config.allow_docker, config.extra_deny);
    emit_socket_rules(&mut sb, config.extra_socket, config.extra_deny);
    emit_broker_socket(
        &mut sb,
        config.worktree_socket,
        "Managed worktree broker socket (cplt worktree add, #531)",
    );
    emit_broker_socket(
        &mut sb,
        config.mcp_socket,
        "MCP broker socket (cplt mcp-stdio, #824)",
    );
    emit_network_rules(
        &mut sb,
        &home,
        config.extra_ports,
        config.allow_localhost_any,
        config.proxy_port,
        config.localhost_ports,
        config.proxy_forced,
        config.deny_dns,
        config.restrict_oauth_bind,
    );
    // Keep PATH-resolved bin and shim locations read-only after user allows.
    // The pnpm rule re-allows its two writable stores, so all security denies
    // below must remain later in the last-match-wins profile.
    emit_path_bin_denies(&mut sb, config.home_dir, config.extra_deny);
    emit_host_tool_ro_overlays(&mut sb, config);
    emit_shim_dir_denies(&mut sb, config);
    // Keeps the exec-allowed toolchain dirs non-writable even when a user
    // allow.write covers ~/.gradle or ~/.konan (write-then-exec): after every
    // write allow above. It ends with K/N's lock `file-write-data` allow,
    // which is why it sits here and not at the tail: the denies below
    // (nested `.git` creation, #576) must follow every write allow.
    emit_toolchain_write_deny(&mut sb, config, &home);
    // Sensitive project file denies MUST come after all user-configured allows.
    // SBPL uses last-match-wins, so a user allow like `allow.read = ["~/Repos"]`
    // would override the .env deny if emitted before it.
    emit_sensitive_project_denies(
        &mut sb,
        &project_roots,
        config.extra_write,
        config.extra_read,
        config.allow_env_files,
        config.deny_key_files_by_extension,
        &home,
        config.existing_home_tool_dirs,
        config.extra_deny,
    );
    if !config.allow_env_files {
        emit_named_ssh_key_grants(
            &mut sb,
            config.extra_read,
            config.extra_write,
            config.extra_deny,
        );
    }
    // Same reason, and one more: the worktree common-dir allow is emitted early
    // (so DENIED_DOTFILES still wins over it), which would leave its denies
    // reopenable by any later allow if they were emitted alongside it.
    emit_git_persistence_denies(
        &mut sb,
        &project_roots,
        config.extra_write,
        config.git_common_dir,
        extra_git_dirs,
        config.managed_worktree_root,
        config.deny_nested_git,
    );
    emit_git_dir_path_pins(
        &mut sb,
        &crate::sandbox::git_dir_path_pins(config, extra_git_dirs),
    );
    // The git directories outside the roots are writable too.
    let mut hooks_roots = writable_roots(&project_roots, config.extra_write);
    hooks_roots.extend(
        config
            .git_common_dir
            .into_iter()
            .chain(extra_git_dirs.iter().map(PathBuf::as_path))
            .map(|d| d.to_string_lossy().into_owned()),
    );
    emit_repo_hooks_denies(&mut sb, config.repo_hooks_dirs, &hooks_roots);
    // Same reason, and the fix for the same bug one tree over: keeps the
    // agent's own auto-executing config unwritable even when a user
    // `allow.write` covers the whole config dir.
    emit_host_persistence_denies(
        &mut sb,
        config.agent,
        config.agent_dirs,
        config.allow_copilot_host_persistence,
        config.persistence_skip,
    );
    // Same reason: keeps exec-allowed DOTNET_ROOT subtrees non-writable even
    // when a user allow.write covers them (write-then-exec).
    emit_dotnet_exec_denies(&mut sb, config.dotnet_root);
    // Same reason: a dotfiles-managed `~/.gitconfig` can resolve into the
    // project or an `allow.write` tree, and the deny at its target must beat
    // that grant (#524).
    emit_home_config_write_denies(&mut sb, config, &home);
    // Same reason: a broad `allow.write` (`~`, `~/.config`, `~/Library`) is
    // accepted, but the host's login and autostart files stay read-only.
    // Unlike other explicit user grants, which go after the denies so the
    // user wins, this deny follows them: it protects the host outside the
    // sandbox, not data the agent works on.
    emit_host_login_write_denies(&mut sb, config);
    // Same reason, in the other direction: `process-exec` is granted
    // profile-wide, so an `allow.write` tree is executable unless something
    // says otherwise, and only a rule after every allow can say it.
    emit_user_write_exec_denies(
        &mut sb,
        &home,
        &project_roots,
        config.extra_write,
        config.scratch_dir,
        &copilot_exec_carve_outs(config),
    );
    // Same reason: Copilot's SEA cache, the default and any directory a cache
    // variable moved it to (#374), keeps its write deny over every allow above.
    emit_copilot_pkg_denies(&mut sb, config);
    // MUST stay last: see `emit_exec_write_denies`. An exec grant that could be
    // reopened for writing by a later allow is a write-then-exec path.
    emit_exec_write_denies(&mut sb, config.extra_exec);
    if let Some(root) = config.managed_worktree_root {
        protect_worktree_staging(&mut sb, root);
    }
    // Reads the grants back from the profile text so no grant can be missed.
    emit_user_deny_pins(&mut sb, config);
    // A launch creates these before generating the profile; `--print-profile`
    // does not (#1198), so it counts them as existing to print the same pins.
    let created: Vec<&Path> = config
        .agent_dirs
        .iter()
        // A file grant is never pinned while missing (#923 review).
        .filter(|d| !d.is_file)
        .map(|d| d.path.as_path())
        .chain(config.scratch_dir)
        .collect();
    emit_grant_root_pins(&mut sb, &created);

    sb
}

/// A `subpath` write grant also covers the root's own name, so inside a
/// read-only parent the agent could remove the root and put a symlink there;
/// the next launch would then grant write wherever the link points (a
/// read-only sibling such as `~/.gradle/init.d`, or a host autostart dir).
/// Pin every root whose parent is not itself writable: no unlink or rename,
/// no create (for roots that exist). Both spellings, as Seatbelt matches the resolved path. Reads
/// the grants back from the text, so a new grant anywhere is covered.
fn emit_grant_root_pins(sb: &mut String, created: &[&Path]) {
    let roots = emitted_write_subpaths(sb);
    let mut pins: Vec<PathBuf> = roots
        .iter()
        .filter(|r| r.parent().is_some_and(|p| p.parent().is_some()))
        .filter(|r| !roots.iter().any(|o| o != *r && r.starts_with(o)))
        // A missing root stays creatable (tools make their caches on first
        // use); a symlink planted there is refused at the next launch.
        .filter(|r| r.symlink_metadata().is_ok() || created.iter().any(|c| c.starts_with(r)))
        .flat_map(|r| [r.clone(), crate::config::canonicalize_deepest(r)])
        .filter(|r| validate_sbpl_path(r).is_ok())
        .collect();
    pins.sort();
    pins.dedup();
    if pins.is_empty() {
        return;
    }
    sbpl!(sb, ";; Write-grant roots in read-only parents — no replace");
    for p in &pins {
        sbpl!(sb, "(deny file-write-unlink (literal \"{}\"))", p.display());
        sbpl!(sb, "(deny file-write-create (literal \"{}\"))", p.display());
    }
}

/// Every recursive write grant the profile emits: the subpath of each
/// `(allow file-write* (subpath ..))` and `(allow file-write-create (subpath ..))`
/// line. Read back from the text so a new grant anywhere is covered without a
/// second list to keep in step.
pub(crate) fn emitted_write_subpaths(sb: &str) -> Vec<PathBuf> {
    sb.lines()
        .filter_map(|l| {
            l.strip_prefix("(allow file-write* (subpath \"")
                .or_else(|| l.strip_prefix("(allow file-write-create (subpath \""))
                .and_then(|r| r.strip_suffix("\"))"))
                .map(PathBuf::from)
        })
        .collect()
}

/// User deny paths: a rename of a writable ancestor, the tree root included,
/// would move the denied content to a path the deny no longer names. Emitted
/// last, after every grant, so it covers each one.
fn emit_user_deny_pins(sb: &mut String, config: &SandboxConfig) {
    // The keyed overlays are denies too: a rename of a writable ancestor of a
    // symlinked overlay's target would move it out from under the deny.
    let overlays = host_tool_ro_overlays(config.home_dir, config.readonly_host_tool_paths);
    if config.extra_deny.is_empty() && overlays.is_empty() {
        return;
    }
    let mut roots = emitted_write_subpaths(sb);
    let canon: Vec<PathBuf> = roots
        .iter()
        .map(|r| crate::config::canonicalize_deepest(r))
        .collect();
    roots.extend(canon);
    let targets: Vec<PathBuf> = config
        .extra_deny
        .iter()
        .chain(&overlays)
        .flat_map(|p| [p.clone(), crate::config::canonicalize_deepest(p)])
        .collect();
    let (mut unlink, mut create) = super::user_deny_pins(&roots, &targets);
    for (v, op, label) in [
        (&mut unlink, "file-write-unlink", "no rename"),
        (&mut create, "file-write-create", "no create"),
    ] {
        v.sort();
        v.dedup();
        if !v.is_empty() {
            sbpl!(sb, ";; Ancestors of user deny paths — {label}");
        }
        for d in v.iter() {
            sbpl!(sb, "(deny {op} (literal \"{}\"))", d.display());
        }
    }
}

/// Mach services the MCP child may look up beyond bsd.sb's (#911).
/// Measured 2026-10-28 with nais 7.0.3 under this profile with the allow
/// replaced by `(allow mach-lookup (with report))` and `log stream
/// --predicate 'sender == "Sandbox"'`: startup, `tools/list`,
/// `get_nais_context`, `nais auth print-access-token -n`, and go-keyring's
/// keychain write (`security add-generic-password -U`, find, delete on a temp
/// keychain). The only name reported was securityd's, used by the `security`
/// helper; nais itself looked up none.
/// Re-measured 2026-10-29 with nais 7.0.4 and a live login, through the real
/// broker (debug cplt, fake agent driving `cplt mcp-stdio`): initialize,
/// `tools/list`, `get_nais_context` and `execute_graphql` with
/// `query { me { __typename } }`, so TLS to the Nais API ran. Again only
/// `com.apple.SecurityServer`, from `security`; no `com.apple.trustd`. The
/// token was valid, so the refresh path did not run here.
pub(crate) const MCP_CHILD_MACH_SERVICES: &[&str] = &["com.apple.SecurityServer"];

/// The Seatbelt profile for a brokered MCP server child (#849). It runs on
/// the host with the user's own login, so reads stay open (its credential
/// file, the system, and with `keychain` securityd); what it loses is the
/// network and most writes. Outbound TCP reaches only `localhost:{proxy_port}`,
/// its egress proxy, through the same proxy-forced rules as the agent
/// (no port means no TCP at all). Writes go only to `write_dirs`, which the
/// caller canonicalizes; an SBPL-unsafe path is an error, never dropped.
pub(crate) fn mcp_child_profile(
    home: &Path,
    write_dirs: &[PathBuf],
    keychain: bool,
    proxy_port: Option<u16>,
) -> Result<String, String> {
    for d in write_dirs {
        super::policy::validate_sbpl_path(d)?;
    }
    super::policy::validate_sbpl_path(home)?;
    let mut sb = String::new();
    emit_header(&mut sb, "brokered MCP server child");
    emit_process_rules(&mut sb);
    sbpl!(sb, ";; Reads: open. The child holds the host login anyway.");
    sbpl!(sb, "(allow file-read*)");
    // Only the Mach services a real `nais alpha mcp serve` looked up (#911),
    // not every service: one that acts for its caller (nsurlsessiond) would
    // be a way around the network rules. bsd.sb's own allows still apply.
    for d in write_dirs {
        sbpl!(sb, "(allow file-write* (subpath \"{}\"))", d.display());
    }
    if keychain {
        // Both are the keychain itself: securityd decrypts items for any
        // caller that can reach it, so a child without the grant gets
        // neither (#1050).
        sbpl!(sb, ";; Mach IPC: measured services only");
        for name in MCP_CHILD_MACH_SERVICES {
            sbpl!(sb, "(allow mach-lookup (global-name \"{name}\"))");
        }
        // `security add-generic-password` (go-keyring's refresh) posts this.
        sbpl!(
            sb,
            "(allow ipc-posix-shm* (ipc-posix-name \"com.apple.AppleDatabaseChanged\"))"
        );
        // Security.framework rewrites the file keychain in the caller's
        // process: a temp file beside login.keychain-db, then a rename.
        // Only that file and its temp siblings, not the Keychains dir.
        // Canonical, as Seatbelt matches resolved paths (a symlinked HOME).
        // `.fl<hex>` is the AtomicFile lock taken before the rewrite.
        let kc = home.join("Library/Keychains");
        let kc = kc.canonicalize().unwrap_or(kc);
        super::policy::validate_sbpl_path(&kc)?;
        let dir = super::policy::escape_regex(&kc.to_string_lossy());
        sbpl!(
            sb,
            "(allow file-write* (regex #\"^{dir}/(login\\.keychain-db(\\.sb-[^/]+)?|\\.fl[0-9A-F]+)$\"))"
        );
    }
    sbpl!(sb);
    // Its own network block, not the agent's: no Gradle daemon sockets
    // (code outside any sandbox), no bind or inbound (a stdio server needs
    // no listener). DNS, then TCP to its egress proxy only.
    sbpl!(sb, ";; Network: DNS and the egress proxy only");
    sbpl!(
        sb,
        "(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))"
    );
    if let Some(port) = proxy_port {
        sbpl!(
            sb,
            "(allow network-outbound (remote tcp \"localhost:{port}\"))"
        );
    }
    Ok(sb)
}

// ── Profile section helpers ────────────────────────────────────
//
// Each function writes a contiguous SBPL block to the output string.
// Call order matters: SBPL uses last-match-wins, so denies must come
// after their corresponding allows. Do NOT reorder these calls.

fn emit_header(sb: &mut String, project: &str) {
    sbpl!(sb, ";; Auto-generated by cplt");
    sbpl!(sb, ";; Project: {project}");
    sbpl!(sb, "(version 1)");
    sbpl!(sb, "(deny default)");
    sbpl!(sb);

    sbpl!(sb, "(import \"/System/Library/Sandbox/Profiles/bsd.sb\")");
    sbpl!(sb);
}

fn emit_process_rules(sb: &mut String) {
    sbpl!(sb, ";; Process execution");
    sbpl!(sb, "(allow process-exec)");
    sbpl!(sb, "(allow process-fork)");
    // Let background jobs lower their own scheduling priority (zsh BG_NICE).
    sbpl!(sb, "(allow system-sched (target self))");
    // Allow sending signals to processes in the same sandbox (e.g. Turbopack killing workers)
    sbpl!(sb, "(allow signal (target same-sandbox))");
    // Apple Events make another app act with the user's full rights (System
    // Events can restart the Mac with no TCC prompt). `(deny default)` already
    // refuses them; state it so the profile shows it and no later allow is
    // mistaken for covering it (GHSA-6wx7-2jp8-w78w).
    sbpl!(sb, "(deny appleevent-send)");
    sbpl!(sb);

    // TTY/terminal control — needed for interactive CLIs (e.g. Node.js setRawMode)
    sbpl!(
        sb,
        ";; TTY control (ioctl for terminal raw mode, window size)"
    );
    sbpl!(sb, "(allow file-ioctl)");
    sbpl!(sb);

    // Device access — Node.js needs /dev/tty, /dev/null, /dev/urandom etc.
    //
    // GHSA-q3p2-6x2x-8w8w: writes used to be `(subpath "/dev")`, which covered
    // every `/dev/ttysNNN` — the PTY slave of every other terminal window the
    // user has open. A write to a slave lands directly in that terminal's
    // master read buffer, the same path the program's own stdout takes, so the
    // receiving emulator renders it with nothing else in the loop: display
    // forgery and OSC 52 clipboard writes into a session the agent was never
    // given. Writing is not by itself keystroke injection — data written to a
    // slave never enters that slave's input queue — but do NOT restate that as
    // "TIOCSTI is blocked by the macOS kernel", which is what this comment used
    // to say and is wrong. XNU permits `TIOCSTI` on the caller's OWN
    // controlling terminal; it refuses it (EPERM) on any other tty, which is
    // why a peer `/dev/ttysNNN` is not an injection target even when the device
    // tree is handed back with `--allow-write /dev`. Inside a cplt session the
    // ioctl is denied by the profile's `(deny default)`, NOT by the
    // unconditional `(allow file-ioctl)`, which does not reach it.
    // See SECURITY.md, "Terminal injection".
    //
    // Writes are now an allowlist of nodes that cannot name another terminal:
    //   /dev/tty     always resolves to the caller's OWN controlling terminal
    //   /dev/fd/N    only descriptors this process already holds; /dev/stdin,
    //                /dev/stdout and /dev/stderr are symlinks into it and
    //                Seatbelt matches on the resolved path, so they are covered
    //   /dev/ptmx    always hands out a FRESH master, never an existing one
    //   null/zero/random/urandom  not terminals
    // Several of these are also granted by the imported system.sb; they are
    // repeated here because that profile is Apple-private and may change.
    //
    // The agent's own terminal keeps working: cplt inherits fds 0/1/2 rather
    // than allocating a PTY, and Seatbelt checks the path at open(), not on a
    // write to an already-open descriptor. What this does break is a sandboxed
    // process allocating its OWN pty (openpty/forkpty, `script`, tmux, pexpect)
    // — the slave can only be reached by its `/dev/ttysNNN` name, which is
    // exactly what an attacker uses. See docs/known-impacts.md for the
    // `--allow-write /dev` break-glass and its residual risk.
    sbpl!(sb, ";; Device access (/dev/tty, /dev/null, /dev/urandom)");
    sbpl!(sb, "(allow file-read* (subpath \"/dev\"))");
    // Reads of a peer terminal are worse than writes: opening another window's
    // slave and reading it consumes that terminal's input queue, so the agent
    // captures whatever the user types there (a passphrase, a pasted token)
    // and the bytes never reach the real reader. `/dev/tty` is a separate node
    // that always resolves to the caller's own terminal, so it stays readable;
    // only the numbered nodes, which name one specific terminal, are denied.
    // Serial devices are `/dev/tty.usbserial…` and do not match this prefix.
    //
    // Emitted here rather than in the trailing deny block on purpose: a later
    // `allow.read = ["/dev"]` must be able to override it, because openpty()
    // opens the new slave O_RDWR and so needs read as well as write. Both
    // halves of the PTY break-glass therefore work the same way. Nothing else
    // cplt emits grants read on /dev, which `dev_ttys_read_deny_survives_user_allows`
    // pins.
    sbpl!(sb, "(deny file-read* (regex #\"^/dev/ttys\"))");
    for dev in DEV_WRITE_LITERALS {
        sbpl!(sb, "(allow file-write* (literal \"{dev}\"))");
    }
    sbpl!(sb, "(allow file-write* (subpath \"/dev/fd\"))");
    sbpl!(sb);
}

/// Full access on the project directory and on every repository the user named.
///
/// `file-map-executable` is needed for native Node addons in `node_modules`
/// (`@next/swc-*`, `sharp`, `better-sqlite3`, all loaded via `dlopen`).
/// `process-exec` is not emitted here: it is granted profile-wide by
/// `emit_process_rules`, and `emit_user_write_exec_denies` carves these roots
/// back out of the deny it lays over the `allow.write` trees.
///
/// A named root gets the project's grant rather than the `allow.write` one
/// precisely because the latter is non-executable by design (#319): a sibling
/// granted with `allow.write` can be edited but cannot run its own build. That
/// is the capability `--repo-dir` adds for a repository outside the project.
fn emit_project_access(sb: &mut String, roots: &[String]) {
    sbpl!(sb, ";; Project directory — full read/write");
    for root in roots {
        sbpl!(sb, "(allow file-read* (subpath \"{root}\"))");
        sbpl!(sb, "(allow file-write* (subpath \"{root}\"))");
        sbpl!(sb, "(allow file-map-executable (subpath \"{root}\"))");
    }
    sbpl!(sb);
}

/// Writable roots whose git-persistence paths must be denied: the project plus
/// every `--allow-write` / `allow.write` grant, deduplicated, in that order.
///
/// #212: the denies used to carry a literal `{project}` prefix, so a sibling
/// repo granted via `allow.write` had a fully writable `.git/hooks` — and hooks
/// run *outside* the sandbox on the user's next git operation there.
///
/// Emitting the `{root}/.git/…` rules unconditionally (rather than only for
/// paths that are git repos today) is deliberate: it costs nothing for a
/// non-repo grant, and it covers a repo the agent creates mid-session with
/// `git init` **at the grant root itself**.
///
/// The path rules here cover the root only. Repositories nested *beneath* a
/// writable root — `~/work/proj/.git/hooks` under `--allow-write ~/work` — are
/// covered by `emit_nested_gitdir_denies` instead (#247), which is a regex and
/// therefore macOS only: on Linux that gap stays open outside bubblewrap, the
/// same limitation already documented for the root case.
/// The project directory plus every `--repo-dir` root: the trees that get a
/// project-grade grant, and therefore the trees every per-root deny table
/// has to cover. Order puts the project first so the profile reads the way
/// it did before named roots existed.
fn project_roots(config: &SandboxConfig) -> Vec<String> {
    std::iter::once(config.project_dir.to_string_lossy().into_owned())
        .chain(
            config
                .named_roots
                .iter()
                .map(|r| r.to_string_lossy().into_owned()),
        )
        .collect()
}

fn writable_roots(project_roots: &[String], extra_write: &[PathBuf]) -> Vec<String> {
    let mut roots = project_roots.to_vec();
    for p in extra_write {
        let s = p.to_string_lossy().into_owned();
        if !roots.contains(&s) {
            roots.push(s);
        }
    }
    roots
}

fn key_file_roots(
    project_roots: &[String],
    extra_write: &[PathBuf],
    extra_read: &[PathBuf],
) -> Vec<String> {
    let mut roots = writable_roots(project_roots, extra_write);
    for p in extra_read {
        let s = p.to_string_lossy().into_owned();
        if !roots.contains(&s) {
            roots.push(s);
        }
    }
    roots
}

#[allow(clippy::too_many_arguments)]
fn emit_sensitive_project_denies(
    sb: &mut String,
    project_roots: &[String],
    extra_write: &[PathBuf],
    extra_read: &[PathBuf],
    allow_env_files: bool,
    deny_key_files_by_extension: bool,
    home: &str,
    tool_dirs: Option<&[ResolvedToolDir]>,
    extra_deny: &[PathBuf],
) {
    // All security-critical project denies are emitted LAST in the profile.
    // SBPL uses last-match-wins, so these must come after all user-configured
    // allows (e.g. `allow.write = ["~/Repos"]`) to guarantee they cannot be
    // overridden by broad parent-path allows.

    let roots = writable_roots(project_roots, extra_write);

    // Paths inside every writable root that must stay unwritable. The list is
    // [`PROTECTED_IN_ROOT`]; this only chooses the SBPL shape for each entry.
    // Paths *inside* a git directory are not here — they come from
    // [`PROTECTED_IN_GITDIR`] via `emit_gitdir_denies`, which runs later so no
    // user allow can reopen them.
    //
    // Emitted for EVERY writable root, not just the project (#212).
    for p in PROTECTED_IN_ROOT {
        let why = p.why;
        sbpl!(sb, ";; {why}");
        for root in &roots {
            emit_protected(sb, root, p);
            // A repo nested under a writable root needs this too: `allow.write
            // ~/code` leaves `~/code/other-repo/.agents/plugins` writable, and a
            // manifest there fires whichever agent next opens THAT repo.
            // Not inside `node_modules` (#618): packages ship these names
            // (thread-stream has `.claude/settings.local.json`), no agent loads
            // config from a dependency directory, and code under
            // `node_modules` already runs on the host through npm scripts —
            // the deny there broke installs and protected nothing.
            if p.nested {
                let r = escape_regex(root);
                let rel = rel_regex(p.rel);
                sbpl!(
                    sb,
                    "(deny file-write* (require-all (regex #\"^{r}/.+/{rel}($|/)\") {}))",
                    not_in_node_modules(&r)
                );
            }
        }
        sbpl!(sb);
    }

    // The ancestors of the paths above, for the same reason `emit_gitdir_denies`
    // pins the gitdir's: a deny on `.github/hooks` only holds while `.github`
    // keeps denoting that directory. GHSA-39xf-9j26-f82m — `mv .github .gh2 &&
    // echo evil > .gh2/hooks/evil.json && mv .gh2 .github` planted a Copilot
    // hook without ever writing a denied path. See [`policy::rel_ancestors`].
    //
    // `file-write-unlink` only: the directories themselves must stay writable
    // (`.github/workflows`, `.claude/` session state, `.opencode/` generated
    // files). The cost is that `mv .github`, `mv .agents`, `mv .claude`,
    // `mv .opencode` and `mv .pi` are refused inside the sandbox — accepted,
    // and recorded in docs/known-impacts.md.
    let anc = ancestor_alternation(PROTECTED_IN_ROOT);
    if !anc.is_empty() {
        sbpl!(
            sb,
            ";; Ancestors of the protected project paths — no rename/unlink"
        );
        for root in &roots {
            let r = escape_regex(root);
            sbpl!(sb, "(deny file-write-unlink (regex #\"^{r}/({anc})$\"))");
            // Same at any depth, mirroring the nested denies above — including
            // their `node_modules` exception, or removing a package that ships
            // `.github/` or `.claude/` fails.
            sbpl!(
                sb,
                "(deny file-write-unlink (require-all (regex #\"^{r}/.+/({anc})$\") {}))",
                not_in_node_modules(&r)
            );
        }
        sbpl!(sb);
    }

    // The writable roots themselves (#923). A deny names a path under the
    // root, so `mv <root> <other writable dir>/x && ln -s .../x <root>` moved
    // every protected file out from under it: the grant covers the root's own
    // literal, so the symlink can be created where the root was. There is no
    // directory between a root and its direct-child denies to pin instead.
    // Cost: the agent cannot rename or rmdir a granted root (`rm -rf` of its
    // contents still works). `git gc`, `checkout` and `worktree add` never
    // touch the root's own name.
    sbpl!(
        sb,
        ";; Writable roots — no rename/unlink of the root itself"
    );
    // Directory grants only: a file has no protected descendants, and an
    // `allow.write` file must stay replaceable by atomic rename. A missing
    // grant is pinned, since it may be created as a directory.
    for root in roots.iter().filter(|r| !Path::new(r.as_str()).is_file()) {
        sbpl!(sb, "(deny file-write-unlink (literal \"{root}\"))");
    }
    // The same for the writable home tool dirs that carry denies (#923).
    // None of these tools removes or renames its own root: Gradle's cleanup,
    // `dotnet nuget locals --clear` and Kotlin/Native work inside them.
    // mise's data dir is left out: `mise implode` removes it (residual).
    for dir in HOME_DENY_ROOTS {
        sbpl!(sb, "(deny file-write-unlink (literal \"{home}/{dir}\"))");
    }
    // A symlinked one (`~/.m2 -> ~/maven-cache`) is granted at its target,
    // which Seatbelt matches, so the target is pinned too.
    for d in active_tool_dirs(Path::new(home), tool_dirs) {
        let named = HOME_DENY_ROOTS
            .iter()
            .any(|dir| d.path == Path::new(home).join(dir));
        if let Some(t) = d.target.filter(|t| named && validate_sbpl_path(t).is_ok()) {
            sbpl!(sb, "(deny file-write-unlink (literal \"{}\"))", t.display());
        }
    }
    sbpl!(sb);

    // Sensitive project files — deny read AND write of .env*, .pem, .key etc.
    // Read deny: prevents exfiltration of secrets via HTTPS.
    // Write deny: prevents deletion/overwrite of secrets (rm, truncate).
    if !allow_env_files {
        sbpl!(
            sb,
            ";; Sensitive project files — deny read+write (.env*, keys)"
        );
        for pattern in SENSITIVE_PROJECT_PATTERNS {
            // SBPL regex matches against the full path, so we anchor to
            // any directory separator to avoid matching path components.
            //
            // Anchored to a separator and NOTHING ELSE: this is a global rule,
            // not a project-scoped one, whatever the constant is called. It
            // reaches `~/go/pkg/mod/.../gotenv@v1.6.0/.env` as readily as
            // `<project>/.env`, which is why `go mod verify` fails in a session
            // that never went near a secret. See the constant's docs.
            sbpl!(sb, "(deny file-read* (regex #\"/{pattern}\"))");
            sbpl!(sb, "(deny file-write* (regex #\"/{pattern}\"))");
        }
        // `sandbox.deny_key_files_by_extension`: the patterns above only match
        // a key file named exactly `.pem`. See the constant's docs. Emitted
        // before the re-allow below, so dependency fixtures stay readable.
        //
        // Scoped to the trees the user granted (project, named roots,
        // `allow.write`, `allow.read`), not global like the patterns above:
        // `*.pem` matches every CA bundle on the system (`/etc/ssl/cert.pem`,
        // Homebrew's `cert.pem`), and denying those breaks every TLS client.
        let key_patterns: &[&str] = if deny_key_files_by_extension {
            SENSITIVE_KEY_FILE_EXTENSION_PATTERNS
        } else {
            &[]
        };
        if !key_patterns.is_empty() {
            let key_roots = key_file_roots(project_roots, extra_write, extra_read);
            for root in &key_roots {
                // Not refused: the grant is the user's call. But they should
                // know it takes the CA bundles with it.
                if let Some(ca) = key_root_covers_system_ca(root) {
                    crate::ui::warn(&format!(
                        "sandbox.deny_key_files_by_extension: the grant {root} covers {ca}, \
                         so the CA bundles there (cert.pem, cacert.pem) are denied too and \
                         curl, git over HTTPS and pip will fail TLS setup. Narrow the grant, \
                         or set sandbox.deny_key_files_by_extension = false."
                    ));
                }
                // `/` trims to the empty prefix, which is the global rule.
                let r = escape_regex(root.trim_end_matches('/'));
                for pattern in key_patterns {
                    sbpl!(sb, "(deny file-read* (regex #\"^{r}/(.*/)?{pattern}\"))");
                    sbpl!(sb, "(deny file-write* (regex #\"^{r}/(.*/)?{pattern}\"))");
                }
            }
        }
        // Re-allow READ inside the extracted dependency stores, after the deny,
        // because SBPL is last-match-wins. Write stays denied: nothing should be
        // writing a `.env` into a module cache.
        //
        // These files are package content, not the user's secrets — `gotenv`
        // ships a `.env` as a test fixture — and `go mod verify` hashes every
        // file in the cache, so one unreadable fixture aborts the command
        // (#477). Scoped to a short explicit list rather than a heuristic: the
        // properties that make it safe (content-addressed, checksum-verified,
        // from a registry) are ones only these trees have.
        // A `--deny-path` in or above a tree is emitted before its re-allow,
        // which last-match-wins would reopen for its `.env` files (#597).
        // Repeat the read deny after every re-allow, narrowed to the overlap
        // (the tree, for a deny above it) and once per scope; the rest of the
        // tree keeps the carve-out.
        let mut redeny = std::collections::BTreeSet::new();
        for tree in dependency_source_trees(home, tool_dirs) {
            if validate_sbpl_path(Path::new(&tree)).is_err() {
                continue;
            }
            let t = escape_regex(&tree);
            for pattern in SENSITIVE_PROJECT_PATTERNS {
                sbpl!(sb, "(allow file-read* (regex #\"^{t}/.*/{pattern}\"))");
            }
            // `sandbox.deny_key_files_by_extension`: the same read carve-out
            // for key files by extension. A `--deny-path` overlapping the store
            // is handled by the re-deny below, like the `.env` carve-out above.
            for pattern in key_patterns {
                sbpl!(sb, "(allow file-read* (regex #\"^{t}/.*/{pattern}\"))");
            }
            let tree = PathBuf::from(tree);
            for deny in extra_deny {
                if tree.starts_with(deny) {
                    redeny.insert(tree.clone());
                } else if deny.starts_with(&tree) {
                    redeny.insert(deny.clone());
                }
            }
        }
        for scope in redeny {
            sbpl!(sb, "(deny file-read* (subpath \"{}\"))", scope.display());
        }
        sbpl!(sb);
    }
}

/// Absolute paths of [`DEPENDENCY_SOURCE_TREES`], honouring a relocated
/// `CARGO_HOME` / `GOPATH` when the host probe resolved one.
fn dependency_source_trees(home: &str, tool_dirs: Option<&[ResolvedToolDir]>) -> Vec<String> {
    DEPENDENCY_SOURCE_TREES
        .iter()
        .filter_map(|(tool_dir, sub)| {
            let found = tool_dirs.and_then(|dirs| dirs.iter().find(|d| d.dir.path == *tool_dir));
            let base = match found {
                // A refused target is never granted, so its tree gets no
                // re-allow either.
                Some(d) if d.refused_target(Path::new(home)).is_some() => return None,
                // The target when symlinked: the re-allow is a regex on the
                // path the kernel resolves (#523).
                Some(d) => d
                    .target
                    .as_ref()
                    .unwrap_or(&d.path)
                    .to_string_lossy()
                    .into_owned(),
                None => format!("{home}/{tool_dir}"),
            };
            Some(if sub.is_empty() {
                base
            } else {
                format!("{base}/{sub}")
            })
        })
        .collect()
}

fn emit_home_access(
    sb: &mut String,
    home: &str,
    agent: Agent,
    agent_dirs: &[AgentDir],
    credential_outside_keychain: bool,
) {
    // Agent-specific directories from the Agent trait.
    // ~/.copilot used to be emitted by hand here, with its own `pkg` write-deny
    // sitting right after the allow. It is an ordinary `AgentDir` now, and `pkg`
    // is a `host_persistence_denies` entry emitted at the tail of the profile —
    // after `emit_user_allows`, so an `allow.write = ["~/.copilot"]` can no
    // longer silently reopen it the way it could here (#212, #256).
    if !agent_dirs.is_empty() {
        sbpl!(sb, ";; {} directories", agent.display_name());
        for dir in agent_dirs {
            let path = dir.path.display();
            sbpl!(sb, "(allow file-read* (subpath \"{path}\"))");
            if dir.write {
                sbpl!(sb, "(allow file-write* (subpath \"{path}\"))");
            }
            // File-level writes: grant write to specific files without full dir write
            for file in &dir.write_files {
                let file_path = dir.path.join(file).display().to_string();
                sbpl!(sb, "(allow file-write* (literal \"{file_path}\"))");
            }
            // Named directory entries the agent may create and remove in an
            // otherwise read-only dir — the Seatbelt half of
            // `AgentDir::create_dirs` (Pi's mkdir-based `trust.json.lock`).
            //
            // `literal`, never `subpath`: a subpath-wide directory create/unlink
            // grant is a rename grant, because rename is exactly unlink on the
            // source plus create on the destination, both directory nodes. A
            // root-wide rule let `mv bin bin.old; mv tmp bin` swap attacker
            // bytes into the exec-only managed-binary dir, and `mv sessions
            // extensions` plant auto-loading extensions — and empirically a
            // `require-all` allow beats the plain `subpath` denies at the tail
            // of the profile, so those denies did not save it. A literal names
            // one entry; nothing else in the dir can be created, removed or
            // renamed.
            //
            // `file-write*` rather than create+unlink alone because
            // proper-lockfile probes mtime precision with `utimes` right after
            // the `mkdir` and fails the lock if that errors. `(vnode-type
            // DIRECTORY)` keeps it a directory: no regular file, symlink or
            // hardlink can take the name, and `touch <lock>/f` still needs a
            // create right inside it, which nothing grants.
            //
            // Residual: `mv tmp trust.json.lock` (a writable sibling onto the
            // lock name) is allowed. It breaks Pi's own lock — self-DoS, no
            // persistence, nothing the host later executes or loads.
            for name in &dir.create_dirs {
                let entry = dir.path.join(name).display().to_string();
                sbpl!(
                    sb,
                    "(allow file-write* (require-all (literal \"{entry}\") (vnode-type DIRECTORY)))"
                );
            }
            if dir.map_exec {
                sbpl!(sb, "(allow file-map-executable (subpath \"{path}\"))");
            }
            // Exec-only dirs get their process-exec allow from
            // `emit_agent_exec_carveouts`, after the broad tool/cache exec
            // denies: emitted here, `(deny process-exec ~/.cache)` would win
            // over OpenCode's `~/.cache/opencode/bin` (last-match-wins, #537).
            if dir.process_exec && dir.write {
                sbpl!(sb, "(allow process-exec (subpath \"{path}\"))");
            }
            // Explicitly deny exec on writable agent data dirs (write+exec = persistence risk)
            if dir.write && !dir.process_exec {
                sbpl!(sb, "(deny process-exec (subpath \"{path}\"))");
            }
            if dir.write && !dir.map_exec {
                sbpl!(sb, "(deny file-map-executable (subpath \"{path}\"))");
            }
            // Writes on exec-only dirs (Pi's bin/, OpenCode's cache bin/) are
            // denied by emit_host_persistence_denies at the tail of the
            // profile, not here: a later user allow.write would otherwise
            // reopen them.
        }
        sbpl!(sb);
    }

    // Microsoft DeviceID — telemetry device identifier
    sbpl!(sb, ";; Microsoft DeviceID");
    sbpl!(
        sb,
        "(allow file-read* (subpath \"{home}/Library/Application Support/Microsoft\"))"
    );
    sbpl!(sb);

    // macOS Keychain access — Copilot stores auth tokens here.
    // OpenCode stores its /connect credentials in its own data dir, and
    // third-party providers use env/config files — no Keychain needed.
    //
    // Dropped for this run when the agent's credential already came from the
    // environment (#242): the grant reaches every item in the login keychain
    // whose ACL lets `/usr/bin/security` through, not just the agent's own.
    if agent.needs_keychain() && !credential_outside_keychain {
        sbpl!(sb, ";; macOS Keychain (agent auth tokens)");
        sbpl!(
            sb,
            "(allow file-read* (subpath \"{home}/Library/Keychains\"))"
        );
        sbpl!(
            sb,
            "(allow file-write* (subpath \"{home}/Library/Keychains\"))"
        );
    }
    sbpl!(sb);
}

/// Allow read on one home config file, following a dotfiles symlink to its
/// target.
///
/// An SBPL `literal` rule matches the path the kernel resolves, not the path
/// the process opened. A home where `~/.gitconfig` is a symlink into a
/// dotfiles repo — stow, chezmoi, yadm, a hand-rolled `ln -s` — therefore gets
/// nothing from a rule naming `~/.gitconfig`, and every git command in the
/// session dies with `unable to access '~/.gitconfig': Operation not
/// permitted` (#515). The same mismatch already bit `~/.npmrc` (`resolved()`
/// below exists for it).
///
/// Both forms are emitted: the `$HOME` one because the matching write denies
/// in [`emit_home_config_write_denies`] name `$HOME` too, the resolved one
/// because that is what the kernel actually checks — and that function denies
/// writes at the resolved target for the same reason (#524).
///
/// This grants the file the user already pointed the tool at, nowhere else.
/// [`first_party_read_target`] decides whether it may be granted at all: a
/// link resolving onto a hard-denied file, anywhere inside a credential
/// directory, or onto a [`DENIED_HOME_SUBPATHS`] entry gets neither literal, so
/// `~/.gitconfig -> ~/.ssh/id_ed25519` never becomes a rule. The later `~/.ssh`
/// subpath deny in [`emit_deny_rules`] is not enough on its own: it names the
/// `$HOME` spelling, so when `~/.ssh` is itself a symlink the key's resolved
/// path lies outside it and the literal on the target is what matches. The
/// check also keeps macOS and Linux answering alike, since Landlock is
/// grant-only and has no deny to fall back on. The config *names* credentials
/// — `credential.helper = store` points at `~/.git-credentials`,
/// `url.<base>.insteadOf` can embed a token — but naming is all it does:
/// `~/.git-credentials` is a hard deny in [`DENIED_FILES`], and an
/// `include.path` outside these exceptions is not granted by any of them.
fn emit_home_config_read(sb: &mut String, home: &str, rel: &str) {
    let named = Path::new(home).join(rel);
    let Some(target) = first_party_read_target(Path::new(home), &named) else {
        return;
    };
    // `rel` may be absolute (gh's config dir elsewhere); `join` handles both.
    sbpl!(sb, "(allow file-read* (literal \"{}\"))", named.display());
    if target == named || validate_sbpl_path(&target).is_err() {
        return;
    }
    let p = target.display();
    sbpl!(sb, "(allow file-read* (literal \"{p}\"))");
}

#[allow(clippy::too_many_arguments)]
fn emit_system_access(
    sb: &mut String,
    home: &str,
    allow_browser: bool,
    allow_chromium_runtime: bool,
    allow_cypress_runtime: bool,
    deny_clipboard: bool,
    deny_dns: bool,
    strict_reads: bool,
) {
    // Mach IPC — Node.js and macOS frameworks need service lookups
    // (Keychain, security framework, DNS, system services)
    sbpl!(sb, ";; Mach IPC (required for Node.js, Keychain, DNS)");
    sbpl!(sb, "(allow mach-lookup)");
    if deny_clipboard {
        // Emitted immediately after (allow mach-lookup) so SBPL last-match-wins
        // carves out only com.apple.pasteboard.* — Keychain, DNS (mDNSResponder),
        // Security framework, and every other Mach service remain unaffected.
        sbpl!(
            sb,
            r#"(deny mach-lookup (global-name-regex #"^com\.apple\.pasteboard(\.|$)"))"#
        );
    }
    if deny_dns {
        // #653: Network.framework (NSURLSession, Swift) resolves through
        // com.apple.dnssd.service even with the resolver socket closed.
        // Matches every mDNSResponder service: dnssd.service,
        // mDNSResponder.control, .log_utility and mDNSResponder_Helper.
        sbpl!(
            sb,
            ";; DNS lockdown (proxy.deny_dns): mDNSResponder Mach services"
        );
        sbpl!(
            sb,
            r#"(deny mach-lookup (global-name-regex #"^com\.apple\.(dnssd\.|mDNSResponder)"))"#
        );
    }
    sbpl!(sb);

    // Chromium browser runtime support (Playwright headless testing).
    //
    // When allow_cache_exec has an entry whose first path component is
    // "ms-playwright" (i.e. "ms-playwright" exactly or "ms-playwright/<subdir>"),
    // extra system-level permissions are needed beyond process-exec and
    // file-map-executable. Without these, chrome-headless-shell segfaults
    // (SEGV_ACCERR at 0x10) during early browser initialization.
    //
    // Determined empirically by bisecting between (deny default) and (allow default):
    //
    // 1. syscall* — system.sb guards `(allow syscall*)` with `(unless *import-path*
    //    ...)`, so it is NOT included when bsd.sb is imported. Most programs work
    //    without it because the sandbox only filters a small subset of syscalls
    //    (Mach traps, certain security-sensitive calls). Chromium's multi-process
    //    architecture uses filtered Mach traps that Node.js and git do not.
    //
    // 2. system-socket — Chromium creates sockets for IPC between its browser,
    //    renderer, and GPU processes. Without this, internal IPC setup fails.
    //    Scoped to AF_UNIX (Unix domain sockets) — Chromium's multi-process IPC
    //    uses Unix sockets, not TCP/UDP between its child processes.
    //
    // 3. iokit-open-user-client — Chromium probes GPU capabilities via IOKit
    //    user clients during renderer init, even in headless mode (SwiftShader
    //    fallback still queries IOKit before deciding to use software rendering).
    //
    // 4. mach-register — Chromium registers Mach services for IPC between
    //    browser, renderer, GPU, and Crashpad processes. The namespace is the
    //    build's bundle ID, not a fixed string: an upstream Chromium build uses
    //    org.chromium.*, while the Chrome for Testing build Playwright actually
    //    downloads uses com.google.chrome.for.testing.* (#263). The three
    //    narrowly scoped rules below are allowed; anything else cannot register.
    //    Crashpad's child_port_handshake uses bootstrap_check_in() which requires
    //    this permission; without it, EPERM (1100) cascades into a segfault.
    //    Scoped to ^org\.chromium\..+$ — the trailing \. prevents matching
    //    "org.chromiumevil" and the .+$ ensures at least one character follows
    //    (Chromium uses variable-depth subnamespaces like crashpad.*, Chromium.*).
    //    Playwright's Chrome for Testing also registers two exact namespaces:
    //    com.google.chrome.for.testing.MachPortRendezvousServer.<pid> and
    //    com.google.chrome.for.testing.apps.<user-data-dir-hash>. The first
    //    suffix accepts numeric PIDs only. The apps suffix is exactly the
    //    uppercase, 64-character hexadecimal SHA-256 of the user data directory.
    //    Denied registration produces EPERM (1100), so both regexes are fully
    //    anchored and limited to their observed suffix formats.
    //
    // SECURITY: these rules only activate when the user has explicitly opted in
    // to browser execution via allow_cache_exec containing "ms-playwright" or a
    // subpath like "ms-playwright/chromium-<version>" (first component must match
    // exactly).
    // syscall* is the broadest rule — Chrome uses undocumented Mach traps that
    // cannot be individually enumerated in a stable allowlist across OS versions.
    // iokit-open-user-client is unscoped because IOKit class names vary by GPU
    // hardware and macOS version; scoping would break on different machines.
    // system-socket is scoped to AF_UNIX — only Unix domain sockets, not TCP/UDP.
    // mach-register is limited to the anchored org.chromium.* namespace and the
    // two exact Chrome for Testing namespaces and suffix formats above,
    // preventing registration of arbitrary global Mach services.
    // Chrome helpers inherit cplt's Seatbelt profile and cannot reinitialize
    // Seatbelt inside it (`forbidden-sandbox-reinit`). Under explicit Playwright
    // runtime intent, cplt injects PLAYWRIGHT_MCP_SANDBOX=false unless the caller
    // explicitly passes that variable through. cplt remains the outer enforcing
    // boundary, but a compromised renderer then receives this complete opt-in
    // Chromium profile.
    if allow_chromium_runtime {
        sbpl!(
            sb,
            ";; Chromium browser runtime (Playwright headless testing)"
        );
        sbpl!(sb, "(allow syscall*)");
        sbpl!(sb, "(allow system-socket (socket-domain AF_UNIX))");
        sbpl!(sb, "(allow iokit-open-user-client)");
        // Separate rules rather than one loose pattern keep each literal
        // namespace and observed suffix format fully anchored.
        sbpl!(
            sb,
            r#"(allow mach-register (global-name-regex #"^org\.chromium\..+$"))"#
        );
        sbpl!(
            sb,
            r#"(allow mach-register (global-name-regex #"^com\.google\.chrome\.for\.testing\.MachPortRendezvousServer\.[0-9]+$"))"#
        );
        // Seatbelt does not match counted repetition here, so preserve the
        // exact SHA-256 length with 64 explicit uppercase-hex atoms.
        let apps_hash_pattern = "[0-9A-F]".repeat(64);
        sbpl!(
            sb,
            r#"(allow mach-register (global-name-regex #"^com\.google\.chrome\.for\.testing\.apps\.{apps_hash_pattern}$"))"#
        );
        sbpl!(sb);
    }

    // Cypress's Electron startup registers its Mach rendezvous service and
    // opens RootDomainUserClient through IORegisterForSystemPower. Both are
    // required for the smoke test and browser initialization.
    //
    // SECURITY: this activates only for an explicit "Cypress" cache-exec entry.
    // A repository cannot set that machine-local option, allow_cache_exec_any
    // does not imply it, and unrelated com.electron.* services remain denied.
    // Scope the grants to the exact bundle ID with a numeric PID suffix and
    // the power-monitor IOKit class. Other IOKit user clients stay denied.
    if allow_cypress_runtime {
        sbpl!(sb, ";; Cypress Electron runtime");
        sbpl!(
            sb,
            r#"(allow mach-register (global-name-regex #"^com\.electron\.cypress\.MachPortRendezvousServer\.[0-9]+$"))"#
        );
        sbpl!(
            sb,
            r#"(allow iokit-open-user-client (iokit-user-client-class "RootDomainUserClient"))"#
        );
        sbpl!(sb);
    }

    // System info — Node.js queries CPU count, memory, OS version
    sbpl!(sb, ";; System info (Node.js runtime needs these)");
    sbpl!(sb, "(allow sysctl-read)");
    sbpl!(sb, "(allow ipc-posix-shm-read-data)");
    sbpl!(sb, "(allow ipc-posix-shm-write-data)");
    sbpl!(sb, "(allow ipc-posix-shm-write-create)");
    // GraalVM's signal semaphore: https://github.com/oracle/graal/issues/12974
    sbpl!(
        sb,
        r#"(allow ipc-posix-sem (ipc-posix-name-regex #"^/cSunMiscSignal-[0-9]+$"))"#
    );
    sbpl!(sb);

    // Launch Services — a full sandbox escape, granted on purpose (#251).
    //
    // The flag exists for OAuth code flows (MCP servers, Antigravity, gh auth),
    // where the agent needs to hand an https URL to the user's browser. What it
    // actually grants is Launch Services, which starts the target through
    // launchd — outside this profile. So with the flag on, the agent can launch
    // any application on the machine, unsandboxed. `open -a Terminal script.sh`
    // is the whole exploit.
    //
    // Two things were checked before deciding not to shim `open` (#251):
    //
    // 1. `lsopen` cannot be scoped. SBPL gives it no filter — no URL, no bundle
    //    id, no path. Every profile under /System/Library/Sandbox/Profiles that
    //    uses it emits it bare, exactly as here; Apple has no narrower form to
    //    copy. It is all of Launch Services or none of it.
    //
    // 2. The grant does not run through the `open` binary, so a PATH wrapper of
    //    the kind `install_command_wrappers` installs for gh and git could not
    //    contain it. Measured on macOS 15 with a ~10-line C program linking
    //    CoreServices and calling LSOpenCFURLRef() on
    //    file:///System/Applications/Calculator.app, compiled outside and run
    //    inside a real cplt sandbox:
    //
    //      without --allow-browser:  status = -54, no application launched
    //      with    --allow-browser:  status =   0, Calculator running outside
    //                                             the sandbox
    //
    //    No `open` process was involved in either run. Separately, the blanket
    //    `(allow process-exec)` in `emit_process_rules` means /usr/bin/open is
    //    executable by absolute path anyway, which a PATH shim never sees.
    //
    // Both bypasses are one-liners for a hostile agent, so a shim would guard
    // only against an agent that types `open` politely. Do not add one and call
    // it a fix: the only control that holds is leaving the flag off.
    if allow_browser {
        sbpl!(
            sb,
            ";; Launch Services — unscopable; launches apps outside the sandbox"
        );
        sbpl!(sb, "(allow lsopen)");
        sbpl!(sb);
    }

    // User preferences — Keychain and security framework read preferences
    sbpl!(sb, ";; User preferences (Keychain, security framework)");
    if strict_reads {
        for domain in STRICT_PREFERENCE_DOMAINS {
            sbpl!(
                sb,
                "(allow user-preference-read (preference-domain \"{domain}\"))"
            );
        }
    } else {
        sbpl!(sb, "(allow user-preference-read)");
    }
    sbpl!(sb);

    // Security framework databases — needed for Keychain/TLS operations
    sbpl!(sb, ";; Security framework databases");
    sbpl!(sb, "(allow file-read* (subpath \"/private/var/db/mds\"))");
    sbpl!(sb);

    // Git, gh and tool-version config: the same list Landlock grants (#522)
    sbpl!(sb, ";; Home config files (read-only)");
    for rel in HOME_CONFIG_FILES {
        emit_home_config_read(sb, home, rel);
    }
    // gh under GH_CONFIG_DIR or $XDG_CONFIG_HOME/gh; a path SBPL cannot name
    // is already left out.
    for p in crate::sandbox::policy::gh_config_files_elsewhere(Path::new(home)) {
        emit_home_config_read(sb, home, &p.to_string_lossy());
    }
    // The directory node only, not its contents (#881). Seatbelt matches the
    // resolved path, so a linked `~/.config` needs the target named too,
    // unless it is or holds a credential directory. Directories only, so a
    // regular file hardlinked there (a key, say) is not read through it.
    let yarn_dir = Path::new(home).join(YARN_CONFIG_DIR);
    let dir_read = |p: &Path| {
        format!(
            "(allow file-read* (require-all (literal \"{}\") (vnode-type DIRECTORY)))",
            p.display()
        )
    };
    sbpl!(sb, "{}", dir_read(&yarn_dir));
    if let Ok(target) = std::fs::canonicalize(&yarn_dir)
        && target != yarn_dir
        && validate_sbpl_path(&target).is_ok()
        && crate::sandbox::policy::refused_first_party_dir(Path::new(home), &yarn_dir).is_none()
    {
        sbpl!(sb, "{}", dir_read(&target));
    }
    sbpl!(sb);
}

/// Allow reading global git hooks from `core.hooksPath`.
///
/// Git hooks are user-configured scripts that run on commit/push/etc.
/// We explicitly deny writes to prevent a persistence attack: a rogue agent
/// could plant hooks (pre-commit, post-checkout) that execute unsandboxed
/// the next time the user runs git outside cplt.
fn emit_git_hooks(sb: &mut String, git_hooks_path: Option<&Path>) {
    if let Some(hooks) = git_hooks_path {
        let p = hooks.to_string_lossy();
        sbpl!(sb, ";; Global git hooks (core.hooksPath)");
        sbpl!(sb, "(allow file-read* (subpath \"{p}\"))");
        // Deny writes — hooks must not be modifiable from the sandbox.
        // Must come after any broader allow (last-match-wins).
        sbpl!(sb, "(deny file-write* (subpath \"{p}\"))");
        sbpl!(sb);
    }
}

/// Grant access to the shared .git directory for git worktrees.
/// Git worktrees share objects, refs, and packed-refs with the main repo.
///
/// Only the *allows* live here. The matching denies are emitted at the very end
/// of the profile by [`emit_git_persistence_denies`]: SBPL is last-match-wins,
/// so denies placed here could be re-opened by a later user allow (a broad
/// `allow.write = ["~/Repos"]` covering the main repo would have done exactly
/// that).
/// Grant the shared git directories: the project's own worktree common dir,
/// and the resolved gitdir of every named root that does not keep one at
/// `<root>/.git`.
///
/// The second set is what makes a named linked worktree usable. Its tree is
/// granted; without this its objects and refs are not, and `git` there fails
/// with `not a git repository`.
fn emit_git_worktree(sb: &mut String, git_common_dir: Option<&Path>, named: &[PathBuf]) {
    let dirs: Vec<&Path> = git_common_dir
        .into_iter()
        .chain(named.iter().map(PathBuf::as_path))
        .collect();
    if dirs.is_empty() {
        return;
    }
    sbpl!(sb, ";; Git worktree shared directories");
    for common in dirs {
        let p = common.to_string_lossy();
        sbpl!(sb, "(allow file-read* (subpath \"{p}\"))");
        sbpl!(sb, "(allow file-write* (subpath \"{p}\"))");
    }
    sbpl!(sb);
}

/// Read, and only read, on the root `AGENTS.md` cplt writes its block into
/// when `--project-dir` is a subdirectory (#252). A `literal`, so nothing else
/// in the repository root becomes visible.
fn emit_root_agents_md(sb: &mut String, home: &Path, file: Option<&Path>) {
    let Some(file) = file.filter(|f| !grant_is_refused(home, f)) else {
        return;
    };
    sb.push_str(&root_agents_md_sbpl(file));
    sbpl!(sb);
}

/// The rule [`emit_root_agents_md`] writes, as one string so
/// `PreparedSandbox::revoke_root_agents_md` can remove exactly it.
pub(super) fn root_agents_md_sbpl(file: &Path) -> String {
    format!(
        ";; Repository-root AGENTS.md — read only\n(allow file-read* (literal \"{}\"))\n",
        file.to_string_lossy()
    )
}

/// Deny every path inside a git directory that names content git will later
/// execute or trust, for the project's own `.git` and for a worktree's shared
/// common dir.
///
/// Emitted LAST in the profile (last-match-wins), so no user allow can reopen it.
///
/// # Why the gitdir itself is denied
///
/// Every other rule here is a path *literal* or *subpath*. Path-shaped rules
/// only hold while the path keeps denoting the object it protects, and the
/// agent had write access to the gitdir's parent, so it could rename the whole
/// directory out from under them:
///
/// ```text
/// mv .git .gitbak                     # no rule names `.git` itself
/// > .gitbak/hooks/post-checkout       # no rule names `.gitbak/...`
/// >> .gitbak/config                   # core.hooksPath = /tmp/evilhooks
/// mv .gitbak .git                     # both files are now live
/// ```
///
/// `file-write-unlink` on the gitdir is what closes that: Seatbelt checks it on
/// the *source* of a rename and on unlink/rmdir, so the directory can no longer
/// be moved or removed, and the rules below keep meaning what they say. It does
/// not restrict writes *inside* the directory, so the index, refs, objects and
/// lock files all stay writable (verified with `sandbox-exec`).
///
/// `file-write-data` covers the worktree shape, where `<project>/.git` is a
/// gitdir *pointer file* rather than a directory: rewriting its contents would
/// aim the user's next git at an attacker-supplied gitdir. Directories are not
/// written through `write()`, so this rule is inert for a normal repo, and it
/// is not `file-write-create` — that would break `git init` in a project that
/// has no repo yet.
fn emit_gitdir_denies(sb: &mut String, gitdir: &str) {
    sbpl!(sb, ";; Git persistence prevention — {gitdir}");
    // Pins the name to the directory: no rename, no rmdir (see fn docs).
    sbpl!(sb, "(deny file-write-unlink (literal \"{gitdir}\"))");
    sbpl!(sb, "(deny file-write-data (literal \"{gitdir}\"))");
    // The names come from [`PROTECTED_IN_GITDIR`]; each entry's rationale lives
    // with it. This function only picks the SBPL shape.
    for p in PROTECTED_IN_GITDIR {
        emit_protected(sb, gitdir, p);
    }
    // Same argument, one level down: a deny on `refs/remotes/*/HEAD` only holds
    // while `refs/remotes` keeps denoting that directory. See
    // [`policy::rel_ancestors`] for the three-command walk-around this closes.
    // `file-write-unlink` only — the directories themselves must stay writable,
    // git writes refs into them constantly.
    let anc = ancestor_alternation(PROTECTED_IN_GITDIR);
    let g = escape_regex(gitdir);
    sbpl!(sb, "(deny file-write-unlink (regex #\"^{g}/({anc})$\"))");
    sbpl!(sb);
}

/// Emit one [`Protected`] entry as an SBPL write-deny under `base`.
///
/// The only per-backend decision: a tree becomes a `subpath` rule, a file a
/// `literal` one — and a `rel` with a `*` component (`refs/remotes/*/HEAD`) a
/// regex, since neither `subpath` nor `literal` takes a wildcard.
fn emit_protected(sb: &mut String, base: &str, p: &Protected) {
    let rel = p.rel;
    if rel_is_glob(rel) {
        let b = escape_regex(base);
        let r = rel_regex(rel);
        let tail = if p.tree { "($|/)" } else { "$" };
        sbpl!(sb, "(deny file-write* (regex #\"^{b}/{r}{tail}\"))");
    } else if p.tree {
        sbpl!(sb, "(deny file-write* (subpath \"{base}/{rel}\"))");
    } else {
        sbpl!(sb, "(deny file-write* (literal \"{base}/{rel}\"))");
    }
}

/// All git-directory denies, emitted last so no earlier allow can reopen them.
///
/// #212: emitted for the project's `.git` **and** for every `allow.write`
/// grant's `.git`, plus the resolved gitdir of any root whose repo data does
/// not live at `<root>/.git` — a worktree, a bare repo, or a grant pointing
/// inside a repo (see `discover::git_dir_of`). A granted sibling repo is as
/// much a persistence vector as the project: hooks planted there run outside
/// the sandbox on the user's next git operation in that repo.
///
/// `<root>/.git` is emitted for every writable root unconditionally, even one
/// that is not a repo today, so a repo the agent creates mid-session with
/// `git init` at the grant root is covered too.
/// Write-denies the agent's own host-persistence paths, plus writes on any
/// exec-only agent dir.
///
/// The paths come from [`Agent::host_persistence_paths`]: files inside a
/// writable agent config dir that auto-execute on the HOST the next time the
/// agent runs outside the sandbox — hooks, extensions, plugins, installed
/// package code — which the agent never needs to write mid-session.
///
/// **Emitted at the tail of the profile, after `emit_user_allows`, and that
/// placement is the whole point.** SBPL is last-match-wins, so while these
/// lived next to the dir-wide allow in `emit_home_access` a user
/// `allow.write = ["~/.gemini"]` (or `["~/.claude"]`) silently reopened every
/// one of them — the same bug #212 fixed for the git-persistence denies by
/// moving them here. `is_unsafe_root` only rejects `~` itself, so a
/// whole-config-dir grant is an ordinary thing for a user to write.
///
/// The consequence is that there is no `allow.write` escape hatch for these
/// paths any more: a first-run login that needs to write a denied file has to
/// happen outside cplt (see `Agent::login_warning`, which says so up front).
///
/// Applies to every writable grant rather than the first one: Claude's default
/// layout grants both `~/.claude` (the data dir these subpaths live under) and
/// the `~/.claude.json` file, and we must not depend on their ordering. A deny
/// on a file grant (`~/.claude.json/statusline.sh`) can never match a real
/// path, so it is a harmless no-op; the deny on the data dir is what matters.
/// Same for Antigravity's two grants, whose entries belong to one dir each.
///
/// macOS only — Landlock cannot deny a subpath within an allowed dir, so on
/// Linux the bubblewrap read-only overlay carries this (see SECURITY.md).
fn emit_host_persistence_denies(
    sb: &mut String,
    agent: Agent,
    agent_dirs: &[AgentDir],
    allow_copilot_persistence: bool,
    skip: &[&str],
) {
    let paths = agent.host_persistence_paths_with(agent_dirs, allow_copilot_persistence, skip);
    let exec_only: Vec<&AgentDir> = agent_dirs
        .iter()
        .filter(|d| !d.write && d.process_exec)
        .collect();
    let mut wrote_header = false;
    for path in paths
        .iter()
        .map(|p| p.display().to_string())
        .chain(exec_only.iter().map(|d| d.path.display().to_string()))
    {
        if !wrote_header {
            sbpl!(sb, ";; Agent config-dir host-persistence denies");
            wrote_header = true;
        }
        sbpl!(sb, "(deny file-write* (subpath \"{path}\"))");
    }
    // GHSA-7mcc-xg5v-hv8v, the same shape as GHSA-8qmv-wxp3-526v: the deny
    // above names a path, and a path rule only holds while the path keeps
    // denoting the directory it protects. OpenCode's `~/.cache/opencode/bin`
    // is exec-allowed and write-denied, but its parent `~/.cache/opencode` is
    // a writable grant, so `mv ~/.cache/opencode ~/.cache/oc.bak` moved `bin`
    // out from under the deny; the agent recreated it, wrote its own binaries
    // there and moved the directory back, and the host executes them the next
    // time OpenCode runs outside cplt.
    //
    // `file-write-unlink` on the parent closes it: Seatbelt checks that access
    // on the *source* of a rename and on unlink/rmdir, not on writes inside
    // the directory, so the cache keeps working — creating, extracting,
    // chmod'ing and replacing managed binaries inside `bin` are untouched —
    // and only the name is pinned. Derived from the exec-only grants rather
    // than named, so an agent that gains one later is pinned with it.
    //
    // Cost: `mv`/`rm -rf` of that directory fails inside the sandbox, which
    // for OpenCode means `opencode uninstall` (docs/known-impacts.md).
    for parent in exec_only.iter().filter_map(|d| d.path.parent()) {
        let p = parent.display();
        sbpl!(sb, "(deny file-write-unlink (literal \"{p}\"))");
    }
    // The same pin for the writable dir the denies above are joined onto
    // (#923): `mv ~/.copilot <project>/.x && ln -s <project>/.x ~/.copilot`
    // moved every deny out from under its path, since the rules name
    // `~/.copilot/...` and the files now live elsewhere. No agent renames
    // its own home dir. A file grant (`~/.claude.json`) is left alone: the
    // agent replaces it by rename, and the denies joined onto it are inert.
    if !agent.host_persistence_denies().is_empty() {
        for d in agent
            .host_persistence_roots(agent_dirs)
            // A file grant is never pinned, even before it exists (#923
            // review): Claude's first save of `~/.claude.json` is a rename.
            .filter(|d| d.write && !d.is_file)
        {
            let p = d.path.display();
            sbpl!(sb, "(deny file-write-unlink (literal \"{p}\"))");
        }
    }
    if wrote_header {
        sbpl!(sb);
    }
}

/// Home tool dirs that hold write-denies and are granted writable, pinned
/// against rename in [`emit_sensitive_project_denies`] (#923).
const HOME_DENY_ROOTS: &[&str] = &[
    "Library/Caches",
    ".cache",
    ".m2",
    ".gradle",
    ".nuget",
    ".konan",
];

/// Keep the names a git directory is reached through in place, as
/// `emit_repo_hooks_denies` does above a hooks directory.
fn emit_git_dir_path_pins(sb: &mut String, pins: &[PathBuf]) {
    if pins.is_empty() {
        return;
    }
    sbpl!(sb, ";; Names on the way to a git directory");
    for pin in pins {
        sbpl!(
            sb,
            "(deny file-write-unlink (literal \"{}\"))",
            pin.display()
        );
    }
    sbpl!(sb);
}

/// Write-deny every hooks directory a repository configures with
/// `core.hooksPath`, as `<gitdir>/hooks` is: git runs hooks from there, outside
/// the sandbox. Reading and executing stay allowed, so husky's `.husky/_`
/// hooks still run for an in-sandbox `git commit`.
///
/// The directories between a writable root and the hooks directory are pinned
/// against rename and rmdir for the reason `emit_gitdir_denies` pins the
/// gitdir: `mv .husky h2`, a write under `h2/_`, and `mv h2 .husky` would
/// otherwise never name the denied path. A hooks directory outside every
/// writable root is denied too, at no cost: nothing there was writable.
fn emit_repo_hooks_denies(sb: &mut String, hooks_dirs: &[PathBuf], roots: &[String]) {
    if hooks_dirs.is_empty() {
        return;
    }
    sbpl!(sb, ";; Repository hooks directories (core.hooksPath)");
    for dir in hooks_dirs {
        sbpl!(sb, "(deny file-write* (subpath \"{}\"))", dir.display());
    }
    let roots: Vec<&Path> = roots.iter().map(Path::new).collect();
    for anc in crate::sandbox::repo_hooks_ancestors(hooks_dirs, &roots) {
        sbpl!(
            sb,
            "(deny file-write-unlink (literal \"{}\"))",
            anc.display()
        );
    }
    sbpl!(sb);
}

fn emit_git_persistence_denies(
    sb: &mut String,
    project_roots: &[String],
    extra_write: &[PathBuf],
    git_common_dir: Option<&Path>,
    extra_git_dirs: &[PathBuf],
    managed_worktree_root: Option<&Path>,
    deny_nested_git: bool,
) {
    let mut gitdirs: Vec<String> = writable_roots(project_roots, extra_write)
        .iter()
        .map(|root| format!("{root}/.git"))
        .collect();
    for dir in git_common_dir
        .map(|c| c.to_string_lossy().into_owned())
        .into_iter()
        .chain(
            extra_git_dirs
                .iter()
                .map(|d| d.to_string_lossy().into_owned()),
        )
    {
        if !gitdirs.contains(&dir) {
            gitdirs.push(dir);
        }
    }
    for gitdir in &gitdirs {
        emit_gitdir_denies(sb, gitdir);
    }
    if deny_nested_git {
        for gitdir in &gitdirs {
            emit_gitdir_dot_git_create_deny(sb, gitdir);
        }
    }
    // Pin any named root (`--repo-dir` / `sandbox.repo_dirs`) nested inside an
    // outer writable root (`project_dir` or `extra_write`), along with any
    // intermediate ancestor directories below that outer root.
    //
    // `emit_gitdir_denies` pins `<named>/.git`, which prevents `mv sub/.git`.
    // Without pinning `<named>` itself, an agent in Session 1 can rename the
    // whole nested repository directory aside (`mv sub sub.bak && mkdir sub`),
    // run `git -C sub init && git -C sub remote add origin <attacker>`, and
    // leave it for Session 2 — which validates `sub` at launch and grants `gh`
    // and `git push` scope to `<attacker>` without any `.git` rule having fired.
    let mut nested_root_pins: Vec<&Path> = Vec::new();
    for nr_str in project_roots.iter().skip(1) {
        if managed_worktree_root.is_some_and(|m| m.to_string_lossy() == *nr_str) {
            continue;
        }
        let nr = Path::new(nr_str);
        let outer = project_roots
            .iter()
            .map(Path::new)
            .chain(extra_write.iter().map(PathBuf::as_path))
            .filter(|w| nr != *w && nr.starts_with(w))
            .min_by_key(|w| w.components().count());
        if let Some(outer) = outer {
            for anc in nr
                .ancestors()
                .take_while(|a| a.starts_with(outer) && *a != outer)
            {
                if !nested_root_pins.contains(&anc) {
                    nested_root_pins.push(anc);
                }
            }
        }
    }
    if !nested_root_pins.is_empty() {
        sbpl!(
            sb,
            ";; Nested named roots: pin directory path against rename-aside"
        );
        for anc in nested_root_pins {
            sbpl!(
                sb,
                "(deny file-write-unlink (literal \"{}\"))",
                anc.display()
            );
        }
        sbpl!(sb);
    }
    // `<gitdir>/worktrees/<name>/config.worktree` is read as repository config
    // when `extensions.worktreeConfig` is set, so it is another core.hooksPath
    // vector — one per worktree. `<name>` is unknown when the profile is
    // generated and SBPL subpaths have no wildcard, so this matches by suffix
    // instead. Denying `worktrees/` wholesale is not an option: `git worktree
    // add` and every operation inside a worktree write HEAD, index and logs
    // there. Nothing legitimate writes this file from inside the sandbox —
    // `git config --worktree` first needs `extensions.worktreeConfig`, which is
    // a denied `<gitdir>/config` write.
    //
    // `<gitdir>/worktrees/<name>/commondir` is NOT denied, deliberately. It is
    // the same steering primitive as the top-level `commondir` above, but `git
    // worktree add` writes exactly this file (containing `../..`) for every
    // worktree it creates, so denying it would break a command that has to keep
    // working. `discover::git_common_dir` rejects a steered value, which closes
    // the escalation without costing that; the top-level `commondir` deny is
    // free only because nothing legitimate ever writes it. With the managed
    // worktree root on, the in-place rewrite is denied below.
    sbpl!(sb, ";; Per-worktree git config (core.hooksPath vector)");
    sbpl!(sb, "(deny file-write* (regex #\"/config\\.worktree$\"))");
    sbpl!(sb);

    // #531: with the managed worktree root on, a steered per-worktree
    // `commondir` is no longer contained to cplt's own discovery. Aim it at
    // `<root>/x/` and git on the host reads `<root>/x/config`, which the agent
    // can write (`core.fsmonitor`). `file-write-data` refuses an in-place
    // rewrite and still lets `git worktree add` create the file (checked with
    // `sandbox-exec`). Unlink stays allowed, so unlink-and-recreate,
    // rename-over and a new admin dir are not stopped here:
    // `worktrees::link_problems` checks every admin dir, by exact text, at
    // launch and at session end. `git worktree remove` fails inside cplt
    // anyway: `emit_nested_gitdir_denies` refuses unlinking and rewriting
    // `<root>/<name>/.git`, so removal happens outside cplt.
    //
    // The root's own name is pinned for the reason the gitdir is: a rename
    // walks around every path rule under it.
    //
    // A `.git` anywhere in the root other than `<root>/<name>/.git` is a
    // pointer (or gitdir) that a plain `git status` there follows on the host,
    // so creating one is refused: a new file, a symlink, a mkdir and a rename
    // onto the name (checked with `sandbox-exec`). `git worktree add
    // "$CPLT_WORKTREE_ROOT/<name>"` writes depth one, which stays open. A
    // directory moved in that already holds a `.git` is not a create, so
    // `worktrees::link_problems` walks the whole root for that.
    //
    // Case-blind: APFS is case-insensitive by default, and there git opens
    // `.GIT` when it looks up `.git`. The explicit classes keep the rule from
    // depending on how Seatbelt matches case.
    //
    // The root goes through `escape_regex` only; `sandbox::prepare` has already
    // refused it if `validate_sbpl_path` fails (module contract above).
    if let Some(root) = managed_worktree_root {
        let r = escape_regex(&root.to_string_lossy());
        sbpl!(sb, ";; Managed worktree root (#531)");
        sbpl!(sb, "(deny file-write-unlink (regex #\"^{r}$\"))");
        sbpl!(
            sb,
            "(deny file-write-create (regex #\"^{r}/\\.[gG][iI][tT]$\"))"
        );
        sbpl!(
            sb,
            "(deny file-write-create (regex #\"^{r}/[^/]+/.+/\\.[gG][iI][tT]$\"))"
        );
        for gitdir in &gitdirs {
            let g = escape_regex(gitdir);
            sbpl!(
                sb,
                "(deny file-write-data (regex #\"^{g}/worktrees/[^/]+/commondir$\"))"
            );
        }
        sbpl!(sb);
    }

    for root in writable_roots(project_roots, extra_write) {
        emit_nested_gitdir_denies(sb, &root);
        // Not in the managed worktree root: `git worktree add` has to create
        // `<root>/<name>/.git` there, and the #531 rules above already refuse
        // every other `.git` in it.
        let managed = managed_worktree_root.is_some_and(|m| m.to_string_lossy() == root);
        if deny_nested_git && !managed {
            emit_nested_git_create_deny(sb, &root);
        }
    }
}

/// `sandbox.deny_nested_git` (#576): refuse to create any `.git` entry below
/// `root`.
///
/// `emit_nested_gitdir_denies` protects paths spelled `<repo>/.git/config`, so
/// it only holds while a nested repository's gitdir is reached through a
/// directory literally named `.git`. A session could sidestep it by building a
/// gitdir under any other name and then pointing a new `.git` at it — a
/// `gitdir:` pointer file, a symlink, or the directory itself renamed into
/// place. None of those writes a denied path, and git run on the host in that
/// directory then obeys the planted `core.fsmonitor` or `core.hooksPath`.
///
/// `file-write-create` is what Seatbelt checks when a name comes into
/// existence: `open(O_CREAT)`, `mkdir`, `symlink`, `link`, and the destination
/// of `rename` (verified with `sandbox-exec` for all five). Existing entries are
/// untouched, so work inside a nested repository that was there at launch
/// carries on. The leading `.+/` leaves `<root>/.git` alone, so `git init` at
/// the project root still works.
///
/// Only the `.git` name itself is covered. Renaming in an ancestor that
/// already holds one (staged in `/private/tmp`) creates `sub`, not `.git`, and
/// is allowed; the session-end check reports it (SECURITY.md).
///
/// Off by default because it breaks `git worktree add` into the project and
/// any fixture that creates a `.git` below it. On Linux nothing can express it:
/// Landlock cannot deny inside a tree it allows and bubblewrap only binds paths
/// that exist, so there the session-end report (`audit::NestedGit`) is the
/// only cover.
fn emit_nested_git_create_deny(sb: &mut String, root: &str) {
    let r = escape_regex(root);
    sbpl!(
        sb,
        ";; No new .git entries below {root} (sandbox.deny_nested_git)"
    );
    // Case-blind: APFS is case-insensitive by default, so git opens `.GIT` as
    // `.git`. On such a volume Seatbelt was seen to block `.GIT` with a plain
    // `\.git` regex as well; the explicit classes keep the rule from depending
    // on that undocumented matching.
    sbpl!(
        sb,
        "(deny file-write-create (regex #\"^{r}/.+/\\.[gG][iI][tT]$\"))"
    );
    sbpl!(sb);
}

/// `sandbox.deny_nested_git` (#576 review, F2): no `.git` entry anywhere inside
/// a known gitdir. Git run with its working directory inside the gitdir
/// (`.git/refs`, say) looks for `.git` there first, so a planted
/// `<gitdir>/refs/.git` would be obeyed by a prompt that `cd`s in.
///
/// For a gitdir below a writable root, `emit_nested_git_create_deny` already
/// matches these paths; this rule is what covers a gitdir outside every root
/// (the worktree common dir, a named root's resolved gitdir). Nested
/// repositories' gitdirs are below a root by definition, so they need no
/// separate form.
fn emit_gitdir_dot_git_create_deny(sb: &mut String, gitdir: &str) {
    let g = escape_regex(gitdir);
    sbpl!(
        sb,
        ";; No new .git entries inside {gitdir} (sandbox.deny_nested_git)"
    );
    sbpl!(
        sb,
        "(deny file-write-create (regex #\"^{g}/(.+/)?\\.[gG][iI][tT]$\"))"
    );
    sbpl!(sb);
}

/// Extend the git-persistence denies to repositories nested *beneath* a
/// writable root (#247).
///
/// `emit_gitdir_denies` names paths, so it can only cover gitdirs known when
/// the profile is generated: the project's own, and `<root>/.git` for every
/// writable root. With `--project-dir ~/code`, or an `allow.write` on a
/// directory that contains repositories, `~/code/other-repo/.git/hooks/…` stayed
/// writable — and hooks planted there run outside the sandbox on the user's next
/// git operation in that repo. A path rule cannot express "any depth", so this
/// is the one place a regex earns its keep.
///
/// The alternation is derived from `PROTECTED_IN_GITDIR`, so it cannot drift
/// from what `emit_gitdir_denies` emits — with `($|/)` so the directory entry itself is
/// covered too (otherwise the agent could plant a *symlink* named `hooks`
/// pointing at a writable directory). `file-write-unlink` and `file-write-data`
/// on the `.git` entry close the rename-away trick and the worktree pointer-file
/// rewrite, for the same reasons spelled out on `emit_gitdir_denies`.
///
/// Deliberately narrow: the leading `.+/` means the root's own `.git` is not
/// matched here (it already has the stronger literal rules), and nothing outside
/// a path component spelled exactly `.git` can match — `.github/workflows` does
/// not, because `\.git/` requires the separator immediately after `.git`.
/// Ordinary work inside a nested repo — source files, build output, and every
/// git internal except the four names above — is untouched.
///
/// Cost: `git clone` and `git init` into a nested directory now fail on their
/// `.git/config` write. That is the same trade already accepted at the root, and
/// the alternative is leaving hook execution open.
///
/// macOS only. Landlock cannot deny a subpath inside an allowed tree, so on
/// Linux this gap stays open outside bubblewrap — the same limitation already
/// documented for the root case. Nothing here implies Linux coverage.
fn emit_nested_gitdir_denies(sb: &mut String, root: &str) {
    let r = escape_regex(root);
    // Derived from [`PROTECTED_IN_GITDIR`] rather than written out, so the
    // alternation cannot drift from the table the way a hand-copied list did.
    let names = nested_alternation(PROTECTED_IN_GITDIR);
    sbpl!(
        sb,
        ";; Git persistence prevention — repos nested under {root}"
    );
    sbpl!(
        sb,
        "(deny file-write* (regex #\"^{r}/.+/\\.git/({names})($|/)\"))"
    );
    sbpl!(sb, "(deny file-write-unlink (regex #\"^{r}/.+/\\.git$\"))");
    sbpl!(sb, "(deny file-write-data (regex #\"^{r}/.+/\\.git$\"))");
    // The ancestors of the names above, for the same reason they are pinned in
    // `emit_gitdir_denies`: renaming `refs/remotes` aside walks around the
    // `refs/remotes/[^/]+/HEAD` deny without ever writing a denied path.
    let anc = ancestor_alternation(PROTECTED_IN_GITDIR);
    sbpl!(
        sb,
        "(deny file-write-unlink (regex #\"^{r}/.+/\\.git/({anc})$\"))"
    );
    sbpl!(sb);
}

/// SBPL filter: the path is not below a `node_modules` directory under the
/// (already regex-escaped) root `r`.
fn not_in_node_modules(r: &str) -> String {
    format!("(require-not (regex #\"^{r}/(.+/)?node_modules/\"))")
}

#[allow(clippy::too_many_arguments)]
fn emit_tool_dirs(
    sb: &mut String,
    home_dir: &std::path::Path,
    existing_home_tool_dirs: Option<&[ResolvedToolDir]>,
    existing_app_dirs: Option<&[String]>,
    agent: Agent,
    allow_cache_exec: &[String],
    allow_cache_exec_any: bool,
    xcode_select_link: &Path,
    protect_pnpm_config: bool,
) {
    let home = home_dir.to_string_lossy();
    sbpl!(sb, ";; Developer tools");
    for dir in TOOL_READ_DIRS {
        sbpl!(sb, "(allow file-read* (subpath \"{dir}\"))");
        sbpl!(sb, "(allow file-map-executable (subpath \"{dir}\"))");
    }

    // The developer directory xcode-select actually points at, when it is not
    // already covered above. Without it the xcrun shims at /usr/bin/{git,clang,
    // make,python3} cannot dlopen libxcrun.dylib and exit 1 (#342).
    if let Some(dev) = super::policy::xcode_developer_dir_from(xcode_select_link, home_dir)
        && !TOOL_READ_DIRS.iter().any(|d| dev.starts_with(d))
    {
        let p = dev.to_string_lossy();
        sbpl!(sb, "(allow file-read* (subpath \"{p}\"))");
        sbpl!(sb, "(allow file-map-executable (subpath \"{p}\"))");
    }
    // Home tool dirs: use discovered existing dirs if available, else include all
    let active_dirs = active_tool_dirs(home_dir, existing_home_tool_dirs);
    // Each dir under its own name and, when it is a symlink, its target: the
    // kernel matches `subpath` against the resolved path, so the target rule
    // is the one that grants anything (#523). `active_tool_dirs` has already
    // dropped any dir whose target is refused.
    let spellings: Vec<(&Path, &HomeToolDir)> = active_dirs
        .iter()
        .flat_map(|d| {
            let target = d
                .target
                .as_deref()
                .filter(|t| validate_sbpl_path(t).is_ok());
            std::iter::once(d.path.as_path())
                .chain(target)
                .map(move |p| (p, d.dir))
        })
        .collect();

    for &(path, dir) in &spellings {
        let p = path.to_string_lossy();
        sbpl!(sb, "(allow file-read* (subpath \"{p}\"))");
        if dir.process_exec {
            sbpl!(sb, "(allow process-exec (subpath \"{p}\"))");
        }
        if dir.map_exec {
            sbpl!(sb, "(allow file-map-executable (subpath \"{p}\"))");
        }
        if dir.write {
            sbpl!(sb, "(allow file-write* (subpath \"{p}\"))");
        }
    }
    // Deny exec from writable dirs that should not have it.
    // Must come AFTER allows (last-match-wins in Seatbelt).
    // The blanket (allow process-exec) means we need explicit denies,
    // not just absence of a per-dir allow.
    for &(path, dir) in &spellings {
        let p = path.to_string_lossy();
        if dir.write && !dir.process_exec {
            sbpl!(sb, "(deny process-exec (subpath \"{p}\"))");
        }
        if dir.write && !dir.map_exec {
            sbpl!(sb, "(deny file-map-executable (subpath \"{p}\"))");
        }
    }

    // App dirs: absolute paths resolved from XDG/macOS conventions.
    // Use discovered existing dirs if available, else include all.
    // Per-path filtering: each path is checked individually against existing_app_dirs.
    // `sandbox.protect_pnpm_config`: pnpm's config dir stays readable but not
    // writable; its token files are denied in `emit_deny_rules`.
    let read_only_app_dirs = if protect_pnpm_config {
        pnpm_config_dirs(home_dir)
    } else {
        Vec::new()
    };
    for dir in app_dirs() {
        let read_paths = dir.read_paths(home_dir);
        let mut write_paths = dir.write_paths(home_dir);
        write_paths.retain(|p| !read_only_app_dirs.contains(p));
        let process_exec_paths = dir.process_exec_paths(home_dir);
        let map_exec_paths = dir.map_exec_paths(home_dir);

        // Allow rules first — emit only for paths that pass the inclusion check.
        for path in dir.all_paths(home_dir) {
            let include = match existing_app_dirs {
                Some(existing) => existing
                    .iter()
                    .any(|e| e == path.to_string_lossy().as_ref()),
                None => true,
            };
            if !include {
                continue;
            }
            if validate_sbpl_path(&path).is_err() {
                continue;
            }
            if write_paths.contains(&path)
                && crate::sandbox::policy::refused_writable_app_root(home_dir, &path).is_some()
            {
                continue;
            }
            let p = path.display();
            if read_paths.contains(&path) {
                sbpl!(sb, "(allow file-read* (subpath \"{p}\"))");
            }
            if write_paths.contains(&path) {
                sbpl!(sb, "(allow file-write* (subpath \"{p}\"))");
            }
            if process_exec_paths.contains(&path) {
                sbpl!(sb, "(allow process-exec (subpath \"{p}\"))");
            }
            if map_exec_paths.contains(&path) {
                sbpl!(sb, "(allow file-map-executable (subpath \"{p}\"))");
            }
        }
        // Deny exec on writable paths that are not in exec lists (last-match-wins).
        // Must come after allows; only emit for included paths.
        for path in &write_paths {
            let include = match existing_app_dirs {
                Some(existing) => existing
                    .iter()
                    .any(|e| e == path.to_string_lossy().as_ref()),
                None => true,
            };
            if !include {
                continue;
            }
            if validate_sbpl_path(path).is_err() {
                continue;
            }
            let p = path.display();
            if !process_exec_paths.contains(path) {
                sbpl!(sb, "(deny process-exec (subpath \"{p}\"))");
            }
            if !map_exec_paths.contains(path) {
                sbpl!(sb, "(deny file-map-executable (subpath \"{p}\"))");
            }
        }
    }

    // Deny non-dev cache dirs under ~/Library/Caches/ (browsers, system apps).
    // Uses prefix matching on reverse-domain bundle IDs — stable across versions.
    // Dev tool caches (go-build, pip, etc.) don't use these prefixes, so they
    // pass through automatically without needing an explicit allowlist.
    // Xcode dev tools (com.apple.dt.*) are re-allowed after the broad com.apple. deny.
    sbpl!(sb, ";; Non-dev cache dirs denied (browsers, system apps)");
    emit_cache_denies(sb, &home, false);

    // Copilot CLI v1.0.22+ stores native modules and helper binaries in
    // ~/Library/Caches/copilot/pkg/. The Library/Caches deny above blocks
    // process-exec and file-map-executable broadly. These carve-outs re-enable:
    //   - file-map-executable: dlopen() for native modules (keytar.node, pty.node)
    //   - process-exec: helper binaries (spawn-helper, rg) that Copilot spawns
    //   - deny file-write*: prevent write-then-exec attacks (writable + executable
    //     is a binary-drop staging risk). Auto-update is already blocked inside
    //     the sandbox (--no-auto-update), so writes are not needed.
    // Must come AFTER the cache denies (last-match-wins in SBPL).
    // Only needed for Copilot agent. The same carve-out is repeated after
    // emit_temp_rules for a HOME under /var/folders.
    // The write deny and rename pin are not here: they must beat every later
    // allow, so `emit_copilot_pkg_denies` emits them after all of them, along
    // with the whole block for a directory a cache variable moves it to (#374).
    // The two allows stay here, right after the denies they carve out of: a
    // later position would also let them override a user `deny` on the cache.
    if agent.needs_copilot_dir() {
        for pkg in copilot_default_pkg_spellings(home_dir) {
            emit_copilot_pkg_exec(sb, &pkg);
        }
        sbpl!(sb);
    }

    // User-specified ~/Library/Caches exec carve-outs.
    // Emitted AFTER the broad exec denies (last-match-wins), so these override.
    // Write access is already granted by the HOME_TOOL_DIRS allow for ~/Library/Caches —
    // these rules add only process-exec and file-map-executable on top of that.
    // allow_cache_exec_any re-allows exec across the entire Library/Caches subtree.
    if allow_cache_exec_any {
        sbpl!(
            sb,
            "(allow process-exec (subpath \"{home}/Library/Caches\"))"
        );
        sbpl!(
            sb,
            "(allow file-map-executable (subpath \"{home}/Library/Caches\"))"
        );
        sbpl!(sb);
    } else {
        for subdir in allow_cache_exec {
            sbpl!(
                sb,
                "(allow process-exec (subpath \"{home}/Library/Caches/{subdir}\"))"
            );
            sbpl!(
                sb,
                "(allow file-map-executable (subpath \"{home}/Library/Caches/{subdir}\"))"
            );
        }
        if !allow_cache_exec.is_empty() {
            sbpl!(sb);
        }
    }
}

/// The personal-app cache denies under `~/Library/Caches`, with the Xcode
/// re-allow after them. Emitted with the tool dirs, and again after the user
/// grants under `sandbox.strict_macos_reads`, which also adds
/// [`STRICT_CACHE_PREFIXES`] (`strict`).
fn emit_cache_denies(sb: &mut String, home: &str, strict: bool) {
    // Both the home path and the prefix are escaped: a `.` in `/Users/first.last`
    // would otherwise match any character (#552).
    let home_re = escape_regex(home);
    let extra: &[&str] = if strict { STRICT_CACHE_PREFIXES } else { &[] };
    for prefix in DENIED_CACHE_PREFIXES.iter().chain(extra) {
        let escaped = escape_regex(prefix);
        sbpl!(
            sb,
            "(deny file-read* (regex #\"^{home_re}/Library/Caches/{escaped}\"))"
        );
        sbpl!(
            sb,
            "(deny file-write* (regex #\"^{home_re}/Library/Caches/{escaped}\"))"
        );
    }
    // Re-allow Xcode dev tools (com.apple.dt.Xcode, com.apple.dt.xcodebuild)
    sbpl!(
        sb,
        "(allow file-read* (regex #\"^{home_re}/Library/Caches/com\\.apple\\.dt\\.\"))"
    );
    sbpl!(
        sb,
        "(allow file-write* (regex #\"^{home_re}/Library/Caches/com\\.apple\\.dt\\.\"))"
    );
}

/// This user's `DARWIN_USER_TEMP_DIR` and `DARWIN_USER_CACHE_DIR`, spelled
/// under `/private`. `None` off macOS or when confstr fails. A launch with
/// the key on refuses that case first (`validate_config_paths`), so the broad
/// fallback below is only reached by callers that skip that check.
pub(super) fn darwin_user_dirs() -> Option<Vec<String>> {
    #[cfg(target_os = "macos")]
    {
        let get = |name| {
            let mut buf = [0u8; 1024];
            // SAFETY: buf is valid for buf.len() bytes; confstr NUL-terminates.
            let n = unsafe { libc::confstr(name, buf.as_mut_ptr().cast(), buf.len()) };
            if n == 0 || n > buf.len() {
                return None;
            }
            let s = std::str::from_utf8(&buf[..n - 1])
                .ok()?
                .trim_end_matches('/');
            let s = s
                .strip_prefix("/var/")
                .map_or(s.to_string(), |r| format!("/private/var/{r}"));
            (s.starts_with("/private/var/folders/")
                && crate::sandbox::validate_sbpl_path(Path::new(&s)).is_ok())
            .then_some(s)
        };
        let dirs = get(libc::_CS_DARWIN_USER_TEMP_DIR)
            .zip(get(libc::_CS_DARWIN_USER_CACHE_DIR))
            .map(|(t, c)| vec![t, c]);
        if dirs.is_none() {
            crate::ui::warn(
                "sandbox.strict_macos_reads: could not resolve this user's temp and cache \
                 dirs, so all of /private/var/folders stays readable and writable.",
            );
        }
        dirs
    }
    #[cfg(not(target_os = "macos"))]
    None
}

fn emit_cypress_app_data(
    sb: &mut String,
    home: &Path,
    env: &CacheEnv<'_>,
    allow_cypress_runtime: bool,
) {
    if !allow_cypress_runtime {
        return;
    }
    let path = cypress_app_data_dir_with_env(home, env);
    if validate_sbpl_path(&path).is_err() {
        return;
    }
    let path = path.display();
    sbpl!(sb, ";; Cypress Electron state");
    sbpl!(sb, "(allow file-read* (subpath \"{path}\"))");
    sbpl!(sb, "(allow file-write* (subpath \"{path}\"))");
    // State persists across runs, so it must never become an executable cache.
    sbpl!(sb, "(deny process-exec (subpath \"{path}\"))");
    sbpl!(sb, "(deny file-map-executable (subpath \"{path}\"))");
    sbpl!(sb);
}

/// The default Copilot `pkg` directory as spelled and, when a symlink sits on
/// the way, where it resolves: Seatbelt matches the resolved path only, so the
/// target spelling is the one whose rules fire (#523). A link the agent could
/// re-point (inside a writable tree) never gets this far: `copilot_pkg_dirs`
/// refuses the launch.
fn copilot_default_pkg_spellings(home_dir: &Path) -> Vec<String> {
    let pkg = copilot_default_pkg_dir(home_dir, "macos");
    spellings(&pkg, &crate::config::canonicalize_deepest(&pkg))
}

/// The default Copilot `pkg` spellings for [`emit_user_write_exec_denies`] to
/// re-allow exec on: an `allow.write` over `~/Library/Caches` would otherwise
/// deny `process-exec` there after `emit_tool_dirs` allowed it, and Copilot's
/// `spawn-helper` and `rg` would stop running. Its write deny still comes
/// later, from `emit_copilot_pkg_denies`.
fn copilot_exec_carve_outs(config: &SandboxConfig) -> Vec<String> {
    if config.agent.needs_copilot_dir() {
        copilot_default_pkg_spellings(config.home_dir)
    } else {
        Vec::new()
    }
}

/// Exec carve-out for one Copilot SEA `pkg` directory.
fn emit_copilot_pkg_exec(sb: &mut String, pkg: &str) {
    sbpl!(sb, "(allow file-map-executable (subpath \"{pkg}\"))");
    sbpl!(sb, "(allow process-exec (subpath \"{pkg}\"))");
}

/// Write deny and rename pins for one Copilot SEA `pkg` directory.
///
/// `pkg` comes from `copilot_pkg_dirs`, which only admits env values that
/// pass `validate_sbpl_path`.
fn emit_copilot_pkg_write_deny(sb: &mut String, pkg: &str, pins: &[PathBuf]) {
    sbpl!(sb, "(deny file-write* (subpath \"{pkg}\"))");
    // GHSA-8qmv-wxp3-526v. The deny above names a path, and a path-shaped
    // rule only holds while the path keeps denoting the directory it
    // protects. `~/Library/Caches` is writable (HOME_TOOL_DIRS), so
    // `mv ~/Library/Caches/copilot ~/Library/Caches/copilot.bak` moved the
    // whole `pkg` tree out from under the deny; the agent then recreated
    // `copilot/pkg`, wrote its own code there and moved the directory back.
    // `pkg` is what the host executes the next time Copilot runs outside
    // cplt, so that is persistence plus host code execution.
    //
    // `file-write-unlink` on the parent closes it: Seatbelt checks that
    // access on the *source* of a rename and on unlink/rmdir, not on writes
    // inside the directory, so the cache keeps working and only the name is
    // pinned. Same shape as the gitdir pin in `emit_gitdir_denies` and the
    // `PROTECTED_IN_ROOT` ancestor pins; the invariant walk in
    // `every_write_deny_has_a_pinned_parent_chain` is what keeps a fourth
    // instance of this from shipping.
    //
    // Cost: `mv`/`rm -rf` of `~/Library/Caches/copilot` fails inside the
    // sandbox (docs/known-impacts.md). OpenCode has the same shape one
    // tree over — `~/.cache/opencode/bin` is exec-allowed and write-denied
    // inside a writable cache grant — and is pinned by the derived rule in
    // `emit_host_persistence_denies` rather than by a second special case
    // here; this block stays hand-written because Copilot's package dir is
    // not an `AgentDir` grant.
    //
    // The default's grandparent `~/Library/Caches` is not renameable, so its
    // one pin is the parent. A directory named by a cache variable gets
    // `home_config_target_pins`: what lies strictly inside the outermost
    // writable tree holding it.
    for pin in pins {
        let pin = pin.to_string_lossy();
        sbpl!(sb, "(deny file-write-unlink (literal \"{pin}\"))");
    }
    sbpl!(sb);
}

/// The Copilot `pkg` write denies and rename pins, and the whole carve-out for
/// each directory a cache variable moved it to (#374).
///
/// Emitted after every allow, for the reason `emit_exec_write_denies` spells
/// out: SBPL is last-match-wins, and a user `allow.write` over
/// `~/Library/Caches` or the temp rules emitted later would otherwise reopen
/// the write deny on a directory the host executes. `copilot_pkg_grants`
/// already refuses a moved directory inside a writable tree; this keeps the
/// deny winning if that check ever misses one.
fn emit_copilot_pkg_denies(sb: &mut String, config: &SandboxConfig) {
    if !config.agent.needs_copilot_dir() {
        return;
    }
    // The default, at each spelling, with its parent pinned at each: the
    // grandparent `~/Library/Caches` is not renameable, so the parent is the
    // one pin (see `emit_copilot_pkg_write_deny`). Its exec allows are in
    // `emit_tool_dirs`.
    for pkg in copilot_default_pkg_spellings(config.home_dir) {
        let pin: Vec<PathBuf> = Path::new(&pkg)
            .parent()
            .map(Path::to_path_buf)
            .into_iter()
            .collect();
        emit_copilot_pkg_write_deny(sb, &pkg, &pin);
    }
    // The first entry is always the default, handled above.
    for pkg_dir in super::copilot_pkg_grants(config, "macos").iter().skip(1) {
        let pins = super::home_config_target_pins(config, std::slice::from_ref(pkg_dir));
        // The default sits in `~/Library/Caches`, already readable as a
        // HOME_TOOL_DIR; a moved one (`/opt/...`) has no read grant, and
        // Copilot loads its extracted JS and native modules from it. The
        // carve-out's write deny still follows.
        let pkg = pkg_dir.to_string_lossy();
        // Emitted after the user's `--deny-path` rules, so it would reopen
        // reads under one that overlaps it (#597). `validate_copilot_cache_env`
        // already refuses that launch; the profile still never carries the
        // reopening allow.
        reallow_below_user_denies(sb, config.extra_deny, "Copilot pkg", "read", pkg_dir, true);
        emit_copilot_pkg_exec(sb, &pkg);
        emit_copilot_pkg_write_deny(sb, &pkg, &pins);
    }
}

/// Exec carve-out for exec-only agent dirs (`!write && process_exec`:
/// OpenCode's `~/.cache/opencode/bin`, Pi's `~/.pi/agent/bin`).
///
/// Both verbs, like the `~/Library/Caches/copilot/pkg` block and
/// `allow_cache_exec`: `process-exec` alone lets `posix_spawn` through but a
/// real Mach-O still faults when its `__TEXT` pages are mapped, so a managed
/// `rg` or `fd` would keep failing under the broad
/// `(deny file-map-executable ~/.cache)`.
///
/// Emitted after `emit_tool_dirs` because SBPL is last-match-wins and that
/// function denies both verbs on broad writable trees such as `~/.cache` and
/// `~/Library/Caches`, which contain these dirs (#537). Writes stay denied by
/// `emit_host_persistence_denies` at the tail of the profile, which derives
/// its write deny and rename pin from the same filter.
fn emit_agent_exec_carveouts(sb: &mut String, agent_dirs: &[AgentDir]) {
    let exec_only: Vec<_> = agent_dirs
        .iter()
        .filter(|d| !d.write && d.process_exec)
        .collect();
    for dir in &exec_only {
        let path = dir.path.display();
        sbpl!(sb, "(allow process-exec (subpath \"{path}\"))");
        sbpl!(sb, "(allow file-map-executable (subpath \"{path}\"))");
    }
    if !exec_only.is_empty() {
        sbpl!(sb);
    }
}

/// Allow reading and dlopen from the Copilot CLI package directory.
/// Needed when Copilot is installed via a non-standard Node version manager
/// (e.g. `n` at ~/n/) whose path isn't covered by TOOL_READ_DIRS.
fn emit_copilot_install(sb: &mut String, install_dir: Option<&Path>) {
    if let Some(dir) = install_dir {
        let p = dir.to_string_lossy();
        sbpl!(sb, ";; Copilot CLI installation directory");
        sbpl!(sb, "(allow file-read* (subpath \"{p}\"))");
        sbpl!(sb, "(allow file-map-executable (subpath \"{p}\"))");
        sbpl!(sb);
    }
}

/// Allow reading and loading JDK libraries from JAVA_HOME.
/// Needed when Java is installed outside TOOL_READ_DIRS — e.g. version managers
/// (sdkman, actions/setup-java hostedtoolcache) that place the JDK under HOME.
fn emit_java_home(sb: &mut String, java_home: Option<&Path>) {
    if let Some(dir) = java_home {
        let p = dir.to_string_lossy();
        sbpl!(sb, ";; JAVA_HOME — JDK read + dylib loading");
        sbpl!(sb, "(allow file-read* (subpath \"{p}\"))");
        sbpl!(sb, "(allow file-map-executable (subpath \"{p}\"))");
        sbpl!(sb);
    }
}

/// Allow executing the [`PROVISIONED_TOOLCHAINS`].
///
/// `~/.gradle` and `~/.konan` are dependency stores in `HOME_TOOL_DIRS` (write,
/// map-exec, no process-exec), so `emit_tool_dirs` emits an explicit
/// `(deny process-exec (subpath ...))` to beat the blanket
/// `(allow process-exec)`. That is right for dependency JARs and klibs, but
/// both tools drop a toolchain they exec inside the denied subtree. Forking a
/// toolchain `javac` or K/N's `clang++` then fails with "Operation not
/// permitted", and no config key could grant it. Re-allow exec for just those
/// subtrees; the matching write-deny is emitted later, by
/// `emit_toolchain_write_deny`.
///
/// Emitted AFTER `emit_tool_dirs` because SBPL is last-match-wins.
fn emit_toolchain_exec(sb: &mut String, home: &str) {
    sbpl!(
        sb,
        ";; Provisioned toolchains (Gradle JDKs, K/N LLVM) — exec"
    );
    for dir in PROVISIONED_TOOLCHAINS {
        sbpl!(sb, "(allow process-exec (subpath \"{home}/{dir}\"))");
    }
    sbpl!(sb);
}

/// Keep the exec-allowed [`PROVISIONED_TOOLCHAINS`] read-only.
///
/// `~/.gradle` and `~/.konan` are agent-writable, so exec inside them without a
/// write-deny is a write-then-exec primitive: drop a binary into
/// `~/.gradle/jdks` and run it, bypassing the `allow_tmp_exec` /
/// `allow_cache_exec` gates entirely. Both tools provision their toolchain
/// outside the sandbox in normal use (a first build run outside cplt), so this
/// costs nothing then. The trade: a toolchain not already on disk now fails at
/// provisioning time with a write error instead of at exec time with EPERM —
/// Gradle with `auto-download=true`, or a first Kotlin/Native build. Provision
/// it outside cplt once.
///
/// Emitted AFTER `emit_user_allows` because SBPL is last-match-wins: a user
/// `allow.write` covering `~/.gradle` (or any parent) would otherwise override
/// a write-deny emitted alongside the exec allow and silently reopen the hole.
/// Same rationale as `emit_dotnet_exec_denies`.
fn emit_toolchain_write_deny(sb: &mut String, config: &SandboxConfig, home: &str) {
    sbpl!(
        sb,
        ";; Provisioned toolchains — exec-allowed paths stay read-only"
    );
    for dir in PROVISIONED_TOOLCHAINS {
        sbpl!(sb, "(deny file-write* (subpath \"{home}/{dir}\"))");
    }
    // K/N opens this lock for writing on every build, toolchain present or
    // not. Data only: no create, unlink, link or chmod, so the file K/N
    // created (0644) cannot be swapped for or turned into an executable.
    // Emitted after the user's `--deny-path` rules, so it would reopen one
    // covering the lock: withheld then, like the opt-in re-allows.
    const LOCK: &str = ".konan/dependencies/cache/.lock";
    if let Some(deny) = overlapping_home_deny(config.extra_deny, home, LOCK) {
        withhold_reallow(sb, "Kotlin/Native", &format!("~/{LOCK}"), deny);
    } else {
        sbpl!(sb, "(allow file-write-data (literal \"{home}/{LOCK}\"))");
    }
    sbpl!(sb);
}

/// Allow executing the dotnet host and loading .NET SDK libraries from DOTNET_ROOT.
/// Needed when the SDK is installed outside TOOL_READ_DIRS — e.g.
/// actions/setup-dotnet's ~/hostedtoolcache, or dotnet-install.sh into a
/// custom directory under $HOME.
fn emit_dotnet_root(sb: &mut String, dotnet_root: Option<&Path>) {
    if let Some(dir) = dotnet_root {
        let p = dir.to_string_lossy();
        sbpl!(
            sb,
            ";; DOTNET_ROOT — dotnet host exec + SDK read/dylib loading"
        );
        sbpl!(sb, "(allow file-read* (subpath \"{p}\"))");
        sbpl!(sb, "(allow file-map-executable (subpath \"{p}\"))");
        // DOTNET_ROOT may be ~/.dotnet, whose writable CLI-state rule denies
        // process execution. Re-allow only the trusted host; the matching
        // write-deny is emitted later, by `emit_dotnet_exec_denies`.
        sbpl!(sb, "(allow process-exec (literal \"{p}/dotnet\"))");
        // `dotnet build` doesn't just run the top-level host — MSBuild forks
        // out-of-proc compiler workers straight out of the SDK install, e.g.
        // {p}/sdk/<ver>/Roslyn/bincore/csc and VBCSCompiler, plus apphost
        // templates copied out of {p}/sdk and {p}/shared. Without exec on
        // these subtrees, `dotnet build` gets past restore/host-launch and
        // then fails with "Operation not permitted" the moment MSBuild tries
        // to spawn csc. Scoped to sdk/shared (not the whole DOTNET_ROOT) so
        // CLI state files written directly under ~/.dotnet (telemetry
        // sentinel, tool manifests) keep their normal write access.
        for subdir in ["sdk", "shared"] {
            sbpl!(sb, "(allow process-exec (subpath \"{p}/{subdir}\"))");
        }
        sbpl!(sb);
    }
}

/// Keep every exec-allowed DOTNET_ROOT subtree read-only.
///
/// These paths are the only ones where cplt re-grants `process-exec` inside a
/// tree that is otherwise writable, so write access to them is a
/// write-then-exec primitive: drop a binary into `$DOTNET_ROOT/sdk` and run
/// it, bypassing the `allow_tmp_exec` / `allow_cache_exec` gates entirely.
///
/// Emitted AFTER `emit_user_allows` because SBPL is last-match-wins: a user
/// `allow.write` covering DOTNET_ROOT (e.g. `allow.write = ["~/.dotnet"]`, or
/// any parent of it) would otherwise override a write-deny emitted alongside
/// the exec allows and silently reopen the hole. Same rationale as
/// `emit_sensitive_project_denies`.
fn emit_dotnet_exec_denies(sb: &mut String, dotnet_root: Option<&Path>) {
    if let Some(dir) = dotnet_root {
        let p = dir.to_string_lossy();
        sbpl!(sb, ";; DOTNET_ROOT — exec-allowed paths stay read-only");
        sbpl!(sb, "(deny file-write* (literal \"{p}/dotnet\"))");
        for subdir in ["sdk", "shared"] {
            sbpl!(sb, "(deny file-write* (subpath \"{p}/{subdir}\"))");
        }
        sbpl!(sb);
    }
}

/// Write-deny every directory that lands on the user's `PATH` ahead of
/// `/usr/bin`.
///
/// A file written to one of these outlives the session: the user's next
/// unsandboxed `git`, `node` or `python` resolves through PATH and runs it.
/// `~/.cargo/bin` has been read-only for exactly this reason; these are the
/// rest of the class — `~/.bun/bin`, `~/.deno/bin`, `$PNPM_HOME`, and mise's
/// `shims/` and `installs/`.
///
/// Most of them are read-only by construction already, because
/// `HOME_TOOL_DIRS` grants write to the sibling cache instead of the parent
/// (that shape, unlike a deny, also holds on Landlock). Re-denying them here
/// is what survives a user `allow.write = ["~/.bun"]`. mise is the exception
/// that genuinely needs the deny: `shims/` and `installs/` sit inside the mise
/// data dir, which has to stay writable for the rest of mise's state.
///
/// Emitted AFTER `emit_user_allows` because SBPL is last-match-wins — same
/// rationale as `emit_host_persistence_denies`.
///
/// The cost is deliberate: `bun install -g`, `deno install`, `pnpm add -g`,
/// `mise use -g`, `mise install` and `mise upgrade` all fail inside the
/// sandbox, and a repo
/// whose `mise.toml` pins a toolchain the host does not already have no longer
/// bootstraps. See docs/known-impacts.md.
///
/// macOS only. Landlock cannot deny a subpath inside an allowed tree, so on
/// Linux the mise pair is carried by the bubblewrap read-only overlay
/// (`policy::mise_ro_protect_paths`) and the rest by the `HOME_TOOL_DIRS`
/// shape; the `TopLevel` shape has no Landlock equivalent at all for a
/// relocated `XDG_DATA_HOME`. See docs/security.md.
fn emit_path_bin_denies(sb: &mut String, home_dir: &Path, extra_deny: &[PathBuf]) {
    sbpl!(sb, ";; PATH-resolved bin/shim dirs stay read-only");
    for dir in path_bin_dirs(home_dir) {
        match dir {
            PathBinDir::Subtree(path) => {
                if validate_sbpl_path(&path).is_err() {
                    continue;
                }
                let p = path.display();
                sbpl!(sb, "(deny file-write* (subpath \"{p}\"))");
            }
            PathBinDir::TopLevel(path) => {
                if validate_sbpl_path(&path).is_err() {
                    continue;
                }
                let p = path.display();
                sbpl!(sb, "(deny file-write* (subpath \"{p}\"))");
                // Emitted after the user's `--deny-path` rules, so a store
                // allow would reopen writes under one that overlaps it (#597).
                // `path_bin_dirs` names both pnpm homes whether or not they
                // exist, so only warn about a store that is there.
                for store in ["store", "package-manager-store"] {
                    let store = path.join(store);
                    let warn = store.exists();
                    reallow_below_user_denies(sb, extra_deny, "pnpm store", "write", &store, warn);
                }
                sbpl!(sb, "(deny process-exec (subpath \"{p}\"))");
                sbpl!(
                    sb,
                    "(allow process-exec (subpath \"{p}/package-manager-store\"))"
                );
            }
        }
    }
    sbpl!(sb);
}

/// `sandbox.readonly_host_tool_paths`: subtrees of writable tool dirs that
/// host tools run or obey (pre-commit envs, .NET global tools, NuGet config
/// and plugins). Emitted after the tool-dir grants, so the deny wins.
fn emit_host_tool_ro_overlays(sb: &mut String, config: &SandboxConfig) {
    let paths = host_tool_ro_overlays(config.home_dir, config.readonly_host_tool_paths);
    if paths.is_empty() {
        return;
    }
    sbpl!(
        sb,
        ";; sandbox.readonly_host_tool_paths: host-run tool paths stay read-only"
    );
    for path in paths {
        if validate_sbpl_path(&path).is_ok() {
            sbpl!(sb, "(deny file-write* (subpath \"{}\"))", path.display());
        }
    }
    sbpl!(sb);
}

/// cplt's own PATH shims stay read-only (#514).
///
/// A shim is what the user's next `copilot` runs, outside any sandbox; an agent
/// that rewrites its shim escapes at the next launch. Nothing grants
/// `~/.local/share/cplt` write by default, so this is what survives an
/// `allow.write` on an ancestor. The ancestors inside such a grant are pinned
/// against rename, or `mv cplt cplt.old && mkdir -p cplt/bin` would put a
/// fresh, writable directory where PATH looks.
///
/// Emitted only when the directory exists: a user who never opted in gets a
/// profile byte-identical to one without this feature. Emitted AFTER
/// `emit_user_allows`, like `emit_path_bin_denies`, because SBPL is
/// last-match-wins.
fn emit_shim_dir_denies(sb: &mut String, config: &SandboxConfig) {
    let named = crate::shim::dir(config.home_dir);
    if !named.is_dir() {
        return;
    }
    let target = resolved(named.clone());
    sbpl!(
        sb,
        ";; cplt PATH shims — read-only, and their ancestors keep their names"
    );
    for p in spellings(&named, &target) {
        if validate_sbpl_path(Path::new(&p)).is_ok() {
            sbpl!(sb, "(deny file-write* (subpath \"{p}\"))");
        }
    }
    let mut pins = super::home_config_target_pins(config, &[target]);
    pins.sort();
    pins.dedup();
    for dir in pins {
        let d = dir.display();
        sbpl!(sb, "(deny file-write-unlink (literal \"{d}\"))");
    }
    sbpl!(sb);
}

/// Allow reading and loading shared libraries from an Electron app bundle.
/// Needed when Copilot CLI uses VS Code's (or similar editor's) Electron as its
/// Node.js runtime — dyld must load `Electron Framework.framework` from within
/// the `.app/Contents` directory.
fn emit_electron_app(sb: &mut String, electron_app: Option<&Path>) {
    if let Some(dir) = electron_app {
        let p = dir.to_string_lossy();
        sbpl!(
            sb,
            ";; Electron app bundle (VS Code runtime for Copilot CLI)"
        );
        sbpl!(sb, "(allow file-read* (subpath \"{p}\"))");
        sbpl!(sb, "(allow file-map-executable (subpath \"{p}\"))");
        sbpl!(sb);
    }
}

fn emit_system_files(sb: &mut String) {
    sbpl!(sb, ";; System config (specific files)");
    for path in SYSTEM_READ_FILES {
        if path.contains('/') && !path.ends_with('/') {
            // Could be a file or directory — use subpath for dirs like /private/etc/ssl
            if path.ends_with("ssl") {
                sbpl!(sb, "(allow file-read* (subpath \"{path}\"))");
            } else {
                sbpl!(sb, "(allow file-read* (literal \"{path}\"))");
            }
        } else {
            sbpl!(sb, "(allow file-read* (literal \"{path}\"))");
        }
    }
    sbpl!(sb);
}

#[allow(clippy::too_many_arguments)]
fn emit_temp_rules(
    sb: &mut String,
    allow_tmp_exec: bool,
    allow_jvm_attach: bool,
    allow_msbuild: bool,
    scratch_dir: Option<&Path>,
    allow_chromium_runtime: bool,
    playwright_socket_dir: Option<&Path>,
    user_dirs: Option<&[String]>,
) {
    sbpl!(sb, ";; Temp directories");
    sbpl!(sb, "(allow file-read* (subpath \"/private/tmp\"))");
    sbpl!(sb, "(allow file-write* (subpath \"/private/tmp\"))");
    // sandbox.strict_macos_reads: only this user's temp and cache dirs, not
    // the per-user state dir (`0/`) or the rest of /private/var/folders.
    if let Some(dirs) = user_dirs {
        for dir in dirs {
            sbpl!(sb, "(allow file-read* (subpath \"{dir}\"))");
            sbpl!(sb, "(allow file-write* (subpath \"{dir}\"))");
        }
    } else {
        sbpl!(sb, "(allow file-read* (subpath \"/private/var/folders\"))");
        sbpl!(sb, "(allow file-write* (subpath \"/private/var/folders\"))");
    }
    if let Some(socket_dir) = playwright_socket_dir {
        let socket_path = socket_dir.to_string_lossy();
        // SECURITY: this grants only AF_UNIX operations below the one random,
        // cplt-owned directory validated before profile generation. The
        // existing /private/tmp file rules are sufficient; no temp execution
        // or additional file permission accompanies this capability.
        sbpl!(sb, ";; Per-session Playwright control sockets");
        sbpl!(
            sb,
            "(allow network-bind (local unix-socket (subpath \"{socket_path}\")))"
        );
        sbpl!(
            sb,
            "(allow network-inbound (local unix-socket (subpath \"{socket_path}\")))"
        );
        sbpl!(
            sb,
            "(allow network-outbound (remote unix-socket (subpath \"{socket_path}\")))"
        );
        sbpl!(sb);
    }
    if allow_chromium_runtime {
        // Chrome's ProcessSingleton binds a Unix socket in the macOS user temp dir
        // to prevent multiple Chrome instances sharing the same profile directory.
        // Three operations are required (same pattern as the JVM attach rules below):
        //   - network-bind:    Chrome creates the socket on first launch
        //   - network-inbound: Chrome accepts "already running" probes
        //   - network-outbound: a second Chrome instance connects to check the first
        //
        // Path follows Chrome for Testing's bundle ID convention:
        //   /private/var/folders/.../T/com.google.chrome.for.testing.<random>/SingletonSocket
        //
        // SECURITY: regex is anchored with ^ and $ to the exact bundle-ID prefix
        // and filename. Path segments use [^/]+ (not .+) to prevent matching across
        // directory boundaries, matching the known macOS 2-segment var/folders layout.
        for op in &[
            r#"(allow network-bind (local unix-socket (regex #"^/private/var/folders/[^/]+/[^/]+/T/com\.google\.chrome\.for\.testing\.[^/]+/SingletonSocket$")))"#,
            r#"(allow network-inbound (local unix-socket (regex #"^/private/var/folders/[^/]+/[^/]+/T/com\.google\.chrome\.for\.testing\.[^/]+/SingletonSocket$")))"#,
            r#"(allow network-outbound (remote unix-socket (regex #"^/private/var/folders/[^/]+/[^/]+/T/com\.google\.chrome\.for\.testing\.[^/]+/SingletonSocket$")))"#,
        ] {
            sbpl!(sb, "{op}");
        }
        sbpl!(sb);
    }
    if allow_jvm_attach {
        // Allow Unix domain socket operations for JVM Attach API.
        //
        // ByteBuddy/MockK uses VirtualMachine.attach() which:
        //   1. Creates .attach_pid<PID> trigger file (covered by file-write* above)
        //   2. Sends SIGQUIT to target JVM (covered by signal same-sandbox)
        //   3. Target binds a unix socket at .java_pid<PID>.tmp, renames to .java_pid<PID>
        //   4. Attacher connects to the socket, loads agent
        //
        // All three socket operations are required:
        //   - network-bind:    target creates the socket
        //   - network-inbound: target accepts the connection
        //   - network-outbound: attacher connects to the socket
        //
        // On macOS, the JDK uses confstr(_CS_DARWIN_USER_TEMP_DIR) — NOT java.io.tmpdir —
        // so sockets appear at /var/folders/<xx>/<hash>/T/.java_pid<PID> rather than /tmp.
        // We allow both paths for compatibility with older JDKs that use /tmp.
        //
        // SECURITY: regex-restricted to .java_pid pattern only — a broad
        // (subpath "/private/tmp") would expose SSH_AUTH_SOCK which lives at
        // /private/tmp/com.apple.launchd.*/Listeners on macOS.
        //
        // Note: SBPL regex does not reliably support POSIX character classes like
        // [a-z0-9]{2} in network operations, so we use .+ for the hash directories.
        for op in &[
            r#"(allow network-bind (local unix-socket (regex #"^/private/tmp/\.java_pid")))"#,
            r#"(allow network-inbound (local unix-socket (regex #"^/private/tmp/\.java_pid")))"#,
            r#"(allow network-outbound (remote unix-socket (regex #"^/private/tmp/\.java_pid")))"#,
            r#"(allow network-bind (local unix-socket (regex #"^/private/var/folders/.+/T/\.java_pid")))"#,
            r#"(allow network-inbound (local unix-socket (regex #"^/private/var/folders/.+/T/\.java_pid")))"#,
            r#"(allow network-outbound (remote unix-socket (regex #"^/private/var/folders/.+/T/\.java_pid")))"#,
        ] {
            sbpl!(sb, "{op}");
        }
    }
    if allow_msbuild {
        // Allow Unix domain socket operations for MSBuild worker-node IPC.
        //
        // `dotnet build` forks out-of-proc worker nodes that communicate with
        // the client over a Unix domain socket at /private/tmp/MSBuild<pid>
        // (see NamedPipeUtil.GetPlatformSpecificPipeName in the MSBuild source).
        //
        // This is NOT the persistent MSBuild Server: that feature uses a
        // differently-named socket, /private/tmp/MSBuildServer-<hash> (see
        // MSBuild-Server.md's "pipe name convention"), which the regex below
        // does not match and which therefore remains blocked. Reuse of a
        // persistent server — including one started outside this sandbox — is
        // additionally disabled by setting DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER=1
        // (see sandbox_env.rs), so `dotnet build` never attempts to create or
        // connect to that server pipe in the first place.
        //
        // All three socket operations are required (same pattern as JVM attach):
        //   - network-bind:    the worker node creates the socket
        //   - network-inbound: the worker node accepts client connections
        //   - network-outbound: the client connects to the socket
        //
        // SECURITY: regex is anchored with ^ and $ to the exact MSBuild<pid>
        // filename directly under /private/tmp — this does not grant broad
        // /private/tmp socket access (SSH_AUTH_SOCK etc. remain unaffected).
        for op in &[
            r#"(allow network-bind (local unix-socket (regex #"^/private/tmp/MSBuild[0-9]+$")))"#,
            r#"(allow network-inbound (local unix-socket (regex #"^/private/tmp/MSBuild[0-9]+$")))"#,
            r#"(allow network-outbound (remote unix-socket (regex #"^/private/tmp/MSBuild[0-9]+$")))"#,
        ] {
            sbpl!(sb, "{op}");
        }
    }
    if !allow_tmp_exec {
        // Deny direct execution and dlopen from writable temp dirs.
        // Prevents write-then-exec attacks (drop binary → execute it).
        // Limitation: does NOT block interpreter-based exec (e.g. `bash /tmp/evil.sh`,
        // `node /tmp/evil.js`) because the exec target is the interpreter, not the script.
        sbpl!(sb, "(deny process-exec (subpath \"/private/tmp\"))");
        sbpl!(sb, "(deny file-map-executable (subpath \"/private/tmp\"))");
        sbpl!(sb, "(deny process-exec (subpath \"/private/var/folders\"))");
        sbpl!(
            sb,
            "(deny file-map-executable (subpath \"/private/var/folders\"))"
        );
    }
    sbpl!(sb);

    // Per-session scratch directory — write+exec for tools that compile-then-execute
    if let Some(scratch) = scratch_dir {
        let scratch_path = scratch.to_string_lossy();
        sbpl!(sb, ";; Per-session scratch directory (TMPDIR redirect)");
        sbpl!(sb, "(allow file-read* (subpath \"{scratch_path}\"))");
        sbpl!(sb, "(allow file-write* (subpath \"{scratch_path}\"))");
        sbpl!(sb, "(allow process-exec (subpath \"{scratch_path}\"))");
        sbpl!(
            sb,
            "(allow file-map-executable (subpath \"{scratch_path}\"))"
        );
        // Allow Unix domain sockets in scratch dir (build daemons may create them here)
        sbpl!(
            sb,
            "(allow network-bind (local unix-socket (subpath \"{scratch_path}\")))"
        );
        sbpl!(
            sb,
            "(allow network-inbound (local unix-socket (subpath \"{scratch_path}\")))"
        );
        sbpl!(
            sb,
            "(allow network-outbound (remote unix-socket (subpath \"{scratch_path}\")))"
        );
        sbpl!(sb);
    }
}

fn emit_user_allows(
    sb: &mut String,
    extra_read: &[PathBuf],
    extra_write: &[PathBuf],
    extra_exec: &[PathBuf],
    literal_write: &[PathBuf],
) {
    if !extra_read.is_empty() || !extra_write.is_empty() || !extra_exec.is_empty() {
        sbpl!(sb, ";; User-specified allows");
        for path in extra_read {
            let p = path.to_string_lossy();
            sbpl!(sb, "(allow file-read* (subpath \"{p}\"))");
        }
        for path in extra_write {
            let p = path.to_string_lossy();
            if literal_write.contains(path) {
                sbpl!(sb, "(allow file-read* file-write* (literal \"{p}\"))");
                continue;
            }
            sbpl!(sb, "(allow file-read* (subpath \"{p}\"))");
            sbpl!(sb, "(allow file-write* (subpath \"{p}\"))");
        }
        // `process-exec` is granted profile-wide, so an exec grant needs the two
        // rights that are not: reading the binary and its interpreter, and
        // mapping the pages executable. The matching write-deny is emitted last,
        // by `emit_exec_write_denies`.
        for path in extra_exec {
            let p = path.to_string_lossy();
            sbpl!(sb, "(allow file-read* (subpath \"{p}\"))");
            sbpl!(sb, "(allow file-map-executable (subpath \"{p}\"))");
        }
        sbpl!(sb);
    }
}

/// Keep every `allow.exec` tree read-only.
///
/// `sandbox::prepare` already refuses an exec grant that overlaps the project
/// dir or an `allow.write` grant, so this is the second line: nothing else in
/// the profile — a tool dir, a scratch path, an agent dir — may quietly make an
/// exec-granted tree writable either.
///
/// Emitted LAST, after every allow in the profile. SBPL is last-match-wins, so
/// a write-deny sitting next to its own allow is reopened by any later
/// `file-write*` allow that covers the same tree. That is exactly the bug #158
/// left behind, and the reason `emit_dotnet_exec_denies` is at the bottom of
/// `generate_profile` too, and `emit_toolchain_write_deny` follows every write
/// allow. Do not move this call.
fn emit_exec_write_denies(sb: &mut String, extra_exec: &[PathBuf]) {
    if extra_exec.is_empty() {
        return;
    }
    sbpl!(sb, ";; allow.exec trees stay read-only (write-then-exec)");
    for path in extra_exec {
        let p = path.to_string_lossy();
        sbpl!(sb, "(allow process-exec (subpath \"{p}\"))");
        sbpl!(sb, "(deny file-write* (subpath \"{p}\"))");
    }
    sbpl!(sb);
}

/// Keep every `allow.write` tree non-executable.
///
/// `process-exec` is granted profile-wide (`emit_process_rules`), so a user
/// write grant lands on a tree the kernel will already execute from: writable
/// plus executable, which is the binary-drop staging pair `validate_exec_grants`
/// refuses when an `allow.exec` grant creates it the other way round (#295).
/// `HOME_TOOL_DIRS` entries have carried the compensating deny since long
/// before `allow.write` existed; user grants never did (#243).
///
/// Emitted after every allow, for the reason `emit_exec_write_denies` spells
/// out: SBPL is last-match-wins.
///
/// Three exec grants are re-issued afterwards, but only where they fall inside
/// a granted tree — an unconditional re-allow would override the `/private/tmp`
/// exec deny for a project or scratch dir that lives there:
///
/// - the project directory and every `--repo-dir` root, which are writable and
///   executable by design, and which an `allow.write` on a parent (`~/Repos`)
///   would otherwise silently stop running their own build output;
/// - the scratch dir, which is write+exec by design;
/// - the [`EXEC_IN_WRITABLE`] trees, which were already write+execute before
///   the grant. The deny exists to stop a grant *creating* that pair, not to
///   revoke a documented one;
/// - Copilot's default `pkg` directory, executable before the grant and still
///   write-denied after it by `emit_copilot_pkg_denies`.
///
/// Everything else loses execute: an `allow.write` covering `~/.cargo` or
/// `~/.rustup` makes a read-only tool tree writable, and that pair is new.
fn emit_user_write_exec_denies(
    sb: &mut String,
    home: &str,
    project_roots: &[String],
    extra_write: &[PathBuf],
    scratch_dir: Option<&Path>,
    copilot_pkg: &[String],
) {
    if extra_write.is_empty() {
        return;
    }
    sbpl!(
        sb,
        ";; allow.write trees stay non-executable (write-then-exec)"
    );
    for path in extra_write {
        let p = path.to_string_lossy();
        sbpl!(sb, "(deny process-exec (subpath \"{p}\"))");
    }
    let granted = |p: &Path| extra_write.iter().any(|w| p.starts_with(w));
    let mut carve_outs: Vec<PathBuf> = project_roots.iter().map(PathBuf::from).collect();
    carve_outs.extend(scratch_dir.map(Path::to_path_buf));
    carve_outs.extend(
        EXEC_IN_WRITABLE
            .iter()
            .filter(|e| e.macos)
            .map(|e| Path::new(home).join(e.path)),
    );
    carve_outs.extend(copilot_pkg.iter().map(PathBuf::from));
    for path in carve_outs.iter().filter(|p| granted(p)) {
        if validate_sbpl_path(path).is_err() {
            continue;
        }
        let p = path.display();
        sbpl!(sb, "(allow process-exec (subpath \"{p}\"))");
    }
    sbpl!(sb);
}

/// Keep the [`read_only_home_config`] files read-only, at `$HOME` and at the
/// target a dotfiles symlink resolves to.
///
/// The `$HOME` literal holds even when an overlapping path is writable (a
/// temporary HOME under `/private/var/folders`). The target is the half #524
/// added: SBPL matches the resolved path, so with `~/.gitconfig ->
/// <project>/gitconfig` only a rule naming the target stops the write, and it
/// has to come after the project and `allow.write` grants, hence the tail.
///
/// `config`, `ignore` and `attributes` in a linked `~/.config/git`, and the
/// target of a dangling `~/.gitconfig`, are denied even before they exist
/// ([`missing_home_config_link_targets`]): git on the host reads them once
/// they do.
///
/// The target's ancestors get `file-write-unlink`, for the reason
/// `emit_gitdir_denies` pins the gitdir's: a literal deny holds only while the
/// directories above it keep their names, and `mv git git.old && mkdir git`
/// would leave the link pointing at a fresh, writable file. Which ancestors,
/// and why the writable root itself is not one: `home_config_target_pins`.
fn emit_home_config_write_denies(sb: &mut String, config: &SandboxConfig, home: &str) {
    sbpl!(
        sb,
        ";; Home config files — read-only, at $HOME and link target"
    );
    for file in read_only_home_config() {
        sbpl!(sb, "(deny file-write* (literal \"{home}/{file}\"))");
    }
    // A target the profile cannot name is skipped here; `prepare` refuses to
    // launch when one sits in a writable tree (`validate_config_paths`).
    let targets: Vec<PathBuf> = home_config_link_targets(Path::new(home))
        .into_iter()
        .chain(missing_home_config_link_targets(Path::new(home)))
        .filter(|t| validate_sbpl_path(t).is_ok())
        .collect();
    for target in &targets {
        let t = target.display();
        sbpl!(sb, "(deny file-write* (literal \"{t}\"))");
    }
    let mut pins = super::home_config_target_pins(config, &targets);
    pins.sort();
    pins.dedup();
    for dir in pins {
        let d = dir.display();
        sbpl!(sb, "(deny file-write-unlink (literal \"{d}\"))");
    }
    sbpl!(sb);
}

/// Write denies for the host login and autostart paths a user `allow.write`
/// covers ([`super::host_persistence_protect_paths`]). `subpath` matches a file
/// exactly and a directory with everything under it.
fn emit_host_login_write_denies(sb: &mut String, config: &SandboxConfig) {
    let paths: Vec<PathBuf> = super::host_persistence_protect_paths(config)
        .into_iter()
        .filter(|p| validate_sbpl_path(p).is_ok())
        .collect();
    if paths.is_empty() {
        return;
    }
    sbpl!(
        sb,
        ";; Host login and autostart files stay read-only under allow.write"
    );
    let exempt = super::host_persistence_exempt(config);
    for p in paths {
        // An explicit grant inside the entry keeps its own subtree writable.
        let keep: Vec<String> = exempt
            .iter()
            .filter(|(_, e)| *e == p)
            .filter(|(g, _)| validate_sbpl_path(g).is_ok())
            .map(|(g, _)| format!(" (require-not (subpath \"{}\"))", g.display()))
            .collect();
        let p = p.display();
        if keep.is_empty() {
            sbpl!(sb, "(deny file-write* (subpath \"{p}\"))");
        } else {
            let keep = keep.concat();
            sbpl!(
                sb,
                "(deny file-write* (require-all (subpath \"{p}\"){keep}))"
            );
        }
    }
    for dir in super::host_persistence_zsh_dirs(config) {
        let d = escape_regex(&dir.to_string_lossy());
        sbpl!(
            sb,
            "(deny file-write* (regex #\"^{d}/\\.(zshrc|zprofile|zshenv|zlogin|zlogout)\\.zwc$\"))"
        );
        sbpl!(sb, "(deny file-write* (regex #\"^{d}/\\.zcompdump\"))");
    }
    // Rename pins (#923 pattern): moving an ancestor aside would leave the
    // entry recreatable under a fresh tree the denies do not name.
    for dir in super::host_persistence_pin_dirs(config) {
        if validate_sbpl_path(&dir).is_ok() {
            let d = dir.display();
            sbpl!(sb, "(deny file-write-unlink (literal \"{d}\"))");
        }
    }
    sbpl!(sb);
}

/// Where an OpenCode v2 session's file grants go: after the home grants and
/// before every deny, so each deny still wins over them.
pub const V2_GRANTS: &str = ";; OpenCode v2 grants (#710)";

/// Overridable credential files under `$HOME`: [`DENIED_HOME_SUBPATHS`] plus,
/// when `protect_pnpm_config` is on, the pnpm token files SBPL can name.
fn overridable_credential_files(home: &Path, protect_pnpm_config: bool) -> Vec<String> {
    let pnpm_files = if protect_pnpm_config {
        pnpm_credential_files(home)
    } else {
        Vec::new()
    };
    DENIED_HOME_SUBPATHS
        .iter()
        .map(|f| (*f).to_string())
        .chain(
            pnpm_files
                .into_iter()
                .filter(|p| validate_sbpl_path(p).is_ok())
                .map(|p| p.to_string_lossy().into_owned()),
        )
        .collect()
}

/// Overridable credential files that `extra_read` explicitly re-allows.
/// A file an overlapping `--deny-path` covers is left out, so the deny wins
/// as it does on Linux (#1222).
fn registry_config_overrides(
    home: &str,
    extra_read: &[PathBuf],
    extra_deny: &[PathBuf],
    protect_pnpm_config: bool,
) -> Vec<String> {
    let home_path = Path::new(home);
    overridable_credential_files(home_path, protect_pnpm_config)
        .into_iter()
        .filter(|file| {
            let full_path = resolved(home_path.join(file));
            extra_read.iter().any(|p| p == &full_path)
                && !extra_deny.iter().any(|d| full_path.starts_with(d))
        })
        .collect()
}

fn emit_deny_rules(sb: &mut String, config: &SandboxConfig, home: &str) {
    if config.strict_macos_reads {
        sbpl!(
            sb,
            ";; Non-dev cache dirs denied after user grants (strict_macos_reads)"
        );
        emit_cache_denies(sb, home, true);
        sbpl!(sb);
    }
    // Sensitive directories — DENY (after allows, so these override)
    //
    // Each deny names both spellings (`home_spellings`): SBPL checks the
    // resolved path, so a deny on `~/.ssh` alone does nothing once `~/.ssh` is
    // a symlink, and a grant covering the target would expose the keys.
    //
    // Each entry is resolved once, for the warning, the denies and the pins.
    let spell = |rel: &str, warn: bool| {
        let named = Path::new(home).join(rel);
        let target = crate::config::canonicalize_deepest(&named);
        if warn {
            warn_unnameable_target(rel, &named, &target);
        }
        spellings(&named, &target)
    };
    // cplt's resolved state root (`$XDG_CONFIG_HOME/cplt`, #830) next to the
    // legacy `~/.config/cplt` entry; an absolute path survives `home.join`.
    // Denied even when this launch pinned state to the legacy dir.
    let state = crate::sandbox::xdg_state_dir(Path::new(home));
    let dirs: Vec<Vec<String>> = DENIED_DOTFILES
        .iter()
        .map(|d| spell(d, true))
        .chain(state.map(|s| spell(&s.to_string_lossy(), false)))
        // The passwd home's state dir when `$HOME` is elsewhere (#1095).
        .chain(
            crate::sandbox::passwd_state_dir(Path::new(home))
                .map(|s| spell(&s.to_string_lossy(), false)),
        )
        .collect();
    // Hard-denied files, then the credential files inside allowed tool dirs
    // (the latter overridable with --allow-read, so no warning).
    // `sandbox.protect_pnpm_config` adds pnpm's token files, absolute paths
    // (`$HOME.join` keeps them as they are), overridable like the subpaths.
    let overridable = overridable_credential_files(config.home_dir, config.protect_pnpm_config);
    let files: Vec<Vec<String>> = DENIED_FILES
        .iter()
        .map(|f| spell(f, true))
        .chain(overridable.iter().map(|f| spell(f, false)))
        .collect();
    sbpl!(sb, ";; Sensitive directories — DENIED");
    for p in dirs.iter().flatten() {
        sbpl!(sb, "(deny file-read* (subpath \"{p}\"))");
        sbpl!(sb, "(deny file-write* (subpath \"{p}\"))");
    }
    for p in files.iter().flatten() {
        sbpl!(sb, "(deny file-read* (literal \"{p}\"))");
        sbpl!(sb, "(deny file-write* (literal \"{p}\"))");
    }
    // clonefile(2) on a directory authorises only the top directory, not the
    // files inside it, so a read-denied file under a readable directory would
    // ride along. File clones stay allowed (they check read on the source), and
    // copyfile/`cp -c -R` fall back to per-file clones when this refuses.
    sbpl!(sb, "(deny file-clone (vnode-type DIRECTORY))");
    // Package managers clone whole directories out of their caches (bun's
    // default backend has no fallback), so re-allow directory clones whose
    // source is one of those caches. They hold downloaded packages, never a
    // read-denied path (`clone_cache_dirs_hold_no_denied_path` pins that).
    // A user `--deny-path` inside (or around) a cache must not be copied out by
    // a clone of the whole cache, so such a cache gets no allow, and says so.
    let mut linked: std::collections::BTreeMap<PathBuf, Vec<&str>> =
        std::collections::BTreeMap::default();
    for rel in CLONE_CACHE_DIRS {
        let spellings = match clone_cache_spellings(home, rel) {
            Ok(s) => s,
            Err(link) => {
                linked.entry(link).or_default().push(rel);
                continue;
            }
        };
        if let Some(deny) = spellings
            .iter()
            .find_map(|p| overlapping_deny(config.extra_deny, Path::new(p)))
        {
            if clone_cache_exists(home, rel) {
                crate::ui::warn(&format!(
                    "Directory clones out of ~/{rel} are not allowed because of --deny-path {}.",
                    deny.display()
                ));
            }
            continue;
        }
        for p in spellings {
            sbpl!(
                sb,
                "(allow file-clone (require-all (vnode-type DIRECTORY) (subpath \"{p}\")))"
            );
        }
    }
    for (link, rels) in &linked {
        let names: Vec<String> = rels.iter().map(|r| format!("~/{r}")).collect();
        crate::ui::warn(&format!(
            "{} is a symlink, so package managers cannot clone directories out of {}. \
             Remove the symlink (bun: or use `bun install --backend copyfile`); \
             other tools fall back to per-file copies.",
            link.display(),
            names.join(", ")
        ));
    }
    // `bsd.sb` allows `file-read-metadata` everywhere, and that named operation
    // outranks the `file-read*` deny above, so a denied `~/.npmrc` still stats
    // as present. yarn 1 checks existence before it reads every npmrc on the
    // way from the project up to `/`, then aborts on the EPERM — and a project
    // under `$HOME` walks past `~/.npmrc`, where the `NPM_CONFIG_USERCONFIG`
    // redirect cannot reach. Hiding the file's metadata makes it look absent.
    for p in spell(".npmrc", false) {
        sbpl!(
            sb,
            "(deny file-read-metadata file-test-existence (literal \"{p}\"))"
        );
    }
    // `sandbox.protect_pnpm_config`: the dir stays read-only under a project or
    // `allow.write` grant that covers it too, and its ancestors in such a grant
    // keep their names (the pins below), so it cannot be moved aside.
    let mut targets: Vec<PathBuf> = Vec::new();
    if config.protect_pnpm_config {
        for dir in pnpm_config_dirs(config.home_dir) {
            let target = crate::config::canonicalize_deepest(&dir);
            for p in spellings(&dir, &target) {
                if validate_sbpl_path(Path::new(&p)).is_ok() {
                    sbpl!(sb, "(deny file-write* (subpath \"{p}\"))");
                }
            }
            targets.push(target);
        }
    }
    targets.extend(
        dirs.iter()
            .chain(&files)
            .filter_map(|s| s.get(1).map(PathBuf::from)),
    );
    for dir in gradle_daemon_dirs(config.home_dir) {
        let target = crate::config::canonicalize_deepest(&dir);
        for p in std::collections::BTreeSet::from([&dir, &target]) {
            if validate_sbpl_path(p).is_err() {
                crate::ui::warn(&format!(
                    "The macOS sandbox profile cannot name {} (it contains one of \" ( ) ; \\), \
                     so a grant covering it also covers Gradle's daemon state. Rename the directory.",
                    p.display()
                ));
                continue;
            }
            let p = p.display();
            sbpl!(sb, "(deny file-read* (subpath \"{p}\"))");
            sbpl!(sb, "(deny file-write* (subpath \"{p}\"))");
        }
        targets.push(target);
    }
    // And HOME itself when it lies inside a writable tree: `~/.ssh` is denied
    // whether or not it exists, so pin every ancestor of it, HOME included.
    targets.push(crate::config::canonicalize_deepest(Path::new(config.home_dir)).join(".ssh"));
    // cplt's state dir keeps its path: under `allow.write ~` a renamed or
    // re-linked `~/.config` would carry `managed.d` out from under its deny, or
    // point the next launch at a planted one. Pins appear only inside a
    // writable tree, so a launch without such a grant gets the same profile.
    // Every name on the way counts, in both spellings: the `$HOME` hops
    // (`~/.config`) and each symlink hop. Unlink covers rename and removal of
    // the name; create covers a new dir or link moved or made in its place.
    // An unnameable entry refuses the launch earlier (`keep_cplt_state_out_of_grants`).
    emit_resolved_deny_pins(sb, config, &targets);
    let chain = super::state_chain_pins(config);
    if !chain.is_empty() {
        sbpl!(
            sb,
            ";; Path to cplt's state dir — no rename, unlink or re-create"
        );
    }
    for d in chain {
        if validate_sbpl_path(&d).is_ok() {
            let d = d.display();
            sbpl!(sb, "(deny file-write-unlink (literal \"{d}\"))");
            sbpl!(sb, "(deny file-write-create (literal \"{d}\"))");
        }
    }
    for path in config.extra_deny {
        let p = path.to_string_lossy();
        sbpl!(sb, "(deny file-read* (subpath \"{p}\"))");
        sbpl!(sb, "(deny file-write* (subpath \"{p}\"))");
    }
    sbpl!(sb);
}

/// Pin the names of the directories above each resolved credential target
/// that sits inside a writable tree.
///
/// A deny at the target holds only while its path still leads there. With a
/// stow layout (`~/.ssh -> ~/dotfiles/ssh/.ssh`) and the dotfiles repo as the
/// project, `mv ssh ssh2 && cat ssh2/.ssh/id_ed25519` would read the key. The
/// ancestors are the ones [`emit_home_config_write_denies`] pins for the git
/// config targets, from the same `home_config_target_pins`: every directory
/// strictly inside the outermost writable tree holding the target, the tree
/// root left alone. The target itself needs no pin; its `file-write*` deny
/// covers the unlink.
fn emit_resolved_deny_pins(sb: &mut String, config: &SandboxConfig, targets: &[PathBuf]) {
    let mut pins = super::home_config_target_pins(config, targets);
    pins.sort();
    pins.dedup();
    if pins.is_empty() {
        return;
    }
    sbpl!(
        sb,
        ";; Ancestors of resolved credential targets — no rename"
    );
    for d in pins {
        sbpl!(sb, "(deny file-write-unlink (literal \"{}\"))", d.display());
    }
}

/// Warn when `~/{rel}` resolves somewhere the profile cannot name: the deny
/// is then emitted only at the `$HOME` spelling, which the kernel never
/// checks, so a grant covering the target exposes the credential.
fn warn_unnameable_target(rel: &str, named: &Path, target: &Path) {
    if target != named && validate_sbpl_path(target).is_err() {
        let t = target.display();
        crate::ui::warn(&format!(
            "~/{rel} resolves to {t}, which the macOS sandbox profile cannot name \
             (it contains one of \" ( ) ; \\). The credential deny holds only at ~/{rel}, \
             so any grant covering {t} leaves it readable. Rename the target."
        ));
    }
}

/// Resolve symlinks in a path built from `$HOME`, falling back to the path
/// itself when it does not exist.
///
/// `extra_read` / `extra_write` entries are already canonicalized (`--allow-read`
/// through `canonicalize_paths`, config `allow.read` through
/// `resolve_config_path`), so any comparison against a path we construct from
/// `$HOME` must resolve that side too. Without it a dotfile-managed home — where
/// `~/.npmrc` is a symlink into `~/dotfiles` — never matches, and the user's
/// explicit grant is silently dropped.
fn resolved(path: PathBuf) -> PathBuf {
    std::fs::canonicalize(&path).unwrap_or(path)
}

/// `{home}/{rel}`, plus its resolved path when a symlink on the way leads
/// somewhere else.
///
/// SBPL checks a path filter against the resolved path only; a rule naming the
/// link spelling matches nothing once a symlink sits on the way, whichever
/// spelling the process opened (`sbpl_path_filters_match_the_resolved_path_only`
/// in `tests/integration.rs`). The `$HOME` spelling is kept because it is the
/// one that applies when nothing is linked, and the output is then unchanged.
///
/// Resolved as deep as the path exists, so a file not created yet under a
/// linked directory (`~/.config -> ~/dotfiles/config`, or a symlinked tool
/// dir granted at its target, #523) is covered where it will land.
///
/// ponytail: a target containing a character `validate_sbpl_path` rejects is
/// left out, so a deny on it falls back to the inert link spelling
/// (`warn_unnameable_target` says so at launch). Escaping SBPL strings would
/// close it.
fn home_spellings(home: &str, rel: &str) -> Vec<String> {
    let named = Path::new(home).join(rel);
    spellings(&named, &crate::config::canonicalize_deepest(&named))
}

/// Spellings for a directory-clone allow on a `CLONE_CACHE_DIRS` entry.
///
/// Never a resolved symlink target: these caches sit in agent-writable dirs, so
/// a session could point one at a dir holding read-denied files and have the
/// next launch allow cloning it. A symlink anywhere between `$HOME` and the
/// cache gets no allow at all. The canonical `$HOME` spelling is kept, since
/// `$HOME` itself is not the agent's to move.
/// A cache that is not there has nothing to clone, so dropping its allow needs no warning.
fn clone_cache_exists(home: &str, rel: &str) -> bool {
    std::fs::symlink_metadata(Path::new(home).join(rel)).is_ok()
}

fn clone_cache_spellings(home: &str, rel: &str) -> Result<Vec<String>, PathBuf> {
    let mut walk = PathBuf::from(home);
    for part in Path::new(rel).components() {
        walk.push(part);
        match std::fs::symlink_metadata(&walk) {
            Ok(m) if m.file_type().is_symlink() => return Err(walk),
            Ok(_) => {}
            Err(_) => break,
        }
    }
    let named = Path::new(home).join(rel);
    let mut out = vec![named.clone()];
    if let Ok(h) = std::fs::canonicalize(home) {
        out.push(h.join(rel));
    }
    out.dedup();
    Ok(out
        .into_iter()
        .filter(|p| validate_sbpl_path(p).is_ok())
        .map(|p| p.to_string_lossy().into_owned())
        .collect())
}

/// [`home_spellings`] for a path already resolved.
fn spellings(named: &Path, target: &Path) -> Vec<String> {
    let mut out = vec![named.to_string_lossy().into_owned()];
    if target != named && validate_sbpl_path(target).is_ok() {
        out.push(target.to_string_lossy().into_owned());
    }
    out
}

/// Re-allow credential files from `DENIED_HOME_SUBPATHS` when the user
/// explicitly opts in via `--allow-read` or `allow.read` in config.toml.
///
/// Emitted AFTER `emit_deny_rules` so SBPL last-match-wins re-allows the file.
/// Only matches exact paths from `DENIED_HOME_SUBPATHS` — hard denies
/// (DENIED_FILES, DENIED_DOTFILES) cannot be overridden this way.
///
/// The re-allow names both spellings, like the deny it overrides: SBPL checks
/// the resolved path, so when the file is a symlink only the resolved literal
/// takes effect, and it has to come after the resolved deny.
fn emit_registry_config_overrides(
    sb: &mut String,
    home: &str,
    extra_read: &[PathBuf],
    extra_deny: &[PathBuf],
    protect_pnpm_config: bool,
) {
    let overrides = registry_config_overrides(home, extra_read, extra_deny, protect_pnpm_config);
    if !overrides.is_empty() {
        sbpl!(
            sb,
            ";; User-overridden registry config files (--allow-read)"
        );
        for p in overrides.iter().flat_map(|file| home_spellings(home, file)) {
            sbpl!(sb, "(allow file-read* (literal \"{p}\"))");
            // Undoes the `~/.npmrc` metadata deny, which `file-read*` alone
            // does not override. Harmless for the others: they are granted.
            sbpl!(
                sb,
                "(allow file-read-metadata file-test-existence (literal \"{p}\"))"
            );
        }
        sbpl!(sb);
    }
}

/// Every spelling of `path` that needs a re-allow, when it names a path *inside*
/// a [`DENIED_DOTFILES`] directory. Empty when it does not.
///
/// A grant naming the directory itself is not an override — `sandbox::prepare`
/// refuses it outright (#291), and honouring it here would reopen a whole
/// credential directory on the strength of one config line.
fn denied_dotfile_override_paths(home: &Path, path: &Path) -> Vec<String> {
    for &dotfile in DENIED_DOTFILES {
        let denied_dir = home.join(dotfile);
        // Resolved as the deny is, so an entry not created yet under a linked
        // `~/.config` still lines up with the deny at its target.
        let resolved_dir = crate::config::canonicalize_deepest(&denied_dir);
        let Ok(rel) = path.strip_prefix(&resolved_dir) else {
            continue;
        };
        if rel.as_os_str().is_empty() {
            return Vec::new();
        }
        let mut forms = vec![path.to_string_lossy().into_owned()];
        // When `~/<dotfile>` is itself a symlink the deny names both
        // spellings. SBPL checks the resolved one, which `path` already is;
        // the `$HOME` form is kept so the pair lines up with the deny.
        if resolved_dir != denied_dir {
            forms.push(denied_dir.join(rel).to_string_lossy().into_owned());
        }
        return forms;
    }
    Vec::new()
}

/// Keep a grant that names an SSH private key file itself working (#595).
///
/// The default `id_rsa`/`id_ed25519`/... deny comes after every user allow, so
/// without this `--allow-read ~/.ssh/id_ed25519`, accepted before #595, would
/// silently stop working. Only a grant whose last component is the key name
/// is honoured: a grant on a directory (`~/.ssh`, a repo) keeps the deny for
/// the keys inside it. An overlapping `--deny-path` still wins.
fn emit_named_ssh_key_grants(
    sb: &mut String,
    extra_read: &[PathBuf],
    extra_write: &[PathBuf],
    extra_deny: &[PathBuf],
) {
    let named_key = |p: &&PathBuf| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| SSH_PRIVATE_KEY_NAMES.contains(&n))
            && overlapping_deny(extra_deny, p).is_none()
            && validate_sbpl_path(p).is_ok()
    };
    for p in extra_read.iter().filter(named_key) {
        sbpl!(sb, "(allow file-read* (literal \"{}\"))", p.display());
    }
    for p in extra_write.iter().filter(named_key) {
        sbpl!(sb, "(allow file-read* (literal \"{}\"))", p.display());
        sbpl!(sb, "(allow file-write* (literal \"{}\"))", p.display());
    }
}

/// Re-allow specific files inside DENIED_DOTFILES directories when the user
/// has explicitly approved them via `allow.read` or `allow.write`.
///
/// DENIED_DOTFILES uses `(deny file-read* (subpath ...))` and the matching
/// `file-write*` deny, which block entire directories. When a user explicitly
/// approves a file inside one of these dirs, we emit a targeted
/// `(allow ... (literal ...))` AFTER the deny so SBPL last-match-wins grants
/// access to that specific file only.
///
/// A write grant gets read as well, matching [`emit_user_allows`]: a write
/// grant that cannot read the file it writes is not a usable grant. That is
/// what makes `~/.ssh/known_hosts` appendable, which stock `ssh` needs on a
/// first connection under the default `StrictHostKeyChecking`. Before this,
/// `emit_user_allows` emitted the write grant *before* `emit_deny_rules`, the
/// deny won, and the grant silently did nothing on macOS while working on
/// Linux — the same shape as #291, pointing the other way.
///
/// `allow.exec` is here for the same reason and needs the same two rights
/// `emit_user_allows` grants it: reading the binary and mapping it executable.
/// Without this it was emitted before the deny and lost to it, so
/// `allow.exec = ["~/.docker/cli-plugins"]` — a real layout, alongside
/// `~/.terraform.d/plugins` — worked on Linux and silently did not on macOS.
/// The write-deny `emit_exec_write_denies` puts at the tail of the profile
/// still applies, so an exec grant here does not become writable.
///
/// The re-allows use `subpath`, not `literal`. `literal` matches the directory
/// entry and nothing beneath it, so a grant on a subdirectory of a credential
/// dir — `~/.aws/sso/cache`, `~/.kube/cache` — was accepted, granted the whole
/// subtree by Landlock's `path_beneath`, and granted effectively nothing on
/// macOS. `subpath` matches a plain file exactly as `literal` did, so the
/// file case is unchanged and the directory case now means the same thing on
/// both backends: the subtree the user named.
///
/// A grant an explicit `--deny-path` covers (same path or an ancestor) is not
/// re-allowed. A deny strictly inside a grant keeps the grant and is repeated
/// right after it, as [`reallow_below_user_denies`] does, so last-match-wins
/// keeps the child closed. That matches Linux, where bubblewrap masks only the
/// denied path and the parent grant stands (#1222). Before, this re-allow came
/// after the user denies and beat them.
fn emit_denied_dotfile_overrides(
    sb: &mut String,
    home: &str,
    extra_read: &[PathBuf],
    extra_write: &[PathBuf],
    extra_exec: &[PathBuf],
    extra_deny: &[PathBuf],
) {
    let home_path = Path::new(home);
    let undenied = |p: &&PathBuf| !extra_deny.iter().any(|d| p.starts_with(d));
    // A path granted both ways is emitted once, from the write list.
    let read_only: Vec<String> = extra_read
        .iter()
        .filter(|p| !extra_write.contains(p) && !extra_exec.contains(p))
        .filter(undenied)
        .flat_map(|p| denied_dotfile_override_paths(home_path, p))
        .collect();
    let writable: Vec<String> = extra_write
        .iter()
        .filter(undenied)
        .flat_map(|p| denied_dotfile_override_paths(home_path, p))
        .collect();
    let executable: Vec<String> = extra_exec
        .iter()
        .filter(undenied)
        .flat_map(|p| denied_dotfile_override_paths(home_path, p))
        .collect();

    if read_only.is_empty() && writable.is_empty() && executable.is_empty() {
        return;
    }
    sbpl!(
        sb,
        ";; User-overridden paths in sensitive directories (allow.read / allow.write / allow.exec)"
    );
    for path in &read_only {
        sbpl!(sb, "(allow file-read* (subpath \"{path}\"))");
    }
    for path in &writable {
        sbpl!(sb, "(allow file-read* (subpath \"{path}\"))");
        sbpl!(sb, "(allow file-write* (subpath \"{path}\"))");
    }
    for path in &executable {
        sbpl!(sb, "(allow file-read* (subpath \"{path}\"))");
        sbpl!(sb, "(allow file-map-executable (subpath \"{path}\"))");
    }
    for d in
        denies_inside_dotfile_grants(home_path, extra_read, extra_write, extra_exec, extra_deny)
    {
        let d = d.to_string_lossy();
        sbpl!(sb, "(deny file-read* (subpath \"{d}\"))");
        sbpl!(sb, "(deny file-write* (subpath \"{d}\"))");
    }
    sbpl!(sb);
}

/// `--deny-path` entries strictly inside a credential-dir grant that
/// [`emit_denied_dotfile_overrides`] re-allows; they are repeated after it.
fn denies_inside_dotfile_grants<'a>(
    home: &Path,
    extra_read: &[PathBuf],
    extra_write: &[PathBuf],
    extra_exec: &[PathBuf],
    extra_deny: &'a [PathBuf],
) -> Vec<&'a PathBuf> {
    let granted: Vec<&PathBuf> = extra_read
        .iter()
        .chain(extra_write)
        .chain(extra_exec)
        .filter(|p| !extra_deny.iter().any(|d| p.starts_with(d)))
        .filter(|p| !denied_dotfile_override_paths(home, p).is_empty())
        .collect();
    extra_deny
        .iter()
        .filter(|d| granted.iter().any(|g| d.starts_with(g)))
        .collect()
}

/// The first explicit `--deny-path` that overlaps `root` in any direction:
/// `root` itself, a path *beneath* `root`, or an *ancestor* of `root`.
///
/// `Path::starts_with` compares whole path components, so `~/.dockerfoo` does
/// not overlap `~/.docker`, while `--deny-path /` (an ancestor of everything)
/// overlaps every root — both of which a string-prefix test would get wrong.
///
/// The opt-in grants (`--allow-gpg-signing`, `--allow-docker`) use this to
/// withhold a re-allow the user denied. The ancestor direction is the H-06
/// fix: `--allow-docker` re-allows `~/.config/containers` (which holds registry
/// `auth.json`), and a `--deny-path ~/.config` is an ancestor of it, which SBPL
/// last-match-wins would otherwise silently reopen for read.
pub(super) fn overlapping_deny<'a>(extra_deny: &'a [PathBuf], root: &Path) -> Option<&'a PathBuf> {
    extra_deny.iter().find(|deny| {
        let deny = deny.as_path();
        deny.starts_with(root) || root.starts_with(deny)
    })
}

/// [`overlapping_deny`] against every spelling of `~/{rel}` ([`home_spellings`]).
fn overlapping_home_deny<'a>(
    extra_deny: &'a [PathBuf],
    home: &str,
    rel: &str,
) -> Option<&'a PathBuf> {
    home_spellings(home, rel)
        .iter()
        .find_map(|p| overlapping_deny(extra_deny, Path::new(p)))
}

/// Where macOS and Homebrew keep the CA bundles TLS clients read. The Cellar
/// holds the real files behind Homebrew's symlinks, including each Python's
/// `certifi/cacert.pem` and `ca-certificates`' own bundle.
const SYSTEM_CA_DIRS: [&str; 5] = [
    "/private/etc/ssl",
    "/opt/homebrew/etc",
    "/usr/local/etc",
    "/opt/homebrew/Cellar",
    "/usr/local/Cellar",
];

/// The system CA directory a key-file extension deny on `root` would reach,
/// if any: `root` at or above it (`--allow-read /`), or inside it.
fn key_root_covers_system_ca(root: &str) -> Option<&'static str> {
    let root = Path::new(root);
    SYSTEM_CA_DIRS.into_iter().find(|ca| {
        let ca = Path::new(ca);
        ca.starts_with(root) || root.starts_with(ca)
    })
}

/// Withhold one opt-in re-allow because an explicit `--deny-path` overlaps it.
///
/// Emits an SBPL breadcrumb and warns the user: `main.rs` reports the grant as
/// active, so without this the user has no signal that their own `--deny-path`
/// just narrowed it.
fn withhold_reallow(sb: &mut String, grant: &str, reallow: &str, deny: &Path) {
    let deny = deny.display();
    crate::ui::warn(&format!(
        "{grant}: --deny-path {deny} overlaps {reallow}; leaving it denied, not re-allowing it"
    ));
    note_withheld(sb, grant, reallow, &deny);
}

fn note_withheld(sb: &mut String, grant: &str, reallow: &str, deny: &dyn std::fmt::Display) {
    sbpl!(
        sb,
        ";; {grant} re-allow withheld: --deny-path {deny} overlaps {reallow}"
    );
}

/// Emit `(allow file-{op}* (subpath root))` after the user's `--deny-path`
/// rules without reopening any of them (#597).
///
/// A deny at or above `root` withholds the allow ([`withhold_reallow`], or
/// only its breadcrumb when `warn` is false). A deny inside `root` keeps the
/// allow for the rest of the tree and repeats that deny right after it, read
/// and write as `emit_deny_rules` emits it, so last-match-wins keeps it closed.
fn reallow_below_user_denies(
    sb: &mut String,
    extra_deny: &[PathBuf],
    grant: &str,
    op: &str,
    root: &Path,
    warn: bool,
) {
    let r = root.to_string_lossy();
    if let Some(deny) = extra_deny.iter().find(|d| root.starts_with(d)) {
        if warn {
            withhold_reallow(sb, grant, &r, deny);
        } else {
            note_withheld(sb, grant, &r, &deny.display());
        }
        return;
    }
    sbpl!(sb, "(allow file-{op}* (subpath \"{r}\"))");
    for deny in extra_deny.iter().filter(|d| d.starts_with(root)) {
        let d = deny.to_string_lossy();
        sbpl!(sb, "(deny file-read* (subpath \"{d}\"))");
        sbpl!(sb, "(deny file-write* (subpath \"{d}\"))");
    }
}

const GPG_SIGNING_SOCKETS: [&str; 2] = ["S.gpg-agent", "S.keyboxd"];

fn gpg_signing_overlapping_deny<'a>(extra_deny: &'a [PathBuf], home: &str) -> Option<&'a PathBuf> {
    std::iter::once(".gnupg".to_string())
        .chain(
            GPG_SIGNING_ALLOW_FILES
                .iter()
                .chain(&GPG_SIGNING_SOCKETS)
                .map(|f| format!(".gnupg/{f}")),
        )
        .find_map(|rel| overlapping_home_deny(extra_deny, home, &rel))
}

/// Allow GPG commit signing when `--allow-gpg-signing` is set.
///
/// Emitted AFTER `emit_deny_rules` (which denies all of `~/.gnupg`).
/// SBPL uses last-match-wins, so these targeted allows override the
/// blanket deny. Private keys (`private-keys-v1.d/` and legacy
/// `secring.gpg`) are explicitly re-denied after the allows to
/// ensure they remain locked.
///
/// If any `extra_deny` path overlaps with `~/.gnupg`, GPG rules are
/// skipped entirely — explicit user denies always win.
fn emit_gpg_signing_rules(
    sb: &mut String,
    home: &str,
    allow_gpg_signing: bool,
    extra_deny: &[PathBuf],
) {
    if !allow_gpg_signing {
        return;
    }
    // Explicit --deny-path wins: if the user denied ~/.gnupg, anything under
    // it, or an ancestor of it, withhold all GPG allows (they all live under
    // ~/.gnupg) so the deny is not overridden.
    // Against every spelling of the directory and of each re-allowed file:
    // `extra_deny` is canonical, and each re-allow below also names where its
    // own path resolves, so a real `~/.gnupg` whose `gpg.conf` links into a
    // denied `~/dotfiles` would otherwise reopen the deny.
    if let Some(deny) = gpg_signing_overlapping_deny(extra_deny, home) {
        withhold_reallow(sb, "GPG signing", "~/.gnupg", deny);
        return;
    }
    sbpl!(sb, ";; GPG signing (--allow-gpg-signing)");
    // Every rule names both spellings, like the `~/.gnupg` deny it refines:
    // a symlinked `~/.gnupg` is checked at its target.
    let at = |rel: &str| home_spellings(home, &format!(".gnupg/{rel}"));
    // Allow read-only access to public keyring and config
    for p in GPG_SIGNING_ALLOW_FILES.iter().flat_map(|f| at(f)) {
        sbpl!(sb, "(allow file-read* (literal \"{p}\"))");
    }
    // Allow connecting to the GPG agent socket for signing requests.
    // The agent holds private keys in memory — the socket is the only
    // interface, and the Assuan protocol cannot export keys.
    // file-read* is needed for the inode lookup before connect(2).
    // S.keyboxd is needed for GnuPG 2.4+ with keyboxd-managed public keys.
    for p in GPG_SIGNING_SOCKETS.iter().flat_map(|s| at(s)) {
        sbpl!(sb, "(allow file-read* (literal \"{p}\"))");
        sbpl!(sb, "(allow network-outbound (literal \"{p}\"))");
    }
    // Private keys must remain denied even with GPG signing enabled.
    // Covers both modern (private-keys-v1.d/) and legacy (secring.gpg).
    for p in at("private-keys-v1.d") {
        sbpl!(sb, "(deny file-read* (subpath \"{p}\"))");
    }
    for p in at("secring.gpg") {
        sbpl!(sb, "(deny file-read* (literal \"{p}\"))");
    }
    // No write access to any part of .gnupg
    for p in home_spellings(home, ".gnupg") {
        sbpl!(sb, "(deny file-write* (subpath \"{p}\"))");
    }
    sbpl!(sb);
}

/// The SBPL profile's `file-read*` denies and their subsequent re-allows, built
/// from the same tables and helper functions as [`generate_profile`] (#649).
///
/// `cplt exec` consults this alongside `LandlockPolicy::fs_rules` when deciding
/// whether Seatbelt can follow every symlink in a PATH command's chain.
#[derive(Default)]
pub struct ReadDenies {
    rules: Vec<ReadRule>,
    deny_env_and_keys: bool,
    key_extension_roots: Vec<PathBuf>,
    dependency_trees: Vec<PathBuf>,
}

enum ReadRule {
    DenySubpath(PathBuf),
    DenyLiteral(PathBuf),
    DenyPrefix(String),
    AllowSubpath(PathBuf),
    AllowLiteral(PathBuf),
    AllowPrefix(String),
}

impl ReadDenies {
    /// Build the read-deny model from `config`, matching the emission order in
    /// [`generate_profile_with_playwright_socket_dir`].
    #[must_use]
    pub fn from_config(config: &SandboxConfig) -> Self {
        let home = config.home_dir.to_string_lossy();
        let mut rules = Vec::new();

        // 0. `emit_tool_dirs` cache-prefix denies and `emit_user_allows`
        for &prefix in DENIED_CACHE_PREFIXES {
            for base in home_spellings(&home, "Library/Caches") {
                rules.push(ReadRule::DenyPrefix(format!("{base}/{prefix}")));
            }
        }
        for base in home_spellings(&home, "Library/Caches") {
            rules.push(ReadRule::AllowPrefix(format!("{base}/com.apple.dt.")));
        }
        for path in config
            .extra_read
            .iter()
            .chain(config.extra_write)
            .chain(config.extra_exec)
        {
            if validate_sbpl_path(path).is_ok() {
                rules.push(ReadRule::AllowSubpath(path.clone()));
            }
        }

        // 1. `emit_deny_rules`
        for &d in DENIED_DOTFILES {
            for p in home_spellings(&home, d) {
                rules.push(ReadRule::DenySubpath(PathBuf::from(p)));
            }
        }
        let overridable = overridable_credential_files(config.home_dir, config.protect_pnpm_config);
        for f in DENIED_FILES
            .iter()
            .copied()
            .chain(overridable.iter().map(String::as_str))
        {
            for p in home_spellings(&home, f) {
                rules.push(ReadRule::DenyLiteral(PathBuf::from(p)));
            }
        }
        for path in config.extra_deny {
            rules.push(ReadRule::DenySubpath(path.clone()));
            if let Ok(canon) = std::fs::canonicalize(path)
                && canon != *path
            {
                rules.push(ReadRule::DenySubpath(canon));
            }
        }

        // 2. `emit_registry_config_overrides`
        for file in registry_config_overrides(
            &home,
            config.extra_read,
            config.extra_deny,
            config.protect_pnpm_config,
        ) {
            for p in home_spellings(&home, &file) {
                rules.push(ReadRule::AllowLiteral(PathBuf::from(p)));
            }
        }

        // 3. `emit_denied_dotfile_overrides`
        for path in config
            .extra_read
            .iter()
            .chain(config.extra_write)
            .chain(config.extra_exec)
            .filter(|p| !config.extra_deny.iter().any(|d| p.starts_with(d)))
        {
            for p in denied_dotfile_override_paths(config.home_dir, path) {
                rules.push(ReadRule::AllowSubpath(PathBuf::from(p)));
            }
        }
        for d in denies_inside_dotfile_grants(
            config.home_dir,
            config.extra_read,
            config.extra_write,
            config.extra_exec,
            config.extra_deny,
        ) {
            rules.push(ReadRule::DenySubpath(d.clone()));
        }

        // 4. `emit_gpg_signing_rules`
        if config.allow_gpg_signing
            && gpg_signing_overlapping_deny(config.extra_deny, &home).is_none()
        {
            let at = |rel: &str| home_spellings(&home, &format!(".gnupg/{rel}"));
            for p in GPG_SIGNING_ALLOW_FILES
                .iter()
                .chain(&GPG_SIGNING_SOCKETS)
                .flat_map(|f| at(f))
            {
                rules.push(ReadRule::AllowLiteral(PathBuf::from(p)));
            }
            for p in at("private-keys-v1.d") {
                rules.push(ReadRule::DenySubpath(PathBuf::from(p)));
            }
            for p in at("secring.gpg") {
                rules.push(ReadRule::DenyLiteral(PathBuf::from(p)));
            }
        }

        // 5. `emit_docker_rules`
        if config.allow_docker
            && overlapping_home_deny(config.extra_deny, &home, ".docker").is_none()
        {
            for p in home_spellings(&home, ".docker") {
                rules.push(ReadRule::AllowSubpath(PathBuf::from(p)));
            }
            for p in home_spellings(&home, ".docker/trust/private") {
                rules.push(ReadRule::DenySubpath(PathBuf::from(p)));
            }
        }

        // 6. `protect_worktree_staging` (emitted at the tail of the profile)
        if let Some(root) = config.managed_worktree_root
            && let Some(base) = root.parent()
        {
            let base = std::fs::canonicalize(base).unwrap_or_else(|_| base.to_path_buf());
            rules.push(ReadRule::DenySubpath(base.join(".staging")));
        }

        // 7. `emit_sensitive_project_denies`
        let roots = project_roots(config);
        let key_extension_roots = if !config.allow_env_files && config.deny_key_files_by_extension {
            key_file_roots(&roots, config.extra_write, config.extra_read)
                .into_iter()
                .map(PathBuf::from)
                .collect()
        } else {
            Vec::new()
        };
        let dependency_trees = if config.allow_env_files {
            Vec::new()
        } else {
            dependency_source_trees(&home, config.existing_home_tool_dirs)
                .into_iter()
                .map(PathBuf::from)
                .filter(|p| validate_sbpl_path(p).is_ok())
                .collect()
        };

        Self {
            rules,
            deny_env_and_keys: !config.allow_env_files,
            key_extension_roots,
            dependency_trees,
        }
    }

    /// Build the read-deny model enforced on the current OS.
    ///
    /// Seatbelt's regex project `.env` and key-file denies are macOS-only
    /// (`LinuxCoverage::Gap` on Landlock/bubblewrap), so non-macOS callers omit
    /// `deny_env_and_keys` and `Library/Caches` prefix rules.
    #[must_use]
    pub fn from_config_for_current_os(config: &SandboxConfig) -> Self {
        let mut denies = Self::from_config(config);
        if !cfg!(target_os = "macos") {
            denies.deny_env_and_keys = false;
            denies
                .rules
                .retain(|r| !matches!(r, ReadRule::DenyPrefix(_) | ReadRule::AllowPrefix(_)));
        }
        denies
    }

    /// Construct a `ReadDenies` carrying only explicit `--deny-path` subpaths.
    #[must_use]
    pub fn from_deny_paths(deny_paths: &[PathBuf]) -> Self {
        let mut rules = Vec::new();
        for path in deny_paths {
            rules.push(ReadRule::DenySubpath(path.clone()));
            if let Ok(canon) = std::fs::canonicalize(path)
                && canon != *path
            {
                rules.push(ReadRule::DenySubpath(canon));
            }
        }
        Self {
            rules,
            ..Self::default()
        }
    }

    /// Whether `path` is denied for `file-read*` by the profile's deny rules.
    #[must_use]
    pub fn denies(&self, path: &Path) -> bool {
        let mut denied = false;
        for rule in &self.rules {
            match rule {
                ReadRule::DenySubpath(p) if path.starts_with(p) => denied = true,
                ReadRule::DenyLiteral(p) if path == p => denied = true,
                ReadRule::DenyPrefix(p) if path.to_str().is_some_and(|s| s.starts_with(p)) => {
                    denied = true;
                }
                ReadRule::AllowSubpath(p) if path.starts_with(p) => denied = false,
                ReadRule::AllowLiteral(p) if path == p => denied = false,
                ReadRule::AllowPrefix(p) if path.to_str().is_some_and(|s| s.starts_with(p)) => {
                    denied = false;
                }
                _ => {}
            }
        }
        if denied || !self.deny_env_and_keys {
            return denied;
        }
        let env_component = path.components().any(is_env_prefix_component);
        let exact_sensitive = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_exact_sensitive_filename);
        let ext_sensitive = !self.key_extension_roots.is_empty()
            && self
                .key_extension_roots
                .iter()
                .any(|r| path != r && path.starts_with(r))
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(has_key_file_extension);
        if !env_component && !exact_sensitive && !ext_sensitive {
            return false;
        }
        !self.dependency_trees.iter().any(|tree| {
            let Ok(rest) = path.strip_prefix(tree) else {
                return false;
            };
            if env_component {
                rest.components().skip(1).any(is_env_prefix_component)
            } else {
                rest.components().count() >= 2
            }
        })
    }
}

fn is_env_prefix_component(c: std::path::Component<'_>) -> bool {
    matches!(c, std::path::Component::Normal(s) if s.to_str().is_some_and(|s| s.starts_with(".env.")))
}

fn is_exact_sensitive_filename(name: &str) -> bool {
    matches!(name, ".env" | ".pem" | ".key" | ".p12" | ".pfx" | ".jks")
}

fn has_key_file_extension(name: &str) -> bool {
    [".pem", ".key", ".p12", ".pfx", ".jks"]
        .iter()
        .any(|ext| name.ends_with(ext))
}

/// Docker/Podman daemon socket paths to allow when `--allow-docker` is set.
/// On macOS, `/var/run` is a symlink to `/private/var/run`.
const DOCKER_SOCKET_PATHS: &[&str] = &[
    "/private/var/run/docker.sock",
    ".colima/default/docker.sock", // Colima (default profile)
    ".colima/docker.sock",         // Colima (root-level)
    ".orbstack/run/docker.sock",   // OrbStack
    ".docker/run/docker.sock",     // Docker Desktop (newer)
    ".local/share/containers/podman/machine/podman.sock", // Podman Machine
    ".local/share/containers/podman/machine/qemu/podman.sock", // Podman Machine (QEMU)
    ".finch/docker.sock",          // AWS Finch
    "Library/Application Support/rancher-desktop/lima/docker.sock", // Rancher Desktop
];

/// `cplt worktree add` (#531): connect to the broker's one socket, nothing
/// else. The path is the exact one the broker bound, which lives in a random
/// short private directory whose name and contents the sandbox cannot write,
/// so the session cannot be pointed at another session's socket. Outbound
/// only: the broker listens in the parent, the sandbox never binds.
fn emit_broker_socket(sb: &mut String, socket: Option<&Path>, label: &str) {
    let Some(socket) = socket else {
        return;
    };
    sbpl!(sb, ";; {label}");
    sbpl!(
        sb,
        "(allow network-outbound (remote unix-socket (path-literal \"{}\")))",
        socket.display()
    );
    if let Some(dir) = socket.parent() {
        // The temp directory is otherwise writable. Pin the directory itself
        // too, so renaming it cannot replace the exact socket grant's target.
        sbpl!(sb, "(deny file-write* (subpath \"{}\"))", dir.display());
    }
    sbpl!(sb);
}

/// A temp HOME or user write grant may cover the broker base. Deny staging
/// explicitly and pin its ancestors without denying managed-root descendants.
/// The broker child adds access only to its random request directory afterwards.
pub(super) fn protect_worktree_staging(sb: &mut String, root: &Path) {
    // prepare validates the managed-root spelling; non-existent paths are also
    // used by pure profile tests. Real launches already created the base.
    let base = root.parent().expect("managed root has a base");
    let base = std::fs::canonicalize(base).unwrap_or_else(|_| base.to_path_buf());
    sbpl!(sb, ";; Broker staging is private even below user grants");
    sbpl!(
        sb,
        "(deny file-read* file-write* (subpath \"{}/.staging\"))",
        base.display()
    );
    for ancestor in base.ancestors().filter(|p| p.parent().is_some()) {
        sbpl!(
            sb,
            "(deny file-write* (literal \"{}\"))",
            ancestor.display()
        );
    }
}

fn emit_socket_rules(sb: &mut String, allow_socket: &[PathBuf], extra_deny: &[PathBuf]) {
    if allow_socket.is_empty() {
        return;
    }

    sbpl!(sb, ";; Unix domain sockets (--allow-socket)");
    for path in allow_socket {
        let path_str = path.to_string_lossy();

        // SECURITY: check if the user explicitly denied the socket path
        let mut denied = false;
        for d in extra_deny {
            if path == d || path.starts_with(d) {
                denied = true;
                break;
            }
        }
        if denied {
            sbpl!(
                sb,
                ";; Socket access skipped: --deny-path overlaps with {}",
                path_str
            );
            continue;
        }

        sbpl!(sb, "(allow file-read* (literal \"{}\"))", path_str);
        sbpl!(sb, "(allow file-write* (literal \"{}\"))", path_str);
        sbpl!(
            sb,
            "(allow network-outbound (remote unix-socket (literal \"{}\")))",
            path_str
        );
        sbpl!(
            sb,
            "(allow network-bind (local unix-socket (literal \"{}\")))",
            path_str
        );
        sbpl!(
            sb,
            "(allow network-inbound (local unix-socket (literal \"{}\")))",
            path_str
        );
    }
    sbpl!(sb);
}

/// Allow Docker access when `--allow-docker` is set.
///
/// Emitted AFTER `emit_deny_rules` (which denies all of `~/.docker`).
/// SBPL uses last-match-wins, so these targeted allows override the deny.
/// Sensitive files under ~/.docker (trust/, TLS private keys) remain denied.
///
/// Explicit user denies always win, per re-allow rather than per grant: an
/// `extra_deny` overlapping `~/.docker`, `~/.config/containers`, or one socket
/// withholds only that re-allow and leaves the rest of Docker active. (GPG is
/// whole-grant by contrast, because all of its re-allows live under `~/.gnupg`.)
fn emit_docker_rules(sb: &mut String, home: &str, allow_docker: bool, extra_deny: &[PathBuf]) {
    if !allow_docker {
        return;
    }

    sbpl!(sb, ";; Docker/Podman access (--allow-docker)");

    // Each re-allow is independent, so withhold ONLY the one an explicit
    // --deny-path overlaps (in any direction, incl. ancestor — H-06) and keep
    // the rest. A deny on a single unused socket must not disable all of Docker.
    if let Some(deny) = overlapping_home_deny(extra_deny, home, ".docker") {
        withhold_reallow(sb, "Docker", "~/.docker", deny);
    } else {
        // Both spellings, like the `~/.docker` deny these refine.
        // Read-only access to ~/.docker for Docker CLI config and TLS certs.
        for p in home_spellings(home, ".docker") {
            sbpl!(sb, "(allow file-read* (subpath \"{p}\"))");
        }
        // Re-deny sensitive subdirectories: trust delegation keys, signing keys.
        for p in home_spellings(home, ".docker/trust/private") {
            sbpl!(sb, "(deny file-read* (subpath \"{p}\"))");
        }
        // No write access to Docker config.
        for p in home_spellings(home, ".docker") {
            sbpl!(sb, "(deny file-write* (subpath \"{p}\"))");
        }
    }

    // Read-only access to ~/.config/containers for Podman CLI config
    // (registries.conf, containers.conf, auth.json read by podman/buildah).
    let containers_dir = PathBuf::from(format!("{home}/.config/containers"));
    if let Some(deny) = overlapping_deny(extra_deny, &containers_dir) {
        withhold_reallow(sb, "Docker", "~/.config/containers", deny);
    } else {
        sbpl!(
            sb,
            "(allow file-read* (subpath \"{home}/.config/containers\"))"
        );
    }

    // TestContainers reads `docker.host` and friends from this file (#209).
    // Read only: it would write back `docker.client.strategy`, and tolerates
    // the refusal with a warning. SBPL matches the resolved path, so a
    // dotfiles symlink needs its target granted too, once it is known not to
    // sit inside a denied directory such as `~/.ssh`.
    let tc_props = PathBuf::from(format!("{home}/.testcontainers.properties"));
    if let Some(target) = first_party_read_target(Path::new(home), &tc_props) {
        let mut lits = vec![tc_props.clone()];
        if target != tc_props && validate_sbpl_path(&target).is_ok() {
            lits.push(target);
        }
        // A deny on either spelling withholds both, or the other would win.
        if let Some(deny) = lits.iter().find_map(|p| overlapping_deny(extra_deny, p)) {
            withhold_reallow(sb, "Docker", "~/.testcontainers.properties", deny);
        } else {
            for p in lits {
                sbpl!(sb, "(allow file-read* (literal \"{}\"))", p.display());
            }
        }
    }

    // Allow Docker/Podman daemon socket connections.
    // Each socket needs file-read* (inode lookup) + network-outbound (connect).
    // Colima sockets of non-default profiles are found on disk (#209).
    let fixed = DOCKER_SOCKET_PATHS.iter().map(|sock| {
        if sock.starts_with('/') {
            sock.to_string()
        } else {
            format!("{home}/{sock}")
        }
    });
    let colima = colima_socket_paths(Path::new(home), current_uid())
        .into_iter()
        .map(|p| p.to_string_lossy().into_owned());
    let mut socks: Vec<String> = Vec::new();
    for s in fixed.chain(colima) {
        if !socks.contains(&s) {
            socks.push(s);
        }
    }
    for full in socks {
        if let Some(deny) = overlapping_deny(extra_deny, Path::new(&full)) {
            withhold_reallow(sb, "Docker", &full, deny);
            continue;
        }
        sbpl!(sb, "(allow file-read* (literal \"{full}\"))");
        sbpl!(sb, "(allow network-outbound (literal \"{full}\"))");
    }

    sbpl!(sb);
}

#[allow(clippy::too_many_arguments)]
fn emit_network_rules(
    sb: &mut String,
    home: &str,
    extra_ports: &[u16],
    allow_localhost_any: bool,
    proxy_port: Option<u16>,
    localhost_ports: &[u16],
    proxy_forced: bool,
    deny_dns: bool,
    restrict_oauth_bind: bool,
) {
    // Network — outbound restricted to HTTPS/HTTP, localhost blocked by default.
    // Copilot CLI connects directly to api.githubcopilot.com:443 etc.
    // We can't do domain-based rules in SBPL, but we can restrict ports and
    // block localhost to prevent SSRF attacks against local services.
    sbpl!(sb, ";; Network — restricted outbound, localhost blocked");

    // DNS resolution — only the specific mDNSResponder socket, NOT all unix-sockets.
    // Blocking (remote unix-socket) prevents SSH agent access via launchd sockets.
    // `deny_dns` (#653, only set under proxy_forced) leaves it out: then only
    // the proxy resolves names, and a query cannot carry data past it.
    if deny_dns {
        sbpl!(sb, ";; DNS lockdown (proxy.deny_dns): no resolver socket");
    } else {
        sbpl!(
            sb,
            "(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))"
        );
    }

    if allow_localhost_any && !proxy_forced {
        // Darwin sendfile checks the local socket without a remote sockaddr.
        // Allow that check before denying all addressed IP traffic: putting the
        // local allow after the denies would also permit arbitrary destinations
        // from a loopback-bound socket, including UDP. The remote allows below
        // still decide which destinations connect/sendto may reach. This also
        // enables zero-copy on established non-loopback sockets where ordinary
        // writes already work; it grants neither a connection nor a file read.
        sbpl!(sb, "(allow network-outbound (local ip \"localhost:*\"))");
        sbpl!(sb, "(deny network-outbound (remote ip \"*:*\"))");
    }

    // Outbound TCP restricted to port 443 (HTTPS only).
    // All Copilot/GitHub APIs use HTTPS — port 80 is not needed and would
    // allow unencrypted exfiltration. Use --allow-port 80 if required.
    sbpl!(sb, "(deny network-outbound (remote tcp))");
    // Proxy-forced mode (#53): do NOT allow direct egress to `*:443`. Instead
    // the only outbound allowance is `localhost:{proxy_port}`, emitted below with
    // the other localhost carve-outs. Unlike Landlock (port-based), SBPL CAN pin
    // to localhost, so this gives macOS FULL enforcement with no residual: a
    // direct connect to any remote host on :443 is denied and all HTTPS must go
    // through the CONNECT proxy, defeating the `env -u HTTPS_PROXY` bypass.
    //
    // Fail closed: if `proxy_forced` is set but `proxy_port` is None (a
    // contradiction the orchestration already prevents), we emit NO outbound-443
    // rule and NO localhost proxy carve-out — the deny-by-default profile then
    // blocks all remote TCP, which is the safe failure rather than an open one.
    //
    // `extra_ports` (#297) is gated on the same condition, and for the same
    // reason. `(remote tcp "*:{port}")` is a direct path to ANY remote host on
    // that port (TCP only since #815) — a channel the proxy
    // never sees, that `allowed_domains`/`blocked_domains` never filter, and
    // that no cooperating localhost process is needed to reach. Leaving it
    // ungated made the "no residual" claim above false for every user who
    // passed `--allow-port`. The port stays in the *proxy's* allowed-port
    // policy, so a proxy-aware tool still reaches `remote:{port}` by CONNECT,
    // logged and domain-filtered; only non-proxy-aware raw TCP loses the path,
    // which is precisely what this mode exists to take away. `main.rs` warns
    // when the two are combined, so the narrowing is never silent.
    if !proxy_forced {
        // TCP only (#815): `remote ip` would also let UDP/443 out, i.e. QUIC/HTTP3
        // straight past the proxy. HTTP/3 clients fall back to TCP.
        sbpl!(sb, "(allow network-outbound (remote tcp \"*:443\"))");

        // Extra ports (e.g., MCP servers, custom services)
        for port in extra_ports {
            sbpl!(sb, "(allow network-outbound (remote tcp \"*:{port}\"))");
        }
    }

    // Block localhost outbound — prevents SSRF to local dev servers, databases, etc.
    // Must come AFTER port allows so it overrides them for localhost.
    if allow_localhost_any {
        // Allow all localhost ports. With -Djava.net.preferIPv4Stack=true injected
        // via JAVA_TOOL_OPTIONS (macOS), Java connections stay as pure IPv4 and
        // "localhost:*" matches correctly. No need for "*:*" anymore.
        sbpl!(sb, "(allow network-outbound (remote ip \"localhost:*\"))");
    } else {
        // Defense-in-depth: the general `(deny network-outbound (remote tcp))` above
        // already blocks all TCP. This adds explicit localhost deny for clarity.
        sbpl!(sb, "(deny network-outbound (remote ip \"localhost:*\"))");
    }

    // Carve-outs for specific localhost ports (proxy, MCP servers, dev servers).
    // These come AFTER the deny so they override it (last-match-wins in SBPL).
    // The CONNECT proxy speaks TCP only (#815).
    if let Some(port) = proxy_port {
        sbpl!(
            sb,
            "(allow network-outbound (remote tcp \"localhost:{port}\"))"
        );
    }
    for port in localhost_ports {
        sbpl!(
            sb,
            "(allow network-outbound (remote ip \"localhost:{port}\"))"
        );
    }

    // Allow binding and accepting on localhost TCP ports.
    // Needed for: cplt proxy listener, MCP servers, Gradle/Kotlin daemons,
    // dev servers started by the agent.
    //
    // We use `"*:*"` instead of `"localhost:*"` because of a macOS SBPL bug:
    // `(local ip "localhost:*")` matches IPv6 (::1) and INADDR_ANY (0.0.0.0)
    // but does NOT match IPv4 127.0.0.1 bind() calls. Since SBPL only accepts
    // `*` or `localhost` as the host part (literal IPs cause errors), we must
    // use `"*:*"` to cover all local addresses including 127.0.0.1.
    //
    // Security note: this allows binding on all interfaces, not just loopback.
    // Mitigations:
    //   1. Outbound is locked to port 443 via proxy — no data exfiltration
    //   2. Dev machines are typically behind NAT/firewall
    //   3. Inbound connections from external IPs are rare in practice
    //   4. Most build tools (Gradle, Kotlin) bind to 127.0.0.1 explicitly
    sbpl!(sb, "(allow network-bind (local ip \"*:*\"))");
    sbpl!(sb, "(allow network-inbound (local ip \"*:*\"))");
    // Reserve the MCP OAuth loopback callback port (#1017) when the broker
    // holds it: even if another process held it at session start and releases
    // it later, the sandboxed agent must never bind it and intercept an OAuth
    // code flow. Other sessions leave it bindable, as Landlock does.
    if restrict_oauth_bind {
        sbpl!(
            sb,
            "(deny network-bind (local ip \"*:{OAUTH_CALLBACK_PORT}\"))"
        );
    }
    if proxy_forced {
        // A background URLSession hands the transfer to nsurlsessiond, which
        // resolves and connects outside the sandbox and the proxy. Follows
        // the blanket (allow mach-lookup) in emit_system_access.
        sbpl!(
            sb,
            r#"(deny mach-lookup (global-name-regex #"^com\.apple\.nsurlsessiond"))"#
        );
    }
    if deny_dns {
        // An explicit deny, so an `allow.socket` entry cannot reopen it.
        sbpl!(
            sb,
            "(deny network-outbound (literal \"/private/var/run/mDNSResponder\"))"
        );
    }

    // Allow Unix domain sockets in writable tool dirs (Gradle/Kotlin daemon IPC).
    // Gradle 6+ uses UDS in ~/.gradle/daemon/<version>/ for client-daemon comms.
    sbpl!(sb, ";; Unix domain sockets for build daemon IPC");
    sbpl!(
        sb,
        "(allow network-bind (local unix-socket (subpath \"{home}/.gradle\")))"
    );
    sbpl!(
        sb,
        "(allow network-inbound (local unix-socket (subpath \"{home}/.gradle\")))"
    );
    sbpl!(
        sb,
        "(allow network-outbound (remote unix-socket (subpath \"{home}/.gradle\")))"
    );
}

// ── Tests (cross-platform: SBPL text generation only) ──────────
//
// These assert the generated profile *string* contains the right rules. They
// do NOT prove the macOS kernel enforces them — that is verified at runtime by
// the `integration` suite, which can only run on macOS/CI.

#[cfg(test)]
mod mcp_child_profile_tests {
    use super::mcp_child_profile;
    use std::path::{Path, PathBuf};

    const ANY_TCP: &str = "(allow network-outbound (remote tcp";

    #[test]
    fn proxy_port_is_the_only_tcp_allow() {
        let p = mcp_child_profile(Path::new("/Users/u"), &[], false, Some(4242)).unwrap();
        assert_eq!(p.matches(ANY_TCP).count(), 1, "{p}");
        assert!(p.contains("(allow network-outbound (remote tcp \"localhost:4242\"))"));
        assert!(
            !p.contains("network-bind") && !p.contains("network-inbound"),
            "{p}"
        );
        assert!(!p.contains(".gradle"), "{p}");
    }

    #[test]
    fn no_proxy_port_means_no_tcp() {
        let p = mcp_child_profile(Path::new("/Users/u"), &[], false, None).unwrap();
        assert!(!p.contains(ANY_TCP), "{p}");
        assert!(p.contains("(deny default)"));
    }

    #[test]
    fn write_grants_are_the_given_dirs_and_keychain_only_on_request() {
        let dirs = [PathBuf::from("/Users/u/Library/Application Support/nais")];
        let p = mcp_child_profile(Path::new("/Users/u"), &dirs, false, None).unwrap();
        assert!(p.contains(
            "(allow file-write* (subpath \"/Users/u/Library/Application Support/nais\"))"
        ));
        assert!(!p.contains("Keychains"), "{p}");
        let k = mcp_child_profile(Path::new("/Users/u"), &dirs, true, None).unwrap();
        assert!(k.contains("/Users/u/Library/Keychains/"), "{k}");
    }

    #[test]
    fn mach_lookup_allows_exactly_the_measured_names() {
        let p = mcp_child_profile(Path::new("/Users/u"), &[], true, Some(1)).unwrap();
        assert!(!p.contains("(allow mach-lookup)"), "{p}");
        let allows: Vec<&str> = p
            .lines()
            .filter(|l| l.contains("mach-lookup"))
            .filter(|l| !l.starts_with(";;"))
            .collect();
        assert_eq!(
            allows,
            ["(allow mach-lookup (global-name \"com.apple.SecurityServer\"))"],
            "{p}"
        );
        let none = mcp_child_profile(Path::new("/Users/u"), &[], false, Some(1)).unwrap();
        assert!(!none.contains("mach-lookup (global"), "{none}");
        assert!(!none.contains("AppleDatabaseChanged"), "{none}");
    }

    #[test]
    fn sbpl_unsafe_paths_are_refused() {
        let bad = [PathBuf::from("/tmp/x\")) (allow default")];
        assert!(mcp_child_profile(Path::new("/Users/u"), &bad, false, None).is_err());
        assert!(mcp_child_profile(Path::new("/Users/u\""), &[], false, None).is_err());
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn clone_cache_exists_only_for_present_dirs() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().to_str().unwrap();
        assert!(!clone_cache_exists(home, ".bun/install/cache"));
        std::fs::create_dir_all(t.path().join(".bun/install/cache")).unwrap();
        assert!(clone_cache_exists(home, ".bun/install/cache"));
    }

    use super::*;

    #[test]
    fn self_scheduling_is_shared_by_agent_and_mcp_child_profiles() {
        let agent = generate_profile(
            &test_options(Path::new("/project"), Path::new("/home/u")),
            &[],
        );
        let child = mcp_child_profile(Path::new("/home/u"), &[], false, None).unwrap();
        for (name, profile) in [("agent", agent), ("MCP child", child)] {
            let scheduling: Vec<_> = profile
                .lines()
                .filter(|line| line.contains("system-sched"))
                .collect();
            assert_eq!(
                scheduling,
                ["(allow system-sched (target self))"],
                "{name} must grant scheduling exactly once and only for self"
            );
        }
    }

    /// #1198: `--print-profile` creates nothing, so a root a launch would
    /// create (an agent dir, the scratch base) still gets its pin.
    #[test]
    fn grant_root_pins_count_would_be_created_dirs() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("home/.copilot");
        let grant = format!("(allow file-write* (subpath \"{}\"))\n", root.display());
        let pin = format!("(deny file-write-create (literal \"{}\"))", root.display());
        let mut sb = grant.clone();
        emit_grant_root_pins(&mut sb, &[]);
        assert!(!sb.contains(&pin), "a missing root stays creatable");
        let mut sb = grant;
        emit_grant_root_pins(&mut sb, &[&root.join("x")]);
        assert!(sb.contains(&pin), "{sb}");
    }

    #[test]
    fn key_root_over_a_system_ca_dir_is_flagged() {
        for (root, ca) in [
            ("/", "/private/etc/ssl"),
            ("/private", "/private/etc/ssl"),
            ("/private/etc", "/private/etc/ssl"),
            ("/private/etc/ssl", "/private/etc/ssl"),
            ("/opt", "/opt/homebrew/etc"),
            ("/opt/homebrew/etc/openssl@3", "/opt/homebrew/etc"),
            ("/usr/local", "/usr/local/etc"),
            ("/opt/homebrew/Cellar", "/opt/homebrew/Cellar"),
            ("/opt/homebrew/Cellar/python@3.14", "/opt/homebrew/Cellar"),
            ("/usr/local/Cellar", "/usr/local/Cellar"),
        ] {
            assert_eq!(key_root_covers_system_ca(root), Some(ca), "{root}");
        }
        // Component-wise, not string prefix: `/private/etc/sslx` is elsewhere.
        for root in [
            "/Users/test/app",
            "/private/etc/sslx",
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/work/app.v1+x",
        ] {
            assert_eq!(key_root_covers_system_ca(root), None, "{root}");
        }
    }

    /// Build a minimal `SandboxConfig` for SBPL-string tests.
    /// Resolving git from trusted directories means `git_common_dir` is `None`
    /// on a machine whose git lives elsewhere. The denies for an ordinary repo
    /// must not depend on it: `<root>/.git` is seeded for every writable root
    /// unconditionally, so the hooks and config denies stand with no git at all.
    ///
    /// Pins the boundary of that guarantee — a worktree's *shared* gitdir, and
    /// any grant whose repo data is not at `<root>/.git`, still need resolving.
    /// `discover::gitdir_without_git` recovers those by reading the `.git`
    /// pointer (and its `commondir`) without spawning anything.
    #[test]
    fn git_persistence_denies_do_not_depend_on_a_resolved_git() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let mut opts = test_options(project, home);
        opts.git_common_dir = None;
        let p = generate_profile(&opts, &[]);
        for rule in [
            r#"(deny file-write* (subpath "/projects/app/.git/hooks"))"#,
            r#"(deny file-write* (literal "/projects/app/.git/config"))"#,
        ] {
            assert!(p.contains(rule), "MISSING without git_common_dir: {rule}");
        }
    }

    /// `sandbox.protect_pnpm_config` off keeps pnpm's config dir exactly as it
    /// was granted before the key existed (read, write, and the exec denies
    /// that go with write), and the key changes no line outside that dir. On,
    /// the dir loses write, and `auth.ini` and `rc` are denied after every
    /// allow (last-match-wins) while `config.yaml` stays readable through the
    /// dir grant. An exact `allow.read` on a token file re-allows it.
    #[test]
    fn protect_pnpm_config_denies_token_files_only_when_set() {
        crate::with_env_lock_no_xdg(|| {
            let project = std::path::Path::new("/projects/app");
            let home = std::path::Path::new("/Users/test");
            let cfg = "/Users/test/.config/pnpm";
            let before = [
                format!("(allow file-read* (subpath \"{cfg}\"))"),
                format!("(allow file-write* (subpath \"{cfg}\"))"),
                format!("(deny process-exec (subpath \"{cfg}\"))"),
                format!("(deny file-map-executable (subpath \"{cfg}\"))"),
            ];
            let mut opts = test_options(project, home);
            let off = generate_profile(&opts, &[]);
            let off_cfg: Vec<&str> = off.lines().filter(|l| l.contains(cfg)).collect();
            assert_eq!(
                off_cfg, before,
                "key off: the pnpm config rules are unchanged"
            );

            opts.protect_pnpm_config = true;
            let on = generate_profile(&opts, &[]);
            let changed: Vec<&str> = off
                .lines()
                .filter(|l| !on.lines().any(|o| o == *l))
                .chain(on.lines().filter(|l| !off.lines().any(|o| o == *l)))
                .collect();
            assert!(
                changed.iter().all(|l| l.contains(cfg)),
                "the key touches only pnpm's config dir: {changed:?}"
            );
            assert!(on.contains(&before[0]), "config.yaml stays readable");
            assert!(!on.contains(&before[1]), "no write on the config dir");
            let read_allow = on.find(&before[0]).expect("read allow");
            for f in ["auth.ini", "rc"] {
                for op in ["file-read*", "file-write*"] {
                    let deny = format!("(deny {op} (literal \"{cfg}/{f}\"))");
                    let at = on.find(&deny).unwrap_or_else(|| panic!("missing {deny}"));
                    assert!(at > read_allow, "{deny} must follow the dir allow");
                }
            }
            assert!(!on.contains(&format!("{cfg}/config.yaml")));

            let token = [std::path::PathBuf::from(format!("{cfg}/auth.ini"))];
            opts.extra_read = &token;
            let reopened = generate_profile(&opts, &[]);
            let allow = format!("(allow file-read* (literal \"{cfg}/auth.ini\"))");
            let deny = format!("(deny file-read* (literal \"{cfg}/auth.ini\"))");
            assert!(
                reopened.rfind(&allow) > reopened.rfind(&deny),
                "an exact allow.read re-allows the token file after its deny"
            );
            assert!(
                !reopened.contains(&format!("(allow file-read* (literal \"{cfg}/rc\"))")),
                "and only that file"
            );
        });
    }

    fn profile_tempdir(prefix: &str) -> tempfile::TempDir {
        // Cargo only supplies CARGO_TARGET_TMPDIR to integration tests and benchmarks.
        let target = std::env::var_os("CARGO_TARGET_DIR").map_or_else(
            || std::path::PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/target")),
            std::path::PathBuf::from,
        );
        let base = target.join("tmp");
        std::fs::create_dir_all(&base).expect("create fixture base");
        tempfile::Builder::new()
            .prefix(prefix)
            .tempdir_in(base)
            .expect("tempdir")
    }

    /// `sandbox.protect_pnpm_config` under a write grant that covers pnpm's
    /// config dir (here `XDG_CONFIG_HOME` inside an `allow.write` tree): the
    /// dir is write-denied after that allow, and its ancestors inside the
    /// grant are pinned so it cannot be moved aside.
    #[test]
    fn protect_pnpm_config_holds_under_a_covering_write_grant() {
        // Not under the system temp dir, which is a writable tree of its own.
        let tmp = profile_tempdir(".cplt-pnpm-home-");
        let home = std::fs::canonicalize(tmp.path()).expect("canonical home");
        let tree = home.join("work");
        let xdg = tree.join("sub/.xdg");
        let cfg = xdg.join("pnpm");
        std::fs::create_dir_all(&cfg).expect("mkdir");
        crate::with_env_lock_no_xdg(|| {
            temp_env::with_var("XDG_CONFIG_HOME", Some(&xdg), || {
                let project = std::path::Path::new("/projects/app");
                let extra_write = [tree.clone()];
                let mut opts = test_options(project, &home);
                opts.extra_write = &extra_write;
                opts.protect_pnpm_config = true;
                let p = generate_profile(&opts, &[]);
                let deny = format!("(deny file-write* (subpath \"{}\"))", cfg.display());
                let allow = format!("(allow file-write* (subpath \"{}\"))", tree.display());
                let deny_at = p.rfind(&deny).unwrap_or_else(|| panic!("missing {deny}"));
                let allow_at = p.rfind(&allow).unwrap_or_else(|| panic!("missing {allow}"));
                assert!(deny_at > allow_at, "the deny comes after the allow");
                for pinned in [xdg.clone(), tree.join("sub")] {
                    let rule = format!(
                        "(deny file-write-unlink (literal \"{}\"))",
                        pinned.display()
                    );
                    assert!(p.contains(&rule), "missing rename pin {rule}");
                }
            });
        });
    }

    /// Host Gradle daemon state stays closed under grants that cover it, in
    /// the default and a relocated Gradle user home, linked or not.
    #[test]
    fn gradle_daemon_state_is_denied_under_covering_grants() {
        let tmp = profile_tempdir(".cplt-gradle-home-");
        let home = std::fs::canonicalize(tmp.path()).expect("canonical home");
        let real = home.join("work/sub/gradle");
        std::fs::create_dir_all(&real).expect("mkdir");
        std::os::unix::fs::symlink(&real, home.join(".gradle")).expect("symlink");
        let guh = home.join("work/guh");
        crate::with_env_lock_no_xdg(|| {
            temp_env::with_var("GRADLE_USER_HOME", Some(&guh), || {
                let project = std::path::Path::new("/projects/app");
                let grants = [home.join("work"), real.join("daemon")];
                let mut opts = test_options(project, &home);
                opts.extra_read = &grants;
                opts.extra_write = &grants;
                let p = generate_profile(&opts, &[]);
                for dir in [
                    home.join(".gradle/daemon"),
                    real.join("daemon"),
                    guh.join("daemon"),
                ] {
                    for op in ["file-read*", "file-write*"] {
                        let deny = format!("(deny {op} (subpath \"{}\"))", dir.display());
                        let deny_at = p.rfind(&deny).unwrap_or_else(|| panic!("missing {deny}"));
                        for g in &grants {
                            let allow = format!("(allow {op} (subpath \"{}\"))", g.display());
                            let at = p.rfind(&allow).unwrap_or_else(|| panic!("no {allow}"));
                            assert!(deny_at > at, "{deny} must follow {allow}");
                        }
                    }
                }
                for pinned in [&real, &home.join("work/sub"), &guh] {
                    let rule = format!(
                        "(deny file-write-unlink (literal \"{}\"))",
                        pinned.display()
                    );
                    assert!(p.contains(&rule), "missing rename pin {rule}");
                }
            });
        });
    }

    /// `sandbox.protect_pnpm_config` with `~/.config` a link into the project
    /// and no `pnpm/` there yet: the dir write deny must land at the target
    /// the link would create it at, as the token-file denies do. At the link
    /// spelling alone it is inert (SBPL checks resolved paths), and the
    /// project grant would let the agent create `config/pnpm/config.yaml`.
    #[test]
    fn protect_pnpm_config_follows_a_linked_config_dir_that_has_no_pnpm_yet() {
        let tmp = profile_tempdir(".cplt-pnpm-link-");
        let root = std::fs::canonicalize(tmp.path()).expect("canonical root");
        let home = root.join("home");
        let project = root.join("dotfiles");
        std::fs::create_dir_all(&home).expect("mkdir home");
        std::fs::create_dir_all(project.join("config")).expect("mkdir config");
        std::os::unix::fs::symlink(project.join("config"), home.join(".config")).expect("symlink");
        crate::with_env_lock_no_xdg(|| {
            let mut opts = test_options(&project, &home);
            opts.protect_pnpm_config = true;
            let p = generate_profile(&opts, &[]);
            let target = project.join("config/pnpm");
            let deny = format!("(deny file-write* (subpath \"{}\"))", target.display());
            let auth = format!(
                "(deny file-write* (literal \"{}\"))",
                target.join("auth.ini").display()
            );
            let allow = format!("(allow file-write* (subpath \"{}\"))", project.display());
            let allow_at = p.rfind(&allow).unwrap_or_else(|| panic!("missing {allow}"));
            let auth_at = p.rfind(&auth).unwrap_or_else(|| panic!("missing {auth}"));
            let deny_at = p.rfind(&deny).unwrap_or_else(|| panic!("missing {deny}"));
            assert!(auth_at > allow_at, "the token deny comes after the allow");
            assert!(deny_at > allow_at, "the dir deny comes after the allow");
        });
    }

    /// #514: the PATH shim dir is write-denied once it exists, after every
    /// allow it narrows, and its ancestors inside a writable grant keep their
    /// names. Before it exists the profile does not mention it at all, which
    /// is what keeps it byte-identical for a user who never opted in.
    #[test]
    fn shim_dir_is_write_denied_once_it_exists() {
        // The profile resolves tool dirs from XDG_DATA_HOME, which other tests
        // set; without the lock the two profiles below can differ.
        crate::with_env_lock_no_xdg(|| {
            // Not under the system temp dir: that is a writable tree of its own,
            // and would make `~/.local` a pinned ancestor rather than the root.
            let tmp = profile_tempdir(".cplt-shim-home-");
            let home = std::fs::canonicalize(tmp.path()).expect("canonical home");
            let project = std::path::Path::new("/projects/app");
            let local = home.join(".local");
            let shims = home.join(".local/share/cplt/bin");
            // Exists up front: an existing write root gains its replace pins.
            std::fs::create_dir_all(&local).expect("mkdir local");
            let extra_write = [local.clone()];
            let mut opts = test_options(project, &home);
            opts.extra_write = &extra_write;

            let before = generate_profile(&opts, &[]);
            assert!(
                !before.contains("cplt PATH shims") && !before.contains(".local/share/cplt"),
                "no shim rules before the user opts in"
            );
            // Byte-identical, not just free of shim rules: a directory next to
            // (and above) the shim dir changes nothing until the shim dir exists.
            std::fs::create_dir_all(home.join(".local/share/cplt")).expect("mkdir parent");
            std::fs::create_dir_all(home.join(".local/share/other")).expect("mkdir other");
            assert_eq!(generate_profile(&opts, &[]), before);

            std::fs::create_dir_all(&shims).expect("mkdir shims");
            let p = generate_profile(&opts, &[]);
            let deny = format!("(deny file-write* (subpath \"{}\"))", shims.display());
            let allow = format!("(allow file-write* (subpath \"{}\"))", local.display());
            let deny_at = p.rfind(&deny).unwrap_or_else(|| panic!("missing {deny}"));
            let allow_at = p.rfind(&allow).unwrap_or_else(|| panic!("missing {allow}"));
            assert!(
                deny_at > allow_at,
                "the deny must come after the allow it narrows"
            );
            for pinned in [home.join(".local/share/cplt"), home.join(".local/share")] {
                let rule = format!(
                    "(deny file-write-unlink (literal \"{}\"))",
                    pinned.display()
                );
                assert!(p.contains(&rule), "missing rename pin {rule}");
            }
            // The grant's root itself is pinned by the writable-root pin
            // (#923), not by the shim rule.
        });
    }

    /// pnpm's macOS config dir: config.yaml is readable, nothing else in the
    /// dir is (auth.ini/rc hold registry tokens) and nothing is writable.
    #[test]
    fn profile_grants_pnpm_macos_config_yaml_read_only() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let p = generate_profile(&test_options(project, home), &[]);
        assert!(p.contains(
            "(allow file-read* (literal \"/Users/test/Library/Preferences/pnpm/config.yaml\"))"
        ));
        let deny =
            "(deny file-write* (literal \"/Users/test/Library/Preferences/pnpm/config.yaml\"))";
        assert!(p.contains(deny), "missing write deny:\n{p}");
        for l in p.lines().filter(|l| l.contains("Library/Preferences/pnpm")) {
            assert!(
                (l.starts_with("(allow file-read* (literal ") || l == deny)
                    && l.contains("config.yaml"),
                "unexpected pnpm prefs rule: {l}"
            );
        }
    }

    /// The pnpm config.yaml stays write-denied when a write grant reaches it:
    /// through a symlink into the writable project, or under `allow.write`.
    /// The denies must come after the grants (SBPL: last match wins).
    #[test]
    fn profile_write_denies_pnpm_config_yaml_under_a_write_grant() {
        let tmp = tempfile::Builder::new()
            .prefix("cplt")
            .tempdir()
            .expect("tempdir");
        let home = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let dots = home.join("dotfiles");
        std::fs::create_dir_all(dots.join("pnpm")).expect("mkdir");
        std::fs::write(dots.join("pnpm/config.yaml"), "registry: x\n").expect("write");
        std::fs::create_dir_all(home.join("Library/Preferences")).expect("mkdir");
        std::os::unix::fs::symlink(dots.join("pnpm"), home.join("Library/Preferences/pnpm"))
            .expect("symlink");
        let extra_write = [home.join("Library")];
        let mut opts = test_options(&dots, &home);
        opts.extra_write = &extra_write;
        let p = generate_profile(&opts, &[]);
        let last_allow = p
            .lines()
            .collect::<Vec<_>>()
            .iter()
            .rposition(|l| l.starts_with("(allow file-write*"))
            .expect("write grants");
        for f in [
            dots.join("pnpm/config.yaml"),
            home.join("Library/Preferences/pnpm/config.yaml"),
        ] {
            let deny = format!("(deny file-write* (literal \"{}\"))", f.display());
            let at = p.lines().position(|l| l == deny);
            assert!(
                at.is_some_and(|i| i > last_allow),
                "{deny} missing or before a write grant:\n{p}"
            );
        }
    }

    /// #522: macOS grants exactly the shared home config list, the same one
    /// Landlock grants (`home_config_files_are_readable` in sandbox_landlock),
    /// and none of the entries Linux used to grant on its own.
    #[test]
    fn profile_grants_the_shared_home_config_files() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        // CI exports XDG_CONFIG_HOME, which adds gh's files elsewhere.
        let p = temp_env::with_vars(
            [("GH_CONFIG_DIR", None::<&str>), ("XDG_CONFIG_HOME", None)],
            || generate_profile(&test_options(project, home), &[]),
        );
        // The section holds exactly the list: an entry chained onto this
        // backend alone fails here.
        let section: std::collections::BTreeSet<&str> = p
            .split(";; Home config files (read-only)\n")
            .nth(1)
            .expect("home config section")
            .lines()
            .take_while(|l| !l.is_empty())
            .filter(|l| !l.contains("(vnode-type DIRECTORY)"))
            .map(|l| {
                l.strip_prefix("(allow file-read* (literal \"/Users/test/")
                    .and_then(|l| l.strip_suffix("\"))"))
                    .unwrap_or_else(|| panic!("unexpected home config rule: {l}"))
            })
            .collect();
        let expected: std::collections::BTreeSet<&str> =
            HOME_CONFIG_FILES.iter().copied().collect();
        // Plus yarn's config dir: the node, not its contents, and only as a
        // directory, so a file hardlinked there is not read through it.
        assert!(p.contains(&format!(
            "(allow file-read* (require-all (literal \"/Users/test/{YARN_CONFIG_DIR}\") \
             (vnode-type DIRECTORY)))"
        )));
        assert_eq!(
            section, expected,
            "macOS home config grants drifted from the shared list"
        );
        // git's XDG ignore/attributes defaults: unreadable, git drops the
        // global ignore rules with only a warning.
        assert!(section.contains(".config/git/ignore"));
        assert!(section.contains(".config/git/attributes"));
        for rel in [
            ".zshrc",
            ".bashrc",
            ".profile",
            ".bash_profile",
            ".zprofile",
            ".node_repl_history",
            ".config/git/credentials",
        ] {
            assert!(
                !p.contains(&format!(
                    "(allow file-read* (literal \"/Users/test/{rel}\"))"
                )),
                "{rel} is not in the shared list and must not be granted"
            );
        }
    }

    /// #830: both cplt state roots are denied for write — the resolved
    /// `$XDG_CONFIG_HOME/cplt` and the legacy `~/.config/cplt`.
    #[test]
    fn profile_denies_both_cplt_state_roots() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let p = temp_env::with_vars(
            [("XDG_CONFIG_HOME", Some("/xdg")), ("CPLT_CONFIG", None)],
            || generate_profile(&test_options(project, home), &[]),
        );
        for dir in ["/xdg/cplt", "/Users/test/.config/cplt"] {
            assert!(
                p.contains(&format!("(deny file-write* (subpath \"{dir}\"))")),
                "{dir} must be write-denied"
            );
        }
    }

    /// git's XDG cleartext credential store is a hard deny, like
    /// `~/.git-credentials`: an `allow.read` on `~/.config/git` does not
    /// re-open it, because the literal deny comes after the grant.
    #[test]
    fn profile_denies_xdg_git_credentials_under_a_granted_config_dir() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let granted = [PathBuf::from("/Users/test/.config/git")];
        let mut opts = test_options(project, home);
        opts.extra_read = &granted;
        let p = generate_profile(&opts, &[]);
        let grant = p
            .find("(allow file-read* (subpath \"/Users/test/.config/git\"))")
            .expect("allow.read ~/.config/git is emitted");
        let deny = p
            .rfind("(deny file-read* (literal \"/Users/test/.config/git/credentials\"))")
            .expect("~/.config/git/credentials is denied");
        assert!(
            deny > grant,
            "the deny must follow the grant (last match wins)"
        );
        assert!(super::super::policy::grant_is_refused(
            home,
            &home.join(".config/git/credentials")
        ));
    }

    /// Finding B: `allow.exec` inside a credential directory was emitted by
    /// `emit_user_allows`, i.e. *before* `emit_deny_rules` re-denies `file-read*`
    /// on the dotfile subpath, and nothing re-allowed it afterwards. So
    /// `allow.exec = ["~/.docker/cli-plugins"]` — a real layout, as is
    /// `~/.terraform.d/plugins` — worked on Linux, where the grant is simply an
    /// additive Landlock rule, and silently did nothing on macOS.
    #[test]
    fn profile_extra_exec_overrides_a_denied_dotfile_directory() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let granted = [PathBuf::from("/Users/test/.docker/cli-plugins")];
        let mut opts = test_options(project, home);
        opts.extra_exec = &granted;
        let p = generate_profile(&opts, &[]);

        let deny = p
            .find("(deny file-read* (subpath \"/Users/test/.docker\"))")
            .expect("the blanket ~/.docker read deny must still be emitted");
        for rule in [
            "(allow file-read* (subpath \"/Users/test/.docker/cli-plugins\"))",
            "(allow file-map-executable (subpath \"/Users/test/.docker/cli-plugins\"))",
        ] {
            let at = p
                .rfind(rule)
                .unwrap_or_else(|| panic!("missing post-deny re-allow: {rule}\n{p}"));
            assert!(
                at > deny,
                "re-allow must come AFTER the subpath deny (SBPL last-match-wins): {rule}"
            );
        }
        // The exec tree still stays read-only.
        assert!(
            p.rfind("(deny file-write* (subpath \"/Users/test/.docker/cli-plugins\"))")
                .is_some_and(|at| at > deny),
            "the write-deny on the exec tree must survive the re-allow:\n{p}"
        );
    }

    /// Finding C: the re-allow used `(literal ...)`, which matches the directory
    /// entry and nothing beneath it, so a grant on a subdirectory of a credential
    /// dir — `~/.aws/sso/cache`, `~/.kube/cache` — granted the whole subtree on
    /// Linux (`path_beneath`) and effectively nothing on macOS. `subpath` makes the
    /// two backends mean the same thing.
    #[test]
    fn profile_extra_read_on_a_subdir_of_a_denied_dotfile_dir_is_a_subtree() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let granted = [PathBuf::from("/Users/test/.aws/sso/cache")];
        let mut opts = test_options(project, home);
        opts.extra_read = &granted;
        let p = generate_profile(&opts, &[]);

        let deny = p
            .find("(deny file-read* (subpath \"/Users/test/.aws\"))")
            .expect("the blanket ~/.aws read deny must still be emitted");
        let allow = p
            .rfind("(allow file-read* (subpath \"/Users/test/.aws/sso/cache\"))")
            .expect("the re-allow must name the subtree, not just the directory entry");
        assert!(allow > deny, "re-allow must come AFTER the subpath deny");
        assert!(
            !p.contains("(allow file-read* (literal \"/Users/test/.aws/sso/cache\"))"),
            "a literal re-allow matches the directory entry only, which is the silent half of #312:\n{p}"
        );
        // Nothing else in ~/.aws is reopened.
        assert!(
            !p.contains("/Users/test/.aws/credentials"),
            "the grant must not reach beyond the path it names:\n{p}"
        );
    }

    /// `allow.write` on a file inside a `DENIED_DOTFILES` directory must reach
    /// the profile as a post-deny re-allow, exactly as `allow.read` does.
    ///
    /// The concrete case: stock `ssh` appends to `~/.ssh/known_hosts` on a first
    /// connection under the default `StrictHostKeyChecking`. Before this, the
    /// write grant was emitted by `emit_user_allows` — i.e. *before*
    /// `emit_deny_rules` — lost to the subpath deny, and did nothing at all on
    /// macOS while working on Linux. Verified against the live sandbox with
    /// `cplt check path --write`, which reported the model/probe mismatch.
    ///
    /// Read comes with write deliberately: a grant that can write a file it
    /// cannot read is not a usable grant, and `emit_user_allows` pairs them the
    /// same way.
    #[test]
    fn profile_extra_write_overrides_a_denied_dotfile_file() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let granted = [PathBuf::from("/Users/test/.ssh/known_hosts")];
        let mut opts = test_options(project, home);
        opts.extra_write = &granted;
        let p = generate_profile(&opts, &[]);

        let deny = p
            .find(r#"(deny file-write* (subpath "/Users/test/.ssh"))"#)
            .expect("the blanket ~/.ssh write deny must still be emitted");
        for rule in [
            r#"(allow file-read* (subpath "/Users/test/.ssh/known_hosts"))"#,
            r#"(allow file-write* (subpath "/Users/test/.ssh/known_hosts"))"#,
        ] {
            // rfind: `emit_user_allows` emits the same read rule earlier for a
            // write grant, and the one that has to outrank the deny is the last.
            let at = p
                .rfind(rule)
                .unwrap_or_else(|| panic!("missing post-deny re-allow: {rule}"));
            assert!(
                at > deny,
                "re-allow must come AFTER the subpath deny (SBPL last-match-wins): {rule}"
            );
        }
        // Scoped to the granted file: a sibling key stays denied.
        assert!(
            !p.contains(r#"(subpath "/Users/test/.ssh/id_ed25519")"#),
            "a write grant must not reopen anything but the file it names:\n{p}"
        );
    }

    /// A grant naming the directory itself is not an override. `sandbox::prepare`
    /// refuses such a run outright (#291), and this is the second line: even if
    /// one reached `generate_profile`, it must not turn into a subpath re-allow
    /// that reopens every key in `~/.ssh`.
    #[test]
    fn profile_never_reopens_a_denied_dotfile_directory_itself() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let granted = [PathBuf::from("/Users/test/.ssh")];
        for (read, write) in [(true, false), (false, true)] {
            let mut opts = test_options(project, home);
            if read {
                opts.extra_read = &granted;
            }
            if write {
                opts.extra_write = &granted;
            }
            let p = generate_profile(&opts, &[]);
            let deny = p
                .find(r#"(deny file-read* (subpath "/Users/test/.ssh"))"#)
                .expect("the blanket ~/.ssh deny must still be emitted");
            assert!(
                !p[deny..]
                    .lines()
                    .any(|l| l.starts_with("(allow")
                        && l.contains(r#"(literal "/Users/test/.ssh")"#)),
                "a directory grant must produce no post-deny re-allow:\n{p}"
            );
        }
    }

    /// H-06: an explicit `--deny-path` on an *ancestor* of a path
    /// `--allow-docker` re-allows (`~/.config` over `~/.config/containers`,
    /// which holds registry `auth.json`) must not be silently reopened — only
    /// that one re-allow is withheld, the rest of the grant stays active.
    #[test]
    fn profile_docker_withholds_reallow_when_deny_path_is_an_ancestor_of_containers() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let deny = [PathBuf::from("/Users/test/.config")];
        let mut opts = test_options(project, home);
        opts.allow_docker = true;
        opts.extra_deny = &deny;
        let p = generate_profile(&opts, &[]);

        assert!(
            !p.contains(r#"(allow file-read* (subpath "/Users/test/.config/containers"))"#),
            "the ~/.config/containers re-allow must not survive an ancestor --deny-path:\n{p}"
        );
        assert!(
            p.contains(r#"(deny file-read* (subpath "/Users/test/.config"))"#),
            "the explicit --deny-path must still be emitted:\n{p}"
        );
        // The rest of Docker stays active — the deny does not touch ~/.docker.
        assert!(
            p.contains(r#"(allow file-read* (subpath "/Users/test/.docker"))"#),
            "an unrelated re-allow must survive a deny on a sibling path:\n{p}"
        );
    }

    /// A `--deny-path` overlapping ONE docker socket withholds only that
    /// socket's re-allow; every other socket and re-allow stays intact. Proves
    /// per-root withholding rather than a whole-grant skip.
    #[test]
    fn profile_docker_withholds_only_the_overlapping_socket() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        // Ancestor of the OrbStack socket only.
        let deny = [PathBuf::from("/Users/test/.orbstack")];
        let mut opts = test_options(project, home);
        opts.allow_docker = true;
        opts.extra_deny = &deny;
        let p = generate_profile(&opts, &[]);

        assert!(
            !p.contains(
                r#"(allow network-outbound (literal "/Users/test/.orbstack/run/docker.sock"))"#
            ),
            "the denied OrbStack socket must be withheld:\n{p}"
        );
        // Other sockets and re-allows survive.
        assert!(
            p.contains(
                r#"(allow network-outbound (literal "/Users/test/.colima/default/docker.sock"))"#
            ),
            "an unrelated socket must survive:\n{p}"
        );
        assert!(
            p.contains(r#"(allow file-read* (subpath "/Users/test/.config/containers"))"#),
            "the containers re-allow must survive a socket-only deny:\n{p}"
        );
        assert!(
            p.contains(r#"(allow file-read* (subpath "/Users/test/.docker"))"#),
            "the ~/.docker re-allow must survive a socket-only deny:\n{p}"
        );
    }

    /// H-06, gpg half: a `--deny-path` on an ancestor of `~/.gnupg` (here
    /// `$HOME`) withholds the GPG re-allows instead of reopening them.
    #[test]
    fn profile_gpg_withheld_when_deny_path_is_an_ancestor_of_gnupg() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let deny = [PathBuf::from("/Users/test")];
        let mut opts = test_options(project, home);
        opts.allow_gpg_signing = true;
        opts.extra_deny = &deny;
        let p = generate_profile(&opts, &[]);

        assert!(
            !p.contains(";; GPG signing (--allow-gpg-signing)"),
            "the GPG re-allow block must not survive an ancestor --deny-path:\n{p}"
        );
        assert!(
            !p.contains(r#"(allow file-read* (literal "/Users/test/.gnupg/"#),
            "no GPG re-allow may survive an ancestor --deny-path:\n{p}"
        );
    }

    /// `sandbox.deny_copilot_dir_exec` is Linux-only (#324): on macOS the
    /// Copilot profile is the same with the key on and off.
    #[cfg(target_os = "macos")]
    #[test]
    fn deny_copilot_dir_exec_leaves_the_macos_profile_unchanged() {
        // Policy generation reads HOME/XDG/PATH: hold the env lock (#832).
        crate::with_env_lock_no_xdg(|| {
            let project = Path::new("/Users/test/repo");
            let home = Path::new("/Users/test");
            let profile = |on: bool| {
                let mut r = crate::config::Config::default()
                    .merge(crate::config::CliFlags::default())
                    .expect("default config merges");
                r.deny_copilot_dir_exec = on;
                let dirs = r.agent_config_dirs(crate::agent::Agent::Copilot, home);
                let mut opts = test_options(project, home);
                opts.agent = crate::agent::Agent::Copilot;
                opts.agent_dirs = &dirs;
                generate_profile(&opts, &[])
            };
            assert_eq!(profile(false), profile(true));
        });
    }

    /// `sandbox.allow_rootless_docker` is Linux-only (#782): it must not
    /// widen the macOS profile.
    #[test]
    fn allow_rootless_docker_leaves_the_macos_profile_unchanged() {
        let project = Path::new("/Users/test/repo");
        let home = Path::new("/Users/test");
        let profile = |on: bool| {
            let mut opts = test_options(project, home);
            opts.allow_rootless_docker = on;
            generate_profile(&opts, &[])
        };
        assert_eq!(profile(false), profile(true));
    }

    /// `--project-dir <subdir>` with `sandbox.agents_md`: the root AGENTS.md
    /// cplt writes is readable as one literal, and nothing else in the root
    /// is granted (#252). A refused path emits nothing.
    #[test]
    fn root_agents_md_is_a_read_only_literal() {
        let project = std::path::Path::new("/Users/test/repo/apps/web");
        let home = std::path::Path::new("/Users/test");
        let file = std::path::Path::new("/Users/test/repo/AGENTS.md");
        let mut opts = test_options(project, home);
        opts.root_agents_md = Some(file);
        let p = generate_profile(&opts, &[]);

        assert!(p.contains(r#"(allow file-read* (literal "/Users/test/repo/AGENTS.md"))"#));
        assert!(!p.contains(r#"(allow file-write* (literal "/Users/test/repo/AGENTS.md"))"#));
        assert!(!p.contains(r#"(subpath "/Users/test/repo")"#));

        let refused = home.join(".netrc");
        opts.root_agents_md = Some(&refused);
        let p = generate_profile(&opts, &[]);
        assert!(!p.contains(r#"(allow file-read* (literal "/Users/test/.netrc"))"#));
    }

    /// #277: a Copilot user signed in through `gh`, nothing exported. With
    /// `sandbox.keychain_substitute` off the Keychain grant stays, `gh` is never
    /// asked, and no token var is set; with it on the grant is gone and the
    /// extracted token reaches the child as GH_TOKEN.
    #[allow(clippy::disallowed_methods)] // never spawned: only its env is inspected
    #[test]
    fn copilot_gh_token_replaces_keychain_only_when_key_on() {
        use crate::agent::Agent;
        let project = Path::new("/Users/test/repo");
        let home = Path::new("/Users/test");
        let unset: [(&str, Option<&str>); 3] = [
            ("GH_TOKEN", None),
            ("GITHUB_TOKEN", None),
            ("COPILOT_GITHUB_TOKEN", None),
        ];
        temp_env::with_vars(unset, || {
            for enabled in [false, true] {
                let asked = std::cell::Cell::new(false);
                let sub = crate::sandbox::keychain_substitute_with(
                    Agent::Copilot,
                    home,
                    &[],
                    enabled,
                    true,
                    || {
                        asked.set(true);
                        Some("tok".into())
                    },
                );
                assert_eq!(asked.get(), enabled, "gh asked with key={enabled}");

                let mut opts = test_options(project, home);
                opts.agent = Agent::Copilot;
                opts.keychain_substitute = sub.clone();
                let granted =
                    generate_profile(&opts, &[]).contains("/Users/test/Library/Keychains");
                assert_eq!(granted, !enabled, "Keychain grant with key={enabled}");

                let mut cmd = std::process::Command::new("/usr/bin/true");
                crate::sandbox::exec::apply_deny_env_and_credential(&mut cmd, &[], sub.as_ref());
                let token = cmd
                    .get_envs()
                    .find(|(k, _)| *k == "GH_TOKEN")
                    .and_then(|(_, v)| v);
                assert_eq!(
                    token,
                    enabled.then_some(std::ffi::OsStr::new("tok")),
                    "GH_TOKEN with key={enabled}"
                );
            }
        });
    }

    /// Unset `sandbox.keychain_substitute` is on for Copilot only; an
    /// explicit value wins for every agent, so `false` restores the grant.
    #[test]
    fn keychain_substitute_default_is_per_agent() {
        use crate::agent::Agent;
        use crate::sandbox::keychain_substitute_enabled as on;
        for &agent in Agent::ALL {
            assert_eq!(
                on(agent, None),
                matches!(agent, Agent::Copilot | Agent::Claude),
                "{agent:?} default"
            );
            assert!(on(agent, Some(true)), "{agent:?} explicit true");
            assert!(!on(agent, Some(false)), "{agent:?} explicit false");
        }
    }

    /// Every env var any agent's substitute could come from, cleared so the
    /// host shell cannot decide these tests.
    const SUBSTITUTE_VARS: [(&str, Option<&str>); 4] = [
        ("GH_TOKEN", None),
        ("GITHUB_TOKEN", None),
        ("COPILOT_GITHUB_TOKEN", None),
        ("CLAUDE_CODE_OAUTH_TOKEN", None),
    ];

    /// Run the decision with key on and a `gh` that would answer, and report
    /// whether `gh` was asked.
    fn decide(
        agent: crate::agent::Agent,
        deny_env: &[String],
        macos: bool,
        gh: Option<&str>,
    ) -> (Option<crate::agent::KeychainSubstitute>, bool) {
        let asked = std::cell::Cell::new(false);
        let sub = crate::sandbox::keychain_substitute_with(
            agent,
            Path::new("/Users/test"),
            deny_env,
            true,
            macos,
            || {
                asked.set(true);
                gh.map(str::to_string)
            },
        );
        (sub, asked.get())
    }

    /// Only Copilot takes gh's token. Every other agent, key on and on macOS,
    /// gets no substitute from it and never makes cplt run `gh`.
    #[test]
    fn gh_token_substitute_is_copilot_only() {
        use crate::agent::Agent;
        temp_env::with_vars(SUBSTITUTE_VARS, || {
            for &agent in Agent::ALL.iter().filter(|a| **a != Agent::Copilot) {
                let (sub, asked) = decide(agent, &[], true, Some("tok"));
                assert_eq!(sub, None, "{agent:?} got a substitute");
                assert!(!asked, "{agent:?} made cplt run gh");
            }
        });
    }

    /// Fail-safe: `gh` has no token (not signed in, timed out, not
    /// installed). The run keeps the Keychain rather than launching Copilot
    /// with neither.
    #[test]
    fn gh_without_a_token_keeps_the_keychain() {
        use crate::agent::Agent;
        temp_env::with_vars(SUBSTITUTE_VARS, || {
            let (sub, asked) = decide(Agent::Copilot, &[], true, None);
            assert!(asked, "gh must be asked before giving up");
            assert_eq!(sub, None);
            let mut opts = test_options(Path::new("/Users/test/repo"), Path::new("/Users/test"));
            opts.agent = Agent::Copilot;
            opts.keychain_substitute = sub;
            assert!(generate_profile(&opts, &[]).contains("/Users/test/Library/Keychains"));
        });
    }

    /// #695: with the key unset, Claude drops the Keychain grant only when
    /// CLAUDE_CODE_OAUTH_TOKEN is set and not in `deny.env`.
    #[test]
    fn claude_oauth_token_drops_keychain_by_default() {
        use crate::agent::Agent;
        let granted = |deny: &[String]| {
            let enabled = crate::sandbox::keychain_substitute_enabled(Agent::Claude, None);
            let sub = crate::sandbox::keychain_substitute_with(
                Agent::Claude,
                Path::new("/Users/test"),
                deny,
                enabled,
                true,
                || None,
            );
            let mut opts = test_options(Path::new("/Users/test/repo"), Path::new("/Users/test"));
            opts.agent = Agent::Claude;
            opts.keychain_substitute = sub;
            generate_profile(&opts, &[]).contains("/Users/test/Library/Keychains")
        };
        temp_env::with_vars(SUBSTITUTE_VARS, || {
            assert!(granted(&[]), "no token keeps grant");
        });
        let mut vars = SUBSTITUTE_VARS;
        vars[3].1 = Some("dummy");
        temp_env::with_vars(vars, || {
            assert!(!granted(&[]), "token drops grant");
            assert!(
                granted(&["CLAUDE_CODE_OAUTH_TOKEN".into()]),
                "denied token keeps grant"
            );
        });
    }

    /// Linux never asks `gh`, and `deny.env` picks which name carries the
    /// token — or, with all three denied, whether there is one at all.
    #[test]
    fn gh_token_substitute_honours_platform_and_deny_env() {
        use crate::agent::{Agent, KeychainSubstitute};
        let var_of = |s: Option<KeychainSubstitute>| match s {
            Some(KeychainSubstitute::GhToken { var, .. }) => Some(var),
            other => panic!("expected a GhToken substitute, got {other:?}"),
        };
        temp_env::with_vars(SUBSTITUTE_VARS, || {
            let (sub, asked) = decide(Agent::Copilot, &[], false, Some("tok"));
            assert_eq!(sub, None, "Linux has no Keychain grant to trade");
            assert!(!asked, "Linux must not run gh for it");

            let (sub, _) = decide(Agent::Copilot, &["GH_TOKEN".into()], true, Some("tok"));
            assert_eq!(var_of(sub), Some("GITHUB_TOKEN"));

            let all: Vec<String> = ["GH_TOKEN", "GITHUB_TOKEN", "COPILOT_GITHUB_TOKEN"]
                .map(String::from)
                .to_vec();
            let (sub, asked) = decide(Agent::Copilot, &all, true, Some("tok"));
            assert_eq!(sub, None, "no name left to carry the token");
            assert!(!asked, "nothing to hand over, so gh must not run");
        });
    }

    fn test_options<'a>(
        project_dir: &'a std::path::Path,
        home_dir: &'a std::path::Path,
    ) -> SandboxConfig<'a> {
        SandboxConfig {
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
            keychain_substitute: None,
            use_bubblewrap: None,
            allow_git_config_write: true,
        }
    }

    /// Emit just the developer-tools block with `xcode_select_link` pointed at a
    /// symlink under test control, so every `xcode-select` configuration can be
    /// exercised on a machine that only has one.
    fn tool_dirs_block(home: &Path, xcode_select_link: &Path) -> String {
        let mut sb = String::new();
        emit_tool_dirs(
            &mut sb,
            home,
            Some(&[]),
            Some(&[]),
            crate::agent::Agent::Copilot,
            &[],
            false,
            xcode_select_link,
            false,
        );
        sb
    }

    fn link_to(dir: &Path, target: &Path) -> PathBuf {
        let link = dir.join("xcode_select_link");
        std::os::unix::fs::symlink(target, &link).expect("symlink");
        link
    }

    /// A stand-in for a versioned Xcode: a real directory, because the resolver
    /// canonicalizes the link target and a path that does not exist is not
    /// granted.
    fn fake_xcode(home: &Path, name: &str) -> PathBuf {
        let dev = home
            .join("Applications")
            .join(name)
            .join("Contents/Developer");
        std::fs::create_dir_all(&dev).expect("mkdir");
        dev
    }

    /// #342: the selected developer directory is granted, not just the literal
    /// default. `/usr/bin/git` and the other xcrun shims dlopen libxcrun.dylib
    /// from here; on a versioned Xcode the literal grant covers nothing they use
    /// and every one of them exits 1 inside the sandbox.
    #[test]
    fn versioned_xcode_developer_dir_is_granted() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        let dev = std::fs::canonicalize(fake_xcode(&home, "Xcode_26.6.app")).unwrap();
        let sb = tool_dirs_block(&home, &link_to(&home, &dev));
        let dev = dev.display();
        assert!(
            sb.contains(&format!("(allow file-read* (subpath \"{dev}\"))")),
            "selected developer dir must be readable:\n{sb}"
        );
        assert!(
            sb.contains(&format!("(allow file-map-executable (subpath \"{dev}\"))")),
            "libxcrun.dylib must be mappable from the selected developer dir:\n{sb}"
        );
    }

    /// No link (or an unreadable one) falls back to the literal default install,
    /// which stays in `TOOL_READ_DIRS` for exactly this case.
    #[test]
    fn absent_xcode_select_link_falls_back_to_the_literal() {
        let tmp = tempfile::tempdir().unwrap();
        let sb = tool_dirs_block(tmp.path(), &tmp.path().join("does_not_exist"));
        assert!(
            sb.contains(
                "(allow file-read* (subpath \"/Applications/Xcode.app/Contents/Developer\"))"
            ),
            "default install must remain granted when nothing is selected:\n{sb}"
        );
    }

    /// A `/var/db/xcode_select_link` that is a regular file rather than a
    /// symlink — the shape this file reportedly had on older macOS — must fall
    /// back rather than grant a subpath on the file itself.
    #[test]
    fn regular_file_xcode_select_link_grants_nothing_extra() {
        let tmp = tempfile::tempdir().unwrap();
        let link = tmp.path().join("xcode_select_link");
        std::fs::write(&link, "/Applications/Xcode_26.6.app/Contents/Developer\n").unwrap();
        let sb = tool_dirs_block(tmp.path(), &link);
        assert!(
            !sb.contains(&format!("(subpath \"{}\"", link.display())),
            "the link file itself must never be granted:\n{sb}"
        );
    }

    /// Command Line Tools: `xcode_select` points at a directory `TOOL_READ_DIRS`
    /// already grants, so no second rule is emitted for it.
    #[test]
    fn command_line_tools_selection_emits_no_duplicate_grant() {
        let tmp = tempfile::tempdir().unwrap();
        let clt = Path::new("/Library/Developer/CommandLineTools");
        let sb = tool_dirs_block(tmp.path(), &link_to(tmp.path(), clt));
        let clt = clt.display();
        assert_eq!(
            sb.matches(&format!("(allow file-read* (subpath \"{clt}\"))"))
                .count(),
            1,
            "CommandLineTools is already in TOOL_READ_DIRS:\n{sb}"
        );
    }

    /// The link is root-owned, but a grant that follows a symlink still gets the
    /// widening check every other resolved path gets. A link to `/` or to $HOME
    /// would hand the sandbox the whole machine.
    #[test]
    fn xcode_select_link_to_an_unsafe_root_is_not_granted() {
        for target in ["/", "/tmp", "/Users", "/Applications"] {
            let tmp = tempfile::tempdir().unwrap();
            let home = std::fs::canonicalize(tmp.path()).unwrap();
            let sb = tool_dirs_block(&home, &link_to(&home, Path::new(target)));
            for granted in [target, "/private/tmp"] {
                assert!(
                    !sb.contains(&format!("(allow file-read* (subpath \"{granted}\"))")),
                    "xcode-select pointing at {target} must not widen the sandbox:\n{sb}"
                );
            }
        }
        // $HOME itself, via a target that only reaches it through `..` — the
        // case that needs the target canonicalized before it is checked.
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        let escape = fake_xcode(&home, "Xcode.app").join("../../../..");
        let sb = tool_dirs_block(&home, &link_to(&home, &escape));
        let home = home.display();
        assert!(
            !sb.contains(&format!("(allow file-read* (subpath \"{home}\"))")),
            "a link target escaping to $HOME must not be granted:\n{sb}"
        );
        assert!(
            !sb.contains(".."),
            "no un-normalized path may reach the profile:\n{sb}"
        );
    }

    #[test]
    fn relative_repo_deny_path_is_emitted_absolute() {
        // Issue #179, macOS half: a relative `.cplt.toml` deny path used to be
        // interpolated verbatim as `(deny file-read* (subpath "secrets"))`.
        // Seatbelt accepts that without a compile error and the rule matches
        // nothing — a silent fail-open. apply_repo_config now anchors it.
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");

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
        resolved.apply_repo_config(&repo_config, project, &[]);

        let mut opts = test_options(project, home);
        opts.extra_deny = &resolved.deny_paths;
        let p = generate_profile(&opts, &[]);

        assert!(
            p.contains(r#"(deny file-read* (subpath "/projects/app/secrets"))"#),
            "repo deny path must reach SBPL as an absolute subpath"
        );
        assert!(
            !p.contains(r#"(subpath "secrets")"#),
            "a bare relative subpath compiles but never matches — fail-open"
        );
    }

    #[test]
    fn default_path_allows_wildcard_443() {
        // Regression guard: with proxy_forced=false the broad `*:443` allowance
        // must remain exactly as before #53.
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let opts = test_options(project, home);
        assert!(!opts.proxy_forced);
        let p = generate_profile(&opts, &[]);

        assert!(p.contains("(allow network-outbound (remote tcp \"*:443\"))"));
        // #815: must not be family-agnostic, or UDP/443 (QUIC) bypasses the proxy.
        assert!(!p.contains("(remote ip \"*:443\")"));
    }

    #[test]
    fn dev_write_is_an_allowlist_not_the_whole_tree() {
        // GHSA-q3p2-6x2x-8w8w: `(allow file-write* (subpath "/dev"))` covered
        // /dev/ttysNNN — the PTY slave of every other terminal window the same
        // user has open. Writing one lands bytes in that terminal's master read
        // buffer, so the emulator renders them: display forgery and OSC 52
        // clipboard writes. Reads stay broad; only the write side is narrowed.
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let p = generate_profile(&test_options(project, home), &[]);

        assert!(
            !p.contains(r#"(allow file-write* (subpath "/dev"))"#),
            "blanket /dev write is back — every peer terminal is writable again"
        );
        assert!(
            p.contains(r#"(allow file-read* (subpath "/dev"))"#),
            "device reads are still needed (/dev/urandom, terminfo probes)"
        );
        // Spelled out rather than looped over DEV_WRITE_LITERALS: iterating the
        // production list would make this assertion vacuous the moment an entry
        // is deleted, which is the failure it exists to catch.
        for dev in [
            "/dev/null",
            "/dev/zero",
            "/dev/random",
            "/dev/urandom",
            "/dev/tty",
            "/dev/ptmx",
        ] {
            assert!(
                p.contains(&format!(r#"(allow file-write* (literal "{dev}"))"#)),
                "{dev} must stay writable — a session that cannot write it fails confusingly"
            );
        }
        assert!(
            p.contains(r#"(allow file-write* (subpath "/dev/fd"))"#),
            "/dev/fd covers /dev/stdin, /dev/stdout and /dev/stderr (symlinks \
             into it, and Seatbelt matches the resolved path)"
        );
        // No *allow* may name a specific terminal: that is the whole bug.
        // (A deny may — see `dev_ttys_reads_are_denied`.)
        for line in p.lines().filter(|l| l.contains("/dev/ttys")) {
            assert!(
                line.starts_with("(deny "),
                "only a deny may name a /dev/ttysNNN node, got: {line}"
            );
        }
        assert!(
            !DEV_WRITE_LITERALS.contains(&"/dev/console"),
            "/dev/console is the system console, not this process's terminal"
        );
    }

    /// The read half of GHSA-q3p2-6x2x-8w8w, and the worse half. Opening a
    /// peer terminal's slave for reading *consumes* its input queue: the agent
    /// captures what the user types in that window and the real reader never
    /// sees those bytes.
    #[test]
    fn dev_ttys_reads_are_denied() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let p = generate_profile(&test_options(project, home), &[]);

        let allow = p
            .find(r#"(allow file-read* (subpath "/dev"))"#)
            .expect("device reads are still needed (/dev/urandom, terminfo)");
        let deny = p
            .find(r#"(deny file-read* (regex #"^/dev/ttys"))"#)
            .expect("peer terminal reads must be denied — this is keystroke capture");
        // SBPL is last-match-wins: before the allow, the deny would do nothing.
        assert!(
            deny > allow,
            "the /dev/ttys read deny must come AFTER the blanket /dev read allow"
        );
        // /dev/tty is a different node and always resolves to the caller's own
        // controlling terminal, so it must stay readable.
        assert!(
            !p.contains(r#"(deny file-read* (literal "/dev/tty"))"#),
            "/dev/tty is the caller's own terminal — denying it breaks every TUI"
        );
    }

    #[test]
    fn dev_ttys_read_deny_survives_user_allows() {
        // The deny sits in the device block rather than the trailing deny
        // block, so ordering has to be checked against what comes after it.
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let repos = vec![std::path::PathBuf::from("/Users/test/Repos")];

        let mut opts = test_options(project, home);
        opts.extra_read = &repos;
        opts.extra_write = &repos;
        let p = generate_profile(&opts, &[]);

        let deny = p
            .find(r#"(deny file-read* (regex #"^/dev/ttys"))"#)
            .expect("deny must be emitted");
        let after = &p[deny..];
        assert!(
            !after.contains(r#"(allow file-read* (subpath "/dev"))"#),
            "a rule after the deny re-opens every peer terminal for reading"
        );
        assert!(
            !after.contains(r#"(allow file-read* (subpath "/"))"#),
            "a root-level read allow after the deny would re-open it too"
        );
    }

    #[test]
    fn granting_dev_reopens_the_terminal_devices_on_purpose() {
        // Documented break-glass: `--allow-write /dev` (which emits a read
        // allow as well) restores PTY allocation, because openpty() opens the
        // new slave O_RDWR. That is why the deny is overridable at all. If
        // this ever stops holding, docs/known-impacts.md is lying.
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let dev = vec![std::path::PathBuf::from("/dev")];

        let mut opts = test_options(project, home);
        opts.extra_write = &dev;
        let p = generate_profile(&opts, &[]);

        let deny = p
            .find(r#"(deny file-read* (regex #"^/dev/ttys"))"#)
            .expect("deny must be emitted");
        let after = &p[deny..];
        assert!(
            after.contains(r#"(allow file-read* (subpath "/dev"))"#)
                && after.contains(r#"(allow file-write* (subpath "/dev"))"#),
            "--allow-write /dev must restore both halves, or the break-glass \
             documented in known-impacts.md does not work"
        );
    }

    #[test]
    fn deny_dns_closes_resolver_socket_and_dnssd_mach() {
        // #653: socket for libc getaddrinfo, Mach for Network.framework.
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let sock = r#"(allow network-outbound (literal "/private/var/run/mDNSResponder"))"#;
        let mach =
            r#"(deny mach-lookup (global-name-regex #"^com\.apple\.(dnssd\.|mDNSResponder)"))"#;
        let mut opts = test_options(project, home);
        opts.proxy_forced = true;
        opts.proxy_port = Some(8080);
        let nsurl = r#"(deny mach-lookup (global-name-regex #"^com\.apple\.nsurlsessiond"))"#;
        let open = generate_profile(&opts, &[]);
        assert!(open.contains(sock) && !open.contains(mach));
        // nsurlsessiond is closed under plain proxy_forced, after the allow.
        let at = open
            .find(nsurl)
            .expect("proxy_forced must deny nsurlsessiond");
        assert!(at > open.find("(allow mach-lookup)\n").unwrap());
        assert!(!open[at..].contains("(allow mach-lookup"));
        opts.proxy_forced = false;
        assert!(!generate_profile(&opts, &[]).contains(nsurl));
        opts.proxy_forced = true;
        opts.deny_dns = true;
        let p = generate_profile(&opts, &[]);
        assert!(!p.contains(sock), "deny_dns must drop the resolver socket");
        // Last match wins: the Mach deny must follow the blanket allow.
        let allow = p.find("(allow mach-lookup)\n").unwrap();
        let deny = p
            .find(mach)
            .expect("deny_dns must deny the dnssd Mach services");
        assert!(deny > allow);
        assert!(
            !p[deny..].contains("(allow mach-lookup"),
            "no later mach-lookup allow may reopen dnssd"
        );
        assert!(
            p[deny..].contains(
                r#"(deny mach-lookup (global-name-regex #"^com\.apple\.nsurlsessiond"))"#
            )
        );
        // An allow.socket entry for the resolver must not reopen it.
        let sock_entry = [std::path::PathBuf::from("/private/var/run/mDNSResponder")];
        opts.extra_socket = &sock_entry;
        let p = generate_profile(&opts, &[]);
        let last = p.lines().rfind(|l| l.contains("mDNSResponder"));
        assert_eq!(
            last,
            Some(r#"(deny network-outbound (literal "/private/var/run/mDNSResponder"))"#)
        );
    }

    #[test]
    fn proxy_forced_replaces_443_with_localhost_proxy() {
        // #53: with proxy_forced=true the broad `*:443` rule is dropped and the
        // only outbound allowance is `localhost:{proxy_port}` — SBPL can pin to
        // localhost, so macOS gets full enforcement with no residual.
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let mut opts = test_options(project, home);
        opts.proxy_forced = true;
        opts.proxy_port = Some(8080);
        let p = generate_profile(&opts, &[]);

        assert!(
            p.contains("(allow network-outbound (remote tcp \"localhost:8080\"))"),
            "proxy_forced must pin outbound to the localhost proxy port"
        );
        assert!(
            !p.contains("\"*:443\""),
            "proxy_forced must drop the broad *:443 allowance"
        );
    }

    #[test]
    fn localhost_sendfile_allow_precedes_remote_denies_and_requires_opt_in() {
        let project = Path::new("/projects/app");
        let home = Path::new("/Users/test");
        let local = "(allow network-outbound (local ip \"localhost:*\"))";
        let remote_deny = "(deny network-outbound (remote ip \"*:*\"))";
        for (any, forced) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut opts = test_options(project, home);
            opts.allow_localhost_any = any;
            opts.proxy_forced = forced;
            let profile = generate_profile(&opts, &[]);
            assert_eq!(profile.contains(local), any && !forced);
            assert_eq!(profile.contains(remote_deny), any && !forced);
            if any && !forced {
                let local_pos = profile.find(local).unwrap();
                let deny_pos = profile.find(remote_deny).unwrap();
                let tcp_pos = profile
                    .find("(deny network-outbound (remote tcp))")
                    .unwrap();
                let allow_pos = profile
                    .find("(allow network-outbound (remote ip \"localhost:*\"))")
                    .unwrap();
                assert!(local_pos < deny_pos && deny_pos < tcp_pos && tcp_pos < allow_pos);
            }
        }
    }

    #[test]
    fn extra_ports_are_direct_egress_in_default_mode_only() {
        // #297: `--allow-port 9999` emits `(remote tcp "*:9999")`, a direct path
        // to any remote host on that port. Under proxy_forced that path must be
        // gone, or the "no residual" claim on the rule above is false. The same
        // options run both ways, so the assertion can only pass by the gate.
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let ports = [9999u16];

        let mut opts = test_options(project, home);
        opts.extra_ports = &ports;
        let default_mode = generate_profile(&opts, &[]);
        assert!(
            default_mode.contains("(allow network-outbound (remote tcp \"*:9999\"))"),
            "default mode must still honour --allow-port"
        );

        opts.proxy_forced = true;
        opts.proxy_port = Some(8080);
        let forced = generate_profile(&opts, &[]);
        assert!(
            !forced.contains("*:9999"),
            "proxy_forced must not emit a direct remote path for an extra port"
        );
        assert!(
            forced.contains("(allow network-outbound (remote tcp \"localhost:8080\"))"),
            "proxy_forced still pins egress to the localhost proxy port"
        );
    }

    /// #126 Tier 1b: SBPL uses last-match-wins, so every security `(deny ...)`
    /// MUST be emitted AFTER the broader `(allow ...)` it overrides. Nothing
    /// asserted this ordering, so reordering a deny before its allow (silently
    /// permitting `.git/config` writes or credential reads) left every other test
    /// green. This pins the byte-offset ordering for the sensitive rules.
    #[test]
    fn sensitive_denies_come_after_their_broader_allows() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let p = generate_profile(&test_options(project, home), &[]);

        // Helper: assert `allow` appears strictly before `deny` in the profile.
        let assert_deny_after_allow = |allow: &str, deny: &str| {
            let a = p
                .find(allow)
                .unwrap_or_else(|| panic!("expected allow rule missing from profile: {allow}"));
            let d = p
                .find(deny)
                .unwrap_or_else(|| panic!("expected deny rule missing from profile: {deny}"));
            assert!(
                a < d,
                "SBPL last-match-wins violated: deny must come AFTER its allow.\n  \
                 allow @ {a}: {allow}\n  deny  @ {d}: {deny}"
            );
        };

        // Project-dir write allow must precede the .git write denies it overrides.
        assert_deny_after_allow(
            r#"(allow file-write* (subpath "/projects/app"))"#,
            r#"(deny file-write* (subpath "/projects/app/.git/hooks"))"#,
        );
        assert_deny_after_allow(
            r#"(allow file-write* (subpath "/projects/app"))"#,
            r#"(deny file-write* (literal "/projects/app/.git/config"))"#,
        );
        assert_deny_after_allow(
            r#"(allow file-write* (subpath "/projects/app"))"#,
            r#"(deny file-write* (literal "/projects/app/.cplt.toml"))"#,
        );

        // The broad ~/.m2 tool-dir read allow must precede the credential-file deny
        // (`.m2/settings.xml` lives inside the allowed dir — DENIED_HOME_SUBPATHS).
        assert_deny_after_allow(
            r#"(allow file-read* (subpath "/Users/test/.m2"))"#,
            r#"(deny file-read* (literal "/Users/test/.m2/settings.xml"))"#,
        );
        assert_deny_after_allow(
            r#"(allow file-read* (subpath "/Users/test/.gradle"))"#,
            r#"(deny file-read* (literal "/Users/test/.gradle/gradle.properties"))"#,
        );

        // The worktree block is only emitted when there IS a common dir, and
        // `test_options` has none — so re-generate with one. Without this the
        // two orderings below are never exercised at all.
        let common = std::path::Path::new("/Users/test/main/.git");
        let mut opts = test_options(project, home);
        opts.git_common_dir = Some(common);
        // A user allow broad enough to cover the main repo: the worktree denies
        // used to sit next to the worktree allow, where this would reopen them.
        let extra_write = [std::path::PathBuf::from("/Users/test")];
        opts.extra_write = &extra_write;
        let p = generate_profile(&opts, &[]);

        let assert_deny_after_allow = |allow: &str, deny: &str| {
            let a = p
                .find(allow)
                .unwrap_or_else(|| panic!("expected allow rule missing from profile: {allow}"));
            let d = p
                .find(deny)
                .unwrap_or_else(|| panic!("expected deny rule missing from profile: {deny}"));
            assert!(
                a < d,
                "SBPL last-match-wins violated: deny must come AFTER its allow.\n  \
                 allow @ {a}: {allow}\n  deny  @ {d}: {deny}"
            );
        };

        // The worktree grant hands out read+write on the main repo's .git, which
        // can sit anywhere under $HOME — including inside a DENIED_DOTFILES
        // directory. Those denies beat it only because `emit_deny_rules` runs
        // after `emit_git_worktree`, which nothing asserted before now.
        assert_deny_after_allow(
            r#"(allow file-read* (subpath "/Users/test/main/.git"))"#,
            r#"(deny file-read* (subpath "/Users/test/.ssh"))"#,
        );
        assert_deny_after_allow(
            r#"(allow file-write* (subpath "/Users/test/main/.git"))"#,
            r#"(deny file-write* (subpath "/Users/test/.ssh"))"#,
        );

        // And the worktree's own persistence denies must outlast every allow,
        // the user's included — which is why they are emitted at the end of the
        // profile rather than beside the grant they qualify.
        assert_deny_after_allow(
            r#"(allow file-write* (subpath "/Users/test"))"#,
            r#"(deny file-write* (subpath "/Users/test/main/.git/hooks"))"#,
        );
        assert_deny_after_allow(
            r#"(allow file-write* (subpath "/Users/test"))"#,
            r#"(deny file-write* (literal "/Users/test/main/.git/config"))"#,
        );
        assert_deny_after_allow(
            r#"(allow file-write* (subpath "/Users/test"))"#,
            r#"(deny file-write-unlink (literal "/Users/test/main/.git"))"#,
        );
    }

    /// #191 / #323: Gradle provisions toolchain JDKs into `~/.gradle/jdks` and
    /// Kotlin/Native its LLVM into `~/.konan/dependencies`, each inside the
    /// `(deny process-exec (subpath ...))` that `emit_tool_dirs` emits for
    /// dependency stores — `javac` and K/N's `clang++` got EPERM. The carve-out
    /// only works if it is emitted AFTER that deny (last-match-wins), and the
    /// paired write-deny only closes the write-then-exec hole if it is emitted
    /// after every write allow, including a user `allow.write`. Byte offsets,
    /// not `contains`, because ordering is the whole point.
    #[test]
    fn toolchain_exec_allow_comes_after_the_store_exec_deny() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let mut opts = test_options(project, home);
        // Worst case for the write-deny: the user has opened up both stores.
        let extra_write = [
            std::path::PathBuf::from("/Users/test/.gradle"),
            std::path::PathBuf::from("/Users/test/.konan"),
        ];
        opts.extra_write = &extra_write;
        let p = generate_profile(&opts, &[]);

        let at = |rule: &str| {
            p.find(rule)
                .unwrap_or_else(|| panic!("rule missing from profile: {rule}"))
        };

        for (store, toolchain) in [
            (".gradle", ".gradle/jdks"),
            (".konan", ".konan/dependencies"),
        ] {
            // Last against last: the tool-dir deny and the allow.write deny
            // both precede the final allow, or the toolchain stops executing.
            let last = |rule: String| {
                p.rfind(&rule)
                    .unwrap_or_else(|| panic!("rule missing from profile: {rule}"))
            };
            let exec_deny = last(format!(
                r#"(deny process-exec (subpath "/Users/test/{store}"))"#
            ));
            let exec_allow = last(format!(
                r#"(allow process-exec (subpath "/Users/test/{toolchain}"))"#
            ));
            assert!(
                exec_deny < exec_allow,
                "{toolchain} exec allow @ {exec_allow} must come AFTER the {store} exec deny @ {exec_deny}"
            );

            let store_write = format!(r#"(allow file-write* (subpath "/Users/test/{store}"))"#);
            let write_allow = at(&store_write);
            let user_write_allow = p
                .rfind(&store_write)
                .expect("user allow.write rule missing");
            let write_deny = at(&format!(
                r#"(deny file-write* (subpath "/Users/test/{toolchain}"))"#
            ));
            assert!(
                write_allow < write_deny && user_write_allow < write_deny,
                "{toolchain} write deny @ {write_deny} must come AFTER every {store} write allow \
                 (tool dir @ {write_allow}, user allow.write @ {user_write_allow})"
            );

            // Stronger than the two known allows above: nothing emitted later may
            // re-grant write over the exec-allowed subtree. Guards against a future
            // emit_* being appended after emit_toolchain_write_deny.
            let last_write_allow = p
                .rfind("(allow file-write*")
                .expect("profile has no write allows at all");
            assert!(
                last_write_allow < write_deny,
                "the {toolchain} write deny @ {write_deny} must be the LAST rule \
                 touching write on this subtree; a later (allow file-write*) @ \
                 {last_write_allow} would reopen write-then-exec"
            );
        }
    }

    /// #323: K/N opens `~/.konan/dependencies/cache/.lock` for writing on every
    /// build, inside the exec-allowed, write-denied toolchain tree. It gets
    /// `file-write-data` on that one literal, after the deny — never
    /// `file-write*`, whose create/unlink/link/mode rights would let the agent
    /// put an executable of its own at an exec-allowed path.
    #[test]
    fn konan_lock_is_writable_as_data_only() {
        let mut opts = test_options(
            std::path::Path::new("/projects/app"),
            std::path::Path::new("/Users/test"),
        );
        // Worst case: user write grants over both stores.
        let extra_write = [
            PathBuf::from("/Users/test/.gradle"),
            PathBuf::from("/Users/test/.konan"),
        ];
        opts.extra_write = &extra_write;
        let p = generate_profile(&opts, &[]);
        let lock = "/Users/test/.konan/dependencies/cache/.lock";
        let lock_rule = format!(r#"(allow file-write-data (literal "{lock}"))"#);
        let allow = p
            .find(&lock_rule)
            .unwrap_or_else(|| panic!("lock data-write allow missing\n{p}"));

        for toolchain in PROVISIONED_TOOLCHAINS {
            let tree = PathBuf::from(format!("/Users/test/{toolchain}"));
            let deny_rule = format!(r#"(deny file-write* (subpath "{}"))"#, tree.display());
            let deny = p.find(&deny_rule).expect("toolchain write deny missing");
            if toolchain.starts_with(".konan") {
                assert!(allow > deny, "the lock allow must follow the write deny");
            }
            // Any write allow after the deny whose path is inside the tree, or
            // an ancestor of it, reopens write-then-exec. Only the lock may.
            for line in p[deny..]
                .lines()
                .filter(|l| l.starts_with("(allow file-write"))
            {
                if line == lock_rule {
                    continue;
                }
                let Some(raw) = line.split('"').nth(1) else {
                    continue;
                };
                let path = PathBuf::from(raw.trim_start_matches('^').replace('\\', ""));
                assert!(
                    !path.starts_with(&tree) && !tree.starts_with(&path),
                    "{line} after the {toolchain} write deny reopens write on it\n{p}"
                );
            }
        }
        for line in p.lines().filter(|l| l.contains(lock)) {
            assert!(
                line.starts_with("(allow file-write-data "),
                "the lock may only get file-write-data: {line}"
            );
        }
    }

    /// The lock allow is emitted after the user's `--deny-path` rules, so a
    /// deny covering the lock or an ancestor must withhold it rather than be
    /// silently reopened (last-match-wins). An unrelated deny must not.
    #[test]
    fn konan_lock_allow_is_withheld_under_an_overlapping_deny_path() {
        let lock =
            r#"(allow file-write-data (literal "/Users/test/.konan/dependencies/cache/.lock"))"#;
        for (deny, withheld) in [
            ("/Users/test/.konan", true),
            ("/Users/test/.konan/dependencies/cache/.lock", true),
            ("/Users/test", true),
            ("/Users/test/.gradle", false),
        ] {
            let extra_deny = [PathBuf::from(deny)];
            let mut opts = test_options(
                std::path::Path::new("/projects/app"),
                std::path::Path::new("/Users/test"),
            );
            opts.extra_deny = &extra_deny;
            let p = generate_profile(&opts, &[]);
            assert_eq!(
                !p.contains(lock),
                withheld,
                "--deny-path {deny}: lock allow withheld should be {withheld}\n{p}"
            );
        }
    }

    #[test]
    fn proxy_forced_without_port_fails_closed_no_443() {
        // Defensive fail-closed: proxy_forced with no proxy port is a
        // contradiction the orchestration prevents, but the profile must still
        // omit `*:443` (deny remote TCP) rather than re-emit the broad allow.
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let mut opts = test_options(project, home);
        opts.proxy_forced = true;
        opts.proxy_port = None;
        let p = generate_profile(&opts, &[]);

        assert!(
            !p.contains("\"*:443\""),
            "fail-closed: proxy_forced without a port must not emit *:443"
        );
    }

    /// Issue #247: a repo nested under a writable root got no git-persistence
    /// denies at all, so `~/code/other-repo/.git/hooks/post-checkout` was
    /// writable and ran unsandboxed on the user's next git operation there.
    ///
    /// The kernel behaviour behind these strings was verified with
    /// `sandbox-exec` against a real nested repository: the hook plant, the
    /// `.git/config` append, the `mv .git .gitbak` rename and the pointer-file
    /// rewrite are all refused, while `git add`/`commit`/`checkout -b`/`stash`/
    /// `gc` inside that repo — and every write under `src/`, `target/`,
    /// `.github/` — still succeed.
    #[test]
    fn nested_repos_under_every_writable_root_get_git_denies() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let mut opts = test_options(project, home);
        let extra_write = [std::path::PathBuf::from("/Users/test/code")];
        opts.extra_write = &extra_write;
        let p = generate_profile(&opts, &[]);

        for root in ["/projects/app", "/Users/test/code"] {
            let esc = root.replace('.', r"\.");
            for rule in [
                format!(
                    "(deny file-write* (regex #\"^{esc}/.+/\\.git/(hooks|config|commondir|modules|refs/remotes/[^/]+/HEAD|info/exclude|remotes|branches)($|/)\"))"
                ),
                format!("(deny file-write-unlink (regex #\"^{esc}/.+/\\.git$\"))"),
                format!("(deny file-write-data (regex #\"^{esc}/.+/\\.git$\"))"),
            ] {
                assert!(p.contains(&rule), "missing for {root}: {rule}\n{p}");
            }
        }

        // Last-match-wins: nothing may re-open write after these.
        let nested_deny = p
            .rfind(
                "/.+/\\.git/(hooks|config|commondir|modules|refs/remotes/[^/]+/HEAD|info/exclude|remotes|branches)",
            )
            .expect("nested deny missing");
        let last_write_allow = p.rfind("(allow file-write*").expect("no write allows");
        assert!(
            last_write_allow < nested_deny,
            "a write allow @ {last_write_allow} comes after the nested git deny @ {nested_deny}"
        );
    }

    /// #267: goose auto-spawns MCP servers from `.agents/plugins/`, so a
    /// manifest the agent writes runs on the HOST next session. Denied for
    /// every writable root, not just the project: a granted sibling repo is as
    /// exposed, and the payload fires whichever agent opens that repo.
    #[test]
    fn agents_plugins_is_denied_for_every_writable_root() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let mut opts = test_options(project, home);
        let extra_write = [std::path::PathBuf::from("/Users/test/code")];
        opts.extra_write = &extra_write;
        let p = generate_profile(&opts, &[]);

        for root in ["/projects/app", "/Users/test/code"] {
            let rule = format!("(deny file-write* (subpath \"{root}/.agents/plugins\"))");
            assert!(p.contains(&rule), "missing for {root}: {rule}");
        }

        // Last-match-wins: the deny has to outlive every user allow.write, or a
        // grant on the project reopens the whole thing.
        let deny = p
            .rfind("/.agents/plugins\"))")
            .expect("plugins deny must be emitted");
        let last_allow = p
            .rfind("(allow file-write*")
            .expect("a write allow must be emitted");
        assert!(
            last_allow < deny,
            "a write allow at {last_allow} comes after the plugins deny at {deny}"
        );
    }

    /// A repo nested under a writable root has the same exposure: the manifest
    /// fires whichever agent next opens THAT repo, not the granted one. Same
    /// gap #247 found for `.git/hooks`, and the same regex shape closes it.
    #[test]
    fn agents_plugins_is_denied_in_nested_repos_too() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let mut opts = test_options(project, home);
        let extra_write = [std::path::PathBuf::from("/Users/test/code")];
        opts.extra_write = &extra_write;
        let p = generate_profile(&opts, &[]);

        for root in ["/projects/app", "/Users/test/code"] {
            let esc = root.replace('.', r"\.");
            let rule = format!(
                "(deny file-write* (require-all (regex #\"^{esc}/.+/\\.agents/plugins($|/)\")"
            );
            assert!(p.contains(&rule), "missing nested deny for {root}: {rule}");
        }
    }

    /// #339: `.github/hooks/*.json` is a Copilot CLI hook load path inside the
    /// writable project directory. A hook the agent writes there runs on the
    /// next *unsandboxed* Copilot session in that repo — and unlike the
    /// `~/.copilot` paths it needs no grant at all, since the project dir is
    /// writable by definition. Denied for every writable root, because a
    /// granted sibling repo is as exposed as the project.
    #[test]
    fn github_hooks_is_denied_for_every_writable_root() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let mut opts = test_options(project, home);
        let extra_write = [std::path::PathBuf::from("/Users/test/code")];
        opts.extra_write = &extra_write;
        let p = generate_profile(&opts, &[]);

        for root in ["/projects/app", "/Users/test/code"] {
            let rule = format!("(deny file-write* (subpath \"{root}/.github/hooks\"))");
            assert!(p.contains(&rule), "missing for {root}: {rule}");
        }

        // Last-match-wins: an `allow.write` on the project must not reopen it.
        let deny = p
            .rfind("/.github/hooks\"))")
            .expect("github hooks deny must be emitted");
        let last_allow = p
            .rfind("(allow file-write*")
            .expect("a write allow must be emitted");
        assert!(
            last_allow < deny,
            "a write allow at {last_allow} comes after the .github/hooks deny at {deny}"
        );
    }

    /// The hook fires for whoever next opens *that* repo, so a repo nested
    /// under a writable root needs the same deny — the #247 shape.
    #[test]
    fn github_hooks_is_denied_in_nested_repos_too() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let mut opts = test_options(project, home);
        let extra_write = [std::path::PathBuf::from("/Users/test/code")];
        opts.extra_write = &extra_write;
        let p = generate_profile(&opts, &[]);

        for root in ["/projects/app", "/Users/test/code"] {
            let esc = root.replace('.', r"\.");
            let rule = format!(
                "(deny file-write* (require-all (regex #\"^{esc}/.+/\\.github/hooks($|/)\")"
            );
            assert!(p.contains(&rule), "missing nested deny for {root}: {rule}");
        }
    }

    /// Scoped to `hooks/`. Workflows, instruction files and agent prompts under
    /// `.github/` are ordinary repo content, and CI is a different boundary —
    /// denying the tree would break writes nothing asked to break.
    #[test]
    fn github_dir_itself_is_not_denied() {
        let p = generate_profile(
            &test_options(
                std::path::Path::new("/projects/app"),
                std::path::Path::new("/Users/test"),
            ),
            &[],
        );
        assert!(
            !p.contains("(deny file-write* (subpath \"/projects/app/.github\"))"),
            "only .github/hooks is denied, not the whole tree"
        );
    }

    /// The four `(rel, is_tree)` groups H-11 protects: OpenCode's plugin/tool
    /// subdirs (subtrees) and root configs (files), Claude's hook carriers and
    /// skills-dir plugin manifest, Pi's extension dir and settings file. Kept as
    /// one list so a table addition shows up as a diff on this test too.
    const H11_PATHS: &[(&str, bool)] = &[
        (".opencode/plugins", true),
        (".opencode/plugin", true),
        (".opencode/tools", true),
        (".opencode/tool", true),
        ("opencode.json", false),
        ("opencode.jsonc", false),
        (".claude/settings.json", false),
        (".claude/settings.local.json", false),
        (".claude-plugin", true),
        (".mcp.json", false),
        (".pi/extensions", true),
        (".pi/settings.json", false),
    ];

    /// H-11: every path a supported agent auto-executes from the project
    /// directory is write-denied for every writable root, subtree or file as the
    /// vector requires, with the last-match-wins ordering behind every allow.
    #[test]
    fn h11_agent_persistence_paths_denied_for_every_writable_root() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let mut opts = test_options(project, home);
        let extra_write = [std::path::PathBuf::from("/Users/test/code")];
        opts.extra_write = &extra_write;
        let p = generate_profile(&opts, &[]);

        let last_allow = p
            .rfind("(allow file-write*")
            .expect("a write allow must be emitted");

        for root in ["/projects/app", "/Users/test/code"] {
            for &(rel, is_tree) in H11_PATHS {
                let shape = if is_tree { "subpath" } else { "literal" };
                let rule = format!("(deny file-write* ({shape} \"{root}/{rel}\"))");
                assert!(p.contains(&rule), "missing for {root}: {rule}");
                // Must outlive every user allow.write, or a grant reopens it.
                let deny = p
                    .rfind(&format!("{root}/{rel}\"))"))
                    .unwrap_or_else(|| panic!("{rel} deny must be emitted for {root}"));
                assert!(
                    last_allow < deny,
                    "a write allow at {last_allow} comes after the {root}/{rel} deny at {deny}"
                );
            }
        }
    }

    /// A repo nested under a writable root exposes the same auto-exec paths to
    /// whichever agent next opens THAT repo, so they join the nested-repo
    /// alternation — the #247 shape, with the `.` in each rel escaped. This is
    /// also what reaches `.claude/skills/*/.claude-plugin` and `.opencode/opencode.json`.
    #[test]
    fn h11_agent_persistence_paths_denied_in_nested_repos_too() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let mut opts = test_options(project, home);
        let extra_write = [std::path::PathBuf::from("/Users/test/code")];
        opts.extra_write = &extra_write;
        let p = generate_profile(&opts, &[]);

        for root in ["/projects/app", "/Users/test/code"] {
            let esc = root.replace('.', r"\.");
            for &(rel, _) in H11_PATHS {
                let esc_rel = rel.replace('.', r"\.");
                let rule =
                    format!("(deny file-write* (require-all (regex #\"^{esc}/.+/{esc_rel}($|/)\")");
                assert!(
                    p.contains(&rule),
                    "missing nested deny for {root} {rel}: {rule}"
                );
            }
        }
    }

    /// Scoped precisely: `.opencode/`, `.claude/` and `.pi/` each hold session
    /// or generated state their agent writes every run (OpenCode's
    /// node_modules/.gitignore, Claude's projects/history, Pi's skills/prompts),
    /// so only the executable-bearing paths inside are denied, never the dir.
    #[test]
    fn h11_agent_config_dirs_not_denied_wholesale() {
        let p = generate_profile(
            &test_options(
                std::path::Path::new("/projects/app"),
                std::path::Path::new("/Users/test"),
            ),
            &[],
        );
        for dir in [".opencode", ".claude", ".pi"] {
            assert!(
                !p.contains(&format!(
                    "(deny file-write* (subpath \"/projects/app/{dir}\"))"
                )),
                "only the auto-exec path inside {dir} is denied, not the whole tree"
            );
        }
    }

    /// #341: `.git/info/exclude` is a local, uncommitted gitignore. Writing it
    /// hides every path it names from `git status` — the review step people
    /// actually perform — so an agent can conceal what it plants. Emitted for
    /// every gitdir the profile names, like the rest of `PROTECTED_IN_GITDIR`.
    #[test]
    fn git_info_exclude_is_denied_in_every_gitdir() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let mut opts = test_options(project, home);
        let extra_write = [std::path::PathBuf::from("/Users/test/code")];
        opts.extra_write = &extra_write;
        let p = generate_profile(&opts, &[]);

        for root in ["/projects/app", "/Users/test/code"] {
            let rule = format!("(deny file-write* (literal \"{root}/.git/info/exclude\"))");
            assert!(p.contains(&rule), "missing for {root}: {rule}");
        }

        let deny = p
            .rfind("/.git/info/exclude\"))")
            .expect("info/exclude deny must be emitted");
        let last_allow = p
            .rfind("(allow file-write*")
            .expect("a write allow must be emitted");
        assert!(
            last_allow < deny,
            "a write allow at {last_allow} comes after the info/exclude deny at {deny}"
        );
    }

    /// #743: git still resolves remote names through the legacy
    /// `<gitdir>/remotes/<name>` and `<gitdir>/branches/<name>` files, so a
    /// planted one defines a remote without touching the denied `config`.
    #[test]
    fn legacy_remote_dirs_are_denied_in_every_gitdir() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let mut opts = test_options(project, home);
        let extra_write = [std::path::PathBuf::from("/Users/test/code")];
        opts.extra_write = &extra_write;
        let p = generate_profile(&opts, &[]);

        for root in ["/projects/app", "/Users/test/code"] {
            for dir in ["remotes", "branches"] {
                let rule = format!("(deny file-write* (subpath \"{root}/.git/{dir}\"))");
                assert!(p.contains(&rule), "missing for {root}: {rule}");
            }
        }
    }

    /// GHSA-cm6f-3wjh-x9qx: `refs/remotes/<remote>/HEAD` names the branch
    /// `protect_default_branch_only` refuses pushes to, and every `cplt exec`
    /// re-reads it before the sandbox exists — so a rewrite that survives one
    /// launch retargets the guard on the next. The remote's name is not known
    /// when the profile is generated, hence the wildcard component.
    #[test]
    fn remote_head_symref_is_denied_in_every_gitdir() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let mut opts = test_options(project, home);
        let extra_write = [std::path::PathBuf::from("/Users/test/code")];
        opts.extra_write = &extra_write;
        let p = generate_profile(&opts, &[]);

        for root in ["/projects/app", "/Users/test/code"] {
            let esc = escape_regex(root);
            let rule =
                format!("(deny file-write* (regex #\"^{esc}/\\.git/refs/remotes/[^/]+/HEAD$\"))");
            assert!(p.contains(&rule), "missing for {root}: {rule}");
        }
        // Only HEAD — `git fetch` must keep writing the remote-tracking
        // branches next to it, so `refs/remotes` is never denied as a tree.
        assert!(
            !p.contains("(deny file-write* (subpath \"/projects/app/.git/refs"),
            "refs/remotes must not be denied as a subtree — it would break git fetch"
        );
        // A repo nested under a writable root is reached by the alternation.
        assert!(
            p.contains(
                "(deny file-write* (regex #\"^/projects/app/.+/\\.git/(hooks|config|commondir|modules|refs/remotes/[^/]+/HEAD|info/exclude|remotes|branches)($|/)\"))"
            ),
            "the remote HEAD symref must reach the nested-repo alternation:\n{p}"
        );
    }

    /// The leaf deny above is only worth what its path is worth. With
    /// `refs/remotes` renameable, `mv .git/refs/remotes .git/x && >     /// .git/x/origin/HEAD && mv .git/x .git/refs/remotes` writes the symref
    /// without ever touching a denied path (reproduced against the built binary
    /// on macOS, git 2.55). Every ancestor of a protected name is pinned
    /// against rename and unlink; the directories stay writable, because git
    /// writes refs into them on every fetch.
    #[test]
    fn protected_path_ancestors_are_pinned_against_rename() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let mut opts = test_options(project, home);
        let extra_write = [std::path::PathBuf::from("/Users/test/code")];
        opts.extra_write = &extra_write;
        let p = generate_profile(&opts, &[]);

        let anc = "info|refs|refs/remotes|refs/remotes/[^/]+";
        assert_eq!(
            ancestor_alternation(PROTECTED_IN_GITDIR),
            anc,
            "derived from the table, so a new nested entry cannot skip its ancestors"
        );
        for root in ["/projects/app", "/Users/test/code"] {
            let esc = escape_regex(root);
            let rule = format!("(deny file-write-unlink (regex #\"^{esc}/\\.git/({anc})$\"))");
            assert!(p.contains(&rule), "missing for {root}: {rule}");
        }
        // Nested repos get the same pin — the walk-around does not care how
        // deep the repository sits under the writable root.
        assert!(
            p.contains(&format!(
                "(deny file-write-unlink (regex #\"^/projects/app/.+/\\.git/({anc})$\"))"
            )),
            "the ancestor pin must reach nested repos:\n{p}"
        );
        // Unlink only. `refs/remotes/origin/<branch>` is written on every
        // fetch, so a `file-write*` deny here would break git outright.
        assert!(
            !p.contains(&format!(
                "(deny file-write* (regex #\"^/projects/app/\\.git/({anc})$\"))"
            )),
            "the ancestors must stay writable"
        );
    }

    /// A file hidden in a nested repo is hidden from the same `git status`, so
    /// `info/exclude` joins the nested alternation rather than stopping at the
    /// gitdirs the profile can name.
    #[test]
    fn git_info_exclude_is_denied_in_nested_repos_too() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let p = generate_profile(&test_options(project, home), &[]);
        assert!(
            p.contains(
                "(deny file-write* (regex #\"^/projects/app/.+/\\.git/(hooks|config|commondir|modules|refs/remotes/[^/]+/HEAD|info/exclude|remotes|branches)($|/)\"))"
            ),
            "info/exclude must reach the nested-repo alternation:\n{p}"
        );
    }

    /// GHSA-39xf-9j26-f82m: the same ancestor hole as above, one tree over and
    /// worse. `.github/hooks` and `.agents/plugins` were denied but `.github`
    /// and `.agents` were renameable, so `mv .github .gh2 && echo evil >
    /// .gh2/hooks/evil.json && mv .gh2 .github` planted a Copilot hook — which
    /// runs on the HOST, unsandboxed, in a later session — without ever writing
    /// a denied path (reproduced against the built binary on macOS).
    #[test]
    fn project_protected_path_ancestors_are_pinned_against_rename() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let mut opts = test_options(project, home);
        let extra_write = [std::path::PathBuf::from("/Users/test/code")];
        opts.extra_write = &extra_write;
        let p = generate_profile(&opts, &[]);

        let anc = r"\.agents|\.claude|\.github|\.opencode|\.pi";
        assert_eq!(
            ancestor_alternation(PROTECTED_IN_ROOT),
            anc,
            "derived from the table, so a new entry cannot skip its ancestors"
        );
        for root in ["/projects/app", "/Users/test/code"] {
            let esc = escape_regex(root);
            let rule = format!("(deny file-write-unlink (regex #\"^{esc}/({anc})$\"))");
            assert!(p.contains(&rule), "missing for {root}: {rule}");
            // A repo nested under a writable root has the same walk-around.
            let nested =
                format!("(deny file-write-unlink (require-all (regex #\"^{esc}/.+/({anc})$\")");
            assert!(
                p.contains(&nested),
                "missing nested pin for {root}: {nested}"
            );
        }
        // Unlink only. `.github/workflows`, `.claude/` session state and
        // `.opencode/`'s generated files are written in an ordinary session.
        assert!(
            !p.contains(&format!(
                "(deny file-write* (regex #\"^/projects/app/({anc})$\"))"
            )),
            "the ancestors must stay writable"
        );
    }

    /// #313: `.cplt.toml` was denied only at the writable root, so
    /// `~/code/other-repo/.cplt.toml` stayed writable under `allow.write =
    /// ["~/code"]` and a later `--project-dir ~/code/other-repo` read it.
    #[test]
    fn cplt_toml_is_denied_in_nested_repos_too() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let mut opts = test_options(project, home);
        let extra_write = [std::path::PathBuf::from("/Users/test/code")];
        opts.extra_write = &extra_write;
        let p = generate_profile(&opts, &[]);

        for root in ["/projects/app", "/Users/test/code"] {
            let esc = root.replace('.', r"\.");
            let rule = format!(
                "(deny file-write* (require-all (regex #\"^{esc}/.+/\\.cplt\\.toml($|/)\")"
            );
            assert!(p.contains(&rule), "missing nested deny for {root}: {rule}");
        }
    }

    /// #313, the other half: `git submodule update --init` reads `.gitmodules`
    /// directly, so the nested variant is not covered by the nested
    /// `.git/config` deny the way the old rationale claimed.
    #[test]
    fn gitmodules_is_denied_in_nested_repos_too() {
        let project = std::path::Path::new("/projects/app");
        let home = std::path::Path::new("/Users/test");
        let p = generate_profile(&test_options(project, home), &[]);
        assert!(
            p.contains(
                "(deny file-write* (require-all (regex #\"^/projects/app/.+/\\.gitmodules($|/)\")"
            ),
            "missing nested .gitmodules deny:\n{p}"
        );
    }

    /// The rest of `.agents/` is ordinary state with no auto-execution. Denying
    /// it wholesale would break writes nothing asked to break.
    #[test]
    fn agents_dir_itself_is_not_denied() {
        let p = generate_profile(
            &test_options(
                std::path::Path::new("/projects/app"),
                std::path::Path::new("/Users/test"),
            ),
            &[],
        );
        assert!(
            !p.contains("(deny file-write* (subpath \"/projects/app/.agents\"))"),
            "only .agents/plugins is denied, not the whole tree"
        );
    }

    /// A path is interpolated into a regex, so its metacharacters must not be.
    /// `~/code/v1.0+rc` would otherwise match `v1X0rc`, `v1X00rc`, and more.
    #[test]
    fn nested_gitdir_regex_escapes_path_metacharacters() {
        let project = std::path::Path::new("/projects/v1.0+rc[x]");
        let home = std::path::Path::new("/Users/test");
        let p = generate_profile(&test_options(project, home), &[]);

        assert!(
            p.contains(
                r#"(deny file-write-unlink (regex #"^/projects/v1\.0\+rc\[x\]/.+/\.git$"))"#
            ),
            "path metacharacters not escaped:\n{p}"
        );
    }

    /// Issue #244: `allow.read` entries are canonicalized, so a dotfile-managed
    /// `~/.npmrc` symlink used to miss the `home.join(file)` comparison and the
    /// re-allow was silently never emitted.
    #[test]
    fn symlinked_credential_file_still_gets_its_reallow() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        std::fs::create_dir_all(home.join("dotfiles")).expect("mkdir");
        std::fs::write(home.join("dotfiles/npmrc"), "//r/:_authToken=x\n").expect("write");
        std::os::unix::fs::symlink(home.join("dotfiles/npmrc"), home.join(".npmrc"))
            .expect("symlink");

        let project = home.join("proj");
        std::fs::create_dir_all(&project).expect("mkdir");
        let mut opts = test_options(&project, &home);
        // What canonicalize_paths / resolve_config_path would put in extra_read.
        let extra_read = [std::fs::canonicalize(home.join(".npmrc")).expect("canonicalize")];
        assert_eq!(extra_read[0], home.join("dotfiles/npmrc"));
        opts.extra_read = &extra_read;
        let p = generate_profile(&opts, &[]);

        let home_str = home.display();
        assert!(
            p.contains(&format!(
                "(allow file-read* (literal \"{home_str}/.npmrc\"))"
            )),
            "re-allow for the symlinked ~/.npmrc missing from profile:\n{p}"
        );
        // SBPL checks the resolved path, so that is the pair that decides.
        let target = extra_read[0].display();
        let deny = p
            .rfind(&format!("(deny file-read* (literal \"{target}\"))"))
            .expect("deny at the resolved path");
        let reallow = p
            .rfind(&format!("(allow file-read* (literal \"{target}\"))"))
            .expect("re-allow at the resolved path");
        assert!(reallow > deny, "the re-allow must follow the deny:\n{p}");
    }

    /// Same class, `DENIED_DOTFILES` half: a symlinked `~/.aws` must still get
    /// the targeted re-allow, on both spellings the deny uses.
    #[test]
    fn symlinked_denied_dotfile_dir_still_gets_its_reallow() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        std::fs::create_dir_all(home.join("dotfiles/aws")).expect("mkdir");
        std::fs::write(home.join("dotfiles/aws/config"), "[default]\n").expect("write");
        std::os::unix::fs::symlink(home.join("dotfiles/aws"), home.join(".aws")).expect("symlink");

        let project = home.join("proj");
        std::fs::create_dir_all(&project).expect("mkdir");
        let mut opts = test_options(&project, &home);
        let extra_read = [std::fs::canonicalize(home.join(".aws/config")).expect("canonicalize")];
        opts.extra_read = &extra_read;
        let p = generate_profile(&opts, &[]);

        let home_str = home.display();
        assert!(
            p.contains(&format!(
                "(allow file-read* (subpath \"{home_str}/.aws/config\"))"
            )),
            "re-allow naming the $HOME path missing from profile:\n{p}"
        );
    }

    /// With `~/.ssh` and `~/.netrc` symlinked into a dotfiles dir that a grant
    /// covers, the denies are emitted at the resolved paths too, after the
    /// grant: SBPL checks only the resolved path, so the `$HOME` spelling alone
    /// left the key readable. A per-file `allow.read` inside `~/.ssh` is
    /// re-allowed after that deny, so it still works.
    #[test]
    fn symlinked_credentials_are_denied_at_the_target_after_the_grant() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let dots = home.join("dotfiles");
        std::fs::create_dir_all(dots.join("ssh")).expect("mkdir");
        std::fs::write(dots.join("ssh/known_hosts"), "h\n").expect("write");
        std::fs::write(dots.join("netrc"), "machine x\n").expect("write");
        std::os::unix::fs::symlink(dots.join("ssh"), home.join(".ssh")).expect("symlink");
        std::os::unix::fs::symlink(dots.join("netrc"), home.join(".netrc")).expect("symlink");

        let project = home.join("proj");
        std::fs::create_dir_all(&project).expect("mkdir");
        let mut opts = test_options(&project, &home);
        let extra_read = [dots.clone(), dots.join("ssh/known_hosts")];
        opts.extra_read = &extra_read;
        let p = generate_profile(&opts, &[]);

        let d = dots.display();
        let pos = |rule: String| {
            p.rfind(&rule)
                .unwrap_or_else(|| panic!("missing {rule}:\n{p}"))
        };
        let grant = pos(format!("(allow file-read* (subpath \"{d}\"))"));
        for deny in [
            format!("(deny file-read* (subpath \"{d}/ssh\"))"),
            format!("(deny file-write* (subpath \"{d}/ssh\"))"),
            format!("(deny file-read* (literal \"{d}/netrc\"))"),
            format!("(deny file-write* (literal \"{d}/netrc\"))"),
        ] {
            assert!(pos(deny.clone()) > grant, "{deny} must follow the grant");
        }
        let deny_ssh = pos(format!("(deny file-read* (subpath \"{d}/ssh\"))"));
        let reallow = pos(format!(
            "(allow file-read* (subpath \"{d}/ssh/known_hosts\"))"
        ));
        assert!(
            reallow > deny_ssh,
            "the per-file re-allow must follow the deny"
        );
        // The per-file re-allow must not widen into the whole directory.
        assert!(
            !p.lines()
                .any(|l| l.starts_with("(allow") && l.contains(&format!("(subpath \"{d}/ssh\")"))),
            "the credential dir itself must not be re-allowed:\n{p}"
        );
    }

    /// Every profile line that allows something at or under `target`.
    fn allows_under(p: &str, target: &Path) -> Vec<String> {
        let t = target.display().to_string();
        p.lines()
            .filter(|l| {
                l.starts_with("(allow")
                    && (l.contains(&format!("\"{t}\"")) || l.contains(&format!("\"{t}/")))
            })
            .map(str::to_string)
            .collect()
    }

    /// `--deny-path` is canonical, so with `~/.docker` or `~/.gnupg` symlinked
    /// it names the target (or an ancestor of it). `--allow-docker` and
    /// `--allow-gpg-signing` re-allow at the target too, after the user's
    /// deny, so the overlap check has to see the target spelling or the
    /// re-allow reopens what the user denied.
    #[test]
    fn deny_path_on_a_symlinked_docker_or_gnupg_target_withholds_the_reallow() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let dots = home.join("dotfiles");
        for d in ["docker", "gnupg"] {
            std::fs::create_dir_all(dots.join(d)).expect("mkdir");
            std::os::unix::fs::symlink(dots.join(d), home.join(format!(".{d}"))).expect("symlink");
        }
        let project = home.join("proj");
        std::fs::create_dir_all(&project).expect("mkdir");

        for deny in [dots.join("docker"), dots.join("gnupg"), dots.clone()] {
            let extra_deny = [deny.clone()];
            let mut opts = test_options(&project, &home);
            opts.extra_deny = &extra_deny;
            opts.allow_docker = true;
            opts.allow_gpg_signing = true;
            let p = generate_profile(&opts, &[]);
            for target in [dots.join("docker"), dots.join("gnupg")] {
                if !target.starts_with(&deny) {
                    continue;
                }
                let got = allows_under(&p, &target);
                assert!(
                    got.is_empty(),
                    "--deny-path {} must keep {} closed, got {got:?}",
                    deny.display(),
                    target.display()
                );
            }
        }
    }

    /// A real `~/.gnupg` whose `gpg.conf` links into a denied dotfiles dir:
    /// the per-file re-allow resolves to the target, so the overlap check has
    /// to look there too, not only at `~/.gnupg`.
    #[test]
    fn deny_path_on_a_linked_gnupg_file_target_withholds_the_reallow() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let dots = home.join("dotfiles");
        std::fs::create_dir_all(dots.join("gnupg")).expect("mkdir");
        std::fs::create_dir_all(home.join(".gnupg")).expect("mkdir");
        std::fs::write(dots.join("gnupg/gpg.conf"), "\n").expect("write");
        std::os::unix::fs::symlink(dots.join("gnupg/gpg.conf"), home.join(".gnupg/gpg.conf"))
            .expect("symlink");
        let project = home.join("proj");
        std::fs::create_dir_all(&project).expect("mkdir");
        let extra_deny = [dots.clone()];
        let mut opts = test_options(&project, &home);
        opts.extra_deny = &extra_deny;
        opts.allow_gpg_signing = true;
        let p = generate_profile(&opts, &[]);
        let got = allows_under(&p, &dots);
        assert!(got.is_empty(), "--deny-path ~/dotfiles reopened: {got:?}");
    }

    /// A dangling `~/.ssh -> dotfiles/ssh` must be denied at the target, so
    /// the agent cannot create it inside a writable grant and fill it.
    #[test]
    fn dangling_credential_link_is_denied_at_its_future_target() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let dots = home.join("dotfiles");
        std::fs::create_dir_all(&dots).expect("mkdir");
        std::os::unix::fs::symlink("dotfiles/ssh", home.join(".ssh")).expect("symlink");
        let opts = test_options(&dots, &home);
        let p = generate_profile(&opts, &[]);
        let d = dots.display();
        for rule in [
            format!("(deny file-read* (subpath \"{d}/ssh\"))"),
            format!("(deny file-write* (subpath \"{d}/ssh\"))"),
        ] {
            assert!(p.contains(&rule), "missing {rule}:\n{p}");
        }
    }

    /// An `allow.read` inside a not-yet-created entry under a symlinked
    /// `~/.config` gets its re-allow at the target, after the deny there.
    #[test]
    fn reallow_under_a_missing_entry_in_a_symlinked_config_dir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let cfg = home.join("dotfiles/config");
        std::fs::create_dir_all(&cfg).expect("mkdir");
        std::os::unix::fs::symlink(&cfg, home.join(".config")).expect("symlink");
        let project = home.join("proj");
        std::fs::create_dir_all(&project).expect("mkdir");
        let file = cfg.join("gcloud/configurations/config_default");
        let extra_read = [file.clone()];
        let mut opts = test_options(&project, &home);
        opts.extra_read = &extra_read;
        let p = generate_profile(&opts, &[]);
        let deny = p
            .rfind(&format!(
                "(deny file-read* (subpath \"{}\"))",
                cfg.join("gcloud").display()
            ))
            .unwrap_or_else(|| panic!("deny at the target missing:\n{p}"));
        let reallow = p
            .rfind(&format!(
                "(allow file-read* (subpath \"{}\"))",
                file.display()
            ))
            .unwrap_or_else(|| panic!("re-allow at the target missing:\n{p}"));
        assert!(reallow > deny, "the re-allow must follow the deny:\n{p}");
    }

    /// Stow layout with the dotfiles repo as the project: the resolved denies
    /// sit under `ssh/` and `git/`, which the project grant lets the agent
    /// rename. Both must be pinned.
    #[test]
    fn resolved_credential_targets_pin_their_ancestors() {
        let (_tmp, home, dots) = stow_home();
        let opts = test_options(&dots, &home);
        let p = generate_profile(&opts, &[]);
        let pin = |d: &Path| format!("(deny file-write-unlink (literal \"{}\"))", d.display());
        for d in [dots.join("ssh"), dots.join("git")] {
            assert!(p.contains(&pin(&d)), "missing {}:\n{p}", pin(&d));
        }
        // The target itself needs none: its `file-write*` deny covers unlink.
        assert!(!p.contains(&pin(&dots.join("ssh/.ssh"))), "target pinned");
    }

    /// `~/.ssh -> dotfiles/ssh/.ssh`, `~/.gitconfig -> dotfiles/git/.gitconfig`,
    /// the layout GNU stow produces, with the key and config present.
    ///
    /// In the system temp dir, which the profile makes writable, so every
    /// ancestor of the targets up to `/private/var/folders/<x>` is renameable:
    /// the hard case for the pins. No `.` in the name, because the invariant
    /// walk rejects a `$HOME` that some regex rules carry unescaped.
    fn stow_home() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::Builder::new()
            .prefix("cplt")
            .tempdir()
            .expect("tempdir");
        let home = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let dots = home.join("dotfiles");
        std::fs::create_dir_all(dots.join("ssh/.ssh")).expect("mkdir");
        std::fs::create_dir_all(dots.join("git")).expect("mkdir");
        std::fs::write(dots.join("ssh/.ssh/id_ed25519"), "k\n").expect("write");
        std::fs::write(dots.join("git/.gitconfig"), "[user]\n").expect("write");
        std::os::unix::fs::symlink("dotfiles/ssh/.ssh", home.join(".ssh")).expect("symlink");
        std::os::unix::fs::symlink("dotfiles/git/.gitconfig", home.join(".gitconfig"))
            .expect("symlink");
        (tmp, home, dots)
    }

    /// The rename-pin invariant: no `deny file-write*` may sit under an
    /// ancestor that the sandbox still lets the agent rename away.
    ///
    /// Three separate emitters have shipped the same bug — `PROTECTED_IN_ROOT`
    /// (GHSA-39xf-9j26-f82m), `PROTECTED_IN_GITDIR`, and the Copilot cache
    /// rules (GHSA-8qmv-wxp3-526v). Each time a `deny file-write*` named a path
    /// whose *parent* was inside a broader write grant, so the agent renamed
    /// the parent, rebuilt the tree under a name no rule mentioned, and moved
    /// it back. Reviewing for a fourth is not a control; this is.
    ///
    /// # The rule the walk applies
    ///
    /// Seatbelt checks `file-write-unlink` on the *source path itself* for
    /// `rename(2)`, `unlink(2)` and `rmdir(2)` — not on the containing
    /// directory. A rename also needs the destination name created, and the
    /// destination is a sibling, so it is checked against the ancestor's own
    /// parent. An ancestor `P` of a denied path is therefore a hazard when
    /// **both** hold:
    ///
    /// 1. some sibling of `P` is write-creatable (i.e. `P`'s parent is inside
    ///    an effective `allow file-write*` grant), and
    /// 2. `P` itself is not covered by an effective write-unlink deny.
    ///
    /// The walk climbs from the denied path's immediate parent and stops at the
    /// first ancestor failing (1) — that is "up to the nearest enclosing
    /// `allow file-write*` grant". Every ancestor that satisfies both is
    /// reported.
    ///
    /// # Regexes
    ///
    /// Chosen approach: **normalise the small set of shapes the codebase
    /// actually emits, and panic on anything else.** An unanalysable new shape
    /// is a test failure, not a silent gap. The shapes are
    /// `escape_regex`-quoted literals, `.+` (one or more components), `[^/]+`
    /// (exactly one), top-level `(a|b|c)` alternations, the `($|/)` tail, and
    /// an unanchored tail meaning "this component prefix and anything below".
    ///
    /// A component the rule itself wildcards is skipped rather than reported:
    /// renaming `<root>/x` when the rule reads `^<root>/.+/\.github/hooks`
    /// leaves the rule matching, so it is not an escape.
    ///
    /// A regex with no `^` anchor (`/\.env$`, `/config\.worktree$`) matches by
    /// basename at any depth and so cannot be defeated by renaming an ancestor
    /// at all — it is skipped **only** when it is basename-only (one leading
    /// `/`, no others). Any other unanchored shape panics.
    mod rename_pin_invariant {
        use super::*;

        /// One component of a parsed SBPL path matcher.
        #[derive(Debug, Clone, PartialEq, Eq)]
        enum Seg {
            /// An exact component.
            Lit(String),
            /// Exactly one component, any content (`[^/]+`).
            One,
            /// One or more components (`.+`).
            Many,
            /// One component with this fixed prefix and any suffix — what a
            /// regex that stops mid-component (`^…/Caches/com\.apple\.`) means.
            Prefix(String),
        }

        /// How a matcher ends.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum Tail {
            /// The path itself only (`$`).
            Exact,
            /// The path and everything beneath it (`subpath`, `($|/)`, or a
            /// regex with no end anchor).
            OrDeeper,
        }

        #[derive(Debug, Clone)]
        struct Pattern {
            segs: Vec<Seg>,
            tail: Tail,
        }

        #[derive(Debug, Clone)]
        struct Rule {
            allow: bool,
            op: String,
            pat: Pattern,
            /// The profile line, for the failure message.
            text: String,
        }

        /// Accesses that decide whether a path can be renamed away or removed.
        const UNLINK: &[&str] = &["file-write*", "file-write-unlink"];
        /// Accesses that decide whether a new name can be created.
        const CREATE: &[&str] = &["file-write*", "file-write-create"];
        /// Stand-in component for a name the attacker chooses.
        const PROBE: &str = "cplt-rename-probe";
        /// Placeholder for `[^/]+`, whose `/` is not a component boundary.
        const ONE: &str = "\u{1}";

        impl Pattern {
            fn matches(&self, path: &[&str]) -> bool {
                walk(&self.segs, path, self.tail)
            }
        }

        fn walk(segs: &[Seg], path: &[&str], tail: Tail) -> bool {
            let Some((seg, rest_segs)) = segs.split_first() else {
                return tail == Tail::OrDeeper || path.is_empty();
            };
            if let Seg::Many = seg {
                return (1..=path.len()).any(|n| walk(rest_segs, &path[n..], tail));
            }
            let Some((head, rest)) = path.split_first() else {
                return false;
            };
            let ok = match seg {
                Seg::Lit(s) => *head == s.as_str(),
                Seg::One => true,
                Seg::Prefix(p) => head.starts_with(p.as_str()),
                Seg::Many => unreachable!("handled above"),
            };
            ok && walk(rest_segs, rest, tail)
        }

        /// Split an absolute path into components, dropping the leading empty
        /// one. Panics on a relative path — the profile emits none.
        fn split(path: &str) -> Vec<Seg> {
            assert!(path.starts_with('/'), "not an absolute path: {path}");
            path.split('/')
                .skip(1)
                .filter(|s| !s.is_empty())
                .map(|s| Seg::Lit(s.to_string()))
                .collect()
        }

        /// Undo `policy::escape_regex`, rejecting any metacharacter it would
        /// never have produced.
        fn unescape(raw: &str, rule: &str) -> String {
            let mut out = String::new();
            let mut it = raw.chars();
            while let Some(c) = it.next() {
                if c == '\\' {
                    out.push(
                        it.next()
                            .unwrap_or_else(|| panic!("trailing backslash in `{raw}` of: {rule}")),
                    );
                } else {
                    assert!(
                        !r".*+?[]{}^$|".contains(c),
                        "unanalysable regex component `{raw}` in: {rule}\n\
                         Add it to the known shapes in `rename_pin_invariant` \
                         (and work out what its parent chain means) rather than \
                         loosening this check."
                    );
                    out.push(c);
                }
            }
            out
        }

        /// Expand top-level `(a|b|c)` groups into one string per branch.
        fn expand(s: &str) -> Vec<String> {
            let Some(open) = s.find('(') else {
                return vec![s.to_string()];
            };
            let close = open
                + s[open..]
                    .find(')')
                    .unwrap_or_else(|| panic!("unbalanced group in regex: {s}"));
            let (pre, mid, post) = (&s[..open], &s[open + 1..close], &s[close + 1..]);
            mid.split('|')
                .flat_map(|alt| expand(&format!("{pre}{alt}{post}")))
                .collect()
        }

        /// Parse one SBPL regex into the patterns it stands for.
        ///
        /// Returns an empty vector for a basename-only rule, which no rename of
        /// an ancestor can escape; panics on any shape it cannot account for.
        fn patterns_from_regex(re: &str, rule: &str) -> Vec<Pattern> {
            let Some(body) = re.strip_prefix('^') else {
                assert!(
                    re.starts_with('/') && !re[1..].contains('/'),
                    "unanchored regex that is not basename-only, so its parent \
                     chain cannot be determined: {rule}"
                );
                return Vec::new();
            };
            // `[^/]+` carries a `/` that is not a component boundary, so it
            // is folded to a sentinel before anything splits on `/`.
            let folded = body.replace("[^/]+", ONE);
            let body = folded.as_str();
            let (body, tail, open) = if let Some(b) = body.strip_suffix("($|/)") {
                (b, Tail::OrDeeper, false)
            } else if let Some(b) = body.strip_suffix('$') {
                (b, Tail::Exact, false)
            } else {
                (body, Tail::OrDeeper, true)
            };
            expand(body)
                .iter()
                .map(|variant| {
                    let raw: Vec<&str> = variant.split('/').skip(1).collect();
                    let last = raw.len().saturating_sub(1);
                    let segs = raw
                        .iter()
                        .enumerate()
                        .map(|(i, s)| match *s {
                            ".+" => Seg::Many,
                            _ if *s == ONE => Seg::One,
                            _ if open && i == last => Seg::Prefix(unescape(s, rule)),
                            _ => Seg::Lit(unescape(s, rule)),
                        })
                        .collect();
                    Pattern { segs, tail }
                })
                .collect()
        }

        /// Every `(allow|deny) file-write…` rule in the profile, in order.
        fn parse_rules(profile: &str) -> Vec<Rule> {
            let mut rules = Vec::new();
            for line in profile.lines().map(str::trim) {
                let (allow, rest) = match line.strip_prefix("(allow ") {
                    Some(r) => (true, r),
                    None => match line.strip_prefix("(deny ") {
                        Some(r) => (false, r),
                        None => continue,
                    },
                };
                let (op, rest) = rest.split_once(' ').unwrap_or((rest, ""));
                if !op.starts_with("file-write") {
                    continue;
                }
                let body = rest
                    .strip_suffix(')')
                    .unwrap_or_else(|| panic!("write rule with no matcher: {line}"));
                // `AgentDir::create_dirs` entries are emitted as `(allow
                // file-write* (require-all (literal <dir>/<name>) (vnode-type
                // DIRECTORY)))`, a compound matcher this walk does not model.
                // Skipping them is sound only because each names exactly ONE
                // entry that no write-deny covers, so no deny's pinned parent
                // chain is reachable through it. (Not because later denies
                // win: empirically a `require-all` allow beats a plain
                // `subpath` deny, which is why the grant is a literal at all.)
                // The nested denies and their rename pins carry the same
                // `node_modules` exception (#618). Modelled without it: the
                // exception removes the same paths from a deny and its pin,
                // so the walk over the wider rule checks the narrower one.
                let body = match body.strip_prefix("(require-all ") {
                    Some(b) if !allow && b.contains("(require-not ") => {
                        let (m, _) = b.split_once(" (require-not ").unwrap();
                        m
                    }
                    _ => body,
                };
                if body.starts_with("(require-all") {
                    assert!(
                        body.contains("(literal "),
                        "a require-all write grant must be a literal — a subpath \
                         one is a rename grant over the whole tree: {line}"
                    );
                    continue;
                }
                assert!(
                    !body.contains(") ("),
                    "multi-clause write rule, which this walk does not parse: {line}"
                );
                let inner = body
                    .strip_prefix('(')
                    .and_then(|b| b.strip_suffix(')'))
                    .unwrap_or_else(|| panic!("unparsable matcher: {line}"));
                let (kind, arg) = inner
                    .split_once(' ')
                    .unwrap_or_else(|| panic!("unparsable matcher: {line}"));
                let pats = match kind {
                    "literal" | "subpath" => {
                        let path = arg.trim_matches('"');
                        vec![Pattern {
                            segs: split(path),
                            tail: if kind == "subpath" {
                                Tail::OrDeeper
                            } else {
                                Tail::Exact
                            },
                        }]
                    }
                    "regex" => {
                        let re = arg
                            .strip_prefix("#\"")
                            .and_then(|a| a.strip_suffix('"'))
                            .unwrap_or_else(|| panic!("unparsable regex matcher: {line}"));
                        patterns_from_regex(re, line)
                    }
                    other => panic!("unknown matcher kind `{other}`: {line}"),
                };
                rules.extend(pats.into_iter().map(|pat| Rule {
                    allow,
                    op: op.to_string(),
                    pat,
                    text: line.to_string(),
                }));
            }
            rules
        }

        /// Last-match-wins over `ops`, default deny — Seatbelt's own rule.
        fn allowed(rules: &[Rule], path: &[String], ops: &[&str]) -> bool {
            let segs: Vec<&str> = path.iter().map(String::as_str).collect();
            rules
                .iter()
                .rev()
                .find(|r| ops.contains(&r.op.as_str()) && r.pat.matches(&segs))
                .is_some_and(|r| r.allow)
        }

        /// A concrete path standing for the pattern, plus a flag per component
        /// saying whether the rule wildcards that position.
        fn concrete(pat: &Pattern) -> (Vec<String>, Vec<bool>) {
            pat.segs
                .iter()
                .map(|s| match s {
                    Seg::Lit(l) => (l.clone(), false),
                    Seg::One | Seg::Many => (PROBE.to_string(), true),
                    Seg::Prefix(p) => (format!("{p}{PROBE}"), true),
                })
                .unzip()
        }

        /// Every denied path in `profile` with a renameable ancestor, as
        /// `(denied path, renameable ancestor, rule text)`.
        fn violations(profile: &str) -> Vec<(String, String, String)> {
            let rules = parse_rules(profile);
            let mut out: Vec<(String, String, String)> = Vec::new();
            for rule in rules.iter().filter(|r| !r.allow && r.op == "file-write*") {
                let (segs, wild) = concrete(&rule.pat);
                for depth in (1..segs.len()).rev() {
                    // The rename needs a destination name next to the ancestor.
                    // Nowhere to land means *this* ancestor cannot be moved —
                    // but say nothing about the ones above it: create-ability is
                    // not monotonic along the chain, a deny partway up can close
                    // a deep parent while a shallower ancestor stays renameable.
                    // So skip this depth and keep climbing, never stop early.
                    let mut sibling = segs[..depth - 1].to_vec();
                    sibling.push(PROBE.to_string());
                    // Or anywhere else writable, when the old name can then be
                    // recreated as a symlink: `mv ~/.copilot <project>/.x &&
                    // ln -s <project>/.x ~/.copilot` reaches the same files
                    // (#923). An agent dir's own grant covers its literal path.
                    // The system temp roots are root-owned: Unix permissions,
                    // which this walk does not model, stop their rename.
                    let anc = format!("/{}", segs[..depth].join("/"));
                    let elsewhere = !["/private/var/folders", "/private/tmp"]
                        .contains(&anc.as_str())
                        && allowed(&rules, &segs[..depth], CREATE)
                        && rules.iter().any(|r| {
                            r.allow && r.pat.tail == Tail::OrDeeper && {
                                let mut dest: Vec<String> = r
                                    .pat
                                    .segs
                                    .iter()
                                    .filter_map(|s| match s {
                                        Seg::Lit(l) => Some(l.clone()),
                                        _ => None,
                                    })
                                    .collect();
                                // Not into itself: rename(2) refuses that.
                                dest.len() == r.pat.segs.len()
                                    && !dest.starts_with(&segs[..depth])
                                    && {
                                        dest.push(PROBE.to_string());
                                        allowed(&rules, &dest, CREATE)
                                    }
                            }
                        });
                    if !allowed(&rules, &sibling, CREATE) && !elsewhere {
                        continue;
                    }
                    // A position the rule already wildcards is no escape: the
                    // renamed directory still matches there.
                    if wild[depth - 1] {
                        continue;
                    }
                    if allowed(&rules, &segs[..depth], UNLINK) {
                        out.push((
                            format!("/{}", segs.join("/")),
                            format!("/{}", segs[..depth].join("/")),
                            rule.text.clone(),
                        ));
                    }
                }
            }
            out.sort();
            out.dedup();
            out
        }

        /// A profile with enough shape to exercise every write-deny emitter:
        /// a project, a second writable root, the agent's own config dirs, a
        /// global git hooks path and a worktree common dir.
        fn representative_profile(agent: crate::agent::Agent) -> String {
            let project = Path::new("/projects/app");
            let home = Path::new("/Users/test");
            let extra_write = [PathBuf::from("/projects/sibling")];
            let hooks = PathBuf::from("/Users/test/.config/git/hooks");
            let common = PathBuf::from("/projects/app/.git");
            let dirs = agent.config_dirs(home);
            let mut opts = test_options(project, home);
            opts.agent = agent;
            opts.agent_dirs = &dirs;
            opts.extra_write = &extra_write;
            opts.git_hooks_path = Some(&hooks);
            opts.git_common_dir = Some(&common);
            generate_profile(&opts, &[])
        }

        /// Violations the walk finds that are **known and unfixed**, as
        /// `(agent, denied path, renameable ancestor)`.
        ///
        /// The list exists so an open hole is recorded rather than silently
        /// tolerated: an entry that no longer reproduces fails the test (delete
        /// it with the fix), and a violation that is not listed fails the test
        /// too. It is not a suppression mechanism — nothing goes in without a
        /// note saying why it is still here.
        ///
        /// Empty, and meant to stay that way: its one entry,
        /// `~/.cache/opencode/bin` under a renameable `~/.cache/opencode`
        /// (GHSA-7mcc-xg5v-hv8v), is fixed by the exec-only parent pin in
        /// `emit_host_persistence_denies`.
        const KNOWN_UNFIXED: &[(&str, &str, &str)] = &[];

        /// Ancestors left unpinned on purpose, with the reason (#923). A move
        /// of the whole dir plus a symlink back still escapes their denies.
        ///
        /// mise's data dir: `mise implode` removes it, so a pin would break
        /// that command inside the sandbox.
        ///
        /// `~/.claude.json`: a file grant, so the entries joined onto it name
        /// paths that cannot exist, and Claude saves it by rename.
        const RESIDUAL_ROOTS: &[&str] =
            &["/Users/test/.local/share/mise", "/Users/test/.claude.json"];

        /// #923 review: a missing `~/.claude.json` is still a file grant and is
        /// not pinned, while `~/.claude` is.
        #[test]
        fn agent_root_pin_skips_a_missing_file_grant() {
            let profile = representative_profile(crate::agent::Agent::Claude);
            assert!(!Path::new("/Users/test/.claude.json").exists());
            assert!(
                !profile
                    .contains("(deny file-write-unlink (literal \"/Users/test/.claude.json\"))")
            );
            assert!(profile.contains("(deny file-write-unlink (literal \"/Users/test/.claude\"))"));
        }

        /// #923 review: a symlinked tool root is pinned at its target too,
        /// a dotted agent dir is pinned, a file grant is not, and an
        /// `allow.write` file stays replaceable while a missing root is pinned.
        #[test]
        fn root_pins_follow_grant_kind_and_symlinks() {
            let tmp = tempfile::tempdir().unwrap();
            let home = tmp.path().canonicalize().unwrap();
            let project = home.join("app");
            std::fs::create_dir_all(home.join("maven-cache")).unwrap();
            std::fs::create_dir_all(home.join("copilot.state")).unwrap();
            std::fs::create_dir_all(&project).unwrap();
            std::os::unix::fs::symlink(home.join("maven-cache"), home.join(".m2")).unwrap();
            std::fs::write(project.join("result.json"), "{}").unwrap();
            let tool_dirs: Vec<_> = crate::sandbox::policy::HOME_TOOL_DIRS
                .iter()
                .map(|d| d.resolve(&home, &[]))
                .collect();
            let dir = |path: PathBuf, is_file: bool| AgentDir {
                is_file,
                path,
                write: true,
                map_exec: false,
                process_exec: false,
                write_files: vec![],
                create_dirs: vec![],
                via: vec![],
            };
            let dirs = [
                dir(home.join("copilot.state"), false),
                dir(home.join("missing.json"), true),
            ];
            let extra_write = [project.join("result.json"), home.join("later")];
            let mut opts = test_options(&project, &home);
            opts.agent = crate::agent::Agent::Copilot;
            opts.agent_dirs = &dirs;
            opts.extra_write = &extra_write;
            opts.existing_home_tool_dirs = Some(&tool_dirs);
            let p = generate_profile(&opts, &[]);
            let pin = |d: &Path| format!("(deny file-write-unlink (literal \"{}\"))", d.display());
            for d in ["maven-cache", "copilot.state", "later"] {
                assert!(p.contains(&pin(&home.join(d))), "{d} must be pinned:\n{p}");
            }
            for d in [home.join("missing.json"), project.join("result.json")] {
                assert!(!p.contains(&pin(&d)), "{} must not be pinned", d.display());
            }
        }

        /// The invariant, over every agent: the write-deny set is
        /// agent-conditional (the Copilot cache rules exist for Copilot only,
        /// and each agent contributes its own host-persistence denies), so one
        /// profile would leave most of the emitters unwalked.
        #[test]
        fn every_write_deny_has_a_pinned_parent_chain() {
            crate::with_env_lock_no_xdg(|| {
                let mut unexpected: Vec<String> = Vec::new();
                let mut seen: Vec<(String, String, String)> = Vec::new();
                for &agent in crate::agent::Agent::ALL {
                    let name = format!("{agent:?}");
                    let profile = representative_profile(agent);
                    for (denied, ancestor, rule) in violations(&profile) {
                        if RESIDUAL_ROOTS.contains(&ancestor.as_str()) {
                            continue;
                        }
                        let key = (name.clone(), denied.clone(), ancestor.clone());
                        if KNOWN_UNFIXED
                            .iter()
                            .any(|k| (k.0, k.1, k.2) == (&*key.0, &*key.1, &*key.2))
                        {
                            seen.push(key);
                            continue;
                        }
                        unexpected.push(format!(
                        "  agent: {name}\n  denied: {denied}\n  renameable ancestor: {ancestor}\n  rule: {rule}"
                    ));
                    }
                }
                assert!(
                    unexpected.is_empty(),
                    "{} write-deny rule(s) sit under an ancestor the sandbox still \
                 lets the agent rename or remove. Renaming that ancestor moves \
                 the protected tree out from under the deny \
                 (GHSA-39xf-9j26-f82m, GHSA-8qmv-wxp3-526v). Pin it with a \
                 `deny file-write-unlink` covering the ancestor — the directory \
                 stays writable, only its name is fixed. If it is deliberate, \
                 add it to KNOWN_UNFIXED with the reason.\n\n{}",
                    unexpected.len(),
                    unexpected.join("\n\n")
                );
                for k in KNOWN_UNFIXED {
                    assert!(
                        seen.iter()
                            .any(|s| (&*s.0, &*s.1, &*s.2) == (k.0, k.1, k.2)),
                        "KNOWN_UNFIXED entry {k:?} no longer reproduces — delete it \
                     rather than leaving a stale exception behind"
                    );
                }
            });
        }

        /// The resolved credential and git config denies of a stow home whose
        /// dotfiles repo is the project: they sit under directories the
        /// project grant makes renameable, and the walk must find them pinned.
        #[test]
        fn resolved_home_denies_have_a_pinned_parent_chain() {
            let (_tmp, home, dots) = super::stow_home();
            let profile = generate_profile(&test_options(&dots, &home), &[]);
            let d = dots.display().to_string();
            assert!(
                profile.contains(&format!("(deny file-write* (subpath \"{d}/ssh/.ssh\"))")),
                "the fixture must produce a resolved deny to walk:\n{profile}"
            );
            // Only the resolved denies: the project's own denies and the
            // `$HOME` spellings sit under the writable temp dir here, which a
            // real project and home do not.
            let targets = [dots.join("ssh/.ssh"), dots.join("git/.gitconfig")];
            let found: Vec<_> = violations(&profile)
                .into_iter()
                .filter(|(denied, _, _)| targets.iter().any(|t| Path::new(denied).starts_with(t)))
                .collect();
            assert!(found.is_empty(), "renameable ancestors: {found:#?}");
        }

        /// The walk must be able to see a violation at all — otherwise the test
        /// above passes for the wrong reason the day a pin is deleted.
        #[test]
        fn the_walk_reports_an_unpinned_parent() {
            let profile = "\
(deny default)
(allow file-write* (subpath \"/w\"))
(deny file-write* (subpath \"/w/keep/pkg\"))
";
            let found = violations(profile);
            assert_eq!(found.len(), 1, "expected exactly one violation: {found:?}");
            assert_eq!(found[0].1, "/w/keep", "{found:?}");

            let pinned = format!("{profile}(deny file-write-unlink (literal \"/w/keep\"))\n");
            assert!(
                violations(&pinned).is_empty(),
                "the pin must clear it: {:?}",
                violations(&pinned)
            );
        }
    }

    #[test]
    fn read_denies_models_cache_prefixes_and_user_allows() {
        let project = Path::new("/projects/app");
        let home = Path::new("/Users/test");
        let allow_safari = [PathBuf::from("/Users/test/Library/Caches/com.apple.Safari")];
        let mut opts = test_options(project, home);
        let denies = ReadDenies::from_config(&opts);
        assert!(
            denies.denies(Path::new(
                "/Users/test/Library/Caches/com.apple.Safari/Cache.db"
            )),
            "DENIED_CACHE_PREFIXES entry must be denied by default"
        );
        assert!(
            !denies.denies(Path::new(
                "/Users/test/Library/Caches/com.apple.dt.Xcode/DerivedData/info.plist"
            )),
            "com.apple.dt. Xcode cache exception must not be denied"
        );

        opts.extra_read = &allow_safari;
        let denies_with_allow = ReadDenies::from_config(&opts);
        assert!(
            !denies_with_allow.denies(Path::new(
                "/Users/test/Library/Caches/com.apple.Safari/Cache.db"
            )),
            "--allow-read on a denied cache prefix must clear the read deny"
        );
    }

    #[test]
    fn nested_named_root_has_a_pinned_parent_chain() {
        let project = Path::new("/projects/tilleggsstonader");
        let home = Path::new("/Users/test");
        let direct_child = PathBuf::from("/projects/tilleggsstonader/sak");
        let deep_child = PathBuf::from("/projects/tilleggsstonader/apps/frontend");
        let sibling = PathBuf::from("/projects/other-repo");
        let outer_named = PathBuf::from("/work/outer");
        let inner_named = PathBuf::from("/work/outer/apps/child");
        let named = [direct_child, deep_child, sibling, outer_named, inner_named];
        let mut opts = test_options(project, home);
        opts.named_roots = &named;
        let profile = generate_profile(&opts, &[]);

        for pinned in [
            "/projects/tilleggsstonader/sak",
            "/projects/tilleggsstonader/apps/frontend",
            "/projects/tilleggsstonader/apps",
            "/work/outer/apps/child",
            "/work/outer/apps",
        ] {
            let rule = format!("(deny file-write-unlink (literal \"{pinned}\"))");
            assert!(
                profile.contains(&rule),
                "nested named_root ancestor {pinned} must be pinned against rename:\n{profile}"
            );
        }
        // Every named root itself is pinned too, by the writable-root pin (#923).
    }

    /// Every user deny path inside any recursive write grant the profile
    /// emits gets the grant root and every ancestor between pinned. The
    /// grants are parsed from the profile text here, not taken from the
    /// implementation, so a grant added anywhere is covered.
    #[test]
    fn user_deny_paths_are_pinned_under_every_emitted_write_grant() {
        let project = Path::new("/Users/test/repo");
        let home = Path::new("/Users/test");
        let grants = |p: &str| -> Vec<PathBuf> {
            p.lines()
                .filter(|l| l.starts_with("(allow file-write") && l.contains("(subpath \""))
                .map(|l| PathBuf::from(l.split('"').nth(1).unwrap()))
                .collect()
        };
        let xdg = [
            "XDG_DATA_HOME",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "XDG_STATE_HOME",
        ];
        for relocated in [false, true] {
            let vars: Vec<(&str, Option<String>)> = xdg
                .iter()
                .map(|k| (*k, relocated.then(|| format!("/Users/test/xdg/{k}"))))
                .collect();
            temp_env::with_vars(vars, || {
                for agent in crate::agent::Agent::ALL {
                    let dirs = agent.config_dirs(home);
                    let mut opts = test_options(project, home);
                    opts.agent = *agent;
                    opts.agent_dirs = &dirs;
                    let deny: Vec<PathBuf> = grants(&generate_profile(&opts, &[]))
                        .iter()
                        .map(|g| g.join("cplt-deny/secret"))
                        .collect();
                    assert!(!deny.is_empty());
                    opts.extra_deny = &deny;
                    let p = generate_profile(&opts, &[]);
                    let roots = grants(&p);
                    for d in &deny {
                        let root = roots
                            .iter()
                            .filter(|r| d.starts_with(r))
                            .min_by_key(|r| r.components().count())
                            .unwrap();
                        for a in d.ancestors().skip(1).take_while(|a| a.starts_with(root)) {
                            let a = a.display();
                            assert!(
                                p.contains(&format!("(deny file-write-unlink (literal \"{a}\"))"))
                                    || p.contains(&format!(
                                        "(deny file-write-create (literal \"{a}\"))"
                                    )),
                                "{agent:?} relocated={relocated}: {d:?} lacks pin {a}"
                            );
                        }
                    }
                }
            });
        }
    }

    /// #1282: Copilot settings (`config.json`, `settings*`) and `agents/` are
    /// writable by default on macOS, while hooks, plugins, MCP/LSP configs,
    /// extensions, pkg, skills, permissions-config.json, and credentials stay
    /// protected.
    #[test]
    fn copilot_settings_and_agents_writable_while_hooks_plugins_mcp_and_creds_denied() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        let project = home.join("project");
        std::fs::create_dir_all(&project).unwrap();
        let xdg_cfg = home.join("xdg-config");
        let xdg_data = home.join("xdg-data");
        let xdg_state = home.join("xdg-state");
        let xdg_cache = home.join("xdg-cache");

        temp_env::with_vars(
            [
                ("HOME", Some(home.as_os_str())),
                ("XDG_CONFIG_HOME", Some(xdg_cfg.as_os_str())),
                ("XDG_DATA_HOME", Some(xdg_data.as_os_str())),
                ("XDG_STATE_HOME", Some(xdg_state.as_os_str())),
                ("XDG_CACHE_HOME", Some(xdg_cache.as_os_str())),
            ],
            || {
                let dirs = Agent::Copilot.config_dirs(&home);
                let mut opts = test_options(&project, &home);
                opts.agent = Agent::Copilot;
                opts.agent_dirs = &dirs;
                let p = generate_profile(&opts, &[]);
                let copilot = home.join(".copilot");

                assert!(p.contains(&format!(
                    "(allow file-write* (subpath \"{}\"))",
                    copilot.display()
                )));
                for writable_sub in ["config.json", "settings.json", "agents"] {
                    assert!(
                        !p.contains(&format!(
                            "(deny file-write* (subpath \"{}\"))",
                            copilot.join(writable_sub).display()
                        )),
                        "{writable_sub} must be writable by default"
                    );
                }
                for denied_sub in [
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
                        p.contains(&format!(
                            "(deny file-write* (subpath \"{}\"))",
                            copilot.join(denied_sub).display()
                        )),
                        "{denied_sub} must remain write-denied"
                    );
                }
                assert!(p.contains(&format!(
                    "(deny file-read* (subpath \"{}\"))",
                    home.join(".ssh").display()
                )));
                assert!(p.contains(&format!(
                    "(deny file-write* (subpath \"{}\"))",
                    home.join(".ssh").display()
                )));
                assert!(p.contains(&format!(
                    "(deny file-read* (subpath \"{}\"))",
                    home.join(".aws").display()
                )));
                assert!(p.contains(&format!(
                    "(deny file-write* (subpath \"{}\"))",
                    home.join(".aws").display()
                )));
                assert!(p.contains(&format!(
                    "(deny file-read* (literal \"{}\"))",
                    home.join(".netrc").display()
                )));
                assert!(p.contains(&format!(
                    "(deny file-write* (literal \"{}\"))",
                    home.join(".netrc").display()
                )));
            },
        );
    }

    /// #1282: OpenCode's `opencode.json`, `opencode.jsonc`, `cli.json` (only
    /// when present as a regular file), and `agent/`/`agents/` are writable by
    /// default on macOS, while the config dir itself (hooks, plugins, MCP,
    /// commands/scripts, skills) and credentials stay protected.
    #[test]
    fn opencode_config_files_and_agent_dirs_writable_while_rest_and_creds_protected() {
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
                // Without cli.json: only opencode.json, opencode.jsonc, auth.json, agent/, agents/.
                let dirs = Agent::OpenCode.config_dirs(&home);
                let mut opts = test_options(&project, &home);
                opts.agent = Agent::OpenCode;
                opts.agent_dirs = &dirs;
                let p = generate_profile(&opts, &[]);

                assert!(
                    !p.contains(&format!(
                        "(allow file-write* (subpath \"{}\"))",
                        oc.display()
                    )),
                    "OpenCode config dir itself must stay read-only"
                );
                for file in ["opencode.json", "opencode.jsonc"] {
                    assert!(p.contains(&format!(
                        "(allow file-write* (literal \"{}\"))",
                        oc.join(file).display()
                    )));
                }
                assert!(
                    !p.contains(&format!(
                        "(allow file-write* (literal \"{}\"))",
                        oc.join("cli.json").display()
                    )),
                    "absent cli.json must not be granted"
                );
                for sub in ["agent", "agents"] {
                    let d = oc.join(sub);
                    assert!(p.contains(&format!(
                        "(allow file-write* (subpath \"{}\"))",
                        d.display()
                    )));
                    assert!(p.contains(&format!(
                        "(deny process-exec (subpath \"{}\"))",
                        d.display()
                    )));
                }
                for ro_sub in ["hooks", "plugins", "plugin", "commands", "tools", "skills"] {
                    assert!(!p.contains(&format!(
                        "(allow file-write* (subpath \"{}\"))",
                        oc.join(ro_sub).display()
                    )));
                }
                assert!(p.contains(&format!(
                    "(deny file-read* (subpath \"{}\"))",
                    home.join(".ssh").display()
                )));
                assert!(p.contains(&format!(
                    "(deny file-write* (subpath \"{}\"))",
                    home.join(".ssh").display()
                )));

                // With cli.json present as a regular file: granted.
                std::fs::write(oc.join("cli.json"), "{}").unwrap();
                let dirs = Agent::OpenCode.config_dirs(&home);
                opts.agent_dirs = &dirs;
                let p_with_cli = generate_profile(&opts, &[]);
                assert!(p_with_cli.contains(&format!(
                    "(allow file-write* (literal \"{}\"))",
                    oc.join("cli.json").display()
                )));

                // Symlinked cli.json: refused (not a regular file).
                std::fs::remove_file(oc.join("cli.json")).unwrap();
                // The target exists, so `metadata` (follows) would see a file.
                std::fs::write(oc.join("opencode.json"), "{}").unwrap();
                std::os::unix::fs::symlink(oc.join("opencode.json"), oc.join("cli.json")).unwrap();
                let dirs = Agent::OpenCode.config_dirs(&home);
                opts.agent_dirs = &dirs;
                let p_link = generate_profile(&opts, &[]);
                assert!(!p_link.contains(&format!(
                    "(allow file-write* (literal \"{}\"))",
                    oc.join("cli.json").display()
                )));
            },
        );
    }

    /// The profile with `sandbox.strict_macos_reads` on, with the key's three
    /// changes undone. Equal to the key-off profile only if the key changes
    /// nothing else, and the key-off profile carries none of its rules.
    #[cfg(target_os = "macos")]
    fn undo_strict(on: &str) -> String {
        let mut out = Vec::new();
        let mut skip_block = false;
        let mut pref_done = false;
        let mut temp_done = false;
        let mut pin_done = false;
        for line in on.lines() {
            if line.starts_with(";; Non-dev cache dirs denied after user grants") {
                skip_block = true;
                continue;
            }
            if skip_block {
                skip_block = !line.is_empty();
                continue;
            }
            if line.starts_with("(allow user-preference-read (preference-domain ") {
                if !pref_done {
                    out.push("(allow user-preference-read)".to_string());
                    pref_done = true;
                }
                continue;
            }
            if line.starts_with("(allow file-read* (subpath \"/private/var/folders/")
                || line.starts_with("(allow file-write* (subpath \"/private/var/folders/")
            {
                if !temp_done {
                    out.push("(allow file-read* (subpath \"/private/var/folders\"))".into());
                    out.push("(allow file-write* (subpath \"/private/var/folders\"))".into());
                    temp_done = true;
                }
                continue;
            }
            if line.starts_with("(deny file-write-unlink (literal \"/private/var/folders/")
                || line.starts_with("(deny file-write-create (literal \"/private/var/folders/")
            {
                if !pin_done {
                    out.push("(deny file-write-unlink (literal \"/private/var/folders\"))".into());
                    out.push("(deny file-write-create (literal \"/private/var/folders\"))".into());
                    pin_done = true;
                }
                continue;
            }
            out.push(line.to_string());
        }
        out.join("\n") + if on.ends_with('\n') { "\n" } else { "" }
    }

    /// `sandbox.strict_macos_reads` unset leaves the profile as it was: for a
    /// set of configs, the key-on profile minus the key's own rules is
    /// byte-identical to the key-off profile, and the key-off profile has the
    /// unscoped rules it always had.
    #[cfg(target_os = "macos")]
    #[test]
    fn strict_macos_reads_off_is_byte_identical() {
        crate::with_env_lock_no_xdg(|| {
            let project = Path::new("/Users/test/repo");
            let home = Path::new("/Users/test");
            let read_home = [home.to_path_buf()];
            let write_cache = [home.join("Library/Caches")];
            let scratch = home.join(".cache/cplt/scratch/x");
            for i in 0..7 {
                let profile = |on: bool| {
                    let mut opts = test_options(project, home);
                    match i {
                        1 => opts.extra_read = &read_home,
                        2 => opts.extra_write = &write_cache,
                        3 => opts.allow_tmp_exec = true,
                        4 => opts.scratch_dir = Some(&scratch),
                        5 => opts.agent = crate::agent::Agent::Claude,
                        6 => opts.agent = crate::agent::Agent::Copilot,
                        _ => {}
                    }
                    opts.strict_macos_reads = on;
                    generate_profile(&opts, &[])
                };
                let (off, on) = (profile(false), profile(true));
                assert_ne!(off, on, "variant {i}: the key must change the profile");
                assert!(
                    off.contains("\n(allow user-preference-read)\n"),
                    "variant {i}"
                );
                assert!(
                    off.contains("(allow file-read* (subpath \"/private/var/folders\"))"),
                    "variant {i}"
                );
                assert!(!off.contains("preference-domain"), "variant {i}");
                assert!(!off.contains("after user grants"), "variant {i}");
                for prefix in STRICT_CACHE_PREFIXES {
                    let re = format!("/Library/Caches/{}\"", escape_regex(prefix));
                    assert!(
                        !off.contains(&re),
                        "variant {i}: {prefix} denied with the key off"
                    );
                    assert!(
                        on.contains(&re),
                        "variant {i}: {prefix} not denied with the key on"
                    );
                }
                assert_eq!(undo_strict(&on), off, "variant {i}");
            }
        });
    }

    /// The default cache-deny list is the one main shipped before
    /// `sandbox.strict_macos_reads`: new entries go in `STRICT_CACHE_PREFIXES`
    /// until #264 promotes them, so the key-off profile stays byte-identical.
    #[test]
    fn default_cache_prefixes_match_the_previous_release() {
        assert_eq!(
            DENIED_CACHE_PREFIXES,
            &[
                "com.apple.",
                "com.google.",
                "com.hnc.",
                "com.figma.",
                "com.electron.",
                "org.mozilla.",
                "org.gpgtools.",
                "org.whispersystems.",
                "us.zoom.",
                "at.obdev.",
                "Firefox",
                "Google",
                "Mozilla",
                "Chrome",
                "Safari",
            ]
        );
    }

    /// With the key on: named preference domains only, this user's temp and
    /// cache dirs only, and the cache denies after a broad user grant.
    #[cfg(target_os = "macos")]
    #[test]
    fn strict_macos_reads_scopes_the_profile() {
        crate::with_env_lock_no_xdg(|| {
            let project = Path::new("/Users/test/repo");
            let home = Path::new("/Users/test");
            let read_home = [home.to_path_buf()];
            let mut opts = test_options(project, home);
            opts.extra_read = &read_home;
            opts.strict_macos_reads = true;
            let p = generate_profile(&opts, &[]);
            assert!(!p.contains("\n(allow user-preference-read)\n"));
            assert!(p.contains(
                "(allow user-preference-read (preference-domain \"kCFPreferencesAnyApplication\"))"
            ));
            assert!(!p.contains("(allow file-read* (subpath \"/private/var/folders\"))"));
            assert!(!p.contains("(allow file-write* (subpath \"/private/var/folders\"))"));
            let dirs = darwin_user_dirs().expect("confstr resolves on macOS");
            for d in &dirs {
                assert!(p.contains(&format!("(allow file-read* (subpath \"{d}\"))")));
            }
            let grant = p
                .find("(allow file-read* (subpath \"/Users/test\"))")
                .expect("user grant");
            let deny = p
                .rfind("(deny file-read* (regex #\"^/Users/test/Library/Caches/com\\.brave\\.\"))")
                .expect("brave deny");
            assert!(deny > grant, "cache deny must follow the user grant");
        });
    }

    /// The personal-app caches in `STRICT_CACHE_PREFIXES` are denied only with
    /// `sandbox.strict_macos_reads` on (staged, #264).
    #[test]
    fn strict_cache_denies_follow_the_key() {
        let home = Path::new("/Users/test");
        let off = generate_profile(&test_options(Path::new("/Users/test/repo"), home), &[]);
        let mut opts = test_options(Path::new("/Users/test/repo"), home);
        opts.strict_macos_reads = true;
        let p = generate_profile(&opts, &[]);
        for pre in [
            "com\\.microsoft\\.edgemac",
            "com\\.brave\\.",
            "com\\.tinyspeck\\.",
            "company\\.thebrowser\\.",
            "com\\.1password\\.",
            "Microsoft Edge",
            "BraveSoftware",
        ] {
            let rule = format!("(deny file-read* (regex #\"^/Users/test/Library/Caches/{pre}\"))");
            assert!(p.contains(&rule), "on: {pre}");
            assert!(!off.contains(&rule), "off: {pre}");
        }
    }
}
