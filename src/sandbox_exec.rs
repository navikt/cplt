//! Sandbox process execution and signal forwarding.
//!
//! Launches the agent binary inside the OS sandbox (`sandbox-exec` on macOS,
//! Landlock+seccomp on Linux), forwarding signals and translating exit codes.

use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, Ordering::SeqCst};

use super::env::build_sandbox_env;
use super::policy::HardeningCategory;
use crate::agent::Agent;
pub(crate) use crate::discover::bounded_stdout;
#[cfg(test)]
use crate::discover::gh_auth_token;
use crate::ui;

/// Set the inherited transport vars on `cmd` explicitly, so the git guard
/// can record the child's value from `cmd` alone (`--inherit-env` leaves
/// them implicit).
fn spell_out_inherited_transport_env(cmd: &mut Command) {
    for name in crate::gh_proxy::TRANSPORT_ENV_VARS {
        if let Some(v) = std::env::var_os(name)
            && !cmd.get_envs().any(|(k, _)| k == *name)
        {
            cmd.env(name, v);
        }
    }
}

/// Config filenames that mise searches for in ancestor directories.
const MISE_CONFIG_FILENAMES: &[&str] = &[".tool-versions", ".mise.toml", "mise.toml"];

/// Compute `MISE_IGNORED_CONFIG_PATHS` for ancestor directories the sandbox can't read.
///
/// mise traverses from CWD up to `/` looking for config files. The sandbox allows reading
/// `$HOME/.tool-versions` (literal) and the project dir (subpath), but ancestor directories
/// between home and project are blocked. We scan for actual config files in those ancestors
/// and tell mise to skip them, preventing "Operation not permitted" errors.
fn compute_mise_ignored_paths(project_dir: &Path, home: &Path) -> Vec<PathBuf> {
    let mut ignored = Vec::new();

    // Walk ancestors of project_dir (exclusive) up to home (exclusive).
    // These are directories inside $HOME that aren't the project and aren't $HOME itself.
    let mut dir = project_dir.parent();
    while let Some(ancestor) = dir {
        if ancestor == home || !ancestor.starts_with(home) {
            break;
        }
        for filename in MISE_CONFIG_FILENAMES {
            let candidate = ancestor.join(filename);
            if candidate.exists() {
                ignored.push(candidate);
            }
        }
        dir = ancestor.parent();
    }

    ignored
}

// ── Shared command setup ──────────────────────────────────────

/// Strip repo-config denied env vars, then forward the Keychain substitute.
///
/// Both steps live here so the ordering is local and cannot drift: the
/// substitute is applied *after* the deny sweep, and it can never name a denied
/// variable in the first place because `sandbox::keychain_substitute`
/// filters `deny_env` before returning one (#242).
///
/// With `sandbox.keychain_substitute` off there is no substitute, so this adds
/// nothing and the child environment is what it was before the key existed.
/// That holds for two different reasons:
///
/// - Other agents' substitute vars (`CLAUDE_CODE_OAUTH_TOKEN`) are deliberately
///   NOT in `ENV_ALLOWLIST`; they reach the agent only through this trade.
/// - Copilot's (`GH_TOKEN`, `GITHUB_TOKEN`, `COPILOT_GITHUB_TOKEN`) ARE in
///   `ENV_ALLOWLIST` and have been since before the trade. An exported one
///   reaches Copilot either way. What only this function adds is a
///   `KeychainSubstitute::GhToken` value that is in no parent environment:
///   the token `gh auth token` printed, set under one of those names.
pub(super) fn apply_deny_env_and_credential(
    cmd: &mut Command,
    deny_env: &[String],
    substitute: Option<&crate::agent::KeychainSubstitute>,
) {
    for var in deny_env {
        cmd.env_remove(var);
    }
    if let Some((var, val)) = substitute.and_then(crate::agent::KeychainSubstitute::env_value)
        // `deny_env` wins here too, not only in `sandbox::keychain_substitute`.
        // That filter is what keeps a denied var from becoming a substitute in
        // the first place, so today this is unreachable — but this function
        // removes and then re-adds, and re-adding a var the repo denied is the
        // one mistake its shape invites. The check costs nothing and does not
        // depend on a caller two modules away staying correct.
        && !deny_env.iter().any(|d| d == var)
    {
        cmd.env(var, val);
    }
}

/// The OpenCode v2 session's variables (#710), set last.
///
/// Runs after the deny sweep, so it skips denied names itself: `deny_env`
/// must win over the session's own variables too (#814).
/// Name pnpm's shared store for the child when that is safe (#637).
fn apply_pnpm_store(cmd: &mut Command, sandbox: &super::PreparedSandbox, launch_dir: &Path) {
    let parent_env: Vec<(String, String)> = std::env::vars().collect();
    if let Some(store) = super::env::pnpm_store_dir(
        &sandbox.home_dir,
        launch_dir,
        &parent_env,
        &sandbox.extra_deny,
    ) {
        cmd.env("pnpm_config_store_dir", store);
    }
}

/// Point Puppeteer at the executable `ms-playwright` cache on macOS (#742).
fn apply_puppeteer_cache(
    cmd: &mut Command,
    sandbox: &super::PreparedSandbox,
    launch_dir: &Path,
    extra_pass_env: &[String],
) {
    if let Some(dir) = super::env::puppeteer_cache_dir(
        &sandbox.home_dir,
        launch_dir,
        extra_pass_env,
        sandbox.playwright_runtime && sandbox.puppeteer_cache_exec,
    ) {
        cmd.env("PUPPETEER_CACHE_DIR", dir);
    }
}

fn apply_session_env(
    cmd: &mut Command,
    opencode_v2: bool,
    extra_env: &[(String, String)],
    deny_env: &[String],
    inherit_env: bool,
) -> Option<&'static str> {
    // v2 ignores the #695 handover: a credential there, even a user-passed
    // one, is only exposure (#716/#729). Say so, so the drop is not silent (#1077).
    let mut notice = None;
    if opencode_v2 {
        let explicit = cmd
            .get_envs()
            .any(|(k, v)| k == "OPENCODE_AUTH_CONTENT" && v.is_some());
        let inherited = inherit_env
            && !cmd.get_envs().any(|(k, _)| k == "OPENCODE_AUTH_CONTENT")
            && std::env::var_os("OPENCODE_AUTH_CONTENT").is_some();
        if explicit || inherited {
            notice = Some(OPENCODE_V2_AUTH_CONTENT_NOTICE);
        }
        cmd.env_remove("OPENCODE_AUTH_CONTENT");
    }
    cmd.envs(
        extra_env
            .iter()
            .filter(|(k, _)| !deny_env.contains(k))
            .map(|(k, v)| (k, v)),
    );
    notice
}

const OPENCODE_V2_AUTH_CONTENT_NOTICE: &str = "OPENCODE_AUTH_CONTENT not passed: OpenCode 2 never reads it, so it would only expose the credential. Sign in with `opencode auth login` on the host and drop it from --pass-env.";

/// Point the agent's own instruction channel at the session brief (#967),
/// after the session env so it extends whatever value the child would get.
fn apply_brief_delivery(
    cmd: &mut Command,
    sandbox: &super::PreparedSandbox,
    deny_env: &[String],
    inherit_env: bool,
) {
    let Some(scratch) = sandbox.scratch_dir.as_deref() else {
        return;
    };
    let current = |k: &str| match cmd.get_envs().find(|(n, _)| *n == k) {
        Some((_, v)) => v.and_then(|v| v.to_str()).map(String::from),
        None => inherit_env.then(|| std::env::var(k).ok()).flatten(),
    };
    match crate::brief::delivery_env(sandbox.agent, scratch, current) {
        Ok(Some((var, _))) if deny_env.iter().any(|d| d == var) => crate::ui::warn(&format!(
            "deny.env names {var}: the agent is not pointed at the sandbox brief ($CPLT_BRIEF)."
        )),
        Ok(Some((var, value))) => {
            cmd.env(var, value);
        }
        Ok(None) => {}
        Err(e) => crate::ui::warn(&format!(
            "{e}: the agent is not pointed at the sandbox brief ($CPLT_BRIEF)."
        )),
    }
}

/// Configure environment, proxy, and common args on a sandboxed Command.
///
/// Both macOS (Seatbelt) and Linux (Landlock) paths call this to apply the
/// identical env filtering, proxy routing, and recursion guard.
#[allow(clippy::too_many_arguments)]
fn configure_command(
    cmd: &mut Command,
    copilot_args: &[String],
    project_dir: &Path,
    launch_dir: &Path,
    repo_dirs: &[PathBuf],
    home_dir: &Path,
    extra_pass_env: &[String],
    inherit_env: bool,
    disabled_categories: &[HardeningCategory],
    scratch_dir: Option<&Path>,
    pnpm_shadow_dir: Option<&Path>,
    proxy_port: Option<u16>,
    allow_localhost: &[u16],
    allow_localhost_any: bool,
    agent: Agent,
    gh_guard: &crate::config::GhGuardPolicy,
    git_guard: &crate::config::GitGuardPolicy,
    // Startup notices are suppressed under `--quiet`, which `cplt exec`
    // defaults to: its stdout and stderr must stay clean for pipes.
    quiet: bool,
    npmrc_allowed: bool,
    playwright_socket_dir: Option<&Path>,
    playwright_runtime: bool,
    // Consulted before extracting a token: these names are stripped from the
    // child afterwards, so a parent value that is about to be denied must not
    // suppress the extraction. See `child_keeps_a_github_token`.
    deny_env: &[String],
    // The user's own values of these never reach the child; cplt's do.
    drop_user_env: &[String],
    worktree_root: Option<&Path>,
    worktree_socket: Option<&Path>,
    // The Keychain substitute this run resolved. A `GhToken` one already puts
    // gh's token in the child, so neither channel below runs `gh` again.
    keychain_substitute: Option<&crate::agent::KeychainSubstitute>,
    // An OpenCode v2 session ignores the OPENCODE_AUTH_CONTENT handover (#710).
    opencode_v2: bool,
    // #1158: cplt cannot be exec'd in the sandbox; wrappers explain instead.
    cplt_exec_denied: Option<&Path>,
    // #1057: the OpenCode store's parent is agent-writable; no handover.
    opencode_auth_refused: Option<&str>,
) -> Result<(), String> {
    for arg in copilot_args {
        cmd.arg(arg);
    }

    cmd.current_dir(launch_dir);

    // Build and apply environment
    // As if the user had neither set nor passed the dropped names, so the
    // setters below give cplt's own value or none.
    let parent_env: Vec<(String, String)> = std::env::vars()
        .filter(|(k, _)| !drop_user_env.contains(k))
        .collect();
    let extra_pass_env: &[String] = &extra_pass_env
        .iter()
        .filter(|v| !drop_user_env.contains(v))
        .cloned()
        .collect::<Vec<_>>();
    let sandbox_env = build_sandbox_env(
        &parent_env,
        extra_pass_env,
        inherit_env,
        disabled_categories,
        scratch_dir,
        proxy_port,
        agent,
    );

    if sandbox_env.clear_first {
        cmd.env_clear();
        for (key, val) in &sandbox_env.vars {
            cmd.env(key, val);
        }
    } else {
        for var in sandbox_env.remove.iter().chain(drop_user_env) {
            cmd.env_remove(var);
        }
        for (key, val) in &sandbox_env.vars {
            cmd.env(key, val);
        }
        spell_out_inherited_transport_env(cmd);
    }

    // After the filtered env, so a parent `YARN_IGNORE_SCRIPTS=false` that the
    // `YARN_` prefix let through is replaced, as the hardening vars are.
    if super::env::yarn1_ignore_scripts(launch_dir, extra_pass_env, disabled_categories) {
        cmd.env("YARN_IGNORE_SCRIPTS", "true");
    }

    // The cplt PATH shim dir (#514) stays outside: in here the agent's own
    // name must resolve to the real binary, not to a shim that would start
    // cplt again. A PATH without the dir is left exactly as it was.
    if let Some(path) = std::env::var("PATH")
        .ok()
        .and_then(|p| crate::shim::path_without_shims(home_dir, &p))
    {
        cmd.env("PATH", path);
    }

    // Playwright's internal control server binds Unix sockets below this short,
    // random, policy-authorized per-session directory.
    // This runs after filtering so ambient values cannot displace the safe
    // default; only an explicit --pass-env requests a caller override.
    if let Some(path) =
        super::env::playwright_sockets_dir_override(extra_pass_env, playwright_socket_dir)
    {
        cmd.env("PWTEST_SOCKETS_DIR", path);
    }

    // Playwright MCP re-enables Chromium's own sandbox, which cannot start
    // inside cplt's. Disabling it here keeps the fix inside the boundary that
    // needs it, instead of putting a cplt-only flag in the server configuration
    // every editor and CLI shares.
    if super::env::playwright_mcp_sandbox_disabled(extra_pass_env, playwright_runtime) {
        cmd.env("PLAYWRIGHT_MCP_SANDBOX", "false");
    }

    // Copilot CLI 1.0.83 gave itself a command sandbox that cannot start inside
    // cplt's: on Linux it builds a network namespace, and cplt's seccomp filter
    // denies `unshare`/`setns`. Copilot's own opt-out tells it the host has no
    // sandbox support, so it stands down for the session, says so, and leaves
    // the user's saved setting alone. See `copilot_sandbox_support_overridden`.
    if super::env::copilot_sandbox_support_overridden(extra_pass_env, agent) {
        cmd.env("COPILOT_CLI_SANDBOX_SUPPORT_OVERRIDE", "unsupported");
    }

    // Default DOTNET_CLI_HOME to the already-resolved, already-validated sandbox
    // home dir. Newer .NET SDKs no longer fall back to $HOME when resolving
    // their CLI home directory, and their fallback (a getpwuid-based lookup)
    // fails inside the sandbox — without DOTNET_CLI_HOME set, `dotnet build`
    // crashes at startup with "The user's home directory could not be
    // determined" before it ever reaches the project. Skipped when the parent
    // env already has a DOTNET_CLI_HOME (it's in ENV_ALLOWLIST, so it would
    // otherwise pass through unchanged) — the user's own value may legitimately
    // differ from HOME (e.g. a relocated CLI state dir) and must not be
    // clobbered.
    let user_dotnet_cli_home = parent_env
        .iter()
        .any(|(k, v)| k == "DOTNET_CLI_HOME" && !v.is_empty());
    if !user_dotnet_cli_home {
        cmd.env("DOTNET_CLI_HOME", home_dir);
    }

    // Point npm-family tools at a nonexistent user config inside the scratch dir so
    // the denied ~/.npmrc reads as ENOENT instead of EACCES/EPERM — yarn 1 aborts the
    // whole install on the latter (#180). See `npmrc_userconfig_override` for the cases
    // where this must not fire.
    if let Some(path) =
        super::env::npmrc_userconfig_override(&parent_env, scratch_dir, npmrc_allowed)
    {
        // Drop the other spellings first: npm and yarn lowercase every
        // `npm_config_*` key, so a leftover (necessarily empty) lowercase
        // variant would collide with the injection and could win the merge.
        for key in super::env::npmrc_userconfig_stale_variants(&parent_env) {
            cmd.env_remove(key);
        }
        cmd.env("NPM_CONFIG_USERCONFIG", path);
    }

    // Tell mise to ignore config files in ancestor directories that the sandbox blocks.
    let ignored = compute_mise_ignored_paths(project_dir, home_dir);
    if !ignored.is_empty() {
        let paths: Vec<String> = ignored
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        cmd.env("MISE_IGNORED_CONFIG_PATHS", paths.join(":"));
    }

    // Recursion guard: if copilot somehow re-invokes cplt (e.g. via symlink),
    // cplt will see this and bail before launching another sandbox.
    cmd.env("__CPLT_WRAPPED", "1");

    // #531: set after filtering, so an inherited or passed-through value can
    // never point the agent at a directory the policy does not grant. Removed
    // when the key is off for the same reason.
    match worktree_root {
        Some(root) => cmd.env(crate::worktrees::ENV, root),
        None => cmd.env_remove(crate::worktrees::ENV),
    };
    // Same rule for the broker socket (#531): the path is the one the launcher
    // bound and granted, so an inherited value must never survive.
    match worktree_socket {
        Some(socket) => cmd.env(crate::worktree_broker::SOCKET_ENV, socket),
        None => cmd.env_remove(crate::worktree_broker::SOCKET_ENV),
    };

    // Point the agent at its own brief, so it does not have to know the
    // `$TMPDIR/CPLT_BRIEF.md` convention to find it. Gated on the files
    // actually existing: the brief is opt-in (`sandbox.brief`), and a variable
    // naming a file that is not there is worse than no variable — it is the one
    // thing the AGENTS.md block currently has to hedge about in prose.
    if let Some(scratch) = scratch_dir {
        for (var, name) in [
            ("CPLT_BRIEF", crate::brief::BRIEF_MD),
            ("CPLT_BRIEF_JSON", crate::brief::BRIEF_JSON),
        ] {
            let path = scratch.join(name);
            if path.is_file() {
                cmd.env(var, &path);
            }
        }
    }

    // When proxy is enabled, tell Node.js (bundled in Copilot CLI) to route
    // traffic through our CONNECT proxy. NODE_USE_ENV_PROXY is required for
    // Node.js ≥24.5.0 to honor HTTP_PROXY/HTTPS_PROXY natively.
    if let Some(port) = proxy_port {
        let proxy_url = format!("http://127.0.0.1:{port}");
        cmd.env("NODE_USE_ENV_PROXY", "1");
        cmd.env("HTTP_PROXY", &proxy_url);
        cmd.env("HTTPS_PROXY", &proxy_url);
        cmd.env("http_proxy", &proxy_url);
        cmd.env("https_proxy", &proxy_url);
        // gRPC C-core (Python grpcio, Ruby, PHP, C++) dials 127.0.0.1 from a
        // dual-stack AF_INET6 socket, which reaches Seatbelt as ::ffff:127.0.0.1
        // and is denied by `localhost:{port}` (#763). Pointing `grpc_proxy`
        // (which C-core checks ahead of `https_proxy`) at the proxy's `[::1]`
        // listener keeps the connection on pure IPv6 loopback, which
        // `localhost:{port}` matches. macOS only: Linux Landlock filters by
        // port, not address family, and a container with IPv6 disabled has no
        // `[::1]`.
        #[cfg(target_os = "macos")]
        cmd.env("grpc_proxy", format!("http://[::1]:{port}"));
        // Exclude loopback from proxying when localhost access is explicitly enabled:
        //   - macOS: always excluded — Seatbelt enforces localhost at the kernel level.
        //   - Linux: excluded only when the user opened specific localhost ports or
        //     --allow-localhost-any. Without explicit localhost access, the proxy is
        //     the sole mechanism blocking loopback connections (Landlock is port-based
        //     only and cannot distinguish localhost from remote hosts).
        //   - Linux, OpenCode v2: the session sets NO_PROXY for loopback itself
        //     (`opencode_v2::prepare`), so its client reaches its service. Loopback
        //     traffic from any proxy-honouring tool then skips the proxy and its log;
        //     Landlock still limits it to the allowlisted ports (ABI 4+).
        #[cfg(target_os = "macos")]
        let set_no_proxy = {
            let _ = (allow_localhost, allow_localhost_any); // used on Linux only
            true
        };
        #[cfg(not(target_os = "macos"))]
        let set_no_proxy = allow_localhost_any || !allow_localhost.is_empty();
        if set_no_proxy {
            cmd.env("NO_PROXY", "localhost,127.0.0.1,::1");
            cmd.env("no_proxy", "localhost,127.0.0.1,::1");
        }
    }

    // Install command wrappers if scratch dir exists and features are enabled.
    // - gh proxy: intercepts gh commands and blocks destructive operations
    // - git push prevention: blocks git push while allowing all other git operations
    // An ambient locator is not a cache grant, even with --pass-env.
    cmd.env_remove(GH_TOKEN_DIR_ENV);
    if let Some(scratch) = scratch_dir {
        // Where `cplt git-gate` records a `push -u` it stripped. Not TMPDIR:
        // `--pass-env TMPDIR` points that elsewhere. Only when the parent will
        // read it back (`upstream::apply` runs under the same two conditions),
        // so the gate's notice never promises a step that will not happen.
        if git_guard.enabled && !quiet {
            cmd.env(SCRATCH_DIR_ENV, scratch);
        }
        if gh_guard.enabled {
            // Inject GH_TOKEN into env only when explicitly requested. A no-op
            // on macOS (#877): the exec token and Keychain substitute replace it.
            if inject_token_applies(gh_guard, cfg!(target_os = "macos")) {
                inject_gh_token_if_needed(cmd, agent, deny_env, keychain_substitute);
            }
            // Cache token to file so the wrapper can serve `gh auth token`
            // requests without exposing the token as an env var to all child
            // processes. NOTE (Finding 3): this is best-effort, NOT a same-UID
            // boundary. The scratch dir is the agent's TMPDIR, and the gh
            // wrapper runs as the agent's UID *inside* the sandbox, so whatever
            // the wrapper can read the agent can read too. What this buys: the
            // token is not an inherited env var (so it can't leak via `/proc/*/
            // environ` of every child), and the file is 0600 and deleted after
            // the first read (see `serve_cached_gh_token`), which narrows — but
            // does not close — the window. A determined agent that reads
            // `$TMPDIR/.gh-token` before the legitimate consumer still wins.
            cache_gh_token_to_file(
                cmd,
                scratch,
                agent,
                deny_env,
                keychain_substitute,
                gh_guard.block_auth_token,
                inherit_env,
                opencode_v2,
                which_real_gh().is_some(),
                opencode_auth_refused,
            );
        }
        install_command_wrappers(
            cmd,
            scratch,
            project_dir,
            repo_dirs,
            gh_guard,
            git_guard,
            quiet,
            pnpm_shadow_dir,
            worktree_root,
            cplt_exec_denied,
        )?;
        if gh_guard.enabled && scratch.join("bin").join("gh").is_file() {
            route_github_credentials_through_gh_guard(cmd, inherit_env);
        }
    } else if let Some(shadow) = pnpm_shadow_dir {
        prepend_path(cmd, &[shadow]);
    }
    if pnpm_shadow_dir.is_some() {
        let env_home = std::env::var_os("HOME").map(PathBuf::from);
        append_pnpm_home_dirs(
            cmd,
            &crate::scratch::pnpm_path_roots(home_dir, env_home.as_deref()),
        );
    }
    Ok(())
}

/// Inject GH_TOKEN into the command env if not already present.
///
/// Runs `gh auth token` outside the sandbox to extract the token from
/// `~/.config/gh/hosts.yml`, then injects it as GH_TOKEN. This allows
/// the gh proxy to safely block `gh auth token` inside the sandbox
/// while still giving the agent API access.
///
/// `gh`, resolved from [`crate::git::TRUSTED_BIN_DIRS`].
///
/// Trusted path, not PATH: a planted `gh` would hand the agent both
/// unsandboxed execution and a channel into the next agent's environment.
fn trusted_gh() -> Option<PathBuf> {
    crate::git::trusted_binary("gh")
}

/// Warn when the gh guard wanted a token for the sandboxed `gh` but the only
/// `gh` here is outside the trusted dirs. Scoped to that path so a mise/asdf
/// `gh` does not add launch noise where nothing would have been written.
fn warn_untrusted_gh() {
    if let Some(untrusted) = which_binary("gh") {
        ui::warn(&format!(
            "gh is installed at {}, outside the directories cplt trusts ({}).\n  \
             gh inside the sandbox runs without a GitHub token. Install gh into one \
             of those directories, or export GH_TOKEN before launching.",
            untrusted.display(),
            crate::git::TRUSTED_BIN_DIRS.join(", ")
        ));
    }
}

/// Only injects for agents that need GitHub access (Copilot).
/// The env vars that carry a GitHub token into the agent.
///
/// Mirrors `sandbox_env::COPILOT_ONLY_VARS`; kept here because this module both
/// strips them from the `gh` subprocess and consults them to decide whether
/// extraction is needed at all.
pub(super) const GH_TOKEN_VARS: &[&str] = &["GH_TOKEN", "GITHUB_TOKEN", "COPILOT_GITHUB_TOKEN"];

/// The GitHub token `gh` holds, or `None` when there is nothing to hand over.
///
/// Trusted path, not PATH: this runs in the unsandboxed parent at launch and
/// its stdout is treated as a GitHub token, so a planted `gh` would get both
/// code execution as the user and a free channel into the agent's environment.
///
/// `--hostname github.com` is not optional. `gh auth token` without it resolves
/// against the *active* host, which `GH_HOST` can steer and which is a GHES
/// instance on a machine logged into one — so the agent would be handed a token
/// for the wrong host. The token vars are stripped from the subprocess so `gh`
/// answers from its own credential store rather than echoing back an ambient
/// value.
pub(super) fn extract_gh_token() -> Option<String> {
    #[cfg(test)]
    if let Some(token) = FAKE_GH_TOKEN.with(|t| t.borrow().clone()) {
        return Some(token);
    }
    crate::discover::stored_gh_token()
}

// Test seam: a synthetic stored gh credential, so tests never run real gh.
#[cfg(test)]
thread_local! {
    static FAKE_GH_TOKEN: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Sets [`FAKE_GH_TOKEN`] and clears it on drop, so a failing test cannot
/// leave it set for the next test on the same thread.
#[cfg(test)]
struct FakeGhToken;

#[cfg(test)]
impl FakeGhToken {
    fn set(token: &str) -> Self {
        FAKE_GH_TOKEN.with(|t| *t.borrow_mut() = Some(token.into()));
        Self
    }
}

#[cfg(test)]
impl Drop for FakeGhToken {
    fn drop(&mut self) {
        FAKE_GH_TOKEN.with(|t| *t.borrow_mut() = None);
    }
}

/// Whether the child will already have a usable GitHub token in its own
/// environment, making extraction unnecessary.
///
/// `deny_env` is consulted because the caller strips those names from the child
/// AFTER this runs. Without it a repo `deny.env = ["GH_TOKEN"]` produced a
/// child with no token at all: the parent's value suppressed the extraction,
/// and then the deny removed the variable it was suppressed in favour of.
fn child_keeps_a_github_token(deny_env: &[String]) -> bool {
    GH_TOKEN_VARS.iter().any(|var| {
        !deny_env.iter().any(|d| d == var) && std::env::var(var).is_ok_and(|v| !v.trim().is_empty())
    })
}

/// Whether the Keychain trade already hands gh's token to the child (#277).
/// Then the inject and cache channels would only run `gh auth token` again.
fn substitute_carries_gh_token(substitute: Option<&crate::agent::KeychainSubstitute>) -> bool {
    matches!(
        substitute,
        Some(crate::agent::KeychainSubstitute::GhToken { .. })
    )
}

/// `gh_guard.inject_token` puts a token in the agent env on Linux only. On
/// macOS it is an accepted no-op (#877): launch warns, never refuses.
fn inject_token_applies(gh_guard: &crate::config::GhGuardPolicy, macos: bool) -> bool {
    gh_guard.inject_token && !macos
}

fn inject_gh_token_if_needed(
    cmd: &mut Command,
    agent: Agent,
    deny_env: &[String],
    substitute: Option<&crate::agent::KeychainSubstitute>,
) {
    // Only inject for Copilot — other agents have their own auth.
    if agent != Agent::Copilot
        || child_keeps_a_github_token(deny_env)
        || substitute_carries_gh_token(substitute)
        // Copilot's own login arrives as COPILOT_GITHUB_TOKEN (#1051).
        || matches!(substitute, Some(crate::agent::KeychainSubstitute::SecretService(_)))
    {
        return;
    }
    // Into the first name the deny list does not strip. Injecting into
    // GH_TOKEN unconditionally would hand the token to a variable
    // `apply_deny_env_and_credential` removes moments later, so a repo denying
    // GH_TOKEN alone would leave the agent tokenless even though Copilot reads
    // GITHUB_TOKEN too. All three names are denied means no channel is left, so
    // there is nothing to inject into.
    let Some(target) = GH_TOKEN_VARS
        .iter()
        .find(|var| !deny_env.iter().any(|d| d == *var))
    else {
        return;
    };
    if let Some(token) = extract_gh_token() {
        cmd.env(target, &token);
    }
}

/// gh's `hosts.yml`, located the way gh does: `GH_CONFIG_DIR`, then
/// `$XDG_CONFIG_HOME/gh`, then `~/.config/gh`.
/// A regular file, or a link to one: never a FIFO or device (#1052).
pub(super) fn is_regular_file(p: &Path) -> bool {
    std::fs::metadata(p).is_ok_and(|m| m.is_file())
}

/// gh's config dir as located at launch, baked into the gh wrapper so every
/// real `gh` the gate runs reads it. Warns when it cannot be located: the
/// gate then runs gh with whatever config dir the session's environment names.
fn launch_gh_config_dir() -> Option<String> {
    let dir = std::env::var_os("HOME")
        .and_then(|home| crate::sandbox::policy::gh_config_dir(Path::new(&home)))
        .and_then(|d| d.to_str().map(str::to_string));
    if dir.is_none() {
        crate::ui::warn(
            "gh guard: could not locate gh's config dir (HOME unset, a relative \
             GH_CONFIG_DIR or XDG_CONFIG_HOME, or a non-UTF-8 path). gh commands the \
             guard runs read the config dir from the session's environment.",
        );
    }
    dir
}

pub(super) fn gh_hosts_yml() -> Option<PathBuf> {
    let home = PathBuf::from(std::env::var_os("HOME")?);
    crate::discover::gh_hosts_yml(&home)
}

/// Cache the GitHub token to a file in the scratch dir.
///
/// The gh wrapper script reads this file to serve `gh auth token` requests
/// without exposing the token as an environment variable to all child processes.
/// The file is owner-readable only (mode 0o600) and is deleted after the first
/// read (see `serve_cached_gh_token`).
///
/// # Security scope (Finding 3): best-effort, not a same-UID boundary
///
/// The scratch dir IS the agent's `TMPDIR`, and the gh wrapper that consumes
/// this file runs as the agent's own UID *inside* the sandbox. Anything the
/// wrapper can read the agent can read at the same UID, so a filesystem `deny`
/// on this path is not viable (it would break the wrapper). What
/// `block_auth_token` genuinely delivers is keeping the token OUT of the
/// process environment so it can't be scraped from every child's `/proc/*/
/// environ`; the 0600 mode + one-time-read deletion narrow the file's exposure
/// window. They do NOT prevent a determined same-UID agent from `cat`-ing
/// `$TMPDIR/.gh-token` before the legitimate read. Do not treat this as
/// confidentiality against an adversarial agent.
/// Whether the resolved token should be written to the scratch cache.
///
/// Split out because the two channels want opposite things from `deny_env`.
/// For the ENV channel a denied name means "extract, and inject into one that
/// survives" — the agent should still get a credential. For the CACHE channel a
/// denied name means silence: `deny.env` on the token vars is a repo saying the
/// agent gets no GitHub credential, and serving one through `gh auth token`
/// inside the sandbox would honour the letter of that and not the intent
/// (#225).
///
/// So: cache only for Copilot, only when `GH_TOKEN` itself is not denied, and
/// only when the child would not already have one of its own.
fn should_cache_token(
    agent: Agent,
    deny_env: &[String],
    substitute: Option<&crate::agent::KeychainSubstitute>,
) -> bool {
    crate::discover::gh_token_cache_eligibility(
        agent,
        deny_env,
        substitute,
        false,
        false,
        cfg!(target_os = "linux"),
    )
    .0
}

/// Whether to write `.gh-exec-token`, the file `cplt gh-gate` reads to set
/// `GH_TOKEN` on the real `gh` it execs (never on the agent's env). Without it
/// `gh` inside the sandbox is anonymous: its token sits in the Keychain, which
/// the sandbox does not grant.
///
/// Every agent except Copilot on macOS (it has the Keychain or the substitute's
/// token), when gh is configured on the host (`hosts_yml_exists`, so a
/// host without gh spawns no subprocess). Same deny rule as the serve cache: a
/// denied `GH_TOKEN` means no credential. Skipped when the agent env already
/// carries a token `gh` will use; only Copilot keeps the parent's token vars.
fn should_cache_exec_token(
    agent: Agent,
    deny_env: &[String],
    substitute: Option<&crate::agent::KeychainSubstitute>,
    hosts_yml_exists: bool,
) -> bool {
    crate::discover::gh_token_cache_eligibility(
        agent,
        deny_env,
        substitute,
        hosts_yml_exists,
        false,
        cfg!(target_os = "linux"),
    )
    .1
}

/// The scratch dir holding `.gh-exec-token`, for `cplt gh-gate`.
pub const GH_TOKEN_DIR_ENV: &str = "__CPLT_GH_TOKEN_DIR";

/// The session scratch dir, for `cplt git-gate` (see `crate::upstream`). Set
/// only when the parent will apply what the gate records there: git guard on
/// and not `--quiet`. The parent never reads this variable; it uses its own
/// scratch path.
pub const SCRATCH_DIR_ENV: &str = "__CPLT_SCRATCH_DIR";

/// The value `k` will have in the child, before the deny sweep: what `cmd`
/// sets, or under `--inherit-env` the parent's value `cmd` leaves in place
/// (#1048). In sanitized mode `cmd` was cleared, so unset means absent.
fn child_env_value(cmd: &Command, k: &str, inherit_env: bool) -> Option<String> {
    match cmd.get_envs().find(|(n, _)| *n == k) {
        Some((_, v)) => v.map(|v| v.to_string_lossy().into_owned()),
        None => inherit_env.then(|| std::env::var(k).ok()).flatten(),
    }
}

/// Whether the effective child env, `--pass-env` and `--inherit-env`
/// included, carries a token under one of `vars`: then a host credential in
/// `.gh-exec-token` or `.gh-token` is pointless. Blank counts as unset, as in
/// `cplt gh-gate`.
fn child_env_has_token(
    cmd: &Command,
    vars: &[&str],
    deny_env: &[String],
    inherit_env: bool,
) -> bool {
    vars.iter().any(|k| {
        // Cache setup precedes the deny sweep in every launch backend.
        // A credential removed there must not suppress the guard's cache.
        !deny_env.iter().any(|d| d == k)
            && child_env_value(cmd, k, inherit_env).is_some_and(|v| !v.trim().is_empty())
    })
}

fn child_env_has_gh_token(cmd: &Command, deny_env: &[String], inherit_env: bool) -> bool {
    child_env_has_token(cmd, &["GH_TOKEN", "GITHUB_TOKEN"], deny_env, inherit_env)
}

#[allow(clippy::too_many_arguments)]
fn cache_gh_token_to_file(
    cmd: &mut Command,
    scratch_dir: &Path,
    agent: Agent,
    deny_env: &[String],
    substitute: Option<&crate::agent::KeychainSubstitute>,
    block_auth_token: bool,
    inherit_env: bool,
    opencode_v2: bool,
    // Both token files are read only by the gh wrapper, which is installed
    // only when the real gh is on PATH (#1054). Without it they would sit in
    // the agent's TMPDIR for nobody.
    gh_wrapper: bool,
    opencode_auth_refused: Option<&str>,
) {
    // `inject_token` may have just set one in `cmd` (#1051).
    let serve = block_auth_token
        && should_cache_token(agent, deny_env, substitute)
        && !child_env_has_token(
            cmd,
            &["COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"],
            deny_env,
            inherit_env,
        );
    let exec = !child_env_has_gh_token(cmd, deny_env, inherit_env)
        && should_cache_exec_token(
            agent,
            deny_env,
            substitute,
            gh_hosts_yml().is_some_and(|p| is_regular_file(&p)),
        );
    if !serve && !exec {
        return;
    }
    let Some(token) = extract_gh_token() else {
        if exec && trusted_gh().is_none() {
            warn_untrusted_gh();
        }
        return;
    };
    // Under token injection everything below gets the placeholder (#820),
    // whether or not a token file can be written.
    let token = crate::token_inject::mask(&token);
    // Both consumers must locate the producer's scratch dir, not an explicitly
    // passed TMPDIR that may contain another session's stale credential.
    let mut files = Vec::new();
    if serve && gh_wrapper {
        files.push(".gh-token");
    }
    if exec && gh_wrapper {
        files.push(".gh-exec-token");
    }
    // No silent grants (#1078): a token file that could not be written in full
    // must not leave gh pointed at an empty or truncated credential.
    apply_token_files(cmd, scratch_dir, &files, &token, serve);
    if exec {
        // OpenCode: the same token as its GitHub Copilot login, when the user
        // has none of their own (#695). OpenCode reads OPENCODE_AUTH_CONTENT
        // instead of auth.json, so the real file is never read or rewritten
        // for this; the value carries the user's other providers too. Skipped
        // when v2 ignores it, deny.env strips it, or the user passed their
        // own, which must not be overwritten (#1056).
        if opencode_handover_applies(
            &|k| child_env_value(cmd, k, inherit_env),
            agent,
            deny_env,
            opencode_v2,
        ) && let Some(home) = std::env::var_os("HOME")
            && let Some(auth) =
                crate::agent::opencode_host_login(Path::new(&home), &token, opencode_auth_refused)
        {
            cmd.env("OPENCODE_AUTH_CONTENT", auth);
        }
    }
}

/// `env` is the child's value for a variable before the deny sweep:
/// [`child_env_value`] at launch, doctor's view of the same env.
fn opencode_handover_applies(
    env: &dyn Fn(&str) -> Option<String>,
    agent: Agent,
    deny_env: &[String],
    opencode_v2: bool,
) -> bool {
    agent == Agent::OpenCode
        && !opencode_v2
        && !deny_env.iter().any(|d| d == "OPENCODE_AUTH_CONTENT")
        && env("OPENCODE_AUTH_CONTENT").is_none()
}

/// Whether [`cache_gh_token_to_file`] would pass OpenCode the stored gh token
/// as `OPENCODE_AUTH_CONTENT`, given a stored token and a usable `auth.json`.
/// Doctor calls this so its auth line cannot drift from the launch (#1092).
pub fn opencode_handover_planned(
    env: &dyn Fn(&str) -> Option<String>,
    agent: Agent,
    deny_env: &[String],
    substitute: Option<&crate::agent::KeychainSubstitute>,
    opencode_v2: bool,
) -> bool {
    let gh_token = ["GH_TOKEN", "GITHUB_TOKEN"]
        .iter()
        .any(|k| !deny_env.iter().any(|d| d == k) && env(k).is_some_and(|v| !v.trim().is_empty()));
    !gh_token
        && should_cache_exec_token(
            agent,
            deny_env,
            substitute,
            gh_hosts_yml().is_some_and(|p| is_regular_file(&p)),
        )
        && opencode_handover_applies(env, agent, deny_env, opencode_v2)
}

/// Points gh at the token dir only when every file was written (#1078).
fn apply_token_files(cmd: &mut Command, dir: &Path, files: &[&str], token: &str, serve: bool) {
    match write_token_files(dir, files, token) {
        Ok(()) => {
            cmd.env(GH_TOKEN_DIR_ENV, dir);
        }
        Err(e) => {
            let lost = if serve {
                "; Copilot's login handover is lost too"
            } else {
                ""
            };
            eprintln!(
                "cplt: could not write the gh token cache ({e}); gh in the sandbox will not be authenticated{lost}"
            );
        }
    }
}

/// Write every token file in `names` under `dir`, or none: on any error every
/// requested name and its temp file is removed, including caches left by an
/// earlier setup in the same scratch dir (the bubblewrap fallback configures
/// twice), so gh never reads a partial or stale set.
fn write_token_files(dir: &Path, names: &[&str], token: &str) -> std::io::Result<()> {
    for name in names {
        if let Err(e) = write_token_file(&dir.join(name), token) {
            for n in names {
                let _ = std::fs::remove_file(dir.join(n));
                let _ = std::fs::remove_file(dir.join(token_tmp_name(n)));
            }
            return Err(e);
        }
    }
    Ok(())
}

fn token_tmp_name(name: &str) -> String {
    format!("{name}.tmp.{}", std::process::id())
}

/// Write the token to a temp name in the same dir, fsync, then rename, so the
/// final path holds the whole token or nothing. Created 0600 from the start to
/// avoid a window where the file is world-readable.
fn write_token_file(token_path: &Path, token: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let name = token_path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = token_path.with_file_name(token_tmp_name(&name));
    let res = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(token.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&tmp, token_path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// Install gh and git wrapper scripts into the scratch dir and prepend to PATH.
///
/// Both wrappers follow the same pattern: intercept the command, call back to
/// cplt for a policy decision, then exec the real binary or block.
/// Policy is baked into the wrapper invocation — not re-read from config at gate time.
#[allow(clippy::too_many_arguments)]
fn install_command_wrappers(
    cmd: &mut Command,
    scratch_dir: &Path,
    project_dir: &Path,
    repo_dirs: &[PathBuf],
    gh_guard: &crate::config::GhGuardPolicy,
    git_guard: &crate::config::GitGuardPolicy,
    quiet: bool,
    pnpm_shadow_dir: Option<&Path>,
    worktree_root: Option<&Path>,
    cplt_exec_denied: Option<&Path>,
) -> Result<(), String> {
    let bin_dir = scratch_dir.join("bin");
    let mut installed: Vec<&str> = Vec::new();
    let cplt_bin = match std::env::current_exe() {
        Ok(p) => p,
        // Nothing to install, so nothing is lost.
        Err(_) if !gh_guard.enabled && !git_guard.enabled => PathBuf::new(),
        Err(e) => return Err(format!("cannot find the cplt binary for the guards: {e}")),
    };
    let cplt_str = cplt_bin.to_string_lossy();

    // The git both wrappers bake in and run INSIDE the sandbox.
    //
    // PATH first, `trusted_git()` only as a fallback — the reverse of the
    // parent-side rule, and deliberately so. `trusted_git()` scans
    // `TRUSTED_BIN_DIRS` in a fixed order with `/usr/bin` first, which on macOS
    // is `xcrun`'s shim, not git. The shim dlopens `libxcrun.dylib` out of
    // whatever `xcode-select` points at; where that is a full `Xcode.app` rather
    // than the Command Line Tools, the sandbox does not grant `/Applications`
    // and *every* git through the wrapper dies with
    // "unable to load libxcrun ... (file system sandbox blocked open())" —
    // `git status`, `git log`, `git --version`, not just `git push`.
    // Resolving past the shim (git.rs, #666) does not help there: the git it
    // finds sits inside that same ungranted `Xcode.app`.
    //
    // Preferring PATH makes the guard run the same git the agent would have run
    // without it. That is the invariant that was broken: a guard decides
    // *whether* a command runs, and must not silently change *which* binary it
    // is. The same substitution hits every machine whose PATH git comes from
    // Homebrew, mise, asdf, nix-profile or snap; the Xcode shim is just the case
    // that fails loudly instead of quietly running a different git.
    //
    // Safe because this path is only ever executed inside the sandbox, by the
    // agent's own shell. A git planted on the agent's PATH gains it nothing: it
    // can invoke any git by absolute path and skip the wrapper entirely, so the
    // guard is a policy on intent, not a boundary. Parent-side git — the audit,
    // repo-config trust, the gh guard's repo scope and allow_push URL pinning —
    // stays on `trusted_git()` below, where a planted binary WOULD run
    // unsandboxed as the user.
    let sandbox_git =
        which_binary("git").or_else(|| crate::git::trusted_git().map(std::path::Path::to_path_buf));

    // Install gh wrapper (only if gh_proxy enabled)
    if gh_guard.enabled
        && let Some(real_gh) = which_real_gh()
    {
        // Once per process: `cplt check` launches one sandbox per probe, and
        // the same repository gives the same answer each time (#673).
        static SCOPE_WARNED: std::sync::Once = std::sync::Once::new();
        let real_git = if gh_guard.scope_check {
            // Trusted, not PATH: this git runs in the UNSANDBOXED parent, at
            // launch. A `git` the previous session planted in ~/.bun/bin (or any
            // other write+exec grant on PATH) would otherwise execute as the
            // user here, one session later.
            if let Some(real_git) = crate::git::trusted_git() {
                Some(real_git.to_path_buf())
            } else {
                SCOPE_WARNED.call_once(|| {
                    ui::warn(
                        "gh guard could not find Git to capture repository scope. \
                         Scope-checked commands will be blocked.",
                    );
                });
                None
            }
        } else {
            None
        };
        // The gh scope is a SET: the launch repository plus every `--repo-dir`
        // root whose origin is on GitHub. Each member's `owner/name` is captured
        // here, parent-side with the trusted git, and baked into the wrapper —
        // the gate never re-derives it from inside the sandbox.
        let mut repo_scope: Vec<String> = Vec::new();
        if gh_guard.scope_check
            && let Some(real_git) = real_git.as_deref()
        {
            match crate::gh_proxy::launch_repo(real_git, project_dir) {
                Ok(repo) => repo_scope.push(repo),
                Err(reason) => {
                    // No remote (or no repository): nothing to fix, and
                    // nothing a scope could name. Only --verbose says so.
                    let actionable =
                        crate::gh_proxy::launch_repo_facts(real_git, project_dir, false).1;
                    if actionable || ui::verbose() {
                        SCOPE_WARNED.call_once(|| {
                            ui::warn(&format!(
                                "gh guard could not capture repository scope: {reason}. \
                                 Scope-checked commands will be blocked."
                            ));
                        });
                    }
                }
            }
            for dir in repo_dirs {
                let root = crate::gh_proxy::capture_named_root(real_git, dir);
                match root.repo {
                    // A named root can be a second checkout of a repository
                    // already in the set; the set dedups. Case-insensitively:
                    // `Navikt/LAUNCH.git` and `navikt/launch` are one repository,
                    // and letting both in would turn a single-repository session
                    // into an ambiguous multi-member one that pins nothing.
                    Some(repo)
                        if !repo_scope
                            .iter()
                            .any(|member| crate::gh_proxy::repos_match(member, &repo)) =>
                    {
                        repo_scope.push(repo);
                    }
                    Some(_) => {}
                    None => {
                        if !quiet {
                            // "--repo-dir" would be a lie for a root that came
                            // from `sandbox.repo_dirs` in the local config —
                            // the source is not carried this far — so name the
                            // root, which is true either way. The reason comes
                            // from the capture itself, so "no origin at all"
                            // and "an origin cplt cannot parse as a GitHub
                            // repository" do not read the same.
                            let reason = crate::gh_proxy::launch_repo(real_git, dir)
                                .err()
                                .unwrap_or_else(|| "no GitHub origin".to_string());
                            ui::warn(&format!(
                                "named repository {} is not in the gh scope: {reason}. \
                                 gh commands targeting it are refused.",
                                dir.display()
                            ));
                        }
                    }
                }
            }
        }
        // `real_git` above is the parent-side probe and stays trusted. What the
        // wrapper carries is the sandbox git: `gh-gate` re-runs it inside the
        // sandbox to resolve scope, so a git that cannot start there turns every
        // scope-checked `gh` command into a refusal.
        let real_git_str = if real_git.is_some() {
            sandbox_git
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
        } else {
            None
        };
        let script = if cplt_exec_denied.is_some() {
            crate::gh_proxy::cplt_unrunnable_script(&cplt_str, "the gh guard")
        } else {
            crate::gh_proxy::generate_wrapper_script(
                &real_gh.to_string_lossy(),
                &repo_scope,
                real_git_str.as_deref(),
                &cplt_str,
                gh_guard,
                launch_gh_config_dir().as_deref(),
                std::env::var_os("HOME")
                    .and_then(|h| crate::sandbox::policy::gh_data_dir(Path::new(&h)))
                    .and_then(|d| d.parent().map(Path::to_path_buf))
                    .and_then(|d| d.to_str().map(str::to_string))
                    .as_deref(),
            )
        };
        write_guard_wrapper(&bin_dir, "gh", &script)?;
        installed.push("gh");
    }

    // Install git guard wrapper (only if git_guard enabled). It runs
    // `sandbox_git` — see the reasoning where that is resolved above.
    if git_guard.enabled
        && let Some(real_git) = sandbox_git.clone()
    {
        // Pin each allow_push rule's remote name to the URL that name has in
        // the launch repository, so the rule identifies a repository and not
        // just a name — without it a rule for this repo's `origin` also
        // authorizes a push to an unrelated repo's `origin` (#215). Baked into
        // the wrapper, the same shape as the gh guard's repo scope.
        //
        // Pinning requires `trusted_git`, not the PATH git the wrapper itself
        // uses: this call runs in the UNSANDBOXED parent, where a planted git
        // would execute as the user. With no trusted git the rules stay
        // unpinned, and an unpinned rule authorizes nothing, so the operator is
        // warned rather than left with a rule that silently does not apply.
        let mut git_guard = git_guard.clone();
        // Capture the launch repository's facts — today the default branch of
        // each remote — with the TRUSTED git, in the unsandboxed parent, and
        // bake them into the wrapper. The guard used to ask
        // `git symbolic-ref refs/remotes/<remote>/HEAD` at gate time inside the
        // sandbox; that ref file is agent-writable, so the agent could rewrite
        // the guard's yardstick and push to the real default branch
        // (GHSA-cm6f-3wjh-x9qx). Same treatment as the gh guard's repo scope.
        // The launch repository's facts, plus one member per named root: a push
        // inside a named root has to be judged by THAT repository's default
        // branch, and before this it had no baked answer at all, so every push
        // there failed closed with wording about the launch repository.
        // A missing symref is asked of the remote only when the policy needs
        // the default branch (check.rs `for_launch` decides the same way).
        let ask_remote = git_guard.enabled && git_guard.protect_default_branch_only;
        let (mut repo_facts, has_remotes) =
            crate::gh_proxy::session_repo_facts(project_dir, repo_dirs, ask_remote);
        repo_facts.transport_env = crate::gh_proxy::transport_env(
            cmd.get_envs()
                .filter_map(|(k, v)| Some((k.to_str()?.to_string(), v?.to_str()?.to_string()))),
        );
        repo_facts.trusted_ssh = crate::gh_proxy::launch_ssh();
        // Baked, not read from the agent's env, which it can rewrite (#962).
        if let Some(root) = worktree_root {
            repo_facts.worktree_root = root.to_string_lossy().into_owned();
        }
        // Two conditions narrow this to the case the operator can act on.
        // `!quiet`, because `cplt exec` defaults to quiet and its stderr must
        // stay clean for pipes (`e2e_exec_no_output_contamination`) — the same
        // rule every other launch notice follows. And `has_remotes`, because a
        // repo with no remote has nowhere to push: nothing is being refused
        // that could have succeeded, and `git remote set-head origin -a` is
        // advice for a remote that does not exist. What is left — remotes
        // configured, no `refs/remotes/*/HEAD` recorded (a `git init` + `git
        // remote add`, or a clone whose set-head never ran) — is exactly where
        // every push really is refused.
        if !quiet
            && git_guard.protect_default_branch_only
            && repo_facts.default_branches.is_empty()
            && repo_facts
                .named
                .iter()
                .all(|n| n.default_branches.is_empty())
            && has_remotes
        {
            ui::warn(
                "git guard: no remote's default branch could be captured at launch (no \
                 refs/remotes/<remote>/HEAD, and the remote did not report one within \
                 5 seconds), so protect_default_branch_only cannot tell a feature branch from the \
                 protected one and every push is refused. Run `git remote set-head origin -a` \
                 in the project repository and start a new session.",
            );
        }
        // An allow_push rule also requires the push to run in a repository the
        // session has in scope (#424). That needs the scope to have been
        // captured; when it could not be, the rule falls back to URL identity
        // alone. Say so rather than leaving the operator with a rule that is
        // quieter than they think.
        if let Some(warning) = repo_facts.unanswered_warning(&git_guard) {
            if !quiet {
                ui::warn(&warning);
            }
        } else if !git_guard.allow_push.is_empty()
            && repo_facts.git_common_dir.is_empty()
            && repo_facts.named.iter().all(|n| n.git_common_dir.is_empty())
            && !quiet
        {
            ui::warn(
                "git guard: the repositories in scope could not be identified at launch, so \
                 allow_push rules authorize by destination URL alone. A push from a clone \
                 made inside the project to a URL a rule pins is then authorized too.",
            );
        }
        if !git_guard.allow_push.is_empty() {
            if let Some(trusted) = crate::git::trusted_git() {
                // Every repository in scope, not only the launch one: a rule
                // naming `origin` is about the origin of a repository in THIS
                // session, and a named root's origin is one of them (#424).
                let scope: Vec<&Path> = std::iter::once(project_dir)
                    .chain(repo_dirs.iter().map(PathBuf::as_path))
                    .collect();
                git_guard.allow_push =
                    crate::gh_proxy::resolve_push_rule_urls(trusted, &scope, &git_guard.allow_push);
                for rule in &git_guard.allow_push {
                    if rule.url.is_none()
                        && let Some(name) = rule.remote.as_deref()
                    {
                        ui::warn(&format!(
                            "git guard: allow_push remote {name:?} does not exist in any \
                             repository in scope, so the rule cannot be pinned to a repository \
                             and authorizes no push. Add the remote before launch \
                             (`git remote add {name} <url>`), or drop the rule."
                        ));
                    }
                }
            } else {
                ui::warn(
                    "git guard could not find a trusted Git to pin allow_push remotes to \
                     their URLs. Rules naming a remote authorize no push until they can be \
                     pinned — a bare remote name would also match a same-named remote in \
                     another repository.",
                );
            }
        }
        let script = if cplt_exec_denied.is_some() {
            crate::gh_proxy::cplt_unrunnable_script(&cplt_str, "the git guard")
        } else {
            crate::gh_proxy::generate_git_wrapper_script(
                &real_git.to_string_lossy(),
                &cplt_str,
                &git_guard,
                &repo_facts,
            )
        };
        write_guard_wrapper(&bin_dir, "git", &script)?;
        installed.push("git");
    }

    if let Some(w) = guards_not_executable(&bin_dir, &installed) {
        ui::warn(&w);
    }

    // Prepend {scratch}/bin to PATH so wrappers shadow the real binaries.
    let mut prefixes = Vec::new();
    if !installed.is_empty() {
        prefixes.push(bin_dir.as_path());
    }
    if let Some(shadow) = pnpm_shadow_dir {
        prefixes.push(shadow);
    }
    if !prefixes.is_empty() {
        prepend_path(cmd, &prefixes);
    }
    Ok(())
}

/// Write one guard wrapper. An error stops the launch: without the wrapper the
/// session would run the real command with the guard configured but absent.
fn write_guard_wrapper(bin_dir: &Path, name: &str, script: &str) -> Result<(), String> {
    let path = bin_dir.join(name);
    std::fs::create_dir_all(bin_dir)
        .and_then(|()| crate::scratch::write_session_file(&path, script.as_bytes(), 0o755))
        .map_err(|e| {
            format!(
                "cannot write the {name} guard wrapper {}: {e}. The guard is on, so cplt does \
                 not start without it. Check that the directory is writable and the disk is \
                 not full.",
                path.display()
            )
        })
}

/// The warning for guard wrappers the system will not execute, which is how a
/// `noexec` filesystem looks: the shell skips such a file on PATH and runs the
/// real command. Warned, not refused: sessions on such a home start today.
fn guards_not_executable(bin_dir: &Path, installed: &[&str]) -> Option<String> {
    use std::os::unix::ffi::OsStrExt;
    let blocked: Vec<&str> = installed
        .iter()
        .copied()
        .filter(|name| {
            std::ffi::CString::new(bin_dir.join(name).as_os_str().as_bytes())
                // SAFETY: `p` is a NUL-terminated path that outlives the call.
                .is_ok_and(|p| unsafe { libc::access(p.as_ptr(), libc::X_OK) } != 0)
        })
        .collect();
    if blocked.is_empty() {
        return None;
    }
    let guards = blocked.join(" and ");
    Some(format!(
        "The {guards} guard does not work in this session: files in {} cannot be executed \
         (is the filesystem mounted noexec?), so {guards} commands run without it. Mount a \
         filesystem that allows execution at ~/.cplt-scratch. See \"Scratch directories live \
         in ~/.cplt-scratch\" in docs/known-impacts.md.",
        bin_dir.display()
    ))
}

/// Point git's credential helper for `https://github.com` at the `gh` on PATH,
/// which inside the sandbox is the gh guard wrapper (#695).
///
/// `gh auth setup-git` writes the helper as `!/abs/path/to/gh auth
/// git-credential`, so git runs the real `gh` directly: it skips the wrapper,
/// never gets the `.gh-exec-token` the wrapper hands to the real `gh`, and an
/// HTTPS push fails wherever the Keychain is not granted. Overriding the helper
/// via `GIT_CONFIG_*` env reaches every git in the sandbox without touching any
/// file. The entry is appended, not a reset: git tries helpers in order, so the
/// user's own helpers (osxkeychain, GCM, store) still run first, and where the
/// absolute-path gh helper fails for lack of Keychain, git falls through to the
/// wrapper. Clearing the list would break users whose push works today through
/// another helper. Helpers for other hosts are untouched.
///
/// Appends after any `GIT_CONFIG_COUNT` entries already set (the signing
/// overrides, or a user's own via `--pass-env`) instead of replacing them.
fn route_github_credentials_through_gh_guard(cmd: &mut Command, inherit_env: bool) {
    let set = cmd
        .get_envs()
        .find(|(k, _)| *k == "GIT_CONFIG_COUNT")
        .map(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()));
    let current = match set {
        Some(v) => v,
        // Not touched on `cmd`: the child inherits the parent's value, if any,
        // only when the env is not cleared.
        None if inherit_env => std::env::var("GIT_CONFIG_COUNT").ok(),
        None => None,
    };
    for (k, v) in github_credential_helper_config(
        current.as_deref(),
        crate::gh_proxy::gh_hosts(),
        "!gh auth git-credential",
    ) {
        cmd.env(k, v);
    }
}

/// The env vars that append a `credential.https://<host>.helper` entry for
/// each `gh_guard.hosts` host (github.com alone by default) after
/// `existing_count` config overrides. An unparsable count is left alone (git
/// would reject it anyway) and nothing is added.
fn github_credential_helper_config(
    existing_count: Option<&str>,
    hosts: &[String],
    helper: &str,
) -> Vec<(String, String)> {
    let Ok(n) = existing_count.map_or(Ok(0), |c| c.trim().parse::<usize>()) else {
        return Vec::new();
    };
    let mut env = Vec::new();
    for (i, host) in hosts.iter().enumerate() {
        env.push((
            format!("GIT_CONFIG_KEY_{}", n + i),
            format!("credential.https://{host}.helper"),
        ));
        env.push((format!("GIT_CONFIG_VALUE_{}", n + i), helper.to_string()));
    }
    env.push((
        "GIT_CONFIG_COUNT".to_string(),
        (n + hosts.len()).to_string(),
    ));
    env
}

/// A last-resort git credential helper for an HTTPS GitHub push that nothing
/// can authenticate (#1144). The launch hint scrolls away; this repeats it on
/// stderr at the moment git asks, and answers nothing, so git fails as it
/// would have, now with the fix named. It never returns credentials. Appended
/// after the user's helpers, so it only speaks once they have all declined.
/// Lives beside the gh guard wrapper, in `{scratch}/bin`.
fn install_push_hint_helper(
    cmd: &mut Command,
    sandbox: &crate::sandbox::PreparedSandbox,
    inherit_env: bool,
) {
    let (Some(hint), Some(scratch)) =
        (sandbox.push_hint.as_deref(), sandbox.scratch_dir.as_deref())
    else {
        return;
    };
    let dir = scratch.join("bin");
    let path = dir.join("cplt-push-hint-credential");
    if let Err(e) = std::fs::create_dir_all(&dir).and_then(|()| {
        crate::scratch::write_session_file(&path, push_hint_helper_script(hint).as_bytes(), 0o755)
    }) {
        ui::warn(&format!(
            "The hint for a failed git push will not be shown in this session: cannot write \
             {}: {e}",
            path.display()
        ));
        return;
    }
    let current = match cmd.get_envs().find(|(k, _)| *k == "GIT_CONFIG_COUNT") {
        Some((_, v)) => v.map(|v| v.to_string_lossy().into_owned()),
        None if inherit_env => std::env::var("GIT_CONFIG_COUNT").ok(),
        None => None,
    };
    for (k, v) in github_credential_helper_config(
        current.as_deref(),
        crate::gh_proxy::gh_hosts(),
        &git_helper_value(&path),
    ) {
        cmd.env(k, v);
    }
}

/// A git `credential.helper` value for an absolute script path. Git runs a
/// bare path through `sh`, so a space in `$HOME` would split it; `!` plus a
/// single-quoted path is run as a shell command and survives it.
fn git_helper_value(path: &Path) -> String {
    format!("!'{}'", path.to_string_lossy().replace('\'', "'\\''"))
}

/// The helper script: on `get`, one stderr line naming the host git passes on
/// stdin (the helper serves every gh host) and the fix; silence for
/// `store`/`erase`. The host is agent-controlled, so only host characters
/// are echoed.
fn push_hint_helper_script(fix: &str) -> String {
    let quoted = fix.replace('\'', "'\\''");
    format!(
        "#!/bin/sh\n[ \"$1\" = get ] || exit 0\nh=\nwhile IFS= read -r l; do case $l in host=*) h=${{l#host=}};; esac; done\n\
         h=$(printf '%s' \"$h\" | tr -cd 'A-Za-z0-9.:_-')\n\
         printf '%s\\n' \"cplt: git can't authenticate to https://$h inside the sandbox. \"'{quoted}' >&2\nexit 0\n"
    )
}

/// `open`/`xdg-open` shims that hand an https URL to the MCP broker's
/// `open_url` op (#910). Only when the broker runs: without it nothing on the
/// host would answer.
fn install_open_url_shims(
    cmd: &mut Command,
    sandbox: &crate::sandbox::PreparedSandbox,
    inherit_env: bool,
) {
    let (Some(socket), Some(dir)) = (sandbox.mcp_socket.as_deref(), sandbox.open_url_shim_dir())
    else {
        return;
    };
    let Ok(cplt) = std::env::current_exe() else {
        return;
    };
    let failed = |path: &Path, e: &std::io::Error| {
        ui::warn(&format!(
            "MCP login links will not open in the browser in this session: cannot write {}: {e}",
            path.display()
        ));
    };
    if let Err(e) = std::fs::create_dir_all(&dir) {
        failed(&dir, &e);
        return;
    }
    for name in crate::mcp_broker::OPEN_URL_SHIMS {
        let real = which_binary(name);
        let script = if sandbox.cplt_exec_denied.is_some() {
            crate::mcp_broker::open_url_shim_unrunnable(
                &crate::gh_proxy::cplt_unrunnable_body(
                    &cplt.to_string_lossy(),
                    "opening the MCP login link",
                ),
                real.as_deref().map(|p| p.to_string_lossy()).as_deref(),
            )
        } else {
            crate::mcp_broker::open_url_shim(
                &cplt.to_string_lossy(),
                &socket.to_string_lossy(),
                &sandbox.open_url_hosts,
                real.as_deref().map(|p| p.to_string_lossy()).as_deref(),
            )
        };
        let path = dir.join(name);
        if let Err(e) = crate::scratch::write_session_file(&path, script.as_bytes(), 0o755) {
            failed(&path, &e);
            return;
        }
    }
    if crate::mcp_broker::OPEN_URL_HOST_OPENER
        && let Some(shim) = crate::mcp_broker::OPEN_URL_SHIMS.first()
    {
        let shim = dir.join(shim);
        default_browser_env(cmd, &shim, &|k| std::env::var(k).ok(), inherit_env);
    }
    prepend_path(cmd, &[&dir]);
}

/// gh reads GH_BROWSER then BROWSER, Python's webbrowser reads BROWSER: point
/// both at the shim (macOS, #1091), but only when the session chose neither.
/// An explicit BROWSER alone must still reach gh, an inherited one counts
/// (`--inherit-env`), and an explicit removal (`[deny].env`) stays removed.
/// `parent` is the parent's environment, consulted only under inheritance.
fn default_browser_env(
    cmd: &mut Command,
    shim: &Path,
    parent: &dyn Fn(&str) -> Option<String>,
    inherit_env: bool,
) {
    const KEYS: [&str; 2] = ["BROWSER", "GH_BROWSER"];
    let chosen = KEYS
        .iter()
        .any(|k| cmd.get_envs().any(|(n, _)| n == *k) || (inherit_env && parent(k).is_some()));
    if !chosen {
        for k in KEYS {
            cmd.env(k, shim);
        }
    }
}

fn prepend_path(cmd: &mut Command, prefixes: &[&Path]) {
    let mut paths: Vec<PathBuf> = prefixes.iter().map(|path| path.to_path_buf()).collect();
    // The PATH already set on `cmd` wins over ours, so the shim dir that
    // `configure_command` took out does not come back here. A PATH removed
    // from `cmd` (`[deny].env`) stays removed: the parent's is not restored.
    let current = match cmd.get_envs().find(|(k, _)| *k == "PATH") {
        Some((_, v)) => v.map(std::ffi::OsStr::to_os_string),
        None => std::env::var_os("PATH"),
    };
    if let Some(current_path) = current {
        paths.extend(std::env::split_paths(&current_path));
    }
    if let Ok(path) = std::env::join_paths(paths) {
        cmd.env("PATH", path);
    }
}

/// Put each pnpm home's launcher dir on PATH, after the shadow (#882).
///
/// pnpm's `pnpm setup` rc block prepends `$PNPM_HOME/bin` when it is not on
/// PATH yet. That puts the `/bin/sh` launcher ahead of the shadow, and the
/// launcher execs the store binary, which the sandbox denies. Already being on
/// PATH, behind the shadow, keeps the rc block from doing that.
fn append_pnpm_home_dirs(cmd: &mut Command, roots: &[PathBuf]) {
    let Some(path) = cmd
        .get_envs()
        .find(|(k, _)| *k == "PATH")
        .and_then(|(_, v)| v.map(std::ffi::OsStr::to_os_string))
    else {
        return;
    };
    let paths = with_pnpm_home_dirs(std::env::split_paths(&path).collect(), roots);
    if let Ok(path) = std::env::join_paths(paths) {
        cmd.env("PATH", path);
    }
}

/// `paths` plus every existing `<root>/bin`, and `<root>` itself when it holds
/// a `pnpm` (the pnpm 10 layout), each appended only when absent.
fn with_pnpm_home_dirs(mut paths: Vec<PathBuf>, roots: &[PathBuf]) -> Vec<PathBuf> {
    for root in roots {
        let bin = root.join("bin");
        let candidates = [
            bin.is_dir().then_some(bin),
            (root.is_dir() && root.join("pnpm").symlink_metadata().is_ok()).then(|| root.clone()),
        ];
        for dir in candidates.into_iter().flatten() {
            if !paths.iter().any(|p| p.as_os_str() == dir.as_os_str()) {
                paths.push(dir);
            }
        }
    }
    paths
}

/// Find an executable in PATH by name.
///
/// Executability matters: `which` and `execvp` both skip a file the caller may
/// not execute, so accepting one here would report a stub as the tool's
/// location (`cplt doctor`) or hand a caller a path that can only ever fail
/// with `EACCES`. Deliberately the same predicate as the trusted-directory
/// lookup — [`crate::git::is_executable_file`], an `X_OK` check, not a
/// mode-bit test — so the two resolvers cannot disagree about what counts.
pub(crate) fn which_binary(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    std::env::split_paths(&path_var)
        .map(|dir| dir.join(name))
        .find(|p| crate::git::is_executable_file(p))
}

/// The `gh` the wrapper execs: the first on PATH that is not a mise/asdf shim,
/// or the binary such a shim resolves to. The wrapper sits first on PATH, so
/// a shim run from it finds the wrapper again and mise aborts with "shim
/// fallback recursion detected". An unresolvable shim (a tool mise no longer
/// has active) is skipped for the next `gh` on PATH. That relies on mise's
/// installs-dir fallback in `resolve_mise_shim` not finding gh, which holds
/// for mise's ubi layout (`installs/gh/<ver>/<asset>/bin/gh`).
fn which_real_gh() -> Option<PathBuf> {
    which_real_gh_in(&std::env::var_os("PATH")?, |p| {
        crate::agent::resolve_mise_shim(p, "gh").filter(|gh| crate::git::is_executable_file(gh))
    })
}

fn which_real_gh_in(
    path_var: &std::ffi::OsStr,
    resolve_shim: impl Fn(&Path) -> Option<PathBuf>,
) -> Option<PathBuf> {
    std::env::split_paths(path_var)
        .map(|dir| dir.join("gh"))
        .filter(|p| crate::git::is_executable_file(p))
        .find_map(|p| {
            if crate::agent::is_mise_shim(&p) {
                resolve_shim(&p)
            } else {
                Some(p)
            }
        })
}

/// Ignore SIGTTOU/SIGTTIN — copilot (Node.js) may manipulate terminal
/// settings (raw mode), and when the child exits the terminal state can
/// cause these signals to be sent to us.
///
/// Also catches SIGINT/SIGQUIT, before spawn so no window is left. Ctrl-C and
/// Ctrl-\ already reach the child: it shares our foreground process group, so
/// forwarding would deliver them twice. A no-op handler rather than SIG_IGN
/// (which the child would inherit), so cplt outlives the child and its cleanup
/// (scratch dir, service registrations) runs. Not restored afterwards, since
/// that cleanup runs later. SIGINT from outside the terminal is not forwarded;
/// use SIGTERM to stop cplt from a script.
fn ignore_terminal_stop_signals() {
    extern "C" fn ignore_signal(_: i32) {}

    unsafe {
        libc::signal(libc::SIGTTOU, libc::SIG_IGN);
        libc::signal(libc::SIGTTIN, libc::SIG_IGN);
        libc::signal(
            libc::SIGINT,
            ignore_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGQUIT,
            ignore_signal as *const () as libc::sighandler_t,
        );
    }
}

fn restore_terminal_stop_signals() {
    unsafe {
        libc::signal(libc::SIGTTOU, libc::SIG_DFL);
        libc::signal(libc::SIGTTIN, libc::SIG_DFL);
    }
}

/// Forward the first SIGTERM or SIGHUP to an already-spawned child and wait for it,
/// translating the exit status to a u8 exit code (128 + signal if killed).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn forward_and_wait(child: std::process::Child) -> u8 {
    if crate::supervisor::active() {
        return wait_supervised(child, None, false);
    }
    forward_and_wait_status(child).0
}

/// Wait for the agent itself and record how it ended in the session summary
/// (#1157). Helper waits (an unconfirmed bwrap) use `forward_and_wait`, so a
/// discarded helper's signal is never reported as the agent's.
fn wait_agent(child: std::process::Child) -> u8 {
    if crate::supervisor::active() {
        return wait_supervised(child, Some(false), false);
    }
    crate::session_summary::agent_spawned();
    let (code, signal) = forward_and_wait_status(child);
    crate::session_summary::agent_exited(signal);
    code
}

fn wait_supervised(child: std::process::Child, target: Option<bool>, failed_setup: bool) -> u8 {
    if let Some(bubblewrap) = target {
        crate::session_summary::supervised_child_started(bubblewrap);
    }
    let status = match crate::supervisor::wait(child, target.is_some(), failed_setup) {
        Ok(status) => {
            if target.is_some() {
                crate::session_summary::supervised_child_exited(status.code(), status.signal());
            }
            Some(crate::supervisor::status_code(status))
        }
        Err(e) => {
            ui::error(&format!("Error waiting for child: {e}"));
            None
        }
    };
    let stop = crate::supervisor::stop_exit_code();
    // Caller loss owns the public status, even if the direct child caught TERM.
    if crate::supervisor::caller_lost() {
        return 143;
    }
    status.or(stop).unwrap_or(1)
}

/// [`forward_and_wait`], plus the signal that killed the child, if any.
fn forward_and_wait_status(mut child: std::process::Child) -> (u8, Option<i32>) {
    let child_pid = child.id() as i32;

    // WNOWAIT leaves the zombie in place so we can disarm forwarding before
    // reaping frees the PID for reuse (#727).
    loop {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let r = unsafe {
            libc::waitid(
                libc::P_PID,
                child_pid as libc::id_t,
                &raw mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if r == 0 || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            break;
        }
    }
    // If a handler on another thread claimed the PID before we disarmed it,
    // keep the PID reserved until that handler has returned from kill().
    if CHILD_PID.compare_exchange(child_pid, 0, SeqCst, SeqCst) == Err(FORWARDING) {
        while CHILD_PID.load(SeqCst) == FORWARDING {
            #[cfg(test)]
            signal_test_hooks::WAITER_BLOCKED.store(true, SeqCst);
            std::thread::yield_now();
        }
    }

    match child.wait() {
        Ok(status) => (
            status
                .code()
                .unwrap_or_else(|| status.signal().map_or(1, |s| 128 + s)) as u8,
            status.signal(),
        ),
        Err(e) => {
            ui::error(&format!("Error waiting for child: {e}"));
            (1, None)
        }
    }
}

/// Why a sandboxed process would not start.
///
/// `E2BIG` gets its own sentence on macOS: the SBPL profile travels in the
/// argument list (`sandbox-exec -p`), so an unusually large grant set is the
/// one configuration that can exceed `kern.argmax` — and `preflight` is
/// skippable with `--no-validate`, which makes this the only place some users
/// will see the reason.
fn spawn_error_message(e: &std::io::Error) -> String {
    #[cfg(target_os = "macos")]
    if e.raw_os_error() == Some(libc::E2BIG) {
        return format!(
            "Failed to start sandboxed process: {e}. The SBPL profile is passed to \
             sandbox-exec as an argument, and it must fit in kern.argmax (1 MiB) \
             alongside the environment. Reduce the number of allow/deny grants."
        );
    }
    format!("Failed to start sandboxed process: {e}")
}

/// Make every descriptor above stderr close on `execve`, keeping only `keep`.
///
/// # Why
///
/// The sandbox gates what the agent can *open*. It says nothing about what is
/// already open when the agent starts. Whatever launched cplt — an IDE, a
/// wrapper script, a service manager — may be holding descriptors on files the
/// policy denies, or on sockets the policy would never allow, and a non-CLOEXEC
/// descriptor is inherited straight through `sandbox-exec` (and through bwrap)
/// into the agent. `cat <&3` then reads a denied `.env` with no `open(2)` for
/// the kernel to refuse. Path rules and socket rules both walk past it.
///
/// # Why CLOEXEC rather than `close(2)`
///
/// This runs as a `pre_exec` hook, and at that point `std` is still holding a
/// CLOEXEC pipe it uses to report `execve` failure back to the parent. Closing
/// descriptors blindly closes that pipe too, and the parent then reads EOF and
/// concludes the exec succeeded. Setting `FD_CLOEXEC` leaves it working: it is
/// already CLOEXEC, so nothing changes for it, and every other descriptor is
/// gone the moment `execve` succeeds.
///
/// `keep` is cleared afterwards, so a descriptor that is *meant* to reach the
/// child survives — the Linux bubblewrap path passes two such pipes deliberately.
///
/// Register this before any other `pre_exec` hook. Descriptors a later hook
/// opens for itself (Landlock's ruleset, for one) must not be sealed.
fn seal_inherited_fds(cmd: &mut Command, keep: Vec<std::os::unix::io::RawFd>) {
    use std::os::unix::process::CommandExt as _;

    // Read in the parent so the hook itself is nothing but `fcntl`.
    let max = fd_sweep_ceiling();

    // The audit's settle probe is the one descriptor that is *meant* to reach
    // the session: cplt created the pipe, holds the only read end, and detects
    // stragglers by waiting for every inherited copy of this write end to close
    // (GHSA-c47q-c3c8-7wrf). Exempting it here rather than at the three call
    // sites means a fourth spawn path cannot silently re-seal it — and the
    // failure is silent, since a sealed probe reports every session settled.
    let mut keep = keep;
    let probe = crate::audit::SETTLE_PROBE_FD.load(std::sync::atomic::Ordering::Relaxed);
    if probe >= 3 {
        keep.push(probe);
    }
    // Linux worktree broker (#965): the sandbox reaches the broker only
    // through this inherited socketpair end. No filesystem path is granted.
    let broker = crate::worktree_broker::INHERITED_FD.load(std::sync::atomic::Ordering::Acquire);
    if broker >= 3 {
        keep.push(broker);
    }

    // SAFETY: the closure runs between fork and exec. `seal_fds` makes only
    // `fcntl` calls — no allocation, no locks, async-signal-safe.
    unsafe {
        cmd.pre_exec(move || {
            seal_fds(max, &keep);
            Ok(())
        });
    }
}

/// One past the highest descriptor [`seal_fds`] has to touch when it cannot use
/// `close_range`.
///
/// `getdtablesize()` is the soft `RLIMIT_NOFILE` verbatim, and on Linux that is
/// whatever started cplt says it is: `LimitNOFILE=infinity` makes it
/// 1073741816, and a sweep that long is minutes of `fcntl` between fork and
/// exec with nothing on screen (#525). `/proc/self/fd` is the kernel's own
/// answer to what is open, and nothing above its highest entry can need
/// sealing.
///
/// Darwin needs no such help: `getdtablesize()` there is clamped to
/// `kern.maxfilesperproc` (61440 by default), so it cannot run away.
///
/// This is a parent-side snapshot, so a descriptor opened between here and the
/// fork is outside it. That is sound for what this bounds: the descriptors the
/// seal exists to catch are the caller's, which predate the process, and
/// everything cplt opens for itself is `O_CLOEXEC` already — the deliberate
/// exceptions, the settle probe and the bwrap pipes, exist before this runs and
/// travel in `keep`. The `close_range` path in [`seal_fds`] has no window at
/// all, and it is the one that runs on any kernel from 5.11.
fn fd_sweep_ceiling() -> libc::c_int {
    // SAFETY: getdtablesize() takes no arguments, touches no memory, and has no
    // failure mode.
    let table = unsafe { libc::getdtablesize() };

    #[cfg(target_os = "linux")]
    if let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
        let highest = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name();
                name.to_str()?.parse::<libc::c_int>().ok()
            })
            .max();
        if let Some(highest) = highest {
            return highest.saturating_add(1).min(table);
        }
    }

    table
}

/// Set `FD_CLOEXEC` on every descriptor from 3 up, in one syscall.
///
/// `false` when the kernel will not do it — `ENOSYS` before 5.9, `EINVAL` for
/// the flag before 5.11 — which leaves the caller to sweep instead. Any failure
/// is that same answer, so no errno read is needed to tell them apart.
///
/// The raw syscall rather than glibc's `close_range()` wrapper: the wrapper is
/// glibc 2.34+, and linking it would put a versioned symbol in the binary that
/// makes it refuse to start on anything older. Release binaries are built on
/// Ubuntu 22.04 and run wherever people put them. A syscall number asks nothing
/// of libc at runtime.
///
/// Called between fork and exec: one `syscall(2)`, no allocation, no locks.
#[cfg(target_os = "linux")]
fn close_range_cloexec() -> bool {
    // `c_long` arguments, not `c_uint`: `syscall` is variadic and reads each
    // argument as a `long`, and an `unsigned int` is not promoted to one. The
    // kernel takes three `unsigned int` and ignores the upper half of each.
    // SAFETY: a syscall with three scalar arguments; it touches no memory here.
    unsafe {
        libc::syscall(
            libc::SYS_close_range,
            libc::c_long::from(3_u32),
            libc::c_long::from(libc::c_uint::MAX),
            libc::c_long::from(libc::CLOSE_RANGE_CLOEXEC),
        ) == 0
    }
}

/// No `close_range` outside Linux; [`seal_fds`] sweeps.
#[cfg(not(target_os = "linux"))]
fn close_range_cloexec() -> bool {
    false
}

/// The seal itself, as it runs between fork and exec.
///
/// Named rather than inlined into the hook so a test can call the code that
/// actually ships and measure what it costs.
///
/// `keep` is cleared last, and that is what keeps the settle probe alive:
/// `CLOSE_RANGE_CLOEXEC` cannot skip a descriptor in the middle of its range,
/// so the probe is sealed with everything else and then un-sealed by name —
/// the same order, and the same exemption, as the sweep it replaces.
///
/// Async-signal-safe: one `syscall` and some `fcntl`, no allocation, no locks.
fn seal_fds(max: libc::c_int, keep: &[std::os::unix::io::RawFd]) {
    // stdin/stdout/stderr are already dup2'd into place by std before pre_exec
    // hooks run, so 0..=2 are ours and must stay.
    if !close_range_cloexec() {
        for fd in 3..max {
            // EBADF on an unused descriptor is expected and ignored.
            // SAFETY: `fcntl` with a scalar argument; an invalid fd returns EBADF.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
    }
    for &fd in keep {
        // SAFETY: as above.
        unsafe { libc::fcntl(fd, libc::F_SETFD, 0) };
    }
}

/// Spawn a sandboxed command, forward signals, and wait for exit.
///
/// Handles SIGTTOU/SIGTTIN suppression (Node.js terminal raw mode),
/// SIGTERM/SIGHUP forwarding to the child, and cleanup on exit.
fn spawn_and_wait(cmd: &mut Command) -> u8 {
    ignore_terminal_stop_signals();

    let child = match spawn_forwarded_child(cmd) {
        Ok(Some(c)) => c,
        Ok(None) => {
            restore_terminal_stop_signals();
            return stop_exit_code().unwrap();
        }
        Err(e) => {
            ui::error(&spawn_error_message(&e));
            restore_terminal_stop_signals();
            return stop_exit_code().unwrap_or(1);
        }
    };

    let status = wait_agent(child);
    restore_terminal_stop_signals();
    status
}

/// Positive while armed, 0 between children, or one of the forwarding states below.
static CHILD_PID: AtomicI32 = AtomicI32::new(0);
const FORWARDING: i32 = -1;
const FORWARDED: i32 = -2;
static STOP_SIGNAL: AtomicI32 = AtomicI32::new(0);
static LAUNCHED: AtomicBool = AtomicBool::new(false);
/// `monotonic_ms` of the first stop, 0 until then.
static STOPPED_AT: AtomicI64 = AtomicI64::new(0);
/// `timeout` and a closing terminal can send one stop twice in quick succession.
const REPEATED_STOP_MS: i64 = 1000;

/// Async-signal-safe.
fn monotonic_ms() -> i64 {
    // SAFETY: clock_gettime writes into `now`.
    unsafe {
        let mut now = std::mem::zeroed::<libc::timespec>();
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut now);
        now.tv_sec * 1000 + now.tv_nsec / 1_000_000
    }
}

/// Exit status for a launch or check cancelled by the supervisor's first stop signal.
pub fn stop_exit_code() -> Option<u8> {
    if crate::supervisor::active() {
        return crate::supervisor::stop_exit_code();
    }
    let sig = STOP_SIGNAL.load(SeqCst);
    (sig != 0).then_some((128 + sig) as u8)
}

/// Latch TERM and HUP instead of dying from them, so the caller can return and
/// run its cleanup. Call before creating anything that needs cleanup and before
/// starting a thread. A supervised launch already has its own handlers.
///
/// A setup step can block for good without checking for the stop, so a later
/// stop ends cplt at once, without cleanup, until the launch takes over.
pub fn install_signal_forwarding() {
    if crate::supervisor::active() {
        return;
    }
    extern "C" fn forward_signal(sig: i32) {
        if STOP_SIGNAL.compare_exchange(0, sig, SeqCst, SeqCst).is_ok() {
            STOPPED_AT.store(monotonic_ms(), SeqCst);
            forward_pending_signal();
            return;
        }
        let first = STOPPED_AT.load(SeqCst);
        if first != 0 && !LAUNCHED.load(SeqCst) && monotonic_ms() - first >= REPEATED_STOP_MS {
            // SAFETY: both calls are async-signal-safe. `sig` is blocked in its
            // own handler, so it takes effect when this returns.
            unsafe {
                libc::signal(sig, libc::SIG_DFL);
                libc::raise(sig);
            }
        }
    }

    let _ = install_stop_handlers(forward_signal, false);
}

/// Hand later stops over to the launch, whose exit status then decides cplt's.
/// Returns the exit status when a stop has already cancelled it.
pub(super) fn begin_launch() -> Option<u8> {
    // `cplt check` installs no handlers earlier.
    install_signal_forwarding();
    let stopped = stop_exit_code();
    if stopped.is_none() {
        LAUNCHED.store(true, SeqCst);
    }
    stopped
}

/// End an unsupervised cplt by the signal that stopped it before the launch,
/// as if it had no handler. Call after cleanup.
pub fn reraise_early_stop() {
    let sig = STOP_SIGNAL.load(SeqCst);
    if sig != 0 && !LAUNCHED.load(SeqCst) {
        // SAFETY: `sig` is the TERM or HUP recorded by our own handler.
        unsafe {
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
        }
    }
}

pub(super) fn install_supervised_signal_forwarding() -> std::io::Result<()> {
    install_stop_handlers(crate::supervisor::record_signal, true)
}

fn install_stop_handlers(handler: extern "C" fn(i32), supervised: bool) -> std::io::Result<()> {
    for sig in [libc::SIGHUP, libc::SIGTERM] {
        // SAFETY: both signal numbers are valid and sigaction writes into `old`.
        unsafe {
            let mut old = std::mem::zeroed::<libc::sigaction>();
            if libc::sigaction(sig, std::ptr::null(), &raw mut old) != 0 {
                let err = std::io::Error::last_os_error();
                if supervised {
                    return Err(err);
                }
                ui::warn(&format!(
                    "Could not read disposition for signal {sig}: {err}"
                ));
                continue;
            }
            // An ignored disposition survives exec; a caught handler becomes SIG_DFL.
            if old.sa_sigaction == libc::SIG_IGN {
                continue;
            }
            if libc::signal(sig, handler as *const () as libc::sighandler_t) == libc::SIG_ERR {
                let err = std::io::Error::last_os_error();
                if supervised {
                    return Err(err);
                }
                ui::warn(&format!(
                    "Could not install forwarding for signal {sig}: {err}"
                ));
            }
        }
    }
    Ok(())
}

fn forward_pending_signal() {
    let sig = STOP_SIGNAL.load(SeqCst);
    // The publisher and handler both check after recording their half of the
    // handoff. Only one can claim the PID, even when they race on two threads.
    if sig != 0
        && let Ok(pid) =
            CHILD_PID.fetch_update(SeqCst, SeqCst, |pid| (pid > 0).then_some(FORWARDING))
    {
        #[cfg(test)]
        signal_test_hooks::pause_before_kill();
        // SAFETY: the waiter keeps this PID reserved until we publish completion.
        unsafe {
            #[cfg(target_os = "macos")]
            let errno = libc::__error();
            #[cfg(target_os = "linux")]
            let errno = libc::__errno_location();
            let saved_errno = *errno;
            libc::kill(pid, sig);
            *errno = saved_errno;
        }
        CHILD_PID.store(FORWARDED, SeqCst);
    }
}

fn publish_child_pid(pid: i32) {
    CHILD_PID.store(pid, SeqCst);
    forward_pending_signal();
}

fn spawn_forwarded_child(cmd: &mut Command) -> std::io::Result<Option<std::process::Child>> {
    if crate::supervisor::active() {
        return crate::supervisor::authorize(|| cmd.spawn()).transpose();
    }
    // A stop after this check belongs to this launch, even if spawn has not
    // returned a PID yet. A stop already recorded cancels the launch entirely.
    if stop_exit_code().is_some() {
        return Ok(None);
    }
    let child = cmd.spawn()?;
    publish_child_pid(child.id() as i32);
    Ok(Some(child))
}

// ── macOS: Seatbelt / sandbox-exec ────────────────────────────

/// The Seatbelt driver. Absolute on purpose: a bare program name is resolved
/// from the parent's PATH at spawn time, and the sandbox grants the agent
/// write+exec on directories that sit on it (see `TRUSTED_BIN_DIRS` in git.rs).
#[cfg(target_os = "macos")]
const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// Verify the SBPL profile works by running `/usr/bin/true` inside sandbox-exec.
#[cfg(target_os = "macos")]
#[allow(clippy::disallowed_methods)] // SANDBOX_EXEC is the fixed /usr/bin/sandbox-exec
pub fn preflight(sandbox: &super::PreparedSandbox) -> Result<(), String> {
    // Absolute: `sandbox-exec` only ever lives in /usr/bin (SIP-protected), and
    // resolving it by name would go through the parent's PATH, which contains
    // directories the sandbox itself grants the agent write+exec on.
    let mut cmd = crate::clean_env::helper_command(SANDBOX_EXEC);
    cmd.arg("-p")
        .arg(&sandbox.profile_text)
        .arg("/usr/bin/true");
    let output = if crate::supervisor::active() {
        use std::process::Stdio;
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::supervisor::spawn_setup_child(&mut cmd)
            .and_then(|child| crate::supervisor::helper_output(child, &[]))
    } else {
        cmd.output()
    }
    .map_err(|e| {
        if e.raw_os_error() == Some(libc::E2BIG) {
            format!(
                "Sandbox profile is too large to pass to sandbox-exec ({} bytes; the \
                     argument list must fit in kern.argmax, 1 MiB, alongside the environment). \
                     Reduce the number of allow/deny grants.",
                sandbox.profile_text.len()
            )
        } else {
            format!("Failed to run sandbox-exec: {e}")
        }
    });

    let output = output?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!(
            "sandbox-exec exited with {}: {stderr}",
            output.status
        ))
    }
}

/// Execute copilot inside the macOS Seatbelt sandbox.
///
/// The profile is passed to `sandbox-exec -p` as an argument, never as a
/// pathname. A temp file would be a cross-session policy-replacement race: the
/// profile itself grants every sandbox write throughout `/private/tmp` and
/// `/private/var/folders`, so another sandboxed session could swap the file
/// between our write and the kernel's read and choose the policy we enforce.
/// `-p` leaves nothing to swap. Oversized profiles fail loudly with `E2BIG`
/// (`preflight` explains it); the kernel never sees a truncated profile.
#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
#[allow(clippy::disallowed_methods)] // SANDBOX_EXEC is the fixed /usr/bin/sandbox-exec
pub fn exec(
    sandbox: &super::PreparedSandbox,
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
    let mut cmd = Command::new(SANDBOX_EXEC);
    cmd.arg("-p").arg(&sandbox.profile_text).arg(copilot_bin);

    if let Err(e) = configure_command(
        &mut cmd,
        copilot_args,
        &sandbox.project_dir,
        launch_dir,
        repo_dirs,
        &sandbox.home_dir,
        extra_pass_env,
        inherit_env,
        disabled_categories,
        sandbox.scratch_dir.as_deref(),
        sandbox.pnpm_shadow_dir.as_deref(),
        sandbox.proxy_port,
        &sandbox.allow_localhost,
        sandbox.allow_localhost_any,
        sandbox.agent,
        gh_guard,
        git_guard,
        quiet,
        sandbox.npmrc_allowed,
        sandbox.playwright_socket_dir.as_deref(),
        sandbox.playwright_runtime,
        deny_env,
        &sandbox.drop_user_env,
        sandbox.worktree_root.as_deref(),
        sandbox.worktree_socket.as_deref(),
        sandbox.keychain_substitute.as_ref(),
        sandbox.opencode_v2,
        sandbox.cplt_exec_denied.as_deref(),
        sandbox.opencode_auth_refused.as_deref(),
    ) {
        ui::error(&e);
        return 1;
    }

    apply_deny_env_and_credential(&mut cmd, deny_env, sandbox.keychain_substitute.as_ref());
    if let Some(n) = apply_session_env(
        &mut cmd,
        sandbox.opencode_v2,
        &sandbox.extra_env,
        deny_env,
        inherit_env,
    ) {
        ui::warn(n);
    }
    install_open_url_shims(&mut cmd, sandbox, inherit_env);
    install_push_hint_helper(&mut cmd, sandbox, inherit_env);
    apply_brief_delivery(&mut cmd, sandbox, deny_env, inherit_env);
    apply_pnpm_store(&mut cmd, sandbox, launch_dir);
    apply_puppeteer_cache(&mut cmd, sandbox, launch_dir, extra_pass_env);
    // Last env step: no real GitHub token may be set after it (#820).
    crate::token_inject::apply_to_child(&mut cmd, inherit_env);
    // Nothing the caller was holding open crosses into the agent.
    seal_inherited_fds(&mut cmd, Vec::new());

    crate::git::renew_shim_lookup();

    // Every launch-time notice above (configure_command) is out; the
    // caller's banner now closes the pre-launch block (#666).
    on_launch();
    spawn_and_wait(&mut cmd)
}

// ── Linux: Landlock + seccomp ─────────────────────────────────

/// Verify Landlock sandbox readiness (no-op: ABI already checked in prepare).
///
/// Returns `Result` to match the macOS preflight signature (which can fail).
#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_wraps)]
pub fn preflight(_sandbox: &super::PreparedSandbox) -> Result<(), String> {
    Ok(())
}

/// Execute the agent inside a Landlock + seccomp sandbox, optionally wrapped
/// with Bubblewrap namespaces.
///
/// # Layering
///
/// - **Without bwrap**: Landlock + seccomp are applied via a `pre_exec` hook
///   that runs in the child between `fork()` and `execve()`.
/// - **With bwrap**: the pre_exec hook is deliberately **not** installed on the
///   `bwrap` process — our seccomp filter `EPERM`s `unshare`/`mount` and the
///   Landlock domain blocks the bind-mount sources, either of which would
///   prevent bwrap from building its namespaces. Instead bwrap runs
///   unrestricted and re-execs this binary as an in-namespace helper (see
///   [`super::bubblewrap`]) which applies Landlock + seccomp to itself and then
///   `execve`s the agent. Landlock + seccomp therefore end up enforced on the
///   agent, never on bwrap and never dropped.
///
/// If the bwrap path cannot start (auto-detect only), it degrades gracefully to
/// the direct Landlock + seccomp path below.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
#[allow(clippy::disallowed_methods)] // spawns the resolved agent binary path, not a bare name
pub fn exec(
    sandbox: &super::PreparedSandbox,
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
    use std::os::unix::process::CommandExt as _;

    // Bubblewrap-wrapped path (namespaces + in-namespace Landlock/seccomp).
    if let Some(wrapper) = sandbox.bwrap_wrapper.as_ref() {
        match exec_bwrap(
            sandbox,
            wrapper,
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
        ) {
            BwrapOutcome::Ran(code) => return code,
            BwrapOutcome::Fallback(_) if sandbox.opencode_v2 => {
                ui::error(&super::opencode_v2_needs_bwrap());
                return 1;
            }
            BwrapOutcome::Fallback(reason) if crate::worktree_ns::required() => {
                ui::error(&format!(
                    "Bubblewrap could not start ({reason}). sandbox.allow_git_worktrees needs it \
                     on Linux, version 0.8 or later for --disable-userns (#965), so this launch \
                     stops instead of running without it."
                ));
                return 1;
            }
            BwrapOutcome::Fallback(reason) => {
                ui::warn(&format_bwrap_fallback_warning(sandbox.agent, &reason));
                for w in bwrap_fallback_lost_warnings(
                    wrapper.deny_mask_count,
                    wrapper.socket_mask_count,
                    &wrapper.ro_overlays_on_fallback,
                ) {
                    ui::warn(&w);
                }
                if wrapper.proc_limited_on_fallback {
                    ui::warn(&super::proc_self_limit_text(super::ProcAdvice::SpawnFailed));
                }
                // fall through to the direct path
            }
        }
    }

    // The managed worktree root needs bubblewrap on Linux (#965); main refuses
    // earlier, this is the last line.
    if crate::worktree_ns::required() {
        ui::error(&super::worktrees_need_bwrap());
        return 1;
    }

    // Direct Landlock + seccomp path (also the auto-detect fallback).
    let mut cmd = Command::new(copilot_bin);

    if let Err(e) = configure_command(
        &mut cmd,
        copilot_args,
        &sandbox.project_dir,
        launch_dir,
        repo_dirs,
        &sandbox.home_dir,
        extra_pass_env,
        inherit_env,
        disabled_categories,
        sandbox.scratch_dir.as_deref(),
        sandbox.pnpm_shadow_dir.as_deref(),
        sandbox.proxy_port,
        &sandbox.allow_localhost,
        sandbox.allow_localhost_any,
        sandbox.agent,
        gh_guard,
        git_guard,
        quiet,
        sandbox.npmrc_allowed,
        sandbox.playwright_socket_dir.as_deref(),
        sandbox.playwright_runtime,
        deny_env,
        &sandbox.drop_user_env,
        sandbox.worktree_root.as_deref(),
        sandbox.worktree_socket.as_deref(),
        sandbox.keychain_substitute.as_ref(),
        sandbox.opencode_v2,
        sandbox.cplt_exec_denied.as_deref(),
        sandbox.opencode_auth_refused.as_deref(),
    ) {
        ui::error(&e);
        return 1;
    }

    apply_deny_env_and_credential(&mut cmd, deny_env, sandbox.keychain_substitute.as_ref());
    if let Some(n) = apply_session_env(
        &mut cmd,
        sandbox.opencode_v2,
        &sandbox.extra_env,
        deny_env,
        inherit_env,
    ) {
        ui::warn(n);
    }
    install_open_url_shims(&mut cmd, sandbox, inherit_env);
    install_push_hint_helper(&mut cmd, sandbox, inherit_env);
    apply_brief_delivery(&mut cmd, sandbox, deny_env, inherit_env);
    apply_pnpm_store(&mut cmd, sandbox, launch_dir);
    apply_puppeteer_cache(&mut cmd, sandbox, launch_dir, extra_pass_env);
    // Last env step: no real GitHub token may be set after it (#820).
    crate::token_inject::apply_to_child(&mut cmd, inherit_env);
    // Before the Landlock hook below: that hook opens descriptors of its own,
    // and they must not be sealed.
    seal_inherited_fds(&mut cmd, Vec::new());

    // Apply pre-computed sandbox in the child process, between fork and exec.
    // Safety: The proxy thread is running (multi-threaded at fork), making this
    // technically not async-signal-safe. The Landlock crate performs small heap
    // allocations internally. This works reliably in practice because the proxy
    // thread is blocked in I/O syscalls during fork, minimizing allocator lock
    // contention. See SECURITY.md "Pre-exec safety" for full analysis.
    let precomputed = sandbox.precomputed.clone();
    unsafe {
        cmd.pre_exec(move || super::landlock_mod::apply_precomputed(&precomputed));
    }

    // Every launch-time notice above (configure_command) is out; the
    // caller's banner now closes the pre-launch block (#666).
    on_launch();
    spawn_and_wait(&mut cmd)
}

#[cfg(any(target_os = "linux", test))]
fn format_bwrap_fallback_warning(agent: crate::agent::Agent, reason: &str) -> String {
    if agent == crate::agent::Agent::Claude {
        format!(
            "Bubblewrap could not start ({reason}); using Landlock + seccomp only \
             (Claude hook script grants are not applied)."
        )
    } else {
        format!("Bubblewrap could not start ({reason}); using Landlock + seccomp only.")
    }
}

/// What a spawn-time fallback to plain Landlock loses, one warning each:
/// the protections `prepare()` already announced as enforced.
#[cfg(any(target_os = "linux", test))]
fn bwrap_fallback_lost_warnings(
    deny_masks: usize,
    socket_masks: usize,
    ro_overlays: &[std::path::PathBuf],
) -> Vec<String> {
    let mut out = Vec::new();
    if deny_masks > 0 {
        out.push(format!(
            "{deny_masks} deny path(s) are NOT enforced in this run: the mount masks \
             went with Bubblewrap, and Landlock cannot deny subpaths within \
             allowed directories."
        ));
    }
    if socket_masks > 0 {
        // Security-relevant, not just a downgrade: below Landlock
        // ABI v9 (kernel 7.1) nothing else restricts connect(2) to
        // a pathname UNIX socket, so losing the masks re-opens the
        // D-Bus / systemd / WSL / container-daemon escape entirely.
        out.push(format!(
            "{socket_masks} UNIX-socket mask(s) are NOT applied in this run (D-Bus, systemd, \
             WSL interop, container runtimes). Below kernel 7.1 Landlock cannot gate connect(2) \
             to a pathname socket, so those sockets are reachable from the agent."
        ));
    }
    // The read-only binds went with Bubblewrap too (#1184).
    out.extend(super::host_tool_ro_overlays_unenforced_warning(ro_overlays));
    out
}

/// Outcome of attempting the bubblewrap-wrapped execution.
#[cfg(target_os = "linux")]
enum BwrapOutcome {
    /// The wrapped process ran (or bwrap failed under explicit `--use-bubblewrap`,
    /// which is a hard error rather than a fallback); carries the exit code.
    Ran(u8),
    /// bwrap could not start on the auto-detect path — caller should fall back.
    Fallback(String),
}

#[cfg(target_os = "linux")]
const BWRAP_POLICY_TRANSFER_TIMEOUT_MS: i32 = 15_000;

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyTransferError {
    Cancelled,
    TimedOut,
    Closed,
    Syscall,
}

#[cfg(target_os = "linux")]
fn transfer_policy_bytes(
    fd: i32,
    policy_bytes: &[u8],
    timeout_ms: i32,
) -> Result<(), PolicyTransferError> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(PolicyTransferError::Syscall);
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0 {
        return Err(PolicyTransferError::Syscall);
    }

    let start = std::time::Instant::now();
    let timeout = std::time::Duration::from_millis(timeout_ms.max(0) as u64);
    let mut sent = 0usize;
    while sent < policy_bytes.len() {
        if crate::supervisor::checkpoint().is_err() {
            return Err(PolicyTransferError::Cancelled);
        }
        let remaining = &policy_bytes[sent..];
        let n = unsafe { libc::write(fd, remaining.as_ptr().cast(), remaining.len()) };
        if n > 0 {
            #[allow(clippy::cast_sign_loss)]
            {
                sent += n as usize;
            }
            continue;
        }
        if n == 0 {
            return Err(PolicyTransferError::Syscall);
        }
        let errno = std::io::Error::last_os_error().raw_os_error();
        match errno {
            Some(libc::EINTR) => continue,
            Some(libc::EPIPE) => return Err(PolicyTransferError::Closed),
            Some(code) if code == libc::EAGAIN || code == libc::EWOULDBLOCK => {}
            _ => return Err(PolicyTransferError::Syscall),
        }

        let elapsed = start.elapsed();
        if elapsed >= timeout {
            return Err(PolicyTransferError::TimedOut);
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT | libc::POLLERR | libc::POLLHUP,
            revents: 0,
        };
        let left = timeout
            .checked_sub(elapsed)
            .ok_or(PolicyTransferError::TimedOut)?;
        let left_ms = left.as_millis().min(i32::MAX as u128) as i32;
        let r = match setup_poll(&mut pfd, left_ms.max(1)) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) if crate::supervisor::stop_exit_code().is_some() => {
                return Err(PolicyTransferError::Cancelled);
            }
            Err(_) => return Err(PolicyTransferError::Syscall),
        };
        if r == 0 {
            return Err(PolicyTransferError::TimedOut);
        }
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn stop_bwrap_child(mut child: std::process::Child) {
    if crate::supervisor::active() {
        let _ = wait_supervised(child, None, true);
        return;
    }
    let _ = child.kill();
    let _ = forward_and_wait(child);
}

/// Run the agent under bwrap: `bwrap [ns args] -- <cplt re-entry helper>`.
///
/// bwrap builds the namespaces, then re-execs this binary as the in-namespace
/// helper (dispatched by the `.init_array` constructor in [`super::bubblewrap`]
/// via the [`super::bubblewrap::ENV_INNER_POLICY`] env var). The helper applies
/// Landlock + seccomp bound to the in-namespace inodes and `execve`s the agent.
///
/// A confirm pipe carries one byte from the helper (written just before it
/// `execve`s the agent). If the parent sees EOF instead — i.e. the helper never
/// applied the sandbox and the agent never ran — auto-detect falls back cleanly
/// with no risk of running the agent twice.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
#[allow(clippy::disallowed_methods)] // bwrap_path comes from git::trusted_binary("bwrap")
fn exec_bwrap(
    sandbox: &super::PreparedSandbox,
    wrapper: &super::bubblewrap::BubblewrapWrapper,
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
) -> BwrapOutcome {
    // The re-entry helper is this very binary; bwrap execs it by absolute path
    // (visible inside the namespace via `--ro-bind / /`).
    let cplt_exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return bwrap_setup_failed(wrapper, &format!("cannot locate cplt binary: {e}")),
    };

    // Serialize the Landlock policy + agent argv for the helper to re-apply.
    let policy_bytes = match super::bubblewrap::serialize_policy(wrapper, copilot_bin, copilot_args)
    {
        Ok(b) => b,
        // Not a fallback: the only failure here is a cache-exec or Cypress
        // state path that stopped being the directory `prepare()` checked,
        // and Landlock-only would open the same path.
        Err(e) => {
            ui::error(&e.to_string());
            return BwrapOutcome::Ran(1);
        }
    };

    // Policy pipe: bwrap/helper inherit the read end; the parent writes the
    // policy after spawn so the helper exists before transfer begins. A pipe
    // rather than a file because the namespace's fresh `--tmpfs /tmp` would
    // shadow a policy file in the host temp dir, and no policy data touches
    // the disk.
    //
    // Both pipes are created O_CLOEXEC so no other spawn on another thread
    // can inherit them; `seal_inherited_fds` clears CLOEXEC on the two kept
    // ends in the bwrap child only.
    let mut policy_fds = [0i32; 2];
    if unsafe { libc::pipe2(policy_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return bwrap_setup_failed(wrapper, "cannot create policy pipe");
    }
    let (policy_read_fd, policy_write_fd) = (policy_fds[0], policy_fds[1]);

    // Bidirectional confirm channel: `read_fd` stays in the parent, `write_fd`
    // is inherited through bwrap into the helper. The helper writes `1` once
    // Landlock + seccomp are applied and waits for a `1` ack byte from the
    // parent before calling `execve` (#588).
    let Ok((read_fd, write_fd)) = confirm_socketpair() else {
        unsafe {
            libc::close(policy_read_fd);
            libc::close(policy_write_fd);
        }
        return bwrap_setup_failed(wrapper, "cannot create confirm pipe");
    };

    let mut bwrap_argv = wrapper.bwrap_args.clone();
    // #965: bwrap reports its child's host pid on --info-fd, so the parent can
    // enter the namespace and protect managed worktrees before the agent runs.
    let mut info_fds = [-1i32; 2];
    if crate::worktree_ns::required() {
        if unsafe { libc::pipe2(info_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            unsafe {
                libc::close(policy_read_fd);
                libc::close(policy_write_fd);
                libc::close(read_fd);
                libc::close(write_fd);
            }
            return bwrap_setup_failed(wrapper, "cannot create info pipe");
        }
        bwrap_argv.push("--info-fd".to_string());
        bwrap_argv.push(info_fds[1].to_string());
        // A nested user and mount namespace would keep a copy of the mount
        // table from before a broker bind, so the session may create none
        // (bwrap 0.8+; an older bwrap refuses the flag and the launch stops).
        bwrap_argv.push("--disable-userns".to_string());
    }
    bwrap_argv.push("--".to_string());
    bwrap_argv.push(cplt_exe.to_string_lossy().into_owned());

    let mut cmd = Command::new(&wrapper.bwrap_path);
    cmd.args(&bwrap_argv);
    if let Err(e) = configure_command(
        &mut cmd,
        &[],
        &sandbox.project_dir,
        launch_dir,
        repo_dirs,
        &sandbox.home_dir,
        extra_pass_env,
        inherit_env,
        disabled_categories,
        sandbox.scratch_dir.as_deref(),
        sandbox.pnpm_shadow_dir.as_deref(),
        sandbox.proxy_port,
        &sandbox.allow_localhost,
        sandbox.allow_localhost_any,
        sandbox.agent,
        gh_guard,
        git_guard,
        quiet,
        sandbox.npmrc_allowed,
        sandbox.playwright_socket_dir.as_deref(),
        sandbox.playwright_runtime,
        deny_env,
        &sandbox.drop_user_env,
        sandbox.worktree_root.as_deref(),
        sandbox.worktree_socket.as_deref(),
        sandbox.keychain_substitute.as_ref(),
        sandbox.opencode_v2,
        sandbox.cplt_exec_denied.as_deref(),
        sandbox.opencode_auth_refused.as_deref(),
    ) {
        ui::error(&e);
        // SAFETY: descriptors this function opened and nothing else holds;
        // the info pair is -1 when unused.
        unsafe {
            for fd in [policy_read_fd, policy_write_fd, read_fd, write_fd] {
                libc::close(fd);
            }
            for fd in info_fds.into_iter().filter(|fd| *fd >= 0) {
                libc::close(fd);
            }
        }
        return BwrapOutcome::Ran(1);
    }
    apply_deny_env_and_credential(&mut cmd, deny_env, sandbox.keychain_substitute.as_ref());
    if let Some(n) = apply_session_env(
        &mut cmd,
        sandbox.opencode_v2,
        &sandbox.extra_env,
        deny_env,
        inherit_env,
    ) {
        ui::warn(n);
    }
    install_open_url_shims(&mut cmd, sandbox, inherit_env);
    install_push_hint_helper(&mut cmd, sandbox, inherit_env);
    apply_brief_delivery(&mut cmd, sandbox, deny_env, inherit_env);
    apply_pnpm_store(&mut cmd, sandbox, launch_dir);
    apply_puppeteer_cache(&mut cmd, sandbox, launch_dir, extra_pass_env);
    // Last env step: no real GitHub token may be set after it (#820).
    crate::token_inject::apply_to_child(&mut cmd, inherit_env);
    // Set the re-entry env AFTER configure_command so a `clear_first` env build
    // cannot wipe them.
    cmd.env(
        super::bubblewrap::ENV_INNER_POLICY,
        policy_read_fd.to_string(),
    );
    cmd.env(super::bubblewrap::ENV_CONFIRM_FD, write_fd.to_string());
    // proxy.netns (#114): the host end of the bridge. `check_netns` checked both
    // the scratch dir and the proxy.
    if wrapper.netns()
        && let (Some(port), Some(dir)) = (sandbox.proxy_port, sandbox.scratch_dir.as_deref())
    {
        match netns_bridge(&super::bubblewrap::netns_socket_path(dir), port) {
            Ok(spec) => {
                cmd.env(super::bubblewrap::ENV_NETNS, spec);
            }
            Err(e) => {
                unsafe {
                    libc::close(policy_read_fd);
                    libc::close(policy_write_fd);
                    libc::close(read_fd);
                    libc::close(write_fd);
                }
                return bwrap_setup_failed(wrapper, &format!("proxy.netns bridge: {e}"));
            }
        }
    }
    // bwrap forwards inherited descriptors into the namespace, so the caller's
    // leak reaches the agent here too. The policy and confirm pipes are the
    // only two that are meant to: both are created CLOEXEC, the seal clears
    // the flag on these two in the child, and the re-entry helper reads them
    // by the fd numbers set above.
    let mut keep = vec![policy_read_fd, write_fd];
    if info_fds[1] >= 0 {
        keep.push(info_fds[1]);
    }
    seal_inherited_fds(&mut cmd, keep);

    ignore_terminal_stop_signals();
    let child = match spawn_forwarded_child(&mut cmd) {
        Ok(Some(c)) => c,
        outcome => {
            restore_terminal_stop_signals();
            unsafe {
                libc::close(policy_read_fd);
                libc::close(policy_write_fd);
                libc::close(read_fd);
                libc::close(write_fd);
                if info_fds[0] >= 0 {
                    libc::close(info_fds[0]);
                    libc::close(info_fds[1]);
                }
            }
            return match outcome {
                Err(e) => bwrap_setup_failed(wrapper, &format!("failed to spawn bwrap: {e}")),
                Ok(_) => BwrapOutcome::Ran(stop_exit_code().unwrap()),
            };
        }
    };

    // Close the parent's copies: the helper has its own inherited descriptors,
    // and dropping the confirm peer end makes EOF observable if the helper
    // never writes the confirm byte.
    unsafe {
        libc::close(policy_read_fd);
        libc::close(write_fd);
        if info_fds[1] >= 0 {
            libc::close(info_fds[1]);
        }
    }
    let transfer = transfer_policy_bytes(
        policy_write_fd,
        &policy_bytes,
        BWRAP_POLICY_TRANSFER_TIMEOUT_MS,
    );
    if let Err(err) = transfer {
        // Kill and reap bwrap before closing the write end: closing first
        // would hand the helper EOF on a truncated policy.
        if crate::supervisor::active() {
            unsafe { libc::close(read_fd) };
        }
        stop_bwrap_child(child);
        unsafe {
            libc::close(policy_write_fd);
            if !crate::supervisor::active() {
                libc::close(read_fd);
            }
            if info_fds[0] >= 0 {
                libc::close(info_fds[0]);
            }
        }
        restore_terminal_stop_signals();
        let detail = match err {
            PolicyTransferError::Cancelled => "launch cancelled during policy transfer",
            PolicyTransferError::TimedOut => "timed out transferring policy to namespace helper",
            PolicyTransferError::Closed => {
                "namespace helper closed policy pipe before receiving the full policy"
            }
            PolicyTransferError::Syscall => "failed writing policy to namespace helper",
        };
        return bwrap_setup_failed(wrapper, detail);
    }
    unsafe {
        libc::close(policy_write_fd);
    }

    let mut protect = || -> bool {
        if stop_exit_code().is_some() {
            return false;
        }
        if info_fds[0] < 0 {
            return true;
        }
        let result = read_info_pid(info_fds[0]).and_then(crate::worktree_ns::attach_and_protect);
        match result {
            Ok(()) => stop_exit_code().is_none(),
            Err(e) => {
                ui::error(&format!("sandbox.allow_git_worktrees: {e}"));
                false
            }
        }
    };
    let confirm = read_confirm_byte(read_fd, &mut protect);
    unsafe {
        libc::close(read_fd);
        if info_fds[0] >= 0 {
            libc::close(info_fds[0]);
        }
    }

    match confirm {
        ConfirmResult::Confirmed => {}
        ConfirmResult::Refused => {
            // The helper printed which grant it refused. Falling back would let
            // whoever raced the bind mount turn off bubblewrap at will.
            let _ = forward_and_wait(child);
            restore_terminal_stop_signals();
            return BwrapOutcome::Ran(stop_exit_code().unwrap_or(1));
        }
        ConfirmResult::Eof => {
            // Helper never completed the confirm handshake and never execed the
            // agent — reap the child and fall back (agent has not run, so no
            // double execution).
            let _ = forward_and_wait(child);
            restore_terminal_stop_signals();
            return bwrap_setup_failed(wrapper, "namespace helper did not apply the sandbox");
        }
        ConfirmResult::Unknown => {
            // Helper hung or confirm channel timed out before the handshake
            // completed. Because `read_fd` is closed above without writing the
            // ack byte, a helper that wrote its confirm byte right after `poll`
            // timed out will see EOF/ECONNRESET on its ack read and exit without
            // calling `execve`. Kill and reap `bwrap` before falling back (#588).
            stop_bwrap_child(child);
            restore_terminal_stop_signals();
            return bwrap_setup_failed(
                wrapper,
                "timed out waiting for namespace helper to apply the sandbox",
            );
        }
    }

    // Not before the spawn: every failure above can fall back, and the
    // fallback's warnings (masks not applied) belong above the banner too.
    on_launch();
    crate::session_summary::set_backend("bwrap");
    let code = if crate::supervisor::active() {
        wait_supervised(child, Some(true), false)
    } else {
        wait_agent(child)
    };
    restore_terminal_stop_signals();
    BwrapOutcome::Ran(code)
}

/// Listen on `sock` (mode 0600 in a 0700 dir) and splice each connection to
/// the host proxy. Returns the relay spec for the helper.
#[cfg(target_os = "linux")]
fn netns_bridge(sock: &Path, port: u16) -> std::io::Result<String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let dir = sock.parent().unwrap_or(sock);
    std::fs::DirBuilder::new().mode(0o700).create(dir)?;
    let listener = std::os::unix::net::UnixListener::bind(sock)?;
    std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o600))?;
    let live = std::sync::Arc::default();
    std::thread::Builder::new().spawn(move || {
        for conn in listener.incoming().flatten() {
            super::bubblewrap::spawn_capped(&live, move || {
                if let Ok(up) = std::net::TcpStream::connect(("127.0.0.1", port)) {
                    super::bubblewrap::splice(up, conn);
                }
            });
        }
    })?;
    Ok(format!("{}:{port}", sock.display()))
}

/// Map a bwrap start-up failure to an outcome: hard error when bwrap was
/// explicitly requested, graceful fallback on auto-detect.
#[cfg(target_os = "linux")]
fn bwrap_setup_failed(
    wrapper: &super::bubblewrap::BubblewrapWrapper,
    detail: &str,
) -> BwrapOutcome {
    if let Some(code) = stop_exit_code() {
        return BwrapOutcome::Ran(code);
    }
    if wrapper.strict {
        // Strict comes from --use-bubblewrap, the MCP broker, or
        // sandbox.allow_git_config_write = false (#386); name all three.
        ui::error(&format!(
            "Bubblewrap is required (--use-bubblewrap, sandbox.mcp_broker, or \
             sandbox.allow_git_config_write = false) but {detail}."
        ));
        BwrapOutcome::Ran(1)
    } else {
        BwrapOutcome::Fallback(detail.to_string())
    }
}

/// Create a bidirectional confirm channel (`AF_UNIX` stream socketpair with
/// `FD_CLOEXEC` on both ends) for the parent <-> bwrap helper handshake (#588).
#[cfg(any(target_os = "linux", test))]
fn confirm_socketpair() -> Result<(i32, i32), i32> {
    let mut fds = [0i32; 2];
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO));
    }
    for fd in fds {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            unsafe {
                libc::close(fds[0]);
                libc::close(fds[1]);
            }
            return Err(err);
        }
        #[cfg(target_os = "macos")]
        unsafe {
            let one: libc::c_int = 1;
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&raw const one).cast(),
                #[allow(clippy::cast_possible_truncation)]
                (std::mem::size_of::<libc::c_int>() as libc::socklen_t),
            );
        }
    }
    Ok((fds[0], fds[1]))
}

/// Signal the parent that the sandbox is in force and wait for its ack byte
/// before closing `fd` and returning `true` to allow `execve` (#588).
///
/// A one-way confirm byte is racy at the timeout boundary: if `poll` in the
/// parent returns `0` and the parent is descheduled before closing the channel
/// and killing `bwrap`, the helper could write its confirm byte and `execve`
/// the agent before `SIGKILL` lands — causing auto-mode fallback to run the
/// agent a second time. Waiting for the parent's ack byte makes the parent's
/// decision authoritative: on timeout the parent closes its end without sending
/// an ack, so the helper's read returns EOF (or `ECONNRESET`) and the helper
/// exits without ever executing the agent.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn confirm_and_wait_for_ack(fd: i32) -> bool {
    let byte = [1u8];
    let wrote = loop {
        #[cfg(target_os = "linux")]
        let n = unsafe { libc::send(fd, byte.as_ptr().cast(), 1, libc::MSG_NOSIGNAL) };
        #[cfg(not(target_os = "linux"))]
        let n = unsafe { libc::write(fd, byte.as_ptr().cast(), 1) };
        if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break n == 1;
    };
    let acked = if wrote {
        let mut ack = [0u8; 1];
        loop {
            let n = unsafe { libc::read(fd, ack.as_mut_ptr().cast(), 1) };
            if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break n == 1 && ack[0] == 1;
        }
    } else {
        false
    };
    unsafe {
        libc::close(fd);
    }
    acked
}

/// Result of waiting for the confirm handshake from the bwrap re-entry helper.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfirmResult {
    /// The helper applied the sandbox, received the parent's ack, and will run
    /// the agent.
    Confirmed,
    /// All peer ends closed before handshake completion — the helper did not
    /// start the agent.
    Eof,
    /// A zero byte: the helper refused a `nofollow` grant and did not start.
    Refused,
    /// Timed out or errored before the helper wrote the confirm byte.
    Unknown,
}

#[cfg(target_os = "linux")]
fn read_confirm_byte(fd: i32, before_ack: &mut dyn FnMut() -> bool) -> ConfirmResult {
    read_confirm_byte_with_timeout(fd, 15_000, before_ack)
}

#[cfg(any(target_os = "linux", test))]
fn setup_poll(pfd: &mut libc::pollfd, ms: i32) -> std::io::Result<i32> {
    #[cfg(target_os = "linux")]
    if crate::supervisor::active() {
        return crate::supervisor::poll_setup(pfd.fd, pfd.events, ms);
    }
    let ready = unsafe { libc::poll(pfd, 1, ms) };
    if ready < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(ready)
    }
}

/// The `child-pid` from bwrap's `--info-fd` JSON (#965), bounded in time and size.
#[cfg(target_os = "linux")]
fn read_info_pid(fd: i32) -> Result<i32, String> {
    let mut buf = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match setup_poll(&mut pfd, left.as_millis() as i32) {
            Ok(r) if r > 0 => {}
            Err(e)
                if crate::supervisor::active() && e.kind() == std::io::ErrorKind::Interrupted =>
            {
                continue;
            }
            _ => break,
        }
        let mut chunk = [0u8; 512];
        let n = unsafe { libc::read(fd, chunk.as_mut_ptr().cast(), chunk.len()) };
        if n <= 0 || buf.len() > 4096 {
            break;
        }
        buf.extend_from_slice(&chunk[..n as usize]);
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&buf)
            && let Some(pid) = v.get("child-pid").and_then(serde_json::Value::as_i64)
        {
            return i32::try_from(pid).map_err(|_| "bwrap reported a bad pid".to_string());
        }
    }
    Err("bwrap did not report its child pid on --info-fd".into())
}

/// Wait (bounded) for the helper's confirm byte and send back the ack byte that
/// authorizes the helper to `execve` the agent (#588).
///
/// If `poll` times out or reading fails, no ack byte is sent and the caller
/// closes `fd` + kills the `bwrap` child before treating it as a setup failure.
/// Even if the helper wrote its confirm byte right after `poll` returned `0`,
/// it remains blocked waiting for the ack byte until `close(fd)` unblocks it
/// with EOF/`ECONNRESET`, preventing the agent from starting before `SIGKILL`.
#[cfg(any(target_os = "linux", test))]
fn read_confirm_byte_with_timeout(
    fd: i32,
    timeout_ms: i32,
    before_ack: &mut dyn FnMut() -> bool,
) -> ConfirmResult {
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms.max(0) as u64);
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let ms = if crate::supervisor::active() {
            let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) else {
                return ConfirmResult::Unknown;
            };
            (left.as_millis() as i32).max(1)
        } else {
            timeout_ms
        };
        match setup_poll(&mut pfd, ms) {
            Ok(r) if r > 0 => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            _ => return ConfirmResult::Unknown,
        }
        let mut buf = [0u8; 1];
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), 1) };
        if n < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return ConfirmResult::Unknown;
        }
        if n == 0 {
            return ConfirmResult::Eof;
        }
        if buf[0] == 0 {
            return ConfirmResult::Refused;
        }
        // No ack, so the helper never starts the agent.
        if !before_ack() {
            return ConfirmResult::Refused;
        }
        #[cfg(target_os = "linux")]
        if crate::supervisor::active() {
            return supervised_ack(fd, deadline, || {
                let ack = 1u8;
                let n = unsafe {
                    libc::send(
                        fd,
                        (&raw const ack).cast(),
                        1,
                        libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                    )
                };
                if n == 1 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
        let ack = [1u8];
        loop {
            #[cfg(target_os = "linux")]
            let w = unsafe { libc::send(fd, ack.as_ptr().cast(), 1, libc::MSG_NOSIGNAL) };
            #[cfg(not(target_os = "linux"))]
            let w = unsafe { libc::write(fd, ack.as_ptr().cast(), 1) };
            if w < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return if w == 1 {
                ConfirmResult::Confirmed
            } else {
                ConfirmResult::Eof
            };
        }
    }
}

#[cfg(target_os = "linux")]
fn supervised_ack(
    fd: i32,
    deadline: std::time::Instant,
    mut send: impl FnMut() -> std::io::Result<()>,
) -> ConfirmResult {
    loop {
        if std::time::Instant::now() >= deadline {
            return ConfirmResult::Unknown;
        }
        match crate::supervisor::authorize(&mut send) {
            None => return ConfirmResult::Refused,
            Some(Ok(())) => return ConfirmResult::Confirmed,
            Some(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Some(Err(e)) if e.kind() == std::io::ErrorKind::WouldBlock => loop {
                let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) else {
                    return ConfirmResult::Unknown;
                };
                match crate::supervisor::poll_setup(
                    fd,
                    libc::POLLOUT,
                    (left.as_millis() as i32).max(1),
                ) {
                    Ok(r) if r > 0 => break,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    _ => return ConfirmResult::Unknown,
                }
            },
            Some(Err(_)) => return ConfirmResult::Eof,
        }
    }
}

#[cfg(all(target_os = "linux", test))]
mod supervisor_setup_tests {
    use super::*;
    use crate::supervisor::test_hooks::{POLL, isolated, lose_caller};
    use std::io::{self, Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    fn cancel_at_io(events: i16) {
        POLL.with(|hook| {
            hook.replace(Some(Box::new(move |fds| {
                assert_eq!(fds.len(), 2, "setup must also poll the stop descriptor");
                assert_eq!(fds[1].events & events, events);
                lose_caller();
            })))
        });
    }

    #[test]
    fn supervisor_stops_stalled_policy_transfer() {
        isolated(
            "sandbox::exec::supervisor_setup_tests::supervisor_stops_stalled_policy_transfer",
            || {
                let (_read, write) = io::pipe().unwrap();
                cancel_at_io(libc::POLLOUT);
                assert_eq!(
                    transfer_policy_bytes(write.as_raw_fd(), &vec![0; 1 << 20], 1000),
                    Err(PolicyTransferError::Cancelled)
                );
            },
        );
    }

    #[test]
    fn supervisor_stops_stalled_info_read() {
        isolated(
            "sandbox::exec::supervisor_setup_tests::supervisor_stops_stalled_info_read",
            || {
                let (read, _write) = io::pipe().unwrap();
                cancel_at_io(libc::POLLIN);
                assert!(read_info_pid(read.as_raw_fd()).is_err());
                assert_eq!(stop_exit_code(), Some(143));
            },
        );
    }

    #[test]
    fn supervisor_stops_stalled_confirm_read() {
        isolated(
            "sandbox::exec::supervisor_setup_tests::supervisor_stops_stalled_confirm_read",
            || {
                let (owner, _helper) = UnixStream::pair().unwrap();
                cancel_at_io(libc::POLLIN);
                let result = read_confirm_byte_with_timeout(owner.as_raw_fd(), 1000, &mut || {
                    panic!("must not protect or ACK")
                });
                assert_eq!(result, ConfirmResult::Unknown);
                assert_eq!(stop_exit_code(), Some(143));
            },
        );
    }

    #[test]
    fn supervisor_stop_after_protection_prevents_ack() {
        isolated(
            "sandbox::exec::supervisor_setup_tests::supervisor_stop_after_protection_prevents_ack",
            || {
                let (owner, mut helper) = UnixStream::pair().unwrap();
                helper.write_all(&[1]).unwrap();
                let result = read_confirm_byte_with_timeout(owner.as_raw_fd(), 1000, &mut || {
                    lose_caller();
                    true
                });
                assert_eq!(result, ConfirmResult::Refused);
                drop(owner);
                let mut ack = Vec::new();
                helper.read_to_end(&mut ack).unwrap();
                assert!(ack.is_empty());
            },
        );
    }

    #[test]
    fn supervisor_ack_first_commits_once() {
        isolated(
            "sandbox::exec::supervisor_setup_tests::supervisor_ack_first_commits_once",
            || {
                let (mut owner, mut helper) = UnixStream::pair().unwrap();
                let result = supervised_ack(
                    owner.as_raw_fd(),
                    Instant::now() + Duration::from_secs(1),
                    || {
                        lose_caller();
                        owner.write_all(&[1])
                    },
                );
                assert_eq!(result, ConfirmResult::Confirmed);
                drop(owner);
                let mut ack = Vec::new();
                helper.read_to_end(&mut ack).unwrap();
                assert_eq!(ack, [1]);
                assert_eq!(crate::supervisor::authorize(|| ()), None);
            },
        );
    }

    fn interrupted_ack(kind: io::ErrorKind) {
        let (owner, _helper) = UnixStream::pair().unwrap();
        let mut attempts = 0;
        let result = supervised_ack(
            owner.as_raw_fd(),
            Instant::now() + Duration::from_secs(1),
            || {
                attempts += 1;
                lose_caller();
                Err(kind.into())
            },
        );
        assert_ne!(result, ConfirmResult::Confirmed);
        assert_eq!(attempts, 1);
    }

    #[test]
    fn supervisor_ack_eintr_cannot_retry_after_stop() {
        isolated(
            "sandbox::exec::supervisor_setup_tests::supervisor_ack_eintr_cannot_retry_after_stop",
            || interrupted_ack(io::ErrorKind::Interrupted),
        );
    }

    #[test]
    fn supervisor_ack_eagain_cannot_retry_after_stop() {
        isolated(
            "sandbox::exec::supervisor_setup_tests::supervisor_ack_eagain_cannot_retry_after_stop",
            || interrupted_ack(io::ErrorKind::WouldBlock),
        );
    }
}

#[cfg(test)]
mod signal_test_hooks {
    use super::*;
    use std::sync::atomic::AtomicBool;

    pub(super) static PAUSE_KILL: AtomicBool = AtomicBool::new(false);
    pub(super) static PID_CLAIMED: AtomicBool = AtomicBool::new(false);
    pub(super) static WAITER_BLOCKED: AtomicBool = AtomicBool::new(false);

    pub(super) fn pause_before_kill() {
        if PAUSE_KILL.load(SeqCst) {
            PID_CLAIMED.store(true, SeqCst);
            while PAUSE_KILL.load(SeqCst) {
                std::hint::spin_loop();
            }
        }
    }
}

#[cfg(test)]
mod child_pid_tests {
    use super::*;

    #[test]
    fn bwrap_fallback_lost_warnings_names_the_overlays() {
        assert!(bwrap_fallback_lost_warnings(0, 0, &[]).is_empty());
        let p = std::path::PathBuf::from("/home/u/.cache/pre-commit");
        let w = bwrap_fallback_lost_warnings(2, 1, std::slice::from_ref(&p));
        assert_eq!(w.len(), 3, "{w:?}");
        assert!(w[0].starts_with("2 deny path(s)"));
        assert!(w[1].starts_with("1 UNIX-socket mask(s)"));
        assert!(w[2].contains("/home/u/.cache/pre-commit"), "{}", w[2]);
    }

    /// #724: once the child is reaped, the forwarding handler must have no pid.
    #[test]
    fn forward_and_wait_clears_child_pid() {
        check_forwarded_signals("clear");
    }

    #[test]
    fn term_then_hup_forwards_once() {
        check_forwarded_signals("term-hup");
    }

    #[test]
    fn repeated_term_survives_through_cleanup() {
        check_forwarded_signals("term-term");
    }

    #[test]
    fn hup_is_forwarded_as_hup() {
        check_forwarded_signals("hup");
    }

    #[test]
    fn inherited_hup_ignore_survives_spawn() {
        check_forwarded_signals("ignored-hup");
    }

    #[test]
    fn stop_cancels_further_children_after_distinct_pids() {
        check_forwarded_signals("cancel");
    }

    #[test]
    fn hup_before_publish_is_forwarded() {
        check_forwarded_signals("pending-hup");
    }

    #[test]
    fn waiter_keeps_pid_reserved_until_kill_finishes() {
        check_forwarded_signals("in-flight");
    }

    fn check_forwarded_signals(case: &str) {
        use std::os::unix::process::CommandExt;

        let home = tempfile::tempdir().unwrap();
        let mut cmd = signal_test_command("signal_supervisor");
        let hup_disposition = if case == "ignored-hup" {
            libc::SIG_IGN
        } else {
            libc::SIG_DFL
        };
        // SAFETY: signal is async-signal-safe and changes only the forked fixture.
        unsafe {
            cmd.pre_exec(move || {
                for (signal, disposition) in [
                    (libc::SIGHUP, hup_disposition),
                    (libc::SIGTERM, libc::SIG_DFL),
                ] {
                    if libc::signal(signal, disposition) == libc::SIG_ERR {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let output = cmd
            .env("CPLT_SIGNAL_TEST_CASE", case)
            .env("HOME", home.path())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed"),
            "{case}: {}\n{}\n{}",
            output.status,
            stdout,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[allow(clippy::disallowed_methods)] // Re-exec the test binary to isolate signal dispositions.
    fn signal_test_command(test: &str) -> Command {
        let (_, module) = module_path!().split_once("::").unwrap();
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--ignored", "--exact", &format!("{module}::{test}")]);
        cmd
    }

    #[test]
    #[ignore = "subprocess fixture"]
    #[allow(clippy::disallowed_methods)] // Fixed /bin/sh for the signal target.
    fn signal_supervisor() {
        use std::io::{BufRead, BufReader};
        use std::process::Stdio;

        let Ok(case) = std::env::var("CPLT_SIGNAL_TEST_CASE") else {
            return;
        };
        let home = std::env::var_os("HOME").unwrap();
        let scratch = crate::scratch::ScratchDir::create(Path::new(&home)).unwrap();
        let path = scratch.path().to_owned();
        assert_eq!(begin_launch(), None);
        if case == "ignored-hup" {
            let mut child = spawn_forwarded_child(
                Command::new("/bin/sh")
                    .args([
                        "-c",
                        "echo ready; /bin/cat >/dev/null; kill -HUP \"$$\"; exit 0",
                    ])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped()),
            )
            .unwrap()
            .unwrap();
            let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
            assert_eq!(lines.next().unwrap().unwrap(), "ready");
            // SAFETY: raise sends HUP to this isolated supervisor fixture.
            assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
            drop(child.stdin.take());
            assert_eq!(forward_and_wait(child), 0, "child must survive HUP");
            assert_eq!(stop_exit_code(), None, "supervisor must ignore HUP");
            return;
        }
        let previous_pid = if matches!(case.as_str(), "clear" | "cancel") {
            let child = spawn_forwarded_child(Command::new("/bin/sh").args(["-c", "exit 3"]))
                .unwrap()
                .unwrap();
            let pid = child.id();
            assert_eq!(forward_and_wait(child), 3);
            assert_eq!(CHILD_PID.load(SeqCst), 0);
            if case == "clear" {
                return;
            }
            Some(pid)
        } else {
            None
        };
        // cat keeps the shell alive until both raises complete. EOF also lets
        // the target exit if a regression kills the supervisor.
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "trap 'echo TERM' TERM; trap 'echo HUP' HUP; echo ready; /bin/cat >/dev/null; exit 0",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
        let mut child = if case == "cancel" {
            spawn_forwarded_child(&mut cmd).unwrap().unwrap()
        } else {
            cmd.spawn().unwrap()
        };
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        assert_eq!(lines.next().unwrap().unwrap(), "ready");
        assert_ne!(previous_pid, Some(child.id()));
        if case == "pending-hup" {
            assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
        }
        if case != "cancel" {
            publish_child_pid(child.id() as i32);
        }
        if case == "in-flight" {
            check_wait_during_kill(child);
            return;
        }
        let signals: &[i32] = match case.as_str() {
            "term-hup" => &[libc::SIGTERM, libc::SIGHUP],
            "term-term" => &[libc::SIGTERM, libc::SIGTERM],
            "hup" => &[libc::SIGHUP],
            "pending-hup" => &[],
            "cancel" => &[libc::SIGTERM],
            _ => unreachable!(),
        };
        for &sig in signals {
            // raise returns after the handler on this thread has run.
            assert_eq!(unsafe { libc::raise(sig) }, 0);
        }
        drop(child.stdin.take());
        assert_eq!(forward_and_wait(child), 0);
        let received = lines.collect::<Result<Vec<_>, _>>().unwrap();
        let expected = if matches!(case.as_str(), "hup" | "pending-hup") {
            "HUP"
        } else {
            "TERM"
        };
        assert_eq!(received, [expected]);
        if case == "cancel" {
            assert_eq!(stop_exit_code(), Some(128 + libc::SIGTERM as u8));
            let unexpected =
                spawn_forwarded_child(Command::new("/bin/sh").args(["-c", "exit 4"])).unwrap();
            if let Some(child) = unexpected {
                let _ = forward_and_wait(child);
                panic!("started another child after the stop request");
            }
        }
        if case == "term-term" {
            assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
        }
        drop(scratch);
        assert!(!path.exists());
    }

    fn check_wait_during_kill(mut child: std::process::Child) {
        use signal_test_hooks::{PAUSE_KILL, PID_CLAIMED, WAITER_BLOCKED};
        use std::sync::mpsc::TryRecvError;
        use std::time::{Duration, Instant};

        PAUSE_KILL.store(true, SeqCst);
        let handler = std::thread::spawn(|| unsafe { libc::raise(libc::SIGTERM) });
        let deadline = Instant::now() + Duration::from_secs(5);
        while !PID_CLAIMED.load(SeqCst) {
            assert!(Instant::now() < deadline, "handler did not claim PID");
            std::thread::yield_now();
        }

        let pid = child.id();
        drop(child.stdin.take()); // Let the child exit while the handler still owns its PID.
        let (send, done) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || send.send(forward_and_wait(child)).unwrap());
        let deadline = Instant::now() + Duration::from_secs(5);
        while !WAITER_BLOCKED.load(SeqCst) {
            assert_eq!(
                done.try_recv(),
                Err(TryRecvError::Empty),
                "waiter reaped before kill"
            );
            assert!(
                Instant::now() < deadline,
                "waiter did not reach the reap guard"
            );
            std::thread::yield_now();
        }
        let mut info = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
        let reserved = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &raw mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        PAUSE_KILL.store(false, SeqCst);
        assert_eq!(reserved, 0, "exited child must still be waitable");
        assert_eq!(handler.join().unwrap(), 0);
        assert_eq!(done.recv_timeout(Duration::from_secs(5)).unwrap(), 0);
        waiter.join().unwrap();
    }

    #[test]
    fn spawn_fallback_proc_warning_does_not_say_install() {
        let w = crate::sandbox::proc_self_limit_text(crate::sandbox::ProcAdvice::SpawnFailed);
        assert!(!w.contains("Install bubblewrap"));
        assert!(w.contains("cplt doctor"));
    }

    #[test]
    fn bwrap_fallback_warning_includes_reason() {
        let msg = format_bwrap_fallback_warning(
            crate::agent::Agent::Copilot,
            "namespace helper did not apply the sandbox",
        );
        assert_eq!(
            msg,
            "Bubblewrap could not start (namespace helper did not apply the sandbox); \
             using Landlock + seccomp only."
        );
        let claude = format_bwrap_fallback_warning(
            crate::agent::Agent::Claude,
            "failed to spawn bwrap: No such file or directory",
        );
        assert_eq!(
            claude,
            "Bubblewrap could not start (failed to spawn bwrap: No such file or directory); \
             using Landlock + seccomp only (Claude hook script grants are not applied)."
        );
    }

    /// #588 review: verify the 2-way confirm handshake both on the happy path
    /// and when the helper writes its confirm byte in the race window after
    /// `poll` returns `0` (timeout) and before the parent closes `read_fd`.
    #[test]
    fn confirm_handshake_succeeds_and_blocks_helper_at_timeout_boundary() {
        // 1. Happy path: parent receives confirm byte and sends ack; helper
        //    receives ack and is authorized to exec the agent.
        let (parent_fd, child_fd) = confirm_socketpair().unwrap();
        let helper = std::thread::spawn(move || confirm_and_wait_for_ack(child_fd));
        assert_eq!(
            read_confirm_byte_with_timeout(parent_fd, 5_000, &mut || true),
            ConfirmResult::Confirmed
        );
        unsafe {
            libc::close(parent_fd);
        }
        assert!(
            helper.join().unwrap(),
            "helper must receive ack and proceed when parent confirms"
        );

        // 2. Timeout boundary race: parent `poll` times out (`Unknown`), and
        //    before the parent closes `parent_fd`, the helper writes its
        //    confirm byte `[1u8]` and waits for the ack byte. When the parent
        //    then closes `parent_fd` without sending an ack, the helper must
        //    return `false` so the agent is never executed before fallback.
        let (parent_fd, child_fd) = confirm_socketpair().unwrap();
        assert_eq!(
            read_confirm_byte_with_timeout(parent_fd, 10, &mut || true),
            ConfirmResult::Unknown
        );
        let helper = std::thread::spawn(move || confirm_and_wait_for_ack(child_fd));
        // Wait until the helper's confirm byte arrives on `parent_fd`, proving
        // the write landed in the post-timeout window before `close(parent_fd)`.
        let mut pfd = libc::pollfd {
            fd: parent_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let polled = unsafe { libc::poll(&raw mut pfd, 1, 5_000) };
        assert!(
            polled > 0,
            "helper confirm byte must arrive in socket buffer"
        );
        unsafe {
            libc::close(parent_fd);
        }
        assert!(
            !helper.join().unwrap(),
            "helper must NOT proceed to execve when confirm arrives after parent timeout"
        );
    }
}

#[cfg(test)]
mod pnpm_path_tests {
    use super::*;

    /// `[deny].env` PATH: the shim and shadow dirs go on, the parent's PATH
    /// does not come back.
    #[test]
    #[allow(clippy::disallowed_methods)] // never spawned, only its env is read
    fn prepend_path_keeps_a_denied_path_out() {
        let shim = Path::new("/shim");
        let mut cmd = Command::new("true");
        cmd.env_remove("PATH");
        prepend_path(&mut cmd, &[shim]);
        let path = cmd.get_envs().find(|(k, _)| *k == "PATH").unwrap().1;
        assert_eq!(path, Some(std::ffi::OsStr::new("/shim")));

        let mut cmd = Command::new("true");
        cmd.env("PATH", "/a:/b");
        prepend_path(&mut cmd, &[shim]);
        let path = cmd.get_envs().find(|(k, _)| *k == "PATH").unwrap().1;
        assert_eq!(path, Some(std::ffi::OsStr::new("/shim:/a:/b")));
    }

    #[test]
    fn pnpm_home_dirs_follow_the_shadow_only_when_absent_and_present() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("Library/pnpm");
        let bin = root.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let shadow = PathBuf::from("/shadow");
        let parent = PathBuf::from("/usr/bin");
        let roots = vec![root.clone(), home.path().join("missing")];

        let absent = with_pnpm_home_dirs(vec![shadow.clone(), parent.clone()], &roots);
        assert_eq!(absent, vec![shadow.clone(), parent.clone(), bin.clone()]);

        let present = vec![shadow.clone(), bin.clone(), parent.clone()];
        assert_eq!(with_pnpm_home_dirs(present.clone(), &roots), present);

        // The rc block matches strings, so `bin/` does not count as `bin`.
        let slashed = PathBuf::from(format!("{}/", bin.display()));
        let trailing = with_pnpm_home_dirs(vec![shadow.clone(), slashed.clone()], &roots);
        assert_eq!(trailing.len(), 3);
        assert_eq!(trailing[2].as_os_str(), bin.as_os_str());

        std::fs::remove_dir(&bin).unwrap();
        let missing = with_pnpm_home_dirs(vec![shadow.clone(), parent.clone()], &roots);
        assert_eq!(missing, vec![shadow, parent]);
    }

    #[test]
    fn pnpm10_root_is_appended_when_it_holds_pnpm() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join(".local/share/pnpm");
        std::fs::create_dir_all(&root).unwrap();
        let roots = vec![root.clone()];
        assert!(with_pnpm_home_dirs(vec![], &roots).is_empty());
        std::os::unix::fs::symlink("/nonexistent", root.join("pnpm")).unwrap();
        assert_eq!(with_pnpm_home_dirs(vec![], &roots), vec![root]);
    }

    #[test]
    fn symlinked_home_appends_the_literal_spelling_too() {
        let real = tempfile::tempdir().unwrap();
        let real_home = real.path().canonicalize().unwrap();
        std::fs::create_dir_all(real_home.join("Library/pnpm/bin")).unwrap();
        let links = tempfile::tempdir().unwrap();
        let link_home = links.path().join("home");
        std::os::unix::fs::symlink(&real_home, &link_home).unwrap();

        let roots = crate::scratch::pnpm_path_roots(&real_home, Some(&link_home));
        let paths = with_pnpm_home_dirs(vec![PathBuf::from("/shadow")], &roots);
        assert!(paths.contains(&real_home.join("Library/pnpm/bin")));
        assert!(paths.contains(&link_home.join("Library/pnpm/bin")));
    }

    /// With `--pass-env PATH` the command already carries a PATH; the dirs
    /// go after it, and an entry it already has is not repeated.
    #[test]
    fn append_keeps_a_passed_path_and_dedupes() {
        let home = tempfile::tempdir().unwrap();
        let bin = home.path().join("Library/pnpm/bin");
        std::fs::create_dir_all(&bin).unwrap();
        let roots = vec![home.path().join("Library/pnpm")];
        #[allow(clippy::disallowed_methods)] // never spawned
        let mut cmd = Command::new("true");
        cmd.env("PATH", "/shadow:/custom");
        append_pnpm_home_dirs(&mut cmd, &roots);
        let path = |cmd: &Command| {
            cmd.get_envs()
                .find(|(k, _)| *k == "PATH")
                .and_then(|(_, v)| v.map(std::ffi::OsStr::to_os_string))
                .unwrap()
        };
        let want = format!("/shadow:/custom:{}", bin.display());
        assert_eq!(path(&cmd), std::ffi::OsString::from(&want));
        append_pnpm_home_dirs(&mut cmd, &roots);
        assert_eq!(path(&cmd), std::ffi::OsString::from(&want));
    }
}

#[cfg(test)]
mod gh_config_dir_pin_tests {
    use std::os::unix::fs::PermissionsExt as _;

    /// The gh wrapper the launch writes carries the config dir located at
    /// launch, so the gate can pin it.
    #[test]
    fn installed_gh_wrapper_bakes_in_the_launch_gh_config_dir() {
        let tmp = crate::scratch::canonical_tempdir();
        let home = tmp.path().join("home");
        let bin = tmp.path().join("path");
        let scratch = tmp.path().join("scratch");
        for d in [&home, &bin, &scratch.join("bin")] {
            std::fs::create_dir_all(d).unwrap();
        }
        let target = tmp.path().join("target");
        std::fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, scratch.join("bin/gh")).unwrap();
        let gh = bin.join("gh");
        std::fs::write(&gh, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).unwrap();
        let gh_guard = crate::config::GhGuardPolicy {
            enabled: true,
            scope_check: false,
            ..Default::default()
        };
        let git_guard = crate::config::GitGuardPolicy {
            enabled: false,
            ..Default::default()
        };
        let h = home.to_str().unwrap();
        temp_env::with_vars(
            [
                ("HOME", Some(h)),
                ("PATH", Some(bin.to_str().unwrap())),
                ("GH_CONFIG_DIR", None),
                ("XDG_CONFIG_HOME", None),
                ("XDG_DATA_HOME", None),
            ],
            || {
                #[allow(clippy::disallowed_methods)] // absolute path, never run: only carries env
                let mut cmd = std::process::Command::new("/usr/bin/true");
                super::install_command_wrappers(
                    &mut cmd,
                    &scratch,
                    tmp.path(),
                    &[],
                    &gh_guard,
                    &git_guard,
                    true,
                    None,
                    None,
                    None,
                )
                .unwrap();
            },
        );
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        let script = std::fs::read_to_string(scratch.join("bin/gh")).unwrap();
        assert!(
            script.contains(&format!(" --gh-config-dir '{h}/.config/gh' ")),
            "{script}"
        );
        // gh appends `gh` to XDG_DATA_HOME itself, so the wrapper carries the
        // data dir's parent.
        assert!(
            script.contains(&format!(" --gh-xdg-data-home '{h}/.local/share' ")),
            "{script}"
        );
        temp_env::with_vars(
            [("HOME", Some("/h")), ("GH_CONFIG_DIR", Some("rel"))],
            || {
                assert_eq!(super::launch_gh_config_dir(), None);
            },
        );
    }
}

#[cfg(test)]
mod guard_executability_tests {
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn a_wrapper_that_cannot_run_is_named_in_the_warning() {
        let tmp = tempfile::tempdir().unwrap();
        for (name, mode) in [("gh", 0o755), ("git", 0o644)] {
            let p = tmp.path().join(name);
            std::fs::write(&p, "").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        assert_eq!(super::guards_not_executable(tmp.path(), &["gh"]), None);
        let w = super::guards_not_executable(tmp.path(), &["gh", "git"]).unwrap();
        assert!(w.starts_with("The git guard does not work"), "{w}");
        assert!(
            w.contains("noexec") && w.contains("known-impacts.md"),
            "{w}"
        );
    }
}

#[cfg(test)]
mod git_transport_env_record_tests {
    /// The git wrapper records the transport env vars the agent starts with,
    /// so the gate can compare them at push time.
    #[test]
    fn installed_git_wrapper_records_the_child_transport_env() {
        let tmp = crate::scratch::canonical_tempdir();
        let scratch = tmp.path().join("scratch");
        std::fs::create_dir_all(scratch.join("bin")).unwrap();
        let target = tmp.path().join("target");
        std::fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, scratch.join("bin/git")).unwrap();
        let gh_guard = crate::config::GhGuardPolicy {
            enabled: false,
            ..Default::default()
        };
        let git_guard = crate::config::GitGuardPolicy {
            enabled: true,
            ..Default::default()
        };
        #[allow(clippy::disallowed_methods)] // absolute path, never run: only carries env
        let mut cmd = std::process::Command::new("/usr/bin/true");
        cmd.env("GIT_SSH_COMMAND", "ssh -i key");
        // Inherited, not set on `cmd`: the `--inherit-env` shape.
        temp_env::with_var("GIT_SSH", Some("/k/ssh"), || {
            super::spell_out_inherited_transport_env(&mut cmd);
        });
        super::install_command_wrappers(
            &mut cmd,
            &scratch,
            tmp.path(),
            &[],
            &gh_guard,
            &git_guard,
            true,
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        if scratch.join("bin/git").is_symlink() {
            return; // no git available
        }
        let script = std::fs::read_to_string(scratch.join("bin/git")).unwrap();
        assert!(
            script
                .contains(r#""transport_env":{"GIT_SSH":"/k/ssh","GIT_SSH_COMMAND":"ssh -i key"}"#),
            "{script}"
        );
        if let Some(ssh) = crate::git::trusted_binary("ssh") {
            let entry = format!(r#""trusted_ssh":"{}""#, ssh.display());
            assert!(script.contains(&entry), "{entry} missing: {script}");
        }
    }
}

#[cfg(test)]
mod gh_token_extraction_tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// A `gh` stub at `dir/gh` running `body`, executable.
    fn gh_stub(dir: &Path, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let gh = dir.join("gh");
        std::fs::write(&gh, format!("#!/bin/sh\n{body}\n")).expect("write gh stub");
        std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        gh
    }

    /// The launch must survive a `gh` that never answers.
    ///
    /// This call sits between the "Starting … in sandbox" banner and exec, and
    /// it runs on every Copilot launch. Unbounded it took the whole process
    /// down with it: cplt printed the banner and then waited forever, with
    /// nothing on screen naming `gh` as the thing being waited on.
    #[test]
    fn a_gh_that_never_answers_does_not_block_the_launch() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Absolute: lib tests swap the process PATH; a missing `sleep` exits at
        // once and the test passes without exercising the timeout (#1264).
        let gh = gh_stub(dir.path(), "/bin/sleep 300");

        let timeout = Duration::from_millis(200);
        let started = Instant::now();
        let token = gh_auth_token(&gh, timeout);
        let waited = started.elapsed();

        assert_eq!(token, None, "a wedged gh has no token to hand over");
        // Measured against the timeout that was passed, not against some
        // generous outer bound: an assertion loose enough to pass on a
        // materially weaker bound proves nothing about the bound. The margin
        // covers process spawn and the 20 ms poll granularity on a loaded CI
        // box.
        assert!(
            waited < timeout + Duration::from_secs(2),
            "the wait must be bounded by the {timeout:?} timeout, not by gh; waited {waited:?}"
        );
    }

    /// The child exiting is not the same as its stdout reaching EOF: a
    /// descendant `gh` leaves behind holds the write end open, and the reader
    /// never sees EOF. Waiting on that unbounded is the same launch hang one
    /// step further along, so the post-exit read is bounded too.
    #[test]
    fn a_descendant_holding_stdout_open_does_not_block_the_launch() {
        let dir = tempfile::tempdir().expect("tempdir");
        // `gh` exits at once; the backgrounded child inherits stdout and keeps
        // the pipe open well past it.
        // Absolute: other lib tests swap the process PATH, and a missing
        // `sleep` closes the pipe, so the token came through (#1264).
        let gh = gh_stub(dir.path(), "/bin/sleep 300 &\necho ghp_leaked");

        let started = Instant::now();
        let token = gh_auth_token(&gh, Duration::from_secs(10));
        let waited = started.elapsed();

        assert_eq!(token, None, "no EOF means no token to trust");
        assert!(
            waited < Duration::from_secs(5),
            "the post-exit read must be bounded by the EOF grace; waited {waited:?}"
        );
    }

    /// The bound must not cost the feature it bounds: a `gh` that answers still
    /// gets its token read, through the draining reader rather than `output()`.
    #[test]
    fn a_gh_that_answers_still_hands_the_token_over() {
        let dir = tempfile::tempdir().expect("tempdir");
        let gh = gh_stub(dir.path(), "echo ghp_fromstub");
        assert_eq!(
            gh_auth_token(&gh, Duration::from_secs(10)),
            Some("ghp_fromstub".to_string())
        );
    }

    #[test]
    fn stored_gh_token_lookup_is_host_pinned_and_ignores_exported_tokens() {
        let dir = tempfile::tempdir().expect("tempdir");
        let gh = gh_stub(
            dir.path(),
            r#"[ "$*" = 'auth token --hostname github.com --no-refresh' ] || exit 41
[ -z "${GH_TOKEN+x}${GITHUB_TOKEN+x}${COPILOT_GITHUB_TOKEN+x}" ] || exit 42
echo gho_stored_fixture"#,
        );
        temp_env::with_vars(
            [
                ("GH_TOKEN", Some("ambient-gh")),
                ("GITHUB_TOKEN", Some("ambient-github")),
                ("COPILOT_GITHUB_TOKEN", Some("ambient-copilot")),
            ],
            || {
                assert_eq!(
                    gh_auth_token(&gh, Duration::from_secs(10)),
                    Some("gho_stored_fixture".to_string())
                );
            },
        );
    }

    /// gh < 2.103.0 rejects `--no-refresh` and cannot refresh, so one retry
    /// without the flag is safe and keeps its users working (#1063, #1147).
    #[test]
    fn an_older_gh_without_no_refresh_still_hands_the_token_over() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("calls");
        let gh = gh_stub(
            dir.path(),
            &format!(
                r#"echo "$*" >> '{}'
case "$*" in *--no-refresh*) printf 'unknown flag: --no-refresh\n\nUsage:  gh auth token [flags]\n' >&2; exit 1;; esac
echo gho_old"#,
                log.display()
            ),
        );
        assert_eq!(
            gh_auth_token(&gh, Duration::from_secs(10)),
            Some("gho_old".to_string())
        );
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "auth token --hostname github.com --no-refresh\nauth token --hostname github.com\n"
        );
    }

    /// Only gh's exact unknown-flag line retries: an error that merely
    /// mentions it must not turn refresh back on (#1147).
    #[test]
    fn an_error_mentioning_the_flag_is_not_retried() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("calls");
        let gh = gh_stub(
            dir.path(),
            &format!(
                r#"echo "$*" >> '{}'
echo "keyring locked; unknown flag: --no-refresh" >&2; exit 1"#,
                log.display()
            ),
        );
        assert_eq!(gh_auth_token(&gh, Duration::from_secs(10)), None);
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "auth token --hostname github.com --no-refresh\n"
        );
    }

    /// A denied or locked Keychain read also exits 1. Retrying without
    /// `--no-refresh` would prompt a second time with refresh back on.
    #[test]
    fn a_failing_gh_is_not_retried_without_no_refresh() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("calls");
        let gh = gh_stub(
            dir.path(),
            &format!(
                r#"echo "$*" >> '{}'
echo "failed to read keyring" >&2; exit 1"#,
                log.display()
            ),
        );
        assert_eq!(gh_auth_token(&gh, Duration::from_secs(10)), None);
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "auth token --hostname github.com --no-refresh\n"
        );
    }

    /// A `gh` that fails hands over nothing — including when it prints to
    /// stdout on the way out, which `.trim()` alone would have accepted.
    #[test]
    fn a_fifo_hosts_yml_is_not_gh_configured() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fifo = dir.path().join("hosts.yml");
        crate::untrusted::tests::mkfifo(&fifo);
        assert!(!is_regular_file(&fifo));
        let link = dir.path().join("link.yml");
        std::os::unix::fs::symlink(&fifo, &link).unwrap();
        assert!(!is_regular_file(&link));
        std::fs::write(dir.path().join("real.yml"), "").unwrap();
        assert!(is_regular_file(&dir.path().join("real.yml")));
    }

    #[test]
    fn a_failing_gh_hands_over_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let gh = gh_stub(dir.path(), "echo not-a-token; exit 1");
        assert_eq!(gh_auth_token(&gh, Duration::from_secs(10)), None);
    }

    /// A repo `deny.env` on a token var used to leave the child with NO token:
    /// the parent's value suppressed the extraction, then the deny stripped the
    /// very variable it was suppressed in favour of. The suppression check has
    /// to see the deny list for the same reason the injection does.
    #[test]
    fn a_denied_parent_token_does_not_suppress_extraction() {
        temp_env::with_var("GH_TOKEN", Some("ghp_parent"), || {
            assert!(
                child_keeps_a_github_token(&[]),
                "an undenied parent token reaches the child, so no extraction is needed"
            );
            assert!(
                !child_keeps_a_github_token(&["GH_TOKEN".to_string()]),
                "a denied token is stripped from the child, so extraction must still run"
            );
        });
    }

    /// #225: a repo denying the token vars means the agent gets no GitHub
    /// credential by ANY channel. The env channel is stripped already; the
    /// scratch cache would otherwise still serve one through `gh auth token`
    /// inside the sandbox, honouring the letter of the deny and not the intent.
    #[test]
    fn a_denied_gh_token_suppresses_the_scratch_cache() {
        temp_env::with_vars(
            [
                ("GH_TOKEN", None::<&str>),
                ("GITHUB_TOKEN", None),
                ("COPILOT_GITHUB_TOKEN", None),
            ],
            || {
                assert!(
                    should_cache_token(Agent::Copilot, &[], None),
                    "no deny and no ambient token: the cache is the only channel"
                );
                assert!(
                    !should_cache_token(Agent::Copilot, &["GH_TOKEN".to_string()], None),
                    "denying the injection target must silence the cache too"
                );
                // Narrower denies do not cost the cache. #225 ties the cache to
                // GH_TOKEN specifically: denying only COPILOT_GITHUB_TOKEN is a
                // statement about that variable, not "no GitHub credential".
                for other in ["GITHUB_TOKEN", "COPILOT_GITHUB_TOKEN"] {
                    assert!(
                        should_cache_token(Agent::Copilot, &[other.to_string()], None),
                        "{other} denied alone must leave the cache channel open"
                    );
                }
            },
        );
    }

    /// The cache was always Copilot-only; the new predicate must not widen it.
    #[test]
    fn other_agents_never_get_the_token_cache() {
        for agent in [Agent::Claude, Agent::OpenCode, Agent::Shell, Agent::Goose] {
            assert!(!should_cache_token(agent, &[], None), "{agent:?}");
        }
    }

    /// #277: when the Keychain trade already hands gh's token over, the cache
    /// channel must not run `gh auth token` a second time. An env-var or file
    /// substitute changes nothing here.
    #[test]
    fn a_gh_token_substitute_skips_the_second_extraction() {
        use crate::agent::{KeychainSubstitute, SecretToken};
        temp_env::with_vars(
            [
                ("GH_TOKEN", None::<&str>),
                ("GITHUB_TOKEN", None),
                ("COPILOT_GITHUB_TOKEN", None),
            ],
            || {
                let gh = KeychainSubstitute::GhToken {
                    var: "GH_TOKEN",
                    token: SecretToken::new("tok".into()),
                };
                assert!(!should_cache_token(Agent::Copilot, &[], Some(&gh)));
                assert!(substitute_carries_gh_token(Some(&gh)));
                let file = KeychainSubstitute::File("/tmp/tok".into());
                assert!(should_cache_token(Agent::Copilot, &[], Some(&file)));
                assert!(!substitute_carries_gh_token(Some(&file)));
                assert!(!substitute_carries_gh_token(None));
            },
        );
    }

    #[test]
    fn inject_token_is_a_noop_on_macos() {
        let g = crate::config::GhGuardPolicy {
            inject_token: true,
            ..Default::default()
        };
        assert!(
            !inject_token_applies(&g, true),
            "macOS: no token in the env"
        );
        assert!(inject_token_applies(&g, false), "Linux keeps injecting");
        assert!(!inject_token_applies(
            &crate::config::GhGuardPolicy::default(),
            false
        ));
    }

    /// Injecting into a denied name hands the token to a variable that is
    /// stripped moments later. With GH_TOKEN denied and GITHUB_TOKEN free,
    /// the surviving name is the one to use.
    #[test]
    fn injection_target_skips_denied_names() {
        let pick = |deny: &[String]| -> Option<&'static str> {
            GH_TOKEN_VARS
                .iter()
                .find(|var| !deny.iter().any(|d| d.as_str() == **var))
                .copied()
        };
        assert_eq!(pick(&[]), Some("GH_TOKEN"), "no deny, first name wins");
        assert_eq!(
            pick(&["GH_TOKEN".to_string()]),
            Some("GITHUB_TOKEN"),
            "a denied name is skipped for the next surviving one"
        );
        assert_eq!(
            pick(&[
                "GH_TOKEN".to_string(),
                "GITHUB_TOKEN".to_string(),
                "COPILOT_GITHUB_TOKEN".to_string(),
            ]),
            None,
            "all three denied leaves no channel to inject into"
        );
    }

    #[test]
    #[allow(clippy::disallowed_methods)] // never spawned; only the env is read
    fn child_env_gh_token_skips_exec_cache() {
        let has = |vars: &[(&str, &str)]| {
            let mut cmd = Command::new("true");
            for (k, v) in vars {
                cmd.env(k, v);
            }
            child_env_has_gh_token(&cmd, &[], false)
        };
        assert!(!has(&[]));
        assert!(has(&[("GH_TOKEN", "ghp_x")]));
        assert!(has(&[("GITHUB_TOKEN", "ghp_x")]));
        assert!(!has(&[("GH_TOKEN", "  ")]), "blank is unset");
        assert!(!has(&[("COPILOT_GITHUB_TOKEN", "ghp_x")]), "gh ignores it");
        let mut cmd = Command::new("true");
        cmd.env("GH_TOKEN", "ghp_x").env_remove("GH_TOKEN");
        assert!(
            !child_env_has_gh_token(&cmd, &[], false),
            "removed is unset"
        );
    }

    /// #1048: under --inherit-env a passed GH_TOKEN is inherited, not set on
    /// `cmd`, and must still count as the child's own token.
    #[test]
    #[allow(clippy::disallowed_methods)] // never spawned; only the env is read
    fn inherited_gh_token_skips_exec_cache() {
        temp_env::with_vars(
            [("GH_TOKEN", Some("ghp_scoped")), ("GITHUB_TOKEN", None)],
            || {
                let mut cmd = Command::new("true");
                assert!(child_env_has_gh_token(&cmd, &[], true));
                assert!(
                    !child_env_has_gh_token(&cmd, &[], false),
                    "sanitized: cleared"
                );
                assert!(!child_env_has_gh_token(&cmd, &["GH_TOKEN".into()], true));
                cmd.env_remove("GH_TOKEN");
                assert!(!child_env_has_gh_token(&cmd, &[], true), "removed is unset");
            },
        );
    }

    /// #1051: a token already in the child (inject_token) or Copilot's own
    /// SecretService login suppresses the `.gh-token` serve cache.
    #[test]
    #[allow(clippy::disallowed_methods)] // never spawned; only the env is read
    fn copilot_token_in_child_skips_serve_cache() {
        temp_env::with_vars(
            [
                ("GH_TOKEN", None::<&str>),
                ("GITHUB_TOKEN", None),
                ("COPILOT_GITHUB_TOKEN", None),
            ],
            || {
                let ss = crate::agent::KeychainSubstitute::SecretService(
                    crate::agent::SecretToken::new("t".into()),
                );
                assert!(should_cache_token(Agent::Copilot, &[], None));
                assert!(!should_cache_token(Agent::Copilot, &[], Some(&ss)));
                let mut cmd = Command::new("true");
                cmd.env("COPILOT_GITHUB_TOKEN", "t");
                let all = ["COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"];
                assert!(child_env_has_token(&cmd, &all, &[], false));
                assert!(!child_env_has_gh_token(&cmd, &[], false));
            },
        );
    }

    /// #1051: Copilot's SecretService login means inject_token adds no GH_TOKEN,
    /// even with a stored gh credential; without the substitute it would.
    #[test]
    #[allow(clippy::disallowed_methods)] // never spawned; only the env is read
    fn secret_service_login_suppresses_token_injection() {
        temp_env::with_vars(
            [
                ("GH_TOKEN", None::<&str>),
                ("GITHUB_TOKEN", None),
                ("COPILOT_GITHUB_TOKEN", None),
            ],
            || {
                let _fake = FakeGhToken::set("ghp_fake");
                let ss = crate::agent::KeychainSubstitute::SecretService(
                    crate::agent::SecretToken::new("t".into()),
                );
                let mut cmd = Command::new("true");
                inject_gh_token_if_needed(&mut cmd, Agent::Copilot, &[], Some(&ss));
                assert_eq!(cmd.get_envs().count(), 0, "SecretService: nothing injected");
                let mut cmd = Command::new("true");
                inject_gh_token_if_needed(&mut cmd, Agent::Copilot, &[], None);
                assert!(
                    child_env_has_gh_token(&cmd, &[], false),
                    "control: injected"
                );
            },
        );
    }

    /// #1051: a token inject_token already put on `cmd` suppresses `.gh-token`.
    #[test]
    #[allow(clippy::disallowed_methods)] // never spawned; only the env is read
    fn injected_token_suppresses_serve_cache_file() {
        let home = tempfile::tempdir().unwrap();
        let home_s = home.path().to_str().unwrap();
        temp_env::with_vars(
            [
                ("HOME", Some(home_s)),
                ("GH_CONFIG_DIR", None),
                ("XDG_CONFIG_HOME", None),
                ("GH_TOKEN", None),
                ("GITHUB_TOKEN", None),
                ("COPILOT_GITHUB_TOKEN", None),
            ],
            || {
                let _fake = FakeGhToken::set("ghp_fake");
                for (preset, want) in [(true, false), (false, true)] {
                    let scratch = tempfile::tempdir().unwrap();
                    let mut cmd = Command::new("true");
                    if preset {
                        cmd.env("GH_TOKEN", "ghp_injected");
                    }
                    cache_gh_token_to_file(
                        &mut cmd,
                        scratch.path(),
                        Agent::Copilot,
                        &[],
                        None,
                        true,
                        false,
                        false,
                        true,
                        None,
                    );
                    assert_eq!(
                        scratch.path().join(".gh-token").exists(),
                        want,
                        "preset={preset}"
                    );
                }
            },
        );
    }

    /// #1054: without the gh wrapper nothing reads the token files, so none is written.
    #[test]
    #[allow(clippy::disallowed_methods)] // never spawned; only the env is read
    fn no_gh_wrapper_writes_no_token_files() {
        let home = tempfile::tempdir().unwrap();
        let home_s = home.path().to_str().unwrap();
        std::fs::create_dir_all(home.path().join(".config/gh")).unwrap();
        std::fs::write(home.path().join(".config/gh/hosts.yml"), "github.com:\n").unwrap();
        temp_env::with_vars(
            [
                ("HOME", Some(home_s)),
                ("GH_CONFIG_DIR", None),
                ("XDG_CONFIG_HOME", None),
                ("GH_TOKEN", None),
                ("GITHUB_TOKEN", None),
                ("COPILOT_GITHUB_TOKEN", None),
            ],
            || {
                let _fake = FakeGhToken::set("ghp_fake");
                for wrapper in [false, true] {
                    let scratch = tempfile::tempdir().unwrap();
                    let mut cmd = Command::new("true");
                    cache_gh_token_to_file(
                        &mut cmd,
                        scratch.path(),
                        Agent::Copilot,
                        &[],
                        None,
                        true,
                        false,
                        false,
                        wrapper,
                        None,
                    );
                    assert_eq!(
                        scratch.path().join(".gh-token").exists(),
                        wrapper,
                        "wrapper={wrapper}"
                    );
                    if !wrapper {
                        assert!(!scratch.path().join(".gh-exec-token").exists());
                    }
                }
            },
        );
    }

    /// #1056: never overwrite a user's OPENCODE_AUTH_CONTENT, and skip the
    /// handover when v2 ignores it or deny.env strips it.
    #[test]
    #[allow(clippy::disallowed_methods)] // never spawned; only the env is read
    fn opencode_handover_respects_user_value_v2_and_deny() {
        temp_env::with_var("OPENCODE_AUTH_CONTENT", Some("{}"), || {
            let cmd = Command::new("true");
            let deny = vec!["OPENCODE_AUTH_CONTENT".to_string()];
            assert!(opencode_handover_applies(
                &|k| child_env_value(&cmd, k, false),
                Agent::OpenCode,
                &[],
                false
            ));
            assert!(!opencode_handover_applies(
                &|k| child_env_value(&cmd, k, true),
                Agent::OpenCode,
                &[],
                false
            ));
            assert!(!opencode_handover_applies(
                &|k| child_env_value(&cmd, k, false),
                Agent::OpenCode,
                &[],
                true
            ));
            assert!(!opencode_handover_applies(
                &|k| child_env_value(&cmd, k, false),
                Agent::OpenCode,
                &deny,
                false
            ));
            assert!(!opencode_handover_applies(
                &|k| child_env_value(&cmd, k, false),
                Agent::Copilot,
                &[],
                false
            ));
            let mut passed = Command::new("true");
            passed.env("OPENCODE_AUTH_CONTENT", "{}");
            assert!(!opencode_handover_applies(
                &|k| child_env_value(&passed, k, false),
                Agent::OpenCode,
                &[],
                false
            ));
        });
    }

    /// The exec cache is written for every agent once gh is configured, and
    /// follows the same GH_TOKEN deny and env-token rules as the serve cache.
    #[test]
    fn github_credential_helper_appends_after_existing_overrides() {
        let github = vec!["github.com".to_string()];
        let env = github_credential_helper_config(Some("2"), &github, "!gh auth git-credential");
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("GIT_CONFIG_COUNT"), Some("3"));
        assert_eq!(
            get("GIT_CONFIG_KEY_2"),
            Some("credential.https://github.com.helper")
        );
        assert_eq!(
            get("GIT_CONFIG_VALUE_2"),
            Some("!gh auth git-credential"),
            "appended, no reset: user helpers keep precedence"
        );
        assert!(get("GIT_CONFIG_KEY_3").is_none());
        assert!(
            get("GIT_CONFIG_KEY_0").is_none(),
            "existing entries untouched"
        );

        let fresh = github_credential_helper_config(None, &github, "!gh auth git-credential");
        assert!(fresh.contains(&("GIT_CONFIG_COUNT".into(), "1".into())));
        assert!(fresh.contains(&(
            "GIT_CONFIG_KEY_0".into(),
            "credential.https://github.com.helper".into()
        )));
        assert!(
            github_credential_helper_config(Some("x"), &github, "!gh auth git-credential")
                .is_empty()
        );
    }

    /// #1144: the push-hint helper names the host from stdin and the fix on
    /// stderr for `get`, prints nothing on stdout, stays silent for
    /// `store`/`erase`, survives a quote in the fix and a hostile host.
    #[test]
    #[allow(clippy::disallowed_methods)] // /bin/sh by absolute path
    fn push_hint_helper_speaks_only_on_get_and_never_answers() {
        use std::io::Write;
        use std::process::Stdio;
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("h");
        std::fs::write(
            &script,
            push_hint_helper_script("it's off; $(touch x) `id`"),
        )
        .unwrap();
        let run = |op: &str, stdin: &str| {
            let mut c = Command::new("/bin/sh")
                .arg(&script)
                .arg(op)
                .current_dir(dir.path())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            // #1179: the helper may exit before reading stdin (EPIPE); its
            // output and status are what the test asserts.
            let _ = c.stdin.take().unwrap().write_all(stdin.as_bytes());
            c.wait_with_output().unwrap()
        };
        let get = run("get", "protocol=https\nhost=ghe.example.com\n\n");
        assert!(get.status.success());
        assert!(get.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&get.stderr),
            "cplt: git can't authenticate to https://ghe.example.com inside the sandbox. it's off; $(touch x) `id`\n"
        );
        let evil = run("get", "host=a$(touch x)\u{1b}[31m.com\n");
        assert!(String::from_utf8_lossy(&evil.stderr).contains("https://atouchx31m.com "));
        assert!(!dir.path().join("x").exists());
        for op in ["store", "erase"] {
            let o = run(op, "host=github.com\n");
            assert!(o.status.success() && o.stdout.is_empty() && o.stderr.is_empty());
        }
    }

    /// The helper path survives a space in `$HOME` when git runs it through sh.
    #[test]
    #[allow(clippy::disallowed_methods)] // /bin/sh by absolute path
    fn git_helper_value_survives_spaces_and_quotes() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().join("my h'ome");
        std::fs::create_dir(&d).unwrap();
        let p = d.join("h");
        std::fs::write(&p, "#!/bin/sh\necho ok\n").unwrap();
        std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let v = git_helper_value(&p);
        let o = Command::new("/bin/sh")
            .arg("-c")
            .arg(v.strip_prefix('!').unwrap())
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&o.stdout), "ok\n");
    }

    /// Every `gh_guard.hosts` host gets the helper, so a push to a GHE remote
    /// goes through the gh guard too (#950).
    #[test]
    fn github_credential_helper_covers_every_configured_host() {
        let hosts = vec!["github.com".to_string(), "example.ghe.com".to_string()];
        let env = github_credential_helper_config(Some("1"), &hosts, "!gh auth git-credential");
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("GIT_CONFIG_COUNT"), Some("3"));
        assert_eq!(
            get("GIT_CONFIG_KEY_1"),
            Some("credential.https://github.com.helper")
        );
        assert_eq!(
            get("GIT_CONFIG_KEY_2"),
            Some("credential.https://example.ghe.com.helper")
        );
        assert_eq!(get("GIT_CONFIG_VALUE_1"), Some("!gh auth git-credential"));
        assert_eq!(get("GIT_CONFIG_VALUE_2"), Some("!gh auth git-credential"));
    }

    #[test]
    #[allow(clippy::disallowed_methods)] // never spawned; only child env and cache gating are inspected
    fn exec_cache_ignores_a_token_removed_after_cache_setup() {
        temp_env::with_vars(
            [
                ("GH_TOKEN", None),
                ("GITHUB_TOKEN", Some("gho_denied_fixture")),
                ("COPILOT_GITHUB_TOKEN", Some("gho_copilot_fixture")),
            ],
            || {
                let sub = crate::agent::KeychainSubstitute::EnvVar("COPILOT_GITHUB_TOKEN");
                let deny = vec!["GITHUB_TOKEN".to_string()];
                let mut cmd = Command::new("true");
                cmd.env_clear().env("GITHUB_TOKEN", "gho_denied_fixture");
                cmd.env("COPILOT_GITHUB_TOKEN", "gho_copilot_fixture");
                assert!(child_env_has_gh_token(&cmd, &[], false));
                assert!(!child_env_has_gh_token(&cmd, &deny, false));
                assert!(should_cache_exec_token(
                    Agent::Copilot,
                    &deny,
                    Some(&sub),
                    true
                ));
                assert!(!should_cache_exec_token(
                    Agent::Copilot,
                    &["GH_TOKEN".into()],
                    Some(&sub),
                    true
                ));
                apply_deny_env_and_credential(&mut cmd, &deny, Some(&sub));
                assert!(!child_env_has_gh_token(&cmd, &deny, false));
                assert!(
                    !cmd.get_envs()
                        .any(|(k, v)| k == "GITHUB_TOKEN" && v.is_some())
                );
            },
        );
    }

    #[test]
    fn exec_token_cache_gating() {
        let deny = vec!["GH_TOKEN".to_string()];
        temp_env::with_vars(
            [
                ("GH_TOKEN", Some("ghp_parent")),
                ("GITHUB_TOKEN", None::<&str>),
                ("COPILOT_GITHUB_TOKEN", None),
            ],
            || {
                for agent in Agent::ALL {
                    assert!(
                        !should_cache_exec_token(*agent, &[], None, false),
                        "{agent:?}: no gh"
                    );
                    assert!(
                        !should_cache_exec_token(*agent, &deny, None, true),
                        "{agent:?}: denied"
                    );
                }
                // Parent GH_TOKEN reaches Copilot directly on every platform.
                assert!(
                    !should_cache_exec_token(Agent::Copilot, &[], None, true),
                    "Copilot keeps the parent token"
                );
                let sub = crate::agent::KeychainSubstitute::GhToken {
                    var: "GH_TOKEN",
                    token: crate::agent::SecretToken::new("t".into()),
                };
                assert!(
                    !should_cache_exec_token(Agent::OpenCode, &[], Some(&sub), true),
                    "substitute already carries the token"
                );
                assert!(
                    should_cache_exec_token(Agent::OpenCode, &[], None, true),
                    "OpenCode's env is stripped, so gh needs the cache"
                );
                assert!(should_cache_exec_token(Agent::Shell, &[], None, true));
            },
        );
        temp_env::with_vars(
            [
                ("GH_TOKEN", None::<&str>),
                ("GITHUB_TOKEN", None),
                ("COPILOT_GITHUB_TOKEN", None),
            ],
            || {
                assert_eq!(
                    should_cache_exec_token(Agent::Copilot, &[], None, true),
                    cfg!(target_os = "linux"),
                    "macOS Copilot has the Keychain; Linux Copilot needs the cache"
                );
            },
        );
        // COPILOT_GITHUB_TOKEN alone does not authenticate gh (#696 review).
        temp_env::with_vars(
            [
                ("GH_TOKEN", None::<&str>),
                ("GITHUB_TOKEN", None),
                ("COPILOT_GITHUB_TOKEN", Some("t")),
            ],
            || {
                let sub = crate::agent::KeychainSubstitute::EnvVar("COPILOT_GITHUB_TOKEN");
                assert!(should_cache_exec_token(
                    Agent::Copilot,
                    &[],
                    Some(&sub),
                    true
                ));
                assert_eq!(
                    should_cache_exec_token(Agent::Copilot, &[], None, true),
                    cfg!(target_os = "linux")
                );
            },
        );
    }

    /// Doctor's OpenCode handover line uses the launch's predicate with its
    /// own view of the child env (#1092): a `--pass-env` of an unset var does
    /// not stop it, COPILOT_GITHUB_TOKEN does not either, GH_TOKEN does.
    #[test]
    fn opencode_handover_planned_follows_the_child_env() {
        let gh = tempfile::tempdir().unwrap();
        std::fs::write(gh.path().join("hosts.yml"), "github.com:\n").unwrap();
        temp_env::with_vars(
            [
                ("GH_CONFIG_DIR", Some(gh.path().to_str().unwrap())),
                ("XDG_CONFIG_HOME", None),
            ],
            || {
                let planned = |env: &dyn Fn(&str) -> Option<String>| {
                    opencode_handover_planned(env, Agent::OpenCode, &[], None, false)
                };
                assert!(planned(&|_| None), "passed but unset");
                assert!(planned(
                    &|k| (k == "COPILOT_GITHUB_TOKEN").then(|| "t".into())
                ));
                assert!(!planned(&|k| (k == "GH_TOKEN").then(|| "t".into())));
                assert!(!planned(
                    &|k| (k == "OPENCODE_AUTH_CONTENT").then(|| "{}".into())
                ));
                assert!(!opencode_handover_planned(
                    &|_| None,
                    Agent::OpenCode,
                    &[],
                    None,
                    true
                ));
            },
        );
    }

    #[test]
    fn gh_hosts_yml_honours_gh_config_dir() {
        temp_env::with_vars(
            [("GH_CONFIG_DIR", Some("/x/gh")), ("XDG_CONFIG_HOME", None)],
            || assert_eq!(gh_hosts_yml(), Some(PathBuf::from("/x/gh/hosts.yml"))),
        );
    }

    /// Denying one variable says nothing about the others.
    #[test]
    fn denying_one_token_var_leaves_the_others_counting() {
        temp_env::with_vars(
            [
                ("GH_TOKEN", None::<&str>),
                ("GITHUB_TOKEN", Some("ghp_other")),
                ("COPILOT_GITHUB_TOKEN", None),
            ],
            || {
                assert!(
                    child_keeps_a_github_token(&["GH_TOKEN".to_string()]),
                    "GITHUB_TOKEN survives the deny and still reaches the child"
                );
            },
        );
    }

    /// Whitespace is not a credential.
    #[test]
    fn a_blank_token_does_not_count() {
        temp_env::with_vars(
            [
                ("GH_TOKEN", Some("   ")),
                ("GITHUB_TOKEN", None),
                ("COPILOT_GITHUB_TOKEN", None),
            ],
            || assert!(!child_keeps_a_github_token(&[])),
        );
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // test code: no unsandboxed parent to protect (#239)
mod keychain_substitute_tests {
    use super::*;
    use crate::agent::KeychainSubstitute;

    /// The forwarded variable is not in `ENV_ALLOWLIST`, so this helper is the
    /// only thing that puts it in the child environment (#242). If it stops
    /// working the agent silently loses the credential it traded the Keychain
    /// for, which is the failure this whole change exists to avoid.
    #[test]
    fn env_var_substitute_is_forwarded_and_file_substitute_is_not() {
        temp_env::with_var("CPLT_TEST_SUBSTITUTE", Some("tok"), || {
            let mut cmd = Command::new("true");
            apply_deny_env_and_credential(
                &mut cmd,
                &[],
                Some(&KeychainSubstitute::EnvVar("CPLT_TEST_SUBSTITUTE")),
            );
            let set: Vec<_> = cmd.get_envs().collect();
            assert!(
                set.iter()
                    .any(|(k, v)| *k == "CPLT_TEST_SUBSTITUTE" && *v == Some("tok".as_ref())),
                "an env-var substitute must be forwarded: {set:?}"
            );

            // A file substitute needs nothing forwarded — the agent reads it.
            let mut cmd = Command::new("true");
            apply_deny_env_and_credential(
                &mut cmd,
                &[],
                Some(&KeychainSubstitute::File("/tmp/tok".into())),
            );
            assert_eq!(cmd.get_envs().count(), 0);

            // No substitute: nothing forwarded, deny sweep still applies.
            let mut cmd = Command::new("true");
            apply_deny_env_and_credential(&mut cmd, &["FOO".to_string()], None);
            let set: Vec<_> = cmd.get_envs().collect();
            assert_eq!(set, vec![("FOO".as_ref(), None)]);
        });
    }

    /// A user-passed OPENCODE_AUTH_CONTENT is kept on OpenCode 1.x and removed
    /// on v2, which never reads it (#716/#729).
    #[test]
    fn session_env_keeps_user_opencode_auth_content_on_v1_only() {
        let mut v1 = Command::new("true");
        v1.env("OPENCODE_AUTH_CONTENT", "{}");
        assert_eq!(apply_session_env(&mut v1, false, &[], &[], false), None);
        let set: Vec<_> = v1.get_envs().collect();
        assert_eq!(
            set,
            vec![("OPENCODE_AUTH_CONTENT".as_ref(), Some("{}".as_ref()))]
        );

        let mut v2 = Command::new("true");
        v2.env("OPENCODE_AUTH_CONTENT", "{}");
        assert_eq!(
            apply_session_env(&mut v2, true, &[], &[], false),
            Some(OPENCODE_V2_AUTH_CONTENT_NOTICE),
            "#1077: the v2 drop must be announced"
        );
        let set: Vec<_> = v2.get_envs().collect();
        assert_eq!(set, vec![("OPENCODE_AUTH_CONTENT".as_ref(), None)]);

        let mut none = Command::new("true");
        temp_env::with_var("OPENCODE_AUTH_CONTENT", None::<&str>, || {
            assert_eq!(apply_session_env(&mut none, true, &[], &[], true), None);
        });
        temp_env::with_var("OPENCODE_AUTH_CONTENT", Some("{}"), || {
            let mut inh = Command::new("true");
            assert!(apply_session_env(&mut inh, true, &[], &[], true).is_some());
        });
    }

    #[test]
    fn session_env_skips_denied_names() {
        let mut cmd = Command::new("true");
        let extra = vec![
            ("OPENAI_API_KEY".to_string(), "x".to_string()),
            ("KEEP".to_string(), "y".to_string()),
        ];
        apply_session_env(
            &mut cmd,
            false,
            &extra,
            &["OPENAI_API_KEY".to_string()],
            false,
        );
        let set: Vec<_> = cmd.get_envs().collect();
        assert_eq!(set, vec![("KEEP".as_ref(), Some("y".as_ref()))]);
    }

    /// `--deny-env` (#814) beats a `--pass-env` value already set on the
    /// command; without it the value stays.
    #[test]
    fn deny_env_strips_a_passed_var_and_absence_keeps_it() {
        let mut cmd = Command::new("true");
        cmd.env("OPENAI_API_KEY", "x");
        apply_deny_env_and_credential(&mut cmd, &["OPENAI_API_KEY".to_string()], None);
        let set: Vec<_> = cmd.get_envs().collect();
        assert_eq!(set, vec![("OPENAI_API_KEY".as_ref(), None)]);

        let mut cmd = Command::new("true");
        cmd.env("OPENAI_API_KEY", "x");
        apply_deny_env_and_credential(&mut cmd, &[], None);
        let set: Vec<_> = cmd.get_envs().collect();
        assert_eq!(set, vec![("OPENAI_API_KEY".as_ref(), Some("x".as_ref()))]);
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // test code: no unsandboxed parent to protect (#239)
mod spawn_error_tests {
    use super::*;

    /// `preflight` is skippable (`--no-validate`), so this is the only message
    /// some users get when a large grant set overflows the argument list. It
    /// has to say what to do about it, not just "argument list too long".
    #[test]
    #[cfg(target_os = "macos")]
    fn oversized_profile_spawn_failure_says_what_to_shrink() {
        let msg = spawn_error_message(&std::io::Error::from_raw_os_error(libc::E2BIG));
        assert!(
            msg.contains("kern.argmax") && msg.contains("allow/deny grants"),
            "E2BIG must be explained in terms of the profile, got: {msg}"
        );
    }

    #[test]
    fn other_spawn_failures_are_reported_verbatim() {
        let msg = spawn_error_message(&std::io::Error::from_raw_os_error(libc::ENOENT));
        assert!(
            !msg.contains("kern.argmax"),
            "unexpected profile advice: {msg}"
        );
        assert!(
            msg.starts_with("Failed to start sandboxed process:"),
            "{msg}"
        );
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // test code: no unsandboxed parent to protect (#239)
mod inherited_fd_tests {
    use super::*;
    use std::io::Write as _;
    use std::os::unix::io::{AsRawFd, RawFd};

    const SECRET: &str = "SUPER-SECRET-TOKEN";

    /// A file holding [`SECRET`], for the caller to leak a descriptor on.
    fn secret_file() -> tempfile::NamedTempFile {
        let mut f = tempfile::NamedTempFile::new().expect("temp file");
        writeln!(f, "{SECRET}").expect("write");
        f.flush().expect("flush");
        f
    }

    /// Open `file` and leave the descriptor non-CLOEXEC, exactly the way a
    /// wrapper or IDE leaves one when it launches cplt.
    ///
    /// A *fresh* handle per launch on purpose: two children sharing one open
    /// file description also share its offset, so a first child that reads to
    /// EOF makes the second read nothing whether it is sealed or not. That
    /// mistake makes this whole test pass for the wrong reason.
    fn leak(file: &tempfile::NamedTempFile) -> std::fs::File {
        let handle = std::fs::File::open(file.path()).expect("reopen");
        assert_eq!(
            unsafe { libc::fcntl(handle.as_raw_fd(), libc::F_SETFD, 0) },
            0
        );
        handle
    }

    /// Read the inherited descriptor directly (`<&3`), never by path. Opening
    /// `/dev/fd/3` would be an `open(2)` the sandbox could refuse on its own;
    /// a redirect from an already-open descriptor is the capability that
    /// bypasses every path rule.
    ///
    /// `source` is dup2'd onto fd 3 first. Not cosmetic: `/bin/sh` is dash on
    /// Debian-family CI, and dash accepts only a single digit in `<&N`, so a
    /// descriptor that happens to land on fd 10 fails with "Bad fd number"
    /// rather than proving anything. Pinning it also matches how the leak was
    /// demonstrated.
    fn read_through_fd(source: RawFd, keep_fd3: bool, seal: bool) -> String {
        read_through_fd_at(source, 3, |cmd| {
            if seal {
                seal_inherited_fds(cmd, if keep_fd3 { vec![3] } else { Vec::new() });
            }
        })
    }

    /// [`read_through_fd`] with the descriptor number and the sealing step
    /// chosen by the caller, so a test can decide what `keep` holds — and when
    /// — rather than taking the two cases the bool pair offers.
    ///
    /// `target` stays a single digit for dash's sake, as above.
    fn read_through_fd_at(source: RawFd, target: RawFd, seal: impl FnOnce(&mut Command)) -> String {
        use std::os::unix::process::CommandExt as _;

        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg(format!("cat <&{target}"))
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        // SAFETY: dup2 only, between fork and exec. Registered before the seal
        // so the descriptor exists by the time the sweep runs.
        unsafe {
            cmd.pre_exec(move || {
                if libc::dup2(source, target) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        seal(&mut cmd);
        let out = cmd.output().expect("spawn /bin/sh");
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    }

    #[test]
    fn an_inherited_descriptor_does_not_reach_the_child() {
        let file = secret_file();

        // Baseline: without the seal the descriptor is readable. If this stops
        // holding, the assertion below is proving nothing.
        let unsealed = leak(&file);
        assert!(
            read_through_fd(unsealed.as_raw_fd(), false, false).contains(SECRET),
            "the leak this test guards against no longer reproduces unsealed"
        );

        let sealed_fd = leak(&file);
        let sealed = read_through_fd(sealed_fd.as_raw_fd(), false, true);
        assert!(
            !sealed.contains(SECRET),
            "a descriptor the caller left open reached the child: {sealed}"
        );
    }

    #[test]
    fn a_kept_descriptor_still_reaches_the_child() {
        // The Linux bubblewrap path hands the re-entry helper two pipes on
        // purpose. Sealing must not take those away.
        let file = secret_file();
        let kept = leak(&file);
        let fd = kept.as_raw_fd();

        let got = read_through_fd(fd, true, true);
        assert!(
            got.contains(SECRET),
            "an explicitly kept descriptor must survive exec: {got}"
        );
    }

    #[test]
    fn stdio_survives_sealing() {
        // std dup2s the stdio pipes into 0/1/2 before pre_exec hooks run, so
        // sealing 3.. must leave them alone. A regression here looks like the
        // agent losing its terminal.
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("echo out; echo err >&2; cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        seal_inherited_fds(&mut cmd, Vec::new());
        let mut child = cmd.spawn().expect("spawn");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"echoed\n")
            .expect("write stdin");
        let out = child.wait_with_output().expect("wait");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "out\nechoed\n");
        assert_eq!(String::from_utf8_lossy(&out.stderr), "err\n");
    }

    #[test]
    fn a_failed_exec_is_still_reported() {
        // Sealing sets FD_CLOEXEC rather than calling close(2) precisely so
        // std's exec-failure pipe keeps working. Closing it would make this
        // spawn return Ok for a binary that does not exist.
        let mut cmd = Command::new("/nonexistent/cplt-seal-test");
        seal_inherited_fds(&mut cmd, Vec::new());
        assert!(
            cmd.output().is_err(),
            "a failed execve must still surface as a spawn error"
        );
    }

    /// GHSA-c47q-c3c8-7wrf: the audit's settle probe is the one descriptor the
    /// session is *meant* to inherit, and the seal is the single place that can
    /// take it away. Sealing it is silent — the read end sees EOF immediately
    /// and every session reports itself settled — so the exemption needs a test
    /// that fails when it stops working, not a comment.
    ///
    /// The probe is published to a process-global, which `seal_inherited_fds`
    /// reads once, in the parent, on the way in. Store and retract around that
    /// call alone: the audit's own tests arm real probes in this same binary,
    /// and a wider window would trade one flake for another.
    #[test]
    fn the_settle_probe_survives_sealing() {
        use std::sync::atomic::Ordering;

        // Not fd 3: the other tests here assert on 3, and the exemption is a
        // global they would see.
        const PROBE: RawFd = 9;

        let file = secret_file();
        let held = leak(&file);
        let got = read_through_fd_at(held.as_raw_fd(), PROBE, |cmd| {
            crate::audit::SETTLE_PROBE_FD.store(PROBE, Ordering::Relaxed);
            seal_inherited_fds(cmd, Vec::new());
            crate::audit::SETTLE_PROBE_FD.store(-1, Ordering::Relaxed);
        });

        assert!(
            got.contains(SECRET),
            "the settle probe was sealed shut, so every session would report \
             itself settled (GHSA-c47q-c3c8-7wrf): {got}"
        );
    }

    /// The seal must not cost more because the host raised `RLIMIT_NOFILE`.
    ///
    /// `getdtablesize()` is the soft limit, and a unit with
    /// `LimitNOFILE=infinity` makes that 1073741816 — roughly a billion `fcntl`
    /// calls between fork and exec, pinning a core with no output, no timeout
    /// and nothing on screen after "Starting <agent> in sandbox…" (#525).
    ///
    /// Measured rather than compared against a constant: the property is the
    /// scaling, and the absolute numbers belong to whatever host runs this.
    ///
    /// Linux only. Darwin clamps `getdtablesize()` to `kern.maxfilesperproc`
    /// (61440 by default), so the ceiling cannot follow the limit up there and
    /// this test would be measuring the clamp instead of the fix.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_seal_does_not_scale_with_rlimit_nofile() {
        use std::time::{Duration, Instant};

        /// The shape this replaced: one `fcntl` per descriptor number, all the
        /// way to the ceiling. Written out here rather than kept in production
        /// so the comparison below has something honest to beat.
        fn sweep_every_number(max: libc::c_int) {
            for fd in 3..max {
                // SAFETY: scalar `fcntl`; an unused descriptor returns EBADF.
                unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
            }
        }

        fn nofile() -> (u64, u64) {
            let mut r = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: `r` is a valid rlimit the kernel fills in.
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut r) },
                0
            );
            (r.rlim_cur, r.rlim_max)
        }

        fn set_nofile(soft: u64, hard: u64) {
            let r = libc::rlimit {
                rlim_cur: soft,
                rlim_max: hard,
            };
            // SAFETY: `r` is a valid rlimit; soft never exceeds hard here.
            assert_eq!(
                unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const r) },
                0,
                "could not set RLIMIT_NOFILE soft={soft}"
            );
        }

        /// Repetitions per measurement. The suite runs in parallel, so a single
        /// sample can be a scheduling artefact; the minimum of a few is not.
        const REPS: u32 = 5;

        /// Fastest of `reps`: noise only ever adds time, so the minimum is the
        /// closest this gets to the cost itself.
        fn fastest(reps: u32, mut f: impl FnMut()) -> Duration {
            (0..reps)
                .map(|_| {
                    let start = Instant::now();
                    f();
                    start.elapsed()
                })
                .min()
                .expect("at least one rep")
        }

        /// What the sweep costs, and what bound it used, at one soft limit.
        fn measure(soft: u64, hard: u64) -> (libc::c_int, libc::c_int, Duration, Duration) {
            set_nofile(soft, hard);
            // SAFETY: no arguments, no memory, no failure mode.
            let table = unsafe { libc::getdtablesize() };
            let ceiling = fd_sweep_ceiling();
            (
                table,
                ceiling,
                fastest(REPS, || sweep_every_number(table)),
                fastest(REPS, || seal_fds(ceiling, &[])),
            )
        }

        let (original, hard) = nofile();
        // 1024 rather than something closer to `high`: GitHub's Linux runners
        // cap the hard limit at 65536, and the premise below needs the two
        // limits to be far enough apart to tell scaling from noise.
        let low = 1024;
        let high = hard.min(1 << 20);

        let (table_low, ceiling_low, old_low, new_low) = measure(low, hard);
        let (table_high, ceiling_high, old_high, new_high) = measure(high, hard);
        set_nofile(original, hard);

        let report = format!(
            "soft {low} → {high} (hard {hard}): table {table_low} → {table_high}, \
             ceiling {ceiling_low} → {ceiling_high}, old sweep {old_low:?} → {old_high:?}, \
             seal {new_low:?} → {new_high:?}"
        );

        // Premises. Without both of these the comparison proves nothing: the
        // limit has to actually move the old bound, and moving it has to
        // actually cost time.
        assert!(
            table_high >= table_low * 16,
            "this host will not raise RLIMIT_NOFILE far enough to demonstrate \
             anything — {report}"
        );
        assert!(
            old_high >= old_low * 8,
            "the sweep this replaced did not visibly scale — {report}"
        );

        // Against the limit-derived bound, not against `ceiling_low`: the suite
        // runs in parallel and other tests open and close descriptors between
        // the two measurements, so the ceiling drifts by a few either way. What
        // must not happen is it tracking the limit.
        assert!(
            i64::from(ceiling_high) * 16 <= i64::from(table_high),
            "the seal's ceiling still follows RLIMIT_NOFILE — {report}"
        );
        assert!(
            new_high <= new_low * 4 + Duration::from_millis(1),
            "the seal still costs more at a higher RLIMIT_NOFILE — {report}"
        );
        assert!(
            new_high * 20 <= old_high,
            "the seal is no cheaper than the sweep it replaced — {report}"
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod bwrap_policy_transfer_tests {
    use super::*;

    fn pipe_with_small_capacity() -> (i32, i32, usize) {
        let mut fds = [0i32; 2];
        assert_eq!(
            unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) },
            0,
            "pipe2"
        );
        let (read_fd, write_fd) = (fds[0], fds[1]);
        let _ = unsafe { libc::fcntl(write_fd, libc::F_SETPIPE_SZ, 4096) };
        let cap = unsafe { libc::fcntl(write_fd, libc::F_GETPIPE_SZ) };
        let cap = if cap > 0 { cap as usize } else { 4096 };
        (read_fd, write_fd, cap)
    }

    #[test]
    fn large_policy_transfer_times_out_without_a_reader() {
        let (read_fd, write_fd, cap) = pipe_with_small_capacity();
        let payload = vec![b'x'; cap * 4];
        let start = std::time::Instant::now();
        let result = transfer_policy_bytes(write_fd, &payload, 150);
        let elapsed = start.elapsed();
        unsafe {
            libc::close(write_fd);
            libc::close(read_fd);
        }

        assert_eq!(result, Err(PolicyTransferError::TimedOut));
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "transfer should fail quickly instead of hanging; elapsed={elapsed:?}"
        );
    }

    #[test]
    fn large_policy_transfer_succeeds_when_reader_drains_pipe() {
        let (read_fd, write_fd, cap) = pipe_with_small_capacity();
        let payload = vec![b'y'; cap * 8 + 123];
        let expected = payload.len();

        let reader = std::thread::spawn(move || {
            let mut total = 0usize;
            let mut buf = [0u8; 2048];
            loop {
                let n = unsafe { libc::read(read_fd, buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 {
                    if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    unsafe {
                        libc::close(read_fd);
                    }
                    panic!("read failed");
                }
                if n == 0 {
                    break;
                }
                #[allow(clippy::cast_sign_loss)]
                {
                    total += n as usize;
                }
            }
            unsafe {
                libc::close(read_fd);
            }
            total
        });

        let result = transfer_policy_bytes(write_fd, &payload, 3_000);
        unsafe {
            libc::close(write_fd);
        }
        let drained = reader.join().expect("reader thread");

        assert_eq!(result, Ok(()));
        assert_eq!(drained, expected);
    }
}

#[cfg(test)]
mod which_real_gh_tests {
    use super::which_real_gh_in;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    fn exe(dir: &std::path::Path) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let p = dir.join("gh");
        std::fs::write(&p, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn shim_resolves_or_is_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        let shim = exe(&tmp.path().join("mise/shims"));
        let real = exe(&tmp.path().join("brew/bin"));
        let path = std::env::join_paths([shim.parent().unwrap(), real.parent().unwrap()]).unwrap();

        assert_eq!(which_real_gh_in(&path, |_| None), Some(real.clone()));
        let behind = PathBuf::from("/x/installs/gh/1/bin/gh");
        assert_eq!(
            which_real_gh_in(&path, |_| Some(behind.clone())),
            Some(behind)
        );

        let only_real = std::env::join_paths([real.parent().unwrap()]).unwrap();
        assert_eq!(
            which_real_gh_in(&only_real, |_| panic!("not a shim")),
            Some(real)
        );
    }
}

#[cfg(test)]
mod token_file_tests {
    use super::{GH_TOKEN_DIR_ENV, apply_token_files, write_token_files};
    use std::os::unix::fs::PermissionsExt;

    fn dir_env(cmd: &std::process::Command) -> Option<std::ffi::OsString> {
        cmd.get_envs()
            .find(|(k, _)| *k == GH_TOKEN_DIR_ENV)
            .and_then(|(_, v)| v.map(std::ffi::OsStr::to_os_string))
    }

    #[test]
    #[allow(clippy::disallowed_methods)] // inert Command, never spawned
    fn token_dir_env_only_set_when_write_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let mut cmd = std::process::Command::new("true");
        apply_token_files(&mut cmd, dir.path(), &[".gh-token"], "tok", true);
        assert_eq!(dir_env(&cmd), Some(dir.path().as_os_str().to_owned()));

        std::fs::create_dir_all(dir.path().join(".gh-exec-token/x")).unwrap();
        let mut cmd = std::process::Command::new("true");
        apply_token_files(&mut cmd, dir.path(), &[".gh-exec-token"], "tok", true);
        assert_eq!(dir_env(&cmd), None);
    }

    #[test]
    fn writes_all_token_files_0600() {
        let dir = tempfile::tempdir().unwrap();
        write_token_files(dir.path(), &[".gh-token", ".gh-exec-token"], "tok").unwrap();
        for n in [".gh-token", ".gh-exec-token"] {
            let p = dir.path().join(n);
            assert_eq!(std::fs::read_to_string(&p).unwrap(), "tok");
            assert_eq!(p.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            2,
            "no temp left"
        );
    }

    /// #1078: an injected failure on the second file must fail the call and
    /// leave no token file and no temp file behind.
    #[test]
    fn write_error_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        // A non-empty directory at the final name makes the rename fail.
        std::fs::create_dir_all(dir.path().join(".gh-exec-token/x")).unwrap();
        assert!(write_token_files(dir.path(), &[".gh-token", ".gh-exec-token"], "tok").is_err());
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from(".gh-exec-token")]);
    }

    /// The bubblewrap fallback configures twice with one scratch dir: a failed
    /// second setup must remove the caches the first one wrote, and unset the env.
    #[test]
    #[allow(clippy::disallowed_methods)] // inert Command, never spawned
    fn failed_rewrite_removes_earlier_caches() {
        let dir = tempfile::tempdir().unwrap();
        let names = [".gh-token", ".gh-exec-token"];
        for n in names {
            std::fs::write(dir.path().join(n), "old").unwrap();
        }
        // A taken temp name makes the first write fail.
        std::fs::write(dir.path().join(super::token_tmp_name(names[0])), "").unwrap();
        let mut cmd = std::process::Command::new("true");
        apply_token_files(&mut cmd, dir.path(), &names, "tok", true);
        assert_eq!(dir_env(&cmd), None);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

        // A successful second setup replaces the first cleanly.
        for n in names {
            std::fs::write(dir.path().join(n), "old").unwrap();
        }
        write_token_files(dir.path(), &names, "tok").unwrap();
        for n in names {
            assert_eq!(std::fs::read_to_string(dir.path().join(n)).unwrap(), "tok");
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }
}

#[cfg(test)]
mod browser_env_tests {
    use super::default_browser_env;
    use std::path::Path;
    use std::process::Command;

    /// `None`: untouched; `Some("")`: removed; else the value.
    fn env(cmd: &Command, k: &str) -> Option<String> {
        cmd.get_envs()
            .find(|(n, _)| *n == k)
            .map(|(_, v)| v.map_or(String::new(), |v| v.to_string_lossy().into_owned()))
    }

    fn run(cmd: &mut Command, parent: &[(&str, &str)], inherit: bool) {
        let lookup = |k: &str| {
            parent
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| (*v).to_string())
        };
        default_browser_env(cmd, Path::new("/s/open"), &lookup, inherit);
    }

    #[test]
    #[allow(clippy::disallowed_methods)] // inert Command, never spawned
    fn defaults_only_when_neither_is_chosen() {
        let mut c = Command::new("x");
        run(&mut c, &[], false);
        assert_eq!(env(&c, "BROWSER").as_deref(), Some("/s/open"));
        assert_eq!(env(&c, "GH_BROWSER").as_deref(), Some("/s/open"));

        // Sanitized mode: the parent's BROWSER is not the child's.
        let mut c = Command::new("x");
        run(&mut c, &[("BROWSER", "firefox")], false);
        assert_eq!(env(&c, "BROWSER").as_deref(), Some("/s/open"));
    }

    /// `--pass-env BROWSER`: gh must fall back to it, so no GH_BROWSER.
    #[test]
    #[allow(clippy::disallowed_methods)] // inert Command, never spawned
    fn pass_env_browser_is_kept_and_gh_browser_not_set() {
        let mut c = Command::new("x");
        c.env("BROWSER", "firefox");
        run(&mut c, &[], false);
        assert_eq!(env(&c, "BROWSER").as_deref(), Some("firefox"));
        assert_eq!(env(&c, "GH_BROWSER"), None);
    }

    /// `--inherit-env`: a BROWSER or GH_BROWSER the parent has is the session's.
    #[test]
    #[allow(clippy::disallowed_methods)] // inert Command, never spawned
    fn inherited_choice_is_not_overwritten() {
        for k in ["BROWSER", "GH_BROWSER"] {
            let mut c = Command::new("x");
            run(&mut c, &[(k, "firefox")], true);
            assert_eq!(env(&c, "BROWSER"), None, "{k}");
            assert_eq!(env(&c, "GH_BROWSER"), None, "{k}");
        }
    }

    /// `[deny].env = ["BROWSER"]` stays removed.
    #[test]
    #[allow(clippy::disallowed_methods)] // inert Command, never spawned
    fn explicit_removal_stays_removed() {
        let mut c = Command::new("x");
        c.env_remove("BROWSER");
        run(&mut c, &[("BROWSER", "firefox")], true);
        assert_eq!(env(&c, "BROWSER").as_deref(), Some(""));
        assert_eq!(env(&c, "GH_BROWSER"), None);
    }
}
