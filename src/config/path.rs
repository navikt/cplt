//! Config file path resolution.

use std::path::{Component, Path, PathBuf};

use super::error::ConfigError;
use super::types::{CONFIG_DIR, CONFIG_FILE};

/// Return the config file path: `CPLT_CONFIG` when set, else `config.toml`
/// in [`config_dir`].
pub fn config_path() -> Option<PathBuf> {
    if let Ok(custom) = std::env::var("CPLT_CONFIG") {
        return Some(expand_tilde(&custom));
    }
    config_dir().map(|d| d.join(CONFIG_FILE))
}

/// Return the cplt config directory: the parent of `CPLT_CONFIG` when set,
/// else `$XDG_CONFIG_HOME/cplt` when it already holds `config.toml` or
/// `trust/` (#851), else `~/.config/cplt`.
///
/// The XDG root is never used when it is unusable for the sandbox profile or
/// lies inside a grant (see [`xdg_config_root`]).
pub fn config_dir() -> Option<PathBuf> {
    if let Ok(custom) = std::env::var("CPLT_CONFIG") {
        // If custom config path is set, use its parent directory
        return expand_tilde(&custom)
            .parent()
            .map(std::path::Path::to_path_buf);
    }
    let home = PathBuf::from(std::env::var("HOME").ok()?);
    let legacy = home.join(CONFIG_DIR);
    Some(
        xdg_config_root(&home)
            .filter(|x| x.join(CONFIG_FILE).exists() || x.join("trust").exists())
            .unwrap_or(legacy),
    )
}

/// Every directory approvals (`trust/`, `local/`) are read from, the one
/// [`config_dir`] resolves to first. Writes go to the first only. With
/// `CPLT_CONFIG` set that is its parent alone, as before #851.
#[must_use]
pub fn approval_dirs() -> Vec<PathBuf> {
    let Some(first) = config_dir() else {
        return Vec::new();
    };
    let mut dirs = vec![first];
    if std::env::var_os("CPLT_CONFIG").is_none()
        && let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
    {
        for d in [Some(home.join(CONFIG_DIR)), xdg_config_root(&home)]
            .into_iter()
            .flatten()
        {
            if !dirs.contains(&d) {
                dirs.push(d);
            }
        }
    }
    dirs
}

/// `name` under the first of [`approval_dirs`] that has it, joined below
/// `sub`; the write location when none does.
#[must_use]
pub fn approval_file(sub: &str, name: &str) -> Option<PathBuf> {
    let dirs = approval_dirs();
    let write = dirs.first()?.join(sub).join(name);
    Some(
        dirs.iter()
            .map(|d| d.join(sub).join(name))
            .find(|p| p.symlink_metadata().is_ok())
            .unwrap_or(write),
    )
}

/// [`approval_file`] that tells a confirmed absence from a failed lookup:
/// `Ok(None)` only when no root has the file and every lookup said "not
/// found". For callers that must not treat an unreadable root as empty, such
/// as `cplt trust revoke` deciding whether a record can be dropped.
pub fn find_approval_file(sub: &str, name: &str) -> std::io::Result<Option<PathBuf>> {
    find_in_dirs(&approval_dirs(), sub, name)
}

fn find_in_dirs(dirs: &[PathBuf], sub: &str, name: &str) -> std::io::Result<Option<PathBuf>> {
    // No root to look in (neither HOME nor CPLT_CONFIG): nothing was confirmed.
    if dirs.is_empty() {
        return Err(std::io::Error::other(
            "no cplt config directory: set HOME or CPLT_CONFIG",
        ));
    }
    for d in dirs {
        let p = d.join(sub).join(name);
        match p.symlink_metadata() {
            Ok(_) => return Ok(Some(p)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            // A component that is a file, not a directory: nothing can be there.
            Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

#[cfg(test)]
mod find_tests {
    use super::find_in_dirs;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn an_unreadable_root_is_an_error_not_a_miss() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        std::fs::create_dir_all(a.join("local")).unwrap();
        std::fs::create_dir_all(b.join("local")).unwrap();
        assert!(
            find_in_dirs(&[], "local", "x.toml").is_err(),
            "no roots is not a miss"
        );
        let dirs = [a.clone(), b.clone()];
        assert_eq!(find_in_dirs(&dirs, "local", "x.toml").unwrap(), None);
        std::fs::write(b.join("local/x.toml"), "").unwrap();
        assert_eq!(
            find_in_dirs(&dirs, "local", "x.toml").unwrap(),
            Some(b.join("local/x.toml"))
        );
        std::fs::set_permissions(b.join("local"), std::fs::Permissions::from_mode(0o000)).unwrap();
        let r = find_in_dirs(&dirs, "local", "x.toml");
        std::fs::set_permissions(b.join("local"), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            r.is_err(),
            "an unreadable root must not read as absent: {r:?}"
        );
    }
}

/// `$XDG_CONFIG_HOME/cplt` as a candidate for config and approvals: `None`
/// when state is not moved, the path is unsafe for the profile, this process
/// pinned state out of a grant, or an earlier launch did (the
/// [`crate::sandbox::XDG_PINNED_MARKER`] in `~/.config/cplt`). The persisted
/// pin matters: while the XDG root lay inside a grant the agent could write
/// it, so nothing found there afterwards is trusted.
#[must_use]
pub fn xdg_config_root(home: &Path) -> Option<PathBuf> {
    use crate::sandbox as policy;
    if policy::cplt_state_dir(home) == home.join(CONFIG_DIR)
        || home
            .join(CONFIG_DIR)
            .join(policy::XDG_PINNED_MARKER)
            .symlink_metadata()
            .is_ok()
    {
        return None;
    }
    policy::xdg_state_dir(home)
}

/// Generate a default config file with comments explaining each option.
pub fn default_config_contents() -> String {
    r#"# cplt configuration
#
# This file configures default behavior for cplt.
# CLI flags always override these settings.
# Location: ~/.config/cplt/config.toml
# Override: CPLT_CONFIG=/path/to/config.toml

# ─── Proxy ───────────────────────────────────────────────────
# CONNECT proxy that logs and filters outbound HTTPS connections.
# Enabled by default. HTTP_PROXY/HTTPS_PROXY and NODE_USE_ENV_PROXY=1 are
# injected so all traffic (Copilot, gh, curl) routes through the proxy.
# The proxy enforces the same port policy as the sandbox (443 + allow-port).
# Disable with --no-proxy or set enabled = false below.
[proxy]
# enabled = true
# Force all egress through the proxy: makes the proxy mandatory and restricts
# kernel-level egress to the proxy port only (no direct *:443). Fails closed.
# If the proxy cannot start, the agent is not launched. A tool that ignores
# HTTPS_PROXY cannot connect; on Linux DNS and UDP are blocked too.
# On for new configs; without this line the default is false. Turn it off for
# one run with --no-proxy-forced. See docs/known-impacts.md.
forced = true
# Give the agent a placeholder GitHub token; the proxy puts the real one back
# for api.github.com, github.com, uploads.github.com and *.githubcopilot.com
# only. Refuses the launch, saying what to fix, if setup fails. On in configs
# written by `cplt config init`; without the key it is off (#820). Set it to
# false if a tool inside the sandbox sends the token elsewhere (GitHub
# Packages, ghcr.io, GitHub Enterprise): those hosts get the placeholder.
inject_github_token = true
# port = 0  # 0 = OS-assigned ephemeral port (avoids conflicts, default)
# blocked_domains = "~/.config/cplt/blocked-domains.txt"
# allowed_domains = "~/.config/cplt/allowed-domains.txt"
# Fail-closed networking (opt-in, default: false). When true, egress is
# restricted to the agent's built-in default allowlist (GitHub Copilot infra +
# package registries for Copilot) merged with allowed_domains above; every other
# domain is blocked. Override for a single run with --allow-all-domains.
# default_allowlist = false
# log_file = "~/.config/cplt/proxy.log"
# Stderr verbosity: "none", "error", "blocked", or "all". Unset defaults to
# "blocked" with an allowlist, "none" otherwise. Explicit "none" stays silent.
# The log_file always records everything regardless of this setting.
# log_level = "none"
# Domains allowed to resolve to private/internal IPs (bypasses DNS-rebinding block).
# Use for corporate internal services, e.g. MCP servers on your company's intranet.
# Suffix matching: "intern.nav.no" covers all its subdomains.
# allow_private_domains = ["intern.nav.no"]
# Upstream (corporate) proxy to forward CONNECT tunnels through. When set, cplt
# keeps enforcing ALL of its domain filtering, logging, and port checks first,
# then forwards approved tunnels to this proxy instead of connecting directly.
# Optional basic auth: "http://user:pass@host:8080". Only the http scheme is supported.
# upstream = "http://corporate-proxy.example.com:8080"
# Hosts that BYPASS the upstream proxy and are connected to directly (like
# NO_PROXY). Only meaningful together with `upstream`. Suffix matching:
# "example.com" covers all its subdomains. The ambient NO_PROXY/no_proxy env var
# is merged in automatically. All of cplt's domain/port/SSRF filtering still
# applies. A listed host is just connected directly instead of forwarded.
# upstream_no_proxy = ["internal.example.com"]
#
# Subscribable blocklists. GLOBAL-only, tighten-only, opt-in. No
# subscription is enabled by default, so leaving this unset keeps today's
# behavior. Cached lists are UNIONed into the effective blocklist (they can only
# ADD blocks). Fetch with `cplt update-lists`. A fetch/verify failure falls back
# to the last-good cache (fail-open); an entry may pin a sha256 (recommended),
# and a hash mismatch rejects the update with a tamper warning.
# [proxy.subscriptions]
# refresh = "manual"   # "manual" (default), "daily", or "weekly"
# blocklists = [
#     # cplt-maintained default blocklist (opt-in, add it yourself):
#     "https://raw.githubusercontent.com/navikt/cplt/main/blocked-domains.txt",
#     # Pin a sha256 to reject tampered downloads:
#     # { url = "https://example.com/blocklist.txt", sha256 = "<64-hex>" },
# ]

# ─── Allowed paths ──────────────────────────────────────────
# Additional paths the sandboxed process may access.
# These are merged with any --allow-read / --allow-write CLI flags.
# Tilde (~/) is expanded to $HOME.
# Relative paths are resolved from this config file's directory.
[allow]
# read = [
#     "~/some/reference/docs",
# ]
# write = []
#
# DANGEROUS: trees the agent may execute binaries from, e.g. a relocated
# Homebrew prefix. Read + execute, never write. A grant naming an unsafe root
# (/, /tmp, $HOME and its parents, the platform system dirs), or overlapping a
# writable tree, is refused at startup: writable + executable is a binary-drop
# path.
# exec = [
#     "~/.linuxbrew",
# ]
#
# Additional outbound TCP ports beyond 443.
# Use for external services.
# ports = [8080]
#
# Localhost ports to allow (localhost is blocked by default).
# Use for MCP servers, dev servers, or local APIs.
# localhost = [3000, 8080]
#
# Unix socket paths to allow access to.
# socket = [
#     "/var/run/docker.sock",
#     "~/.codex/codex-lsp/daemon/daemon.sock",
# ]

# ─── Denied paths ───────────────────────────────────────────
# Additional paths to explicitly block (overrides allows).
# Merged with any --deny-path CLI flags.
# WARNING: paths that cannot be resolved will cause a startup error
# (silently dropping deny rules is a security risk).
[deny]
# paths = [
#     "~/.config/gcloud",
#     "~/.config/op",
# ]

# ─── Sandbox behavior ───────────────────────────────────────
[sandbox]
# Preferred AI coding agent. Auto-detected from PATH if not set.
# Supported: copilot, opencode, antigravity, pi, claude, goose, dsh, shell
# agent = "copilot"
#
# Named policy preset. Sets a baseline for the five sandbox toggles below
# (allow_localhost_any, allow_env_files, allow_tmp_exec, allow_docker,
# allow_lifecycle_scripts). Individual keys still override the preset.
#   strict      = all five off (deny-default)
#   standard    = current defaults (all five off, scratch dir stays on)
#   permissive  = localhost + tmp exec + lifecycle scripts on
#   full-trust  = all five on
# Omit for "standard" (a no-op baseline). E.g. permissive but keep tmp exec off:
#   preset = "permissive"
#   allow_tmp_exec = false
# preset = "standard"
#
# Linux: refuse to launch when a deny.paths entry cannot be enforced (no usable
# bubblewrap, or a path under /proc, /dev, /sys or /tmp), or when Landlock is
# below ABI v4 and no proxy is on. A missing deny path only warns. On for new
# configs; without this line cplt warns and launches. false = warn and launch.
refuse_unenforced = true
#
# Copilot: deny writes to ~/.copilot/agents/ and permissions-config.json, which
# a later host session loads (#906). Saving a tool approval inside cplt then
# fails; do it from a host shell. Off for new configs; without this line the
# default is true (writable).
allow_copilot_host_persistence = false
#
# Linux: when an agent's host-persistence directory (~/.copilot/agents/, Pi's
# extensions/) does not exist yet, mount an empty read-only directory there so
# the agent cannot create it. The agent sees an empty directory. On for new
# configs; without this line a missing directory is left creatable.
mask_missing_deny_paths = true
#
# Run sandbox-exec validation test on every launch (default: true).
# Disable to save ~200ms startup if you trust your config.
# validate = true
#
# Write the per-session agent-facing sandbox brief to the scratch dir as
# CPLT_BRIEF.md, and load it into Copilot and OpenCode as instructions. Never
# touches the project directory. On for new configs; without this line the
# default is false.
brief = true
#
# OpenCode: route a GitHub MCP entry (api.githubcopilot.com/mcp) through a
# host-side read-only proxy holding your gh login (default: true).
# github_mcp_proxy = true
#
# Run local MCP servers that have a broker spec in ~/.config/cplt/mcp/ on the
# host behind cplt's tool policy (default: true; macOS only).
# mcp_broker = true
#
# Strip vendor auth headers (x-honeycomb-team, api-key, x-api-key, dd-api-key)
# from OTEL_EXPORTER_OTLP_*HEADERS, like Authorization; --pass-env keeps the
# raw value. On for new configs; without this line the default is false.
strip_otlp_vendor_auth = true
#
# EXPERIMENTAL (unstable, may be removed): also inject the managed cplt sandbox
# block into the project's AGENTS.md on every launch (default: false). Requires
# brief = true, and writes into your repo — review and commit it yourself.
# agents_md = false
#
# Allow Copilot to read .env files and private keys (.pem, .key)
# in the project directory. Blocked by default, because these often contain
# secrets that a rogue agent could exfiltrate via HTTPS.
# allow_env_files = false
#
# Allow npm/yarn/pnpm lifecycle scripts (postinstall hooks) to run.
# Blocked by default. Supply chain attacks (e.g. axios March 2026)
# use postinstall hooks to execute malicious payloads.
# allow_lifecycle_scripts = false
#
# DANGEROUS: Allow GPG commit/tag signing inside the sandbox.
# Exposes the GPG agent socket so gpg can request signatures.
# Private keys stay protected. Only the public keyring and agent
# socket are reachable. A compromised process cannot extract the key,
# but it CAN request arbitrary signatures while the session is active.
# allow_gpg_signing = false
#
# Deny the macOS clipboard (com.apple.pasteboard) to the agent, so `pbpaste`
# cannot read whatever you last copied. On by default; no effect on Linux.
# Override for a single run with --allow-clipboard.
# deny_clipboard = true
#
# Allow JVM Attach API unix sockets in /tmp.
# Needed for JVM testing frameworks that use runtime self-attach:
# MockK inline mocking, Mockito inline agents, ByteBuddy, JMX tools.
# Only allows sockets matching /tmp/.java_pid<PID>. The SSH agent and
# all other unix sockets in /tmp stay blocked.
# Enable this if you work with Kotlin/Java projects that use inline mocking.
# allow_jvm_attach = false
#
# Allow MSBuild worker-node unix sockets in /tmp.
# Needed for `dotnet build`, which forks worker nodes that communicate with
# the client over a Unix domain socket at /tmp/MSBuild<PID>.
# This does NOT allow the persistent MSBuild Server (MSBuildServer-<hash>),
# which stays blocked. cplt also disables reuse of that server via
# DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER=1. The SSH agent and all other unix
# sockets in /tmp stay blocked.
# Enable this if you work with .NET/MSBuild projects.
# allow_msbuild = false
#
# DANGEROUS: Allow Docker/Colima/OrbStack access inside the sandbox.
# Exposes ~/.docker config (read-only) and Docker daemon unix sockets.
# WARNING: Docker container volumes can mount any host path, completely
# bypassing sandbox filesystem restrictions. Only enable if you trust
# the agent's container usage.
# allow_docker = false
#
# Allow outbound TCP to localhost on ALL ports.
# Needed for build tools like Turbopack (Next.js), Vite, and esbuild
# that spawn workers communicating via TCP on random localhost ports.
# allow_localhost_any = false
#
# Extra environment variables to pass through to the sandbox.
# By default, only a safe allowlist is passed (PATH, HOME, TERM, etc.)
# and cloud credentials are stripped. Use this for tool-specific vars.
# pass_env = ["MY_API_KEY", "CUSTOM_TOOL_CONFIG"]
#
# DANGEROUS: Inherit ALL environment variables (disables sanitization).
# Cloud credentials, npm tokens, database URLs, etc. will be visible.
# inherit_env = false
#
# Enable per-session scratch directory for TMPDIR redirect (default: true).
# Creates ~/.cache/cplt/tmp/{session}/ (Linux) or
# ~/Library/Caches/cplt/tmp/{session}/ (macOS) with write+exec permissions
# so tools like `go test`, `mise` inline tasks, and `node-gyp` can work.
# Cleaned up automatically on exit.
# scratch_dir = true
#
# Print the post-session project-change and network audit reports (default: true). After the
# sandboxed agent exits, cplt diffs the working tree against a pinned baseline
# commit captured before the run and prints the net file changes to stderr,
# flagging sensitive paths (CI/CD, Dockerfiles, lockfiles, scripts, .env, etc.).
# Measured outside the sandbox, so it is not affected by commits/resets inside
# the session. The network report describes bounded proxy CONNECT evidence.
# Both reports are suppressed by quiet or --no-audit.
# audit = true
#
# Linux only: wrap the sandbox in Bubblewrap namespaces for defense-in-depth
# (PID/IPC/UTS/cgroup/user namespaces plus a private /tmp). The host network
# is shared so the filtering proxy keeps working. Unset = auto-detect: uses
# bwrap when installed, falls back to Landlock + seccomp-BPF otherwise.
# Set false to never use bwrap, true to require it (error if missing).
# use_bubblewrap = true
#
# DANGEROUS: Allow process execution from system temp directories.
# Re-enables exec from /tmp (Linux) or /private/tmp, /private/var/folders (macOS).
# Prefer scratch_dir which creates a controlled executable temp dir.
# allow_tmp_exec = false
#
# Allow process execution from specific ~/Library/Caches subdirectories.
# By default, exec is blocked from ~/Library/Caches to prevent binary-drop
# staging attacks. Use this to unblock specific tools that store and run
# executables there, such as Playwright browsers or pnpm dlx cached packages.
# Example: allow_cache_exec = ["ms-playwright"]
# allow_cache_exec = []
#
# DANGEROUS: Allow process execution from ALL ~/Library/Caches subdirectories.
# Much broader than allow_cache_exec. Prefer specifying exact subdirs.
# allow_cache_exec_any = false
#
# DANGEROUS: Let the agent launch ANY application outside the sandbox.
# Needed for OAuth code flows (MCP servers, Antigravity, gh auth login), but the
# grant is Launch Services, not a browser: launchd starts the target outside the
# Seatbelt profile, so `open -a Terminal script.sh` escapes. It cannot be
# narrowed to URLs. Turn it on only while a sign-in prompt is on screen.
# allow_browser = false
#
# Drop the macOS Keychain grant for runs where the agent has a credential it
# can reach without it (a token in the environment, gh's token for Copilot, or
# Antigravity's own fallback token file). The grant cannot be narrowed to one
# item, so it otherwise reaches every keychain entry the agent can unlock.
# Unset: on for Copilot (grant kept if `gh auth token` fails) and Claude (grant
# kept without CLAUDE_CODE_OAUTH_TOKEN), off for others.
# false keeps the grant for every agent; true also tries Antigravity.
# keychain_substitute = false
#
# DANGEROUS: Let the agent read ~/.npmrc, ~/.gradle/gradle.properties and
# ~/.m2/settings.xml, read-only. A JVM or Node build that pulls from an
# authenticated registry (GitHub Packages, Nexus) fails at dependency
# resolution without them, even with the network open. The whole file is
# exposed: every registry token in it, not just the one the project uses.
# A --deny-path / deny.paths entry covering one of them still wins.
# allow_build_credentials = false
#
# Give sub-agents a place to create Git worktrees: read, write and execute on a
# cplt-owned directory for this repository only (~/.cplt-worktrees/<id>),
# exported as CPLT_WORKTREE_ROOT. Worktrees and branches there persist after the
# session; cplt never removes them. On Linux it needs bubblewrap 0.8 or later.
# Global or local config only.
# allow_git_worktrees = false
#
# Linux: let the agent write .git/config (in-session `git config`, `git remote`).
# A written .git/config can set core.hooksPath or core.fsmonitor, which run
# unsandboxed on your next git command. Off for new configs: .git/config is
# bound read-only, and the launch refuses without bubblewrap. Without this line
# it stays writable. macOS always denies the write.
allow_git_config_write = false
#
# Suppress the startup configuration summary and non-essential messages.
# Errors and warnings are always shown. Useful once you've reviewed the
# sandbox settings and don't need to see them every time.
# Override with --no-quiet for a single run.
# quiet = false

# ── gh CLI proxy ────────────────────────────────────────────────────────────
# Intercepts `gh` commands and enforces a command-level policy.
# [gh_guard]
# enabled = true              # enable the proxy (blocks destructive GitHub operations)
# mode = "block"              # "block" | "warn" | "audit"
# scope_check = true          # enforce same-repo check on write commands
# block_auth_token = true     # deny 'gh auth token' exfiltration
# inject_token = false        # no effect on macOS; Linux Copilot may need it
# unknown_command = "block"   # policy for commands not in classification table
# allow_api_write = false     # allow gh api POST/PATCH/PUT to current repo (opt-in)
# allow_pr_merge = false      # allow gh pr merge into ruleset-protected branches (opt-in)
# allow_extensions = []       # gh extensions allowed to run, e.g. ["dash"] (global only)

# ── git guard ───────────────────────────────────────────────────────────────
# Intercepts `git` commands to prevent accidental pushes.
# [git_guard]
# enabled = true              # enable git command interception
# mode = "block"              # "block" | "warn" | "audit"
# prevent_push = true         # block push, request-pull, send-pack
# prevent_force_push = true   # block force push (only when prevent_push = false)
# protect_default_branch_only = true   # only refuse pushes to main/master
#                                      # (false under --preset strict: every push)
# [[git_guard.allow_push]]   # structured push exceptions
# remote = "fork"
# branches = ["agent/*"]
# force = false
"#
    .to_string()
}

/// Expand leading `~/` to `$HOME/`. Only this form is supported.
pub fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    } else if path == "~"
        && let Ok(home) = std::env::var("HOME")
    {
        return PathBuf::from(home);
    }
    PathBuf::from(path)
}

/// Replace the user's home directory prefix with `~` for portable storage.
/// Only collapses exact `$HOME` or `$HOME/...` boundaries (component-aware).
/// Returns the original string unchanged if it doesn't start with `$HOME`.
pub fn collapse_tilde(path: &str) -> String {
    let Ok(home) = std::env::var("HOME") else {
        return path.to_string();
    };
    let home_path = std::path::Path::new(&home);
    let input_path = std::path::Path::new(path);
    if let Ok(rest) = input_path.strip_prefix(home_path) {
        if rest.as_os_str().is_empty() {
            "~".to_string()
        } else {
            format!("~/{}", rest.display())
        }
    } else {
        path.to_string()
    }
}

/// Drop `CurDir` components and collapse separators. Purely lexical: it cannot
/// fail and touches nothing on disk.
///
/// `..` never reaches here — `repo_config::reject_path_traversal` rejects it at
/// parse time — so no `ParentDir` handling is needed. `Path::components` already
/// collapses `a//b` and a trailing `/`, and drops interior `.`; a *leading* `./`
/// is the one it deliberately preserves, hence the filter.
pub(crate) fn lexically_normalized(path: &Path) -> PathBuf {
    path.components()
        .filter(|c| !matches!(c, Component::CurDir))
        .collect()
}

/// Canonicalize as much of `path` as exists, then re-append the rest.
///
/// `Path::canonicalize` is all-or-nothing: one absent component and it fails for
/// the whole path. Falling back to the unresolved path is unsound the moment a
/// symlink sits *above* the absent part — `link/secret` with `link -> real` and
/// no `secret` yet emits a rule naming `link/secret`, which Seatbelt matches
/// against nothing (verified: it blocks reads of neither `link/secret` nor
/// `real/secret`, while a rule naming `real/secret` blocks both).
///
/// Walking up to the deepest existing ancestor resolves that symlink while
/// keeping the not-yet-created tail, so the rule names where the file will
/// actually land. This also covers a canonicalize failure that is not ENOENT —
/// a permission-denied ancestor, or ELOOP — where the unresolved fallback would
/// likewise name a path the kernel never matches.
///
/// A dangling symlink on the way is followed too: `~/.ssh -> ~/dotfiles/ssh`
/// with no `~/dotfiles/ssh` yet would otherwise resolve to `~/.ssh` itself,
/// and a rule naming that matches nothing once the target is created. Loops
/// and long chains stop at the kernel's own `MAXSYMLINKS` (32 on macOS, 40 on
/// Linux), keeping the lexical form from there.
pub fn canonicalize_deepest(path: &Path) -> PathBuf {
    let mut hops = MAXSYMLINKS;
    deepest(&strip_nofollow(path), &mut hops)
}

/// `std::fs::canonicalize`, plus the two macOS spellings `realpath` leaves
/// alone but Seatbelt never matches: a `/.nofollow/` prefix and the
/// `/System/Volumes/Data` firmlink. The single choke point for every path a
/// rule is built from: `--allow-*`/`--deny-path`, user config, repo
/// `.cplt.toml`, `--project-dir`, named roots, the MCP broker's temp paths,
/// and credential-link and overlap checks (via [`canonicalize_deepest`]).
/// Other `fs::canonicalize` calls (HOME, cwd, tests) do not go through it.
/// A rule naming either spelling would otherwise be inert. `/.nofollow` is
/// macOS-only and a bare `/.nofollow` (the root) is refused.
/// A character that must never reach the terminal raw from a repo-controlled
/// string: C0/C1 controls, DEL, and the bidi and zero-width format marks that
/// reorder or hide text.
pub fn is_display_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

pub fn canonicalize_strict(path: &Path) -> std::io::Result<PathBuf> {
    let stripped = strip_nofollow(path);
    // `/.nofollow` alone would become `/`: a spelling that smuggles the root
    // past every "too broad" check made on the string.
    if stripped == Path::new("/") && lexically_normalized(path) != stripped {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "/.nofollow names the filesystem root",
        ));
    }
    std::fs::canonicalize(&stripped).map(|c| firmlink_canonical(&strip_nofollow(&c)))
}

/// `/.nofollow/<x>` names `/<x>` without following a symlink at `<x>`.
/// Callers granting access refuse that case ([`nofollow_names_symlink`]);
/// a deny simply applies to `/<x>`.
pub(crate) fn strip_nofollow(path: &Path) -> PathBuf {
    // Repeated to a fixed point: `/.nofollow/.nofollow/x` is `/x` to the
    // kernel, and stripping once would leave a second prefix for the next
    // caller to peel off after every check on the first result had passed.
    let mut cur = path.to_path_buf();
    while cfg!(target_os = "macos")
        && let Ok(rest) = cur.strip_prefix("/.nofollow")
    {
        cur = Path::new("/").join(rest);
    }
    cur
}

/// True when `path` is spelled `/.nofollow/<x>` and `<x>` is a symlink: the
/// spelling asks for the link itself, which a grant cannot honour.
pub fn nofollow_names_symlink(path: &Path) -> bool {
    cfg!(target_os = "macos")
        && path.starts_with("/.nofollow")
        && std::fs::symlink_metadata(strip_nofollow(path)).is_ok_and(|m| m.file_type().is_symlink())
}

/// The kernel's symlink-hop limit: `MAXSYMLINKS`, 32 on macOS and 40 on Linux.
pub(crate) const MAXSYMLINKS: u32 = if cfg!(target_os = "macos") { 32 } else { 40 };

fn deepest(path: &Path, hops: &mut u32) -> PathBuf {
    let mut tail: Vec<&std::ffi::OsStr> = Vec::new();
    let mut cur = path;
    loop {
        if let Ok(base) = canonicalize_strict(cur) {
            // Only the first missing name can be a dangling link: everything
            // below it sits under a name that does not exist. One `readlink`
            // there, not one per level — each lookup of a missing name under
            // an automounted `/home` costs tens of milliseconds on macOS.
            let link = match tail.split_last() {
                Some((first, rest)) if *hops > 0 => {
                    std::fs::read_link(base.join(first)).ok().map(|l| (l, rest))
                }
                _ => None,
            };
            let Some((link, rest)) = link else {
                return tail.iter().rev().fold(base, |acc, part| acc.join(part));
            };
            *hops -= 1;
            // `..` in the link steps up from the resolved parent, POSIX order,
            // as in `fully_resolved`.
            let mut out = base;
            for c in link.components() {
                match c {
                    Component::ParentDir => {
                        out = deepest(&out, hops);
                        out.pop();
                    }
                    Component::CurDir => {}
                    other => out.push(other),
                }
            }
            let out = rest.iter().rev().fold(out, |acc, part| acc.join(part));
            return deepest(&out, hops);
        }
        // Nothing along the whole path resolved (only reachable if even `/`
        // fails to canonicalize) — keep the lexical form rather than drop it.
        let (Some(parent), Some(name)) = (cur.parent(), cur.file_name()) else {
            return path.to_path_buf();
        };
        tail.push(name);
        cur = parent;
    }
}

/// Resolve a path from a repo `.cplt.toml` into one the sandbox backends can
/// actually enforce: expand a leading `~/`, normalize lexically, anchor a
/// still-relative path to `config_dir` (the directory the `.cplt.toml` came
/// from), then canonicalize as deep as the path exists.
///
/// Every step closes a fail-open. Seatbelt silently accepts a rule it cannot
/// match, so an unenforceable path looks enforced in `--print-profile`:
///
/// | spelling        | emitted verbatim   | enforced by Seatbelt |
/// |-----------------|--------------------|----------------------|
/// | `secrets`       | relative           | no                   |
/// | `./secrets`     | `/repo/./secrets`  | no                   |
/// | `secrets/.`     | `/repo/secrets/.`  | no                   |
/// | `a//b`          | `/repo/a//b`       | no                   |
/// | a symlink       | the link path      | no (SBPL matches the resolved path) |
/// | `link/secret`   | the link path      | no, even though the leaf is absent   |
///
/// Anchoring relative paths is also what the global config already promises for
/// its own entries ("Relative paths are resolved from this config file's
/// directory").
///
/// Repo config is the only source that can deny a path that does not exist yet
/// (macOS starts enforcing once it appears), so neither step may fail the entry:
/// the lexical pass needs nothing on disk, and `canonicalize_deepest` resolves
/// as much as is there. Nothing can be dropped, so nothing can be silently
/// unenforced.
///
/// The lexical pass is belt-and-braces here — `canonicalize_deepest` walks by
/// `parent()`/`file_name()`, which are component-based and would drop `.` and
/// `//` on their own. It is kept so the invariant holds without depending on
/// that, and it is load-bearing in `repo_config::reject_root_path`, which needs
/// to spot a root-equal entry before anything touches the disk.
pub fn resolve_repo_path(path: &str, config_dir: &Path) -> PathBuf {
    canonicalize_deepest(&repo_path_spelled(path, config_dir))
}

/// A `.cplt.toml` path as written, anchored and lexically normalized but not
/// resolved: what [`resolve_repo_path`] canonicalizes.
pub fn repo_path_spelled(path: &str, config_dir: &Path) -> PathBuf {
    let normalized = lexically_normalized(&expand_tilde(path));
    if normalized.is_relative() {
        config_dir.join(normalized)
    } else {
        normalized
    }
}

/// Where a `CPLT_CONFIG` override points, relative to the two locations that
/// decide whether it can be trusted.
///
/// `CPLT_CONFIG` replaces the *entire* user config, including every `[sandbox]`
/// key, so it goes around the repo-config trust machinery that only ever lets a
/// repository tighten the sandbox (issue #261). A shell that auto-loads
/// repository-provided environment (direnv, mise) makes a checkout enough to
/// aim cplt at a config the repository controls.
#[derive(Debug, PartialEq, Eq)]
pub enum CustomConfigVerdict {
    /// Under `$HOME/.config/cplt/` — the normal location, nothing to say.
    UserConfigDir,
    /// Outside the normal location but outside the project too: allowed, but
    /// the substitution must be visible.
    Outside(PathBuf),
    /// Inside the project directory: the repo controls it. Refused.
    InsideProject(PathBuf),
}

/// Resolve a path far enough that containment checks cannot be sidestepped.
///
/// A relative path is anchored to `relative_anchor` first (the cwd, in practice).
///
/// `canonicalize` alone is not enough: it fails whole-path on a file that does
/// not exist yet, and `canonicalize_deepest`'s walk gives up entirely on a `..`
/// component (`file_name()` is `None` there). So walk the components, resolving
/// symlinks in what has been built up each time a `..` arrives and stepping up
/// from the resolved path — POSIX order — and fold `..` lexically only out
/// beyond where the filesystem still has anything to say.
///
/// Without this, `<project>/sub/../cplt.toml` and
/// `~/.config/cplt/sub/../../../evil.toml` both dodge a plain `starts_with`.
pub(super) fn fully_resolved(path: &Path, relative_anchor: &Path) -> PathBuf {
    let anchored = if path.is_relative() {
        relative_anchor.join(path)
    } else {
        path.to_path_buf()
    };
    let mut out = PathBuf::new();
    for component in lexically_normalized(&anchored).components() {
        if matches!(component, Component::ParentDir) {
            out = canonicalize_deepest(&out);
            out.pop();
        } else {
            out.push(component);
        }
    }
    canonicalize_deepest(&out)
}

/// Classify a `CPLT_CONFIG` value. Pure apart from resolving `path` on disk:
/// `home` and `project_dir` are passed in, already canonicalized by the caller.
pub fn classify_custom_config(path: &Path, home: &Path, project_dir: &Path) -> CustomConfigVerdict {
    // A relative value resolves against the cwd, as it would for the open()
    // itself. If the cwd cannot be read at all, fall back to the project
    // directory: an unanchorable relative path then lands inside the project
    // and is refused, so the failure mode is a refusal rather than a pass.
    let anchor = std::env::current_dir().unwrap_or_else(|_| project_dir.to_path_buf());
    let resolved = fully_resolved(path, &anchor);
    if resolved.starts_with(fully_resolved(project_dir, &anchor)) {
        return CustomConfigVerdict::InsideProject(resolved);
    }
    if resolved.starts_with(fully_resolved(&home.join(CONFIG_DIR), &anchor)) {
        return CustomConfigVerdict::UserConfigDir;
    }
    CustomConfigVerdict::Outside(resolved)
}

/// Where an allow entry spelled `spelled` (absolute, not yet resolved) lands
/// when a symlink of its own carries it into a credential entry, or `None`
/// ([`crate::sandbox::credential_link_hop`], #551). Every allow path is
/// canonicalized at load, so this is checked before the spelling is lost.
pub fn allow_path_credential_hop(spelled: &Path) -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    crate::sandbox::credential_link_hop(Path::new(&home), &strip_nofollow(spelled))
}

/// The refusal for an allow entry [`nofollow_names_symlink`] flags.
pub const NOFOLLOW_LINK_MESSAGE: &str = "names a symlink through /.nofollow/, which a grant cannot \
     honour without following it. Name the link's target instead.";

/// The refusal for [`allow_path_credential_hop`], after the entry's name.
pub fn credential_hop_message(target: &Path) -> String {
    format!(
        "reaches the credential {} through a symlink, so cplt is \
         ignoring it. A link inside a tree the agent can write can be repointed between \
         runs; name the credential by its own path if you mean to grant it.",
        target.display()
    )
}

/// [`resolve_config_path`] for an `allow.*` entry: also `Err` when the
/// spelling takes a symlink into a credential ([`allow_path_credential_hop`]).
pub(super) fn resolve_allow_path(
    path: &str,
    config_dir: Option<&PathBuf>,
) -> Result<PathBuf, ConfigError> {
    let resolved = resolve_config_path(path, config_dir)?;
    let spelled = std::path::absolute(anchored(path, config_dir))
        .map_err(|e| ConfigError::Validation(format!("Cannot resolve {path}: {e}")))?;
    if nofollow_names_symlink(&spelled) {
        return Err(ConfigError::Validation(NOFOLLOW_LINK_MESSAGE.into()));
    }
    match allow_path_credential_hop(&spelled) {
        Some(target) => Err(ConfigError::Validation(credential_hop_message(&target))),
        None => Ok(resolved),
    }
}

/// Expand tilde and resolve a relative path against `config_dir`.
fn anchored(path: &str, config_dir: Option<&PathBuf>) -> PathBuf {
    let expanded = expand_tilde(path);
    match config_dir {
        Some(dir) if expanded.is_relative() => dir.join(&expanded),
        _ => expanded,
    }
}

/// Expand tilde, resolve relative paths against config dir, and canonicalize.
pub(super) fn resolve_config_path(
    path: &str,
    config_dir: Option<&PathBuf>,
) -> Result<PathBuf, ConfigError> {
    let full = anchored(path, config_dir);
    canonicalize_strict(&full).map_err(|e| {
        ConfigError::Validation(if e.kind() == std::io::ErrorKind::InvalidInput {
            format!("{}: {e}", full.display())
        } else {
            format!("path does not exist or is inaccessible: {}", full.display())
        })
    })
}

/// Map `/System/Volumes/Data/<x>` to `/<x>` when both name the same file.
///
/// `canonicalize` leaves the macOS firmlink spelling alone, but Seatbelt
/// matches the vnode's canonical path (`/Users/...`), so a rule naming the
/// firmlink form matches nothing. A deny written that way would be silently
/// inert; every overlap check would miss it too. Identity (dev, ino) decides,
/// never the string alone. No-op off macOS and for any other path.
///
/// A short spelling that is itself a symlink back into the data volume (`/home`)
/// is not a firmlink: there the kernel reports the long path, so it stays.
/// So does a path with no short twin (`/System/Volumes/Data/usr/share`).
fn firmlink_canonical(path: &Path) -> PathBuf {
    #[cfg(unix)]
    if let Ok(rest) = path.strip_prefix("/System/Volumes/Data") {
        use std::os::unix::fs::MetadataExt;
        let short = Path::new("/").join(rest);
        if let (Ok(a), Ok(b)) = (std::fs::metadata(path), std::fs::metadata(&short))
            && (a.dev(), a.ino()) == (b.dev(), b.ino())
            && std::fs::canonicalize(&short).is_ok_and(|c| c == short)
        {
            return short;
        }
    }
    path.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firmlink_canonical_maps_only_same_identity() {
        let dir = tempfile::tempdir().unwrap();
        let real = std::fs::canonicalize(dir.path()).unwrap();
        // Not under the prefix: untouched.
        assert_eq!(firmlink_canonical(&real), real);
        // Missing under the prefix: untouched (cannot prove identity).
        let ghost = Path::new("/System/Volumes/Data/nonexistent-cplt-x");
        assert_eq!(firmlink_canonical(ghost), ghost);
        #[cfg(target_os = "macos")]
        {
            let fl = Path::new("/System/Volumes/Data").join(real.strip_prefix("/").unwrap());
            if fl.exists() {
                assert_eq!(firmlink_canonical(&fl), real);
            }
            // `/home` is a symlink to the data volume, not a firmlink: the long
            // spelling is the path the kernel reports (#1246).
            let home = Path::new("/System/Volumes/Data/home");
            if std::fs::canonicalize("/home").is_ok_and(|c| c == home) {
                assert_eq!(firmlink_canonical(home), home);
            }
        }
    }

    #[test]
    fn expand_tilde_replaces_home() {
        crate::with_env_lock_no_xdg(|| {
            let expanded = expand_tilde("~/some/path");
            let home = std::env::var("HOME").unwrap();
            assert_eq!(expanded, PathBuf::from(format!("{home}/some/path")));
        });
    }

    #[test]
    fn expand_tilde_bare() {
        crate::with_env_lock_no_xdg(|| {
            let expanded = expand_tilde("~");
            let home = std::env::var("HOME").unwrap();
            assert_eq!(expanded, PathBuf::from(home));
        });
    }

    #[test]
    fn expand_tilde_no_tilde() {
        let expanded = expand_tilde("/absolute/path");
        assert_eq!(expanded, PathBuf::from("/absolute/path"));
    }

    #[test]
    fn expand_tilde_not_at_start() {
        // Only leading ~/ is expanded; mid-path ~ is left alone
        let expanded = expand_tilde("some/~/path");
        assert_eq!(expanded, PathBuf::from("some/~/path"));
    }

    #[test]
    fn default_config_contents_is_valid_toml() {
        use crate::config::Config;
        let contents = default_config_contents();
        let config: Config = toml::from_str(&contents).unwrap();
        assert!(config.proxy.enabled.is_none());
        // #820: new configs opt in; the built-in default stays off.
        assert_eq!(config.proxy.inject_github_token, Some(true));
        // New configs start with forced proxy on (#822); a missing key stays off.
        assert_eq!(config.proxy.forced, Some(true));
        assert_eq!(Config::default().proxy.forced, None);
        // #386: new configs refuse what they cannot enforce; unset warns.
        assert_eq!(config.sandbox.refuse_unenforced, Some(true));
        assert_eq!(Config::default().sandbox.refuse_unenforced, None);
        // #906: new configs deny Copilot's agents/ and saved approvals.
        assert_eq!(config.sandbox.allow_copilot_host_persistence, Some(false));
        assert_eq!(
            Config::default().sandbox.allow_copilot_host_persistence,
            None
        );
        // New configs mask a missing host-persistence dir; unset leaves it.
        assert_eq!(config.sandbox.mask_missing_deny_paths, Some(true));
        assert_eq!(Config::default().sandbox.mask_missing_deny_paths, None);
        // #878: vendor OTLP auth headers stripped for new configs only.
        assert_eq!(config.sandbox.strip_otlp_vendor_auth, Some(true));
        assert_eq!(Config::default().sandbox.strip_otlp_vendor_auth, None);
    }

    #[test]
    fn resolve_repo_path_anchors_relative_to_repo_root() {
        // Issue #179: a relative repo-config path used to reach the sandbox
        // verbatim. Seatbelt compiles `(subpath "secrets")` and matches
        // nothing; Landlock/bwrap drop it. Both are silent fail-open.
        assert_eq!(
            resolve_repo_path("secrets", Path::new("/nonexistent-repo")),
            PathBuf::from("/nonexistent-repo/secrets")
        );
        assert_eq!(
            resolve_repo_path("a/b/c.txt", Path::new("/nonexistent-repo")),
            PathBuf::from("/nonexistent-repo/a/b/c.txt")
        );
    }

    #[test]
    fn resolve_repo_path_normalizes_every_inert_spelling() {
        // Verified against the kernel: `(subpath "<d>/./x")`, `"<d>/x/."` and
        // `"<d>//x"` are all accepted by Seatbelt and match nothing, so each
        // must collapse to the one form that is actually enforced. These use a
        // non-existent root deliberately — canonicalize cannot run, so this
        // pins the lexical pass on its own.
        let root = Path::new("/nonexistent-repo");
        let want = PathBuf::from("/nonexistent-repo/secrets");
        for spelling in [
            "secrets",
            "./secrets",
            "secrets/.",
            "secrets/",
            "./secrets/",
        ] {
            assert_eq!(
                resolve_repo_path(spelling, root),
                want,
                "{spelling:?} must normalize to the enforceable form"
            );
        }
        assert_eq!(
            resolve_repo_path("a//b", root),
            PathBuf::from("/nonexistent-repo/a/b")
        );
        // A bare `.` means the repo root itself, not a stray relative fragment.
        assert_eq!(resolve_repo_path("./", root), root);
    }

    #[test]
    fn resolve_repo_path_canonicalizes_when_the_target_exists() {
        // SBPL matches resolved paths, so a deny naming a symlink protects
        // nothing. Canonicalize closes that wherever the target is already on
        // disk — the half of the job the lexical pass cannot do.
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir(root.join("real")).unwrap();
        std::os::unix::fs::symlink("real", root.join("link")).unwrap();

        assert_eq!(resolve_repo_path("link", &root), root.join("real"));
        assert_eq!(resolve_repo_path("./link/", &root), root.join("real"));
    }

    /// A dangling link resolves to where its target will be created, through
    /// `..`, a chain of links and a missing tail; a loop still terminates.
    #[test]
    fn canonicalize_deepest_follows_a_dangling_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir_all(root.join("home/dots")).unwrap();
        let home = root.join("home");
        std::os::unix::fs::symlink("dots/ssh", home.join(".ssh")).unwrap();
        std::fs::create_dir(root.join("sub")).unwrap();
        std::os::unix::fs::symlink("../home/.ssh", root.join("sub/chain")).unwrap();
        std::os::unix::fs::symlink("loop", root.join("loop")).unwrap();

        assert_eq!(
            canonicalize_deepest(&home.join(".ssh")),
            home.join("dots/ssh")
        );
        assert_eq!(
            canonicalize_deepest(&home.join(".ssh/id_ed25519")),
            home.join("dots/ssh/id_ed25519")
        );
        assert_eq!(
            canonicalize_deepest(&root.join("home/../sub/chain/k")),
            home.join("dots/ssh/k")
        );
        assert_eq!(
            canonicalize_deepest(&root.join("loop/x")),
            root.join("loop/x")
        );
    }

    #[test]
    fn resolve_repo_path_resolves_a_symlink_above_an_absent_leaf() {
        // The not-yet-created case is only sound when the lexical location
        // equals the future resolved location. A symlink ABOVE the absent leaf
        // breaks that: `canonicalize` fails on the whole path, and naming
        // `link/secret` gives a rule Seatbelt matches against nothing —
        // verified: it blocks reads of neither `link/secret` nor `real/secret`,
        // while naming `real/secret` blocks both. So resolve the deepest
        // existing ancestor and re-append the tail.
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir(root.join("real")).unwrap();
        std::os::unix::fs::symlink("real", root.join("link")).unwrap();

        // `secret` does not exist yet — the leaf must survive, the link must not.
        assert_eq!(
            resolve_repo_path("link/secret", &root),
            root.join("real/secret")
        );
        // Several absent levels below the symlink.
        assert_eq!(
            resolve_repo_path("./link/a/b/c", &root),
            root.join("real/a/b/c")
        );
        // And once the leaf exists, the answer does not move.
        std::fs::create_dir(root.join("real/secret")).unwrap();
        assert_eq!(
            resolve_repo_path("link/secret", &root),
            root.join("real/secret")
        );
    }

    #[test]
    fn resolve_repo_path_leaves_absolute_and_tilde_alone() {
        crate::with_env_lock_no_xdg(|| {
            let home = std::env::var("HOME").unwrap();
            assert_eq!(
                resolve_repo_path("/nonexistent-abs/shadow", Path::new("/nonexistent-repo")),
                PathBuf::from("/nonexistent-abs/shadow")
            );
            assert_eq!(
                resolve_repo_path("~/nonexistent-secrets", Path::new("/nonexistent-repo")),
                PathBuf::from(format!("{home}/nonexistent-secrets"))
            );
        });
    }

    #[test]
    fn resolve_repo_path_keeps_paths_that_do_not_exist_yet() {
        // canonicalize FAILS on a path that is not there yet, and repo config is
        // the only source that can deny one (macOS starts enforcing once it
        // appears). So the lexical pass runs first and unconditionally: falling
        // back to the raw join on a canonicalize failure would leave `./x`
        // inert for exactly the not-yet-created case this supports.
        for spelling in ["not/created/yet", "./not/created/yet", "not//created/yet/."] {
            let resolved = resolve_repo_path(spelling, Path::new("/nonexistent-repo"));
            assert_eq!(resolved, PathBuf::from("/nonexistent-repo/not/created/yet"));
            assert!(resolved.is_absolute(), "{spelling:?} must be absolute");
        }
    }

    #[test]
    fn collapse_tilde_home_subpath() {
        crate::with_env_lock_no_xdg(|| {
            let home = std::env::var("HOME").unwrap();
            let input = format!("{home}/.config/gcloud/creds.json");
            assert_eq!(collapse_tilde(&input), "~/.config/gcloud/creds.json");
        });
    }

    #[test]
    fn collapse_tilde_exact_home() {
        crate::with_env_lock_no_xdg(|| {
            let home = std::env::var("HOME").unwrap();
            assert_eq!(collapse_tilde(&home), "~");
        });
    }

    #[test]
    fn collapse_tilde_non_home_path() {
        assert_eq!(collapse_tilde("/tmp/foo"), "/tmp/foo");
    }

    #[test]
    fn collapse_tilde_similar_prefix_not_collapsed() {
        crate::with_env_lock_no_xdg(|| {
            // e.g. HOME=/Users/hans but path is /Users/hans2/foo — must NOT collapse
            let home = std::env::var("HOME").unwrap();
            let similar = format!("{home}2/foo");
            assert_eq!(collapse_tilde(&similar), similar);
        });
    }

    #[test]
    fn collapse_tilde_already_tilde() {
        assert_eq!(collapse_tilde("~/.ssh/config"), "~/.ssh/config");
    }

    #[test]
    fn collapse_tilde_roundtrip_with_expand() {
        crate::with_env_lock_no_xdg(|| {
            let home = std::env::var("HOME").unwrap();
            let original = "~/.config/test";
            let expanded = expand_tilde(original);
            assert_eq!(expanded, PathBuf::from(format!("{home}/.config/test")));
            let collapsed = collapse_tilde(expanded.to_str().unwrap());
            assert_eq!(collapsed, original);
        });
    }

    // ── CPLT_CONFIG classification (issue #261) ──────────────────
    //
    // These take home and project_dir as arguments rather than reading the
    // environment, so they are safe to run in parallel with everything else.

    /// tempfile hands out paths under /var on macOS, which is a symlink to
    /// /private/var. Compare resolved paths against resolved fixtures.
    fn canon(p: &Path) -> PathBuf {
        p.canonicalize().unwrap()
    }

    #[test]
    fn custom_config_under_user_config_dir_is_normal() {
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let cfg_dir = home.path().join(CONFIG_DIR);
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let cfg = cfg_dir.join(CONFIG_FILE);
        std::fs::write(&cfg, "").unwrap();

        assert_eq!(
            classify_custom_config(&cfg, &canon(home.path()), &canon(project.path())),
            CustomConfigVerdict::UserConfigDir
        );
    }

    #[test]
    fn custom_config_elsewhere_is_flagged_but_allowed() {
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let cfg = other.path().join("config.toml");
        std::fs::write(&cfg, "").unwrap();

        assert_eq!(
            classify_custom_config(&cfg, &canon(home.path()), &canon(project.path())),
            CustomConfigVerdict::Outside(canon(&cfg))
        );
    }

    #[test]
    fn custom_config_inside_project_is_refused() {
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let cfg = project.path().join("cplt.toml");
        std::fs::write(&cfg, "").unwrap();

        assert_eq!(
            classify_custom_config(&cfg, &canon(home.path()), &canon(project.path())),
            CustomConfigVerdict::InsideProject(canon(&cfg))
        );
    }

    #[test]
    fn custom_config_inside_project_nested_is_refused() {
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let dir = project.path().join(".config/nested");
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("cplt.toml");
        std::fs::write(&cfg, "").unwrap();

        assert_eq!(
            classify_custom_config(&cfg, &canon(home.path()), &canon(project.path())),
            CustomConfigVerdict::InsideProject(canon(&cfg))
        );
    }

    #[test]
    fn custom_config_reached_through_a_symlink_is_still_inside_the_project() {
        // The escape the containment check exists to survive: a symlink outside
        // the project pointing back into it. Comparing the unresolved path
        // would call this Outside and let the repo own the sandbox config.
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let real = project.path().join("cplt.toml");
        std::fs::write(&real, "").unwrap();
        let link = elsewhere.path().join("innocent.toml");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        assert_eq!(
            classify_custom_config(&link, &canon(home.path()), &canon(project.path())),
            CustomConfigVerdict::InsideProject(canon(&real))
        );
    }

    #[test]
    fn custom_config_symlinked_directory_into_the_project_is_still_inside() {
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let real = project.path().join("cplt.toml");
        std::fs::write(&real, "").unwrap();
        let link_dir = elsewhere.path().join("repo");
        std::os::unix::fs::symlink(project.path(), &link_dir).unwrap();

        assert_eq!(
            classify_custom_config(
                &link_dir.join("cplt.toml"),
                &canon(home.path()),
                &canon(project.path())
            ),
            CustomConfigVerdict::InsideProject(canon(&real))
        );
    }

    #[test]
    fn custom_config_dot_dot_back_into_the_project_is_still_inside() {
        // `<project>/sub/../cplt.toml` where neither `sub` nor the file exists,
        // so canonicalize stops at the project root and `..` survives into the
        // tail — it has to be folded there, not left in the path.
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let spelled = project.path().join("sub/../cplt.toml");

        assert_eq!(
            classify_custom_config(&spelled, &canon(home.path()), &canon(project.path())),
            CustomConfigVerdict::InsideProject(canon(project.path()).join("cplt.toml"))
        );
    }

    #[test]
    fn custom_config_dot_dot_out_of_the_user_config_dir_is_not_normal() {
        // `~/.config/cplt/sub/../../../evil.toml`, with `sub` absent so `..`
        // reaches the unresolved tail. It starts_with the user config dir until
        // `..` is folded, and must not be reported as the normal location.
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(home.path().join(CONFIG_DIR)).unwrap();
        let spelled = home.path().join(CONFIG_DIR).join("sub/../../../evil.toml");

        assert_eq!(
            classify_custom_config(&spelled, &canon(home.path()), &canon(project.path())),
            CustomConfigVerdict::Outside(canon(home.path()).join("evil.toml"))
        );
    }

    #[test]
    fn custom_config_that_does_not_exist_is_still_classified() {
        // The file need not exist: cplt falls back to no config, but the
        // substitution is still worth flagging.
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let cfg = project.path().join("does/not/exist.toml");

        assert_eq!(
            classify_custom_config(&cfg, &canon(home.path()), &canon(project.path())),
            CustomConfigVerdict::InsideProject(canon(project.path()).join("does/not/exist.toml"))
        );
    }
}
