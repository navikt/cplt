//! CLI entry point and subcommand dispatch.

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
#[cfg(target_os = "macos")]
use cplt::gradle_init;
use cplt::{
    agent, audit, brief, check, config, discover, gh_proxy, proxy, repo_config, sandbox, scratch,
    subscriptions, trust, untrusted, update,
};
use std::collections::BTreeSet;
use std::io::{self, IsTerminal, Seek, Write};
use std::path::Path;
use std::path::PathBuf;
use std::process::ExitCode;

mod copilot_extract;

/// Build info: if CPLT_LONG_VERSION is set at compile time (via mise tasks),
/// use that; otherwise fall back to the Cargo package version.
const LONG_VERSION: &str = match option_env!("CPLT_LONG_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

/// Run AI coding agents inside a kernel-level sandbox.
///
/// The agent reads and writes your project files. It cannot reach your SSH
/// keys, cloud credentials, or other secrets. The kernel enforces the sandbox,
/// so neither the agent nor anything it spawns can escape it. On macOS that is
/// Apple Seatbelt (SBPL) via sandbox-exec. On Linux it is Landlock LSM plus
/// seccomp-BPF, needing kernel 5.13+, or 6.7+ for full network filtering.
///
/// cplt sandboxes GitHub Copilot CLI, OpenCode, Antigravity CLI (`agy`), Pi,
/// Claude Code, Goose, DeepSeek Harness (`dsh`), and Shell. It auto-detects
/// Copilot, OpenCode, and Antigravity from PATH (in that order). Other agents
/// are selected with `--agent <NAME>`, which also overrides the detected agent
/// at any time.
///
/// Save your defaults in ~/.config/cplt/config.toml to stop passing flags every
/// time. Run `cplt config init` for a starter config, or `cplt config validate`
/// to check it for typos.
#[derive(Parser)]
#[command(
    name = "cplt",
    version = LONG_VERSION,
    about,
    after_help = "\
EXAMPLES:
  cplt -- -p \"fix the tests\"
    Run Copilot in sandbox (credentials protected, network allowed)

  cplt --agent opencode --pass-env ANTHROPIC_API_KEY
    Run OpenCode in sandbox with Anthropic API key

  cplt --agent agy
    Run Antigravity CLI in sandbox (uses Google OAuth)

  cplt --with-proxy -- -p \"fix the tests\"
    Run with proxy for connection logging and domain blocking

  cplt --allow-read ~/shared-libs -- -p \"use shared-libs\"
    Let the agent read files outside the project directory

  cplt --deny-path ~/.config/gh -- -p \"refactor auth\"
    Block access to a path that is normally allowed

  cplt config validate
    Check config file for typos and unknown keys

  cplt config show
    Show effective configuration (file + defaults)

  cplt config explain sandbox.quiet
    Learn what a config key does and how to set it

  cplt settings
    Browse and edit settings interactively

  cplt update
    Update cplt to the latest release from GitHub

  cplt init
    Detect project tooling and generate a .cplt.toml config

  cplt init --write
    Write the generated .cplt.toml to disk

  cplt trust
    Show per-repo config permissions and their approval status

  cplt trust accept allow_jvm_attach allow_docker
    Approve specific permissions from .cplt.toml

  cplt exec -- npm install
    Run npm install in the sandbox (filesystem/network isolated)

  cplt exec -c \"npm install && npm test\"
    Run compound shell commands in the sandbox

  alias npm=\"cplt exec -- npm\"
    Sandboxed npm for every invocation

  eval \"$(cplt --shell-setup)\"
    Add to your shell rc so 'copilot' runs the sandboxed version

  cplt --shell-install --agent opencode
    Same, for 'opencode'. Any agent, alongside the ones already installed
"
)]
struct Cli {
    /// Stop this headless launch when the caller closes its pipe writer.
    #[arg(long, require_equals = true, value_name = "FD", hide = true)]
    supervisor_fd: Option<i32>,

    /// Which AI coding agent to sandbox. This flag wins over the sandbox.agent
    /// config key, which wins over auto-detection from PATH.
    /// Supported: copilot, opencode, antigravity, pi, claude, goose, dsh, shell
    #[arg(long, value_name = "AGENT")]
    agent: Option<String>,

    /// Apply a named policy preset that sets a baseline for the five sandbox
    /// toggles (localhost, env files, tmp exec, docker, lifecycle scripts).
    /// Individual flags still override it, e.g. `--preset permissive
    /// --no-allow-tmp-exec`. This flag wins over the [sandbox] preset config
    /// key. Omitting it gives you `standard`, which changes nothing.
    #[arg(long, value_name = "PRESET")]
    preset: Option<config::Preset>,

    /// Which directory the agent can read and write to.
    /// Defaults to the current git repository root, or the working directory
    /// if you're not inside a git repo.
    #[arg(long, short = 'd', value_name = "DIR")]
    project_dir: Option<PathBuf>,

    /// Name another git repository the agent works in, as a first-class
    /// repository alongside the launch one: `gh` commands may target it, and
    /// it is granted read, write and execute, so its own build and tests run.
    /// Must be a repository toplevel. One nested inside the project directory
    /// already has that file access and gains only identity; one beside it is
    /// a new read/write/execute tree, which the startup summary says. For
    /// edit-only access to a tree, --allow-write grants files without execute.
    /// Can be specified multiple times.
    #[arg(long = "repo-dir", value_name = "DIR")]
    repo_dirs: Vec<PathBuf>,

    /// Enable a local CONNECT proxy that logs and filters outbound connections.
    /// cplt routes all agent traffic through it with the HTTP_PROXY and
    /// HTTPS_PROXY env vars. Block known-bad domains with --blocked-domains.
    /// The proxy enforces the same port restrictions as the sandbox
    /// (443 plus --allow-port values).
    #[arg(long)]
    with_proxy: bool,

    /// Disable the proxy, even if enabled in config file.
    #[arg(long)]
    no_proxy: bool,

    /// Force all egress through the proxy. Makes the proxy mandatory and
    /// restricts kernel-level egress to the proxy port only (no direct *:443),
    /// which closes the raw-socket and `env -u HTTPS_PROXY` bypass. Fails
    /// closed. If the proxy cannot start, cplt does not launch the agent.
    /// Conflicts with --no-proxy.
    #[arg(long)]
    proxy_forced: bool,

    /// Disable proxy-forced mode, even if enabled in config file.
    #[arg(long)]
    no_proxy_forced: bool,

    /// Give the agent a placeholder GitHub token and have the proxy put the
    /// real one back for GitHub hosts only (default off;
    /// `proxy.inject_github_token`). Refuses the launch, saying what to
    /// fix, if setup fails.
    #[arg(long, conflicts_with = "no_inject_github_token")]
    inject_github_token: bool,

    /// Hand the agent the real GitHub token for this run.
    #[arg(long)]
    no_inject_github_token: bool,

    /// Port for the local proxy to listen on [default: ephemeral port].
    /// Only relevant when --with-proxy is enabled.
    #[arg(long, value_name = "PORT")]
    proxy_port: Option<u16>,

    /// File with extra domains to block (one per line, e.g. pastebin.com).
    /// Only relevant when --with-proxy is enabled.
    /// Adds to the built-in blocklist; it never replaces it. The proxy refuses
    /// CONNECT requests to these domains.
    /// The file is re-read every ~5 seconds, so you can edit it live.
    #[arg(long, value_name = "FILE")]
    blocked_domains: Option<PathBuf>,

    /// File with domains to allow (one per line). When set, the proxy permits
    /// connections to the listed domains and blocks everything else. The
    /// blocklist still applies on top. The file is re-read every ~5 seconds, so
    /// you can add hosts live; whether the allowlist is enforced at all is
    /// decided at startup.
    #[arg(long, value_name = "FILE")]
    allowed_domains: Option<PathBuf>,

    /// Enable fail-closed networking for this run. Restricts egress to the
    /// agent's built-in default allowlist (GitHub Copilot infrastructure and
    /// package registries for Copilot) merged with any --allowed-domains, and
    /// blocks everything else. Overrides proxy.default_allowlist = false.
    #[arg(long)]
    default_allowlist: bool,

    /// Disable the default allowlist for this run and allow all domains, still
    /// subject to the blocklist. Overrides --default-allowlist and
    /// proxy.default_allowlist, and ignores any --allowed-domains file.
    #[arg(long)]
    allow_all_domains: bool,

    /// Run the proxy with no allowlist, record every domain the agent
    /// contacts, then print the observed set as a ready-to-paste allowlist.
    /// Use it to build or verify an agent's default allowlist. This run does
    /// NOT enforce an allowlist; the built-in blocklist, your blocklist, port
    /// policy and private-address checks still apply. It overrides --preset strict,
    /// --default-allowlist, and any configured allowlist for the session.
    /// See docs/proxy.md.
    #[arg(long)]
    observe_domains: bool,

    /// With --observe-domains, write retained allowed hosts, one per line.
    /// Incomplete snapshots include a leading comment.
    #[arg(long, value_name = "FILE")]
    observe_domains_out: Option<PathBuf>,

    /// Write proxy connection log to a file (one line per CONNECT).
    /// Useful for post-session audit. File is created if it doesn't exist.
    #[arg(long, value_name = "FILE")]
    proxy_log: Option<PathBuf>,

    /// Proxy stderr verbosity: none (default; blocked with an allowlist), error, blocked, or all.
    /// The audit log file (--proxy-log) always records everything, whatever
    /// this is set to.
    #[arg(long, value_name = "LEVEL")]
    proxy_log_level: Option<String>,

    /// Timeout for proxy connections in seconds (default: 60).
    /// Stops long-running requests, such as generating large reports, from hanging.
    #[arg(long, value_name = "SECONDS")]
    proxy_timeout: Option<u64>,

    /// Upstream (corporate) proxy to forward CONNECT tunnels through, e.g.
    /// http://corporate-proxy.example.com:8080. cplt still enforces all domain
    /// filtering, logging, and port checks BEFORE forwarding. Optional basic
    /// auth: http://user:pass@host:8080. Only the http scheme is supported.
    #[arg(long, value_name = "URL")]
    proxy_upstream: Option<String>,

    /// Host that BYPASSES the upstream proxy and gets a direct connection, like
    /// NO_PROXY. Only meaningful together with --proxy-upstream. Suffix matching:
    /// "example.com" covers all its subdomains. Can be specified multiple times.
    /// When set, overrides proxy.upstream_no_proxy in config, and cplt always
    /// merges the ambient NO_PROXY/no_proxy environment on top. cplt still
    /// enforces all domain, port, and SSRF filtering. Only the upstream hop is
    /// skipped.
    #[arg(long = "proxy-upstream-no-proxy", value_name = "DOMAIN")]
    proxy_upstream_no_proxy: Vec<String>,

    /// Allow connections to this domain even if it resolves to a private/internal IP.
    /// Use for corporate intranet services such as internal MCP servers.
    /// Suffix matching: "intern.nav.no" covers all its subdomains.
    /// Can be specified multiple times. Merged with proxy.allow_private_domains in config.
    #[arg(long = "allow-private-domain", value_name = "DOMAIN")]
    allow_private_domains: Vec<String>,

    /// Let the agent read files outside the project directory.
    /// Use when the agent needs to reference shared libraries,
    /// monorepo siblings, or documentation stored elsewhere.
    /// Can be specified multiple times.
    #[arg(long = "allow-read", value_name = "PATH")]
    allow_read: Vec<PathBuf>,

    /// Let the agent read AND write files outside the project directory.
    /// Use carefully. The agent can modify anything under these paths.
    /// Can be specified multiple times.
    #[arg(long = "allow-write", value_name = "PATH")]
    allow_write: Vec<PathBuf>,

    /// Like --allow-write, for a tool's own state (caches, session stores).
    /// The grant is identical; the exit audit leaves these paths out of its
    /// "writable paths NOT audited" warning, and --verbose lists them as tool
    /// state instead. Can be specified multiple times.
    #[arg(long = "allow-write-state", value_name = "PATH")]
    allow_write_state: Vec<PathBuf>,

    /// DANGEROUS: let the agent execute binaries from a tree outside the
    /// default tool directories, e.g. a relocated Homebrew or toolchain prefix.
    /// Grants read + execute, never write. Refused for an unsafe root (/, /tmp,
    /// $HOME and its parents, the platform system dirs) and for any tree that
    /// overlaps a writable one.
    /// Can be specified multiple times.
    #[arg(long = "allow-exec", value_name = "PATH")]
    allow_exec: Vec<PathBuf>,

    /// Allow the agent to access a Unix domain socket path (e.g. for LSP server or Docker).
    /// Can be specified multiple times.
    #[arg(long = "allow-socket", value_name = "PATH")]
    allow_socket: Vec<PathBuf>,

    /// Block access to a specific path, even if it would normally be allowed.
    /// Deny rules always win over allow rules. Use this to protect sensitive
    /// files inside otherwise-allowed directories.
    /// Can be specified multiple times.
    #[arg(long = "deny-path", value_name = "PATH")]
    deny_paths: Vec<PathBuf>,

    /// Strip an environment variable from the sandbox, even if `--pass-env`
    /// or `--inherit-env` would let it through. Works like `deny.env` in
    /// `.cplt.toml`, and can also remove most variables cplt sets itself, which
    /// `.cplt.toml` cannot. Launchers use it to keep provider keys from an agent,
    /// e.g. nav-pilot strips OpenCode's voice keys (#814).
    /// Can be specified multiple times.
    #[arg(long = "deny-env", value_name = "VAR")]
    deny_env: Vec<String>,

    /// Allow outbound TCP to an additional port beyond 443.
    /// Use for external services the agent needs to reach.
    /// Can be specified multiple times.
    #[arg(long = "allow-port", value_name = "PORT")]
    allow_ports: Vec<u16>,

    /// Allow outbound TCP to localhost on a specific port.
    /// Localhost is blocked by default to prevent SSRF. Use this for
    /// MCP servers, dev servers, or other local services the agent needs.
    /// Can be specified multiple times.
    #[arg(long = "allow-localhost", value_name = "PORT")]
    allow_localhost: Vec<u16>,

    /// Allow outbound TCP to localhost on ALL ports.
    /// Some build tools (Turbopack/Next.js, Vite, esbuild) spawn worker
    /// processes that communicate via TCP on random localhost ports.
    /// This flag allows all localhost traffic. Use --allow-localhost <PORT>
    /// instead if you only need specific ports.
    #[arg(long)]
    allow_localhost_any: bool,

    // The paired --allow-*/--no-allow-* preset toggles below (localhost-any,
    // env-files, lifecycle-scripts, docker, tmp-exec) deliberately do NOT use
    // clap `conflicts_with`. This matches the convention for every paired
    // toggle in this tool (--with-proxy/--no-proxy, --quiet/--no-quiet, …):
    // contradictions are resolved by `FeatureToggle::from_pair`, where OFF
    // wins if both are passed. Off-wins is the safe default for a security
    // tool — a stray `--allow-*` can never silently re-enable a toggle the
    // user also disabled — so we accept the pair rather than erroring on it.
    /// Force localhost-any off, overriding a permissive/full-trust preset or a
    /// config value. Use with --preset to opt out of just this toggle.
    #[arg(long)]
    no_allow_localhost_any: bool,

    /// Allow the agent to read, write, and delete .env files, private keys
    /// (.pem, .key), and other sensitive files in the project directory.
    /// These are blocked by default because they often contain secrets that
    /// a rogue agent could exfiltrate or destroy.
    #[arg(long)]
    allow_env_files: bool,

    /// Force env-file access off, overriding a full-trust preset or a config
    /// value. Use with --preset to opt out of just this toggle.
    #[arg(long)]
    no_allow_env_files: bool,

    /// Pass an additional environment variable through to the sandbox.
    /// By default, only a safe allowlist of env vars is passed (PATH, HOME,
    /// TERM, Go/Java/Rust/Node paths, etc.). Cloud credentials (AWS_*,
    /// DATABASE_URL, NPM_TOKEN) are stripped. For OpenCode, use this to pass
    /// API keys: --pass-env ANTHROPIC_API_KEY
    /// Can be specified multiple times.
    #[arg(long = "pass-env", value_name = "VAR")]
    pass_env: Vec<String>,

    /// Pass ALL environment variables to the sandbox (DANGEROUS).
    /// Disables env sanitization. Cloud credentials, npm tokens, database URLs,
    /// and all other env vars will be visible to the sandboxed process.
    /// Only use when --pass-env is insufficient for debugging.
    /// A handful of variables are stripped even here (SSH_AUTH_SOCK among
    /// them); --pass-env keeps any of those you name.
    #[arg(long)]
    inherit_env: bool,

    /// Allow npm/yarn/pnpm lifecycle scripts (postinstall hooks) to run (DANGEROUS).
    /// Blocked by default to prevent supply chain attacks.
    #[arg(
        long,
        long_help = "\
Allow npm/yarn/pnpm lifecycle scripts (postinstall hooks) to run (DANGEROUS).

cplt blocks these by default. A malicious postinstall hook is one of the most
common supply chain attacks. It can deploy a RAT, exfiltrate env vars, or
modify source files during `npm install`.

Only enable this if your project needs native module compilation (node-gyp,
esbuild native, etc.) and `npm install` fails without it. Prefer using
`--ignore-scripts` in npm and adding specific trusted packages instead."
    )]
    allow_lifecycle_scripts: bool,

    /// Force lifecycle scripts off, overriding a permissive/full-trust preset or
    /// a config value. Use with --preset to opt out of just this toggle.
    #[arg(long)]
    no_allow_lifecycle_scripts: bool,

    /// Allow GPG commit/tag signing inside the sandbox (DANGEROUS).
    /// Exposes the GPG agent socket, which enables signing AND decryption
    /// requests. Private keys stay protected. Only the public keyring and the
    /// agent socket are reachable, so a compromised process cannot extract the
    /// key, but it CAN request arbitrary signatures and decryptions while active.
    #[arg(long)]
    allow_gpg_signing: bool,

    /// Deny the sandboxed agent access to the macOS clipboard (pasteboard).
    /// On by default; this flag restates the default.
    #[arg(long = "deny-clipboard")]
    deny_clipboard: bool,

    /// Allow the sandboxed agent to read and write the macOS clipboard
    /// (pasteboard), which cplt denies by default
    #[arg(long = "allow-clipboard")]
    allow_clipboard: bool,

    /// Allow JVM Attach API unix sockets in /tmp.
    /// Needed for JVM testing frameworks that use runtime self-attach:
    /// MockK inline mocking, Mockito inline agents, ByteBuddy, JMX tools.
    /// Only allows sockets matching /tmp/.java_pid<PID>. The SSH agent and
    /// all other unix sockets stay blocked.
    #[arg(long)]
    allow_jvm_attach: bool,

    /// Allow MSBuild worker-node unix sockets in /tmp.
    /// Needed for `dotnet build`, which forks worker nodes that communicate
    /// with the client over a Unix domain socket at /tmp/MSBuild<PID>.
    /// This does NOT allow the persistent MSBuild Server (MSBuildServer-<hash>),
    /// which stays blocked. cplt also disables reuse of that server with
    /// DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER=1. The SSH agent and all other unix
    /// sockets stay blocked.
    #[arg(long)]
    allow_msbuild: bool,

    /// Allow Docker/Colima/OrbStack access inside the sandbox (DANGEROUS).
    #[arg(
        long,
        long_help = "\
Allow Docker/Colima/OrbStack access inside the sandbox (DANGEROUS).

Exposes ~/.docker config (read-only) and Docker daemon unix sockets.
WARNING: Docker container volumes can mount ANY host path, bypassing
sandbox filesystem restrictions. A compromised agent can run
`docker run -v /:/host` and read every file on your machine.

Only enable if you trust the agent to manage containers and understand
that Docker volume mounts are an escape hatch from the sandbox."
    )]
    allow_docker: bool,

    /// Force Docker access off, overriding a full-trust preset or a config
    /// value. Use with --preset to opt out of just this toggle.
    #[arg(long)]
    no_allow_docker: bool,

    /// Linux only: allow just the rootless Docker/Podman sockets under
    /// $XDG_RUNTIME_DIR, keeping /run/docker.sock and other rootful sockets
    /// masked (DANGEROUS). A rootless container runs as you, outside the
    /// sandbox, and can mount your home directory. No ~/.docker grant.
    /// --allow-docker wins if both are set. No effect on macOS.
    #[arg(long)]
    allow_rootless_docker: bool,

    /// Force rootless Docker access off, overriding a config value.
    #[arg(long)]
    no_allow_rootless_docker: bool,

    /// Allow process execution from system temp directories (DANGEROUS).
    /// Prefer --scratch-dir which creates a controlled executable temp dir.
    #[arg(
        long,
        long_help = "\
Allow process execution from system temp directories (DANGEROUS).

Re-enables exec from /private/tmp and /private/var/folders. Any process can
drop a binary in /tmp, and this flag lets it run.

Prefer --scratch-dir which creates a per-session controlled executable temp
directory. Only use --allow-tmp-exec as a last resort when --scratch-dir is
insufficient (e.g., third-party tools that hardcode /tmp for executables)."
    )]
    allow_tmp_exec: bool,

    /// Force tmp exec off, overriding a permissive/full-trust preset or a config
    /// value. Use with --preset to opt out of just this toggle.
    #[arg(long)]
    no_allow_tmp_exec: bool,

    /// Allow process execution from a specific ~/Library/Caches subdirectory.
    /// By default, exec is blocked from ~/Library/Caches to prevent binary-drop
    /// staging attacks. Use this for tools that cache and run executables there,
    /// such as Playwright browsers (ms-playwright) or pnpm dlx packages.
    /// Example: --allow-cache-exec ms-playwright
    /// Can be specified multiple times.
    #[arg(long = "allow-cache-exec", value_name = "SUBDIR")]
    allow_cache_exec: Vec<String>,

    /// Allow process execution from ALL ~/Library/Caches subdirectories (DANGEROUS).
    /// Much broader than --allow-cache-exec. Prefer specifying exact subdirs.
    #[arg(
        long,
        long_help = "\
Allow process execution from ALL ~/Library/Caches subdirectories (DANGEROUS).

Much broader than --allow-cache-exec, which targets specific tool caches. This
grants exec to every binary cached by any application. Prefer
--allow-cache-exec with specific subdirs, e.g.
--allow-cache-exec ms-playwright --allow-cache-exec gradle."
    )]
    allow_cache_exec_any: bool,

    /// Let the agent launch ANY application outside the sandbox (DANGEROUS).
    /// Needed for OAuth code flows (MCP servers, Antigravity, gh auth login).
    #[arg(
        long,
        long_help = "\
Let the agent launch ANY application outside the sandbox (DANGEROUS).

Needed for OAuth code flows (MCP servers, Antigravity, gh auth login), but what
it grants is Launch Services, not a browser. Launch Services starts the target
through launchd, outside the Seatbelt profile, so with this flag on the agent
can run any application on the machine with no sandbox at all. The one-line
version is: `open -a Terminal script.sh`

This cannot be narrowed. SBPL's `lsopen` operation takes no filter, and the
grant does not depend on the `open` binary: a program that calls
LSOpenCFURLRef() reaches it directly. Turn it on only while a sign-in prompt is
actually on screen, then turn it back off.

No effect on Linux."
    )]
    allow_browser: bool,

    /// Enable a per-session scratch directory for TMPDIR redirect (default).
    /// Creates ~/.cplt-scratch/{session}/ with write+exec permissions
    /// and redirects TMPDIR/GOTMPDIR there. This lets tools like `go test`,
    /// `mise` inline tasks, and `node-gyp` work. cplt removes it on exit.
    #[arg(long)]
    scratch_dir: bool,

    /// Disable the per-session scratch directory. TMPDIR will not be
    /// redirected, so tools needing exec in temp may fail.
    #[arg(long)]
    no_scratch_dir: bool,

    /// Enable the gh CLI guard that blocks destructive GitHub operations.
    /// A wrapper script intercepts `gh` commands and blocks destructive writes
    /// (delete repo, merge PR, etc.) while allowing safe reads.
    #[arg(long)]
    gh_guard: bool,

    /// Disable the gh CLI guard (overrides config file setting).
    #[arg(long)]
    no_gh_guard: bool,

    /// Enable git push prevention. Blocks `git push`, `git request-pull`, and `git send-pack`
    /// while allowing all other git operations.
    #[arg(long)]
    git_guard: bool,

    /// Disable git push prevention (overrides config file setting).
    #[arg(long)]
    no_git_guard: bool,

    /// Use Bubblewrap for namespace isolation on Linux (auto-detect if not specified).
    /// Adds PID, mount, IPC, UTS, cgroup, and user namespaces plus a private
    /// /tmp, on top of Landlock + seccomp-BPF. It shares the host network so
    /// proxy-based filtering keeps working. Passing this flag is an error when
    /// bwrap is unavailable. Auto-detect, the default, falls back to Landlock +
    /// seccomp instead. Linux only. macOS ignores it.
    #[arg(long)]
    use_bubblewrap: bool,

    /// Disable Bubblewrap namespace isolation even if available (Linux only).
    /// Falls back to Landlock + seccomp-BPF. Use when Bubblewrap causes compatibility
    /// issues with specific tools or environments.
    #[arg(long)]
    no_bubblewrap: bool,

    /// Skip the startup check that verifies the sandbox is working.
    /// The check runs a quick test command inside the sandbox to confirm
    /// that file and network restrictions are active.
    #[arg(long)]
    no_validate: bool,

    /// Write the agent-facing sandbox brief to the scratch dir
    /// (`CPLT_BRIEF.md`) and point Copilot, OpenCode and Claude Code at it. On in configs
    /// written by `cplt config init`. Also the gate for --agents-md.
    #[arg(long, conflicts_with = "no_brief")]
    brief: bool,

    /// Disable the sandbox brief for this run, overriding `sandbox.brief` in
    /// the config. Also suppresses the AGENTS.md block, which is gated on the
    /// brief.
    #[arg(long)]
    no_brief: bool,

    /// OpenCode v2: route a GitHub MCP entry (api.githubcopilot.com/mcp)
    /// through a host-side read-only proxy holding your gh login (default on;
    /// `sandbox.github_mcp_proxy`).
    #[arg(long, conflicts_with = "no_github_mcp_proxy")]
    github_mcp_proxy: bool,

    /// Leave OpenCode's GitHub MCP entry as configured for this run.
    #[arg(long)]
    no_github_mcp_proxy: bool,

    /// Leave this brokered MCP server (spec id) as configured for this run.
    /// Repeatable. `sandbox.mcp_broker = false` turns the broker off.
    #[arg(long, value_name = "ID")]
    no_mcp_broker: Vec<String>,

    /// EXPERIMENTAL. With --brief, also write the managed cplt block into the
    /// project's AGENTS.md. Off by default, unstable, and may be removed in a
    /// future release. Has no effect without --brief (or `sandbox.brief`).
    #[arg(long, conflicts_with = "no_agents_md")]
    agents_md: bool,

    /// Disable the AGENTS.md block for this run, overriding
    /// `sandbox.agents_md` in the config. Leaves the scratch-dir brief alone.
    #[arg(long)]
    no_agents_md: bool,

    /// Print the generated sandbox profile (SBPL) and exit.
    /// Useful for debugging or auditing the sandbox rules.
    #[arg(long)]
    print_profile: bool,

    /// Show sandbox denial logs from macOS in real time.
    /// Starts `log stream` in the background to capture kernel-level
    /// sandbox violations. Helps diagnose why something isn't working.
    #[arg(long)]
    show_denials: bool,

    /// Create a starter config file at ~/.config/cplt/config.toml.
    /// The config lets you save your preferred defaults so you don't need
    /// to pass flags every time. Will not overwrite an existing file.
    #[arg(long)]
    init_config: bool,

    /// Print shell setup code for your shell rc file.
    /// Usage: eval "$(cplt --shell-setup --agent opencode)"
    /// Creates an alias for that agent's command that transparently runs cplt.
    /// Without --agent you get copilot.
    #[arg(long)]
    shell_setup: bool,

    /// Install the shell alias permanently into your shell rc file.
    /// Detects your shell (zsh/bash/fish) and appends the setup line for the
    /// agent named by --agent, copilot if you do not name one. Installing a
    /// second agent keeps the first. Safe to run multiple times. It will not
    /// add duplicates.
    #[arg(long)]
    shell_install: bool,

    /// With --shell-install: also put a PATH shim for every installed agent
    /// in ~/.local/share/cplt/bin, and that directory first on PATH in your rc
    /// files (a marked block, each file backed up before its first edit). The
    /// shims reach scripts, `zsh -c` and IDE-launched agents, which an alias
    /// cannot. Opt-in; `cplt --shell-uninstall` removes all of it.
    /// With --shell-setup: print the aliases of every shimmed agent (what the
    /// installed rc block evaluates).
    #[arg(long)]
    shims: bool,

    /// Remove what `--shell-install --shims` added: the rc file blocks, their
    /// backups, the files it created, and the shim directory.
    #[arg(long, conflicts_with_all = ["shell_install", "shell_setup"])]
    shell_uninstall: bool,

    /// [DEPRECATED: use `cplt doctor`] Run environment diagnostics and report
    /// what the sandbox will do. Checks auth mechanisms, Copilot CLI install,
    /// tool availability, and sandbox-critical paths. Exits 0 if all critical checks pass.
    #[arg(long, hide = true)]
    doctor: bool,

    /// Skip the interactive confirmation prompt and proceed immediately.
    /// Without it, cplt asks on a TTY only on the first launch in a project and
    /// when the profile changed; with --quiet it asks every launch, since the
    /// table is hidden. Required when stdin is not a TTY (CI, scripts, piped
    /// input). Can also be set in config: sandbox.yes = true
    #[arg(long, short = 'y')]
    yes: bool,

    /// Show the confirmation prompt even if sandbox.yes = true in the config file.
    /// Overrides the config setting for this run.
    #[arg(long)]
    no_yes: bool,

    /// Auto-approve all permissions from .cplt.toml for this run only.
    /// For CI/scripts where interactive approval isn't possible.
    /// Does not persist trust. Approvals apply to the current invocation only.
    #[arg(long)]
    accept_repo_config: bool,

    /// Suppress the startup configuration summary and non-essential messages.
    /// cplt always shows errors and warnings. Use this once you have reviewed
    /// the sandbox settings and no longer need to see them every time.
    /// It also hides the exit audit, and without --yes it asks for
    /// confirmation every launch, since the table is hidden.
    /// Can also be set in config: sandbox.quiet = true
    #[arg(long, short = 'q')]
    quiet: bool,

    /// Show the startup configuration summary even if sandbox.quiet = true
    /// in the config file. Overrides the config setting for this run.
    #[arg(long)]
    no_quiet: bool,

    /// Suppress the post-session project-change and network audit reports.
    /// After the sandboxed agent exits, cplt prints the net file changes from
    /// the session, measured from outside the sandbox against a pinned baseline
    /// commit. Can also be set in config: sandbox.audit = false.
    /// --quiet suppresses the report too.
    #[arg(long)]
    no_audit: bool,

    /// Show the full sandbox configuration table and the full post-session
    /// report. By default cplt prints the table only when it changed since the
    /// last launch in this project, and a short report after the session.
    #[arg(long)]
    verbose: bool,

    // --- Copilot pass-through flags ---
    // These are forwarded directly to the copilot process for convenience,
    // avoiding the need for -- when using common session-level flags.
    // Ignored when --agent is anything except Copilot.
    /// Resume a previous session. Use --resume to pick interactively,
    /// or --resume=NAME to resume a specific session by name or ID.
    /// Supported for Copilot (--resume), OpenCode (maps to --session),
    /// and Antigravity (maps to --conversation). Ignored for other agents.
    #[arg(long, value_name = "SESSION", num_args = 0..=1, require_equals = true, default_missing_value = "")]
    resume: Option<String>,

    /// Resume the most recent session in this directory.
    /// Supported for Copilot, OpenCode, Antigravity and goose (--continue).
    /// Ignored for other agents.
    #[arg(long = "continue", conflicts_with = "resume")]
    continue_session: bool,

    /// Enable remote control for the Copilot session.
    /// Allows monitoring and steering from GitHub.com or mobile.
    /// Copilot-only (ignored for other agents).
    #[arg(long)]
    remote: bool,

    /// Name the session for later resumption with --resume=NAME.
    /// Copilot and goose (goose maps it to `session --name`); ignored for
    /// other agents. An explicit --resume=ID wins over --name for goose,
    /// which treats them as alternative selectors.
    #[arg(long = "name", value_name = "SESSION")]
    session_name: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,

    /// Everything after -- is passed directly to the agent process.
    /// Example: cplt -- -p "fix the tests"
    #[arg(last = true, value_name = "AGENT_ARGS")]
    copilot_args: Vec<String>,
}

#[derive(Subcommand)]
enum Command {
    /// Manage cplt configuration.
    ///
    /// cplt reads config from `~/.config/cplt/config.toml` by default, or
    /// `$XDG_CONFIG_HOME/cplt/config.toml` when `config.toml` or `trust/` exists
    /// there; an empty XDG directory falls back to `~/.config/cplt`, so isolate
    /// harnesses with `CPLT_CONFIG=/path/to/config.toml`.
    ///
    /// Use `cplt config explain` to learn what each key does, `show` to see the
    /// merged result, `set` to save values, and `validate` to catch typos early.
    ///
    /// Use `--repo` with `config set` for project-specific permissions that
    /// should live in `.cplt.toml`, then approve them with `cplt trust`.
    #[command(after_help = "\
QUICK START:
  cplt config explain
    List all keys with their descriptions, current values, and set commands.

  cplt config explain sandbox.allow_docker
    Learn what a specific key does before enabling it.

  cplt config show
    Show the merged config file + defaults.

  cplt config set sandbox.quiet true
    Save a value without editing TOML.

  cplt config validate
    Catch typos and type errors before launch.
")]
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },

    /// Browse and edit global and repository settings interactively.
    ///
    /// Uses the same validation and TOML persistence as `cplt config set`.
    /// Requires an interactive terminal; use `cplt config` in scripts and CI.
    Settings,

    /// Update cplt to the latest release.
    ///
    /// Downloads the latest release from GitHub, verifies the SHA256
    /// checksum, and replaces the current binary atomically.
    ///
    /// If a package manager owns the binary — Homebrew, or apt via the `.deb`
    /// — directs you to that manager's upgrade command instead.
    Update {
        /// Only check if an update is available (don't download or install).
        #[arg(long)]
        check: bool,

        /// Force update even if already on the latest version.
        #[arg(long)]
        force: bool,
    },

    /// Update subscribed blocklists.
    ///
    /// Fetches, SHA256-verifies (when pinned), and caches every blocklist under
    /// [proxy.subscriptions] in your global config, then reports a per-list
    /// result. The next run unions the cached lists into the effective
    /// blocklist. Tighten-only and fail-open. A fetch failure keeps the
    /// last-good cache, and a pinned-hash mismatch rejects the download as
    /// tampering and keeps the last-good cache. Subscriptions are global only.
    /// A repo cannot add one.
    #[command(name = "update-lists")]
    UpdateLists,

    /// Put another repository in scope for this checkout, by name.
    ///
    /// `cplt link navikt/sykepenger-model` finds the checkout on this machine,
    /// verifies its origin really is that repository, and records the path in
    /// this project's local config as a named root. Equivalent to working out
    /// the path yourself and running `cplt config set --local
    /// sandbox.repo_dirs <dir>` — the difference is that cplt checks the
    /// directory is the repository you named.
    ///
    /// A named root gets read, write AND execute, like the project directory.
    /// Use `--allow-write` for a tree you only need to edit.
    Link {
        /// The repository, as `<owner>/<name>` (e.g. `navikt/cplt`).
        repo: String,

        /// The directory, when cplt should not go looking. Still verified
        /// against the identity.
        dir: Option<PathBuf>,

        /// Remove the link instead of adding it.
        #[arg(long, conflicts_with = "propose")]
        unlink: bool,

        /// Also add the repository to `[propose] repos` in this repository's
        /// `.cplt.toml`, so teammates get it offered by `cplt trust accept
        /// repos`. Commit the file afterwards.
        #[arg(long)]
        propose: bool,
    },

    /// Manage per-repo trust for .cplt.toml permissions.
    ///
    /// Shows, approves, or revokes trust for sandbox permissions
    /// requested in the current repository's .cplt.toml file.
    Trust {
        #[command(subcommand)]
        action: Option<TrustAction>,
    },

    /// Detect project tooling and generate a .cplt.toml config.
    ///
    /// Scans the project directory for build files, frameworks, and patterns,
    /// then generates sandbox permissions tailored to your stack.
    ///
    /// By default, prints a preview to stdout.
    /// Use --write to persist the generated .cplt.toml.
    Init {
        /// Write the generated config to .cplt.toml (default: preview to stdout).
        #[arg(long)]
        write: bool,

        /// Overwrite existing file (requires --write).
        #[arg(long, requires = "write", conflicts_with = "merge")]
        force: bool,

        /// Merge new detections into existing .cplt.toml (requires --write).
        /// Adds newly detected ports, paths, and flags without removing existing entries.
        #[arg(long, requires = "write")]
        merge: bool,

        /// Suppress ecosystem details, only show generated TOML.
        #[arg(long, short)]
        quiet: bool,

        /// Scan machine-level tools and generate personal config
        /// (~/.config/cplt/config.toml) instead of per-repo .cplt.toml.
        #[arg(long, short = 'g')]
        global: bool,
    },

    /// Will cplt work on this host for this agent? Offline; builds no sandbox.
    ///
    /// Prints the resolved agent, config sources and enforcement regime, then
    /// only what will fail and how to fix it. Paths are shown as `~/…` so the
    /// output can be pasted into an issue. Exits 0 unless something blocks the
    /// launch.
    Doctor {
        /// Also print the full inventory: tools, tool dirs, protected paths,
        /// agents found on PATH, project ecosystems. Absolute paths.
        #[arg(long)]
        verbose: bool,

        /// Same as the global `--agent`, accepted after `doctor` too.
        #[arg(long, value_name = "AGENT")]
        agent: Option<String>,

        /// Offer to fix what has a known host fix (installing bubblewrap,
        /// Ubuntu's AppArmor user-namespace profile): shows the commands, asks,
        /// runs them with sudo, then re-checks. Interactive terminals only.
        #[arg(long)]
        fix: bool,
    },

    /// Create a worktree through the managed-worktree broker (#531).
    ///
    /// Inside a cplt session with `sandbox.allow_git_worktrees` on,
    /// `cplt worktree add <name> <ref> [-b <new-branch>]` creates a worktree
    /// under `$CPLT_WORKTREE_ROOT` and prints its path. A local branch `<ref>`
    /// is checked out; `-b` creates a new branch at `<ref>`; anything else is
    /// checked out detached. The parent makes the checkout under the session
    /// read policy, with filters refused and hooks disabled, and publishes it
    /// only once the tree is validated.
    Worktree {
        #[command(subcommand)]
        action: WorktreeAction,
    },

    /// Brokered MCP servers (#824): `cplt mcp status [--json]`.
    Mcp {
        #[command(subcommand)]
        action: McpAction,
    },

    /// Inside a session: pipe stdio to the brokered MCP server `<id>`. Client
    /// configs get this as the server's command; it is not run by hand.
    #[command(name = "mcp-stdio", hide = true)]
    McpStdio { id: String },

    /// Inside a session: ask the MCP broker to open an https URL on the host.
    /// The `open`/`xdg-open` shims run this; it is not run by hand.
    #[command(name = "mcp-open-url", hide = true)]
    McpOpenUrl { url: String },

    /// Verify & explain sandbox enforcement.
    ///
    /// Runs probes inside the REAL resolved sandbox and proxy, the same policy
    /// the agent would get, and reports for each whether cplt allows or blocks
    /// it, why, and the exact fix. Honours the policy-affecting flags. Put them
    /// before `check`, e.g. `cplt --preset strict check`.
    ///
    /// With no subcommand it runs a battery demonstrating enforcement and exits
    /// non-zero if the sandbox is NOT enforcing, or if the policy blocks
    /// something the agent is expected to reach (useful in CI).
    ///
    /// EXAMPLES:
    ///   cplt check
    ///     Enforcement battery + one-line verdict.
    ///   cplt --preset strict check --json
    ///     Machine-readable battery for CI.
    ///   cplt check path ~/.ssh/id_rsa
    ///     Probe a filesystem path (read, and --write).
    ///   cplt check net evil.example
    ///     Probe a domain against the proxy policy.
    ///   cplt check exec docker
    ///     Report whether a command would run or is gated.
    #[command(after_help = "\
NOTE:
  Probes reflect cplt's resolved policy. A passing network probe means only
  that cplt is not blocking the target. It does not mean the host is up, or
  that an arbitrary agent action behaves the same way.")]
    Check {
        #[command(subcommand)]
        target: Option<CheckTarget>,

        /// Emit machine-readable JSON instead of the human report.
        #[arg(long, global = true)]
        json: bool,
    },

    /// Run an arbitrary command inside the sandbox.
    ///
    /// Uses the same sandbox as `--agent shell`: filesystem isolation,
    /// env filtering, network proxy, etc.
    ///
    /// cplt passes stdin, stdout, and stderr straight through and forwards the
    /// child process exit code. No startup banner and no confirmation prompt,
    /// so it pipes and aliases cleanly.
    ///
    /// All top-level cplt flags work, written BEFORE `exec`:
    /// --project-dir, --allow-read, --with-proxy, etc.
    ///
    /// The command starts in the current directory when that is inside the
    /// project or another granted repository root, so `cd apps/web && cplt
    /// exec -- npm test` runs in apps/web. From anywhere else, or from under a
    /// --deny-path, it starts in the project root.
    ///
    /// EXAMPLES:
    ///   cplt exec -- npm install
    ///   cplt --allow-lifecycle-scripts exec -- npm install
    ///   cplt --project-dir /path/to/repo exec -- make build
    ///   cplt exec -c "npm install && npm test"
    ///   alias npm="cplt exec -- npm"
    Exec {
        /// Run CMD via the shell interpreter ($SHELL -c CMD).
        /// Useful for shell built-ins and compound commands.
        /// Example: cplt exec -c "npm install && npm test"
        #[arg(short = 'c', value_name = "CMD", conflicts_with = "cmd")]
        shell_cmd: Option<String>,

        /// The command and its arguments (everything after --).
        #[arg(last = true, value_name = "CMD")]
        cmd: Vec<String>,
    },

    /// [internal] Evaluate a gh command against the proxy policy.
    ///
    /// Called by the gh wrapper script inside the sandbox. Not intended
    /// for direct use. Evaluates the command, passes through if allowed,
    /// or exits with an error if blocked.
    #[command(hide = true)]
    GhGate {
        /// Path to the real gh binary.
        #[arg(long)]
        real_gh: PathBuf,

        /// Repository scope captured before the sandboxed agent started.
        /// Repeatable: the launch repository plus each `--repo-dir` root.
        #[arg(long)]
        repo_scope: Vec<String>,

        /// Trusted Git binary used to verify implicit repository targets from cwd.
        #[arg(long)]
        real_git: Option<PathBuf>,

        /// Enforcement mode: block, warn, or audit.
        #[arg(long, default_value = "block")]
        mode: String,

        /// Enable repository scope checking.
        #[arg(long, default_value_t = true)]
        scope_check: bool,

        /// Disable repository scope checking.
        #[arg(long, conflicts_with = "scope_check")]
        no_scope_check: bool,

        /// Block `gh auth token` (credential exfiltration prevention).
        #[arg(long, default_value_t = true)]
        block_auth_token: bool,

        /// Allow `gh auth token`.
        #[arg(long, conflicts_with = "block_auth_token")]
        no_block_auth_token: bool,

        /// Policy for unrecognized commands: "block" or "allow".
        #[arg(long, default_value = "block")]
        unknown_command: String,

        /// Allow `gh api` write operations (POST/PATCH/PUT and input flags), scope-checked.
        #[arg(long, default_value_t = false)]
        allow_api_write: bool,

        /// Block `gh api` write operations (override for --allow-api-write).
        #[arg(long, conflicts_with = "allow_api_write")]
        no_allow_api_write: bool,

        /// Allow `gh pr merge` into a ruleset-protected branch.
        #[arg(long, default_value_t = false)]
        allow_pr_merge: bool,

        /// GitHub host the guard accepts (`gh_guard.hosts`). Repeatable;
        /// github.com when none is given.
        #[arg(long = "gh-host")]
        gh_host: Vec<String>,

        /// gh extension the guard lets run (`gh_guard.allow_extensions`). Repeatable.
        #[arg(long = "allow-extension")]
        allow_extension: Vec<String>,
        /// gh's config dir as located at launch; every real `gh` the gate runs
        /// reads its config from here, whatever the agent's environment says.
        #[arg(long)]
        gh_config_dir: Option<PathBuf>,
        /// `XDG_DATA_HOME` that puts gh's data dir where it was at launch;
        /// pinned the same way.
        #[arg(long)]
        gh_xdg_data_home: Option<PathBuf>,

        /// Block `gh pr merge` (override for --allow-pr-merge).
        #[arg(long, conflicts_with = "allow_pr_merge")]
        no_allow_pr_merge: bool,

        /// gh arguments to evaluate and potentially pass through.
        #[arg(last = true)]
        args: Vec<String>,
    },

    /// [internal] Evaluate a git command against push prevention policy.
    ///
    /// Called by the git wrapper script inside the sandbox. Blocks push
    /// operations while allowing all other git commands.
    #[command(hide = true)]
    GitGate {
        /// Path to the real git binary.
        #[arg(long)]
        real_git: PathBuf,

        /// Enforcement mode: block, warn, or audit.
        #[arg(long, default_value = "block")]
        mode: String,

        /// Whether push prevention is enabled ("true" or "false").
        #[arg(long, default_value = "true")]
        prevent_push: String,

        /// Whether force push prevention is enabled ("true" or "false").
        #[arg(long, default_value = "true")]
        prevent_force_push: String,

        /// Only block pushes to default branch (main/master). Allows pushes to feature branches.
        #[arg(long, default_value = "false")]
        protect_default_branch_only: String,

        /// JSON-encoded allow_push rules (structured push exceptions).
        #[arg(long, default_value = "")]
        allow_push_rules: String,

        /// JSON-encoded repository facts captured at launch (default branch per
        /// remote). Baked into the wrapper so the guard never re-derives them
        /// from agent-writable state inside the sandbox.
        #[arg(long, default_value = "")]
        repo_facts: String,

        /// git arguments to evaluate and potentially pass through.
        #[arg(last = true)]
        args: Vec<String>,
    },
}

#[derive(Subcommand)]
enum CheckTarget {
    /// Probe filesystem access to PATH inside the sandbox.
    ///
    /// Runs a hermetic read probe, and with --write a write probe, inside the
    /// real sandbox, then reports allowed or blocked, why, and the fix. It
    /// reads nothing from the file and never changes user state.
    Path {
        /// The path to probe (file or directory).
        path: PathBuf,

        /// Also probe write access (creates and removes a probe file for
        /// directories; append-opens an existing file without writing bytes).
        #[arg(long)]
        write: bool,
    },

    /// Probe a CONNECT to DOMAIN[:PORT] under the resolved proxy policy.
    ///
    /// Blocked targets never leave cplt. An allowed target additionally gets a
    /// real outbound connection attempt to confirm reachability (skip with
    /// --no-connect for a static, policy-only answer).
    Net {
        /// Target as `domain` or `domain:port` (default port 443).
        target: String,

        /// Explain from policy only. Makes no outbound connection.
        #[arg(long)]
        no_connect: bool,
    },

    /// Report whether CMD would run, is guard-blocked, or needs an allow_*.
    Exec {
        /// The command and its arguments.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        cmd: Vec<String>,
    },
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Validate config file for syntax errors and unknown keys.
    ///
    /// Catches typos like `inherit_evn = true` that are silently
    /// ignored at runtime. Also warns about dangerous settings.
    Validate,

    /// Show effective configuration (file values + defaults).
    ///
    /// Displays what cplt would use at runtime based on the config file,
    /// without CLI flag overrides (those are ephemeral per-invocation).
    Show,

    /// Print config file path.
    ///
    /// Useful for scripting: $EDITOR $(cplt config path)
    Path {
        /// Print the per-repo user config path for this project instead,
        /// whether or not the file exists.
        #[arg(long, short = 'l')]
        local: bool,
    },

    /// Create a starter config file with documented defaults.
    ///
    /// Creates ~/.config/cplt/config.toml with all options commented out
    /// and explained. Will not overwrite an existing file.
    Init,

    /// Get a config value (from file, or default if not set).
    ///
    /// Prints the value to stdout for scripting.
    /// Example: cplt config get sandbox.quiet
    Get {
        /// Config key in section.key format (e.g., sandbox.quiet, proxy.port)
        key: String,

        /// Emit one JSON object: {"schema":1,"key":...,"value":...,"source":
        /// "default|cli|local|user|managed|repo","set":bool}. Booleans and lists
        /// only (other keys: exit 3). Unknown key: exit 2.
        #[arg(long)]
        json: bool,
    },

    /// Set a config value. Creates the config file if it doesn't exist.
    ///
    /// Array keys take several values at once; nothing is written unless
    /// every value is accepted.
    /// Example: cplt config set sandbox.quiet true
    /// Example: cplt config set allow.localhost 5432 8099
    Set {
        /// Config key in section.key format (e.g., sandbox.quiet, proxy.port)
        key: String,

        /// Value(s) to set. Several only for array keys. With --unset, the
        /// array elements to remove (omit to remove the whole key)
        #[arg(value_name = "VALUE")]
        values: Vec<String>,

        /// Append value to an array key instead of replacing.
        /// `set` already appends for array keys, so --append is optional.
        #[arg(long)]
        append: bool,

        /// Remove from config. For scalar keys: removes the key entirely.
        /// For array keys with values: removes those elements from the array.
        /// For array keys without a value: removes the entire key.
        #[arg(long)]
        unset: bool,

        /// Required when setting dangerous keys to true
        /// (sandbox.inherit_env, sandbox.allow_tmp_exec)
        #[arg(long)]
        force: bool,

        /// Write to the repo-local .cplt.toml (proposed/deny settings).
        /// Relaxations go under [propose], tightenings under [deny].
        #[arg(long, short = 'r', conflicts_with = "global")]
        repo: bool,

        /// Write to the global config (~/.config/cplt/config.toml).
        /// This is the default behavior.
        #[arg(long, short = 'g', conflicts_with = "repo")]
        global: bool,

        /// Write to this project's per-repo user config, outside the
        /// repository, at ~/.config/cplt/local/<hash>.toml. Requires a git
        /// repository: the file is keyed on the checkout's canonical path.
        #[arg(long, short = 'l', conflicts_with_all = ["repo", "global"])]
        local: bool,
    },

    /// Remove a config value. Same as `config set <KEY> [VALUES...] --unset`.
    ///
    /// For array keys with values: removes those elements. Without values,
    /// or for scalar keys: removes the whole key, reverting to the default.
    /// Example: cplt config unset allow.exec "~/Library/pnpm/global"
    /// Example: cplt config unset sandbox.quiet
    Unset {
        /// Config key in section.key format (e.g., allow.read, sandbox.quiet)
        key: String,

        /// Array elements to remove (omit to remove the whole key)
        #[arg(value_name = "VALUE")]
        values: Vec<String>,

        /// Remove from the repo-local .cplt.toml.
        #[arg(long, short = 'r', conflicts_with = "global")]
        repo: bool,

        /// Remove from the global config (~/.config/cplt/config.toml).
        /// This is the default behavior.
        #[arg(long, short = 'g', conflicts_with = "repo")]
        global: bool,

        /// Remove from this project's per-repo user config
        /// (~/.config/cplt/local/<hash>.toml).
        #[arg(long, short = 'l', conflicts_with_all = ["repo", "global"])]
        local: bool,
    },

    /// Print an agent's effective network hosts (built-in plus hosts detected on this machine).
    ///
    /// Agent hosts (model, auth, telemetry) stay reachable under a user
    /// allowlist. The default allowlist is those plus the package registries
    /// that `proxy.default_allowlist` adds.
    /// Example: cplt config hosts --agent copilot --json
    Hosts {
        /// Agent to list hosts for (copilot, opencode, antigravity, ...).
        #[arg(long, value_name = "AGENT")]
        agent: String,

        /// Emit JSON: {"version":1,"agent_hosts":[...],"default_allowlist":[...]}.
        #[arg(long)]
        json: bool,
    },

    /// Inspect the per-repo user configs under ~/.config/cplt/local/.
    #[command(subcommand)]
    Local(LocalAction),

    /// Explain what config keys do.
    ///
    /// Without a key, lists all keys grouped by section.
    /// With a key, shows the description, current value, default, and the
    /// matching `cplt config set ...` command.
    #[command(after_help = "\
EXAMPLES:
  cplt config explain
    Browse all config keys by section.

  cplt config explain sandbox.allow_jvm_attach
    See why Gradle/MockK/Mockito inline mocking may need JVM attach.

  cplt config explain sandbox.allow_docker
    See why Docker access is treated as dangerous.

  cplt config explain allow.read
    Learn how repeated values are merged.
")]
    Explain {
        /// Config key to explain (omit to list all)
        key: Option<String>,
    },
}

#[derive(Subcommand)]
enum McpAction {
    /// The broker specs cplt reads, and why any were rejected.
    Status {
        /// Machine-readable output (versioned schema).
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum WorktreeAction {
    /// Create a worktree `<name>` at `<ref>`.
    ///
    /// A local branch is checked out on that branch, unless another worktree
    /// has it. A tag or commit is checked out detached.
    Add {
        /// Directory name under `$CPLT_WORKTREE_ROOT`: letters, digits, `.`, `_`, `-`.
        name: String,
        /// Branch, tag or commit to check out.
        reference: String,
        /// Create this new branch at `<ref>` and check it out. Refused if it exists.
        #[arg(short = 'b', value_name = "NEW_BRANCH")]
        branch: Option<String>,
    },
    /// Remove a managed worktree. The branch is kept.
    ///
    /// Only linked worktrees directly under `$CPLT_WORKTREE_ROOT` that git
    /// lists for this repository. Refused with local changes unless `--force`.
    Remove {
        /// Worktree name, or its path under `$CPLT_WORKTREE_ROOT`.
        path: String,
        /// Remove even with modified or untracked files (they are lost).
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum LocalAction {
    /// List every per-repo user config, with the project each belongs to.
    ///
    /// The files are named by a hash of the project path, so this is the only
    /// way to find the ones left behind by a checkout that moved or was
    /// deleted.
    List,
}

#[derive(Subcommand)]
enum TrustAction {
    /// Show trust status for the current repository.
    ///
    /// Displays what .cplt.toml requests and which permissions are approved.
    Show {
        /// Emit JSON: {"version":1,"state":...,"proposed":[...],"command":...}.
        /// The state comes from the rule the launch applies.
        #[arg(long)]
        json: bool,
    },

    /// Approve specific permissions from .cplt.toml.
    ///
    /// Example: cplt trust accept allow_jvm_attach allow_docker
    Accept {
        /// Permission keys to approve (e.g. allow_jvm_attach, allow_docker,
        /// or `repos` for the repositories listed in `[propose] repos`).
        /// Without arguments, shows pending permissions and prompts for confirmation.
        keys: Vec<String>,

        /// Approve all permissions without prompting.
        #[arg(long)]
        all: bool,

        /// Approve only if the proposal still has this content hash, as
        /// printed by `cplt trust` and `cplt trust show --json`.
        #[arg(long, value_name = "CONTENT_HASH")]
        hash: Option<String>,
    },

    /// Revoke trust for specific permissions.
    ///
    /// Example: cplt trust revoke allow_docker
    Revoke {
        /// Keys to revoke (e.g. allow_docker).
        /// Use --all to revoke all trust for this repo.
        #[arg(required_unless_present = "all")]
        keys: Vec<String>,

        /// Revoke all trust for this repo.
        #[arg(long)]
        all: bool,

        /// With --all: release recorded [deny] entries without a prompt, only
        /// if they are still exactly the set this hash was printed for.
        #[arg(long, requires = "all")]
        hash: Option<String>,
    },
}

/// Why `--local` refuses outside a git repository.
///
/// The file is keyed on the canonical project directory, so falling back to
/// the current directory would write a file keyed on wherever the user
/// happened to stand — one they would never find again.
const NOT_A_REPOSITORY: &str = "--local needs a git repository: the file is keyed on the checkout's \
     canonical path.\n  For a setting that applies everywhere, use: cplt config set <KEY> <VALUE>";

// ── Display labels (single source of truth for consistent CLI output) ──
const SOURCE_GIT_HEAD: &str = "git HEAD (tamper-proof)";
const SOURCE_WORKING_TREE: &str = "working tree (⚠ not committed)";
const LABEL_DENY_APPLIED: &str = "(applied)";
const LABEL_ALLOW_APPROVED: &str = "(approved)";
const LABEL_ALLOW_PENDING: &str = "(pending approval)";
const STATUS_APPROVED: &str = "✓ approved";
const STATUS_PENDING: &str = "○ pending";
/// Said by the launch and by `cplt trust` about an approval this checkout's
/// `.cplt.toml` no longer asks for (#560): the status, then the way out.
/// "Changed" was wrong there: it sent the user to `trust accept`, which then
/// found nothing to approve.
///
/// "This checkout", never "the proposal is gone": approvals match per
/// repository (#527), so a worktree on a branch that proposes nothing sees the
/// entry the main checkout still uses. Linked roots are named, because the
/// approval still grants them through `sandbox.repo_dirs`.
fn approval_outlived(linked: &[trust::LinkedRepo]) -> (String, &'static str) {
    const BASE: &str =
        "Approval on file, but this checkout's .cplt.toml proposes nothing that needs approval.";
    if linked.is_empty() {
        (
            format!("{BASE} It grants nothing here."),
            "`cplt trust accept --all` removes it, for every worktree of this repository.",
        )
    } else {
        let roots: Vec<String> = linked
            .iter()
            .map(|r| cplt::audit::escape_path(&r.path))
            .collect();
        (
            format!(
                "{BASE} The repositories it linked are still granted (read+write+exec): {}.",
                roots.join(", ")
            ),
            "`cplt trust revoke --all` removes it and unlinks them, for every worktree of this \
             repository.",
        )
    }
}

fn source_label(source: repo_config::RepoConfigSource) -> &'static str {
    match source {
        repo_config::RepoConfigSource::GitHead => SOURCE_GIT_HEAD,
        repo_config::RepoConfigSource::WorkingTree => SOURCE_WORKING_TREE,
        _ => "unknown",
    }
}

/// The repo containing the process cwd; no project dir is known yet.
fn detect_project_root() -> Option<PathBuf> {
    cplt::git::project_root(Path::new(".")).ok()
}

/// The toplevel of the git repository containing `dir`, canonicalized.
///
/// `None` when `dir` is not in a repository (or there is no trusted git, in
/// which case nothing can be verified and the caller must refuse).
fn git_toplevel(dir: &Path) -> Option<PathBuf> {
    cplt::git::project_root(dir)
        .ok()
        .and_then(|p| std::fs::canonicalize(p).ok())
}

/// Where a named repository root came from.
///
/// Carried through validation and into the startup summary: a root a human
/// typed and a root a file has been carrying for weeks fail and appear
/// differently, and the second is the one the user has forgotten about.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RepoDirSource {
    /// A `--repo-dir` flag on this command line.
    Flag,
    /// `sandbox.repo_dirs` in the per-repo local config at this path (#340).
    Local(PathBuf),
}

impl RepoDirSource {
    /// How a refusal names the entry. Every message in `validate_repo_dirs`
    /// starts with this, so a persisted root says where it is written down
    /// instead of blaming a flag nobody passed.
    fn describe(&self, raw: &Path) -> String {
        match self {
            Self::Flag => format!("--repo-dir {}", raw.display()),
            Self::Local(file) => format!(
                "sandbox.repo_dirs entry {} in {}",
                raw.display(),
                file.display()
            ),
        }
    }

    /// The one-word label the startup summary shows in the source column.
    fn label(&self) -> &'static str {
        match self {
            Self::Flag => "--repo-dir",
            Self::Local(_) => "local config",
        }
    }
}

/// A validated named repository root, with where it was named.
#[derive(Debug, Clone)]
struct RepoRoot {
    dir: PathBuf,
    source: RepoDirSource,
}

/// The first symlink met while resolving `path` hop by hop whose own location
/// lies in `tree`, following every link's target, so `/a -> <tree>/b -> /c`
/// is caught too. A chain over 40 links counts as a hit (fail closed).
fn symlink_hop_inside(path: &Path, tree: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let mut todo: std::collections::VecDeque<std::ffi::OsString> =
        path.iter().map(ToOwned::to_owned).collect();
    let mut cur = PathBuf::new();
    let mut hops = 0;
    while let Some(part) = todo.pop_front() {
        match Path::new(&part).components().next() {
            Some(Component::RootDir | Component::Prefix(_)) => cur = PathBuf::from(&part),
            Some(Component::ParentDir) => {
                cur.pop();
            }
            Some(Component::Normal(_)) => {
                let next = cur.join(&part);
                if next
                    .symlink_metadata()
                    .is_ok_and(|m| m.file_type().is_symlink())
                {
                    hops += 1;
                    let real_parent = std::fs::canonicalize(&cur).unwrap_or_else(|_| cur.clone());
                    if hops > 40 || real_parent.starts_with(tree) {
                        return Some(next);
                    }
                    // A link that vanished or changed since the stat: refuse.
                    let Ok(target) = std::fs::read_link(&next) else {
                        return Some(next);
                    };
                    for c in target.iter().rev() {
                        todo.push_front(c.to_owned());
                    }
                    continue;
                }
                cur = next;
            }
            _ => {}
        }
    }
    None
}

/// Validate the named repository roots against the launch repository.
///
/// The roots are the union of `--repo-dir` flags and `sandbox.repo_dirs` from
/// the per-repo local config (#340), deduped, flags first, order preserved. A
/// flag *adds to* the persisted set; it never replaces it.
///
/// A named root is a first-class repository the agent works in, not a grant:
/// stage 1 accepts only roots *nested* in the project directory, which already
/// carries the filesystem access as one subtree, so naming one declares its
/// identity and changes no file rule.
///
/// Every rule below reapplies to the persisted entries on every launch, not
/// only when they are written. The file may be weeks old and the tree it names
/// is agent-writable, so a root that was a real repository when it was written
/// may since have become a symlink, moved, or stopped being one. Validating at
/// write time only would be a grant that outlives its own evidence.
///
/// Every refusal here is a launch-time refusal on purpose. The set decides what
/// `gh` may target and what `GH_REPO` is pinned to, so a root that is not the
/// repository the user thinks it is would misdirect writes — the #213 shape.
fn validate_repo_dirs(
    cli_dirs: &[PathBuf],
    local_dirs: &[String],
    local_file: Option<&Path>,
    project_dir: &Path,
    home_dir: &Path,
) -> anyhow::Result<Vec<RepoRoot>> {
    // Flags first, then the persisted set: the union is order-preserving and
    // the flag is what the user typed just now.
    let mut named: Vec<(PathBuf, RepoDirSource)> = cli_dirs
        .iter()
        .map(|d| (d.clone(), RepoDirSource::Flag))
        .collect();
    if let Some(file) = local_file {
        // Absolute or `~/` only, enforced by the local layer at both write and
        // load; anchoring a relative entry to `~/.config/cplt` — the only
        // anchor the global file has — would name nothing a repository lives at.
        for entry in local_dirs {
            named.push((
                config::expand_tilde(entry),
                RepoDirSource::Local(file.to_path_buf()),
            ));
        }
    }
    if named.is_empty() {
        return Ok(Vec::new());
    }
    if git_toplevel(project_dir).as_deref() != Some(project_dir) {
        bail!(
            "--repo-dir needs the launch directory to be a git repository, and\n  \
             {}\n  \
             is not one (or its toplevel is elsewhere). A plain directory holding \
             repositories is `--project-dir <parent>`, which grants the whole tree \
             without claiming any repository identity.",
            project_dir.display()
        );
    }
    let mut roots: Vec<RepoRoot> = Vec::new();
    for (raw, source) in &named {
        let raw = raw.as_path();
        let named_as = source.describe(raw);
        let dir = config::canonicalize_strict(raw)
            .map_err(|e| anyhow::anyhow!("Cannot resolve {named_as}: {e}"))?;

        // The FINAL component must not be a symlink. The project dir is
        // agent-writable, so a symlink planted there last session would silently
        // redirect the identity this launch grants (#216's confused deputy, one
        // level down). A symlinked *ancestor* is deliberately tolerated: it is
        // part of the path the user typed to reach the tree, not the name of the
        // repository this launch pins to.
        let absolute = std::path::absolute(raw)
            .map_err(|e| anyhow::anyhow!("Cannot resolve {named_as}: {e}"))?;
        // `absolute` does not fold `..`, so a trailing one leaves no leaf to
        // check and would walk straight past the refusal below.
        if absolute
            .components()
            .any(|c| c == std::path::Component::ParentDir)
        {
            bail!(
                "{named_as} contains a '..' component, which hides which \
                 directory is actually named. Name the directory itself."
            );
        }
        let unresolved_leaf = match (absolute.parent(), absolute.file_name()) {
            (Some(parent), Some(name)) => std::fs::canonicalize(parent).map(|p| p.join(name)).ok(),
            // A filesystem root has no leaf to plant a symlink as; `is_unsafe_root`
            // refuses it below anyway.
            _ => Some(dir.clone()),
        };
        if unresolved_leaf.as_ref() != Some(&dir) {
            // On a case-insensitive filesystem `canonicalize` returns the on-disk
            // spelling, so a case variant lands here too — say so rather than
            // blaming a symlink that is not there.
            if unresolved_leaf
                .as_ref()
                .is_some_and(|leaf| leaf.as_os_str().eq_ignore_ascii_case(dir.as_os_str()))
            {
                bail!(
                    "{named_as} differs in case from the directory on disk,\n  {}\n  \
                     Name it with the on-disk spelling.",
                    dir.display()
                );
            }
            bail!(
                "{named_as} resolves through a symlink, to\n  {}\n  \
                 A symlink inside the project directory is agent-writable, so the \
                 repository it names could be changed between sessions. Name the \
                 real path.",
                dir.display()
            );
        }

        // The same holds for a symlinked directory on the way, when it sits
        // inside the project: the agent can repoint it between sessions.
        if let Some(link) = symlink_hop_inside(&absolute, project_dir) {
            bail!(
                "{named_as} passes through a symlink inside the project directory,\n  {}\n  \
                 which is agent-writable, so the repository it names could be changed \
                 between sessions. Name the real path.",
                link.display()
            );
        }

        if dir == project_dir {
            bail!("{named_as} is the launch repository itself, which is always in scope.");
        }
        if project_dir.starts_with(&dir) {
            bail!(
                "{named_as} contains the launch repository; launch from it and name the \
                 inner one."
            );
        }
        if is_unsafe_root(&dir, home_dir) {
            bail!(
                "cplt refuses to treat '{}' as a repository, it is too broad.",
                dir.display()
            );
        }
        match git_toplevel(&dir) {
            Some(top) if top == dir => {}
            // A plain directory inside the launch repository is not a
            // repository of its own, and pointing at the launch repo's toplevel
            // would only name something this flag refuses anyway.
            Some(top) if top == project_dir => bail!(
                "{named_as} is a plain directory in the launch repository, not a \
                 repository of its own; for a plain directory use `--allow-write`."
            ),
            Some(top) => bail!(
                "{named_as} is inside a repository but is not its toplevel. Name the \
                 toplevel instead:\n  {}",
                top.display()
            ),
            None => bail!(
                "{named_as} is not a git repository; for a plain directory use \
                 `--allow-write`."
            ),
        }
        // Dedup rather than refuse across sources: naming with `--repo-dir` a
        // root the local file already carries is how a user re-states the set,
        // not an error. Two spellings of the same root within one source are
        // still a mistake worth naming.
        if let Some(seen) = roots.iter().find(|r| r.dir == dir) {
            if seen.source == *source {
                bail!("{named_as} was given twice.");
            }
            continue;
        }
        roots.push(RepoRoot {
            dir,
            source: source.clone(),
        });
    }
    Ok(roots)
}

// Use library's is_unsafe_root
use cplt::is_unsafe_root;
use cplt::sandbox::ToolRoot;
use cplt::ui;

/// The launch confirmation. It names the way to turn itself off because the
/// prompt appears on every interactive launch and `sandbox.yes` was found only
/// by reading the source (navikt/copilot#1348). The summary above it still
/// prints either way.
const CONFIRM_PROMPT: &str =
    "Proceed? (skip once with --yes, or always with `cplt config set sandbox.yes true`) [y/N] ";

/// The launch asks `Proceed?` whatever was confirmed before (pending
/// `.cplt.toml` keys, `--no-yes`) unless `--yes` skips the question. The
/// summary shows the full table in exactly that case, so the user never
/// confirms a profile they were not shown (#1316).
fn prompt_forced(yes: bool, pending_or_no_yes: bool) -> bool {
    !yes && pending_or_no_yes
}

/// Whether a controlling terminal is there to prompt on.
fn has_tty() -> bool {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .is_ok()
}

/// Ask before launching unless `--yes` was given or this exact profile was
/// confirmed before on a TTY, then record the profile as confirmed. Recording
/// only after a yes means a declined launch prompts again next time. The
/// record lives in cplt's state dir, which the sandbox denies, so the agent
/// cannot mark a widened profile as confirmed.
///
/// Untrusted `.cplt.toml` keys and an explicit `--no-yes` (`pending`) always ask. Only a launch where a
/// person saw the full table on a TTY records: a scripted `--yes` run must not
/// pre-confirm the next interactive one.
fn confirm_launch(
    resolved: &config::Resolved,
    confirm: Option<&cplt::launch_state::Confirmation>,
    pending: bool,
    home: &Path,
    project: &Path,
    agent: cplt::agent::Agent,
) -> anyhow::Result<()> {
    let seen = !pending && confirm.is_some_and(|c| c.confirmed);
    if seen && !resolved.yes {
        if ui::verbose() {
            ui::info("Profile unchanged since you last confirmed it; not asking again");
        }
        if let Some(c) = confirm {
            c.record_display(home, project);
        }
        return Ok(());
    }
    if let Err(e) = prompt_confirm(resolved.yes, resolved.quiet, agent) {
        bail!("{e}");
    }
    // Only a person who answered y records; `--yes` answered nothing.
    if let Some(c) = confirm {
        if should_record(c, resolved.yes) {
            c.record(home, project);
        }
        // After the answer: a declined launch keeps the old display record.
        c.record_display(home, project);
    }
    Ok(())
}

/// A confirmation records only after the full table was shown on a TTY and a
/// person typed y. `--yes` skips the question, so it must not record.
fn should_record(confirm: &cplt::launch_state::Confirmation, auto_yes: bool) -> bool {
    confirm.shown && !auto_yes
}

/// Prompt the user to confirm the sandbox configuration.
///
/// Returns Ok(()) if the user confirms, Err with message if they decline or
/// if no TTY is available without --yes.
fn prompt_confirm(auto_yes: bool, quiet: bool, agent: cplt::agent::Agent) -> Result<(), String> {
    if auto_yes {
        if !quiet && ui::verbose() {
            ui::info("Auto-confirmed (--yes)");
        }
        return Ok(());
    }

    // Try to open /dev/tty for the controlling terminal.
    // This works even if stdin is piped.
    let Ok(tty) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
    else {
        return Err(
            "No TTY available for confirmation. Use --yes for non-interactive runs.".to_string(),
        );
    };

    if quiet {
        eprint!(
            "{}[cplt]{} Proceed with sandboxed {}? (run without --quiet to review config) [y/N] ",
            ui::color(ui::BLUE),
            ui::color(ui::RESET),
            agent.display_name()
        );
    } else {
        eprint!(
            "{}[cplt]{} {CONFIRM_PROMPT}",
            ui::color(ui::BLUE),
            ui::color(ui::RESET)
        );
    }

    // TERM and HUP are caught here, and the read restarts after a caught signal
    // (SA_RESTART), so it runs in a thread while this one watches for a stop.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::BufRead;
        let mut line = String::new();
        let read = std::io::BufReader::new(tty).read_line(&mut line);
        let _ = tx.send(read.map(|_| line));
    });
    let line = loop {
        cplt::supervisor::checkpoint().map_err(|e| e.to_string())?;
        match rx.recv_timeout(std::time::Duration::from_millis(50)) {
            Ok(Ok(line)) => break line,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Ok(Err(_)) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err("Failed to read confirmation input".to_string());
            }
        }
    };

    let answer = line.trim().to_lowercase();
    if answer == "y" || answer == "yes" {
        Ok(())
    } else {
        Err("Aborted by user".to_string())
    }
}

/// Canonicalize a list of allow paths, warning on failures and dropping one
/// whose spelling takes a symlink into a credential (#551).
fn canonicalize_paths(paths: &[PathBuf], flag_name: &str) -> Vec<PathBuf> {
    paths
        .iter()
        .filter_map(|p| match config::canonicalize_strict(p) {
            Ok(c) => {
                let spelled = std::path::absolute(p).unwrap_or_default();
                if config::nofollow_names_symlink(&spelled) {
                    let why = config::NOFOLLOW_LINK_MESSAGE;
                    ui::warn(&format!("{flag_name} path {} {why}", p.display()));
                    return None;
                }
                if let Some(target) = config::allow_path_credential_hop(&spelled) {
                    let why = config::credential_hop_message(&target);
                    ui::warn(&format!("{flag_name} path {} {why}", p.display()));
                    return None;
                }
                Some(c)
            }
            Err(e) => {
                ui::warn(&format!("{flag_name} path {}: {e}", p.display()));
                None
            }
        })
        .collect()
}

/// Canonicalize deny-paths, failing on any error (security: silent drops are dangerous).
fn canonicalize_deny_paths(paths: &[PathBuf]) -> anyhow::Result<Vec<PathBuf>> {
    paths
        .iter()
        .map(|p| {
            config::canonicalize_strict(p).with_context(|| {
                format!(
                    "--deny-path {} cannot be resolved.\n\
                     Silently dropping deny rules is a security risk.",
                    p.display()
                )
            })
        })
        .collect()
}

/// Quote `s` for a POSIX shell when it holds anything but plain path characters.
fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-+@%:,=".contains(c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// Grant sandbox access to tool paths relocated via env vars (e.g. `GOPATH`,
/// `CARGO_HOME`, `NODE_PATH`).
///
/// cplt allowlists each tool's *default* directory (e.g. `~/go`, `~/.cargo`),
/// but when a user overrides one of these env vars to a custom path and that
/// value is passed into the sandbox, the custom path is not in the allow set,
/// so builds fail (e.g. `GOPATH=/custom` → `go build` cannot write there).
///
/// We read the *parent* process env (the well-known tool vars all reach the
/// sandbox via the env allowlist), compute the implied read/write paths, then
/// canonicalize and drop any that don't exist — Landlock requires an existing
/// path to open, and macOS SBPL rules for missing paths are inert. Paths are
/// merged into `allow_read`/`allow_write`, which the backends already handle;
/// this only ever *adds* access.
///
/// Vars whose default location is split into `HOME_TOOL_DIRS` entries with
/// different postures (`CARGO_HOME` → `.cargo/{bin,registry,git}`) are not
/// granted as one tree: they come back as `ToolRoot`s that relocate those
/// entries, so `$CARGO_HOME/bin` stays exec-only and never writable (#152).
fn merge_tool_path_env_overrides(
    resolved: &mut config::Resolved,
    home: &Path,
    project_dir: &Path,
    repo_dirs: &[PathBuf],
) -> Vec<ToolRoot> {
    let mut roots = Vec::new();
    // Read only the handful of recognized tool-path vars rather than snapshotting
    // the entire parent environment — no need to copy unrelated secrets (tokens,
    // credentials) into a Vec just to inspect a fixed, small set of names.
    let env: Vec<(String, String)> = cplt::sandbox::TOOL_PATH_ENV_VARS
        .iter()
        .filter_map(|tv| {
            std::env::var(tv.name)
                .ok()
                .map(|v| (tv.name.to_string(), v))
        })
        .collect();
    for ovr in cplt::sandbox::tool_path_env_overrides(&env, home) {
        // canonicalize() also serves as the existence check: a missing path errors.
        let Ok(path) = std::fs::canonicalize(&ovr.path) else {
            continue;
        };
        // Security guard: an ambient tool-path env var (exported long ago for
        // unrelated reasons, or injected via a repo config / --pass-env) must
        // never widen the sandbox to an unsafe root or to HOME/its ancestors —
        // e.g. GOPATH=$HOME would make the whole home dir writable, GOPATH=/ the
        // whole filesystem. canonicalize() above has already resolved any `..`,
        // so this is the single choke point where the effective grant is vetted.
        // Applies to read grants too (read access to `/` or `$HOME` over-grants).
        if !cplt::sandbox::tool_override_path_is_safe(&path, home) {
            let key = format!("{}\0unsafe", path.display());
            warn_once(
                &format!("tooldir-{}", ovr.name),
                &key,
                &tool_dir_short(home, ovr.name, &path, None),
                &format!(
                    "Ignoring {} = {}: resolves to an unsafe root or HOME and would defeat the sandbox",
                    ovr.name,
                    path.to_string_lossy().escape_debug()
                ),
            );
            continue;
        }
        // The same tree as the default, reached through a link
        // (`~/.cargo -> ~/dotfiles/cargo`): the base policy already covers it.
        let same_as_default = cplt::sandbox::TOOL_PATH_ENV_VARS
            .iter()
            .filter(|tv| tv.name == ovr.name)
            .flat_map(|tv| tv.default_subpaths)
            .any(|d| std::fs::canonicalize(home.join(d)).is_ok_and(|c| c == path));
        if same_as_default {
            continue;
        }
        // Positive rule: an env-derived grant is automatic, and a project
        // `.envrc` or mise `[env]` can set it, so it is granted only under a
        // known safe root, never at an arbitrary persistence path.
        let temp = cplt::sandbox::env_tool_temp_roots(home);
        let extra: Vec<&Path> = std::iter::once(project_dir)
            .chain(temp.iter().map(PathBuf::as_path))
            .collect();
        // Checked first so a refused protected path gets the protected refusal,
        // never the one-step grant hint.
        let protected = cplt::sandbox::env_tool_path_protected(home, &path);
        if protected.is_none()
            && !cplt::sandbox::env_tool_dir_allowed(ovr.name, &path, home, ovr.write, &extra)
        {
            // An explicit `allow.*` grant already covers it: nothing to report.
            let reads: &[PathBuf] = if ovr.write { &[] } else { &resolved.allow_read };
            let covered = resolved
                .allow_write
                .iter()
                .chain(reads)
                .any(|g| std::fs::canonicalize(g).is_ok_and(|g| path.starts_with(g)));
            // Not gated on `quiet`: `cplt exec` and `cplt doctor` force it, and the
            // tool then fails with a bare EPERM (#1128).
            if !covered {
                let kind = if ovr.write { "write" } else { "read" };
                let hint_roots: Vec<&Path> = std::iter::once(project_dir)
                    .chain(repo_dirs.iter().map(PathBuf::as_path))
                    .collect();
                let fix = tool_dir_grant_fix(home, &path, kind, ovr.name, &hint_roots);
                let key = format!("{}\0outside-{kind}", path.display());
                warn_once(
                    &format!("tooldir-{}", ovr.name),
                    &key,
                    &tool_dir_short(home, ovr.name, &path, Some(&format!("allow.{kind}"))),
                    &format!(
                        "Ignoring {} = {}: an env-set tool dir is granted only when it is a directory \
                 under ~/.cache, ~/Library/Caches (not a personal-app cache), another cplt \
                 tool cache, {}the project or /tmp, so no grant is added. {fix}",
                        ovr.name,
                        path.to_string_lossy().escape_debug(),
                        if ovr.write {
                            ""
                        } else {
                            "a known SDK root (~/.jdks, ~/.dotnet, /usr/lib/jvm, mise, ...), "
                        },
                    ),
                );
            }
            continue;
        }
        // Second layer: never open a protected path.
        if let Some(prot) = protected {
            let key = format!("{}\0protected", path.display());
            warn_once(
                &format!("tooldir-{}", ovr.name),
                &key,
                &tool_dir_short(home, ovr.name, &path, None),
                &format!(
                    "Ignoring {} = {}: it reaches {}, which the sandbox protects, so no grant is \
             added and writes there stay denied. Point {} at a directory outside it: {}",
                    ovr.name,
                    path.to_string_lossy().escape_debug(),
                    prot.to_string_lossy().escape_debug(),
                    ovr.name,
                    cplt::sandbox::env_dir_move_fix(ovr.name)
                ),
            );
            continue;
        }
        // Third layer: with `sandbox.readonly_host_tool_paths` on, an env var
        // must not hand write back to a path the key made read-only.
        if ovr.write
            && resolved.readonly_host_tool_paths
            && let Some(ro) = cplt::sandbox::env_tool_path_readonly_host(home, &path)
        {
            let key = format!("{}\0readonly", path.display());
            warn_once(
                &format!("tooldir-{}", ovr.name),
                &key,
                &tool_dir_short(home, ovr.name, &path, None),
                &format!(
                    "Ignoring {var} = {}: it overlaps {ro}, which sandbox.readonly_host_tool_paths \
             keeps read-only, so no grant is added. Point {var} at a directory that is not \
             {ro}, inside it or above it (for example a sibling of it), or turn the key off.",
                    path.to_string_lossy().escape_debug(),
                    var = ovr.name,
                    ro = ro.to_string_lossy().escape_debug(),
                ),
            );
            continue;
        }
        // One root per default tree: a second segment of a list var
        // (`GOPATH=/a:/b`) keeps the plain whole-tree grant below.
        if let Some(default) = cplt::sandbox::relocatable_tool_prefix(ovr.name)
            && roots.iter().all(|r: &ToolRoot| r.default != default)
        {
            roots.push(ToolRoot {
                default,
                root: path,
            });
            continue;
        }
        let target = if ovr.write {
            &mut resolved.allow_write
        } else {
            &mut resolved.allow_read
        };
        if !target.contains(&path) {
            target.push(path);
        }
    }
    resolved.tool_roots.clone_from(&roots);
    roots
}

/// Grant the build-host credential files read-only when
/// `sandbox.allow_build_credentials` is on (#463).
///
/// They are added to `allow_read` as canonical paths, the same form an
/// `allow.read "~/.npmrc"` line resolves to, so each backend applies its
/// existing per-file override of the `DENIED_HOME_SUBPATHS` deny and nothing
/// else. With the key off this is never called, and the policy is untouched.
fn merge_build_credentials(resolved: &mut config::Resolved, home: &Path) {
    for grant in cplt::sandbox::build_credential_grants(home, &resolved.deny_paths) {
        match grant {
            Ok(path) => {
                if !resolved.allow_read.contains(&path) {
                    resolved.allow_read.push(path);
                }
            }
            Err((named, why)) => ui::warn(&format!(
                "sandbox.allow_build_credentials: {} is not granted: {why}. Point it at \
                 a regular file, or grant the target with allow.read if you mean to.",
                named.display()
            )),
        }
    }
}

/// The `Repositories:` rows for the startup summary.
///
/// Always includes the launch repository, so a consumer that reads this as "the
/// repositories in scope" gets a true answer for a single-repository session
/// too. Whether a one-row block is worth PRINTING is the caller's decision: the
/// startup summary skips it because its `Project:` line already says that, and
/// a block restating it is noise.
///
/// `owner/name` comes from the trusted git in the unsandboxed parent, the same
/// source and the same moment the gh scope set is captured from. A root whose
/// origin is not a GitHub URL has no `owner/name`; it is still a named root for
/// every other purpose, so it is shown by its directory name with the gh
/// consequence spelled out rather than dropped from the block.
fn repo_summary_rows(project_dir: &Path, roots: &[RepoRoot]) -> Vec<config::RepoSummaryRow> {
    let real_git = cplt::git::trusted_git();
    // Returns the name AND whether it is a real `owner/name`: everything that
    // describes a root downstream has to agree with the launch about whether
    // `gh` can target it, and the fallback string is not a fact to re-derive by
    // looking for a parenthesis.
    let name_of = |dir: &Path| match real_git.and_then(|git| gh_proxy::launch_repo(git, dir).ok()) {
        Some(repo) => (repo, true),
        None => (
            format!(
                "{} (no GitHub origin)",
                dir.file_name().unwrap_or_default().to_string_lossy()
            ),
            false,
        ),
    };
    let (launch_name, launch_github) = name_of(project_dir);
    let mut rows = vec![config::RepoSummaryRow {
        name: launch_name,
        github: launch_github,
        path: project_dir.to_path_buf(),
        source: "launch repository",
        grant: config::RepoGrant::Launch,
    }];
    rows.extend(roots.iter().map(|root| {
        let (name, github) = name_of(&root.dir);
        config::RepoSummaryRow {
            name,
            github,
            path: root.dir.clone(),
            source: root.source.label(),
            // A nested root inherits the project grant; a sibling is a tree the
            // session could not otherwise reach at all. Same row, very different
            // thing to have agreed to.
            grant: if root.dir.starts_with(project_dir) {
                config::RepoGrant::Inherited
            } else {
                config::RepoGrant::NewTree
            },
        }
    }));
    rows
}

/// Resolved configuration, paths, and agent info needed by the sandbox.
#[allow(dead_code)] // unapproved_proposals is consumed by the warning block in resolve_context
struct ResolvedContext {
    resolved: config::Resolved,
    config_path: Option<PathBuf>,
    has_local_config: bool,
    home_dir: PathBuf,
    project_dir: PathBuf,
    /// Pi resolves project-local prompts from its process cwd. Keep this inside
    /// the sandbox project scope; an explicit project directory still anchors a
    /// caller that invoked cplt from elsewhere.
    launch_dir: PathBuf,
    /// Validated named roots: repositories the agent works in alongside the
    /// launch one, from `--repo-dir` and `sandbox.repo_dirs` in the per-repo
    /// local config. Empty unless one of the two named something.
    repo_roots: Vec<RepoRoot>,
    /// `sandbox.allow_git_worktrees` (#531): this repository's managed
    /// worktree root, created and validated. `None` when the key is off.
    worktree_root: Option<PathBuf>,
    active_agent: agent::Agent,
    unapproved_proposals: Vec<String>,
    /// Approved keys whose paths now resolve elsewhere (#1314), already named
    /// on their own line, so the quiet launch notice does not count them again.
    lapsed_keys: Vec<String>,
    /// The launch approved this repository's `.cplt.toml`: a current
    /// `cplt trust` approval bound to it, or `--accept-repo-config` (#732).
    repo_trusted: bool,
    /// `sandbox.quiet` as the user set it. `cplt doctor` forces the resolved
    /// one on to silence the summary, and reports this one.
    configured_quiet: bool,
}

/// The project-grade roots the sandbox policy grants besides the project: the
/// named repositories plus, when enabled, the managed worktree root (#531).
///
/// Policy input only. The worktree root is not a repository, so it stays out
/// of everything that treats `repo_paths` as repository identities: the gh
/// scope, the audit, the startup table and the brief's repository list.
fn policy_roots(repo_paths: &[PathBuf], worktree_root: Option<&Path>) -> Vec<PathBuf> {
    let mut roots = repo_paths.to_vec();
    roots.extend(worktree_root.map(Path::to_path_buf));
    roots
}

/// Say that the audit just printed did not look at the managed worktrees.
///
/// Per-worktree reporting is deferred (#531). Until it exists, an audit that
/// reads "no changes" while sub-agents committed in their worktrees would be a
/// report of success that ignored their work, so the gap is stated every time.
///
/// The worktree links are checked here too, audit or not: the session could
/// have left a `commondir` or `.git` pointer that makes git on the host read
/// agent-written config, and this is the last moment cplt can say so.
///
/// It runs after `audit::run` returns: after the settle probe's wait when the
/// audit or `--observe-domains` is on, else as soon as the direct child exits.
/// A background descendant that outlives that can still change the root
/// afterwards. cplt does not kill the tree (see `audit::SettleProbe` on why no
/// process group); the next launch runs the same check before it starts.
fn warn_worktrees_not_audited(
    audit_enabled: bool,
    worktree_root: Option<&Path>,
    home_dir: &Path,
    project_dir: &Path,
    max_dirs: usize,
) {
    // Key off: a root an earlier session left is still checked, report only.
    // The session could not write into it, but it could rewrite `commondir`
    // in place, which only the key-on profile denies.
    let problems = match worktree_root {
        Some(root) => cplt::worktrees::session_end_problems(home_dir, project_dir, root, max_dirs),
        None => cplt::worktrees::existing_root_problems(home_dir, project_dir, max_dirs),
    };
    if !problems.is_empty() {
        let (tampering, stale) = cplt::worktrees::partition_problems(&problems);
        if tampering.is_empty() {
            ui::warn(&format!(
                "{}.",
                cplt::worktrees::format_stale_scratch_warning(&problems)
            ));
        } else {
            let dirs = cplt::worktrees::problem_dirs_for(&tampering);
            let details: Vec<&str> = tampering.iter().map(|p| p.detail.as_str()).collect();
            let mut msg = format!(
                "WORKTREE LINKS CHANGED. Do not run git in these directories until this is \
                 fixed:\n    {}\n  git there would follow a link the agent wrote and could run \
                 agent-written config on this machine. Found:\n    {}{}\n  The next cplt launch \
                 with sandbox.allow_git_worktrees on refuses to start until they are fixed; with \
                 it off, the launch repeats this error.",
                dirs.join("\n    "),
                details.join("\n    "),
                cplt::worktrees::format_fixes(&problems)
            );
            if !stale.is_empty() {
                msg.push_str("\n  Also found ");
                msg.push_str(&cplt::worktrees::format_stale_scratch_warning(&problems));
                msg.push('.');
            }
            ui::error(&msg);
        }
    }
    // Detail tier: the table already names the worktree root as persisting.
    if let (true, Some(root)) = (audit_enabled && ui::verbose(), worktree_root) {
        ui::warn(&format!(
            "The audit above does not cover worktrees under {}. Review them there \
             (`git worktree list` from this repository).",
            root.display()
        ));
    }
}

/// Resolve `sandbox.allow_git_worktrees` into a root, or fail the launch.
///
/// Fails rather than skipping: a user who turned the key on and gets a session
/// without the root would find out only when a sub-agent's `git worktree add`
/// is refused, with nothing pointing back here. The one exception is a launch
/// outside any repository with the key set globally: there is no repository to
/// give a root to, and failing would break every such launch. That warns and
/// runs without the root. A key in this checkout's local config still fails.
///
/// `create` is false for `doctor` and `check`, which must not create the root.
/// `os` is `std::env::consts::OS`, passed in so the refusal off macOS is
/// tested on every host.
fn managed_worktree_root(
    enabled: bool,
    from_local: bool,
    create: bool,
    home_dir: &Path,
    project_dir: &Path,
    os: &str,
    max_dirs: usize,
) -> anyhow::Result<Option<PathBuf>> {
    if !enabled {
        // A root left by an earlier session is still checked: git on the
        // host follows a planted link whether or not the key is on. Reported,
        // not fatal, since this session grants nothing there.
        if let Some(base) = cplt::worktrees::stray_base(home_dir) {
            ui::warn(&format!(
                "{} is not a directory, so there are no managed worktrees to check. Remove \
                 it if you did not put it there.",
                base.display()
            ));
        }
        let problems = cplt::worktrees::existing_root_problems(home_dir, project_dir, max_dirs);
        if !problems.is_empty() {
            let (tampering, stale) = cplt::worktrees::partition_problems(&problems);
            if tampering.is_empty() {
                ui::warn(&format!(
                    "{}.",
                    cplt::worktrees::format_stale_scratch_warning(&problems)
                ));
            } else {
                let mut msg = format!(
                    "sandbox.allow_git_worktrees is off, but the worktree root an earlier session \
                     left has links that do not match what git writes. Do not run git in these \
                     directories until this is fixed:\n    {}\n  Found:\n    {}{}",
                    cplt::worktrees::problem_dirs_for(&tampering).join("\n    "),
                    tampering
                        .iter()
                        .map(|p| p.detail.as_str())
                        .collect::<Vec<_>>()
                        .join("\n    "),
                    cplt::worktrees::format_fixes(&problems)
                );
                if !stale.is_empty() {
                    msg.push_str("\n  Also found ");
                    msg.push_str(&cplt::worktrees::format_stale_scratch_warning(&problems));
                }
                ui::error(&msg);
            }
        }
        return Ok(None);
    }
    let fail = |e: String| {
        anyhow::anyhow!(
            "sandbox.allow_git_worktrees is on, but the managed worktree root cannot be \
             granted: {e}.\n  Fix the cause, or turn the key off \
             (`cplt config set sandbox.allow_git_worktrees false`)."
        )
    };
    let not_in_repo = || format!("{} is not in a git repository", project_dir.display());
    // Not in a repository, key from global config: nothing to grant.
    if !from_local
        && matches!(
            cplt::worktrees::repository_common_dir(project_dir),
            Ok(None)
        )
    {
        ui::warn(&format!(
            "sandbox.allow_git_worktrees is on, but {}. Running without a worktree root.",
            not_in_repo()
        ));
        return Ok(None);
    }
    cplt::worktrees::refuse_unsupported_os(os).map_err(fail)?;
    match cplt::worktrees::prepare_root(home_dir, project_dir, create, max_dirs) {
        Ok(Some(root)) => Ok(Some(root)),
        Ok(None) => Err(fail(not_in_repo())),
        Err(e) => Err(fail(e)),
    }
}

/// Warn when the binary cplt is about to launch is a shim whose real target the
/// sandbox does not grant execute on (#390).
///
/// Preflight, not post-mortem: the kernel refuses the `execve` inside the
/// sandbox and the parent sees only exit 126, with nothing to attribute it to.
/// Naming the resolved path before launch is the only place cplt can turn that
/// into something actionable. Not gated on `quiet` — like the writable-agent-dir
/// warning above it, this is about the sandbox boundary, not progress.
fn warn_shim_target_without_exec(policy: &sandbox::LandlockPolicy, bin: &Path) {
    if let Some(target) = cplt::check::shim_target_without_exec(policy, bin) {
        let dir = target.parent().unwrap_or(&target);
        ui::warn(&format!(
            "{} is a shim resolving to {}, which this run does not grant execute on. \
             The sandbox checks the target, not the shim, so it will fail with exit 126 \
             and no message. Grant it with --allow-exec {} (or [sandbox] allow.exec) and rerun.",
            bin.display(),
            target.display(),
            dir.display()
        ));
    }
}

/// Warn about `allow.write` grants that shadow a directory this run grants
/// execute on (#243, #343).
///
/// `agent` is the agent whose profile is actually built, not the one detected
/// for the session: `cplt exec` and `cplt check` always build Shell, and a
/// warning naming Copilot's `~/.copilot` there would describe an effect that
/// session cannot have.
fn warn_exec_tool_dir_shadowing(
    resolved: &config::Resolved,
    home_dir: &std::path::Path,
    agent: agent::Agent,
) {
    for w in resolved.exec_tool_dir_warnings(home_dir, agent) {
        ui::warn(&w);
    }
    // Same launch points, after repo proposals and denies are merged.
    for w in resolved.allow_deny_overlap_warnings() {
        ui::warn(&w);
    }
}

/// Report `.cplt.toml` keys this cplt does not understand.
///
/// Not gated on `quiet`, and deliberately: the whole point of ignoring an
/// unknown key rather than refusing the file (#484) is that a repository can
/// adopt a key before every developer has upgraded. The cost of that is a
/// window where a key the author wrote is not applied, and the only thing
/// standing between that and a silent surprise is this line.
///
/// A `[deny]` key gets the stronger wording. An ignored `[propose]` key costs
/// the repository a relaxation it asked for, which surfaces as a build that
/// cannot do something; an ignored `[deny]` key costs a restriction its author
/// believed was in force, and nothing else in the session will mention it.
/// The `sandbox.refuse_invalid_repo_config` refusal (#385 M-01). Names the
/// copy cplt read, because the fix differs: the loader prefers
/// `HEAD:.cplt.toml`, and editing the working tree does not change that one.
fn invalid_repo_config_refusal(
    problem: &str,
    committed: Option<bool>,
    named: bool,
) -> anyhow::Error {
    let fix = match committed {
        Some(true) => {
            "The copy cplt read is the one committed at HEAD, not the working tree, so \
             commit a fix and rerun"
        }
        Some(false) => {
            "The copy cplt read is the uncommitted working-tree file, so fix the file and \
             rerun"
        }
        None => {
            "Could not read .cplt.toml from git HEAD, so fix the repository or git \
             configuration and rerun"
        }
    };
    let drop = if named {
        ", or drop the repository from the named set"
    } else {
        ""
    };
    anyhow::anyhow!(
        "{problem}\n  sandbox.refuse_invalid_repo_config is on, so cplt will not launch \
         without the [deny] rules this file may hold. {fix}{drop}."
    )
}

/// The unknown `[deny]` keys, comma-joined, for the refusal above.
fn deny_unknown(config: &repo_config::RepoConfig) -> String {
    config
        .deny
        .unknown
        .keys()
        .cloned()
        .collect::<Vec<_>>()
        .join(", deny.")
}

/// A once-per-change launch notice (#1314), held until the state dir has
/// been validated: a record read before that could sit in a tree the agent
/// writes, and silence the first showing.
struct OnceNotice {
    topic: String,
    key: String,
    short: String,
    full: String,
}

static PENDING_NOTICES: std::sync::Mutex<Vec<OnceNotice>> = std::sync::Mutex::new(Vec::new());

/// Queue a notice: printed by [`flush_notices`] when what `topic` holds for
/// the launch repository changed since it was last shown. All keys queued for one topic
/// form its record together, so the entries of a list value (`GOPATH=/a:/b`)
/// neither overwrite each other nor re-show while unchanged.
fn warn_once(topic: &str, key: &str, short: &str, full: &str) {
    if let Ok(mut q) = PENDING_NOTICES.lock() {
        q.push(OnceNotice {
            topic: topic.to_string(),
            key: key.to_string(),
            short: short.to_string(),
            full: full.to_string(),
        });
    }
}

/// #1358: say at launch what `cplt doctor` says when several Copilot accounts
/// keep the Keychain grant. Keyed on the reason, so a new count shows again.
fn queue_multiple_accounts_notice(
    silent: bool,
    agent: agent::Agent,
    macos: bool,
    has_token: bool,
    reason: Option<String>,
) {
    if silent
        || !cplt::doctor::multiple_copilot_accounts(agent, macos, has_token, reason.as_deref())
    {
        return;
    }
    let (short, full) = cplt::doctor::multiple_copilot_accounts_notice();
    let key = reason.unwrap_or_default();
    warn_once(MULTIPLE_ACCOUNTS_TOPIC, &key, &short, &full);
}

const MULTIPLE_ACCOUNTS_TOPIC: &str = "copilot-keychain-accounts";

/// Print the queued notices. `validated`: the state dir passed
/// `pin_state_out_of_grants` and `prepare`, so records may be read and
/// written; otherwise every notice prints and no state is touched.
/// `--verbose` prints the full text of every notice on every launch.
/// nav-pilot passes these lines through unchanged, so a notice that repeats
/// on every launch drowns the ones that need action. A broken record only
/// re-shows.
///
/// Keyed by repository identity (`trust::repo_fingerprint`), so every
/// checkout and worktree of one repository shares the record, and another
/// repository's first showing is its own.
fn flush_notices(home: &Path, project_dir: &Path, validated: bool) {
    let scope = format!("repo:{}", trust::repo_fingerprint(project_dir));
    let queued = PENDING_NOTICES
        .lock()
        .map(|mut q| std::mem::take(&mut *q))
        .unwrap_or_default();
    let mut groups: Vec<(&str, Vec<&OnceNotice>)> = Vec::new();
    for n in &queued {
        match groups.iter_mut().find(|(t, _)| *t == n.topic) {
            Some(g) => g.1.push(n),
            None => groups.push((&n.topic, vec![n])),
        }
    }
    for (topic, notices) in groups {
        let mut keys: Vec<&str> = notices.iter().map(|n| n.key.as_str()).collect();
        keys.sort_unstable();
        keys.retain(|k| !k.is_empty());
        let changed =
            !validated || cplt::launch_state::changed_scoped(home, &scope, topic, &keys.join("\n"));
        if changed || ui::verbose() {
            // An empty notice only marks the topic as seen with nothing to say.
            for n in notices.into_iter().filter(|n| !n.short.is_empty()) {
                ui::warn(if ui::verbose() { &n.full } else { &n.short });
            }
        }
    }
}

/// `path` with the home prefix written as `~`, for a one-line notice.
fn tilde(home: &Path, path: &Path) -> String {
    path.strip_prefix(home).map_or_else(
        |_| path.to_string_lossy().escape_debug().to_string(),
        |rest| format!("~/{}", rest.to_string_lossy().escape_debug()),
    )
}

/// The short tool-dir line (#1314); `grant` names the key that would allow it.
fn tool_dir_short(home: &Path, var: &str, path: &Path, grant: Option<&str>) -> String {
    // A grant there would be refused, so the hint must not suggest one.
    let grant = grant.filter(|_| sandbox::scratch_base_grant(home, path).is_none());
    let allow = grant.map_or(String::new(), |g| format!(" To allow it: add it to {g}."));
    format!(
        "Ignoring {var} ({}): no access added.{allow} Details: cplt --verbose",
        tilde(home, path)
    )
}

/// The one line for an approved `.cplt.toml` key whose path now resolves
/// somewhere else (#1314): the grant is not applied, and the exact command
/// re-approves that key alone.
fn lapsed_key_notice(key: &str) -> String {
    format!(
        "{key} in .cplt.toml now points somewhere other than what you approved, so it is not \
         used. Approve again: cplt trust accept {key}"
    )
}

/// The one line that says a repo's `[propose]` is waiting for approval. Also
/// printed by a `--quiet` agent launch: quiet hides chatter, not the fact that
/// the repo's permissions are not applied (#673).
fn untrusted_repo_config_notice(pending: usize) -> String {
    format!(
        "Untrusted .cplt.toml: {pending} unapproved permission(s), not applied. Review: cplt trust"
    )
}

fn warn_unknown_repo_config_keys(config: &repo_config::RepoConfig, label: &str) {
    let unknown = repo_config::unknown_keys(config);
    if unknown.is_empty() {
        return;
    }
    let keys = unknown
        .iter()
        .map(|k| k.escape_debug().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let tightening = if repo_config::has_unknown_tightening_keys(config) {
        " At least one is under [deny], so a restriction this repository asks \
         for is NOT being applied."
    } else {
        ""
    };
    let (subject, verb) = if unknown.len() == 1 {
        ("a key", "it is")
    } else {
        ("keys", "they are")
    };
    ui::warn(&format!(
        "{label} uses {subject} this version of cplt does not understand \
         ({keys}), and {verb} ignored.{tightening} That is usually a newer cplt \
         writing the file than the one reading it: upgrade, or check the \
         spelling if you wrote them by hand."
    ));
}

/// Warn about `deny.paths` entries that look like a glob, which cplt takes as
/// one literal path. `globs` comes from `repo_config::glob_like_deny_paths`.
fn warn_glob_like_deny_paths(globs: &[&str], label: &str) {
    if globs.is_empty() {
        return;
    }
    let entries = globs
        .iter()
        .map(|p| format!("{p:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    let verb = if globs.len() == 1 { "denies" } else { "deny" };
    ui::warn(&format!(
        "{label}: cplt does not expand globs in deny.paths. {entries} {verb} \
         nothing unless a file or directory has exactly that name. Name each \
         file or directory instead, for example \"certs/server.pem\" or \"certs\"."
    ));
}

/// Warn about `deny.env` names the launch skips, from
/// `repo_config::skipped_deny_env`, and say which of the user's own values the
/// agent does not get.
fn warn_skipped_deny_env(skipped: &[&str], label: &str) {
    if skipped.is_empty() {
        return;
    }
    let (verb, flags) = (
        if skipped.len() == 1 { "is" } else { "are" },
        skipped
            .iter()
            .map(|v| format!("--deny-env {v}"))
            .collect::<Vec<_>>()
            .join(" "),
    );
    let dropped: Vec<&str> = skipped
        .iter()
        .copied()
        .filter(|v| repo_config::drops_user_value(v) && std::env::var_os(v).is_some())
        .collect();
    let own = if dropped.is_empty() {
        String::new()
    } else {
        format!(
            " What cplt sets stays. Your own value of {} does not reach the agent.",
            dropped.join(", ")
        )
    };
    ui::warn(&format!(
        "{label}: deny.env cannot remove variables cplt sets for the agent. {} {verb} skipped; \
         the rest of the file applies.{own} To remove it for your own session, run cplt with \
         {flags}.",
        skipped.join(", ")
    ));
}

/// `gh_guard.inject_token` does nothing while the guard is off.
///
/// The injection happens inside the `gh_guard.enabled` branch of the wrapper
/// install, so turning the guard off turns it off too. That is defensible —
/// the token is extracted for the wrapper's benefit — but it is invisible: the
/// key reads as true in `cplt config show`, no token reaches the agent, and
/// nothing connects the two.
///
/// It matters most on Linux, where it is the answer to a real problem. The
/// Secret Service (gnome-keyring, kwallet) is reached over D-Bus, whose socket
/// the sandbox masks, so an agent that stores its credential in the system
/// vault cannot reach one and asks the user to log in again every session.
/// Injecting a token extracted in the parent is the way out, and a user who
/// sets it while the guard is off gets no token and no explanation.
/// Linux only: on macOS the key does nothing either way (#877), and the
/// no-op line says so instead.
fn inject_token_is_inert(gh_guard: &config::GhGuardPolicy, macos: bool) -> bool {
    gh_guard.inject_token && !gh_guard.enabled && !macos
}

/// One short launch line for a user who set the deprecated key (#695). On
/// macOS the key is a no-op (#877) that is still accepted. Only an explicit
/// `true` reaches here: the default is false and `.cplt.toml` cannot set it.
/// Fires with the guard off too: the inert warning is Linux-only. On Linux the key still works: the Keychain
/// substitute does nothing there, and the key is how Copilot gets a login
/// past the masked Secret Service.
fn inject_token_deprecation_line(
    gh_guard: &config::GhGuardPolicy,
    macos: bool,
) -> Option<&'static str> {
    (macos && gh_guard.inject_token).then_some(INJECT_TOKEN_NOOP)
}

const INJECT_TOKEN_NOOP: &str = "gh_guard.inject_token no longer has an effect on macOS: gh gets \
     its token from the gh guard, and Copilot signs in through the Keychain substitute, which \
     needs sandbox.keychain_substitute = true. Remove the key.";

/// Removal advice needs successful retrieval and an eligible replacement,
/// not just hosts.yml. Otherwise it can remove the only working credential.
fn gh_exec_token_available(
    resolved: &config::Resolved,
    agent: agent::Agent,
    substitute: Option<&agent::KeychainSubstitute>,
) -> bool {
    if agent == agent::Agent::Copilot
        || !resolved
            .pass_env
            .iter()
            .any(|v| v == "GH_TOKEN" || v == "GITHUB_TOKEN")
    {
        return false;
    }
    gh_exec_token_replacement(
        resolved,
        agent,
        substitute,
        cplt::sandbox::gh_configured(),
        discover::stored_gh_token_available,
    )
}

fn gh_exec_token_replacement(
    resolved: &config::Resolved,
    agent: agent::Agent,
    substitute: Option<&agent::KeychainSubstitute>,
    hosts_yml_exists: bool,
    stored_token: impl FnOnce() -> bool,
) -> bool {
    // Test the replacement after removing the passed token, not the current
    // child env that intentionally suppresses that replacement.
    let (_, exec) = discover::gh_token_cache_eligibility(
        agent,
        &resolved.deny_env,
        substitute,
        hosts_yml_exists,
        false,
        cfg!(target_os = "linux"),
    );
    resolved.gh_guard.enabled
        && resolved.scratch_dir
        && !resolved.inherit_env
        && exec
        && stored_token()
}

const LOGIN_HINT_FIX: &str = "`gh auth login` on the host, then `cplt config set \
     gh_guard.inject_token true --force` (the token is then visible to every process in the sandbox)";

/// #933: the one launch line for a Linux Copilot that may end at `/login`,
/// which cannot complete from the sandbox (no browser; the device-code URL
/// fails too). Only where `inject_token` works (gh_guard on, a scratch dir).
/// `token`: a substitute or a usable token variable. `handover`: the gh
/// wrapper serves a token gh actually returned. A saved Copilot login (`config.json`) may still
/// work, so then the line is hedged, naming `skip` when one was recorded.
fn linux_login_hint(
    resolved: &config::Resolved,
    home: &Path,
    linux: bool,
    token: bool,
    handover: bool,
    gh_logged_in: bool,
    skip: Option<String>,
) -> Option<String> {
    // deny.env stripping all three names leaves inject_token nothing to fill.
    let injectable = ["GH_TOKEN", "GITHUB_TOKEN", "COPILOT_GITHUB_TOKEN"]
        .iter()
        .any(|v| !resolved.deny_env.iter().any(|d| d == v));
    if !linux || !resolved.gh_guard.enabled || !resolved.scratch_dir || token || !injectable {
        return None;
    }
    if resolved.gh_guard.inject_token {
        return (!gh_logged_in).then(|| {
            "gh_guard.inject_token is on but gh is not logged in on the host; run `gh auth login`"
                .to_string()
        });
    }
    // The opt-out for users whose native keyring access works.
    if !cplt::sandbox::keychain_substitute_enabled(
        agent::Agent::Copilot,
        resolved.keychain_substitute,
    ) {
        return None;
    }
    if cplt::sandbox::copilot_has_native_login(home) {
        let why = skip.map(|s| format!(" ({s})")).unwrap_or_default();
        return Some(format!(
            "cplt could not pass Copilot's saved login to the sandbox{why}. If Copilot asks for \
             /login, run {LOGIN_HINT_FIX}"
        ));
    }
    (!handover).then(|| {
        format!(
            "Copilot has no GitHub token here, and /login cannot complete in the sandbox. \
             Run {LOGIN_HINT_FIX}"
        )
    })
}

/// What the child will have that decides whether a git credential helper
/// answers (#1121): the launch's own env builder, so --pass-env and
/// --inherit-env count.
fn push_helper_env(
    resolved: &config::Resolved,
    agent: agent::Agent,
    keychain: bool,
    project_dir: &Path,
    home: &Path,
) -> cplt::doctor::HelperEnv {
    let parent: Vec<(String, String)> = std::env::vars().collect();
    let env = cplt::sandbox::build_sandbox_env(
        &parent,
        &resolved.pass_env,
        resolved.inherit_env,
        &[],
        None,
        None,
        agent,
    );
    // The launch strips `deny_env` after the builder (sandbox_exec.rs).
    let has = |k: &str| {
        if resolved.deny_env.iter().any(|d| d == k) {
            false
        } else if let Some((_, v)) = env.vars.iter().rev().find(|(n, _)| n == k) {
            !v.trim().is_empty()
        } else if env.clear_first || env.remove.iter().any(|n| n == k) {
            false
        } else {
            std::env::var(k).is_ok_and(|v| !v.trim().is_empty())
        }
    };
    cplt::doctor::HelperEnv {
        keychain,
        gh_token: has("GH_TOKEN") || has("GITHUB_TOKEN"),
        askpass: has("GIT_ASKPASS") || has("SSH_ASKPASS"),
        linux: cfg!(target_os = "linux"),
        project_dir: project_dir.to_path_buf(),
        home: home.to_path_buf(),
    }
}

/// The agent's own login variable that reaches the child, for doctor's
/// `auth:` line. Only the agent's own: GH_TOKEN is not Claude's login, and
/// OpenCode's gh vars feed `OPENCODE_AUTH_CONTENT` instead (#1092).
fn doctor_env_token(
    agent: agent::Agent,
    deny_env: &[String],
    child_env: &dyn Fn(&str) -> Option<String>,
) -> Option<&'static str> {
    agent
        .keychain_substitute_env_vars()
        .iter()
        .copied()
        .filter(|v| !deny_env.iter().any(|d| d == v))
        .find(|v| child_env(v).is_some_and(|t| !t.trim().is_empty()))
}

/// [`linux_login_hint`] as a doctor warning (#933).
fn doctor_login_finding(hint: Option<String>) -> Option<cplt::doctor::Finding> {
    hint.map(|message| cplt::doctor::Finding::warning(message, None))
}

/// gh holds a github.com token cplt may read: the one predicate launch and
/// doctor share (#1055). A GHE-only or stale `hosts.yml` does not count.
/// Every consumer needs Copilot with gh_guard and scratch on, so other
/// launches skip the `gh auth token` probe. `Err` says why not, for doctor.
fn host_gh_token_stored(
    resolved: &config::Resolved,
    agent: agent::Agent,
) -> Result<(), &'static str> {
    host_gh_token_stored_with(resolved, agent, cplt::sandbox::gh_configured, &|| {
        cplt::git::trusted_binary("gh").is_some()
    })
}

/// [`host_gh_token_stored`] with the host lookups injected, so tests control
/// "gh configured" and "trusted gh present" and can check the ranking.
fn host_gh_token_stored_with(
    resolved: &config::Resolved,
    agent: agent::Agent,
    gh_configured: fn() -> bool,
    trusted_gh: &dyn Fn() -> bool,
) -> Result<(), &'static str> {
    use cplt::doctor::{GH_GUARD_OFF, GH_NO_LOGIN, NO_TRUSTED_GH, SCRATCH_OFF};
    if agent != agent::Agent::Copilot || !gh_configured() {
        Err(GH_NO_LOGIN)
    } else if !resolved.gh_guard.enabled {
        Err(GH_GUARD_OFF)
    } else if !resolved.scratch_dir {
        Err(SCRATCH_OFF)
    } else if !trusted_gh() {
        Err(NO_TRUSTED_GH)
    } else if !discover::stored_gh_token_available() {
        Err(GH_NO_LOGIN)
    } else {
        Ok(())
    }
}

/// Whether the launch hands Copilot the stored gh token (gh wrapper or
/// `inject_token`), and if not, why. Launch and doctor both call this (#1092).
fn copilot_stored_token_handover(
    resolved: &config::Resolved,
    substitute: Option<&agent::KeychainSubstitute>,
    stored_token: Result<(), &'static str>,
    native_copilot_login: bool,
) -> Result<(), &'static str> {
    use cplt::doctor::{GH_GUARD_OFF, NATIVE_LOGIN, SCRATCH_OFF};
    stored_token?;
    if !resolved.gh_guard.enabled {
        return Err(GH_GUARD_OFF);
    }
    if !resolved.scratch_dir {
        return Err(SCRATCH_OFF);
    }
    if resolved.gh_guard.inject_token
        && !cfg!(target_os = "macos")
        && agent::Agent::Copilot
            .keychain_substitute_env_vars()
            .iter()
            .any(|v| !resolved.deny_env.iter().any(|d| d == v))
    {
        return Ok(());
    }
    if native_copilot_login {
        return Err(NATIVE_LOGIN);
    }
    if !resolved.gh_guard.block_auth_token {
        return Err(cplt::doctor::BLOCK_AUTH_TOKEN_OFF);
    }
    let (serve, _) = discover::gh_token_cache_eligibility(
        agent::Agent::Copilot,
        &resolved.deny_env,
        substitute,
        false,
        false,
        true,
    );
    if !serve {
        return Err(match substitute {
            _ if resolved.deny_env.iter().any(|d| d == "GH_TOKEN") => "deny.env strips GH_TOKEN",
            Some(agent::KeychainSubstitute::SecretService(_)) => {
                "Copilot's keyring login is passed instead"
            }
            Some(agent::KeychainSubstitute::GhToken { .. }) => {
                "the token is passed as a variable instead"
            }
            _ => "an exported token variable is used instead",
        });
    }
    if !discover::gh_wrapper_available() {
        return Err("gh is not on PATH, so no gh wrapper serves the token");
    }
    Ok(())
}

/// Notes `cplt check` prints for weaker auth paths that have a replacement (#695).
fn auth_deprecation_notes(
    gh_guard: &config::GhGuardPolicy,
    pass_env: &[String],
    agent: agent::Agent,
    macos: bool,
    gh_token: bool,
) -> Vec<String> {
    let mut notes = Vec::new();
    if macos && gh_guard.inject_token {
        notes.push(INJECT_TOKEN_NOOP.to_string());
    }
    if !gh_token {
        return notes;
    }
    if gh_guard.enabled && agent != agent::Agent::Copilot {
        for var in ["GH_TOKEN", "GITHUB_TOKEN"] {
            if pass_env.iter().any(|v| v == var) {
                notes.push(format!(
                    "{var} passed to {}: gh no longer needs it; drop it from pass_env \
                     unless another tool uses it.",
                    agent.display_name()
                ));
            }
        }
    }
    notes
}

fn warn_inject_token_without_guard(resolved: &config::Resolved) {
    if let Some(line) = inject_token_deprecation_line(&resolved.gh_guard, cfg!(target_os = "macos"))
    {
        ui::warn(line);
    }
    if inject_token_is_inert(&resolved.gh_guard, cfg!(target_os = "macos")) {
        ui::warn(
            "gh_guard.inject_token is set but gh_guard.enabled is false, so no token is \
             injected: the injection runs as part of installing the gh wrapper, which the \
             guard owns. Either turn the guard on to use it, with `cplt config set \
             gh_guard.enabled true`, or remove the key so the config stops claiming \
             something that is not happening: `cplt config set gh_guard.inject_token \
             false`, or `cplt config unset gh_guard.inject_token` to drop the line \
             entirely.",
        );
    }
}

/// `cplt doctor`'s findings for config keys that are set but do nothing, or
/// that take the agent's token away. Built from the predicates the launch and
/// `cplt check` warn from, so the three cannot disagree. Names only, never
/// values. `gh_token` is [`gh_exec_token_available`].
/// `cplt doctor`: config and approvals in both `~/.config/cplt` and
/// `$XDG_CONFIG_HOME/cplt` (#851). Nothing is moved; the fix is the `mv`.
fn state_split_finding(home: &Path) -> Option<cplt::doctor::Finding> {
    use cplt::doctor::Finding;
    if std::env::var_os("CPLT_CONFIG").is_some() {
        return None;
    }
    let legacy = home.join(sandbox::CPLT_STATE_DIR);
    let xdg = sandbox::xdg_state_dir(home)?;
    let items = |d: &Path| -> Vec<&'static str> {
        ["config.toml", "trust", "local"]
            .into_iter()
            .filter(|i| d.join(i).symlink_metadata().is_ok())
            .collect()
    };
    let (in_legacy, in_xdg) = (items(&legacy), items(&xdg));
    let tilde = |p: &Path| doctor_tilde(&p.display().to_string(), home);
    // Before the split test: a user whose only state is under XDG has lost
    // it to the marker, and this is where they learn why.
    if !in_xdg.is_empty() && legacy.join(sandbox::XDG_PINNED_MARKER).exists() {
        return Some(Finding::warning(
            format!(
                "cplt ignores {}: it was inside the sandbox's grant, so the agent could have written it. cplt uses {}.",
                tilde(&xdg),
                tilde(&legacy)
            ),
            Some(format!(
                "point XDG_CONFIG_HOME outside every sandbox grant, review {0} and move what \
                 you want to keep to {1}, delete the rest of {0}, then `rm {2}`",
                tilde(&xdg),
                tilde(&legacy),
                sh_quote(
                    &legacy
                        .join(sandbox::XDG_PINNED_MARKER)
                        .display()
                        .to_string()
                )
            )),
        ));
    }
    if in_legacy.is_empty() || in_xdg.is_empty() {
        return None;
    }
    let used = config::config_dir()?;
    let other = if used == xdg { &legacy } else { &xdg };
    let moves: Vec<String> = items(other)
        .into_iter()
        .map(|i| {
            let (from, to) = (other.join(i), used.join(i));
            if i != "config.toml" && to.is_dir() {
                format!(
                    "mv -n {}/* {}/",
                    sh_quote(&from.display().to_string()),
                    sh_quote(&to.display().to_string())
                )
            } else {
                format!(
                    "mv -n {} {}",
                    sh_quote(&from.display().to_string()),
                    sh_quote(&to.display().to_string())
                )
            }
        })
        .collect();
    Some(Finding::warning(
        format!(
            "cplt state is split: {} in {}, {} in {}. cplt writes to {} and still reads approvals from both.",
            in_legacy.join(", "),
            tilde(&legacy),
            in_xdg.join(", "),
            tilde(&xdg),
            tilde(&used)
        ),
        Some(moves.join(" && ")),
    ))
}

/// #820: configs from `cplt config init` turn proxy-side token injection on;
/// older configs never had the key. Nudge those, never flip them. An explicit
/// `false` silences it.
const INJECT_GITHUB_TOKEN_NUDGE: &str =
    "proxy.inject_github_token is not set, so the agent gets your real GitHub token.";

fn inject_github_token_nudge(resolved: &config::Resolved) -> Option<cplt::doctor::Finding> {
    let unset =
        resolved.bool_layer("proxy", "inject_github_token") == Some(config::ConfigLayer::Baseline);
    (unset && resolved.with_proxy).then(|| {
        cplt::doctor::Finding::warning(
            INJECT_GITHUB_TOKEN_NUDGE.to_string()
                + " New configs turn it on: the agent gets a placeholder and the proxy adds the token \
             for GitHub hosts only.",
            Some(
                "`cplt config set proxy.inject_github_token true`, or `false` to keep the token \
                 in the sandbox (GitHub Packages, ghcr.io or GitHub Enterprise with that token) \
                 and silence this"
                    .to_string(),
            ),
        )
    })
}

/// #878: vendor OTLP auth headers are stripped for new configs only. Nudge an
/// older config, and only when such a header is actually set. Setting the key
/// either way silences it.
fn otlp_vendor_auth_nudge(
    resolved: &config::Resolved,
    env: &[(String, String)],
) -> Option<cplt::doctor::Finding> {
    let unset = resolved.bool_layer("sandbox", "strip_otlp_vendor_auth")
        == Some(config::ConfigLayer::Baseline);
    // Inherit mode and --pass-env keep the raw value either way: nothing to suggest.
    let env: Vec<_> = env
        .iter()
        .filter(|(k, _)| !resolved.pass_env.contains(k))
        .cloned()
        .collect();
    (unset && !resolved.inherit_env && sandbox::otlp_vendor_auth_present(&env)).then(|| {
        cplt::doctor::Finding::warning(
            "an OTEL_EXPORTER_OTLP_*HEADERS vendor auth header (x-honeycomb-team, api-key, \
             x-api-key, dd-api-key) reaches the sandbox. New configs strip it.",
            Some(
                "cplt config set sandbox.strip_otlp_vendor_auth true, or `false` to keep it \
                 and silence this"
                    .to_string(),
            ),
        )
    })
}

fn config_findings(
    resolved: &config::Resolved,
    agent: agent::Agent,
    macos: bool,
    gh_token: bool,
) -> Vec<cplt::doctor::Finding> {
    use cplt::doctor::Finding;
    let mut out = Vec::new();
    let inert = inject_token_is_inert(&resolved.gh_guard, macos);
    if inert {
        out.push(Finding::warning(
            "gh_guard.inject_token is set but gh_guard.enabled is false, so no token is injected.",
            Some(
                "turn the guard on with `cplt config set gh_guard.enabled true`, or remove the \
                 key with `cplt config unset gh_guard.inject_token`"
                    .to_string(),
            ),
        ));
    }
    for note in auth_deprecation_notes(
        &resolved.gh_guard,
        &resolved.pass_env,
        agent,
        macos,
        gh_token,
    ) {
        let fix = if note.starts_with("gh_guard.inject_token") {
            if inert {
                continue;
            }
            "cplt config unset gh_guard.inject_token".to_string()
        } else {
            // "<VAR> passed to <agent>: …"
            let var = note.split(' ').next().unwrap_or_default();
            format!(
                "cplt config set sandbox.pass_env {var} --unset, or remove it from the file \
                 that sets it"
            )
        };
        out.push(Finding::warning(note, Some(fix)));
    }
    out.extend(inject_github_token_nudge(resolved));
    out.extend(otlp_vendor_auth_nudge(
        resolved,
        &std::env::vars().collect::<Vec<_>>(),
    ));
    if resolved.localhost_any_ignored {
        out.push(Finding::warning(
            "allow_localhost_any is set, but proxy.forced overrides it: it opens no localhost \
             port.",
            Some(
                "name the ports with sandbox.allow_localhost (or --allow-localhost <PORT>), or \
                 turn proxy.forced off"
                    .to_string(),
            ),
        ));
    }
    let vars = agent.keychain_substitute_env_vars();
    if !vars.is_empty()
        && vars
            .iter()
            .all(|v| resolved.deny_env.iter().any(|d| d == v))
    {
        out.push(Finding::warning(
            format!(
                "deny.env strips every token variable {} can sign in with ({}): no token from \
                 the environment or the gh login reaches it, so it depends on its own stored \
                 login.",
                agent.display_name(),
                vars.join(", ")
            ),
            Some("remove one of them from the [deny] env list in .cplt.toml".to_string()),
        ));
    }
    out
}

/// Repositories reachable only through an `allow.write` grant, which is
/// writable and deliberately **not** executable.
///
/// A grant like `allow.write = ["~/src"]` over a directory of checkouts reads
/// as "let the agent work in these", and it is not: since #319 a write grant
/// carries no execute, because a tree that is both is where an agent drops a
/// binary and runs it. The launch project directory is carved back out of that
/// deny; a repository beside it under the same grant is not. So `./gradlew` in
/// the project works and `cd ../other && ./gradlew` fails with
/// `bad interpreter: Operation not permitted` — a message that names neither
/// cplt nor the grant, and that a reader reasonably attributes to native
/// binaries or to their own project.
///
/// Reported by a user whose two repositories sat side by side under one grant.
/// Nothing at launch said so, and the answer (`sandbox.repo_dirs`) is one
/// config line.
///
/// Repositories inside the project directory are excluded: the project's own
/// `process-exec` allow is emitted after the deny and covers its whole subtree,
/// so those trees really are executable. So are repositories already named,
/// which is the remedy this points at.
fn write_granted_repos_without_exec(
    allow_write: &[PathBuf],
    project_dir: &Path,
    named_roots: &[PathBuf],
) -> Vec<(PathBuf, Vec<PathBuf>)> {
    /// Entries examined per grant.
    const SCAN_LIMIT: usize = 256;
    let is_repo = |d: &Path| d.join(".git").exists();
    let mut out = Vec::new();
    for grant in allow_write {
        let mut repos: Vec<PathBuf> = Vec::new();
        if is_repo(grant) {
            repos.push(grant.clone());
        } else if let Ok(entries) = std::fs::read_dir(grant) {
            // One level only, and bounded. A grant over a directory of
            // checkouts is the shape that bites; walking deeper would cost a
            // launch-time scan of an arbitrary tree to find cases nobody has
            // hit. The entry cap matters because the grant is arbitrary: it can
            // name a home directory or a network mount, and a `.git` probe per
            // entry is a stat per entry. Stopping early can only under-report,
            // and this is advice, not enforcement.
            for entry in entries.flatten().take(SCAN_LIMIT) {
                let path = entry.path();
                if path.is_dir() && is_repo(&path) {
                    repos.push(path);
                }
            }
        }
        // The project directory and anything under it are covered by the
        // project's own `process-exec` allow, which is emitted after the deny.
        // Listing the launch repository as un-executable would be false, and
        // false in the direction that makes the whole warning easy to dismiss.
        repos.retain(|r| {
            !r.starts_with(project_dir)
                && !project_dir.starts_with(r)
                && !named_roots.iter().any(|n| n == r)
        });
        if !repos.is_empty() {
            repos.sort();
            out.push((grant.clone(), repos));
        }
    }
    out
}

/// Warn about them. Not gated on `quiet`: the failure it explains is a build
/// that does not run, with an error naming neither cplt nor the grant, and the
/// session that reported it had `quiet = true`. Same reasoning as the
/// trusted-binary warning above.
/// Warn when a repository sits under a writable cache or temp root the macOS
/// profile denies execute on (#675, #666): its `node_modules/.bin` and build
/// scripts fail with `Operation not permitted`, which names neither cplt nor
/// the directory.
fn warn_repo_under_no_exec_cache(
    resolved: &config::Resolved,
    home_dir: &Path,
    project_dir: &Path,
    named_roots: &[PathBuf],
) {
    for message in repo_under_no_exec_cache_messages(resolved, home_dir, project_dir, named_roots) {
        ui::warn(&message);
    }
}

/// The messages [`warn_repo_under_no_exec_cache`] prints; `doctor` reports the same.
fn repo_under_no_exec_cache_messages(
    resolved: &config::Resolved,
    home_dir: &Path,
    project_dir: &Path,
    named_roots: &[PathBuf],
) -> Vec<String> {
    let mut out = Vec::new();
    if !cfg!(target_os = "macos") {
        return out;
    }
    if let Some(exe) = std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::canonicalize(p).ok())
    {
        out.extend(cplt_exe_no_exec_message(resolved, home_dir, &exe));
    }
    for root in std::iter::once(project_dir).chain(named_roots.iter().map(PathBuf::as_path)) {
        if let Some(dir) = cplt::sandbox::no_exec_tool_dir_over(
            root,
            home_dir,
            &resolved.allow_cache_exec,
            resolved.allow_cache_exec_any,
        )
        .or_else(|| cplt::sandbox::no_exec_temp_dir_over(root, resolved.allow_tmp_exec))
        {
            out.push(format!(
                "{} is under {}, where the sandbox denies execute. Its own tools \
                 (node_modules/.bin, build scripts, native addons) will fail with \
                 `Operation not permitted`. Move the checkout out of {}.",
                root.display(),
                dir.display(),
                dir.display()
            ));
        }
    }
    out
}

/// #1158: the gh/git guard wrappers and the `open` shim run `exe` from inside
/// the sandbox. Under a no-exec temp or tool dir that exec is denied, so say
/// so once at launch. Not fixed with a literal exec allow: those trees are
/// agent-writable, so the agent could swap the binary first.
fn cplt_exe_no_exec_message(
    resolved: &config::Resolved,
    home_dir: &Path,
    exe: &Path,
) -> Option<String> {
    let dir = cplt::sandbox::cplt_exe_no_exec_dir(
        exe,
        home_dir,
        &resolved.allow_cache_exec,
        resolved.allow_cache_exec_any,
        resolved.allow_tmp_exec,
    )?;
    Some(format!(
        "cplt runs from {}, under {}, where the sandbox denies execute. The gh and \
         git guards are off and MCP login links won't open. Install cplt outside \
         temp dirs, e.g. `brew install navikt/tap/cplt`.",
        exe.display(),
        dir.display()
    ))
}

fn warn_write_granted_repos(
    resolved: &config::Resolved,
    project_dir: &Path,
    named_roots: &[PathBuf],
) {
    for message in write_granted_repos_messages(resolved, project_dir, named_roots) {
        ui::warn(&message);
    }
}

/// The messages [`warn_write_granted_repos`] prints; `doctor` reports the same.
fn write_granted_repos_messages(
    resolved: &config::Resolved,
    project_dir: &Path,
    named_roots: &[PathBuf],
) -> Vec<String> {
    let mut out = Vec::new();
    for (grant, repos) in
        write_granted_repos_without_exec(&resolved.allow_write, project_dir, named_roots)
    {
        // Bounded: a grant over a directory of many checkouts would otherwise
        // put every path into one warning line, which is the fastest way to
        // make a warning unreadable and therefore unread.
        /// Repositories named in one warning line.
        const LIST_LIMIT: usize = 5;
        let shown = repos.len().min(LIST_LIMIT);
        let mut names = repos
            .iter()
            .take(shown)
            .map(|r| r.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        if repos.len() > shown {
            use std::fmt::Write as _;
            let _ = write!(names, " and {} more", repos.len() - shown);
        }
        let subject = if repos.len() == 1 && repos[0] == grant {
            format!(
                "allow.write grants {}, which is a git repository",
                grant.display()
            )
        } else {
            format!(
                "allow.write grants {}, which contains the git repositor{} {names}",
                grant.display(),
                if repos.len() == 1 { "y" } else { "ies" }
            )
        };
        out.push(format!(
            "{subject}. A write grant is deliberately not executable, so its build and \
             tests will not run there: a script fails with `bad interpreter: Operation not \
             permitted`, which names neither cplt nor this grant. To work in it, name it \
             instead — `cplt config set --local sandbox.repo_dirs <DIR>`, or `--repo-dir \
             <DIR>` for one run — which grants read, write and execute, and, when its \
             origin is a GitHub URL, puts it in the `gh` and push scope. That is a real \
             widening: a named repository is another tree the agent can drop a binary \
             into and run."
        ));
    }
    out
}

/// Direct child git repositories inside `project_dir` when `project_dir` is
/// itself a git repository and the children are not registered in `named_roots`
/// (`sandbox.repo_dirs` / `--repo-dir`).
///
/// In a nested "agent-repo" layout (an outer git checkout containing sibling
/// service checkouts in subdirectories), the outer repository's `.gitignore`
/// typically ignores the child checkouts. That hides their files from `@`
/// file-picker autocomplete in the agent, leaves their `.git` directories
/// outside the session's `git push -u` / `gh` scope, and leaves their `.git`
/// persistence paths unpinned unless they are named in `sandbox.repo_dirs`.
///
/// Uses `symlink_metadata` throughout so symlinks in an untrusted project tree
/// are never followed.
fn unlinked_child_repos(project_dir: &Path, named_roots: &[PathBuf]) -> Vec<PathBuf> {
    const SCAN_LIMIT: usize = 256;
    let is_plain_git_marker = |dir: &Path| {
        std::fs::symlink_metadata(dir.join(".git")).is_ok_and(|m| m.is_dir() || m.is_file())
    };
    if !is_plain_git_marker(project_dir) {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(project_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten().take(SCAN_LIMIT) {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            // Skip files and symlinks (`FileType::is_dir` on a `DirEntry` does
            // not follow symlinks).
            continue;
        }
        let name = entry.file_name();
        if name.as_os_str().to_string_lossy().starts_with('.') {
            continue;
        }
        let path = entry.path();
        if !is_plain_git_marker(&path) {
            continue;
        }
        let already_named = named_roots.iter().any(|n| {
            n == &path
                || (std::fs::canonicalize(&path)
                    .ok()
                    .zip(std::fs::canonicalize(n).ok())
                    .is_some_and(|(a, b)| a == b))
        });
        if !already_named {
            out.push(path);
        }
    }
    out.sort();
    out
}

/// #830: keep cplt's state in `~/.config/cplt` for this launch when
/// `$XDG_CONFIG_HOME/cplt` lies inside a tree the sandbox will grant. Runs
/// before any state is read (`launch_state`, the snapshot marker), so a file
/// the agent planted there in an earlier session is never trusted.
/// `sandbox::prepare` repeats the check with the fully resolved grants.
fn pin_state_out_of_grants(
    resolved: &config::Resolved,
    home_dir: &Path,
    project_dir: &Path,
    roots: &[PathBuf],
    tool_dirs: &[sandbox::ResolvedToolDir],
    active_agent: agent::Agent,
) {
    let mut trees = vec![project_dir.to_path_buf()];
    trees.extend(roots.iter().cloned());
    trees.extend(resolved.allow_read.iter().cloned());
    trees.extend(resolved.allow_write.iter().cloned());
    // Temp dirs and the git common dir are writable with no grant behind them.
    let common = discover::git_common_dir(home_dir, project_dir, &resolved.allow_write).0;
    trees.extend(sandbox::home_and_temp_writable_roots(
        home_dir,
        tool_dirs,
        common.as_deref(),
    ));
    trees.extend(
        sandbox::HOME_TOOL_DIRS
            .iter()
            .filter(|d| d.write)
            .map(|d| home_dir.join(d.path)),
    );
    for dir in resolved.agent_config_dirs(active_agent, home_dir) {
        trees.extend(dir.write_files.iter().map(|f| dir.path.join(f)));
        if dir.write {
            trees.push(dir.path);
        }
    }
    if let Some((dir, tree)) = sandbox::pin_legacy_state_dir_if_inside(home_dir, &trees) {
        sandbox::report_state_pinned(&dir, &tree);
    }
}

/// Sanitize text for terminal display so an untrusted directory name or path
/// cannot inject control characters or ANSI sequences.
fn sanitize_terminal_text(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

/// Sanitize a path's final component for terminal display so an untrusted
/// directory name cannot inject control characters or ANSI sequences.
fn sanitize_repo_dir_name(path: &Path) -> String {
    let raw = path
        .file_name()
        .map_or_else(|| path.to_string_lossy(), |n| n.to_string_lossy());
    sanitize_terminal_text(&raw)
}

/// The messages [`warn_unlinked_child_repos`] prints; `doctor` reports the same.
fn unlinked_child_repos_messages(project_dir: &Path, named_roots: &[PathBuf]) -> Vec<String> {
    const LIST_LIMIT: usize = 5;
    let repos = unlinked_child_repos(project_dir, named_roots);
    if repos.is_empty() {
        return Vec::new();
    }
    let shown = repos.len().min(LIST_LIMIT);
    let mut names = repos
        .iter()
        .take(shown)
        .map(|r| sanitize_repo_dir_name(r))
        .collect::<Vec<_>>()
        .join(", ");
    if repos.len() > shown {
        use std::fmt::Write as _;
        let _ = write!(names, " and {} more", repos.len() - shown);
    }
    let first_path = sh_quote(&sanitize_terminal_text(&repos[0].to_string_lossy()));
    let project_path = sh_quote(&sanitize_terminal_text(&project_dir.to_string_lossy()));
    let noun = if repos.len() == 1 {
        "nested git repository"
    } else {
        "nested git repositories"
    };
    vec![format!(
        "Project directory contains {noun} not linked in `sandbox.repo_dirs`: {names}. \
         Unlinked child repos are hidden from `@` file autocomplete when gitignored by the \
         parent repo, and their `.git/config` is not in session scope for `git push -u` or \
         `gh`. Link {} with `(cd {project_path} && cplt config set --local sandbox.repo_dirs {first_path})` \
         (or pass `--repo-dir {first_path}`).",
        if repos.len() == 1 { "it" } else { "each repo" }
    )]
}

/// What a tool that ignores `HTTPS_PROXY` sees under `proxy.forced`, so the
/// error is not read as a network outage (#822).
#[cfg(target_os = "linux")]
const FORCED_PROXY_NOTE: &str = "proxy.forced is on: DNS and UDP are blocked in the sandbox. \
     A tool that ignores HTTPS_PROXY fails with a DNS error (EAI_AGAIN, \"Could not resolve \
     host\"), not a network outage. Turn it off for one run with --no-proxy-forced.";
#[cfg(not(target_os = "linux"))]
const FORCED_PROXY_NOTE: &str = "proxy.forced is on: only the proxy is reachable, and UDP \
     (QUIC) is blocked. A tool that ignores HTTPS_PROXY fails with \"Operation not \
     permitted\" when it connects. Turn it off for one run with --no-proxy-forced.";

/// Changed tier: once per project when forced proxy turns on (#822). Off is
/// recorded too, so turning it back on shows the note again. Call only after
/// `prepare` validated the state dir.
fn note_forced_proxy(home_dir: &Path, project_dir: &Path, forced: bool) {
    let note = if forced { FORCED_PROXY_NOTE } else { "" };
    if cplt::launch_state::changed(home_dir, project_dir, "proxy-forced", note) && forced {
        ui::info(note);
    }
}

fn warn_unlinked_child_repos(home_dir: &Path, project_dir: &Path, named_roots: &[PathBuf]) {
    // A hint, not a risk: shown once per set of unlinked repos (output policy).
    // An empty set is recorded too, so a repo that comes back shows again.
    let messages = unlinked_child_repos_messages(project_dir, named_roots);
    // Fingerprint the whole sorted set: the message lists only the first few.
    let mut set: Vec<String> = unlinked_child_repos(project_dir, named_roots)
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    set.sort();
    if cplt::launch_state::changed(home_dir, project_dir, "nested", &set.join("\n")) {
        for message in messages {
            ui::warn(&message);
        }
    }
}

/// Why the launch uses the current directory as the project.
fn no_project_root_warning(reason: Option<&str>) -> String {
    match reason {
        Some(r) if r.contains(cplt::git::NOT_RUN) => format!(
            "git could not be run, so the repository was not checked. Using cwd (git: {})",
            sanitize_terminal_text(r)
        ),
        Some(r) => format!(
            "No git repo detected, using cwd (git: {})",
            sanitize_terminal_text(r)
        ),
        None => "No git repo detected, using cwd".to_string(),
    }
}

/// Without git, cplt does not know whether there is a committed `.cplt.toml`.
fn repo_config_not_loaded_warning(e: &str) -> String {
    let (what, whose) = if e.contains(cplt::git::NOT_RUN) {
        (
            "git could not be run, so the repository was not checked for a .cplt.toml",
            "If there is one, its",
        )
    } else {
        ("Failed to load .cplt.toml", "Its")
    };
    format!(
        "{what}: {e}\n  \
         {whose} [deny] section is NOT applied. Set \
         sandbox.refuse_invalid_repo_config to refuse the launch instead."
    )
}

/// Load config, merge CLI flags, resolve paths, detect agent, print info messages.
fn resolve_context(cli: &Cli, check_mode: bool) -> anyhow::Result<ResolvedContext> {
    // Canonicalize CLI paths for consistency with config path handling
    let cli_allow_read = canonicalize_paths(&cli.allow_read, "--allow-read");
    let mut cli_allow_write = canonicalize_paths(&cli.allow_write, "--allow-write");
    let cli_allow_write_state = canonicalize_paths(&cli.allow_write_state, "--allow-write-state");
    cli_allow_write.extend(cli_allow_write_state.iter().cloned());
    let cli_allow_exec = canonicalize_paths(&cli.allow_exec, "--allow-exec");
    let cli_allow_socket = canonicalize_paths(&cli.allow_socket, "--allow-socket");
    let cli_deny_paths = canonicalize_deny_paths(&cli.deny_paths)?;

    // Resolve home directory
    let home_dir = match std::env::var("HOME") {
        Ok(h) => std::fs::canonicalize(&h)
            .map_err(|e| anyhow::anyhow!("Cannot resolve $HOME ({h}): {e}"))?,
        Err(_) => bail!("$HOME not set"),
    };

    // Resolve project directory
    let project_dir = match &cli.project_dir {
        Some(p) => config::canonicalize_strict(p)
            .map_err(|e| anyhow::anyhow!("Cannot resolve project dir: {e}"))?,
        None => match cplt::git::project_root(Path::new(".")) {
            Ok(root) => std::fs::canonicalize(&root).unwrap_or(root),
            Err(reason) => {
                ui::warn(&no_project_root_warning(reason.as_deref()));
                std::env::current_dir()
                    .and_then(std::fs::canonicalize)
                    .map_err(|e| anyhow::anyhow!("Cannot resolve cwd: {e}"))?
            }
        },
    };
    let invocation_dir = std::env::current_dir()
        .and_then(std::fs::canonicalize)
        .unwrap_or_else(|_| project_dir.clone());

    // ── CPLT_CONFIG sanity check (issue #261) ────────────────────
    // The env var replaces the whole user config, every [sandbox] key included,
    // bypassing the repo-config trust machinery that only ever lets a repo
    // tighten the sandbox. Warn whenever it points somewhere unusual, and
    // refuse outright when the project directory controls the file.
    //
    // Both messages ignore --quiet: a quiet run is exactly when a silent
    // config swap does the most damage.
    // An empty value is how a shell unsets the var in practice; it selects no
    // file, so there is nothing to flag.
    if let Some(custom) = std::env::var("CPLT_CONFIG").ok().filter(|s| !s.is_empty()) {
        let user_dir = home_dir.join(".config/cplt");
        match config::classify_custom_config(
            &config::expand_tilde(&custom),
            &home_dir,
            &project_dir,
        ) {
            config::CustomConfigVerdict::UserConfigDir => {}
            // Only warn for a relocation that actually selects something: a
            // CPLT_CONFIG naming a path with no file AND no sibling `local/`
            // substitutes nothing, so there is nothing to flag. (`cplt exec`
            // promises a clean stderr, and tests point the var at a deliberate
            // dead end to ignore the developer's real config.) The refusal
            // below is not gated the same way — a path the repo controls is
            // worth refusing whether or not the file exists yet.
            //
            // `local/` is checked separately because it moves with the config
            // dir, not with the file: a CPLT_CONFIG whose config.toml does not
            // exist yet still reads per-repo grants from `<parent>/local/`, and
            // #340 §8 requires that relocation to be named.
            config::CustomConfigVerdict::Outside(p) => {
                let local_dir = p.parent().map(|d| d.join("local")).filter(|d| d.is_dir());
                // Same rule as the load: only an absent file is "no file". An
                // unreadable or looping one still selects something (#385).
                let file_there =
                    !matches!(std::fs::metadata(&p), Err(e) if config::is_absent(&e, &p));
                if file_there || local_dir.is_some() {
                    ui::warn(
                        "CPLT_CONFIG replaces your whole cplt config, sandbox settings included:",
                    );
                    eprintln!("  {}", p.display());
                    if !file_there {
                        eprintln!("  (no file there yet)");
                    }
                    if let Some(dir) = &local_dir {
                        eprintln!(
                            "  Per-repo local config is being read from {}.",
                            dir.display()
                        );
                    }
                    eprintln!("  It is not under {}.", user_dir.display());
                    eprintln!(
                        "  If you did not set it yourself, your shell did (direnv, mise, .envrc)."
                    );
                }
            }
            config::CustomConfigVerdict::InsideProject(p) => bail!(
                "CPLT_CONFIG points inside the project directory:\n  \
                 {}\n  \
                 That file is repository content, and it would replace your whole cplt \
                 config — sandbox settings included — with none of the review a .cplt.toml \
                 gets. Refusing.\n  \
                 Unset CPLT_CONFIG (check .envrc / mise config) and re-run.",
                p.display()
            ),
        }
    }

    // Safety check: reject overly broad project roots
    if is_unsafe_root(&project_dir, &home_dir) {
        bail!(
            "cplt refuses to sandbox '{}', it is too broad. Use a specific project directory.",
            project_dir.display()
        );
    }

    let (cfg, config_path) = match config::Config::load_file() {
        Ok(Some(loaded)) => (loaded.config, Some(loaded.path)),
        Ok(None) => (config::Config::default(), None),
        Err(e) => bail!("{e}"),
    };
    // Per-repo user config (#340), the layer between global config and the CLI.
    // A malformed or relative-path file fails the launch here rather than
    // silently falling back to global — see `config::load_local`.
    let local_cfg = match config::load_local(&project_dir) {
        Ok(local) => local,
        Err(e) => bail!("{e}"),
    };
    let has_local_config = local_cfg.is_some();

    // After the local layer, not before it: the set is the union of the flags
    // and `sandbox.repo_dirs`, and every rule reapplies to the union on every
    // launch. Before #340 this ran above `load_file`, where there was nothing
    // persisted to merge.
    let repo_roots = validate_repo_dirs(
        &cli.repo_dirs,
        local_cfg
            .as_ref()
            .map_or(&[][..], |l| &l.config.sandbox.repo_dirs),
        local_cfg.as_ref().map(|l| l.path.as_path()),
        &project_dir,
        &home_dir,
    )?;

    // The `CPLT_CONFIG` containment check above ran against the project
    // directory only, and it had to: it decides which config file to load, and
    // the named set comes out of the local layer that load produces. A named
    // root is agent-writable and project-grade, so a config file inside one is
    // the same confused deputy #261 closed — the agent writing the file that
    // decides its own sandbox. Applied here, once the set is known.
    if let Some(custom) = std::env::var("CPLT_CONFIG").ok().filter(|s| !s.is_empty()) {
        for root in &repo_roots {
            // `expand_tilde` for the same reason the project-directory check
            // uses it: `config_path()` expands `~` before opening the file, so
            // a check on the raw value refuses `/home/me/lib/x.toml` and waves
            // `~/lib/x.toml` through to the same file.
            if let config::CustomConfigVerdict::InsideProject(p) =
                config::classify_custom_config(&config::expand_tilde(&custom), &home_dir, &root.dir)
            {
                bail!(
                    "CPLT_CONFIG points inside a named repository:\n  \
                     {}\n  \
                     {} is granted read, write and execute this session, so that file is \
                     content the agent can rewrite — and it would replace your whole cplt \
                     config, sandbox settings included. Refusing.\n  \
                     Unset CPLT_CONFIG (check .envrc / mise config), or drop the repository \
                     from the named set, and re-run.",
                    p.display(),
                    root.dir.display()
                );
            }
        }
    }

    let cli_flags = config::CliFlags {
        preset: cli.preset,
        proxy: config::FeatureToggle::from_pair(cli.with_proxy, cli.no_proxy),
        proxy_forced: config::FeatureToggle::from_pair(cli.proxy_forced, cli.no_proxy_forced),
        inject_github_token: config::FeatureToggle::from_pair(
            cli.inject_github_token,
            cli.no_inject_github_token,
        ),
        proxy_port: cli.proxy_port,
        blocked_domains: cli.blocked_domains.clone(),
        allowed_domains: cli.allowed_domains.clone(),
        // --default-allowlist enables, --allow-all-domains disables (off wins).
        default_allowlist: config::FeatureToggle::from_pair(
            cli.default_allowlist,
            cli.allow_all_domains,
        ),
        allow_all_domains: cli.allow_all_domains,
        proxy_log_file: cli.proxy_log.clone(),
        proxy_log_level: match cli.proxy_log_level.as_deref() {
            Some(s) => match s.parse::<crate::proxy::ProxyLogLevel>() {
                Ok(l) => Some(l),
                Err(e) => bail!("{e}"),
            },
            None => None,
        },
        proxy_timeout: cli.proxy_timeout,
        proxy_upstream: cli.proxy_upstream.clone(),
        proxy_upstream_no_proxy: cli.proxy_upstream_no_proxy.clone(),
        allow_private_domains: cli.allow_private_domains.clone(),
        allow_read: cli_allow_read,
        allow_write: cli_allow_write,
        allow_exec: cli_allow_exec,
        allow_socket: cli_allow_socket,
        deny_paths: cli_deny_paths,
        allow_ports: cli.allow_ports.clone(),
        allow_localhost: cli.allow_localhost.clone(),
        allow_localhost_any: config::FeatureToggle::from_pair(
            cli.allow_localhost_any,
            cli.no_allow_localhost_any,
        ),
        allow_env_files: config::FeatureToggle::from_pair(
            cli.allow_env_files,
            cli.no_allow_env_files,
        ),
        no_validate: cli.no_validate,
        brief: config::FeatureToggle::from_pair(cli.brief, cli.no_brief),
        github_mcp_proxy: config::FeatureToggle::from_pair(
            cli.github_mcp_proxy,
            cli.no_github_mcp_proxy,
        ),
        agents_md: config::FeatureToggle::from_pair(cli.agents_md, cli.no_agents_md),
        pass_env: cli.pass_env.clone(),
        inherit_env: cli.inherit_env,
        allow_lifecycle_scripts: config::FeatureToggle::from_pair(
            cli.allow_lifecycle_scripts,
            cli.no_allow_lifecycle_scripts,
        ),
        allow_gpg_signing: cli.allow_gpg_signing,
        deny_clipboard: config::FeatureToggle::from_pair(cli.deny_clipboard, cli.allow_clipboard),
        allow_jvm_attach: cli.allow_jvm_attach,
        allow_msbuild: cli.allow_msbuild,
        allow_docker: config::FeatureToggle::from_pair(cli.allow_docker, cli.no_allow_docker),
        allow_rootless_docker: config::FeatureToggle::from_pair(
            cli.allow_rootless_docker,
            cli.no_allow_rootless_docker,
        ),
        allow_tmp_exec: config::FeatureToggle::from_pair(cli.allow_tmp_exec, cli.no_allow_tmp_exec),
        allow_cache_exec: cli.allow_cache_exec.clone(),
        allow_cache_exec_any: cli.allow_cache_exec_any,
        allow_browser: cli.allow_browser,
        scratch: config::FeatureToggle::from_pair(cli.scratch_dir, cli.no_scratch_dir),
        use_bubblewrap: config::FeatureToggle::from_pair(cli.use_bubblewrap, cli.no_bubblewrap),
        quiet: config::FeatureToggle::from_pair(cli.quiet, cli.no_quiet),
        // Audit is on by default; only --no-audit forces it off from the CLI.
        audit: config::FeatureToggle::from_pair(false, cli.no_audit),
        yes: config::FeatureToggle::from_pair(cli.yes, cli.no_yes),
        gh_guard: config::FeatureToggle::from_pair(cli.gh_guard, cli.no_gh_guard),
        git_push_prevention: config::FeatureToggle::from_pair(cli.git_guard, cli.no_git_guard),
    };
    let mut resolved = match cfg.merge_with_local(local_cfg.as_ref().map(|l| &l.config), cli_flags)
    {
        Ok(r) => r,
        Err(e) => bail!("{e}"),
    };
    if let Some(hosts) = &resolved.gh_guard.hosts {
        gh_proxy::set_gh_hosts(hosts);
    }
    resolved.allow_write_state = cli_allow_write_state;
    // `.cplt.toml`'s deny.env extends this list later; dedup here too for
    // launches without one.
    resolved.deny_env.extend(cli.deny_env.iter().cloned());
    resolved.deny_env.sort_unstable();
    resolved.deny_env.dedup();
    let configured_quiet = resolved.quiet;
    if cli.doctor {
        resolved.quiet = true;
    }

    // ── Load and apply per-repo config (.cplt.toml) ──────────────
    let mut unapproved_proposals: Vec<String> = Vec::new();
    // Approved keys whose paths now resolve elsewhere (#1314). They stay in
    // `unapproved_proposals` (not applied); this only keeps them out of the
    // generic "Untrusted .cplt.toml" notice, which they already have a line for.
    let mut lapsed_keys: Vec<String> = Vec::new();
    // Kept for the warning below, which names what each unapproved key would
    // grant. `repos` in particular is opaque as a bare key name.
    let mut repo_propose = repo_config::ProposeSection::default();
    let mut repo_trusted = false;
    // Set when `cplt trust accept` would refuse here (a live approval bound to
    // another checkout), so the launch must not point at it (#980).
    let mut approve_hint: Option<String> = Some("cplt trust accept --all".to_string());
    // The committed `[deny]`, recorded below (#1306). Never a working-tree
    // file: the agent can write that one.
    let mut head_deny: Option<repo_config::DenySection> = None;
    match repo_config::load_repo_config(&project_dir) {
        Ok(Some(loaded)) => {
            if matches!(loaded.source, repo_config::RepoConfigSource::GitHead) {
                head_deny = Some(loaded.config.deny.clone());
            }
            if !resolved.quiet {
                let source_note = match loaded.source {
                    repo_config::RepoConfigSource::GitHead => "",
                    repo_config::RepoConfigSource::WorkingTree => {
                        ui::warn(&format!(".cplt.toml source: {SOURCE_WORKING_TREE}"));
                        " (working tree)"
                    }
                    _ => "",
                };
                if ui::verbose() {
                    ui::info(&format!("Repo config: .cplt.toml{source_note}"));
                }
            }
            warn_unknown_repo_config_keys(&loaded.config, ".cplt.toml");
            warn_glob_like_deny_paths(
                &repo_config::glob_like_deny_paths(&loaded.config, &loaded.dir),
                ".cplt.toml",
            );
            // `resolved.deny_env` holds only the user's own `--deny-env` here.
            warn_skipped_deny_env(
                &repo_config::skipped_deny_env(&loaded.config.deny, &resolved.deny_env),
                ".cplt.toml",
            );
            // An unknown `[deny]` key is a restriction that is not applied,
            // the same loss as a file that does not parse. Unknown `[propose]`
            // keys grant nothing and stay forward-compatible.
            if resolved.refuse_invalid_repo_config
                && repo_config::has_unknown_tightening_keys(&loaded.config)
            {
                return Err(invalid_repo_config_refusal(
                    &format!(
                        ".cplt.toml has [deny] keys this cplt does not understand: deny.{}",
                        deny_unknown(&loaded.config)
                    ),
                    Some(matches!(
                        loaded.source,
                        repo_config::RepoConfigSource::GitHead
                    )),
                    false,
                ));
            }
            // An uncommitted file's dropped [propose] is explained once, by
            // `warn_repo_config_discrepancy` below (#984).

            // Proposed repos this checkout's local config does not link yet.
            // Empty means `repos` is satisfied: approving it would add no root.
            let unlinked_repos = proposed_unlinked(&project_dir, &loaded, local_cfg.as_ref());
            let link_hint = (!unlinked_repos.is_empty()).then(|| {
                unlinked_repos
                    .iter()
                    .map(|r| format!("`cplt link {r}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            });
            let only_satisfied_repos = unlinked_repos.is_empty()
                && repo_config::proposed_keys(&loaded.config.propose) == ["repos"];

            // One resolution of the proposed paths, used both to check the
            // approval's target pins and to grant: never re-resolved between.
            let targets = &loaded.targets;
            // Determine approved keys
            let approved_keys: Vec<String> = if cli.accept_repo_config {
                repo_trusted = true;
                cplt::session_summary::set_repo_config("trusted");
                // --accept-repo-config approves for ONE run and persists
                // nothing. `repos` is the opposite shape: approving it writes
                // named roots into the local config, which outlives the run. A
                // per-run flag must not leave a persistent grant behind, so it
                // is the one proposal this flag cannot approve (#491).
                repo_config::proposed_keys(&loaded.config.propose)
                    .iter()
                    .filter(|key| **key != "repos")
                    .map(std::string::ToString::to_string)
                    .collect()
            } else {
                // Check trust store — validate content hash and the repository
                // the approval is bound to. `trust::verdict` is the one rule:
                // `cplt trust show --json` and `cplt config show` use it too.
                let entry = trust::load_trust(&project_dir);
                let verdict = trust::verdict(entry.as_ref(), &project_dir, &loaded);
                // A retired approval kept only for its linked repos is Current
                // with no keys: it approves nothing, so it trusts nothing.
                repo_trusted = !trust::granted_keys_targets(
                    entry.as_ref(),
                    verdict,
                    &loaded.config.propose,
                    targets,
                )
                .is_empty();
                // #1157: recorded whatever `quiet` says; the warnings below are not.
                cplt::session_summary::set_repo_config(
                    if matches!(
                        verdict,
                        trust::Verdict::Status(trust::ApprovalStatus::Changed)
                    ) {
                        "changed"
                    } else if repo_trusted {
                        "trusted"
                    } else {
                        "untrusted"
                    },
                );
                if let (Some(t), trust::Verdict::Status(trust::ApprovalStatus::Current)) =
                    (&entry, verdict)
                {
                    let granted = trust::approved_for_targets(t, &loaded.config.propose, targets);
                    lapsed_keys = t
                        .accepted
                        .keys
                        .iter()
                        .filter(|k| !granted.contains(k))
                        .cloned()
                        .collect();
                }
                // Once per change (#1314), queued until the state dir is
                // validated. Not behind `quiet`: the key is not applied, and
                // the line says how to restore it. Only the repository the
                // approval is bound to updates the record, with the
                // checkout-relative pin so worktrees agree; an empty set is
                // recorded too, so a lapse that returns shows again.
                if entry.is_some() && matches!(verdict, trust::Verdict::Status(_)) {
                    warn_once("lapsed", "", "", "");
                    for key in &lapsed_keys {
                        let short = lapsed_key_notice(key);
                        warn_once(
                            "lapsed",
                            &format!("{key}\0{}", targets.shared_pin(key)),
                            &short,
                            &format!("{short}. Review first: cplt trust"),
                        );
                    }
                }
                let proposes_nothing =
                    repo_config::proposed_keys(&loaded.config.propose).is_empty();
                let nothing_proposed = !loaded.propose_dropped && proposes_nothing;
                // Every warning here is behind `quiet`, which `cplt exec` turns
                // on by default so a script's stderr stays clean. exec runs this
                // same check and applies the same key set, it just does not say
                // so. `--no-quiet` shows it. A quiet agent launch gets one line
                // (#673), printed from the launch path.
                if !resolved.quiet {
                    match (&entry, verdict) {
                        // Finding 4: the trust file is keyed on the git origin URL,
                        // which the repo can forge (`git remote set-url origin
                        // <victim>` + copy the victim's approved [propose] block so
                        // the content hash matches too). The approval is bound to
                        // the local repository: a matching fingerprint presented
                        // from a DIFFERENT one is NOT auto-trusted.
                        // Everything proposed is already linked here: nothing
                        // to approve, so nothing to say (#980).
                        (
                            Some(_),
                            trust::Verdict::Foreign
                            | trust::Verdict::Status(trust::ApprovalStatus::Changed),
                        ) if !loaded.propose_dropped && only_satisfied_repos => {}
                        (Some(t), trust::Verdict::Foreign) => {
                            let current_hash = trust::proposal_content_hash(&loaded.config.propose);
                            let status = trust::approval_status(t, &current_hash, nothing_proposed);
                            let where_approved = if t.repo.path.is_empty() {
                                "an unrecorded location".to_string()
                            } else {
                                cplt::audit::escape_path(&t.repo.path)
                            };
                            // Nothing proposed: there is nothing to re-approve,
                            // and pointing at accept would repeat #560.
                            let orphaned = trust::approval_is_orphaned(t);
                            // `trust accept` refuses a live foreign entry, so
                            // point at what works instead (#980).
                            if !orphaned {
                                approve_hint =
                                    link_hint.as_ref().map(|l| format!("{l} (for repos)"));
                            }
                            let hint = if !nothing_proposed && orphaned {
                                " Re-approve with `cplt trust accept`.".to_string()
                            } else if !nothing_proposed {
                                let link = link_hint.as_ref().map_or(String::new(), |l| {
                                    format!(" Link the proposed repositories here with {l}.")
                                });
                                let rest = if only_satisfied_repos
                                    || repo_config::proposed_keys(&loaded.config.propose)
                                        .iter()
                                        .all(|k| *k == "repos")
                                {
                                    ""
                                } else {
                                    " To approve the rest here, run `cplt trust revoke --all` \
                                     in that checkout first."
                                };
                                format!("{link}{rest}")
                            } else if status != trust::ApprovalStatus::Current
                                && trust::approval_is_orphaned(t)
                            {
                                " `cplt trust accept --all` removes it.".to_string()
                            } else {
                                String::new()
                            };
                            ui::warn(&format!(
                                ".cplt.toml for this remote was approved in a different \
                                 repository ({where_approved}), so cplt is not auto-trusting \
                                 it here.{hint}",
                            ));
                        }
                        (Some(t), trust::Verdict::Status(trust::ApprovalStatus::Outlived)) => {
                            let (msg, hint) = approval_outlived(&t.accepted.linked);
                            ui::warn(&format!("{msg} {hint}"));
                        }
                        // Only the keys whose value changed are pending (#1002);
                        // a change that leaves nothing pending is not news.
                        (Some(t), trust::Verdict::Status(trust::ApprovalStatus::Changed)) => {
                            let granted =
                                trust::approved_for_targets(t, &loaded.config.propose, targets);
                            let pending: Vec<&str> =
                                repo_config::proposed_keys(&loaded.config.propose)
                                    .into_iter()
                                    .filter(|k| !granted.iter().any(|g| g == k))
                                    .collect();
                            // An uncommitted file's proposals are dropped, so
                            // nothing lists as pending, yet the approval does not
                            // apply: say so, as before #1002.
                            if loaded.propose_dropped {
                                ui::warn(
                                    ".cplt.toml permissions changed since the last approval. Re-approve with `cplt trust accept`",
                                );
                            } else if !pending.is_empty() {
                                ui::warn(&format!(
                                    ".cplt.toml permissions changed since the last approval: {}. \
                                     Re-approve with `cplt trust accept`",
                                    pending.join(", ")
                                ));
                            }
                        }
                        // An approved path that now resolves somewhere else
                        // got its own line above (`lapsed_keys`).
                        // No trust entry: the "Untrusted .cplt.toml" notice
                        // below lists what is pending, so nothing to add here.
                        _ => {}
                    }
                }
                if !resolved.quiet {
                    for message in unlinked_proposed_repos_messages(
                        &project_dir,
                        &unlinked_repos,
                        entry.as_ref(),
                        verdict,
                        &loaded.config.propose,
                    ) {
                        ui::warn(&message);
                    }
                }
                // A legacy empty stored hash is STALE (see approval_is_stale).
                // Only a current approval bound to this repository grants keys.
                trust::granted_keys_targets(
                    entry.as_ref(),
                    verdict,
                    &loaded.config.propose,
                    targets,
                )
            };

            let approved_refs: Vec<&str> = approved_keys
                .iter()
                .map(std::string::String::as_str)
                .collect();
            unapproved_proposals = resolved.apply_repo_config_resolved(
                &loaded.config,
                &loaded.dir,
                &approved_refs,
                targets,
            );
            // A satisfied `repos` is not pending. This only edits the warning
            // list: the grant was decided above and the roots come from the
            // local config either way, so it can never widen access.
            if unlinked_repos.is_empty() {
                unapproved_proposals.retain(|k| k != "repos");
            }
            repo_propose = loaded.config.propose.clone();
        }
        Ok(None) => {} // No .cplt.toml in HEAD — warn_repo_config_discrepancy explains why
        // #385 M-01: a file that does not parse loses its `[deny]` with it.
        // Warned by default; `sandbox.refuse_invalid_repo_config` makes it fatal.
        Err(e) if resolved.refuse_invalid_repo_config => {
            let committed = (!e.contains("from git HEAD"))
                .then(|| repo_config::committed_in_head(&project_dir));
            return Err(invalid_repo_config_refusal(
                &format!("Cannot load .cplt.toml: {e}"),
                committed,
                false,
            ));
        }
        Err(e) => {
            ui::warn(&repo_config_not_loaded_warning(&e));
        }
    }

    // A real launch only: `doctor` and `--print-profile` change nothing.
    if let Some(deny) = &head_deny
        && !(check_mode || cli.doctor || cli.print_profile)
    {
        record_head_deny(&project_dir, deny);
    }
    apply_recorded_deny(&mut resolved, &project_dir);

    // ── `[deny]` from every named repository ─────────────────────
    //
    // Only `[deny]`. A named repository never proposes: `[propose]` widens, and
    // approving it per root multiplies #206's bypass class by the size of the
    // set. `[deny]` can only tighten, so there is no grant channel to open and
    // no trust entry to key — which is why this needs neither approval nor a
    // content hash, and why `--accept-repo-config` alongside `--repo-dir` is
    // NOT refused: nothing here is ambiguous about what it applies to.
    for root in &repo_roots {
        let shown_root = cplt::audit::escape_path(&root.dir.display().to_string());
        match repo_config::load_repo_config(&root.dir) {
            Ok(Some(loaded)) => {
                if !resolved.quiet {
                    let proposed = repo_config::proposed_keys(&loaded.config.propose);
                    if !proposed.is_empty() {
                        ui::warn(&format!(
                            "{shown_root} proposes {} in its .cplt.toml. Only the launch repository may \
                             propose, so those are not consulted; its [deny] does \
                             apply.",
                            proposed.join(", ")
                        ));
                    }
                    let denied = repo_config::applied_deny_env(&loaded.config.deny);
                    if !denied.is_empty() {
                        // The one part of a named repository's deny that is not
                        // scoped to its own tree: env is process-wide, so this
                        // strips the variable for the whole session.
                        ui::info(&format!(
                            "{shown_root} denies {} for the whole session.",
                            denied.join(", ")
                        ));
                    }
                }
                let label =
                    cplt::audit::escape_path(&root.dir.join(".cplt.toml").display().to_string());
                warn_unknown_repo_config_keys(&loaded.config, &label);
                warn_glob_like_deny_paths(
                    &repo_config::glob_like_deny_paths(&loaded.config, &loaded.dir),
                    &label,
                );
                warn_skipped_deny_env(
                    &repo_config::skipped_deny_env(&loaded.config.deny, &resolved.deny_env),
                    &label,
                );
                if resolved.refuse_invalid_repo_config
                    && repo_config::has_unknown_tightening_keys(&loaded.config)
                {
                    return Err(invalid_repo_config_refusal(
                        &format!(
                            ".cplt.toml in the named repository {} has [deny] keys this cplt \
                             does not understand: deny.{}",
                            root.dir.display(),
                            deny_unknown(&loaded.config)
                        ),
                        Some(matches!(
                            loaded.source,
                            repo_config::RepoConfigSource::GitHead
                        )),
                        true,
                    ));
                }
                resolved.apply_repo_deny(&loaded.config, &loaded.dir);
            }
            // No `.cplt.toml` is the ordinary case and says nothing.
            Ok(None) => {}
            // Warned, not fatal — the same as the launch repository's own
            // unreadable `.cplt.toml` (#472). It used to stop the launch, on the
            // argument that a restriction its owner wrote is missing and a
            // missing restriction must not be a warning the operator scrolls
            // past. That argument is real, and it applies just as much to the
            // launch repository, which has always warned. Two answers to one
            // question is the thing worth fixing; a typo in a linked
            // repository's config should not stop work in the repository you
            // are actually in.
            //
            // What makes warning defensible is that this file grants nothing:
            // `[propose]` from a named root is never consulted, so the only
            // thing lost is a tightening, and the loss is stated in the same
            // breath. The session is less restricted than that repository asked
            // for, and the operator is told exactly that.
            // `sandbox.refuse_invalid_repo_config` makes both fatal (#385 M-01).
            Err(e) if resolved.refuse_invalid_repo_config => {
                let committed = (!e.contains("from git HEAD"))
                    .then(|| repo_config::committed_in_head(&root.dir));
                return Err(invalid_repo_config_refusal(
                    &format!(
                        "Cannot read .cplt.toml in the named repository {}: {e}",
                        root.dir.display()
                    ),
                    committed,
                    true,
                ));
            }
            Err(e) => {
                ui::warn(&format!(
                    "Cannot read .cplt.toml in the named repository {}: {e}\n  \
                     Its [deny] section is NOT applied, so this session is less restricted \
                     inside that repository than its config asks for. Fix the file, or drop \
                     the repository from the named set.",
                    root.dir.display()
                ));
            }
        }
    }

    if !resolved.quiet {
        warn_repo_config_discrepancy(&project_dir);
    }

    // Reconcile proxy.forced vs allow_localhost_any (#53). Done here, after all
    // sources (CLI, user config, repo proposal) are merged, so every downstream
    // consumer — the startup summary and the sandbox policy — sees the resolved
    // value. proxy.forced supersedes allow_localhost_any (forces it off) rather
    // than erroring, so the feature stays usable where allow_localhost_any is set.
    if resolved.reconcile_proxy_forced() {
        ui::warn(
            "proxy.forced is active, so cplt is ignoring allow_localhost_any. All outbound \
             traffic must go through the proxy. Allowing any localhost port would disable \
             kernel network restriction and defeat forced egress.",
        );
    }

    // Same reconciliation, one flag over (#297). Under proxy.forced the sandbox
    // no longer opens a direct kernel path to `*:<port>` for `allow.ports`, so
    // say so instead of letting the user believe the port is reachable raw. The
    // ports stay in the proxy's allowed-port policy, so anything that honours
    // HTTP_PROXY/HTTPS_PROXY still reaches them by CONNECT.
    if resolved.proxy_forced && !resolved.allow_ports.is_empty() {
        let ports = resolved
            .allow_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        ui::warn(&format!(
            "proxy.forced is active, so allow.ports ({ports}) opens no direct socket. \
             Proxy-aware tools still reach those ports through the proxy; a direct \
             socket does not. See docs/proxy.md, \"Raw-TCP tradeoff\"."
        ));
    }

    // A write grant on a directory the parent executes from cancels the
    // trusted-binary lookup (#236). Warned, not refused: it would break configs
    // that work today. Here, after every source is merged, so a repo-proposed
    // grant is covered too, and not gated on `quiet` — it is a sandbox-boundary
    // warning, not progress chatter.
    // One warning per grant, however many trusted directories it swallows — the
    // grant is the single line of config the user has to go change.
    for (granted, trusted) in resolved.write_grants_over_trusted_bins() {
        let dirs = trusted.join(", ");
        // Two different overlaps, and the user can only act on the right one:
        // a grant *in* a trusted dir is the direct hole, a grant on an
        // ancestor (`/usr` over `/usr/bin`) hands out the same hole by
        // containment. Same danger, different thing to go edit.
        // "path", not "directory": a hit can be a bin directory OR the resolved
        // binary itself, which is where a Homebrew-style symlink target lands.
        let overlap = if trusted.iter().any(|t| granted.starts_with(t)) {
            format!(
                "allow.write grants {} — inside the trusted binary path {dirs}.",
                granted.display()
            )
        } else {
            let plural = if trusted.len() == 1 { "" } else { "s" };
            format!(
                "allow.write grants {}, which contains the trusted binary path{plural} {dirs}.",
                granted.display()
            )
        };
        // Named per platform, and only the helpers actually resolved this way:
        // `sandbox-exec` is macOS-only and is not resolved at all (it is the
        // fixed /usr/bin/sandbox-exec), `bwrap` is Linux-only. Naming the wrong
        // one is how a security warning gets dismissed as not applying.
        let helpers = if cfg!(target_os = "macos") {
            "git, gh and mise"
        } else {
            "git, gh, mise and bwrap"
        };
        ui::warn(&format!(
            "{overlap}\n  \
             cplt resolves its parent-side helpers ({helpers}) from a fixed set of trusted \
             directories — {} — and runs them OUTSIDE the sandbox, as you, around every agent \
             session. An agent that can write to any of them replaces one of those binaries and \
             gets unsandboxed execution on your next cplt launch — no approval, no prompt.\n  \
             Grant a directory cplt never executes from, or drop this grant.",
            cplt::git::TRUSTED_BIN_DIRS.join(", ")
        ));
    }

    // Show unapproved permissions warning (non-fatal — deny-default keeps us safe)
    let pending: Vec<&String> = unapproved_proposals
        .iter()
        .filter(|k| !lapsed_keys.contains(k))
        .collect();
    if !pending.is_empty() && !resolved.quiet {
        ui::warn(&untrusted_repo_config_notice(pending.len()));
        for key in pending {
            match repo_config::propose_key_detail(&repo_propose, key, Some(5)) {
                Some(detail) => eprintln!(
                    "  {}○{} {key}: {detail}",
                    ui::color(ui::YELLOW),
                    ui::color(ui::RESET)
                ),
                None => eprintln!("  {}○{} {key}", ui::color(ui::YELLOW), ui::color(ui::RESET)),
            }
        }
        if let Some(hint) = &approve_hint {
            eprintln!(
                "  {}Approve:{} {hint}",
                ui::color(ui::DIM),
                ui::color(ui::RESET),
            );
        }
    }

    if !resolved.quiet && ui::verbose() {
        ui::info(&format!("Project:  {}", project_dir.display()));
        if let Some(ref cp) = config_path {
            ui::info(&format!("Config:   {}", cp.display()));
        }
    }
    // Not detail tier: a per-project override in force is easy to forget, so
    // it gets its line whenever the layer applies (still hidden by --quiet).
    if !resolved.quiet {
        // Only when a local file was actually APPLIED. A missing one, or one
        // whose recorded remote no longer matches, leaves `local_cfg` None and
        // must not claim a layer that did nothing.
        if local_cfg.is_some() && config::local_path(&project_dir).is_some() {
            // #1007: the hashed path is noise; name the command that shows it.
            ui::info("Local:    per-project config applied (cplt config path --local)");
        }
    }

    // Resolve which agent to sandbox
    // Precedence: CLI --agent > config sandbox.agent > auto_detect > error
    let active_agent = match &cli.agent {
        Some(name) => match name.parse::<agent::Agent>() {
            Ok(a) => a,
            Err(e) => bail!("{e}"),
        },
        None => match &resolved.agent {
            Some(name) => match name.parse::<agent::Agent>() {
                Ok(a) => a,
                Err(e) => bail!("Invalid sandbox.agent config value: {e}"),
            },
            None => match agent::Agent::auto_detect() {
                Some(a) => a,
                None => {
                    // --print-profile and --doctor don't need a real agent binary.
                    // Default to Copilot so they work without anything installed.
                    if cli.print_profile || cli.doctor {
                        agent::Agent::Copilot
                    } else if check_mode {
                        // `cplt check` is a diagnostic: users run it precisely when
                        // unsure what's installed, so it must not hard-require an
                        // agent binary. With no --agent and nothing auto-detected,
                        // fall back to the always-available Shell profile (uses
                        // $SHELL / /bin/sh, no external binary) rather than erroring.
                        // Printed even under check's default --quiet: it explains
                        // which profile is being reported. Goes to stderr, so it
                        // never contaminates --json output on stdout.
                        ui::info(
                            "check: no agent specified or detected, so cplt is checking \
                             the 'shell' sandbox profile. Pass --agent <name> to check a \
                             specific agent's policy.",
                        );
                        agent::Agent::Shell
                    } else {
                        bail!(
                            "No supported AI coding agent found in PATH. \
                             Install one of:\n  \
                               Copilot CLI: brew install --cask copilot-cli\n  \
                               OpenCode:    npm i -g opencode-ai\n  \
                               Antigravity: https://antigravity.google/docs/cli-getting-started\n  \
                               Pi:          npm i -g @earendil-works/pi-coding-agent\n  \
                               Claude Code: npm i -g @anthropic-ai/claude-code\n  \
                               goose:       brew install block-goose-cli\n  \
                               DSH:         put the DeepSeek Harness `dsh` launcher in PATH\n\
                             Or specify explicitly: cplt --agent copilot|opencode|antigravity|agy|pi|claude|goose|dsh|shell"
                        );
                    }
                }
            },
        },
    };

    if !resolved.quiet && ui::verbose() {
        ui::info(&format!("Agent:    {}", active_agent.display_name()));
    }

    // Hint about API keys for agents that need them
    if active_agent != agent::Agent::Copilot {
        let hints = active_agent.auth_env_hint();
        let parent_env: Vec<(String, String)> = std::env::vars().collect();
        let has_api_key = hints.iter().any(|key| {
            parent_env.iter().any(|(k, _)| k == *key) && resolved.pass_env.iter().any(|v| v == *key)
        });
        // OAuth-first agents (Copilot, OpenCode, Antigravity, Claude Code)
        // keep their credentials on disk in a granted config dir or the
        // macOS Keychain after an interactive login, so they authenticate with
        // no env var. Don't nag them about API keys: they prompt for login
        // themselves when unauthenticated, and the warning otherwise fires for
        // a correctly configured user and reads like a startup failure (#187).
        // The hints stay for users who deliberately route via an API key or an
        // enterprise endpoint (documented in the README).
        if !has_api_key && !resolved.inherit_env && !hints.is_empty() && !active_agent.oauth_first()
        {
            ui::warn(&format!(
                "No API keys passed. {} needs a provider API key:",
                active_agent.display_name()
            ));
            // Prefer showing a hint for a key that's already in the parent env
            // (user has it set but forgot --pass-env). Fall back to the first hint.
            let hint_to_show = hints
                .iter()
                .find(|key| parent_env.iter().any(|(k, _)| k == *key))
                .copied()
                .unwrap_or(hints[0]);
            ui::warn(&format!(
                "  cplt --agent {} --pass-env {}",
                active_agent.binary_name(),
                hint_to_show
            ));
        }

        // Suppressing the API-key hint for OAuth-first agents leaves the
        // browser-flow ones with no signal at all: Google's login opens a
        // browser, and --allow-browser is off by default, so a user who hits a
        // sign-in prompt hits a dead end. Point at the flag rather than the key.
        // Says "if you are prompted", not "on first run": the login warning
        // above already covers first run for the agents that have one, so the
        // prompts this is really about are re-auth and OAuth from an MCP
        // server.
        if active_agent.oauth_first()
            && active_agent.oauth_needs_browser()
            && !resolved.allow_browser
        {
            // --allow-browser does nothing on Linux (#1348).
            let how = if cfg!(target_os = "linux") {
                "If you are prompted, copy the sign-in link into your browser; cplt \
                 cannot open one on Linux."
            } else {
                "Add --allow-browser if you are prompted to sign in."
            };
            ui::warn(&format!(
                "{} signs in through a browser. {how}",
                active_agent.display_name()
            ));
        }

        // Warn if unsupported session flags are used with this agent
        let dropped_flags = active_agent.dropped_session_flags(
            cli.resume.as_deref(),
            cli.continue_session,
            cli.session_name.as_deref(),
            cli.remote,
        );
        if !dropped_flags.is_empty() {
            ui::warn(&format!(
                "Ignoring unsupported session flags for {}: {}",
                active_agent.display_name(),
                dropped_flags.join(", ")
            ));
        }
    }

    let launch_dir = if active_agent == agent::Agent::Pi && invocation_dir.starts_with(&project_dir)
    {
        invocation_dir
    } else {
        project_dir.clone()
    };

    let worktree_key_is_local = local_cfg
        .as_ref()
        .and_then(|l| l.config.sandbox.allow_git_worktrees)
        .is_some();
    let worktree_root = managed_worktree_root(
        resolved.allow_git_worktrees,
        worktree_key_is_local,
        !(check_mode || cli.doctor || cli.print_profile),
        &home_dir,
        &project_dir,
        std::env::consts::OS,
        resolved.worktree_walk_max_dirs,
    )?;
    // Same confused deputy as the named-root check above: the managed root is
    // agent-writable, so a config file inside it is one the agent could rewrite.
    if let (Some(root), Some(custom)) = (
        worktree_root.as_deref(),
        std::env::var("CPLT_CONFIG").ok().filter(|s| !s.is_empty()),
    ) && let config::CustomConfigVerdict::InsideProject(p) =
        config::classify_custom_config(&config::expand_tilde(&custom), &home_dir, root)
    {
        bail!(
            "CPLT_CONFIG points inside the managed worktree root:\n  {}\n  \
             {} is granted read, write and execute, so that file is content the agent can \
             rewrite. Refusing. Move the config file elsewhere.",
            p.display(),
            root.display()
        );
    }

    Ok(ResolvedContext {
        resolved,
        config_path,
        has_local_config,
        home_dir,
        project_dir,
        launch_dir,
        repo_roots,
        worktree_root,
        active_agent,
        unapproved_proposals,
        lapsed_keys,
        repo_trusted,
        configured_quiet,
    })
}

/// An output file pinned before the sandboxed process can replace its path.
struct PinnedObserveDomainsOutput {
    shown_path: String,
    file: io::Result<std::fs::File>,
}

impl PinnedObserveDomainsOutput {
    /// Pin the output inode before the sandboxed process can replace its path.
    fn open(path: &Path) -> Self {
        use std::os::unix::fs::OpenOptionsExt;

        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .and_then(|file| {
                if file.metadata()?.file_type().is_file() {
                    Ok(file)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "output target is not a regular file",
                    ))
                }
            });
        Self {
            shown_path: path.display().to_string().escape_debug().to_string(),
            file,
        }
    }
}

/// Print the proxy-observed retained CONNECT hosts and optionally write the
/// permitted retained hosts to `out_file`.
///
/// Always prints regardless of `--quiet`: observe-domains is an explicit
/// diagnostic whose result is the entire purpose of the run. Subdomains are NOT
/// auto-collapsed — folding e.g. `api.githubcopilot.com` +
/// `proxy.githubcopilot.com` to `githubcopilot.com` needs a registrable-domain
/// (public-suffix) heuristic that would risk over-broadening the allowlist, so
/// the raw observed hosts are emitted and the note points out that the matcher
/// is exact-or-subdomain and a parent can be substituted by hand.
fn emit_observed_domains(
    snapshot: &proxy::ProxySnapshot,
    out_file: Option<&mut PinnedObserveDomainsOutput>,
) {
    write_observed_domains(&mut io::stderr().lock(), snapshot, out_file);
}

fn write_observed_domains(
    stderr: &mut impl Write,
    snapshot: &proxy::ProxySnapshot,
    out_file: Option<&mut PinnedObserveDomainsOutput>,
) {
    let observed = &snapshot.domains;
    let complete = snapshot.availability == proxy::SnapshotAvailability::Available
        && snapshot.completion == proxy::SnapshotCompletion::Settled
        && !snapshot.integrity.collector_poisoned
        && !snapshot.integrity.handler_accounting_failed
        && snapshot.unretained_observations == 0;
    let count = observed.len();
    let _ = writeln!(
        stderr,
        "[cplt] observe-domains: {count} proxy-observed retained CONNECT hosts"
    );
    let _ = audit::write_snapshot_status(stderr, snapshot, "[cplt] observe-domains:");
    let _ = writeln!(
        stderr,
        "[cplt] observe-domains: network visibility: partial."
    );
    let _ = writeln!(
        stderr,
        "# retained host evidence for review before updating allowed_domains:"
    );
    let _ = writeln!(
        stderr,
        "# bare hosts, exact-or-subdomain match; collapse subdomains to a parent by hand"
    );
    if !complete {
        let _ = writeln!(
            stderr,
            "[cplt] observe-domains: incomplete host list; do not treat it as a complete allowlist."
        );
    }
    if snapshot.unretained_observations > 0 {
        let _ = writeln!(
            stderr,
            "[cplt] observe-domains: observations omitted from host breakdown: {}; limits: {} hosts, {} bytes per key.",
            snapshot.unretained_observations,
            snapshot.retained_host_limit,
            snapshot.host_key_byte_limit
        );
    }
    for o in observed.iter().take(audit::DOMAIN_DISPLAY_LIMIT) {
        match o.verdict {
            proxy::DomainVerdict::Allowed => {
                let _ = writeln!(stderr, "{}", o.host.escape_debug());
            }
            proxy::DomainVerdict::Blocked => {
                let _ = writeln!(stderr, "{}  # BLOCKED this run", o.host.escape_debug());
            }
        }
    }
    if count > audit::DOMAIN_DISPLAY_LIMIT {
        let _ = writeln!(
            stderr,
            "[cplt] observe-domains: terminal display omitted {} retained entries",
            count - audit::DOMAIN_DISPLAY_LIMIT
        );
    }

    if let Some(output) = out_file {
        // Escaping happens before collection. Backslashes therefore also
        // identify escaped controls, which must not become allowlist entries.
        let valid_host = |host: &str| !host.contains('\\') && !host.chars().any(char::is_control);
        let invalid = observed
            .iter()
            .filter(|entry| !valid_host(&entry.host))
            .count();
        let mut body = Vec::new();
        if !complete {
            let _ = audit::write_snapshot_status(&mut body, snapshot, "# incomplete:");
            let _ = writeln!(
                body,
                "# incomplete: {} observations omitted from host breakdown",
                snapshot.unretained_observations
            );
        }
        if invalid > 0 {
            let _ = writeln!(body, "# incomplete: {invalid} invalid host entries omitted");
        }
        let mut written = 0;
        for entry in observed.iter().filter(|entry| {
            entry.verdict == proxy::DomainVerdict::Allowed && valid_host(&entry.host)
        }) {
            let _ = writeln!(body, "{}", entry.host);
            written += 1;
        }
        let result = match &mut output.file {
            Ok(file) => file
                .set_len(0)
                .and_then(|()| file.seek(io::SeekFrom::Start(0)).map(|_| ()))
                .and_then(|()| file.write_all(&body)),
            Err(error) => Err(io::Error::new(error.kind(), error.to_string())),
        };
        match result {
            Ok(()) => {
                let _ = writeln!(
                    stderr,
                    "[cplt] observe-domains: wrote {written} domains to pinned output {}",
                    output.shown_path
                );
            }
            Err(e) => {
                let _ = writeln!(
                    stderr,
                    "[cplt] observe-domains: cannot write {}: {e}",
                    output.shown_path
                );
            }
        }
    }
}

/// Describe the effective routing policy used by this run.
///
/// The proxy records CONNECT policy decisions. It does not prove that all
/// network activity used the proxy, so every route is reported as partial.
fn network_routing_fact(resolved: &config::Resolved) -> String {
    if !resolved.with_proxy {
        return "proxy disabled; direct traffic can bypass observation".to_string();
    }
    if !resolved.proxy_forced {
        return "proxy enabled without forced routing; direct traffic can bypass observation"
            .to_string();
    }

    #[cfg(target_os = "macos")]
    {
        "forced proxy on macOS; the profile restricts direct remote routing through the local proxy"
            .to_string()
    }
    #[cfg(target_os = "linux")]
    {
        linux_forced_routing_fact(sandbox::available_abi_version())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        "forced proxy; platform routing capability unknown".to_string()
    }
}

#[cfg(any(target_os = "linux", test))]
fn linux_forced_routing_fact(abi: Option<u32>) -> String {
    match abi {
        Some(version) if version < 4 => format!(
            "forced proxy on Linux (Landlock ABI v{version}); TCP restriction is unavailable, so direct networking is not verified"
        ),
        Some(version) => format!(
            "forced proxy on Linux (Landlock ABI v{version}); the proxy port and configured localhost service ports also permit non-loopback destinations; --allow-port adds only proxy CONNECT permissions"
        ),
        None => "forced proxy on Linux (Landlock ABI capability unknown); the proxy port and configured localhost service ports may permit non-loopback destinations; TCP restriction is unverified".to_string(),
    }
}

/// The domain-allowlist resolution decision for a run.
///
/// Extracted as a pure function so the security-critical no-leak invariant can
/// be unit-tested in isolation: the observe-mode allow-all override is
/// **flag-gated** — it can only null the allowlist when `--observe-domains` is
/// set — and it touches **only** the domain allowlist, never port/SSRF policy
/// (which are resolved elsewhere and not visible here). A run with no override
/// keeps its configured / default allowlist and enforcement is preserved.
struct DomainAllowlistDecision {
    /// Whether the explicit `allowed_domains` file is consulted this run.
    /// `false` = allow-all (the file is dropped, no domain enforcement from it).
    use_allowed_file: bool,
    /// Whether the agent's built-in default allowlist contributes this run.
    use_default_allowlist: bool,
    /// Whether the proxy must be forced on (observe mode needs a choke point to
    /// record CONNECTs even if the user disabled the proxy).
    force_proxy_on: bool,
}

/// An empty 0700 dir standing in for the project when `cplt mcp status`
/// runs where a launch would refuse (home, `/`). Random name, removed on drop.
struct NeutralProject {
    _dir: tempfile::TempDir,
    path: PathBuf,
}

impl NeutralProject {
    fn if_needed() -> anyhow::Result<Option<Self>> {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_default();
        let home = std::fs::canonicalize(&home).unwrap_or(home);
        let cwd = std::env::current_dir()?;
        let root = cplt::git::project_root(&cwd).unwrap_or(cwd);
        let root = std::fs::canonicalize(&root).unwrap_or(root);
        if !cplt::is_unsafe_root(&root, &home) {
            return Ok(None);
        }
        let dir = tempfile::Builder::new()
            .prefix("cplt-mcp-status-")
            .tempdir()
            .context("cannot create the stand-in project for mcp status")?;
        let path = std::fs::canonicalize(dir.path())?;
        Ok(Some(Self { _dir: dir, path }))
    }
}

/// Show allowlist refusals by default, but honor an explicitly chosen log level.
fn proxy_log_level(
    configured: proxy::ProxyLogLevel,
    explicit: bool,
    allowlist_active: bool,
) -> proxy::ProxyLogLevel {
    if allowlist_active && !explicit {
        proxy::ProxyLogLevel::Blocked
    } else {
        configured
    }
}

/// Compute the domain-allowlist decision from the two allow-all escape hatches
/// and whether the agent default allowlist is enabled.
///
/// `--observe-domains` forces allow-all exactly like `--allow-all-domains`
/// (drops the configured file and agent defaults) and forces the proxy on
/// to collect bounded CONNECT evidence. Both overrides are
/// flag-gated: with neither flag set the configured / default allowlist stands.
fn resolve_domain_allowlist_decision(
    observe_domains: bool,
    allow_all_domains: bool,
    default_allowlist_enabled: bool,
) -> DomainAllowlistDecision {
    let observe_allow_all = observe_domains;
    DomainAllowlistDecision {
        use_allowed_file: !(allow_all_domains || observe_allow_all),
        use_default_allowlist: default_allowlist_enabled && !observe_allow_all,
        force_proxy_on: observe_domains,
    }
}

/// The agent's contribution to the domain allowlist, for the live proxy and
/// `cplt check` alike.
///
/// With `proxy.default_allowlist` on it is the agent's full built-in list
/// (its own hosts plus the package-registry base). With only a user
/// `allowed_domains` file it is the agent's own hosts: an allowlist that cuts
/// the agent off from its backend breaks login and every model call, and no
/// user writes one on purpose. With neither, it is empty and there is no
/// allowlist. This only ever adds hosts to an allowlist that is already in
/// force; the blocklists are checked after it and still win. For OpenCode it
/// also carries the hosts of a connected GitHub Copilot provider (#609).
fn agent_allowlist(
    agent: agent::Agent,
    default_allowlist: bool,
    allowed_domains_file: bool,
    deny_env: &[String],
) -> Vec<String> {
    if !default_allowlist && !allowed_domains_file {
        return Vec::new();
    }
    let v2 = agent == agent::Agent::OpenCode
        && agent.resolve_binary().is_ok_and(|bin| {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_default();
            home.is_absolute() && agent::is_opencode_v2(&bin, &home) == Some(true)
        });
    agent_allowlist_for(agent, default_allowlist, allowed_domains_file, deny_env, v2)
}

/// [`agent_allowlist`] with the OpenCode v1/v2 decision passed in, so tests
/// do not depend on the `opencode` installed on the host (#788).
fn agent_allowlist_for(
    agent: agent::Agent,
    default_allowlist: bool,
    allowed_domains_file: bool,
    deny_env: &[String],
    v2: bool,
) -> Vec<String> {
    let mut domains = if default_allowlist {
        agent.default_allowed_domains()
    } else if allowed_domains_file {
        agent.infra_domains()
    } else {
        return Vec::new();
    };
    // OpenCode's connected provider hosts (#609), read from its credential
    // store in the user's home, never from the repo.
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    // Same deny rule as the handover: either variable denied means OpenCode
    // gets no host login, so it needs no hosts for one.
    let handover = sandbox::gh_configured()
        && !deny_env
            .iter()
            .any(|d| d == "GH_TOKEN" || d == "OPENCODE_AUTH_CONTENT");
    if v2 {
        domains.extend(agent::opencode_v2_provider_domains(&home));
    } else {
        domains.extend(agent.provider_domains(&home, handover));
    }
    domains.into_iter().map(str::to_string).collect()
}

/// The allowlist half of the proxy's policy, for the live proxy and
/// `cplt check` alike, so a source added here reaches both (#606).
///
/// The user's `allowed_domains` file (dropped by the allow-all overrides), the
/// agent's hosts (see [`agent_allowlist`]) and `allow.domains`. Empty agent
/// list and no file = no allowlist: the proxy stays allow-all.
fn allowlist_spec(
    resolved: &config::Resolved,
    agent: agent::Agent,
    decision: &DomainAllowlistDecision,
) -> proxy::PolicySpec {
    let allowed_domains_file = if decision.use_allowed_file {
        resolved.allowed_domains.clone()
    } else {
        None
    };
    proxy::PolicySpec {
        default_allowlist: agent_allowlist(
            agent,
            decision.use_default_allowlist,
            allowed_domains_file.is_some(),
            &resolved.deny_env,
        ),
        allowed_domains_file,
        extra_allowed_domains: resolved.allow_domains.clone(),
        ..Default::default()
    }
}

/// Session layer of the sandbox brief (issue #148; opt-in via `--brief` /
/// `sandbox.brief = true`): a fresh scratch `CPLT_BRIEF.md` rendered from the
/// resolved policy, never a static template.
///
/// Safe for every entry point — the scratch dir is created per run and torn
/// down with it, so nothing outside the sandbox is touched.
///
/// Best-effort: any failure is warned about, never fatal — a missing brief
/// shouldn't block the agent from launching.
fn write_session_sandbox_brief(
    resolved: &config::Resolved,
    active_agent: agent::Agent,
    scratch_path: Option<&Path>,
    home_dir: &Path,
    repos: &[config::RepoSummaryRow],
    worktree_root: Option<&Path>,
    observe_domains: bool,
) {
    if !resolved.brief {
        return;
    }
    let Some(scratch) = scratch_path else {
        // The brief lives in the scratch dir and nowhere else, so no scratch
        // dir means no brief — say so, because the AGENTS.md block still
        // points agents at `$TMPDIR/CPLT_BRIEF.md`. Both ways of turning the
        // scratch dir off land here, and naming only the flag sends anyone who
        // disabled it in config looking for a flag they never passed.
        ui::warn(
            "The sandbox brief was requested but no scratch dir is in use \
             (--no-scratch-dir, or sandbox.scratch_dir = false in the config): \
             no CPLT_BRIEF.md will be written.",
        );
        return;
    };
    let mut facts =
        brief::BriefFacts::capture(resolved, active_agent, home_dir, repos, observe_domains);
    facts.worktree_root = worktree_root.map(|p| p.display().to_string());
    if let Err(e) = brief::write_session_brief(scratch, &facts) {
        ui::warn(&format!("Could not write sandbox brief: {e}"));
    }
}

/// Persistent layer of the sandbox brief: a managed `AGENTS.md` block in the
/// project root, written BEFORE the agent process starts (this whole setup
/// phase is unsandboxed) and left for the user to review and commit.
///
/// Opt-in via `--agents-md` / `sandbox.agents_md`, and gated on the brief being
/// on at all — it writes into the user's repository, which
/// is not something to do by default. Only the agent-launch path calls it, and
/// only once the launch has been confirmed: `cplt check`, `cplt exec` and every
/// early return (`--print-profile`, a declined prompt) must leave the project
/// untouched.
///
/// Written at the repository toplevel, not at `project_dir` (#252): with
/// `--project-dir apps/web` the file agents read is the root `AGENTS.md`. A
/// linked worktree or a submodule is its own toplevel, so the block lands in
/// that checkout, never in the main checkout or the superproject.
///
/// Skipped outside a git work tree: a project checkout is the only place a
/// committed AGENTS.md makes sense, and cplt should not leave a file behind in
/// an arbitrary directory the user happened to point it at.
///
/// Best-effort: any failure is warned about, never fatal. Unless the block is
/// in the file afterwards, the read grant `root_grant` (the probe's
/// `root_agents_md`) is withdrawn from `prepared` before the agent starts.
fn apply_persistent_sandbox_brief(
    resolved: &config::Resolved,
    project_dir: &Path,
    prepared: &mut sandbox::PreparedSandbox,
    root_grant: Option<&Path>,
) {
    let in_place = upsert_persistent_sandbox_brief(resolved, project_dir);
    if !in_place && let Some(file) = root_grant {
        prepared.revoke_root_agents_md(file);
    }
}

/// The upsert half of [`apply_persistent_sandbox_brief`]: `true` when the
/// managed block is in the root `AGENTS.md` afterwards, written or unchanged.
fn upsert_persistent_sandbox_brief(resolved: &config::Resolved, project_dir: &Path) -> bool {
    if !resolved.agents_md {
        return false;
    }
    let Some(agents_md) = agents_md_path(project_dir) else {
        return false;
    };
    match brief::upsert_managed_block(&agents_md) {
        Ok(brief::BlockOutcome::SkippedAmbiguous) => {
            ui::warn(&format!(
                "{} contains more than one '{}' / '{}' marker pair — skipped. \
                 Delete the extra pair (keep at most one) or set \
                 sandbox.agents_md = false.",
                agents_md.display(),
                brief::BLOCK_BEGIN,
                brief::BLOCK_END
            ));
            false
        }
        Ok(_) => true,
        Err(e) => {
            ui::warn(&format!(
                "Could not update AGENTS.md sandbox block ({}): {e}",
                agents_md.display()
            ));
            false
        }
    }
}

/// Where the managed block goes: `AGENTS.md` at the toplevel of the work tree
/// containing `project_dir`. `None` outside a work tree — a plain directory, a
/// bare repo, or inside `.git` — since `--show-toplevel` fails in all three.
fn agents_md_path(project_dir: &Path) -> Option<PathBuf> {
    git_toplevel(project_dir).map(|root| root.join("AGENTS.md"))
}

/// [`agents_md_path`] when the project grant does not already cover it — the
/// `--project-dir <subdir>` case, where the sandbox needs a read grant on that
/// one file or the agent cannot see the block written for it.
///
/// The file is repository content, so a hostile clone can make it a link to a
/// secret: Landlock would follow it and grant read on the target. It is granted
/// only when [`brief::agents_md_is_plain`] passes — the same test that gates
/// the write. Its directory needs no check: [`git_toplevel`] canonicalizes it.
/// The one decision both backends consume.
fn root_agents_md_outside(project_dir: &Path) -> Option<PathBuf> {
    agents_md_path(project_dir)
        .filter(|p| !p.starts_with(project_dir) && brief::agents_md_is_plain(p).is_ok())
}

/// The private domains the proxy holds for the whole session, outside its
/// 5-second config reload: the approved repo proposals and the managed layer
/// (#1095), both read once at launch.
fn frozen_private_domains(resolved: &config::Resolved) -> Vec<String> {
    resolved
        .repo_private_domains
        .iter()
        .chain(
            resolved
                .managed
                .iter()
                .flat_map(|m| &m.allow_private_domains),
        )
        .cloned()
        .collect()
}

fn start_proxy_if_enabled(
    resolved: &mut config::Resolved,
    cli: &Cli,
    config_path: Option<&PathBuf>,
    active_agent: agent::Agent,
    project_dir: &Path,
    named_roots: &[PathBuf],
) -> anyhow::Result<Option<proxy::ProxyHandle>> {
    // Proxy-forced (#53): the proxy is mandatory. `with_proxy` defaults to true,
    // so the only way it is false here is an explicit disable (--no-proxy or
    // proxy.enabled = false) — that conflicts with --proxy-forced. Reject it
    // rather than silently picking a side, then force the proxy on so the
    // fail-closed start path below applies.
    if resolved.proxy_forced {
        // proxy.forced vs allow_localhost_any is reconciled earlier in
        // resolve_context (proxy.forced wins, allow_localhost_any forced off).
        // The remaining incompatibility is an explicitly disabled proxy.
        if !resolved.with_proxy {
            bail!(
                "conflicting options: proxy.forced ({}) requires the proxy, but it was \
                 explicitly disabled (--no-proxy or proxy.enabled = false). \
                 Remove one of them, or turn forced off with --no-proxy-forced or \
                 `cplt config set --force proxy.forced false` (weakens the sandbox).",
                resolved
                    .bool_layer("proxy", "forced")
                    .map_or_else(|| "set".to_string(), |l| l.to_string())
            );
        }
        resolved.with_proxy = true;
    }

    // Domain-allowlist resolution (security-critical, see
    // resolve_domain_allowlist_decision): the observe-mode allow-all override is
    // flag-gated and touches only the domain allowlist. Computed once here and
    // consumed both to force the proxy on (discovery choke point) and to null
    // the effective allowlist below.
    let allowlist_decision = resolve_domain_allowlist_decision(
        cli.observe_domains,
        resolved.allow_all_domains,
        resolved.default_allowlist,
    );

    // Discovery mode (--observe-domains): force the proxy ON so there is a choke
    // point to record CONNECTs, even if the user disabled it. The allow-all
    // override (empty effective allowlist) is applied below where the allowlist
    // is computed. Print the mandatory warning that this run does NOT enforce
    // an allowlist.
    if allowlist_decision.force_proxy_on {
        resolved.with_proxy = true;
        ui::warn(
            "observe-domains: allowlist enforcement disabled for this run \
             (overrides strict/configured allowlists); recording all allowed CONNECTs \
             (blocklists, port policy and private-address checks still apply)",
        );
    }

    if !resolved.with_proxy || cli.print_profile {
        return Ok(None);
    }

    // The user's file only. The built-in list is compiled in and always
    // applies; `proxy::blocklist` unions the two.
    let blocked_file = resolved.blocked_domains.clone();

    // Escape hatch (#52): --allow-all-domains forces allow-all for this run,
    // disabling BOTH the agent default allowlist and any explicit
    // allowed_domains file. `resolved.default_allowlist` was already forced off
    // in the config merge when --allow-all-domains is set.
    // --observe-domains forces allow-all exactly like --allow-all-domains: no
    // allowlist file and (below) no agent default allowlist. Other policy checks
    // still apply, and only bounded proxy CONNECT evidence is retained. This must override any
    // configured allowlist, not combine with it (fail-closed would hide domains).
    let proxy::PolicySpec {
        allowed_domains_file,
        default_allowlist,
        extra_allowed_domains,
        ..
    } = allowlist_spec(resolved, active_agent, &allowlist_decision);

    // An allowlist the agent can edit is not an allowlist (#426). Both list
    // files are re-read every few seconds by design, so one inside the project
    // directory or an `allow.write` grant lets the sandboxed process change its
    // own egress rules and see the change take effect within the TTL. Refused
    // at launch, naming the file and the grant: the same shape as `allow.exec`
    // refusing a tree that overlaps a writable one, and the same reason.
    // Every tree this session can write, not just the project and `allow.write`:
    // a named repository, the scratch dir and the system temp dirs are writable
    // too, and a list file in any of them is one the agent can rewrite between
    // reloads (#499 review).
    let scratch_bases = std::env::var("HOME")
        .map(|h| scratch::ScratchDir::all_bases(Path::new(&h)).to_vec())
        .unwrap_or_default();
    let writable = sandbox::session_writable_roots(
        project_dir,
        named_roots,
        &resolved.allow_write,
        &scratch_bases,
    );
    for (key, file) in [
        ("proxy.allowed_domains", allowed_domains_file.as_ref()),
        ("proxy.blocked_domains", blocked_file.as_ref()),
    ] {
        let Some(file) = file else { continue };
        if let Some(root) = agent_writable_root(file, &writable) {
            bail!(
                "{key} names {}, which is inside {} — a tree this session can write.\n  \
                 The proxy re-reads that file every few seconds, so the agent could edit its \
                 own egress rules and have them take effect mid-session. Move the file outside \
                 the writable trees (for example ~/.config/cplt/), or drop the grant.",
                file.display(),
                root.display()
            );
        }
    }

    // Validate domain allowlist file at startup (fail-closed: abort if
    // unreadable) and capture the user-configured domains for the policy report.
    let mut configured_domains: Vec<String> = Vec::new();
    if let Some(ref path) = allowed_domains_file {
        if path.exists() {
            match proxy::parse_domain_file(path) {
                Ok(domains) => {
                    configured_domains = domains;
                    // Only print the legacy "N from FILE" line when the default
                    // allowlist is off; otherwise the "Domain policy" line below
                    // gives the complete, merged picture.
                    if !resolved.quiet && default_allowlist.is_empty() {
                        ui::info(&format!(
                            "Domain allowlist: {} domains from {}",
                            configured_domains.len(),
                            path.display()
                        ));
                    }
                }
                Err(e) => bail!("Failed to load allowed domains: {e}"),
            }
        } else {
            // Fail closed, loudly. A configured allowlist whose file is absent
            // used to print an informational line (suppressed by -q) and then
            // run with no allowlist at all — the user asked for restricted
            // egress and silently got allow-all. `DomainPolicy::build` refuses
            // this too; the check is repeated here so the refusal arrives
            // before anything else starts and carries the full explanation
            // rather than being wrapped in "Failed to start proxy".
            bail!("{}", proxy::missing_allowlist_error(path));
        }
    }

    // Report the active fail-closed policy: total permitted domains, and how
    // many the user added on top of the agent's built-in base. The merge here
    // mirrors the proxy's own dedup so the count matches what is enforced.
    if !default_allowlist.is_empty() && !resolved.quiet {
        let mut merged = default_allowlist.clone();
        merged.extend(configured_domains.iter().cloned());
        merged.extend(extra_allowed_domains.iter().cloned());
        merged.sort_unstable();
        merged.dedup();
        let extra = merged.len().saturating_sub(default_allowlist.len());
        ui::info(&format!(
            "Domain policy: {} domains allowed ({} + {} configured)",
            merged.len(),
            if allowlist_decision.use_default_allowlist {
                "agent defaults"
            } else {
                "the agent's hosts"
            },
            extra
        ));
        ui::info(
            "Fail-closed: unknown domains are blocked (BLOCKED-ALLOWLIST in the \
             proxy log). Add to allowed-domains or use --allow-all-domains.",
        );
    }

    // Blocklist subscriptions (issue #144, Phase 1): union cached, verified
    // subscription domains into the effective blocklist. Tighten-only and
    // fail-open — a fetch/verify failure falls back to the last-good cache (or
    // empty), and the run is NEVER blocked on the network beyond a bounded
    // timeout. Empty when no subscriptions are configured (unchanged behaviour).
    let subscription_blocklist = load_subscription_blocklist(resolved, resolved.quiet);

    // An allowlist is active when either source of one produced domains: the
    // agent's built-in default list (`proxy.default_allowlist`) or a configured
    // `allowed_domains` file. Either one makes the proxy fail closed on
    // everything else.
    let allowlist_active = !default_allowlist.is_empty() || allowed_domains_file.is_some();

    proxy::set_dial_notice_quiet(resolved.quiet);
    match proxy::start(proxy::ProxyOptions {
        port: resolved.proxy_port,
        blocked_file,
        subscription_blocklist,
        allowed_ports: resolved.allow_ports.clone(),
        allow_localhost_ports: resolved.allow_localhost.clone(),
        allow_localhost_any: resolved.allow_localhost_any,
        allowed_domains_file,
        allowed_domains_initial: Vec::new(),
        extra_allowed_domains,
        default_allowlist,
        cli_private_domains: cli.allow_private_domains.clone(),
        // Reloadable portion: what the config file itself supplied. The two
        // once-read sources go in as their own fields so the file's 5-second
        // reload cannot drop them (#186).
        config_private_domains: resolved
            .allow_private_domains
            .iter()
            .filter(|d| {
                // `cli.allow_private_domains` holds raw argv, `d` is normalized.
                !cli.allow_private_domains
                    .iter()
                    .any(|c| proxy::normalize_hostname(c) == **d)
                    && !resolved.repo_private_domains.contains(d)
                    && resolved
                        .managed
                        .as_ref()
                        .is_none_or(|m| !m.allow_private_domains.contains(d))
            })
            .cloned()
            .collect(),
        // The managed file is read once, like the repo proposals: frozen too.
        repo_private_domains: frozen_private_domains(resolved),
        config_file: config_path.cloned(),
        log_file: resolved.proxy_log_file.clone(),
        log_level: proxy_log_level(
            resolved.proxy_log_level,
            resolved.proxy_log_level_explicit,
            allowlist_active,
        ),
        timeout: resolved.proxy_timeout,
        upstream: resolved.proxy_upstream.clone(),
        upstream_no_proxy: resolved.proxy_upstream_no_proxy.clone(),
    }) {
        Ok(handle) => {
            resolved.proxy_port = handle.port;
            if !resolved.quiet && ui::verbose() {
                ui::ok(&format!(
                    "Proxy running on localhost:{} (thread)",
                    handle.port
                ));
            }
            // Proxy env vars (NODE_USE_ENV_PROXY, HTTP_PROXY, HTTPS_PROXY) are
            // injected by sandbox_exec::exec() when proxy_port is Some.
            Ok(Some(handle))
        }
        Err(e) => {
            // Fail closed under proxy-forced (#53): never fall back to open
            // networking. Refuse to launch the agent if the mandatory proxy
            // cannot bind/start.
            if resolved.proxy_forced {
                bail!(
                    "proxy-forced mode: the mandatory proxy failed to start ({e}); \
                     refusing to launch the agent (fail-closed, no open networking)"
                );
            }
            bail!("Failed to start proxy: {e}")
        }
    }
}

/// Resolve the effective subscription blocklist domains for a run (issue #144,
/// Phase 1). Lazily refreshes stale caches when `refresh != manual` (bounded by
/// the fetch timeout — never hangs the run), prints one-line staleness warnings,
/// and returns the UNION of cached subscription domains to merge into the
/// blocklist. Tighten-only and fail-open: any failure falls back to the
/// last-good cache (or empty). Returns an empty vec when no subscriptions are
/// configured, so networking is byte-identical to today.
fn load_subscription_blocklist(resolved: &config::Resolved, quiet: bool) -> Vec<String> {
    let set = &resolved.proxy_subscriptions;
    if set.is_empty() {
        return Vec::new();
    }

    // Lazy pre-run refresh (no-op under `refresh = "manual"`). Failures fall
    // through to the cache; we surface tamper (verify) failures loudly.
    let now = std::time::SystemTime::now();
    for outcome in subscriptions::refresh_if_stale(set, &subscriptions::curl_fetch_lazy, now) {
        if let subscriptions::UpdateOutcome::VerifyFailed {
            url,
            expected,
            actual,
        } = &outcome
        {
            ui::warn(&format!(
                "SHA256 verification failed for blocklist subscription {url}!\n  \
                 Expected: {expected}\n  Got:      {actual}\n  \
                 Download may be corrupted or tampered with, so cplt is keeping the last-good cache."
            ));
        }
    }

    if !quiet {
        for warning in subscriptions::staleness_warnings(set, now) {
            ui::warn(&warning);
        }
    }

    let domains = subscriptions::load_cached_domains(set);
    if !quiet && !domains.is_empty() {
        ui::info(&format!(
            "Blocklist subscriptions: {} domains from {} list(s)",
            domains.len(),
            set.blocklists.len()
        ));
    }
    domains
}

/// `cplt update-lists`: fetch, verify, and cache all configured blocklist
/// subscriptions (issue #144, Phase 1 — the explicit refresh path). Reports a
/// per-list result. Tighten-only + fail-open: a fetch failure keeps the
/// last-good cache; a pinned-hash mismatch REJECTS the download (tamper) and
/// keeps the last-good cache. Never fails the process for a bad list.
fn run_update_lists() -> ExitCode {
    let resolved = match resolve_config_only() {
        Ok(r) => r,
        Err(e) => {
            ui::error(&e.to_string());
            return ExitCode::FAILURE;
        }
    };
    let set = &resolved.proxy_subscriptions;

    if set.is_empty() {
        ui::info(
            "No blocklist subscriptions configured. Add one under \
             [proxy.subscriptions] in your global config, e.g.:",
        );
        println!(
            "  [proxy.subscriptions]\n  blocklists = [\
             \"https://raw.githubusercontent.com/navikt/cplt/main/blocked-domains.txt\"]"
        );
        return ExitCode::SUCCESS;
    }

    ui::info(&format!(
        "Updating {} blocklist subscription(s) (refresh = {})...",
        set.blocklists.len(),
        set.refresh
    ));

    let now = std::time::SystemTime::now();
    let outcomes = subscriptions::update_all(set, &subscriptions::curl_fetch, now);

    let mut had_verify_failure = false;
    for outcome in &outcomes {
        match outcome {
            subscriptions::UpdateOutcome::Fetched {
                url,
                domains,
                verified,
            } => {
                let tag = if *verified { " (sha256 verified)" } else { "" };
                ui::ok(&format!("{url}\n    fetched {domains} domains{tag}"));
            }
            subscriptions::UpdateOutcome::CacheKept { url, reason } => {
                ui::warn(&format!(
                    "{url}\n    fetch failed ({reason}). Keeping last-good cache"
                ));
            }
            subscriptions::UpdateOutcome::EmptyNoCache { url, reason } => {
                ui::warn(&format!(
                    "{url}\n    fetch failed ({reason}). No cache yet, treated as empty"
                ));
            }
            subscriptions::UpdateOutcome::WriteFailed { url, reason } => {
                ui::warn(&format!(
                    "{url}\n    fetched OK but cache write failed ({reason})"
                ));
            }
            subscriptions::UpdateOutcome::VerifyFailed {
                url,
                expected,
                actual,
            } => {
                had_verify_failure = true;
                ui::error(&format!(
                    "{url}\n    SHA256 verification FAILED. Download REJECTED (tamper?), \
                     keeping last-good cache\n    Expected: {expected}\n    Got:      {actual}"
                ));
            }
        }
    }

    // A verify failure is a loud, actionable signal but is not fatal: the
    // last-good cache is retained (tighten-only). Exit non-zero so scripts/CI
    // can detect the tamper condition.
    if had_verify_failure {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// Load and resolve config (global + repo merge is not needed here — subscriptions
/// are global-only). Used by `cplt update-lists`.
fn resolve_config_only() -> anyhow::Result<config::Resolved> {
    let loaded = config::Config::load_file()?;
    let config = loaded.map(|l| l.config).unwrap_or_default();
    let resolved = config
        .merge(config::CliFlags::default())
        .context("resolving configuration")?;
    if let Some(hosts) = &resolved.gh_guard.hosts {
        gh_proxy::set_gh_hosts(hosts);
    }
    Ok(resolved)
}

fn run(mut cli: Cli) -> anyhow::Result<ExitCode> {
    ui::set_verbose(cli.verbose);
    // Handle --init-config
    if cli.init_config {
        return Ok(init_config());
    }

    // Handle --shell-setup and --shell-install: both alias the agent named by
    // --agent, defaulting to copilot.
    if cli.shell_setup || cli.shell_install {
        let agent = match shell_alias_agent(cli.agent.as_deref()) {
            Ok(agent) => agent,
            Err(e) => {
                ui::error(&e);
                return Ok(ExitCode::FAILURE);
            }
        };
        if cli.shell_setup {
            // Inside a sandbox the aliases would only start a nested cplt,
            // and the sync belongs to the host.
            if std::env::var_os("__CPLT_WRAPPED").is_some() {
                return Ok(ExitCode::SUCCESS);
            }
            let home = std::env::var_os("HOME").map(PathBuf::from);
            // #514: the rc line every new shell runs is also where a newly
            // installed agent gets its shim. Nothing on stdout, which `eval`
            // reads; a no-op unless the user opted in.
            if let Some(home) = &home {
                sync_shims(home, cplt::shim::SyncMode::Background);
            }
            let lines = match (&home, cli.shims) {
                (Some(home), true) => cplt::shim::shimmed_aliases(home),
                (None, true) => Vec::new(),
                (_, false) => cplt::shim::alias_lines(agent, false),
            };
            for line in lines {
                println!("{line}");
            }
            return Ok(ExitCode::SUCCESS);
        }
        if cli.shims {
            return Ok(shell_install_shims(agent));
        }
        return Ok(shell_install(agent));
    }
    if cli.shims {
        ui::error("--shims goes with --shell-install or --shell-setup");
        return Ok(ExitCode::FAILURE);
    }
    if cli.shell_uninstall {
        return Ok(shell_uninstall(cli.agent.as_deref()));
    }

    // Handle `cplt exec` before consuming cli.command so resolve_context
    // can still borrow &cli after we take the exec-specific fields out.
    // The outer matches! guard ensures we only call take() when the variant
    // is definitely Exec — without it, take() would consume any subcommand
    // and leave cli.command = None, silently breaking all other subcommands.
    // `cplt worktree` runs inside the sandbox, where `__CPLT_WRAPPED` is set, so
    // it is dispatched before any launch logic and its recursion guard.
    if matches!(&cli.command, Some(Command::Worktree { .. })) {
        match cli.command.take() {
            Some(Command::Worktree {
                action:
                    WorktreeAction::Add {
                        name,
                        reference,
                        branch,
                    },
            }) => {
                return Ok(cplt::worktree_broker::run_client(
                    &name,
                    &reference,
                    branch.as_deref(),
                ));
            }
            Some(Command::Worktree {
                action: WorktreeAction::Remove { path, force },
            }) => return Ok(cplt::worktree_broker::run_remove_client(&path, force)),
            _ => unreachable!(),
        }
    }
    // `mcp status` reads specs exactly as a launch from here would, so it
    // runs after the launch's config resolution below.
    let mut mcp_status = None;
    match cli.command.take() {
        Some(Command::McpStdio { id }) => return Ok(cplt::mcp_broker::run_stdio(&id)),
        Some(Command::McpOpenUrl { url }) => return Ok(cplt::mcp_broker::run_open_url(&url)),
        Some(Command::Mcp {
            action: McpAction::Status { json },
        }) => mcp_status = Some(json),
        other => cli.command = other,
    }

    #[allow(clippy::collapsible_if)]
    if matches!(&cli.command, Some(Command::Exec { .. })) {
        if let Some(Command::Exec { shell_cmd, cmd }) = cli.command.take() {
            // exec always uses the shell sandbox policy. Default --agent shell
            // if none is specified so resolve_context doesn't fail when no AI
            // agent binary is installed.
            if cli.agent.is_none() {
                cli.agent = Some("shell".to_string());
            }
            // exec defaults to quiet — apply before resolve_context so that
            // config-loading diagnostics (e.g. "[cplt] Repo config: ...") are
            // suppressed and don't contaminate scripts/pipes using exec.
            if !cli.no_quiet {
                cli.quiet = true;
            }
            return run_exec_command(&cli, shell_cmd, cmd);
        }
    }

    // Handle `cplt check` before consuming cli.command, for the same reason as
    // exec above: run_check_command needs to borrow &cli (via resolve_context)
    // after taking the check-specific fields out.
    #[allow(clippy::collapsible_if)]
    if matches!(&cli.command, Some(Command::Check { .. })) {
        if let Some(Command::Check { target, json }) = cli.command.take() {
            // check defaults to quiet: it prints its own report, so suppress the
            // config-loading diagnostics that would otherwise contaminate --json.
            if !cli.no_quiet {
                cli.quiet = true;
            }
            return run_check_command(&cli, target, json);
        }
    }

    // `cplt doctor` borrows &cli through resolve_context, like check above.
    #[allow(clippy::collapsible_if)]
    if matches!(&cli.command, Some(Command::Doctor { .. })) {
        if let Some(Command::Doctor {
            verbose,
            agent,
            fix,
        }) = cli.command.take()
        {
            // Doctor prints its own header; resolve_context silences its
            // summary lines and "no agent" default (see `cli.doctor` there).
            if agent.is_some() {
                cli.agent = agent;
            }
            cli.doctor = true;
            return Ok(run_doctor(&cli, verbose, fix));
        }
    }

    // Handle subcommands (these don't need macOS or sandbox)
    if let Some(command) = cli.command {
        return Ok(match command {
            Command::Config { action } => run_config_command(action),
            Command::Settings => match cplt::settings::run() {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    ui::error(&error);
                    ExitCode::FAILURE
                }
            },
            Command::Update { check, force } => run_update(check, force),
            Command::UpdateLists => run_update_lists(),
            Command::Link {
                repo,
                dir,
                unlink,
                propose,
            } => run_link_command(&repo, dir.as_deref(), unlink, propose),
            Command::Trust { action } => run_trust_command(action),
            Command::Init {
                write,
                force,
                merge,
                quiet,
                global,
            } => {
                if global {
                    run_init_global_command(write, force, quiet)
                } else {
                    run_init_command(write, force, merge, quiet)
                }
            }
            Command::Doctor { .. } => unreachable!("Command::Doctor handled before this match"),
            Command::GhGate {
                real_gh,
                repo_scope,
                real_git,
                mode,
                scope_check,
                no_scope_check,
                block_auth_token,
                no_block_auth_token,
                unknown_command,
                allow_api_write,
                no_allow_api_write,
                allow_pr_merge,
                no_allow_pr_merge,
                gh_host,
                allow_extension,
                gh_config_dir,
                gh_xdg_data_home,
                args,
            } => {
                if !gh_host.is_empty() {
                    gh_proxy::set_gh_hosts(&gh_host);
                }
                gh_proxy::set_gh_extensions(&allow_extension);
                if let Some(dir) = &gh_config_dir {
                    gh_proxy::set_gh_config_dir(dir);
                }
                if let Some(dir) = &gh_xdg_data_home {
                    gh_proxy::set_gh_xdg_data_home(dir);
                }
                let policy = gh_proxy::GatePolicy {
                    mode: match mode.as_str() {
                        "warn" => config::EnforcementMode::Warn,
                        "audit" => config::EnforcementMode::Audit,
                        _ => config::EnforcementMode::Block,
                    },
                    scope_check: scope_check && !no_scope_check,
                    block_auth_token: block_auth_token && !no_block_auth_token,
                    unknown_command: if unknown_command == "allow" {
                        gh_proxy::UnknownCommandDecision::Allow
                    } else {
                        gh_proxy::UnknownCommandDecision::Block
                    },
                    allow_api_write: allow_api_write && !no_allow_api_write,
                    allow_pr_merge: allow_pr_merge && !no_allow_pr_merge,
                };
                run_gh_gate(&real_gh, &repo_scope, real_git.as_deref(), &args, &policy)
            }
            Command::GitGate {
                real_git,
                args,
                mode,
                prevent_push,
                prevent_force_push,
                protect_default_branch_only,
                allow_push_rules,
                repo_facts,
            } => {
                let mode = match mode.as_str() {
                    "warn" => config::EnforcementMode::Warn,
                    "audit" => config::EnforcementMode::Audit,
                    _ => config::EnforcementMode::Block,
                };
                let prevent_push = prevent_push != "false";
                let prevent_force_push = prevent_force_push != "false";
                let protect_default_branch_only = protect_default_branch_only != "false";
                let rules = parse_allow_push_rules(&allow_push_rules);
                // Unparseable facts must not silently become "no protection":
                // an empty RepoFacts fails closed under
                // protect_default_branch_only, which is the safe default.
                let facts: gh_proxy::RepoFacts =
                    serde_json::from_str(&repo_facts).unwrap_or_default();
                run_git_gate(
                    &real_git,
                    &args,
                    mode,
                    prevent_push,
                    prevent_force_push,
                    protect_default_branch_only,
                    &rules,
                    &facts,
                )
            }
            // Exec is handled before this match (see above) — unreachable
            Command::Exec { .. } => unreachable!("Command::Exec handled before this match"),
            // Check is handled before this match (see above) — unreachable
            Command::Check { .. } => unreachable!("Command::Check handled before this match"),
            Command::Worktree { .. } => {
                unreachable!("Command::Worktree handled before this match")
            }
            Command::Mcp { .. } | Command::McpStdio { .. } | Command::McpOpenUrl { .. } => {
                unreachable!("Command::Mcp handled before this match")
            }
        });
    }

    // Platform check: cplt supports macOS (Seatbelt) and Linux (Landlock).
    // Other platforms (Windows, FreeBSD, etc.) are not supported.
    if cfg!(not(any(target_os = "macos", target_os = "linux"))) {
        bail!("cplt requires macOS or Linux");
    }

    // Handle --doctor: run diagnostics and exit (works on all platforms)
    // DEPRECATED: use `cplt doctor` subcommand instead
    if cli.doctor {
        ui::warn_id(
            "warn.doctor-flag-deprecated",
            "--doctor is deprecated, use `cplt doctor` instead",
        );
        return Ok(run_doctor(&cli, false, false));
    }

    // `cplt mcp status` from outside any project (`~`, `/`): the specs live
    // in the user config dir, so judge them against an empty project of
    // cplt's own, and report no project. A launch still refuses these roots.
    let neutral = match mcp_status {
        Some(_) if cli.project_dir.is_none() => NeutralProject::if_needed()?,
        _ => None,
    };
    if let Some(n) = &neutral {
        cli.project_dir = Some(n.path.clone());
    }

    if !cli.print_profile && mcp_status.is_none() {
        sandbox::install_signal_forwarding();
    }

    // Resolve config, paths, and agent
    let ResolvedContext {
        mut resolved,
        config_path,
        has_local_config: _,
        home_dir,
        project_dir,
        launch_dir,
        repo_roots,
        worktree_root,
        active_agent,
        unapproved_proposals,
        lapsed_keys,
        repo_trusted,
        configured_quiet: _,
    } = resolve_context(&cli, false)?;
    cplt::supervisor::checkpoint()?;

    // #1157: only a real launch writes a summary, never an inspection.
    if !cli.print_profile && mcp_status.is_none() {
        let summary_path = cplt::session_summary::path_from_env();
        cplt::session_summary::begin(active_agent.binary_name());
        if summary_path.is_some() {
            let raw = std::env::var(cplt::session_summary::HOSTS_ENV).unwrap_or_default();
            let (_, bad) = cplt::session_summary::parse_suffixes(&raw);
            if bad > 0 {
                ui::warn_id(
                    "warn.session-summary-hosts-malformed",
                    &format!(
                        "{} ignores {bad} malformed entr{}: give DNS suffixes such as nav.no, \
                         separated by commas.",
                        cplt::session_summary::HOSTS_ENV,
                        if bad == 1 { "y" } else { "ies" }
                    ),
                );
            }
        }
    }

    let repo_paths: Vec<PathBuf> = repo_roots.iter().map(|r| r.dir.clone()).collect();
    let repo_git_dirs = sandbox::named_root_git_dirs(&repo_paths).map_err(anyhow::Error::msg)?;
    let policy_roots = policy_roots(&repo_paths, worktree_root.as_deref());
    // Built once: the brief, the startup summary and `doctor` must not each
    // resolve the identities separately and risk disagreeing.
    let repo_rows = repo_summary_rows(&project_dir, &repo_roots);

    warn_exec_tool_dir_shadowing(&resolved, &home_dir, active_agent);
    warn_write_granted_repos(&resolved, &project_dir, &repo_paths);
    if neutral.is_none() {
        warn_repo_under_no_exec_cache(&resolved, &home_dir, &project_dir, &repo_paths);
    }
    warn_inject_token_without_guard(&resolved);

    // Read-only tool roots and their writable cache dirs must exist before
    // discovery; the sandbox cannot create them. Real launches only: an
    // inspection (`--print-profile`, `doctor`) leaves the home untouched.
    if !cli.print_profile && !cli.doctor {
        cplt::sandbox::ensure_split_tool_dirs(&home_dir, resolved.readonly_host_tool_paths);
    }
    // Probe the host for everything the sandbox profile depends on.
    let probe = HostProbe::probe(&mut resolved, &home_dir, &project_dir, &repo_paths);
    cplt::supervisor::checkpoint()?;
    // After the probe, which adds env-relocated tool grants (GOCACHE, ...) to
    // `resolved`, and before the first state read below.
    pin_state_out_of_grants(
        &resolved,
        &home_dir,
        &project_dir,
        &policy_roots,
        &probe.existing_home_tool_dirs,
        active_agent,
    );
    // Resolve the agent binary early so its installation directory
    // can be included in the sandbox profile. Failure is deferred —
    // --print-profile doesn't need the binary.
    let resolved_binary = active_agent.resolve_binary_with_editor_provenance();
    let editor_launcher = resolved_binary.as_ref().is_ok_and(|(_, editor)| *editor);
    let agent_bin_result = resolved_binary.map(|(path, _)| path);
    // #710: v2 runs tool calls through a background service. Each session
    // gets its own service inside the sandbox (see `opencode_v2`).
    // --print-profile never runs the agent.
    let opencode_v2 = match (active_agent, &agent_bin_result) {
        (agent::Agent::OpenCode, Ok(bin)) if !cli.print_profile => {
            // #725: a version cplt cannot read could be v2, and running v2 on
            // the 1.x path lets it attach to the host's service. Fail closed.
            agent::is_opencode_v2(bin, &home_dir).with_context(|| {
                format!(
                    "cannot tell which OpenCode major version {bin} is: `{bin} --version` \
                     gave no usable answer.\nRun it to check, then retry; \
                     reinstall OpenCode if the command hangs or fails.",
                    bin = bin.display()
                )
            })?
        }
        _ => false,
    };
    let copilot_install_dir = agent_install_dir(active_agent, &agent_bin_result, &home_dir);

    // Discover Electron app bundle when Copilot CLI is installed via VS Code.
    // macOS-only: the shim invokes VS Code's Electron runtime, which needs
    // dyld access to load Electron Framework from within the .app bundle.
    let electron_app_dir = discover_electron_app_dir(&agent_bin_result, active_agent);

    // Brokered MCP servers (#824). No spec files, no change. Each child gets
    // its own egress proxy; the session allowlist is not touched.
    let mcp_writable = sandbox::session_writable_roots(
        &project_dir,
        &policy_roots,
        &resolved.allow_write,
        &scratch::ScratchDir::all_bases(&home_dir),
    );
    let mut mcp_found = match (mcp_status, resolved.mcp_broker) {
        (Some(_), _) => cplt::mcp_broker::load(
            &cplt::mcp_broker::spec_dir(&home_dir),
            &mcp_writable,
            &cli.no_mcp_broker,
        ),
        (None, true) => cplt::mcp_broker::detect(&home_dir, &mcp_writable, &cli.no_mcp_broker),
        // Broker off: a gh-token spec is still found, so GitHub MCP can warn
        // that it is not applied (#1115 item 1). Nothing else is kept.
        (None, false) if cplt::mcp_broker::remote_gate_enabled() => {
            let mut all = cplt::mcp_broker::load(
                &cplt::mcp_broker::spec_dir(&home_dir),
                &mcp_writable,
                &cli.no_mcp_broker,
            );
            all.broker_off();
            cplt::mcp_broker::Detected {
                remote_refused: all.remote_refused,
                remote_disabled: all.remote_disabled,
                ..Default::default()
            }
        }
        (None, false) => cplt::mcp_broker::Detected::default(),
    };
    if mcp_status.is_some() && !resolved.mcp_broker {
        mcp_found.broker_off();
    }
    // `sandbox.github_mcp_proxy = false` / `--no-github-mcp-proxy` also turn
    // off the spec-backed GitHub endpoint (#909): no new knob.
    if !resolved.github_mcp_proxy {
        mcp_found.disable_remotes();
    }

    let AssembledSandbox {
        mut prepared,
        policy,
        proxy_handle,
        scratch_guard,
        pnpm_shadow_guard: _pnpm_shadow_guard,
        #[cfg(target_os = "macos")]
            playwright_socket_guard: _playwright_socket_guard,
        mut worktree_broker,
        mcp_broker,
        mcp_refusal,
        ..
    } = assemble_sandbox(
        &cli,
        &mut resolved,
        config_path.as_ref(),
        &probe,
        AssemblyOptions {
            agent: active_agent,
            repos: NamedRepos::new(
                &policy_roots,
                &repo_git_dirs,
                &repo_rows,
                worktree_root.as_deref(),
            ),
            copilot_install_dir: copilot_install_dir.as_deref(),
            electron_app_dir: electron_app_dir.as_deref(),
            pnpm_candidate: None,
            launch_dir: Some(&launch_dir),
            inspect_only: cli.print_profile || mcp_status.is_some(),
            live_probes: false,
            opencode_v2,
            mcp: mcp_status.is_none().then_some(&mcp_found),
            mcp_probe: mcp_status.is_some(),
        },
    )?;
    cplt::supervisor::checkpoint()?;
    // Inspect-only runs skip the state-dir check: they print every notice
    // and touch no state (#1314).
    flush_notices(
        &home_dir,
        &project_dir,
        !cli.print_profile && mcp_status.is_none(),
    );
    // Only after `prepare` validated the state dir: no launch-state read or
    // write before that. Inspect-only runs skip that check, so no hint there.
    if !resolved.quiet && !cli.print_profile && mcp_status.is_none() {
        warn_unlinked_child_repos(&home_dir, &project_dir, &repo_paths);
        note_forced_proxy(&home_dir, &project_dir, resolved.proxy_forced);
        // Once per project, not every launch (#878).
        let n = otlp_vendor_auth_nudge(&resolved, &std::env::vars().collect::<Vec<_>>());
        let line = n.map(|n| format!("{} Fix: {}", n.message, n.fix.unwrap_or_default()));
        if cplt::launch_state::changed(
            &home_dir,
            &project_dir,
            "otlp-vendor-auth",
            line.as_deref().unwrap_or(""),
        ) && let Some(line) = &line
        {
            ui::warn_id("hint.otlp-vendor-auth", line);
        }
    }
    // `cplt mcp status`: the same specs, judged by this launch's final policy.
    if let Some(json) = mcp_status {
        // Unfiltered status reports OpenCode v2 when it is installed, whatever
        // agent this run selected (#857). Best effort: an unreadable version
        // leaves it out.
        let status_opencode_v2 = if cli.agent.is_none() && active_agent != agent::Agent::OpenCode {
            agent::Agent::OpenCode
                .resolve_binary_with_editor_provenance()
                .ok()
                .and_then(|(bin, _)| agent::is_opencode_v2(&bin, &home_dir))
                .unwrap_or(false)
        } else {
            opencode_v2
        };
        let writable = |p: &Path| cplt::check::writable_on_or_under(&policy, &home_dir, p);
        // GitHub MCP as a launch would serve it (#909, #1115).
        let (spec, inactive) = if resolved.github_mcp_proxy {
            let reaches = |v: &str| {
                !resolved.deny_env.iter().any(|d| d == v)
                    && (resolved.inherit_env || resolved.pass_env.iter().any(|p| p == v))
            };
            (
                cplt::mcp_broker::github_spec(&mcp_found, &home_dir, writable),
                cplt::opencode_v2::github_mcp_inactive(
                    &home_dir,
                    &resolved.deny_env,
                    reaches,
                    proxy_handle.is_some(),
                    cplt::discover::stored_gh_token_available,
                ),
            )
        } else {
            (
                Ok(None),
                Some("GitHub MCP proxy is off (sandbox.github_mcp_proxy)"),
            )
        };
        let github = cplt::mcp_broker::GithubMcp {
            served_by: match (&spec, inactive) {
                (_, Some(_)) => None,
                (Ok(Some(_)), None) => Some("broker"),
                _ => Some("built-in"),
            },
            spec_unusable: spec.as_ref().err().map(String::as_str),
            inactive,
        };
        let mut found = mcp_found;
        cplt::mcp_broker::drop_writable(&mut found, &home_dir, writable);
        return Ok(cplt::mcp_broker::run_status(
            json,
            &home_dir,
            neutral.is_none().then_some(project_dir.as_path()),
            &found,
            resolved.mcp_broker,
            mcp_refusal.as_deref(),
            // The clients a launch would point at the broker.
            // No `--agent`: every client the broker wires (#857).
            mcp_status_clients(
                cli.agent.is_some().then_some(active_agent),
                status_opencode_v2,
                &resolved.deny_env,
            ),
            &github,
        ));
    }

    // --print-profile: dump the sandbox policy and exit (no copilot binary needed)
    if cli.print_profile {
        println!("{}", sandbox::describe(&prepared));
        return Ok(ExitCode::SUCCESS);
    }

    // Recursion guard: detect if we're already inside a cplt sandbox.
    // Placed after --print-profile/--doctor/--init-config so those subcommands
    // still work inside the sandbox. Only the actual sandbox launch is blocked.
    if std::env::var("__CPLT_WRAPPED").is_ok() {
        bail!(
            "cplt is already running (recursion detected). \
             Ensure the real agent binary is in PATH and not aliased to cplt."
        );
    }

    let mut v2_model = None;
    // Declared after `scratch_guard`, so it drops first (#1141).
    #[cfg(target_os = "macos")]
    let mut _v2_service = None;
    let mut v2_tui = Vec::new();
    if opencode_v2 {
        let Some(scratch) = scratch_guard.as_ref().map(cplt::scratch::ScratchDir::path) else {
            bail!(
                "OpenCode v2 keeps its per-session service config in the scratch dir; \
                 drop --no-scratch-dir (or sandbox.scratch_dir = false) to run it."
            );
        };
        let mut session = cplt::opencode_v2::prepare(scratch, &home_dir, &launch_dir)
            .map_err(|e| anyhow::anyhow!("Cannot set up the OpenCode v2 session: {e}"))?;
        #[cfg(target_os = "macos")]
        {
            _v2_service = Some(cplt::opencode_v2::ServiceGuard::new(scratch, session.port));
        }
        v2_model = std::mem::replace(&mut session.model, Err(())).ok();
        v2_tui = std::mem::take(&mut session.tui);
        if resolved.github_mcp_proxy {
            // A gh-token remote spec the final policy cannot write is refused (#909).
            // A spec that cannot serve falls back to the built-in endpoint,
            // loudly, but only when the endpoint is actually installed (#1115).
            let reaches = |v: &str| {
                !resolved.deny_env.iter().any(|d| d == v)
                    && (resolved.inherit_env || resolved.pass_env.iter().any(|p| p == v))
            };
            cplt::mcp_broker::launch_github(
                &mcp_found,
                &home_dir,
                |p| cplt::check::writable_on_or_under(&policy, &home_dir, p),
                |spec| {
                    cplt::opencode_v2::github_mcp(
                        &mut session,
                        &home_dir,
                        &resolved.deny_env,
                        reaches,
                        proxy_handle.as_ref().map(|h| h.port),
                        cplt::discover::stored_gh_secret,
                        spec,
                        |p| cplt::opencode_v2::config_dir_writable(&policy, &home_dir, p),
                    )
                },
                ui::warn,
            );
        }
        // These variables carry the session's isolation; dropping them would
        // point OpenCode back at the host service.
        if let Some(broker) = &mcp_broker {
            let host_reaches = resolved.inherit_env
                || resolved
                    .pass_env
                    .iter()
                    .any(|p| p == "OPENCODE_CONFIG_CONTENT");
            cplt::mcp_broker::apply_opencode_overlay(
                &mut session.env,
                &home_dir,
                broker,
                &resolved.deny_env,
                host_reaches,
            );
        }
        // mise's dirs are a convenience, not required: deny.env drops them.
        session
            .env
            .retain(|(k, _)| !(k.starts_with("MISE_") && resolved.deny_env.contains(k)));
        if let Some((name, _)) = session
            .env
            .iter()
            .find(|(k, _)| resolved.deny_env.contains(k))
        {
            bail!(
                "deny.env names {name}, which cplt must set for an OpenCode v2 session \
                 (#710). Remove it from deny.env (check the repo's .cplt.toml) to run v2."
            );
        }
        prepared
            .add_opencode_v2(session)
            .map_err(|e| anyhow::anyhow!("Cannot set up the OpenCode v2 session: {e}"))?;
        for w in cplt::opencode_v2::host_warnings(&home_dir) {
            ui::warn_id("warn.opencode-v2-host", &w);
        }
        if let Some(w) = cplt::opencode_v2::first_run_gate(&home_dir) {
            ui::warn_id("warn.opencode-v2-first-run", &w);
        }
        if let Some(w) = cplt::doctor::opencode_v2_auth_content_note(
            &cli.pass_env,
            &resolved.pass_env,
            resolved.inherit_env,
            std::env::var_os("OPENCODE_AUTH_CONTENT").is_some(),
        ) {
            ui::warn_id("hint.opencode-v2-auth-content", &w);
        }
    }

    // #732: a repository nobody approved does not get to configure OpenCode.
    if active_agent == agent::Agent::OpenCode && resolved.skip_untrusted_opencode_config {
        // v1 still reads project `.claude/skills` and `.agents/skills` with
        // project config off; only this switch stops that, global ones too.
        let skills_off = (!opencode_v2).then_some("OPENCODE_DISABLE_EXTERNAL_SKILLS");
        let vars: Vec<&str> = cplt::opencode_v2::PROJECT_CONFIG_OFF
            .into_iter()
            .chain(skills_off)
            .collect();
        if !repo_trusted {
            if let Some(name) = vars
                .iter()
                .find(|n| resolved.deny_env.iter().any(|d| d == *n))
            {
                bail!(
                    "deny.env names {name}, which sandbox.skip_untrusted_opencode_config must \
                     set (#732). Remove it from deny.env (check the repo's .cplt.toml)."
                );
            }
            prepared.add_env(vars.iter().map(|n| ((*n).to_string(), "1".to_string())));
        }
        // Told once per change (output policy, "Changed"), not every launch.
        let state = if repo_trusted { "loaded" } else { "skipped" };
        if cplt::launch_state::changed(&home_dir, &project_dir, "opencode-project-config", state)
            && !repo_trusted
            && !resolved.quiet
        {
            ui::info(
                "This repository's .cplt.toml has no approved proposals, so OpenCode skips its \
                 project config and plugins (sandbox.skip_untrusted_opencode_config).",
            );
        }
    }

    // #514: shim an agent installed since the last sync. A no-op unless the
    // user opted in with `--shell-install --shims`.
    sync_shims(&home_dir, cplt::shim::SyncMode::Background);

    // Unwrap the agent binary resolution (deferred from above).
    let agent_bin = match agent_bin_result {
        Ok(path) => path,
        Err(msg) => bail!("{msg}"),
    };
    if active_agent == agent::Agent::Copilot {
        agent::validate_copilot_keychain_substitute(
            &agent_bin,
            editor_launcher,
            prepared.keychain_substitute().is_some(),
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    }

    // HTTPS push to GitHub with nothing to answer git's credential prompt
    // (#1121). One git config read, and only while the gh guard is off.
    if !resolved.gh_guard.enabled
        && let Some(hint) = cplt::doctor::push_hint(
            cplt::doctor::push_remote(
                &project_dir,
                cplt::gh_proxy::gh_hosts(),
                push_helper_env(
                    &resolved,
                    active_agent,
                    cfg!(target_os = "macos")
                        && active_agent.needs_keychain()
                        && prepared.keychain_substitute().is_none(),
                    &project_dir,
                    &home_dir,
                ),
            )
            .as_ref(),
            false,
            cplt::doctor::gh_guard_fix(cli.no_gh_guard),
        )
    {
        ui::warn_id("hint.push-gh-guard", &hint);
        // The fix is said again when git asks for credentials (#1144).
        prepared.set_push_hint(cplt::doctor::gh_guard_fix(cli.no_gh_guard).to_string());
    }

    // #248: the agent binary is spawned by the UNSANDBOXED parent, from wherever
    // it was discovered. #236 moved cplt's own helpers onto trusted-directory
    // resolution and #286 took write back across the PATH bin/shim dirs, but the
    // agent's own binary legitimately lives where the user's version manager put
    // it, so there is no trusted list to move it onto — only the discovered path
    // to check.
    //
    // Warn and proceed. Refusing would break the ordinary mise/npm install for a
    // large share of users, and a launch that stops working is not a trade this
    // buys anything with: the same agent already ran once to get the write.
    // Asked of the emitted rules, so it fires only where the policy really does
    // grant write, and not gated on `quiet` — it is a sandbox-boundary warning,
    // not progress chatter.
    if let Some(tree) = cplt::check::writable_tree_over(&policy, &home_dir, &agent_bin) {
        // The suggested destinations come from the same predicate that fired,
        // so the advice cannot contradict the finding: with an `allow.write`
        // over ~/.local/bin, ~/.local/bin is not offered.
        let file_name = agent_bin
            .file_name()
            .unwrap_or_else(|| active_agent.binary_name().as_ref());
        let safe = cplt::check::read_only_install_dirs(&policy, &home_dir, file_name);
        let advice = if safe.is_empty() {
            "Move it out of that tree, or drop the write grant that covers it, and rerun."
                .to_string()
        } else {
            format!(
                "Install it somewhere this run keeps read-only ({}) and rerun.",
                safe.iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        ui::warn_id(
            "warn.agent-binary-writable",
            &format!(
                "the {active_agent} binary at {} sits under {}, which the sandbox makes writable. \
             cplt spawns the agent binary OUTSIDE the sandbox, as you, so an agent that \
             rewrites it there gets unsandboxed execution on your next cplt launch — no \
             approval, no prompt. {advice}",
                agent_bin.display(),
                tree.display()
            ),
        );
    }

    warn_shim_target_without_exec(&policy, &agent_bin);

    cplt::supervisor::checkpoint()?;
    validate_session_summary(&resolved, &policy, &prepared, &home_dir)?;

    // Preflight: verify the sandbox mechanism works on this system
    if !resolved.no_validate {
        match sandbox::preflight(&prepared) {
            Ok(()) => {
                if !resolved.quiet && ui::verbose() {
                    print_preflight_ok();
                }
            }
            Err(e) => bail!("Sandbox validation failed: {e}"),
        }
    }
    cplt::supervisor::checkpoint()?;

    // Print comprehensive summary and confirm before launching Copilot
    let confirm = if resolved.quiet {
        let pending = unapproved_proposals
            .iter()
            .filter(|k| !lapsed_keys.contains(k))
            .count();
        if pending > 0 {
            ui::warn_id(
                "hint.untrusted-repo-config",
                &untrusted_repo_config_notice(pending),
            );
        }
        None
    } else {
        Some(resolved.print_summary(
            &project_dir,
            &home_dir,
            active_agent,
            prepared.keychain_substitute(),
            &repo_rows,
            worktree_root.as_deref(),
            cli.verbose
                || cli.print_profile
                || prompt_forced(resolved.yes, !unapproved_proposals.is_empty() || cli.no_yes),
            has_tty(),
        ))
    };
    confirm_launch(
        &resolved,
        confirm.as_ref(),
        !unapproved_proposals.is_empty() || cli.no_yes,
        &home_dir,
        &project_dir,
        active_agent,
    )?;

    // Ensure Copilot's bundled runtime is extracted before entering the sandbox.
    // Writes to copilot/pkg are denied inside the sandbox (write-then-exec defense),
    // so extraction must happen here, outside. SEA extraction applies to both
    // macOS (~/Library/Caches/copilot/pkg/) and Linux (~/.cache/copilot/pkg/).
    //
    // Deliberately after the confirmation: extraction spawns copilot outside the
    // sandbox, as the user, and its `-p exit` fallback is a full agent session.
    // Nothing runs that agent before the user has agreed to launch it (F05). The
    // spawns themselves are isolated in `copilot_extract::extraction_command`.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if active_agent.needs_sea_extraction() {
        copilot_extract::ensure_copilot_extracted(&agent_bin, &home_dir, &project_dir)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    cplt::supervisor::checkpoint()?;

    // Persistent layer of the sandbox brief (issue #148). Deliberately the
    // last setup step before launch: every early return above (--print-profile,
    // the recursion guard, preflight failure, a declined prompt) must leave
    // the user's repo untouched.
    apply_persistent_sandbox_brief(
        &resolved,
        &project_dir,
        &mut prepared,
        probe.root_agents_md.as_deref(),
    );
    arm_worktree_broker(&mut worktree_broker, &mut prepared)?;

    // proxy_handle is set up before sandbox::prepare() (see above)

    // Printed by the exec path once the wrappers are installed, so their
    // notices (gh scope, git guard) land above the separator, not under it
    // (#666). Once: cheap insurance against a path that reaches it twice.
    let banner = std::sync::Once::new();
    let print_banner = || {
        banner.call_once(|| {
            // Detail tier (output policy): the summary line already names the agent.
            if !ui::verbose() {
                return;
            }
            ui::ok(&format!(
                "Starting {} in sandbox...",
                active_agent.display_name()
            ));
            eprintln!(
                "{}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{}",
                ui::color(ui::YELLOW),
                ui::color(ui::RESET)
            );
            eprintln!();
        });
    };

    // Build agent args: extra args (e.g. --no-auto-update) + forwarded convenience flags + explicit -- args
    let mut copilot_args = build_copilot_args(&cli, &active_agent, &repo_paths);
    if let Some(broker) = mcp_broker
        .as_ref()
        .filter(|_| active_agent == agent::Agent::Copilot)
    {
        copilot_args.extend(cplt::mcp_broker::copilot_launch_args(&home_dir, broker));
    }
    if active_agent == agent::Agent::Claude
        && let Some(scratch) = prepared.scratch_dir()
        && let Err(e) = brief::claude_brief_args(&mut copilot_args, scratch)
    {
        ui::warn_id("warn.claude-brief", &e);
    }

    // #1138: v2 `run` needs the session service started for it.
    let (exec_bin, exec_args) = if opencode_v2 {
        cplt::opencode_v2::launch(&agent_bin, &copilot_args)
    } else {
        (agent_bin.clone(), copilot_args.clone())
    };

    // Run agent inside sandbox, wrapped in the post-session audit lifecycle
    // shared with `cplt exec` (#1199).
    // OpenCode's snapshot stores sit in its writable data dir, outside every
    // root the `.git` check walks; unsandboxed OpenCode runs git in them.
    let opencode_stores = (active_agent == agent::Agent::OpenCode).then(|| {
        audit::SnapshotStores::capture(
            cplt::opencode_v2::snapshot_root(&home_dir),
            cplt::sandbox::cplt_state_file(&home_dir, "opencode-snapshot-clean"),
        )
    });
    // #906: config.json stays writable (login and UI state), so a trust entry
    // the session added is reported instead of denied.
    let trusted_before = (active_agent == agent::Agent::Copilot
        && !resolved.allow_copilot_host_persistence)
        .then(|| agent::copilot_trusted_folders(&home_dir));
    cplt::supervisor::checkpoint()?;
    let exit_code = run_audited_session(
        &AuditedSession {
            cli: &cli,
            resolved: &resolved,
            prepared: &prepared,
            project_dir: &project_dir,
            home_dir: &home_dir,
            repo_paths: &repo_paths,
            repo_hooks_dirs: &probe.repo_hooks_dirs,
            launch_dir: &launch_dir,
            worktree_root: worktree_root.as_deref(),
            scratch_guard: scratch_guard.as_ref(),
            mcp_broker: mcp_broker.as_ref(),
            exec_bin: &exec_bin,
            exec_args: &exec_args,
        },
        proxy_handle,
        &print_banner,
        |audit_mode, settled| {
            if let Some((own, before)) = &v2_model {
                cplt::opencode_v2::save_model(own, &home_dir, before.as_deref());
            }
            if let Some(before) = trusted_before {
                for added in agent::copilot_trusted_folders(&home_dir)
                    .iter()
                    .filter(|f| !before.contains(f))
                {
                    let added = sanitize_terminal_text(added);
                    ui::warn_id(
                        "warn.copilot-trusted-folder",
                        &format!(
                            "Copilot now trusts {added}: this session added it to \
                 ~/.copilot/config.json trustedFolders, so host sessions there skip the \
                 trust prompt. Remove it from that file if you did not choose \
                 \"remember this folder\"."
                        ),
                    );
                }
            }
            cplt::opencode_v2::save_tui(&v2_tui);
            if let Some(stores) = opencode_stores {
                // Same rule as the nested repo check: only a probe that ran can say so.
                stores.report(audit_mode != audit::AuditMode::Disabled && !settled);
            }
        },
    );

    if cplt::supervisor::active() {
        cplt::session_summary::supervised_launch_result(exit_code);
    } else {
        cplt::session_summary::finish(exit_code);
    }
    Ok(ExitCode::from(exit_code))
}

fn validate_session_summary(
    resolved: &config::Resolved,
    policy: &sandbox::LandlockPolicy,
    prepared: &sandbox::PreparedSandbox,
    home_dir: &Path,
) -> std::io::Result<()> {
    // Assembly has now loaded the managed layer against the launch's write grants.
    cplt::session_summary::set_managed_layer_used(resolved.managed.is_some());
    cplt::session_summary::set_settings(
        config::BOOL_KEYS
            .iter()
            .zip(&resolved.bool_layers)
            .filter(|(_, layer)| **layer != config::ConfigLayer::Baseline)
            .map(|(row, _)| format!("{}.{}", row.section, row.key))
            .collect(),
    );
    if let Some(path) = cplt::session_summary::path_from_env()
        && cplt::session_summary::launched()
    {
        // Include emitted write grants the policy model omits on macOS.
        let mut writable = policy.clone();
        writable
            .fs_rules
            .extend(
                prepared
                    .emitted_write_roots()
                    .into_iter()
                    .map(|path| sandbox::FsRule {
                        nofollow: false,
                        path,
                        access: sandbox::FsAccess {
                            read: false,
                            write: true,
                            execute: false,
                            ioctl: false,
                            create_dirs: false,
                        },
                    }),
            );
        match cplt::session_summary::path_refusal(&path, |p| {
            cplt::check::writable_tree_on_path(&writable, home_dir, p)
        }) {
            Ok(checked) => {
                // A stop observed during validation must leave no target to write.
                cplt::supervisor::checkpoint()?;
                cplt::session_summary::set_path(checked);
            }
            Err(why) => ui::warn_id(
                "warn.session-summary-path-refused",
                &format!(
                    "not writing the session summary to {}: {why}. Point {} outside the \
                     project and every write grant.",
                    path.display(),
                    cplt::session_summary::ENV
                ),
            ),
        }
    }
    Ok(())
}

fn has_supervisor_flag(args: &[std::ffi::OsString]) -> bool {
    args.iter().take_while(|a| *a != "--").any(|a| {
        let arg = a.as_encoded_bytes();
        arg == b"--supervisor-fd" || arg.starts_with(b"--supervisor-fd=")
    })
}

#[cfg(test)]
#[test]
fn supervisor_flag_scan_stops_at_dash_dash() {
    for flag in ["--supervisor-fd", "--supervisor-fd=3"] {
        assert!(has_supervisor_flag(&[flag.into(), "--".into()]));
        assert!(!has_supervisor_flag(&["--".into(), flag.into()]));
    }
}

/// Parse with the same grammar as the launch, before clean_env can reuse a
/// descriptor number the caller supplied. Leave flagless startup on its old path.
fn claim_supervisor(args: &[std::ffi::OsString]) -> Option<(Cli, std::os::fd::OwnedFd)> {
    use std::os::fd::FromRawFd;
    let marker = args.get(1).is_some_and(|a| a == cplt::clean_env::MARKER);
    let rest = args.get(if marker { 3 } else { 1 }..).unwrap_or_default();
    if !has_supervisor_flag(rest) {
        return None;
    }
    let refuse = |why: &str| -> ! {
        eprintln!("cplt: {why}");
        std::process::exit(2);
    };
    let cli = match Cli::try_parse_from(args.iter().take(1).chain(rest)) {
        Ok(cli) => cli,
        Err(e) if e.use_stderr() => e.exit(),
        Err(_) => refuse("--supervisor-fd is only supported on launches"),
    };
    let fd = cli.supervisor_fd?;
    if !matches!(cli.command, None | Some(Command::Exec { .. }))
        || cli.print_profile
        || cli.doctor
        || cli.init_config
        || cli.shell_setup
        || cli.shell_install
        || cli.shell_uninstall
        || cli.shims
    {
        refuse("--supervisor-fd is only supported on launches");
    }
    if let Some(Command::Exec {
        shell_cmd: None,
        cmd,
    }) = &cli.command
        && cmd.is_empty()
    {
        refuse("cplt exec: no command given");
    }
    let env_fd = marker
        .then(|| args.get(2)?.to_str()?.parse().ok())
        .flatten();
    cplt::supervisor::validate_reader(fd, env_fd).unwrap_or_else(|e| refuse(&e.to_string()));
    // The caller transferred ownership; the validated fd is distinct from
    // stdio and the environment pipe. No other Rust owner exists.
    let reader = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    cplt::supervisor::check_startup().unwrap_or_else(|e| refuse(&e.to_string()));
    Some((cli, reader))
}

fn run_supervised(cli: Cli, reader: std::os::fd::OwnedFd) -> anyhow::Result<ExitCode> {
    use cplt::supervisor::{Watcher, checkpoint};
    let agent = if matches!(cli.command, Some(Command::Exec { .. })) {
        "shell"
    } else {
        "unknown" // Replaced by the resolved agent before summary validation.
    };
    Watcher::install()?;
    cplt::session_summary::begin(agent);
    let _watcher = Watcher::start(reader)?;
    checkpoint()?;
    run(cli)
}

fn main() -> ExitCode {
    use std::os::fd::AsRawFd;
    let args: Vec<_> = std::env::args_os().collect();
    let supervisor = claim_supervisor(&args);
    // Before anything can start a thread: setns(CLONE_NEWUSER) needs one.
    #[cfg(target_os = "linux")]
    if args
        .get(1)
        .is_some_and(|a| a == cplt::worktree_ns::HELPER_ARG)
    {
        return cplt::worktree_ns::helper_main();
    }
    // SAFETY: no thread exists yet.
    let args =
        unsafe { cplt::clean_env::launch(args, supervisor.as_ref().map(|(_, fd)| fd.as_raw_fd())) };
    cplt::session_summary::mark_process_start();
    let (supervised, quiet, mut result) = match supervisor {
        Some((cli, reader)) => {
            let quiet = matches!(cli.command, Some(Command::Exec { .. })) && !cli.no_quiet;
            (true, quiet, run_supervised(cli, reader))
        }
        None => (false, false, run(Cli::parse_from(args))),
    };
    if !supervised {
        sandbox::reraise_early_stop();
    }
    // A path that never reached a validated state dir (doctor, an early
    // error) still prints its queued notices, without touching state.
    flush_notices(Path::new(""), Path::new(""), false);
    if supervised {
        let (stop, reason) = cplt::supervisor::finish();
        let code = cplt::session_summary::finish_supervised(stop, reason);
        if result.is_ok() || stop.is_some() {
            result = Ok(ExitCode::from(code));
        }
    } else if result.is_err() {
        cplt::session_summary::setup_failed();
    }
    cplt::session_summary::write_if_requested();
    if !quiet && let Some(line) = cplt::session_summary::exit_line() {
        ui::info(&line);
    }
    match result {
        Ok(code) => code,
        Err(e) => {
            // Broken pipe (e.g. `cplt config show | head`) — exit silently per Unix convention.
            for cause in e.chain() {
                if let Some(io_err) = cause.downcast_ref::<std::io::Error>()
                    && io_err.kind() == std::io::ErrorKind::BrokenPipe
                {
                    return ExitCode::SUCCESS;
                }
            }
            ui::error(&format!("{e:#}"));
            ExitCode::FAILURE
        }
    }
}

/// Build the argument vector for the agent binary.
/// Prepends agent-specific args (e.g. --no-auto-update for Copilot),
/// then multi-repo workspace roots (--add-dir), then forwarded convenience flags,
/// then explicit -- args.
fn build_copilot_args(cli: &Cli, agent: &agent::Agent, repo_dirs: &[PathBuf]) -> Vec<String> {
    let mut args = Vec::new();

    // Agent-specific args (e.g. --no-auto-update for Copilot)
    for extra in agent.extra_args() {
        args.push((*extra).to_string());
    }

    // Register linked repositories (`--repo-dir` / `sandbox.repo_dirs`) as
    // additional workspace roots for agents that support `--add-dir`.
    let repo_dir_flags = agent.repo_dir_args(repo_dirs);

    // Translate cplt's session-management convenience flags (--resume,
    // --continue, --remote, --name) into the agent's native flags. Unsupported
    // flags are dropped per agent (see Agent::session_args).
    let session_flags = agent.session_args(
        cli.resume.as_deref(),
        cli.continue_session,
        cli.session_name.as_deref(),
        cli.remote,
    );

    // Claude Code defines `--add-dir <directories...>` as a variadic Commander
    // option, so any non-option token immediately following `--add-dir <dir>`
    // is consumed as another directory rather than the positional prompt.
    // When `session_flags` is empty and `cli.copilot_args` begins with a
    // positional argument:
    // - If `cli.copilot_args` contains no subsequent option flags, terminate
    //   `--add-dir` with `--` before the positional prompt.
    // - If `cli.copilot_args` also contains option flags (e.g.
    //   `cplt --agent claude -- "prompt" --model sonnet`), emit the leading
    //   positional arguments before `--add-dir` so `--` is not needed and the
    //   trailing option flags stay options.
    let claude_variadic_hazard = matches!(agent, agent::Agent::Claude)
        && !repo_dir_flags.is_empty()
        && session_flags.is_empty()
        && cli
            .copilot_args
            .first()
            .is_some_and(|a| !a.starts_with('-'));

    if claude_variadic_hazard
        && let Some(first_opt_idx) = cli.copilot_args.iter().position(|a| a.starts_with('-'))
    {
        args.extend(cli.copilot_args[..first_opt_idx].iter().cloned());
        args.extend(repo_dir_flags);
        args.extend(session_flags);
        args.extend(cli.copilot_args[first_opt_idx..].iter().cloned());
        return args;
    }

    args.extend(repo_dir_flags);
    args.extend(session_flags);

    // Auto-resume: when no explicit args are given and no session flags are set,
    // default to --resume so the agent continues the previous session.
    // Applies to Copilot. Skipped if user passes -- args or uses explicit
    // session management flags (--resume, --continue, --name).
    let has_session_flags =
        cli.resume.is_some() || cli.continue_session || cli.session_name.is_some();
    if matches!(agent, agent::Agent::Copilot) && cli.copilot_args.is_empty() && !has_session_flags {
        args.push("--resume".into());
    }

    if claude_variadic_hazard {
        args.push("--".into());
    }
    args.extend(cli.copilot_args.iter().cloned());
    args
}

/// The opt-out a refused command should name, for whichever guard refused it.
///
/// #122/#147 make the guards default-on, and both issues call naming the exact
/// escape hatch on every block non-negotiable — a block that does not say how to
/// undo it is how "cplt broke my git push" reports get filed. It lives here, on
/// the one path that turns a verdict into a refusal, so the gh guard and the git
/// guard cannot drift apart or gain a block that forgets to say it.
fn escape_hatch(name: &str) -> String {
    format!(
        "Escape hatch: rerun cplt with --no-{name}-guard, or set \
         `{name}_guard.mode = \"warn\"` (or `{name}_guard.enabled = false`) in \
         your cplt config."
    )
}

/// What a guard verdict means for this process, decided before anything runs.
///
/// `gh_proxy::evaluate` and `gate_git` decide well and are heavily unit-tested,
/// but everything that turned a verdict into an effect used to be a match on the
/// enforcement mode whose every arm called `.exec()`. That made the arms
/// unreachable from a unit test — the only coverage was e2e tests spawning the
/// compiled binary. Naming the effect makes each arm an ordinary value to assert.
#[derive(Debug, PartialEq, Eq)]
enum GateEffect {
    /// Run the real binary with `GH_REPO` pinned to this repository, so the
    /// operation cannot retarget away from the repo the guard approved.
    ExecScoped(String),
    /// Run the real binary with `GH_HOST` pinned to this host and no `GH_REPO`
    /// pin: an approved cross-repo read.
    ExecHost(String),
    /// Like `ExecScoped`, but run `args` instead of the invocation: a merge the
    /// protection check rewrote to the pull request number and head it checked.
    ExecRewritten { repo: String, args: Vec<String> },
    /// Run the real binary exactly as invoked, with no `GH_REPO` pin. `notice`
    /// is printed to stderr first: warn and audit modes report the verdict they
    /// are declining to enforce.
    ExecPlain { notice: Option<String> },
    /// Print `notice`, then run `args` instead of the invocation: a push with
    /// `-u` taken out, whose only effect was a `.git/config` write the sandbox
    /// denies (#402).
    ExecWithout { notice: String, args: Vec<String> },
    /// Run `args` instead of the invocation, unpinned: a listed extension run
    /// as `gh extension exec <name>`, so a same-named alias cannot stand in, or
    /// a push with `--no-follow-tags` added.
    ExecArgs(Vec<String>),
    /// Serve the cached token from the scratch dir instead of running `gh`.
    ServeCachedToken,
    /// Refuse, printing this refusal and the guard's escape hatch.
    Refuse(gh_proxy::Refusal),
    /// Look these GraphQL mutation targets up with GitHub, then run the real
    /// binary unpinned if every one is in scope, or refuse (#414).
    VerifyGraphql(Vec<cplt::gh_graphql::Target>),
}

/// Runs the real `gh` for a read the merge check needs: `(GH_REPO, args)`.
type GhLookup<'a> = dyn FnMut(&str, &[&str]) -> Result<String, String> + 'a;

/// Decide what `cplt gh-gate` should do. Pure: no process is spawned here.
///
/// ## Why warn and audit exec without the `GH_REPO` pin
///
/// A pin is a modification of the command, not a relaxation of it: `GH_REPO`
/// retargets any invocation that resolves its repository implicitly. It is only
/// ever safe to apply on the `Ok` path, where the guard has verified that the
/// pinned repo is the one the command was already asking for.
///
/// On the `Err` path there is no verified repo to pin. The scope was either
/// unresolvable, or resolvable and *different* from the target — and pinning it
/// there would silently redirect the agent's `gh pr create` into another
/// repository instead of letting it proceed. Warn and audit are documented as
/// observation modes that let the command through (see `EnforcementMode`), and
/// a command that has been rewritten is no longer the command being observed.
///
/// So the absent pin is deliberate, and `warn_and_audit_exec_without_a_repo_pin`
/// below is what keeps it from being changed by accident. The consequence is the
/// intended one: in warn and audit mode a refused `gh` command runs exactly as
/// the unsandboxed binary would have run it.
fn decide_gh_gate(
    args: &[String],
    policy: &gh_proxy::GatePolicy,
    repo_scope: &[String],
    real_git: Option<&Path>,
    gh_lookup: &mut GhLookup<'_>,
) -> GateEffect {
    // Intercept `gh auth token` — serve from cached file instead of blocking.
    // This allows Copilot to authenticate without exposing the token as an env var
    // to all child processes. The token file is written to scratch dir at startup.
    if policy.block_auth_token && is_gh_auth_token_request(args) {
        return GateEffect::ServeCachedToken;
    }

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();

    let verdict =
        gh_proxy::gate_with_repo_scope(&arg_refs, policy, repo_scope, real_git).and_then(|a| {
            // A merge let through by `allow_pr_merge` still needs its ruleset condition.
            // Its lookups run with `GH_REPO` pinned as the merge will be; with no
            // pinned repository the check refuses before looking anything up.
            // It returns the merge argv pinned to the number and head it checked.
            let mut pinned = None;
            if a.check_merge_protection {
                let repo = a.repo_scope.as_deref();
                pinned = Some(gh_proxy::check_merge_protection(
                    &arg_refs,
                    repo,
                    &mut |lookup| gh_lookup(repo.unwrap_or_default(), lookup),
                )?);
            }
            Ok((a, pinned))
        });
    let extension = gh_proxy::listed_extension_argv(&arg_refs);
    match verdict {
        Ok((approval, _)) if !approval.graphql_targets.is_empty() => {
            GateEffect::VerifyGraphql(approval.graphql_targets)
        }
        // Fail closed: a plain exec of `gh <flag> <name>` could run a same-named alias.
        Ok(_) if matches!(extension, Some(Err(_))) => {
            let Some(Err(refusal)) = extension else {
                unreachable!()
            };
            refusal_effect(policy.mode, refusal)
        }
        Ok((approval, None)) if matches!(extension, Some(Ok(_))) => {
            let Some(Ok((args, repo))) = extension else {
                unreachable!()
            };
            match repo.or(approval.repo_scope) {
                Some(repo) => GateEffect::ExecRewritten { repo, args },
                None => GateEffect::ExecArgs(args),
            }
        }
        Ok((approval, pinned)) => match (approval.repo_scope, approval.host_pin, pinned) {
            (Some(repo), _, Some(args)) => GateEffect::ExecRewritten { repo, args },
            (Some(repo), _, None) => GateEffect::ExecScoped(repo),
            (None, Some(host), _) => GateEffect::ExecHost(host),
            // The check refuses without a pinned repo, so a rewrite always has one.
            (None, None, _) => GateEffect::ExecPlain { notice: None },
        },
        Err(refusal) => refusal_effect(policy.mode, refusal),
    }
}

/// A refusal as the enforcement mode carries it out.
fn refusal_effect(mode: config::EnforcementMode, refusal: gh_proxy::Refusal) -> GateEffect {
    match mode {
        config::EnforcementMode::Block => GateEffect::Refuse(refusal),
        config::EnforcementMode::Warn => GateEffect::ExecPlain {
            notice: Some(refusal.warning()),
        },
        config::EnforcementMode::Audit => GateEffect::ExecPlain {
            notice: Some(format!("[audit] gh-gate: would block: {refusal}")),
        },
    }
}

/// Handle `cplt gh-gate` — evaluate a gh command and exec the real binary if allowed.
///
/// Called from the wrapper script placed in the sandbox's PATH. If the command
/// is allowed, this replaces the current process with the real gh binary.
/// If blocked, prints an error message and exits with code 1.
fn run_gh_gate(
    real_gh: &Path,
    repo_scope: &[String],
    real_git: Option<&Path>,
    args: &[String],
    policy: &gh_proxy::GatePolicy,
) -> ExitCode {
    gh_proxy::enter_gate();
    let mut pinned = None;
    let effect = match decide_gh_gate(args, policy, repo_scope, real_git, &mut |repo, lookup| {
        run_gh_lookup(real_gh, repo, lookup)
    }) {
        GateEffect::VerifyGraphql(targets) => {
            match cplt::gh_graphql::verify_targets(
                real_gh,
                exec_gh_token().as_deref(),
                &targets,
                repo_scope,
            ) {
                Ok(()) => {
                    pinned = Some(cplt::gh_graphql::pin_host(args));
                    GateEffect::ExecPlain { notice: None }
                }
                Err(reason) => {
                    refusal_effect(policy.mode, gh_proxy::graphql_target_refusal(&reason))
                }
            }
        }
        effect => effect,
    };
    perform_gate_effect(
        real_gh,
        "gh",
        pinned.as_deref().unwrap_or(args),
        effect,
        None,
    )
}

/// Run the real `gh` for a read the gate needs, with `GH_REPO` pinned to `repo`
/// (host-qualified, as [`perform_gate_effect`] pins it), returning stdout. Any
/// failure, including a non-zero exit, is an error the caller refuses on.
#[allow(clippy::disallowed_methods)] // runs INSIDE the sandbox as cplt gh-gate, against the same real gh it would exec
fn run_gh_lookup(real_gh: &Path, repo: &str, args: &[&str]) -> Result<String, String> {
    let mut cmd = std::process::Command::new(real_gh);
    gh_proxy::pin_gh_config(&mut cmd);
    if let Some(token) = exec_gh_token() {
        cmd.env("GH_TOKEN", token);
    }
    let output = cmd
        .args(args)
        .env_remove("GH_HOST")
        .env("GH_REPO", repo)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("could not run gh: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "`gh {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8(output.stdout).map_err(|e| format!("gh printed invalid UTF-8: {e}"))
}

/// Carry out a decided [`GateEffect`]. On success `exec` replaces this process,
/// so the only paths that return are a refusal and a failed exec.
fn perform_gate_effect(
    real_binary: &Path,
    name: &str,
    args: &[String],
    effect: GateEffect,
    ssh_command: Option<&str>,
) -> ExitCode {
    match effect {
        GateEffect::ServeCachedToken => serve_cached_gh_token(),
        GateEffect::VerifyGraphql(_) => {
            unreachable!("run_gh_gate resolves VerifyGraphql before performing it")
        }
        GateEffect::Refuse(refusal) => {
            eprintln!("{refusal}\n{}", escape_hatch(name));
            ExitCode::FAILURE
        }
        GateEffect::ExecScoped(repo) => {
            exec_real(real_binary, name, args, Some(&repo), None, ssh_command)
        }
        GateEffect::ExecHost(host) => {
            exec_real(real_binary, name, args, None, Some(&host), ssh_command)
        }
        GateEffect::ExecRewritten { repo, args } => {
            exec_real(real_binary, name, &args, Some(&repo), None, ssh_command)
        }
        GateEffect::ExecPlain { notice } => {
            if let Some(notice) = notice {
                eprintln!("{notice}");
            }
            exec_real(real_binary, name, args, None, None, ssh_command)
        }
        GateEffect::ExecWithout { notice, args } => {
            eprintln!("{notice}");
            exec_real(real_binary, name, &args, None, None, ssh_command)
        }
        GateEffect::ExecArgs(args) => exec_real(real_binary, name, &args, None, None, ssh_command),
    }
}

/// The real binary with the inherited targeting removed.
///
/// `GH_HOST` and `GH_REPO` are scrubbed on EVERY approved exec, pin or no pin.
/// They are inherited targeting: `GH_HOST` redirects a read at whatever GHES the
/// user is logged into (`hosts.yml` is readable in the sandbox) and `GH_REPO`
/// names a repository the scope set never approved. Scrubbing here rather than
/// refusing in the gate is the one place every allowed command passes through,
/// so a decision path that produces no pin — an ambiguous multi-repo scope, an
/// audit/warn notice — cannot leak them by omission.
#[allow(clippy::disallowed_methods)] // runs INSIDE the sandbox as cplt gh-gate/git-gate; the wrapper resolves the real binary through PATH deliberately
fn scrubbed_command(
    real_binary: &Path,
    // The git guard's pinned ssh for an approved push; `None` leaves the env alone.
    ssh_command: Option<&str>,
) -> std::process::Command {
    let mut command = std::process::Command::new(real_binary);
    command.env_remove("GH_HOST");
    command.env_remove("GH_REPO");
    if let Some(ssh) = ssh_command {
        command.env("GIT_SSH_COMMAND", ssh);
    }
    command
}

/// Replace this process with the real binary. `repo_scope` pins `GH_REPO`, which
/// only `gh` reads — the git guard always passes `None`. `host_pin` pins
/// `GH_HOST` for cross-repo reads without a repository pin.
fn exec_real(
    real_binary: &Path,
    name: &str,
    args: &[String],
    repo_scope: Option<&str>,
    host_pin: Option<&str>,
    ssh_command: Option<&str>,
) -> ExitCode {
    use std::os::unix::process::CommandExt;

    let mut command = scrubbed_command(real_binary, ssh_command);
    if name == "gh" {
        gh_proxy::pin_gh_config(&mut command);
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut host_pinned = false;
    if let Some(repo) = repo_scope {
        command.env("GH_REPO", repo);
        // With `gh_guard.hosts` set, every pin also pins its host, so a bare
        // `-R owner/repo` or `gh api` path cannot land on another one (gh's
        // default host is the only one logged in, which may be a GHE host).
        // Unset, the env stays as it always was.
        if gh_proxy::hosts_configured() {
            command.env("GH_HOST", gh_proxy::pin_host(repo));
            host_pinned = true;
        }
    } else if let Some(host) = host_pin {
        command.env("GH_HOST", host);
        host_pinned = true;
    }
    if name == "gh"
        && gh_proxy::is_auth_git_credential_get_request(&arg_refs)
        && !gh_proxy::is_help_request(&arg_refs)
    {
        command.args(args);
        return exec_credential_helper(command, name);
    }
    // A host-iterating `gh auth` command gets `--hostname github.com` when the
    // token rides along, so gh never sends it to another host in hosts.yml.
    let pinned = (name == "gh")
        .then(|| gh_proxy::pin_auth_hostname(&arg_refs))
        .flatten();
    let pinned_refs: Option<Vec<&str>> = pinned
        .as_ref()
        .map(|p| p.iter().map(String::as_str).collect());
    let token_args = pinned_refs.as_deref().unwrap_or(&arg_refs);
    let token = (name == "gh").then(exec_gh_token).flatten();
    if let Some(token) = token {
        if gh_proxy::github_token_allowed(token_args, repo_scope, host_pin) {
            command.env("GH_TOKEN", token);
            // The approval assumed github.com. With no host in argv, gh's
            // default host comes from hosts.yml, which the agent can write and
            // may list only a tenant: pin it so the token cannot follow (#1088).
            if !host_pinned {
                command.env("GH_HOST", "github.com");
            }
            command.args(token_args);
        } else {
            // No silent grants: say why gh runs without the token (#1088).
            if let Some(why) = gh_proxy::token_withheld_reason(token_args, repo_scope, host_pin) {
                eprintln!("[cplt] {why}");
            }
            command.args(args);
        }
    } else {
        command.args(args);
    }
    if name == "git" && gh_proxy::is_git_worktree_remove(&arg_refs) {
        use std::io::Write;

        // A closed stderr must not stop Git from running.
        let _ = writeln!(
            std::io::stderr(),
            "cplt: to remove a worktree from inside the sandbox, run: cplt worktree remove <name> [--force]"
        );
    }
    let err = command.exec();
    ui::error(&format!("Failed to exec {name}: {err}"));
    ExitCode::FAILURE
}

/// PID of the active child while `run_child` is running; 0 when no child is alive.
static CREDENTIAL_CHILD_PID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// First termination signal received by `run_child` (0 if none).
static CREDENTIAL_FORWARDED_SIGNAL: std::sync::atomic::AtomicI32 =
    std::sync::atomic::AtomicI32::new(0);

const CREDENTIAL_FORWARDED_SIGNALS: [libc::c_int; 4] =
    [libc::SIGTERM, libc::SIGHUP, libc::SIGINT, libc::SIGQUIT];

extern "C" fn forward_credential_signal(sig: libc::c_int) {
    use std::sync::atomic::Ordering;
    let _ =
        CREDENTIAL_FORWARDED_SIGNAL.compare_exchange(0, sig, Ordering::SeqCst, Ordering::SeqCst);
    let pid = CREDENTIAL_CHILD_PID.load(Ordering::SeqCst);
    if pid > 0 {
        // SAFETY: `pid` is the live child PID stored before unblocking signals
        // and cleared before `child.wait()` reaps it, so PID reuse cannot occur.
        unsafe {
            libc::kill(pid, sig);
        }
    }
}

struct CredentialSignalGuard {
    prev_actions: [(libc::c_int, libc::sigaction); CREDENTIAL_FORWARDED_SIGNALS.len()],
    installed: bool,
    blocked: bool,
    prev_mask: libc::sigset_t,
}

impl CredentialSignalGuard {
    fn install_blocked() -> Self {
        use std::sync::atomic::Ordering;
        CREDENTIAL_CHILD_PID.store(0, Ordering::SeqCst);
        CREDENTIAL_FORWARDED_SIGNAL.store(0, Ordering::SeqCst);

        // SAFETY: zeroed sigaction/sigset_t are valid C structs; sigemptyset,
        // sigaddset, sigprocmask, and sigaction are POSIX calls with valid
        // pointers and async-signal-safe handler `forward_credential_signal`.
        unsafe {
            let mut block_set: libc::sigset_t = std::mem::zeroed();
            let mut prev_mask: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&raw mut block_set);
            for sig in CREDENTIAL_FORWARDED_SIGNALS {
                libc::sigaddset(&raw mut block_set, sig);
            }
            let blocked =
                libc::sigprocmask(libc::SIG_BLOCK, &raw const block_set, &raw mut prev_mask) == 0;

            let mut new_act: libc::sigaction = std::mem::zeroed();
            new_act.sa_sigaction = forward_credential_signal as *const () as usize;
            libc::sigemptyset(&raw mut new_act.sa_mask);
            // Leave SA_RESTART unset so a blocked stdin write returns EINTR if
            // a termination signal arrives while writing the credential block.
            new_act.sa_flags = 0;

            let mut prev_actions = CREDENTIAL_FORWARDED_SIGNALS
                .map(|sig| (sig, std::mem::zeroed::<libc::sigaction>()));
            for (sig, old_act) in &mut prev_actions {
                libc::sigaction(*sig, std::ptr::null(), old_act);
                if old_act.sa_sigaction != libc::SIG_IGN {
                    libc::sigaction(*sig, &raw const new_act, std::ptr::null_mut());
                }
            }

            Self {
                prev_actions,
                installed: true,
                blocked,
                prev_mask,
            }
        }
    }

    fn attach_child_and_unblock(&mut self, child_pid: i32) {
        CREDENTIAL_CHILD_PID.store(child_pid, std::sync::atomic::Ordering::SeqCst);
        if self.blocked {
            // SAFETY: `self.prev_mask` was initialized by `sigprocmask(SIG_BLOCK, ...)`.
            unsafe {
                libc::sigprocmask(
                    libc::SIG_SETMASK,
                    &raw const self.prev_mask,
                    std::ptr::null_mut(),
                );
            }
            self.blocked = false;
        }
    }
}

impl Drop for CredentialSignalGuard {
    fn drop(&mut self) {
        CREDENTIAL_CHILD_PID.store(0, std::sync::atomic::Ordering::SeqCst);
        if self.installed {
            for (sig, old_act) in &self.prev_actions {
                // SAFETY: `old_act` was populated by `sigaction` in `install_blocked`.
                unsafe {
                    libc::sigaction(*sig, old_act, std::ptr::null_mut());
                }
            }
            self.installed = false;
        }
        if self.blocked {
            // SAFETY: `self.prev_mask` was initialized by `sigprocmask(SIG_BLOCK, ...)`.
            unsafe {
                libc::sigprocmask(
                    libc::SIG_SETMASK,
                    &raw const self.prev_mask,
                    std::ptr::null_mut(),
                );
            }
            self.blocked = false;
        }
    }
}

/// Run `gh auth git-credential get`: read the blank-line-terminated stdin
/// block, attach `GH_TOKEN` only for `github.com` / `gist.github.com`, and pipe
/// the input to `gh`. Exits with the code a shell would report for `gh`.
fn exec_credential_helper(mut command: std::process::Command, name: &str) -> ExitCode {
    use std::os::unix::process::ExitStatusExt;

    let stdin_bytes = match gh_proxy::read_credential_stdin(std::io::stdin().lock()) {
        Ok(bytes) => bytes,
        Err(err) => {
            ui::error(&err);
            return ExitCode::FAILURE;
        }
    };
    if gh_proxy::credential_stdin_allows_github_token(&stdin_bytes)
        && let Some(token) = exec_gh_token()
    {
        command.env("GH_TOKEN", token);
    }
    command.stdin(std::process::Stdio::piped());
    let Some(status) = run_child(command, name, &stdin_bytes) else {
        return ExitCode::FAILURE;
    };
    let forwarded_sig = CREDENTIAL_FORWARDED_SIGNAL.load(std::sync::atomic::Ordering::SeqCst);
    let code = match (status.code(), status.signal()) {
        (Some(0), _) if forwarded_sig != 0 => 128 + forwarded_sig,
        (Some(code), _) => code,
        (None, Some(sig)) => 128 + sig,
        (None, None) => 1,
    };
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

/// Run `command` as a child instead of exec'ing it, for a caller that has work
/// left to do: write `stdin_bytes` when its stdin is piped, forward termination
/// signals (`SIGTERM`, `SIGHUP`, `SIGINT`, `SIGQUIT`), and reap it. `None` when
/// it could not be run, which has then been reported.
fn run_child(
    mut command: std::process::Command,
    name: &str,
    stdin_bytes: &[u8],
) -> Option<std::process::ExitStatus> {
    use std::io::Write;
    use std::sync::atomic::Ordering;

    let mut sig_guard = CredentialSignalGuard::install_blocked();
    // Restore the caller's original signal mask in the child so the temporary
    // SIG_BLOCK around spawn() is never inherited by `gh`.
    let child_mask = sig_guard.prev_mask;
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `sigprocmask` is async-signal-safe and `child_mask` is a
        // plain Copy `libc::sigset_t` populated before `spawn()`.
        unsafe {
            command.pre_exec(move || {
                libc::sigprocmask(
                    libc::SIG_SETMASK,
                    &raw const child_mask,
                    std::ptr::null_mut(),
                );
                Ok(())
            });
        }
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) => {
            drop(sig_guard);
            ui::error(&format!("Failed to exec {name}: {err}"));
            return None;
        }
    };
    let child_pid = child.id();
    sig_guard.attach_child_and_unblock(i32::try_from(child_pid).unwrap_or(0));

    let mut write_failed: Option<std::io::Error> = None;
    if let Some(mut child_stdin) = child.stdin.take() {
        let mut written = 0;
        while written < stdin_bytes.len() {
            match child_stdin.write(&stdin_bytes[written..]) {
                Ok(0) => {
                    write_failed = Some(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "wrote zero bytes to child stdin",
                    ));
                    break;
                }
                Ok(n) => written += n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {
                    if CREDENTIAL_FORWARDED_SIGNAL.load(Ordering::SeqCst) != 0 {
                        break;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => break,
                Err(err) => {
                    write_failed = Some(err);
                    break;
                }
            }
        }
        drop(child_stdin);
    }

    // Wait for exit without reaping first so CREDENTIAL_CHILD_PID can be cleared
    // before `child.wait()` frees the PID (#724 pattern).
    loop {
        // SAFETY: zeroed siginfo_t is a valid out-parameter for waitid.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `child_pid` is our own unreaped child; WNOWAIT leaves it for `child.wait()`.
        let r = unsafe {
            libc::waitid(
                libc::P_PID,
                child_pid as libc::id_t,
                &raw mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if r == 0 || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            CREDENTIAL_CHILD_PID.store(0, Ordering::SeqCst);
            break;
        }
    }

    let wait_res = child.wait();
    drop(sig_guard);

    if let Some(err) = write_failed {
        ui::error(&format!("Failed to write stdin to {name}: {err}"));
        return None;
    }

    wait_res
        .inspect_err(|err| ui::error(&format!("Failed to wait for {name}: {err}")))
        .ok()
}

/// End the way an exec'd child would have: by its signal, when it died of one.
/// After a plain exit 130 a shell goes on with its loop; after SIGINT it stops.
fn exit_like(status: std::process::ExitStatus) -> ExitCode {
    use std::os::unix::process::ExitStatusExt;

    let code = status.signal().map_or(status.code(), |sig| {
        // SAFETY: plain libc calls; no other thread relies on the disposition.
        unsafe {
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
        }
        // Still here: the caller has the signal blocked.
        Some(128 + sig)
    });
    ExitCode::from(code.and_then(|c| u8::try_from(c).ok()).unwrap_or(1))
}

/// The token cplt cached at launch for the real `gh` (`$TMPDIR/.gh-exec-token`),
/// unless the env already names one: an explicit `GH_TOKEN`/`GITHUB_TOKEN` wins.
/// Set on the exec'd `gh` only, so the agent's own env never carries it. The
/// file is not deleted: every approved `gh` call needs it.
fn exec_gh_token() -> Option<String> {
    let set = |k| std::env::var(k).is_ok_and(|v| !v.trim().is_empty());
    if set("GH_TOKEN") || set("GITHUB_TOKEN") {
        return None;
    }
    let tmpdir = gh_token_cache_dir()?;
    let token =
        cplt::untrusted::read_untrusted(&Path::new(&tmpdir).join(".gh-exec-token"), 64 * 1024)
            .ok()??;
    Some(token.trim().to_string()).filter(|t| !t.is_empty())
}

/// Check if args represent a `gh auth token` invocation.
///
/// Delegates so the gate and `cplt check exec` cannot disagree about what
/// counts (#440).
fn is_gh_auth_token_request(args: &[String]) -> bool {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    gh_proxy::is_auth_token_request(&refs)
}

/// Serve the cached GitHub token from the scratch dir's `.gh-token` file.
/// Only the first caller gets it; see `take_cached_gh_token`.
/// Returns ExitCode::SUCCESS if token found, FAILURE otherwise.
fn serve_cached_gh_token() -> ExitCode {
    let Some(tmpdir) = gh_token_cache_dir() else {
        eprintln!(
            "⚠️ BLOCKED by sandbox: 'gh auth token'. No cached token available. \
             `gh_guard.block_auth_token = false` would let it print the host token, \
             readable by every process in the sandbox; see docs/known-impacts.md."
        );
        return ExitCode::FAILURE;
    };

    if let Some(token) = take_cached_gh_token(Path::new(&tmpdir)) {
        print!("{token}");
        ExitCode::SUCCESS
    } else {
        eprintln!(
            "⚠️ BLOCKED by sandbox: 'gh auth token'. No cached token available. \
             `gh_guard.block_auth_token = false` would let it print the host token, \
             readable by every process in the sandbox; see docs/known-impacts.md."
        );
        ExitCode::FAILURE
    }
}

/// Claim `.gh-token` once. Renaming it to a name unique to this process is
/// atomic, so of concurrent callers exactly one gets the token (#1054). Read
/// then unlink let two callers both read before either deleted it.
/// Copilot keeps the token in memory after the first read, so later
/// `gh auth token` calls from subprocesses get "not available".
fn take_cached_gh_token(dir: &Path) -> Option<String> {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let claimed = dir.join(format!(".gh-token.claimed.{}.{nanos}", std::process::id()));
    std::fs::rename(dir.join(".gh-token"), &claimed).ok()?;
    // A planted symlink or FIFO was renamed too; read_untrusted refuses both.
    let token = cplt::untrusted::read_untrusted(&claimed, 64 * 1024);
    let _ = std::fs::remove_file(&claimed);
    token.ok().flatten().filter(|t| !t.is_empty())
}

/// Both caches live in the actual scratch dir, even with --pass-env TMPDIR.
/// An explicit marker must not fall back to a different directory on failure.
fn gh_token_cache_dir() -> Option<std::ffi::OsString> {
    std::env::var_os(sandbox::GH_TOKEN_DIR_ENV)
        .or_else(|| {
            // A wrapped launch without a locator did not grant a cache. Do not
            // consume a stale token from a caller-supplied temporary directory.
            if std::env::var_os("__CPLT_WRAPPED").is_some() {
                None
            } else {
                std::env::var_os("TMPDIR").or_else(|| std::env::var_os("TMP"))
            }
        })
        .filter(|v| !v.is_empty())
}

/// Parse JSON-encoded allow_push rules from the CLI flag.
fn parse_allow_push_rules(json: &str) -> Vec<config::ResolvedPushRule> {
    if json.is_empty() {
        return Vec::new();
    }
    // Simple JSON array format: [{"remote":"fork","branches":["agent/*"],"force":false}]
    serde_json::from_str(json).unwrap_or_default()
}

/// Whether this command asks git to record branch tracking, which the
/// `.git/config` write deny will silently drop.
///
/// git treats the failed config write as non-fatal: it prints the error, prints
/// `branch 'x' set up to track 'origin/y'.` — which is false — and exits 0. An
/// agent reading the summary line or the exit code is told it worked (#402).
/// A field agent read stderr and caught it; the next one may not.
///
/// macOS only, because that is where the deny is. Landlock cannot deny a file
/// inside a writable directory, so on Linux `.git/config` stays writable and
/// tracking is recorded normally — warning there would be the false statement.
///
/// Explicit tracking flags only. `git checkout -b feat origin/main` also sets
/// tracking, from a positional that is only distinguishable from a pathspec by
/// asking git, so the message names that form rather than this function
/// guessing at it.
fn tracking_flag(args: &[String]) -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    // Skip the global flags, and the values they take: `git -C /elsewhere push`
    // must find `push`, not the path (#487 review).
    let Some(i) = cplt::gh_proxy::git_subcommand_index(args) else {
        return false;
    };
    if !matches!(args[i].as_str(), "push" | "branch" | "checkout" | "switch") {
        return false;
    }
    // Only the subcommand's own arguments: a global flag's value is not a flag.
    args[i + 1..].iter().any(|a| {
        a == "-u"
            || a == "--set-upstream"
            || a == "-t"
            || a == "--track"
            || a == "--set-upstream-to"
            || a.starts_with("--set-upstream-to=")
            || a.starts_with("--track=")
    })
}

/// `git push -u …` with the `-u` taken out, on macOS; `None` otherwise.
///
/// `-u` / `--set-upstream` only asks git to write `branch.<b>.remote` and
/// `.merge` into `.git/config` after the push. The sandbox denies that write,
/// so git printed `error: could not write config file .git/config: Operation
/// not permitted` and a false `set up to track` line after a push that had
/// worked (navikt/copilot#1348). Without the flag the push is the same push
/// and git has nothing to fail at. The guard has already judged the original
/// argv; dropping a flag that picks no destination changes nothing it decided.
///
/// Exact tokens before a `--` only: a bundled `-uf` keeps the old notice.
fn push_without_upstream(args: &[String]) -> Option<Vec<String>> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let i = cplt::gh_proxy::git_subcommand_index(args)?;
    if args[i] != "push" {
        return None;
    }
    let end = args[i..]
        .iter()
        .position(|a| a == "--")
        .map_or(args.len(), |p| i + p);
    let mut kept = Vec::with_capacity(args.len());
    // `-u` as the value of `-o`/`--repo`/…: dropping it would shift the next
    // word into the value slot and change the destination the guard judged.
    let mut is_value = false;
    for (n, a) in args.iter().enumerate() {
        let flags = n > i && n < end && !is_value;
        if flags && (a == "-u" || a == "--set-upstream") {
            continue;
        }
        is_value = flags && cplt::gh_proxy::PUSH_FLAGS_WITH_VALUE.contains(&a.as_str());
        kept.push(a.clone());
    }
    (kept.len() < args.len()).then_some(kept)
}

/// Whether the policy lets branches be pushed but nothing else. Block mode
/// only: warn and audit report, they do not change what runs.
fn push_limited_to_branches(
    mode: config::EnforcementMode,
    prevent_push: bool,
    protect_default_branch_only: bool,
    allow_push_rules: &[config::ResolvedPushRule],
) -> bool {
    mode == config::EnforcementMode::Block
        && prevent_push
        && (protect_default_branch_only || !allow_push_rules.is_empty())
}

/// `git push …` with `--no-follow-tags` as its first option; `None` for any
/// other command.
///
/// The guard refuses `--follow-tags`, but `push.followTags` does the same from
/// config. The flag overrides every config source, so nothing has to be read.
fn push_without_tags(args: &[String]) -> Option<Vec<String>> {
    let i = cplt::gh_proxy::git_subcommand_index(args)?;
    // git opens the manual only for `--help` directly after the subcommand.
    if args[i] != "push" || args.get(i + 1).is_some_and(|a| a == "--help") {
        return None;
    }
    let mut args = args.to_vec();
    args.insert(i + 1, "--no-follow-tags".to_string());
    Some(args)
}

/// The note printed when `push.followTags` is on and the push runs without it.
const TAGS_NOT_PUSHED_NOTICE: &str = concat!(
    "cplt: push.followTags is on, but this session may only push branches, so no ",
    "tags are pushed along. Push tags outside the sandbox."
);

/// The note printed when [`push_without_upstream`] took `-u` out and the
/// parent will record the upstream at session end (`cplt::upstream`).
const UPSTREAM_DROPPED_NOTICE: &str = concat!(
    "cplt: pushing without -u, because .git/config is read-only in the sandbox. ",
    "If the push succeeds, cplt records the upstream when the session ends, or ",
    "prints the `git branch -u` line to run. Until then, name the branch on ",
    "later pushes: `git push origin HEAD:<branch>`."
);

/// The same note for a run where nothing is recorded (`--quiet`, which
/// `cplt exec` defaults to): the parent did not hand the gate a scratch dir.
const UPSTREAM_DROPPED_QUIET_NOTICE: &str = concat!(
    "cplt: pushing without -u, because .git/config is read-only in the sandbox. ",
    "No upstream is recorded, so name the branch on later pushes: ",
    "`git push origin HEAD:<branch>`, or run `git branch -u origin/<branch>` ",
    "outside the sandbox."
);

/// The same note when the push runs in a repository outside session scope (e.g.
/// an unlinked child repository inside the project directory). The parent only
/// applies recorded upstreams to the launch repository and `--repo-dir` roots,
/// so claiming the upstream was recorded here would be false.
const UPSTREAM_UNLINKED_NOTICE: &str = concat!(
    "cplt: pushing without -u, because .git/config is read-only in the sandbox. ",
    "This repository is not a linked session root (`--repo-dir` / `sandbox.repo_dirs`), ",
    "so cplt will not write its .git/config when the session ends. Name the branch on ",
    "later pushes (`git push origin HEAD:<branch>`), link the repo with ",
    "`cplt config set --local sandbox.repo_dirs <dir>`, or run ",
    "`git branch -u origin/<branch>` outside the sandbox."
);

/// The note printed for such a command.
const TRACKING_DROPPED_NOTICE: &str = concat!(
    "cplt: this records branch tracking in .git/config, which the sandbox denies. ",
    "git will print `set up to track` and exit 0 anyway \u{2014} that line is false ",
    "and the upstream is NOT recorded. Push with an explicit refspec and name the ",
    "branch when you need it: `git push origin HEAD:my-branch`, then ",
    "`gh pr create -R <owner>/<repo> --head my-branch`. The same applies to ",
    "`git checkout -b <name> <remote>/<base>`."
);

/// Decide what `cplt git-gate` should do. Pure: no process is spawned here.
///
/// The git guard has no repository pin to apply, so an allowed command and a
/// command let through by warn or audit take the same effect and differ only in
/// whether a notice is printed first.
#[allow(clippy::too_many_arguments)] // policy flags + the baked launch facts; a struct here would only rename them
fn decide_git_gate(
    args: &[String],
    mode: config::EnforcementMode,
    prevent_push: bool,
    prevent_force_push: bool,
    protect_default_branch_only: bool,
    allow_push_rules: &[config::ResolvedPushRule],
    real_git: &Path,
    repo_facts: &gh_proxy::RepoFacts,
) -> GateEffect {
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();

    match gh_proxy::gate_git(
        &arg_refs,
        prevent_push,
        prevent_force_push,
        protect_default_branch_only,
        allow_push_rules,
        Some(real_git),
        repo_facts,
    ) {
        Ok(()) => {
            let without_tags = push_limited_to_branches(
                mode,
                prevent_push,
                protect_default_branch_only,
                allow_push_rules,
            )
            .then(|| push_without_tags(args))
            .flatten();
            if let Some(args) = push_without_upstream(without_tags.as_deref().unwrap_or(args)) {
                return GateEffect::ExecWithout {
                    notice: if !repo_facts.is_in_scope(&arg_refs, Some(real_git)) {
                        UPSTREAM_UNLINKED_NOTICE
                    } else if std::env::var_os(sandbox::SCRATCH_DIR_ENV).is_some() {
                        UPSTREAM_DROPPED_NOTICE
                    } else {
                        UPSTREAM_DROPPED_QUIET_NOTICE
                    }
                    .to_string(),
                    args,
                };
            }
            // Only where nothing else is being said: a refusal or a
            // warn-mode notice is the more urgent message, and two notices
            // on one command is how both get skimmed.
            let notice = tracking_flag(args).then(|| TRACKING_DROPPED_NOTICE.to_string());
            match (without_tags, notice) {
                (Some(args), Some(notice)) => GateEffect::ExecWithout { notice, args },
                (Some(args), None) => GateEffect::ExecArgs(args),
                (None, notice) => GateEffect::ExecPlain { notice },
            }
        }
        Err(refusal) => match mode {
            config::EnforcementMode::Block => GateEffect::Refuse(refusal),
            config::EnforcementMode::Warn => GateEffect::ExecPlain {
                notice: Some(refusal.warning()),
            },
            config::EnforcementMode::Audit => GateEffect::ExecPlain {
                notice: Some(format!("[audit] git-gate: would block: {refusal}")),
            },
        },
    }
}

/// Handle `cplt git-gate` — evaluate a git command and exec the real binary if allowed.
#[allow(clippy::too_many_arguments)] // policy flags + the baked launch facts; a struct here would only rename them
fn run_git_gate(
    real_git: &Path,
    args: &[String],
    mode: config::EnforcementMode,
    prevent_push: bool,
    prevent_force_push: bool,
    protect_default_branch_only: bool,
    allow_push_rules: &[config::ResolvedPushRule],
    repo_facts: &gh_proxy::RepoFacts,
) -> ExitCode {
    gh_proxy::enter_gate();
    let effect = decide_git_gate(
        args,
        mode,
        prevent_push,
        prevent_force_push,
        protect_default_branch_only,
        allow_push_rules,
        real_git,
        repo_facts,
    );
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    if push_limited_to_branches(
        mode,
        prevent_push,
        protect_default_branch_only,
        allow_push_rules,
    ) && !matches!(effect, GateEffect::Refuse(_))
        && gh_proxy::push_follows_tags(&arg_refs, real_git)
    {
        eprintln!("{TAGS_NOT_PUSHED_NOTICE}");
    }
    let ssh = prevent_push
        .then(|| gh_proxy::push_ssh_command(&arg_refs, repo_facts, real_git))
        .flatten();
    // Only a stripped `-u` (macOS) in a repository in session scope is
    // recorded: the parent sets the upstream after the session if the push
    // qualifies (see cplt::upstream). The variable is set only when the parent
    // will do that.
    if let GateEffect::ExecWithout {
        notice,
        args: push_args,
    } = &effect
        && notice == UPSTREAM_DROPPED_NOTICE
        && let Some(scratch) = std::env::var_os(sandbox::SCRATCH_DIR_ENV)
        && let Ok(cwd) = std::env::current_dir()
    {
        // Resolved before the push, so a switch while it runs cannot move it.
        let (cwd, argv) = cplt::upstream::resolve_head(real_git, &cwd, args);
        eprintln!("{notice}");
        let mut push = scrubbed_command(real_git, ssh.as_deref());
        push.args(push_args);
        let Some(status) = run_child(push, "git", &[]) else {
            return ExitCode::FAILURE;
        };
        // A failed push leaves no remote branch to track (#1143).
        if status.success() && !cplt::upstream::record(Path::new(&scratch), &cwd, &argv) {
            eprintln!(
                "cplt: could not record the upstream for this push. Outside the sandbox, run: {}",
                cplt::upstream::hint_for(&argv)
            );
        }
        return exit_like(status);
    }
    perform_gate_effect(real_git, "git", args, effect, ssh.as_deref())
}

// ── cplt exec ──────────────────────────────────────────────────────────────

/// Resolve a command name to an absolute, canonical binary path.
///
/// The canonical path is what every policy decision about the binary keys on:
/// the guard-shim redirect, the pnpm shadow and the pnpm exec grants. Unlike
/// `Agent::resolve_binary()`, this does not skip cplt aliases — the user
/// explicitly asked for this binary.
fn resolve_exec_binary(name: &str) -> anyhow::Result<PathBuf> {
    canonical_exec_binary(&locate_exec_binary(name)?)
}

/// Find `name` the way a shell would, without following a final symlink.
///
/// An absolute path is taken as given, a name with a slash (`./vendor-script.sh`)
/// is joined to the cwd, and a bare name is the first executable PATH hit.
/// Kept apart from [`canonical_exec_binary`] because the two answer different
/// questions: the canonical path decides policy, and this one keeps the name a
/// multicall binary dispatches on (#640, see [`exec_invocation_path`]).
fn locate_exec_binary(name: &str) -> anyhow::Result<PathBuf> {
    let p = PathBuf::from(name);
    let found = if p.is_absolute() {
        p
    } else if name.contains('/') {
        // Relative path (e.g. `./vendor-script.sh`) — resolve against cwd, not PATH.
        std::env::current_dir()
            .context("exec: cannot determine current directory")?
            .join(name)
    } else {
        let path_var = std::env::var_os("PATH").unwrap_or_default();
        return locate_exec_binary_in_path(name, &path_var);
    };
    if !found.exists() {
        bail!(
            "exec: binary not found or not accessible: {}",
            found.display()
        );
    }
    if !is_executable_file(&found) {
        bail!("exec: not an executable file: {}", found.display());
    }
    Ok(found)
}

fn locate_exec_binary_in_path(name: &str, path_var: &std::ffi::OsStr) -> anyhow::Result<PathBuf> {
    std::env::split_paths(path_var)
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable_file(candidate))
        .ok_or_else(|| anyhow::anyhow!("exec: '{name}' not found in PATH"))
}

/// Resolve symlinks and `..` components, so policy is decided on the file the
/// kernel will actually run.
fn canonical_exec_binary(found: &Path) -> anyhow::Result<PathBuf> {
    std::fs::canonicalize(found)
        .with_context(|| format!("exec: cannot resolve executable {}", found.display()))
}

/// The path to hand the OS for a binary cplt found at `found` and decided
/// policy for at `canonical` (#640).
///
/// A multicall binary (a mise shim, busybox, a rustup proxy) is one file
/// reached through symlinks under many names, and picks what to run from the
/// name in argv[0]. Executing the canonical path loses that name, so
/// `cplt exec -- go version` ran `mise version`. Only the name the binary was
/// reached by carries it, so that path is executed instead, as a shell would.
///
/// `CommandExt::arg0` is not enough on its own: on macOS the child is started
/// by `sandbox-exec`, which executes its command argument with that same
/// string as argv[0], so the only way to set the child's argv[0] there is to
/// execute the symlink. One mechanism for both platforms keeps them from
/// disagreeing.
///
/// Nothing about the policy changes. The kernel follows the symlink on exec
/// and checks execute on the target, the same file `canonical` names, so
/// Seatbelt and Landlock enforce exactly what they did before. What changes
/// is that Seatbelt must also be able to read every symlink on the way to
/// follow it (`file-read-metadata`, per hop: a mise shim is two links,
/// `shims/go -> /opt/homebrew/bin/mise -> ../Cellar/...`), so the symlink is
/// used only when the policy grants read on every link in the chain and the
/// profile does not deny reading any of them (#649). The deny check is
/// separate because `LandlockPolicy` holds only grants: Seatbelt emits its
/// built-in and `--deny-path` read denies after the allows and Bubblewrap
/// masks them, so a link inside a readable tree can still be unreadable to the
/// child. Otherwise
/// — and whenever the link and its target share a name, so argv[0] is the same
/// either way — this returns `canonical`, the pre-#640 behaviour.
///
/// Parent components are resolved: the link is matched against the policy's
/// canonical rule paths, and `/tmp` versus `/private/tmp` would never match.
fn exec_invocation_path(
    found: &Path,
    canonical: PathBuf,
    policy: &sandbox::LandlockPolicy,
    read_denies: &sandbox::ReadDenies,
) -> PathBuf {
    let Some(name) = found.file_name() else {
        return canonical;
    };
    if canonical.file_name() == Some(name) {
        return canonical;
    }
    let Ok(dir) = found
        .parent()
        .map_or(Ok(PathBuf::from("/")), std::fs::canonicalize)
    else {
        return canonical;
    };
    let link = dir.join(name);
    // The LandlockPolicy is the Linux policy; on macOS it lacks the Seatbelt
    // tool read grants, so `/opt/homebrew/bin/mise`, the middle hop of every
    // Homebrew mise shim, would read as unreadable. Add them back there.
    let tool_read_dirs: &[&str] = if cfg!(target_os = "macos") {
        sandbox::TOOL_READ_DIRS
    } else {
        &[]
    };
    let followable = |hop: &Path| {
        (policy
            .fs_rules
            .iter()
            .any(|rule| rule.access.read && hop.starts_with(&rule.path))
            || tool_read_dirs.iter().any(|dir| hop.starts_with(dir)))
            && !read_denies.denies(hop)
    };
    // Walk the chain one link at a time, each resolved against its own
    // canonical directory. 40 is the kernel's own symlink limit (MAXSYMLINKS).
    let mut hop = link.clone();
    for _ in 0..40 {
        let Ok(target) = std::fs::read_link(&hop) else {
            // Not a link: the chain ended on the file the kernel runs, whose
            // execute check is the policy's business, not this function's.
            return link;
        };
        if !followable(&hop) {
            return canonical;
        }
        let next = hop.parent().unwrap_or(Path::new("/")).join(target);
        let (Some(name), Some(Ok(dir))) =
            (next.file_name(), next.parent().map(std::fs::canonicalize))
        else {
            return canonical;
        };
        hop = dir.join(name);
    }
    canonical
}

/// The pnpm binary `cplt exec` was asked to run, if it was asked for pnpm.
///
/// Matches the name the user typed as well as the canonical file name, the
/// way `redirect_to_guard_shim` keys on the typed name: `shims/pnpm -> mise`
/// canonicalizes to `mise`, and is still a request for pnpm.
fn exec_pnpm_candidate<'a>(typed: &str, canonical: Option<&'a Path>) -> Option<&'a Path> {
    let is_pnpm =
        |name: Option<&std::ffi::OsStr>| name.is_some_and(|name| name.eq_ignore_ascii_case("pnpm"));
    canonical.filter(|path| is_pnpm(path.file_name()) || is_pnpm(Path::new(typed).file_name()))
}

/// The working directory `cplt exec` starts its child in (#643).
///
/// The caller's own directory when it lies inside the project or another
/// granted root, so a monorepo script running `cplt exec -- go test ./...`
/// from an app directory tests that app. The project root only decides which
/// paths are granted. Anywhere else the child starts in the project root, as
/// it always did: a directory outside every grant is one the sandbox may not
/// let it read. The same holds for a directory under a `--deny-path` inside
/// the project.
fn exec_launch_dir(
    invocation_dir: Option<PathBuf>,
    project_dir: &Path,
    granted_roots: &[PathBuf],
    deny_paths: &[PathBuf],
) -> PathBuf {
    invocation_dir
        .filter(|dir| {
            dir.starts_with(project_dir) || granted_roots.iter().any(|root| dir.starts_with(root))
        })
        .filter(|dir| {
            !deny_paths.iter().any(|deny| {
                dir.starts_with(deny)
                    || std::fs::canonicalize(deny).is_ok_and(|d| dir.starts_with(d))
            })
        })
        .unwrap_or_else(|| project_dir.to_path_buf())
}

fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    path.metadata()
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

fn pnpm_exec_grants(
    home_dir: &Path,
    pnpm: Option<&Path>,
    shadowed: bool,
    project_dir: &Path,
    named_roots: &[PathBuf],
) -> Vec<PathBuf> {
    let mut grants = scratch::pnpm_path_executables(home_dir);
    if !shadowed
        && let Some(pnpm) = pnpm
        && scratch::pnpm_needs_exec_grant(home_dir, pnpm)
    {
        grants.push(pnpm.to_path_buf());
    }
    grants.retain(|path| {
        !path.starts_with(project_dir) && !named_roots.iter().any(|root| path.starts_with(root))
    });
    grants.sort();
    grants.dedup();
    grants
}

/// Point a bare guarded command name at its guard shim instead of the real
/// binary `resolve_exec_binary` found on the parent PATH.
///
/// `install_command_wrappers` writes the `git`/`gh` shims into `{scratch}/bin`
/// and prepends that directory to the *child's* PATH, which is why
/// `cplt exec -c 'git push …'` meets the gate. `cplt exec -- git push …`
/// never did: cplt resolves argv[0] itself, against the parent PATH, and hands
/// the sandbox that absolute path — the shim directory never enters the
/// lookup (GHSA-qcgr-j4mx-f92r). Redirecting here makes both spellings run the
/// same gate.
///
/// A name containing a slash cannot match: `/usr/bin/git` and `./git` keep
/// their current behaviour, the bypass SECURITY.md documents as accepted and
/// out of scope. So does any name whose guard is disabled, and any command
/// that is not `git` or `gh`.
///
/// `real` is the parent-PATH resolution, returned unchanged when no redirect
/// applies. Taking it as an argument keeps the shim only where cplt actually
/// found a binary to wrap: `gh` on a machine without gh still fails with
/// "not found in PATH" rather than with a missing shim.
///
/// Case is decided by the filesystem, not by the OS. `resolve_exec_binary`
/// walks the parent PATH with `is_file()`, so on a case-insensitive volume
/// (APFS/HFS+ by default, and ciopfs or vfat on Linux) `Git` resolves to the
/// real git and the gate has to run; on a case-sensitive volume `Git` is a
/// genuinely different command and redirecting it would silently run the wrong
/// binary. Both hold on either OS — a case-sensitive APFS volume and a
/// case-insensitive Linux mount both exist — so instead of `cfg(target_os)`,
/// a name that differs from a guarded name only in case is redirected exactly
/// when it resolves to the same inode as that guarded name does. That is the
/// same question the kernel answers when it execs the path, so the two cannot
/// disagree. Names that merely look similar (`gitk`, `ghost`, `github`) never
/// reach the check.
///
/// Not taken: the general fix of resolving argv[0] against the CHILD PATH
/// (scratch bin dir first), which would need no name list at all. The shims do
/// not exist yet at this point — `install_command_wrappers` writes them while
/// the sandboxed `Command` is being built, well after argv[0] is resolved — so
/// that fix means splitting wrapper installation out of the spawn path first.
/// With exactly two shims, both named here already, that refactor buys nothing
/// this check does not; it becomes worth doing when a third guard appears.
fn redirect_to_guard_shim(
    name: &str,
    real: PathBuf,
    scratch_dir: Option<&Path>,
    gh_guard_enabled: bool,
    git_guard_enabled: bool,
) -> PathBuf {
    let guarded = ["git", "gh"].into_iter().find(|guard| {
        name.eq_ignore_ascii_case(guard) && (name == *guard || is_same_file(&real, guard))
    });
    let enabled = match guarded {
        Some("git") => git_guard_enabled,
        Some("gh") => gh_guard_enabled,
        _ => false,
    };
    match (guarded, enabled, scratch_dir) {
        // The shim is written as `bin/git` / `bin/gh`, so name the shim by its
        // real name and not by the case the caller happened to type.
        (Some(guard), true, Some(scratch)) => scratch.join("bin").join(guard),
        _ => real,
    }
}

/// True when `real` and `<real's directory>/<name>` are the same file on disk.
///
/// Compares device and inode rather than the path text: that is the same
/// question the kernel answers when it execs `real`, so it is right on a
/// case-insensitive volume and on a case-sensitive one, with no per-OS guess.
fn is_same_file(real: &Path, name: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(dir) = real.parent() else {
        return false;
    };
    let (Ok(a), Ok(b)) = (std::fs::metadata(real), std::fs::metadata(dir.join(name))) else {
        return false;
    };
    a.dev() == b.dev() && a.ino() == b.ino()
}

/// Everything the sandbox assembly reads off the host machine.
///
/// Pulled out as a seam: production calls [`HostProbe::probe`], while a test can
/// build one by hand and get a deterministic `SandboxConfig` without depending
/// on whether the machine running it happens to have a JAVA_HOME, a git
/// checkout, or any particular tool installed.
/// Every tree the session can write, for refusing a credential anchor the
/// agent could have planted (`sandbox::keychain_substitute`). Over-including
/// only falls back to the no-substitute path.
/// The trees `check`, `doctor` and `config show` test a managed file against
/// (#1095): the launch set without the agent dirs and the probed tool dirs.
/// Only an extra refusal; trust itself is the fixed dirs in the passwd home.
/// Kept as a list: the loader runs before the policy exists. The guarantee is
/// `sandbox::refuse_policy_write_into_state`, which refuses any write rule at,
/// above or inside the state dir, so the managed file is never writable.
fn managed_layer_writable(
    home: &Path,
    project: &Path,
    repos: &[PathBuf],
    allow_write: &[PathBuf],
) -> Vec<PathBuf> {
    let scratch = scratch::ScratchDir::all_bases(home);
    let mut roots = sandbox::session_writable_roots(project, repos, allow_write, &scratch);
    // Named roots' separate git dirs are granted write too; on error the
    // launch refuses the roots anyway.
    roots.extend(sandbox::named_root_git_dirs(repos).unwrap_or_default());
    roots.extend(cplt::sandbox::home_and_temp_writable_roots(home, &[], None));
    // The macOS state-dir exemption lives in the loader, shared with launch.
    roots
}

/// The one line naming the domains the host opener may open in the browser
/// that this user did not write themselves: approved `.cplt.toml` proposals
/// and the managed layer (#1091). `None` when every entry is the user's own.
fn opener_writable_warning(p: &Path) -> String {
    format!(
        "MCP login links will not open in the browser: the sandbox can write {}.",
        p.display()
    )
}

fn opener_disclosure(resolved: &config::Resolved) -> Option<String> {
    let mut parts = Vec::new();
    if !resolved.repo_private_domains.is_empty() {
        parts.push(format!(
            "{} (from .cplt.toml)",
            resolved.repo_private_domains.join(", ")
        ));
    }
    if let Some(m) = &resolved.managed {
        let only: Vec<&str> = m
            .allow_private_domains
            .iter()
            .filter(|d| !resolved.repo_private_domains.contains(d))
            .map(String::as_str)
            .collect();
        if !only.is_empty() {
            parts.push(format!("{} (from {})", only.join(", "), m.tag()));
        }
    }
    (!parts.is_empty()).then(|| {
        format!(
            "The agent can ask cplt to open https links on these domains and their subdomains in your browser: {}",
            parts.join("; ")
        )
    })
}

/// Load the managed layer (#1095) and, when it is trusted, union it into
/// `resolved`. Launch, `check` and `doctor` all go through here.
/// `check` loads the layer for its net snapshot and again in the sandbox
/// assembly it shares with a launch; say a refusal once.
fn warn_managed_once(line: &str) {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        ui::warn(line);
    }
}

fn apply_managed_layer(
    resolved: &mut config::Resolved,
    writable: impl FnOnce() -> Vec<PathBuf>,
) -> Option<Result<config::ManagedConfig, String>> {
    let loaded = config::load_managed(writable)?;
    if let Ok(m) = &loaded {
        resolved.apply_managed(m);
    }
    Some(loaded)
}

fn session_writable_everywhere(
    probe: &HostProbe,
    repos: &[PathBuf],
    allow_write: &[PathBuf],
    agent_dirs: &[agent::AgentDir],
) -> Vec<PathBuf> {
    let scratch = scratch::ScratchDir::all_bases(&probe.home_dir);
    let mut roots =
        sandbox::session_writable_roots(&probe.project_dir, repos, allow_write, &scratch);
    roots.extend(cplt::sandbox::home_and_temp_writable_roots(
        &probe.home_dir,
        &probe.existing_home_tool_dirs,
        probe.git_common_dir.as_deref(),
    ));
    roots.extend(
        agent_dirs
            .iter()
            .filter(|d| d.write)
            .map(|d| d.path.clone()),
    );
    roots
}

struct HostProbe {
    home_dir: PathBuf,
    project_dir: PathBuf,
    existing_home_tool_dirs: Vec<cplt::sandbox::ResolvedToolDir>,
    existing_app_dirs: Vec<String>,
    git_hooks_path: Option<PathBuf>,
    /// See [`sandbox::SandboxConfig::repo_hooks_dirs`].
    repo_hooks_dirs: Vec<PathBuf>,
    /// See [`sandbox::SandboxConfig::repo_hooks_unreadable`].
    repo_hooks_unreadable: Vec<String>,
    git_common_dir: Option<PathBuf>,
    /// Why `git_common_dir` is `None` for a worktree that has one. A launch
    /// warns with it, `cplt doctor` shows it as a finding.
    git_common_dir_problem: Option<discover::CommonDirProblem>,
    /// See [`sandbox::SandboxConfig::root_agents_md`].
    root_agents_md: Option<PathBuf>,
    java_home: Option<PathBuf>,
    dotnet_root: Option<PathBuf>,
}

impl HostProbe {
    /// Probe the host for everything the sandbox profile needs to know about it.
    ///
    /// Also grants tool paths relocated via env vars (GOPATH, CARGO_HOME, ...)
    /// by mutating `resolved`: the grant and the tool discovery share the same
    /// tool roots, so they must not be able to drift apart.
    fn probe(
        resolved: &mut config::Resolved,
        home_dir: &Path,
        project_dir: &Path,
        repo_dirs: &[PathBuf],
    ) -> Self {
        let tool_roots = merge_tool_path_env_overrides(resolved, home_dir, project_dir, repo_dirs);
        let hint_roots: Vec<&Path> = std::iter::once(project_dir)
            .chain(repo_dirs.iter().map(PathBuf::as_path))
            .collect();
        if resolved.allow_build_credentials {
            merge_build_credentials(resolved, home_dir);
        }
        let mut tool_discovery = discover::discover_tools(home_dir, &tool_roots);
        if resolved.readonly_host_tool_paths {
            cplt::sandbox::apply_readonly_host_tool_paths(
                &mut tool_discovery.existing_home_tool_dirs,
            );
            // A keyed overlay reached through a symlink is denied at its
            // target too; say so, since the target is not where the key points.
            let canon_home = std::fs::canonicalize(home_dir).unwrap_or_else(|_| home_dir.into());
            for (link, target) in cplt::sandbox::host_tool_ro_overlay_links(home_dir) {
                let inside = target.starts_with(&canon_home)
                    && cplt::sandbox::env_tool_path_protected(home_dir, &target).is_none();
                ui::warn(&format!(
                    "sandbox.readonly_host_tool_paths: {} resolves through a symlink to {}{}. \
                     Writes there are denied as well. Replace the link with a directory.",
                    link.to_string_lossy().escape_debug(),
                    target.to_string_lossy().escape_debug(),
                    if inside {
                        ""
                    } else {
                        ", outside $HOME or in a protected path"
                    },
                ));
            }
            // Bubblewrap binds only what exists: say which overlay it cannot.
            #[cfg(target_os = "linux")]
            for p in cplt::sandbox::host_tool_ro_overlays(home_dir, true) {
                if !p.exists() {
                    ui::warn(&format!(
                        "sandbox.readonly_host_tool_paths: {} does not exist, so it is not bound \
                         read-only this session. Create it as a directory.",
                        p.to_string_lossy().escape_debug()
                    ));
                }
            }
            // `./gradlew` locks its distribution for writing on every run.
            // A lock the profile cannot name is skipped, not fatal: the grant
            // is automatic, and refusing it would abort every launch.
            let mut unnameable = None;
            for lock in
                cplt::sandbox::readonly_wrapper_lock_files(&tool_discovery.existing_home_tool_dirs)
            {
                // Only the macOS profile has to spell it; Linux grants it as is.
                if cfg!(target_os = "macos") && cplt::sandbox::validate_sbpl_path(&lock).is_err() {
                    unnameable.get_or_insert(lock);
                } else if !resolved.allow_write.contains(&lock) {
                    resolved.allow_write.push(lock);
                }
            }
            if let Some(lock) = unnameable {
                ui::warn(&format!(
                    "sandbox.readonly_host_tool_paths: not granting write to {} (or any other \
                     wrapper lock file the sandbox profile cannot name), so ./gradlew or ./mvnw \
                     may fail on that distribution. Rename the directory to a path without \
                     ( ) \" ; or \\.",
                    lock.to_string_lossy().escape_debug()
                ));
            }
        }
        // Git worktree common directory (shared .git for worktrees).
        let (git_common_dir, git_common_dir_problem) =
            discover::git_common_dir(home_dir, project_dir, &resolved.allow_write);
        let hook_roots: Vec<PathBuf> = std::iter::once(project_dir.to_path_buf())
            .chain(repo_dirs.iter().cloned())
            .chain(resolved.allow_write.iter().cloned())
            .collect();
        let (repo_hooks_dirs, repo_hooks_unreadable, hooks_walk_truncated) =
            discover::repo_hooks_dirs(&hook_roots);
        if hooks_walk_truncated {
            ui::warn(
                "the search for nested repositories stopped at its directory limit; a \
                 core.hooksPath set by a repository it did not reach is not protected this session",
            );
        }
        for dir in sandbox::unnameable_git_dirs(&hook_roots) {
            ui::warn(&format!(
                "the hooks and config in {} are not write-protected this session: the sandbox \
                 profile cannot name that path. Rename the git directory to a path without \
                 ( ) \" ; or \\.",
                cplt::audit::escape_path(&dir.to_string_lossy())
            ));
        }
        Self {
            home_dir: home_dir.to_path_buf(),
            project_dir: project_dir.to_path_buf(),
            existing_home_tool_dirs: tool_discovery.existing_home_tool_dirs,
            existing_app_dirs: tool_discovery.existing_app_dirs,
            // Global git hooks path from core.hooksPath.
            git_hooks_path: discover::git_hooks_path(home_dir),
            repo_hooks_dirs,
            repo_hooks_unreadable,
            git_common_dir,
            git_common_dir_problem,
            root_agents_md: resolved
                .agents_md
                .then(|| root_agents_md_outside(project_dir))
                .flatten(),
            // JDK read access when installed outside TOOL_READ_DIRS. Covers
            // sdkman (~/.sdkman/candidates/java/), actions/setup-java
            // (hostedtoolcache), jabba, or any other manager under HOME.
            java_home: tool_dir_from_env("JAVA_HOME", home_dir, resolved, &hint_roots),
            // .NET SDK read access when installed outside TOOL_READ_DIRS (e.g.
            // actions/setup-dotnet hostedtoolcache, or dotnet-install.sh into a
            // custom directory under $HOME).
            dotnet_root: tool_dir_from_env("DOTNET_ROOT", home_dir, resolved, &hint_roots),
        }
    }
}

/// The next step for a refused env tool dir: a copy-pasteable grant when the
/// path passes the hint safety checks, otherwise "point it elsewhere".
fn tool_dir_grant_fix(home: &Path, path: &Path, kind: &str, var: &str, roots: &[&Path]) -> String {
    if let Some(base) = sandbox::scratch_base_grant(home, path) {
        return format!("Point {var} at a directory outside {}.", base.display());
    }
    // A read grant is offered only for a dir that looks like the SDK it names.
    let sdk_ok = kind != "read"
        || match var {
            "JAVA_HOME" => path.join("bin/java").is_file() || path.join("release").is_file(),
            "DOTNET_ROOT" => path.join("dotnet").is_file(),
            _ => false,
        };
    if sdk_ok && cplt::sandbox::env_tool_dir_hint_ok(home, path, roots) {
        format!(
            "Move it there, or grant it in one step: cplt config set allow.{kind} {}",
            shell_quote(&path.to_string_lossy())
        )
    } else {
        format!("Point {var} elsewhere, or grant it with `allow.{kind}` if you mean to.")
    }
}

/// An env var naming a tool directory, accepted only when it exists and does not
/// resolve to an unsafe root that would defeat the sandbox.
fn tool_dir_from_env(
    var: &str,
    home_dir: &Path,
    resolved: &config::Resolved,
    roots: &[&Path],
) -> Option<PathBuf> {
    let granted: Vec<&Path> = resolved
        .allow_read
        .iter()
        .chain(&resolved.allow_write)
        .map(PathBuf::as_path)
        .collect();
    accept_tool_dir(
        var,
        std::env::var(var).ok(),
        home_dir,
        resolved.quiet,
        roots,
        &granted,
    )
}

/// The value half of [`tool_dir_from_env`], separate so it can be tested without
/// mutating the process environment — `set_var` is UB while sibling tests read
/// env under edition 2024, and it would clobber a developer's real JAVA_HOME.
///
/// A tool-path env var is ambient input: it may have been exported years ago for
/// unrelated reasons, or injected through a repo config. Granting read access to
/// `/`, `/tmp` or `$HOME` because `JAVA_HOME` points there would defeat the
/// sandbox, so the same `is_unsafe_root` veto that guards the relocatable tool
/// roots guards these too.
fn accept_tool_dir(
    var: &str,
    value: Option<String>,
    home_dir: &Path,
    quiet: bool,
    roots: &[&Path],
    granted: &[&Path],
) -> Option<PathBuf> {
    let path = std::fs::canonicalize(value?).ok()?;
    if crate::is_unsafe_root(&path, home_dir) {
        return None;
    }
    if let Some(prot) = cplt::sandbox::env_tool_path_protected(home_dir, &path) {
        if !quiet {
            let key = format!("{}\0protected", path.display());
            warn_once(
                &format!("tooldir-{var}"),
                &key,
                &tool_dir_short(home_dir, var, &path, None),
                &format!(
                    "Ignoring {var} = {}: it resolves into protected path {}.",
                    path.to_string_lossy().escape_debug(),
                    prot.to_string_lossy().escape_debug()
                ),
            );
        }
        return None;
    }
    if !cplt::sandbox::env_tool_dir_allowed(var, &path, home_dir, false, &[]) {
        // An explicit grant already covers it: the printed fix must not loop.
        // The grant itself (`allow.read`) is applied by the policy builder.
        let covered = granted
            .iter()
            .any(|g| std::fs::canonicalize(g).is_ok_and(|g| path.starts_with(g)));
        if !quiet && !covered {
            let key = format!("{}\0outside-sdk", path.display());
            warn_once(
                &format!("tooldir-{var}"),
                &key,
                &tool_dir_short(home_dir, var, &path, Some("allow.read")),
                &format!(
                    "Ignoring {var} = {}: an env-set SDK dir is granted read only under a known SDK or tool \
             root (~/.sdkman, ~/.jdks, /usr/lib/jvm, /Library/Java, mise, asdf, ...). {}",
                    path.to_string_lossy().escape_debug(),
                    tool_dir_grant_fix(home_dir, &path, "read", var, roots)
                ),
            );
        }
        return None;
    }
    Some(path)
}

/// The agent-specific inputs to the sandbox assembly. Everything else about a
/// run is identical whether an AI agent or a plain shell is being launched.
struct AssemblyOptions<'a> {
    agent: agent::Agent,
    /// The repositories named for this session.
    repos: NamedRepos<'a>,
    /// The agent's install directory, granted read + map-exec. `None` for the
    /// shell and check paths, which have no agent binary to grant access to.
    copilot_install_dir: Option<&'a Path>,
    /// VS Code's Electron bundle, which the Copilot shim needs dyld access to.
    electron_app_dir: Option<&'a Path>,
    /// A pnpm path explicitly requested by `cplt exec`, if any.
    pnpm_candidate: Option<&'a Path>,
    /// Where the child starts; pnpm's `packageManager` pin is looked up from
    /// here. `None` falls back to the invocation directory.
    launch_dir: Option<&'a Path>,
    /// The sandbox is only printed or checked, never launched
    /// (`--print-profile`, `cplt check`), so preparing it must not write to
    /// the host (#553).
    inspect_only: bool,
    /// `cplt check`: inspect-only, but its probes run in the sandbox, so it
    /// still gets a real scratch dir (removed on drop) to run them in.
    live_probes: bool,
    /// An OpenCode v2 session: the host state dir is not granted (#796).
    opencode_v2: bool,
    /// Brokered MCP servers to serve (#824); `None` off the launch path.
    /// Checked against the final policy before the broker starts.
    mcp: Option<&'a cplt::mcp_broker::Detected>,
    /// `cplt mcp status`: probe whether this host can run the broker (#834).
    mcp_probe: bool,
}

/// A fully-built sandbox plus the live resources it depends on.
///
/// The directory guards and `proxy_handle` must outlive any use of `prepared`
/// (session directories are cleaned up on drop; the proxy thread is shut down
/// via the handle). `policy` is the structured Landlock model of the filesystem
/// policy — the same rules the profile enforces — used by `cplt check` for the
/// explain layer (`describe_policy`'s model).
struct AssembledSandbox {
    prepared: sandbox::PreparedSandbox,
    policy: sandbox::LandlockPolicy,
    read_denies: sandbox::ReadDenies,
    proxy_handle: Option<proxy::ProxyHandle>,
    scratch_guard: Option<scratch::ScratchDir>,
    pnpm_shadow_guard: Option<scratch::PnpmShadowDir>,
    #[cfg(target_os = "macos")]
    playwright_socket_guard: Option<scratch::SessionSocketDir>,
    /// Serves `cplt worktree add` for as long as the agent runs. Dropping it
    /// stops the worker and removes the socket.
    worktree_broker: Option<cplt::worktree_broker::Broker>,
    /// Serves `cplt mcp-stdio` (#824). Dropping it stops every child.
    mcp_broker: Option<cplt::mcp_broker::Broker>,
    /// With `mcp_probe`: why the broker cannot run for this launch.
    mcp_refusal: Option<String>,
}

/// Hand the broker the final session policy, after every amendment.
///
/// macOS refuses the launch on failure, as before. On Linux the one refusal is
/// a session grant that reaches the broker's private staging (#965): the
/// broker is then turned off for the session with a warning, and the managed
/// root stays, exactly as when the broker cannot start.
#[cfg_attr(not(target_os = "macos"), allow(clippy::unnecessary_wraps))] // macOS can refuse
fn arm_worktree_broker(
    broker: &mut Option<cplt::worktree_broker::Broker>,
    prepared: &mut sandbox::PreparedSandbox,
) -> anyhow::Result<()> {
    let Some(b) = broker.as_ref() else {
        return Ok(());
    };
    #[cfg(target_os = "macos")]
    b.set_sandbox(prepared)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    #[cfg(target_os = "linux")]
    if let Err(error) = b.set_sandbox(prepared) {
        ui::warn(&format!(
            "managed-worktree broker unavailable: {error}. CPLT_WORKTREE_SOCKET is not set; the managed root remains available. Prepare worktrees outside cplt."
        ));
        prepared.set_worktree_socket(None);
        *broker = None;
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = (b, prepared);
    Ok(())
}

/// Start the managed-worktree broker for a launch (#531), or `None` when the
/// root is off. Failure disables only the broker convenience, with a warning;
/// the existing managed-root grant remains available under its usual denies.
fn start_worktree_broker(
    probe: &HostProbe,
    root: &Path,
) -> anyhow::Result<cplt::worktree_broker::Broker> {
    let common = cplt::worktrees::repository_common_dir(&probe.project_dir)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "sandbox.allow_git_worktrees is on, but the project is not a git repository"
            )
        })?;
    let ctx = cplt::worktree_broker::Context::new(&probe.project_dir, &common, root)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    cplt::worktree_broker::Broker::start(ctx)
        .map_err(|e| anyhow::anyhow!("cannot start the worktree broker: {e}"))
}

/// Linux (#965): register the managed root for its namespace protections, or
/// fail the launch. The root is only granted together with them, so a failure
/// here must not leave a writable root without read-only binds.
#[cfg(any(target_os = "linux", test))]
fn register_worktree_root(project_dir: &Path, root: &Path) -> anyhow::Result<PathBuf> {
    let common = cplt::worktrees::repository_common_dir(project_dir)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .ok_or_else(|| anyhow::anyhow!("{} is not in a git repository", project_dir.display()))
        .map_err(|e| {
            anyhow::anyhow!(
                "sandbox.allow_git_worktrees is on, but the managed root cannot be protected: \
                 {e}. Fix the cause, or turn the key off \
                 (`cplt config set sandbox.allow_git_worktrees false`)."
            )
        })?;
    #[cfg(target_os = "linux")]
    cplt::worktree_ns::register(root, &common);
    #[cfg(not(target_os = "linux"))]
    let _ = root;
    Ok(common)
}

/// Create the automatic macOS Playwright socket capability only for exact
/// runtime intent. An explicit pass-through remains caller-owned and receives
/// neither a cplt directory nor an automatic SBPL grant.
#[cfg(target_os = "macos")]
fn create_playwright_socket_dir(
    resolved: &config::Resolved,
) -> anyhow::Result<Option<scratch::SessionSocketDir>> {
    let intent = sandbox::playwright_runtime_intent(
        &resolved.allow_cache_exec,
        resolved.allow_cache_exec_any,
    );
    let caller_owned = resolved
        .pass_env
        .iter()
        .any(|name| name == "PWTEST_SOCKETS_DIR");

    // Passing the key through is an override signal, so cplt creates no
    // directory and grants no socket rules. With no value to inherit the child
    // gets nothing at all, and Playwright falls back to a path under cplt's
    // long TMPDIR that exceeds its 103-byte Unix-socket limit. Setting the
    // variable is not a way out either: the pass-through also suppresses the
    // SBPL rules, so a shorter path of the caller's own would then be denied at
    // bind. Both failures surface deep inside Playwright, so name the cause.
    let inherited_value = std::env::var_os("PWTEST_SOCKETS_DIR")
        .as_ref()
        .is_some_and(|value| !value.is_empty());
    if intent && caller_owned && !inherited_value {
        ui::warn(
            "PWTEST_SOCKETS_DIR is passed through but has no value, so cplt creates no \
             socket directory for this session. Playwright will fall back to a path \
             under TMPDIR that is usually too long for a Unix socket. Drop the \
             pass-through to let cplt manage the directory and authorize its sockets.",
        );
    }

    if !intent || caller_owned {
        return Ok(None);
    }

    scratch::SessionSocketDir::create()
        .map(Some)
        .map_err(|error| anyhow::anyhow!("Cannot create Playwright socket dir: {error}"))
}

/// #1348: the clipboard and browser settings act on macOS only, and both
/// defaults are off, so either one here was set by the user.
#[cfg(any(target_os = "linux", test))]
fn inert_login_settings_warning(deny_clipboard: bool, allow_browser: bool) -> Option<String> {
    let set: Vec<&str> = [
        (
            !deny_clipboard,
            "sandbox.deny_clipboard = false (--allow-clipboard)",
        ),
        (
            allow_browser,
            "sandbox.allow_browser = true (--allow-browser)",
        ),
    ]
    .into_iter()
    .filter_map(|(on, name)| on.then_some(name))
    .collect();
    if set.is_empty() {
        return None;
    }
    Some(format!(
        "No effect on Linux: {}. By default the agent has no clipboard or browser there. To \
         open a login link, select it in the terminal (hold Shift while dragging) and paste \
         it into your browser. See docs/known-impacts.md.",
        set.join(", ")
    ))
}

/// Assemble the sandbox for this run: scratch dir, agent config dirs, session
/// brief, optional Gradle hook, optional proxy, and the compiled profile.
///
/// The single place a `SandboxConfig` is constructed. The agent launch,
/// `cplt exec` and `cplt check` all come through here, so their policies cannot
/// drift — which they previously did, kept byte-for-byte identical only by hand,
/// with at least one fix having to land twice (090ea8c).
///
/// Mutates `resolved` (proxy port, tool-path env overrides). Host state arrives
/// through `probe`; the parts that genuinely differ between an agent and a shell
/// arrive through `opts`.
fn assemble_sandbox(
    cli: &Cli,
    resolved: &mut config::Resolved,
    config_path: Option<&PathBuf>,
    probe: &HostProbe,
    opts: AssemblyOptions<'_>,
) -> anyhow::Result<AssembledSandbox> {
    let home_dir = probe.home_dir.as_path();
    let active_agent = opts.agent;
    if let Some(problem) = &probe.git_common_dir_problem {
        ui::warn(&problem.warning());
    }

    // Create per-session scratch directory if enabled
    let scratch_guard = if resolved.scratch_dir && (!opts.inspect_only || opts.live_probes) {
        // GC stale scratch dirs from previous sessions (best-effort)
        scratch::ScratchDir::gc_stale(home_dir);

        match scratch::ScratchDir::create(home_dir) {
            Ok(s) => Some(s),
            Err(e) => bail!("Cannot create scratch dir: {e}"),
        }
    } else {
        None
    };
    // Inspect-only runs create nothing (#1198): they plan with the path a
    // session dir would get, so the printed policy matches a launch's.
    // The deny-mask placeholder goes only into a real session dir: the
    // would-be path may not exist.
    let create_mask_placeholder = !opts.inspect_only || opts.live_probes;
    let would_be_scratch = (resolved.scratch_dir && opts.inspect_only)
        .then(|| scratch::ScratchDir::would_be(home_dir));
    let scratch_path = scratch_guard
        .as_ref()
        .map(cplt::scratch::ScratchDir::path)
        .or(would_be_scratch.as_deref());
    let pnpm = opts
        .pnpm_candidate
        .map(Path::to_path_buf)
        .or_else(|| resolve_exec_binary("pnpm").ok());
    let pnpm_shadow_guard = pnpm
        .as_ref()
        .map(|pnpm| {
            let launch_dir = opts.launch_dir.map_or_else(
                || std::env::current_dir().unwrap_or_else(|_| probe.project_dir.clone()),
                Path::to_path_buf,
            );
            scratch::ensure_pnpm_package_manager_stores(home_dir, Some(&probe.project_dir))?;
            scratch::PnpmShadowDir::create_if_needed(home_dir, pnpm, &launch_dir)
        })
        .transpose()
        .map_err(|error| anyhow::anyhow!("Cannot prepare pnpm executable: {error}"))?
        .flatten();
    if pnpm_shadow_guard.is_none() {
        scratch::cleanup_stale_pnpm_shadows(home_dir)
            .map_err(|error| anyhow::anyhow!("Cannot clean stale pnpm shadows: {error}"))?;
    }
    let pnpm_shadow_path = pnpm_shadow_guard
        .as_ref()
        .map(cplt::scratch::PnpmShadowDir::path);

    #[cfg(target_os = "macos")]
    let playwright_socket_guard = create_playwright_socket_dir(resolved)?;
    #[cfg(target_os = "macos")]
    let playwright_socket_path = playwright_socket_guard
        .as_ref()
        .map(cplt::scratch::SessionSocketDir::path);
    #[cfg(not(target_os = "macos"))]
    let playwright_socket_path = None;

    // Compute agent-specific sandbox directories
    let mut agent_dirs = resolved.agent_config_dirs(active_agent, home_dir);
    // OpenCode v2 config sources outside its config dir, walked from its
    // launch dir, the project dir (#800).
    if active_agent == agent::Agent::OpenCode {
        agent_dirs.extend(agent::opencode_launch_config_grants(
            home_dir,
            &probe.project_dir,
        ));
    }
    if opts.opencode_v2 {
        agent::drop_opencode_v2_state_dir(&mut agent_dirs, home_dir);
    }
    // A restriction the user asked for and cannot have is said out loud, not
    // dropped (AGENTS.md "No silent grants").
    #[cfg(target_os = "macos")]
    if resolved.deny_copilot_dir_exec && active_agent.needs_copilot_dir() {
        ui::warn(
            "sandbox.deny_copilot_dir_exec has no effect on macOS: ~/.copilot keeps \
             execute there. The key was verified on Linux only (#324), and on macOS \
             Copilot's exec reaches ~/.copilot through the profile-wide process-exec \
             allow, not a rule of its own, so dropping it needs a separate check.",
        );
    }
    // #653: the lockdown needs the forced proxy, which then resolves names.
    if resolved.deny_dns && !resolved.proxy_forced {
        ui::warn(
            "proxy.deny_dns has no effect without proxy.forced: DNS stays open to the \
             agent. Turn on proxy.forced (or use --preset strict) to close it.",
        );
    }
    #[cfg(not(target_os = "macos"))]
    if resolved.deny_dns && resolved.proxy_forced {
        ui::warn(
            "proxy.deny_dns has no effect on Linux: proxy.forced already blocks direct \
             UDP DNS there. See docs/known-impacts.md for what stays open.",
        );
    }
    #[cfg(target_os = "linux")]
    if resolved.netns && (!resolved.allow_localhost.is_empty() || resolved.allow_localhost_any) {
        ui::warn(
            "allow.localhost and allow_localhost_any have no effect under proxy.netns: the \
             agent's 127.0.0.1 is its own namespace, so host loopback services stay out of \
             reach. Turn proxy.netns off for a run that needs them.",
        );
    }
    #[cfg(not(target_os = "linux"))]
    if resolved.netns {
        ui::warn(
            "proxy.netns has no effect on macOS: Seatbelt already pins the agent's \
             network to the proxy.",
        );
    }
    #[cfg(target_os = "linux")]
    if let Some(line) =
        inert_login_settings_warning(resolved.deny_clipboard, resolved.allow_browser)
    {
        ui::warn(&line);
    }
    #[cfg(target_os = "macos")]
    if resolved.allow_rootless_docker && !resolved.allow_docker {
        ui::warn(
            "sandbox.allow_rootless_docker has no effect on macOS: Docker Desktop, \
             Colima and OrbStack all run as you in a VM, so there is no rootful socket \
             to keep masked. Container sockets stay denied; use --allow-docker for them.",
        );
    }

    if let Some((var, bad)) = agent::env_config_dir_on_credentials(active_agent, home_dir) {
        bail!(
            "cplt refuses {var}='{}': it is, or overlaps, a credential directory the \
             sandbox denies. Point it at a dedicated directory instead.",
            bad.display(),
        );
    }
    agent::check_nested_writable_dirs(&agent_dirs, unsafe { libc::getuid() })
        .map_err(anyhow::Error::msg)?;
    if active_agent == agent::Agent::Copilot {
        agent::check_copilot_hooks_dir(home_dir, unsafe { libc::getuid() })
            .map_err(anyhow::Error::msg)?;
    }
    // Pre-create agent directories before entering sandbox.
    // Agents like OpenCode crash if their data/config dirs don't exist,
    // and the sandbox may block mkdir on parent paths.
    // Never a file grant: `~/.claude.json` made as a directory breaks Claude.
    for dir in agent_dirs
        .iter()
        .filter(|d| !opts.inspect_only && !d.is_file)
    {
        if !dir.path.exists() {
            let _ = std::fs::create_dir_all(&dir.path);
        }
    }
    // After pre-creation, so a dir we just made resolves too. See #171.
    agent::canonicalize_agent_dirs(&mut agent_dirs);
    agent::drop_script_grants_under(
        &mut agent_dirs,
        &[
            std::slice::from_ref(&probe.project_dir),
            opts.repos.dirs,
            &resolved.allow_write,
            &cplt::sandbox::home_and_temp_writable_roots(
                home_dir,
                &probe.existing_home_tool_dirs,
                probe.git_common_dir.as_deref(),
            ),
        ]
        .concat(),
    );

    // An agent config dir can be relocated by an env var the user (or a repo, or
    // an attacker) controls — CLAUDE_CONFIG_DIR is used raw, the XDG_* bases feed
    // the rest. Like the project root and the tool dirs, one that resolves to a
    // system root or $HOME would hand the agent a writable grant over the whole
    // tree that the additive Landlock/Seatbelt model cannot claw back (audit
    // C-02). Refuse loudly rather than silently narrowing or dropping the grant:
    // a dropped grant would still pass the same dir to the child via the env,
    // which would then fail writing to a denied path with no hint why.
    if let Some(bad) = agent::first_unsafe_agent_dir(&agent_dirs, home_dir) {
        bail!(
            "cplt refuses to grant the agent the config directory derived from the \
             environment, '{}', it is too broad (a system root, your home directory, \
             or an ancestor of it). Point the relevant variable (CLAUDE_CONFIG_DIR, \
             DSH_HOME, OPENCODE_CONFIG_DIR, or an XDG_* base) at a dedicated subdirectory such as '{}'.",
            bad.path.display(),
            home_dir.join(".claude").display(),
        );
    }

    // Agent-facing sandbox brief (issue #148), session layer only. The
    // AGENTS.md layer writes into the user's repo and must not run until the
    // launch is confirmed — see `apply_persistent_sandbox_brief`, which the
    // `exec` and `check` paths deliberately never call.
    // Managed layer (#1095). Trust is the fixed dirs in the passwd home; the
    // writable set, known only now that the agent dirs are, is an extra refusal.
    let allow_write = resolved.allow_write.clone();
    if let Some(Err(line)) = apply_managed_layer(resolved, || {
        session_writable_everywhere(probe, opts.repos.dirs, &allow_write, &agent_dirs)
    }) {
        warn_managed_once(&line);
    }
    if !opts.inspect_only {
        write_session_sandbox_brief(
            resolved,
            active_agent,
            scratch_path,
            home_dir,
            opts.repos.rows,
            opts.repos.worktree_root,
            cli.observe_domains,
        );
    }

    if let Some(line) = sandbox::gradle_loopback_hint(
        &probe.project_dir,
        resolved.localhost_any_decided(),
        resolved.proxy_forced,
    ) {
        ui::warn(&line);
    }

    if let Some(line) = sandbox::gradle_home_writable_warning(
        home_dir,
        std::iter::once(&probe.project_dir)
            .chain(opts.repos.dirs)
            .chain(&resolved.allow_write),
        &probe.existing_home_tool_dirs,
        &resolved.deny_paths,
    ) {
        ui::warn(&line);
    }

    // With wrapper dists read-only, a missing pinned distribution cannot be
    // downloaded in the sandbox: say how to fetch it before the build fails.
    if resolved.readonly_host_tool_paths {
        let root = |rel: &str| {
            probe
                .existing_home_tool_dirs
                .iter()
                .find(|d| d.dir.path == rel)
                .map_or_else(|| home_dir.join(rel), |d| d.path.clone())
        };
        for line in
            sandbox::missing_wrapper_dist_hint(&probe.project_dir, &root(".gradle"), &root(".m2"))
        {
            ui::warn(&line);
        }
    }

    // macOS-only, opt-in (sandbox.gradle_init): install the guarded Gradle
    // init script so sandboxed builds keep the preferIPv4Stack workaround for
    // the daemon and Test/JavaExec forks (WorkerExecutor forks have no
    // init-script hook — see gradle_init module docs). Inert outside the
    // sandbox (__CPLT_WRAPPED guard); a no-op when ~/.gradle doesn't exist.
    #[cfg(target_os = "macos")]
    if resolved.gradle_init
        && let Err(e) = gradle_init::ensure_init_script(home_dir)
    {
        ui::warn(&format!(
            "Could not install Gradle sandbox init script: {e}"
        ));
    }

    // Start proxy (handle returned for RAII ownership). Before the profile is
    // built, so the actual ephemeral port can be embedded in it.
    cplt::supervisor::checkpoint()?;
    let proxy_handle = start_proxy_if_enabled(
        resolved,
        cli,
        config_path,
        active_agent,
        probe.project_dir.as_path(),
        opts.repos.dirs,
    )?;
    let proxy_port_for_profile = proxy_handle.as_ref().map(|h| h.port);

    // #820: opt-in. The user asked for the token to be masked, so any reason
    // injection cannot run refuses the launch: falling back would hand the
    // agent the real token they asked to keep from it.
    if resolved.inject_github_token {
        // #820: new configs set the key, so the user may never have typed the flag.
        let (name, off) = if resolved.bool_layer("proxy", "inject_github_token")
            == Some(config::ConfigLayer::Cli)
        {
            (
                "--inject-github-token",
                "pass --no-inject-github-token in its place",
            )
        } else {
            (
                "proxy.inject_github_token",
                "pass --no-inject-github-token, or set proxy.inject_github_token = false",
            )
        };
        let refuse = |why: String, fix: &str| {
            anyhow::anyhow!(
                "{name} cannot run ({why}), and without it the agent \
                 would get the real token: {fix}, or {off}."
            )
        };
        // #1197: --print-profile never starts the proxy, so judge it from the
        // config there; a real launch still needs the running proxy.
        let proxy_off = if opts.inspect_only {
            !resolved.with_proxy
        } else {
            proxy_handle.is_none()
        };
        if proxy_off {
            return Err(refuse(
                "the proxy is off".into(),
                "drop --no-proxy or set proxy.enabled = true",
            ));
        }
        let Some(scratch) = scratch_path else {
            return Err(refuse(
                "there is no scratch dir".into(),
                "make the cplt scratch dir under your home directory creatable",
            ));
        };
        // The CA variables are how the agent trusts the proxy.
        if let Some(v) = cplt::token_inject::denied_ca_var(&resolved.deny_env) {
            return Err(refuse(
                format!("deny.env names {v}, which the agent needs to trust the proxy"),
                &format!("remove {v} from deny.env"),
            ));
        }
        // A CA file the agent can rewrite would let it choose what the
        // bundles trust next session.
        let writable =
            session_writable_everywhere(probe, opts.repos.dirs, &resolved.allow_write, &agent_dirs);
        for var in cplt::token_inject::USER_CA_VARS {
            let Some(path) = std::env::var_os(var).filter(|p| !p.is_empty()) else {
                continue;
            };
            if let Some(root) = agent_writable_root(Path::new(&path), &writable) {
                return Err(refuse(
                    format!(
                        "{var} points inside {}, a tree the agent can write",
                        root.display()
                    ),
                    &format!("point {var} at a CA file outside the session's writable trees"),
                ));
            }
        }
        // Inspect writes no CA into scratch (#1215); the checks above still run.
        // `cplt check` has a real scratch dir, removed on exit: set up as a launch.
        if (!opts.inspect_only || opts.live_probes)
            && let Err(e) = cplt::token_inject::setup(scratch)
        {
            let fix = if e.starts_with("no system CA bundle") {
                "install the system CA bundle (ca-certificates)"
            } else if e.starts_with("cannot load the CA file in") {
                "point that variable at a readable PEM file, or unset it"
            } else {
                "rerun, and report it if it persists"
            };
            return Err(refuse(e, fix));
        }
    }

    // #242: drop the whole-Keychain grant only when the agent can authenticate
    // without it. Resolved against `deny_env` because that list is stripped from
    // the child environment later — a repo `.cplt.toml` naming the token var
    // must not leave the run with neither Keychain nor token.
    let keychain_substitute = cplt::sandbox::keychain_substitute(
        active_agent,
        home_dir,
        &resolved.deny_env,
        resolved.keychain_substitute,
        &session_writable_everywhere(probe, opts.repos.dirs, &resolved.allow_write, &agent_dirs),
    );
    // Doctor's suppression: a token handed over another way makes the keyring moot.
    let gh_token_stored = host_gh_token_stored(resolved, active_agent);
    if !resolved.quiet && gh_token_stored == Err(cplt::doctor::NO_TRUSTED_GH) {
        ui::warn(&format!(
            "gh's stored token was not read: no gh in {}",
            cplt::git::TRUSTED_BIN_DIRS.join(", ")
        ));
    }
    let keyring_moot = copilot_stored_token_handover(
        resolved,
        keychain_substitute.as_ref(),
        gh_token_stored,
        cplt::sandbox::copilot_has_native_login(home_dir),
    )
    .is_ok();
    let gh_token_stored = gh_token_stored.is_ok();
    if !resolved.quiet
        && !keyring_moot
        && cplt::sandbox::SECRET_TOOL_TIMED_OUT.load(std::sync::atomic::Ordering::Relaxed)
    {
        ui::warn(
            "secret-tool did not answer within 1 s (keyring locked?): Copilot gets no keyring \
             login. Unlock the keyring at login, or run `cplt config set gh_guard.inject_token true --force` (weakens the sandbox)",
        );
    }
    let env_token = active_agent
        .keychain_substitute_env_vars()
        .iter()
        .filter(|v| !resolved.deny_env.iter().any(|d| d == **v))
        .any(|v| std::env::var(v).is_ok_and(|t| !t.trim().is_empty()));
    queue_multiple_accounts_notice(
        resolved.quiet || opts.inspect_only,
        active_agent,
        cfg!(target_os = "macos"),
        keychain_substitute.is_some() || env_token,
        cplt::sandbox::keychain_kept_reason(
            active_agent,
            resolved.keychain_substitute,
            &resolved.deny_env,
        ),
    );
    let timed_out = cplt::sandbox::SECRET_TOOL_TIMED_OUT.load(std::sync::atomic::Ordering::Relaxed);
    // The timeout line already names inject_token; say it once.
    let login_hint = (!resolved.quiet && active_agent == agent::Agent::Copilot && !timed_out)
        .then(|| {
            linux_login_hint(
                resolved,
                home_dir,
                cfg!(target_os = "linux"),
                keychain_substitute.is_some() || env_token,
                // Same cached probe the token cache runs when keyring_moot holds.
                keyring_moot && gh_token_stored,
                gh_token_stored,
                cplt::sandbox::SECRET_SERVICE_SKIP
                    .get()
                    .map(|s| s.reason(home_dir)),
            )
        })
        .flatten();
    if !resolved.quiet
        && !keyring_moot
        && login_hint.is_none()
        && let Some(skip) = cplt::sandbox::SECRET_SERVICE_SKIP.get()
    {
        ui::warn(&format!(
            "Copilot gets no keyring login: {}",
            skip.reason(home_dir)
        ));
    }
    if let Some(hint) = login_hint {
        ui::warn(&hint);
    }
    let mut extra_exec = resolved.allow_exec.clone();
    extra_exec.extend(pnpm_exec_grants(
        home_dir,
        pnpm.as_deref(),
        pnpm_shadow_guard.is_some(),
        probe.project_dir.as_path(),
        opts.repos.dirs,
    ));
    extra_exec.extend(pnpm_shadow_path.map(Path::to_path_buf));
    extra_exec.sort();
    extra_exec.dedup();
    // Started before the profile is built, since the profile grants its socket.
    // Not for a dry check, which must not bind a socket or create the root (#553).
    #[cfg(target_os = "linux")]
    if let (Some(root), false) = (opts.repos.worktree_root, opts.inspect_only) {
        register_worktree_root(&probe.project_dir, root)?;
    }
    let worktree_broker = match (opts.repos.worktree_root, opts.inspect_only) {
        (Some(root), false) => match start_worktree_broker(probe, root) {
            Ok(broker) => Some(broker),
            Err(error) => {
                ui::warn(&format!(
                    "managed-worktree broker unavailable: {error}. CPLT_WORKTREE_SOCKET is not set; the managed root remains available. Prepare worktrees outside cplt."
                ));
                None
            }
        },
        _ => None,
    };
    let mut sandbox_config = build_sandbox_config(
        resolved,
        probe,
        active_agent,
        &agent_dirs,
        opts.repos,
        &extra_exec,
        SessionPaths {
            proxy_port: proxy_port_for_profile,
            scratch_dir: scratch_path,
            playwright_socket_dir: playwright_socket_path,
            copilot_install_dir: opts.copilot_install_dir,
            electron_app_dir: opts.electron_app_dir,
        },
        keychain_substitute,
    );

    if let Some(line) = agent::antigravity_unmoved_plugins_warning(sandbox_config.persistence_skip)
    {
        ui::warn(&line);
    }
    if !opts.inspect_only {
        sandbox::ensure_runtime_state_dirs(&sandbox_config);
    } else if opts.live_probes {
        note_dirs_a_launch_creates(&sandbox_config, resolved.readonly_host_tool_paths);
    }
    let policy = sandbox::generate_policy(&sandbox_config);
    if resolved.gh_guard.enabled {
        // A relative value resolves against whatever cwd gh runs in: refuse
        // rather than skip the check.
        for var in ["GH_CONFIG_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME"] {
            if let Some(v) = std::env::var_os(var).filter(|v| !v.is_empty())
                && !Path::new(&v).is_absolute()
            {
                bail!(
                    "gh guard: {var}={} is a relative path. Set it to an absolute path, or unset it.",
                    Path::new(&v).display()
                );
            }
        }
        let dirs: Vec<PathBuf> = [
            cplt::sandbox::gh_config_dir(home_dir),
            cplt::sandbox::gh_data_dir(home_dir),
        ]
        .into_iter()
        .flatten()
        // The defaults under HOME are exempt only when HOME itself is in a
        // writable tree (a scratch HOME), where every launch would refuse.
        .filter(|d| {
            !((*d == home_dir.join(".config/gh") || *d == home_dir.join(".local/share/gh"))
                && cplt::check::writable_tree_on_path(&policy, home_dir, home_dir).is_some())
        })
        .collect();
        if let Some((dir, rule)) = cplt::check::gh_dir_writable(&policy, home_dir, &dirs) {
            bail!(
                "gh guard: gh's config or data dir {} is writable inside the sandbox (via {}). \
                 Point GH_CONFIG_DIR, XDG_CONFIG_HOME or XDG_DATA_HOME outside the \
                 project and other writable paths, or remove the write grant.",
                dir.display(),
                rule.display()
            );
        }
    }
    // The broker socket is added after this, so the policy it is judged by
    // is the session's own. Bound for `--print-profile` too.
    // Inspect-only runs start no broker (#1220): it binds a socket, sweeps
    // and creates host dirs. They plan with the socket path it would serve.
    let broker_planned = std::cell::Cell::new(false);
    let mcp_broker = opts.mcp.and_then(|found| {
        let mut found = cplt::mcp_broker::Detected {
            specs: found.specs.clone(),
            ..Default::default()
        };
        cplt::mcp_broker::drop_writable(&mut found, home_dir, |p| {
            cplt::check::writable_on_or_under(&policy, home_dir, p)
        });
        for r in &found.rejected {
            ui::warn(&r.line());
        }
        let log = cplt::mcp_broker::Log {
            level: resolved.proxy_log_level,
            file: resolved.proxy_log_file.clone(),
        };
        if found.specs.is_empty() {
            // #1091: with no specs, macOS still runs the broker for its host
            // opener alone, so OAuth links (an MCP gateway, `gh auth login
            // --web`) reach the browser without `lsopen`. Not with
            // `--allow-browser`, where the agent's own `open` already works
            // for every host, nor with `sandbox.mcp_broker = false`.
            if !cplt::mcp_broker::OPEN_URL_HOST_OPENER
                || !resolved.mcp_broker
                || resolved.allow_browser
            {
                return None;
            }
            // #1158: say why, as the branch with specs does; a silent off
            // left OAuth links going nowhere with nothing on screen.
            if let Some(p) = cplt::mcp_broker::opener_config_writable(&policy, home_dir) {
                ui::warn(&opener_writable_warning(&p));
                return None;
            }
            if opts.inspect_only {
                broker_planned.set(true);
                return None;
            }
            return cplt::mcp_broker::Broker::start(
                Vec::new(),
                home_dir,
                log,
                &resolved.allow_private_domains,
            )
            .inspect_err(|e| {
                ui::warn(&format!(
                    "Login links will not open in the browser: the host opener is unavailable: {e}."
                ));
            })
            .ok();
        }
        let mut refused = sandbox::mcp_broker_refusal(&sandbox_config, create_mask_placeholder);
        // A launch, not `--print-profile`: offer the host fix, then judge again.
        if refused.is_some()
            && !opts.inspect_only
            && let Some(p) = cplt::host_fix::launch_problem(&sandbox_config)
        {
            ui::warn(refused.as_deref().unwrap_or_default());
            let fixed = || sandbox::mcp_wrapper_error(&sandbox_config).is_none();
            if cplt::host_fix::offer(p, resolved.yes, false, Some(home_dir), &fixed) {
                refused = sandbox::mcp_broker_refusal(&sandbox_config, create_mask_placeholder);
            }
        }
        if let Some(why) = refused {
            ui::warn(&format!(
                "MCP broker off, {} left as configured: {why}.",
                found
                    .specs
                    .iter()
                    .map(|s| s.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            return None;
        }
        if opts.inspect_only {
            broker_planned.set(true);
            return None;
        }
        let broker = cplt::mcp_broker::Broker::start(
            found.specs,
            home_dir,
            log,
            &resolved.allow_private_domains,
        )
        .inspect_err(|e| ui::warn(&format!("MCP broker unavailable: {e}. Left as configured.")))
        .ok()?;
        if resolved.allow_browser {
            // `--allow-browser`: the system opener handles every host, as
            // before the shim existed; the broker stays for its MCP services.
            broker.disable_open_url();
        } else if cplt::mcp_broker::OPEN_URL_HOST_OPENER
            && broker.open_url_enabled()
            && let Some(p) = cplt::mcp_broker::opener_config_writable(&policy, home_dir)
        {
            broker.disable_open_url();
            ui::warn(&opener_writable_warning(&p));
        }
        Some(broker)
    });
    if !opts.inspect_only
        && cplt::mcp_broker::OPEN_URL_HOST_OPENER
        && mcp_broker
            .as_ref()
            .is_some_and(cplt::mcp_broker::Broker::open_url_enabled)
        && let Some(line) = opener_disclosure(resolved)
        && cplt::trust::first_disclosure(&probe.project_dir, &line)
    {
        // Printed under `--quiet` too: a teammate's list must not go unseen.
        ui::warn(&line);
    }
    let mcp_refusal = opts
        .mcp_probe
        .then(|| sandbox::mcp_broker_refusal(&sandbox_config, create_mask_placeholder))
        .flatten();
    let read_denies = sandbox::ReadDenies::from_config_for_current_os(&sandbox_config);
    // Here, not at each caller: the launch, `exec` and `check` all build their
    // policy through this function, and all three must say it.
    if proxy_handle.is_some() {
        // The same decision the proxy makes: `--observe-domains` and
        // `--allow-all-domains` leave the allowlist file unread.
        let use_allowed_file = resolve_domain_allowlist_decision(
            cli.observe_domains,
            resolved.allow_all_domains,
            resolved.default_allowlist,
        )
        .use_allowed_file;
        warn_agent_writable_list_files(resolved, use_allowed_file, &policy, home_dir);
    }
    sandbox_config.worktree_socket = worktree_broker
        .as_ref()
        .map(cplt::worktree_broker::Broker::socket);
    let planned_socket = broker_planned
        .get()
        .then(cplt::mcp_broker::Broker::planned_socket);
    sandbox_config.mcp_socket = mcp_broker
        .as_ref()
        .map(cplt::mcp_broker::Broker::socket)
        .or(planned_socket.as_deref());
    sandbox_config.restrict_oauth_bind = mcp_broker
        .as_ref()
        .is_some_and(cplt::mcp_broker::Broker::holds_oauth_port);
    sandbox_config.oauth_port_claimed = mcp_broker
        .as_ref()
        .is_some_and(cplt::mcp_broker::Broker::oauth_port_claimed);
    // Name the layer a broad allow.write came from; prepare() cannot (#1095).
    if !opts.inspect_only
        && let Some(line) =
            sandbox::state_ancestor_layers_warning(&resolved.allow_write_layers, &probe.home_dir)
    {
        sandbox::warn_state_exposed(&line);
    }
    // Path validation (SBPL injection checks on macOS) is handled internally by
    // prepare(), so callers don't need to know about backend-specific risks.
    let mut prepared = sandbox::prepare_with_pnpm_shadow(
        &sandbox_config,
        pnpm_shadow_path,
        opts.inspect_only,
        create_mask_placeholder,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    #[cfg(target_os = "linux")]
    if resolved.netns {
        prepared.check_netns().map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    #[cfg(target_os = "linux")]
    if opts.repos.worktree_root.is_some() && !opts.inspect_only && !prepared.uses_bubblewrap() {
        anyhow::bail!("{}", sandbox::worktrees_need_bwrap());
    }
    prepared.set_worktree_root(opts.repos.worktree_root);
    prepared.set_drop_user_env(&resolved.drop_user_env);
    // The shims only where `open_url` is served (#910).
    if let Some(b) = mcp_broker.as_ref().filter(|b| b.open_url_enabled()) {
        prepared.set_mcp_socket(b.socket(), b.open_url_hosts());
    }
    prepared.set_worktree_socket(
        worktree_broker
            .as_ref()
            .map(cplt::worktree_broker::Broker::socket),
    );

    Ok(AssembledSandbox {
        prepared,
        policy,
        read_denies,
        proxy_handle,
        scratch_guard,
        pnpm_shadow_guard,
        #[cfg(target_os = "macos")]
        playwright_socket_guard,
        worktree_broker,
        mcp_broker,
        mcp_refusal,
    })
}

/// Build the resolved Shell sandbox, shared by `cplt exec` and `cplt check` so
/// their probes run under byte-for-byte the same policy as each other — and, via
/// [`assemble_sandbox`], as the agent launch.
/// The inputs to a `SandboxConfig` that exist only once a session is being
/// set up. `cplt doctor` builds the policy with all of them absent.
#[derive(Default)]
struct SessionPaths<'a> {
    proxy_port: Option<u16>,
    scratch_dir: Option<&'a Path>,
    playwright_socket_dir: Option<&'a Path>,
    copilot_install_dir: Option<&'a Path>,
    electron_app_dir: Option<&'a Path>,
}

/// The one place a `SandboxConfig` is assembled from the resolved config and
/// the host probe. The launch, `exec`, `check` and `doctor` all go through it,
/// so a new input reaches every surface or none (#447).
/// The repositories named with `--repo-dir` / `sandbox.repo_dirs`, already
/// validated, together with their resolved gitdirs.
///
/// One value rather than two arguments because the halves must never diverge:
/// a root granted without its gitdir is a linked worktree whose `git` fails
/// with `not a git repository`. They are project-grade roots in the sandbox
/// policy, so this has to reach every surface that builds one — the launch,
/// `exec`, `check` and `doctor` — or a surface answers from fewer inputs than
/// the launch (#447).
#[derive(Clone, Copy, Default)]
struct NamedRepos<'a> {
    dirs: &'a [PathBuf],
    git_dirs: &'a [PathBuf],
    /// The same set as the startup summary renders it, with each repository's
    /// `owner/name` and what its grant is. Carried here so the agent-facing
    /// brief and the operator-facing summary cannot describe different scopes.
    rows: &'a [config::RepoSummaryRow],
    /// The managed worktree root (#531), also present in `dirs`. Carried
    /// separately so the brief can name it without it posing as a repository.
    worktree_root: Option<&'a Path>,
}

impl<'a> NamedRepos<'a> {
    fn new(
        dirs: &'a [PathBuf],
        git_dirs: &'a [PathBuf],
        rows: &'a [config::RepoSummaryRow],
        worktree_root: Option<&'a Path>,
    ) -> Self {
        Self {
            dirs,
            git_dirs,
            rows,
            worktree_root,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_sandbox_config<'a>(
    resolved: &'a config::Resolved,
    probe: &'a HostProbe,
    agent: agent::Agent,
    agent_dirs: &'a [agent::AgentDir],
    repos: NamedRepos<'a>,
    extra_exec: &'a [PathBuf],
    session: SessionPaths<'a>,
    keychain_substitute: Option<agent::KeychainSubstitute>,
) -> sandbox::SandboxConfig<'a> {
    sandbox::SandboxConfig {
        project_dir: probe.project_dir.as_path(),
        home_dir: probe.home_dir.as_path(),
        extra_read: &resolved.allow_read,
        extra_write: &resolved.allow_write,
        extra_exec,
        extra_socket: &resolved.allow_socket,
        extra_deny: &resolved.deny_paths,
        named_roots: repos.dirs,
        named_root_git_dirs: repos.git_dirs,
        managed_worktree_root: repos.worktree_root,
        worktree_socket: None,
        mcp_socket: None,
        restrict_oauth_bind: false,
        oauth_port_claimed: false,
        existing_home_tool_dirs: Some(&probe.existing_home_tool_dirs),
        existing_app_dirs: Some(&probe.existing_app_dirs),
        extra_ports: &resolved.allow_ports,
        localhost_ports: &resolved.allow_localhost,
        proxy_port: session.proxy_port,
        proxy_forced: resolved.proxy_forced,
        allow_env_files: resolved.allow_env_files,
        allow_localhost_any: resolved.allow_localhost_any,
        scratch_dir: session.scratch_dir,
        playwright_socket_dir: session.playwright_socket_dir,
        allow_tmp_exec: resolved.allow_tmp_exec,
        copilot_install_dir: session.copilot_install_dir,
        copilot_cache_env: &sandbox::process_env,
        java_home: probe.java_home.as_deref(),
        dotnet_root: probe.dotnet_root.as_deref(),
        git_hooks_path: probe.git_hooks_path.as_deref(),
        repo_hooks_dirs: &probe.repo_hooks_dirs,
        repo_hooks_unreadable: &probe.repo_hooks_unreadable,
        git_common_dir: probe.git_common_dir.as_deref(),
        root_agents_md: probe.root_agents_md.as_deref(),
        allow_gpg_signing: resolved.allow_gpg_signing,
        deny_clipboard: resolved.deny_clipboard,
        deny_dns: resolved.deny_dns && resolved.proxy_forced,
        netns: resolved.netns,
        deny_nested_git: resolved.deny_nested_git,
        readonly_host_tool_paths: resolved.readonly_host_tool_paths,
        refuse_cache_exec_links: resolved.refuse_cache_exec_links,
        refuse_unenforced: resolved.refuse_unenforced,
        proxy_enabled: resolved.with_proxy,
        deny_key_files_by_extension: resolved.deny_key_files_by_extension,
        strict_macos_reads: resolved.strict_macos_reads,
        protect_pnpm_config: resolved.protect_pnpm_config,
        deny_copilot_dir_exec: resolved.deny_copilot_dir_exec,
        allow_copilot_host_persistence: resolved.allow_copilot_host_persistence,
        persistence_skip: if agent == agent::Agent::Antigravity {
            agent::antigravity_persistence_skip(&probe.home_dir)
        } else {
            &[]
        },
        mask_missing_deny_paths: resolved.mask_missing_deny_paths,
        allow_jvm_attach: resolved.allow_jvm_attach,
        allow_msbuild: resolved.allow_msbuild,
        allow_docker: resolved.allow_docker,
        allow_rootless_docker: resolved.allow_rootless_docker,
        electron_app_dir: session.electron_app_dir,
        agent,
        agent_dirs,
        allow_cache_exec: &resolved.allow_cache_exec,
        allow_cache_exec_any: resolved.allow_cache_exec_any,
        allow_browser: resolved.allow_browser,
        keychain_substitute,
        use_bubblewrap: resolved.use_bubblewrap,
        allow_git_config_write: resolved.allow_git_config_write,
    }
}

/// `cplt check` writes nothing to the host, so it cannot create the dirs a
/// launch creates before it grants them. Its probes then run without those
/// grants: say so instead of reporting a policy no launch builds (#1227).
fn note_dirs_a_launch_creates(config: &sandbox::SandboxConfig, readonly_host_tool_paths: bool) {
    let mut missing = sandbox::missing_split_tool_dirs(config.home_dir, readonly_host_tool_paths);
    missing.extend(sandbox::missing_runtime_state_dirs(config));
    if let Some(msg) = dirs_a_launch_creates_message(&missing) {
        ui::info(&msg);
    }
}

fn dirs_a_launch_creates_message(missing: &[PathBuf]) -> Option<String> {
    if missing.is_empty() {
        return None;
    }
    let list: Vec<String> = missing
        .iter()
        .map(|p| format!("  {}", p.display()))
        .collect();
    Some(format!(
        "these dirs do not exist yet, so check probes without their grants; \
         a launch creates and grants them:\n{}",
        list.join("\n")
    ))
}

fn prepare_shell_sandbox(
    cli: &Cli,
    resolved: &mut config::Resolved,
    config_path: Option<&PathBuf>,
    home_dir: &Path,
    project_dir: &Path,
    repos: NamedRepos<'_>,
) -> anyhow::Result<AssembledSandbox> {
    let mut probe = HostProbe::probe(resolved, home_dir, project_dir, repos.dirs);
    // Like `exec`, `check` never writes the managed block, so it probes
    // without the root AGENTS.md read (#252).
    probe.root_agents_md = None;
    assemble_sandbox(
        cli,
        resolved,
        config_path,
        &probe,
        AssemblyOptions {
            agent: agent::Agent::Shell,
            repos,
            // shell/check have no agent install dir to grant special access to
            copilot_install_dir: None,
            electron_app_dir: None,
            pnpm_candidate: None,
            launch_dir: None,
            // `cplt check` only reports on the policy.
            inspect_only: true,
            live_probes: true,
            opencode_v2: false,
            mcp: None,
            mcp_probe: false,
        },
    )
}

/// What the audited session needs from either launch path.
struct AuditedSession<'a> {
    cli: &'a Cli,
    resolved: &'a config::Resolved,
    prepared: &'a sandbox::PreparedSandbox,
    project_dir: &'a Path,
    home_dir: &'a Path,
    repo_paths: &'a [PathBuf],
    repo_hooks_dirs: &'a [PathBuf],
    launch_dir: &'a Path,
    worktree_root: Option<&'a Path>,
    scratch_guard: Option<&'a scratch::ScratchDir>,
    mcp_broker: Option<&'a cplt::mcp_broker::Broker>,
    exec_bin: &'a Path,
    exec_args: &'a [String],
}

/// Run the sandboxed command inside the post-session audit lifecycle: denial
/// stream, audit baseline and report, and the post-session warnings.
///
/// One helper for `run()` and `cplt exec` (#1199): the copies drifted, and
/// exec accepted `--show-denials` and did nothing with it. `agent_post` runs
/// the agent-specific steps at their place in the warning order; it gets the
/// audit mode and whether the post-session probe settled.
fn run_audited_session(
    s: &AuditedSession<'_>,
    proxy_handle: Option<proxy::ProxyHandle>,
    print_banner: &dyn Fn(),
    agent_post: impl FnOnce(audit::AuditMode, bool),
) -> u8 {
    let (cli, resolved) = (s.cli, s.resolved);
    let disabled_categories = resolved.disabled_hardening_categories();

    // --show-denials: stream sandbox denial logs in the background.
    let denial_proc = if cli.show_denials {
        start_denial_stream()
    } else {
        None
    };

    // The audit is on by default and suppressed by --no-audit or --quiet. The
    // baseline is captured just before exec and the report printed just after,
    // both in the parent (outside the sandbox) — see audit::run.
    let audit_enabled = resolved.audit && !resolved.quiet;
    let routing = network_routing_fact(resolved);
    let needs_snapshot = audit_enabled || cli.observe_domains;
    let mut observe_domains_output = if cli.observe_domains {
        cli.observe_domains_out
            .as_deref()
            .map(PinnedObserveDomainsOutput::open)
    } else {
        None
    };
    let mut proxy_handle = proxy_handle;
    s.prepared.create_placeholder_dirs();
    let managed_guard = s.prepared.guard_managed();
    // For every agent and `cplt exec`: a write grant or the project can cover
    // the file, or the file it links to.
    let antigravity_before = agent::AntigravityCommands::read(s.home_dir);
    let mut hook_roots = vec![s.project_dir];
    hook_roots.extend(
        s.repo_paths
            .iter()
            .chain(&resolved.allow_write)
            .map(PathBuf::as_path),
    );
    let linked_hooks = cplt::linked_hooks::LinkedHooks::capture(
        &hook_roots,
        s.repo_hooks_dirs,
        &s.prepared.emitted_write_roots(),
    );
    let audit_mode = audit::AuditMode::for_run(audit_enabled, cli.observe_domains);
    let (exit_code, snapshot, settled) = audit::run(
        s.project_dir,
        &resolved.allow_write,
        &resolved.allow_write_state,
        s.repo_paths,
        audit_mode,
        &routing,
        || {
            sandbox::exec_sandboxed(
                s.prepared,
                s.exec_bin,
                s.exec_args,
                s.launch_dir,
                s.repo_paths,
                &resolved.pass_env,
                resolved.inherit_env,
                &disabled_categories,
                &resolved.deny_env,
                &resolved.gh_guard,
                &resolved.git_guard,
                resolved.quiet,
                print_banner,
            )
        },
        || {
            proxy_handle.take().and_then(|handle| {
                if needs_snapshot {
                    Some(handle.finalize_snapshot(audit::SNAPSHOT_DRAIN_BUDGET))
                } else {
                    handle.shutdown();
                    None
                }
            })
        },
    );
    if let Some(guard) = managed_guard {
        if let Some(line) = guard.finish() {
            ui::warn_id("warn.managed-guard", &line);
        }
        // Only a probe that ran can say the tree is still alive (#1126).
        if needs_snapshot && !settled {
            ui::warn_id("warn.managed-unsettled", config::UNSETTLED_MANAGED_WARNING);
        }
    }
    if let Some(line) = antigravity_before.notice(&agent::AntigravityCommands::read(s.home_dir)) {
        ui::warn_id("warn.antigravity-command", &line);
    }
    for line in linked_hooks.notices() {
        ui::warn_id("warn.linked-hook-changed", &line);
    }
    agent_post(audit_mode, settled);
    if resolved.git_guard.enabled
        && !resolved.quiet
        && let Some(scratch) = s.scratch_guard.map(cplt::scratch::ScratchDir::path)
    {
        cplt::upstream::apply(
            scratch,
            s.project_dir,
            s.repo_paths,
            &resolved.git_guard,
            settled,
        );
    }
    if let Some(broker) = s.mcp_broker {
        // #1091: every host-opener decision, whatever the log level.
        let opens = broker.open_url_records();
        if !opens.is_empty() {
            ui::info(&format!("host opener: {}", opens.join("; ")));
        }
    }
    warn_worktrees_not_audited(
        audit_enabled,
        s.worktree_root,
        s.home_dir,
        s.project_dir,
        resolved.worktree_walk_max_dirs,
    );

    if cli.observe_domains
        && let Some(snapshot) = snapshot.as_ref()
    {
        emit_observed_domains(snapshot, observe_domains_output.as_mut());
    }
    if let Some(mut child) = denial_proc {
        let _ = child.kill();
        let _ = child.wait();
    }
    exit_code
}

/// Run an arbitrary command inside the sandbox (`cplt exec -- <cmd> [args]`).
///
/// Reuses the Agent::Shell sandbox policy. Defaults to quiet+yes so it is
/// clean for scripting and shell aliases. Pass --no-quiet to show the summary.
fn run_exec_command(
    cli: &Cli,
    shell_cmd: Option<String>,
    cmd: Vec<String>,
) -> anyhow::Result<ExitCode> {
    // Platform check
    if cfg!(not(any(target_os = "macos", target_os = "linux"))) {
        bail!("cplt exec requires macOS or Linux");
    }

    // Recursion guard: block nested exec inside an existing sandbox.
    if std::env::var("__CPLT_WRAPPED").is_ok() {
        bail!(
            "cplt exec: already inside a cplt sandbox (recursion detected). \
             Run this command outside the sandbox."
        );
    }

    // Usage error up front. The binary itself is resolved further down, after
    // the sandbox is assembled — see there — but an empty command must not
    // first cost a full config resolve and sandbox build.
    if shell_cmd.is_none() && cmd.is_empty() {
        bail!(
            "cplt exec: no command given.\n\
             Usage: cplt exec -- <cmd> [args...]\n\
             Or:    cplt exec -c \"cmd && cmd\""
        );
    }

    if !cli.print_profile {
        sandbox::install_signal_forwarding();
    }

    let requested_path = if shell_cmd.is_none() {
        Some(locate_exec_binary(&cmd[0])?)
    } else {
        None
    };
    let requested_binary = requested_path
        .as_deref()
        .map(canonical_exec_binary)
        .transpose()?;
    let pnpm_candidate = exec_pnpm_candidate(
        cmd.first().map_or("", String::as_str),
        requested_binary.as_deref(),
    );

    // Resolve config, paths, project dir — same pipeline as the main agent launch
    let ResolvedContext {
        mut resolved,
        config_path,
        has_local_config: _,
        home_dir,
        project_dir,
        repo_roots,
        worktree_root,
        unapproved_proposals,
        lapsed_keys: _,
        repo_trusted: _,
        configured_quiet: _,
        // active_agent from resolve_context is ignored — exec always uses Shell
        active_agent: _,
        launch_dir: _,
    } = resolve_context(cli, false)?;
    cplt::supervisor::checkpoint()?;

    let repo_paths: Vec<PathBuf> = repo_roots.iter().map(|r| r.dir.clone()).collect();
    let repo_git_dirs = sandbox::named_root_git_dirs(&repo_paths).map_err(anyhow::Error::msg)?;
    let policy_roots = policy_roots(&repo_paths, worktree_root.as_deref());
    let launch_dir = exec_launch_dir(
        std::env::current_dir().and_then(std::fs::canonicalize).ok(),
        &project_dir,
        &policy_roots,
        &resolved.deny_paths,
    );
    // Built once: the brief, the startup summary and `doctor` must not each
    // resolve the identities separately and risk disagreeing.
    let repo_rows = repo_summary_rows(&project_dir, &repo_roots);

    // exec defaults to quiet+yes (scripting UX). User can override with --no-quiet / --no-yes.
    if !cli.no_quiet {
        resolved.quiet = true;
    }
    if !cli.no_yes {
        resolved.yes = true;
    }

    // Warn about dangerous flags even in quiet mode — exec defaults to quiet,
    // so these warnings would otherwise be silently swallowed. The main agent
    // flow only warns inside print_summary (shown when !quiet), but for exec
    // the user never explicitly chose quiet mode, so we must warn here.
    if resolved.inherit_env {
        ui::warn(
            "exec: --inherit-env is active, so cplt passes every env var, credentials included, to the sandbox",
        );
    }
    if resolved.allow_docker {
        ui::warn(
            "exec: --allow-docker is active, so container volume mounts bypass sandbox filesystem restrictions",
        );
    } else if resolved.allow_rootless_docker {
        ui::warn(
            "exec: --allow-rootless-docker is active, so rootless container volume mounts bypass sandbox filesystem restrictions",
        );
    }
    if resolved.allow_tmp_exec {
        ui::warn("exec: --allow-tmp-exec is active, so code in /tmp can run");
    }

    // Always use the Shell sandbox policy
    let active_agent = agent::Agent::Shell;

    // ...but say so when the operator asked for something else. The profiles
    // genuinely differ — Shell has no Keychain grant, so `gh` finds no token,
    // while copilot, claude, antigravity and goose do — so someone running
    // `--agent copilot exec` to find out what Copilot may do gets a truthful
    // answer about a different sandbox. Dropping the flag in silence cost a
    // real debugging session (#411).
    if let Some(requested) = cli.agent.as_deref()
        && !requested.eq_ignore_ascii_case("shell")
    {
        ui::warn(&format!(
            "exec: --agent {requested} is ignored. `cplt exec` always builds the Shell \
             profile, which grants less (no Keychain, so `gh` finds no token here). To \
             probe what {requested} may do, run `cplt --agent {requested} check`."
        ));
    }

    // Shell, not the agent `resolve_context` detected: exec builds the Shell
    // profile, so a warning about another agent's directories would name an
    // effect this session cannot have (#343).
    warn_exec_tool_dir_shadowing(&resolved, &home_dir, active_agent);
    warn_write_granted_repos(&resolved, &project_dir, &repo_paths);
    warn_repo_under_no_exec_cache(&resolved, &home_dir, &project_dir, &repo_paths);
    warn_inject_token_without_guard(&resolved);

    // Build the resolved Shell sandbox (discovery → proxy → prepare). Shared
    // with `cplt check`, which runs its probes under the identical policy.
    let repo_hooks_dirs;
    #[allow(unused_mut)] // Only macOS adds the broker's final staging pins.
    let AssembledSandbox {
        mut prepared,
        policy,
        read_denies,
        proxy_handle,
        scratch_guard,
        pnpm_shadow_guard,
        #[cfg(target_os = "macos")]
            playwright_socket_guard: _playwright_socket_guard,
        mut worktree_broker,
        // Held until the child exits: it serves the host opener (#1091).
        mcp_broker,
        mcp_refusal: _,
    } = {
        if !cli.print_profile {
            cplt::sandbox::ensure_split_tool_dirs(&home_dir, resolved.readonly_host_tool_paths);
        }
        let mut probe = HostProbe::probe(&mut resolved, &home_dir, &project_dir, &repo_paths);
        // `exec` never writes the managed block, so it gets no read on a root
        // AGENTS.md cplt did not write (#252).
        repo_hooks_dirs = probe.repo_hooks_dirs.clone();
        probe.root_agents_md = None;
        assemble_sandbox(
            cli,
            &mut resolved,
            config_path.as_ref(),
            &probe,
            AssemblyOptions {
                agent: agent::Agent::Shell,
                repos: NamedRepos::new(
                    &policy_roots,
                    &repo_git_dirs,
                    &repo_rows,
                    worktree_root.as_deref(),
                ),
                copilot_install_dir: None,
                electron_app_dir: None,
                pnpm_candidate,
                launch_dir: Some(&launch_dir),
                inspect_only: cli.print_profile,
                live_probes: false,
                opencode_v2: false,
                // No MCP discovery for `exec`; an empty set still starts the
                // host opener on macOS (#1091).
                mcp: Some(&cplt::mcp_broker::Detected::default()),
                mcp_probe: false,
            },
        )?
    };

    // Resolve the binary and args to pass to the sandbox.
    //
    // Deliberately after the sandbox is assembled: the guard shims live in the
    // scratch bin dir this assembly creates, and a bare `git`/`gh` has to
    // resolve to the shim rather than to the real binary on the parent PATH
    // (see `redirect_to_guard_shim`).
    let (exec_bin, exec_args): (PathBuf, Vec<String>) = if let Some(ref shell_c) = shell_cmd {
        // -c mode: use the same shell as --agent shell for consistent behaviour.
        // Agent::Shell.resolve_binary() validates $SHELL exists and falls back to
        // /bin/zsh (macOS) or /bin/bash (Linux) — same fallbacks as the interactive shell.
        let shell = agent::Agent::Shell
            .resolve_binary()
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        (shell, vec!["-c".to_string(), shell_c.clone()])
    } else {
        let canonical = requested_binary.expect("non-shell exec resolved before sandbox assembly");
        let bin = redirect_to_guard_shim(
            &cmd[0],
            canonical.clone(),
            scratch_guard.as_ref().map(cplt::scratch::ScratchDir::path),
            resolved.gh_guard.enabled,
            resolved.git_guard.enabled,
        );
        let bin = pnpm_shadow_guard
            .as_ref()
            .and_then(|shadow| shadow.binary_for(&cmd[0], &bin))
            .unwrap_or(bin);
        // A bare `open` resolves to an absolute path, so the PATH-prepended
        // URL shim never sees it; name the shim directly (#1091).
        let bin = match prepared.open_url_shim_dir() {
            Some(dir) if cplt::mcp_broker::OPEN_URL_SHIMS.contains(&cmd[0].as_str()) => {
                dir.join(&cmd[0])
            }
            _ => bin,
        };
        // Only the binary the user named: a guard shim or pnpm shadow is
        // cplt's own file and is run by the path cplt chose for it.
        let bin = match requested_path.as_deref() {
            Some(found) if bin == canonical => {
                exec_invocation_path(found, bin, &policy, &read_denies)
            }
            _ => bin,
        };
        (bin, cmd[1..].to_vec())
    };

    // Linux only, as in `doctor`: there the LandlockPolicy is the enforcement.
    // On macOS it models the SBPL profile without the Homebrew exec grants, so
    // a mise shim run through its link (#640) would be reported as failing
    // while the real sandbox runs it.
    if cfg!(target_os = "linux") {
        warn_shim_target_without_exec(&policy, &exec_bin);
    }
    // After `prepare` validated the state dir (#1314); see the agent path.
    flush_notices(&home_dir, &project_dir, !cli.print_profile);

    if cli.print_profile {
        println!("{}", sandbox::describe(&prepared));
        return Ok(ExitCode::SUCCESS);
    }

    cplt::supervisor::checkpoint()?;
    if cplt::supervisor::active() {
        validate_session_summary(&resolved, &policy, &prepared, &home_dir)?;
    }
    // Preflight: verify the sandbox mechanism works on this system.
    // Respects --no-validate (same as the main agent flow).
    arm_worktree_broker(&mut worktree_broker, &mut prepared)?;
    if !resolved.no_validate {
        match sandbox::preflight(&prepared) {
            Ok(()) => {}
            Err(e) => bail!("Sandbox validation failed: {e}"),
        }
    }
    cplt::supervisor::checkpoint()?;

    if !resolved.quiet {
        note_forced_proxy(&home_dir, &project_dir, resolved.proxy_forced);
    }
    // Summary (only shown with --no-quiet)
    let confirm = (!resolved.quiet).then(|| {
        resolved.print_summary(
            &project_dir,
            &home_dir,
            active_agent,
            prepared.keychain_substitute(),
            &repo_rows,
            worktree_root.as_deref(),
            cli.verbose
                || cli.print_profile
                || prompt_forced(resolved.yes, !unapproved_proposals.is_empty() || cli.no_yes),
            has_tty(),
        )
    });
    confirm_launch(
        &resolved,
        confirm.as_ref(),
        !unapproved_proposals.is_empty() || cli.no_yes,
        &home_dir,
        &project_dir,
        active_agent,
    )?;

    // Same audited session as the agent launch (#1199). In exec mode quiet
    // defaults on (scripting UX), so the audit is off unless the user passes
    // --no-quiet.
    cplt::supervisor::checkpoint()?;
    let exit_code = run_audited_session(
        &AuditedSession {
            cli,
            resolved: &resolved,
            prepared: &prepared,
            project_dir: &project_dir,
            home_dir: &home_dir,
            repo_paths: &repo_paths,
            repo_hooks_dirs: &repo_hooks_dirs,
            launch_dir: &launch_dir,
            worktree_root: worktree_root.as_deref(),
            scratch_guard: scratch_guard.as_ref(),
            mcp_broker: mcp_broker.as_ref(),
            exec_bin: &exec_bin,
            exec_args: &exec_args,
        },
        proxy_handle,
        &|| {},
        |_, _| {},
    );

    if cplt::supervisor::active() {
        cplt::session_summary::supervised_launch_result(exit_code);
    }
    Ok(ExitCode::from(exit_code))
}

// ── cplt check ─────────────────────────────────────────────────────────────

/// The canonical CLI/config name for a preset (inverse of `Preset::from_name`).
fn preset_label(p: config::Preset) -> &'static str {
    match p {
        config::Preset::Strict => "strict",
        config::Preset::Standard => "standard",
        config::Preset::Permissive => "permissive",
        config::Preset::FullTrust => "full-trust",
    }
}

/// Sentinel exit code meaning "the sandbox probe could not even be spawned".
/// Distinct from any code a probe script itself returns.
const PROBE_SPAWN_FAILED: u8 = 200;

/// Wrap a string as a single-quoted shell literal (safe for arbitrary paths).
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn is_terminal_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Quote a shell argument for terminal hints without emitting raw control or
/// formatting characters. Falls back to POSIX `$'...'` ANSI-C quoting when
/// control/bidi characters are present so pasting in bash/zsh/POSIX.1-2024 sh
/// reconstructs the exact original argument.
fn sh_quote_terminal(s: &str) -> String {
    if !s.chars().any(is_terminal_unsafe_char) {
        return sh_quote(s);
    }
    let mut out = String::with_capacity(s.len() + 4);
    out.push_str("$'");
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if is_terminal_unsafe_char(c) => {
                let mut buf = [0u8; 4];
                for b in c.encode_utf8(&mut buf).as_bytes() {
                    use std::fmt::Write as _;
                    let _ = write!(out, "\\x{b:02x}");
                }
            }
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// Run a hermetic shell probe inside the resolved sandbox and return its exit
/// code, or the supervisor's exit code if a stop cancels the check.
fn probe_shell(
    prepared: &sandbox::PreparedSandbox,
    resolved: &config::Resolved,
    disabled: &[sandbox::HardeningCategory],
    script: &str,
) -> Result<u8, u8> {
    // `/bin/sh`, never `$SHELL`: the probes are POSIX shell, and a user whose
    // login shell is fish gets a syntax error instead of a verdict — `f=...`
    // is not an assignment there, so the write probe exits non-zero and check
    // reports the sandbox as not enforcing (#488).
    let shell = PathBuf::from("/bin/sh");
    // A missing `/bin/sh` is a probe that could not run, not a denial. Without
    // this the spawn failure decodes as BLOCKED and `check` reports the sandbox
    // as not enforcing for a reason that has nothing to do with the sandbox.
    if !shell.exists() {
        return Ok(PROBE_SPAWN_FAILED);
    }
    let args = vec!["-c".to_string(), script.to_string()];
    let code = sandbox::exec_sandboxed(
        prepared,
        &shell,
        &args,
        prepared.project_dir(),
        &[],
        &resolved.pass_env,
        resolved.inherit_env,
        disabled,
        &resolved.deny_env,
        &resolved.gh_guard,
        &resolved.git_guard,
        resolved.quiet,
        &|| {},
    );
    sandbox::stop_exit_code().map_or(Ok(code), Err)
}

/// Interpret a read/write probe exit code as a [`check::Decision`].
fn decode_fs_probe(code: u8) -> check::Decision {
    match code {
        0 => check::Decision::Allowed,
        PROBE_SPAWN_FAILED => check::Decision::Inconclusive,
        _ => check::Decision::Blocked,
    }
}

/// Probe read access to `path` inside the sandbox (opens for read, reads
/// nothing). Works for files and directories; a missing path is
/// [`check::Decision::Inconclusive`].
fn probe_read(
    prepared: &sandbox::PreparedSandbox,
    resolved: &config::Resolved,
    disabled: &[sandbox::HardeningCategory],
    path: &Path,
) -> Result<check::Decision, u8> {
    // A missing path fails the open with ENOENT, which the exit code cannot
    // tell apart from a sandbox denial (#621).
    // Only a definite "missing": an unreadable ancestor is for the probe to judge.
    if matches!(path.try_exists(), Ok(false)) {
        return Ok(check::Decision::Inconclusive);
    }
    let script = format!(
        "exec >/dev/null 2>&1; : < {}",
        sh_quote(&path.to_string_lossy())
    );
    probe_shell(prepared, resolved, disabled, &script).map(decode_fs_probe)
}

/// Probe write access to `path` inside the sandbox without mutating user state.
///
/// - Directory: create and immediately remove a uniquely-named probe file.
/// - Existing file: append-open (no bytes written; content-preserving).
/// - Missing file: reported [`check::Decision::Inconclusive`] (creating it would
///   mutate state).
fn probe_write(
    prepared: &sandbox::PreparedSandbox,
    resolved: &config::Resolved,
    disabled: &[sandbox::HardeningCategory],
    path: &Path,
) -> Result<check::Decision, u8> {
    let q = sh_quote(&path.to_string_lossy());
    let script = if path.is_dir() {
        format!("exec >/dev/null 2>&1; f={q}/.cplt-check-write.$$; : > \"$f\" && rm -f \"$f\"")
    } else if path.exists() {
        // Append-open an existing file: opens for write, writes nothing.
        format!("exec >/dev/null 2>&1; : >> {q}")
    } else {
        return Ok(check::Decision::Inconclusive);
    };
    probe_shell(prepared, resolved, disabled, &script).map(decode_fs_probe)
}

/// Probe whether a binary staged in a writable-but-non-executable location can
/// be executed (binary-drop prevention). Stages in `~/.cache` — writable on both
/// platforms yet deliberately non-executable, the canonical binary-drop vector
/// (the scratch dir / `$TMPDIR` is intentionally executable for real tooling, so
/// it is NOT the right target). Distinguishes a staging failure (inconclusive)
/// from an actual exec denial (blocked).
fn probe_tmp_exec(
    prepared: &sandbox::PreparedSandbox,
    resolved: &config::Resolved,
    disabled: &[sandbox::HardeningCategory],
) -> Result<(check::Decision, Option<String>), u8> {
    let script = "\
exec >/dev/null 2>&1
d=\"$HOME/.cache\"
mkdir -p \"$d\" || exit 90
f=\"$d/.cplt-check-exec.$$\"
printf '#!/bin/sh\\nexit 0\\n' > \"$f\" || exit 90
chmod +x \"$f\" || { rm -f \"$f\"; exit 91; }
\"$f\"
r=$?
rm -f \"$f\"
exit $r";
    Ok(match probe_shell(prepared, resolved, disabled, script)? {
        0 => (check::Decision::Allowed, None),
        90 | 91 => (
            check::Decision::Inconclusive,
            Some("could not stage the probe binary".to_string()),
        ),
        PROBE_SPAWN_FAILED => (
            check::Decision::Inconclusive,
            Some("sandbox probe could not be spawned".to_string()),
        ),
        _ => (check::Decision::Blocked, None),
    })
}

/// Credential paths the "read is blocked" probe may pick, in preference order.
/// Each must be a `DENIED_FILES` entry or lie inside a `DENIED_DOTFILES`
/// directory, so both backends deny it. `~/.config/gh/hosts.yml` is not here:
/// it is granted read-only (`HOME_CONFIG_FILES`) so `gh auth token` works.
const PROTECTED_READ_CANDIDATES: &[&str] = &[
    ".ssh/id_rsa",
    ".ssh/id_ed25519",
    ".ssh",
    ".aws/credentials",
    ".aws",
    ".netrc",
    ".gnupg",
];

/// Pick a known-protected credential path that exists on this host, for the
/// enforcement battery's "read is blocked" demonstration. Falls back to the
/// home directory root (always present and never listable in the sandbox).
fn pick_protected_read(home: &Path) -> (PathBuf, String) {
    for c in PROTECTED_READ_CANDIDATES {
        let p = home.join(c);
        if p.exists() {
            return (p, format!("read ~/{c}"));
        }
    }
    (home.to_path_buf(), "read $HOME (root)".to_string())
}

/// Build the effective CONNECT policy snapshot from resolved config — the same
/// merge `start_proxy_if_enabled` performs, so `classify_connect` sees exactly
/// what the live proxy would enforce.
fn build_net_policy(
    resolved: &config::Resolved,
    agent: agent::Agent,
) -> Result<proxy::NetPolicy, String> {
    // `check` has no --observe-domains, so only --allow-all-domains applies.
    let decision = resolve_domain_allowlist_decision(
        false,
        resolved.allow_all_domains,
        resolved.default_allowlist,
    );
    // Built by `DomainPolicy::build`, the constructor the live proxy uses, so
    // the allowlist merge, the file parser and the `allowlist_active` intent
    // bit are the proxy's own. The one difference is where subscription
    // domains come from: check reads the last-good on-disk cache and never
    // triggers a network refresh.
    let now = std::time::Instant::now();
    let spec = proxy::PolicySpec {
        blocked_file: resolved.blocked_domains.clone(),
        subscription_blocklist: subscriptions::load_cached_domains(&resolved.proxy_subscriptions),
        allowed_ports: resolved.allow_ports.clone(),
        allow_localhost_ports: resolved.allow_localhost.clone(),
        allow_localhost_any: resolved.allow_localhost_any,
        // The live proxy's private-domain union (config + CLI + repo), which
        // `resolved.allow_private_domains` already holds, so check's post-DNS
        // resolved-IP guard waives exactly the hosts the live proxy does.
        config_private_domains: resolved.allow_private_domains.clone(),
        ..allowlist_spec(resolved, agent, &decision)
    };
    Ok(proxy::DomainPolicy::build(spec, now)?.net_policy(now))
}

/// Split a `host[:port]` target into `(host, port)` (default 443).
fn split_host_port(target: &str) -> (String, u16) {
    // IPv6 literal in brackets, optional :port after the closing bracket.
    if let Some(stripped) = target.strip_prefix('[')
        && let Some(end) = stripped.find(']')
    {
        let host = &stripped[..end];
        let rest = &stripped[end + 1..];
        let port = rest
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(443);
        return (host.to_string(), port);
    }
    match target.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
            (h.to_string(), p.parse().unwrap_or(443))
        }
        _ => (target.to_string(), 443),
    }
}

/// Best-effort outbound reachability check (cplt runs outside the sandbox).
/// Only used for an ALLOWED target to confirm "cplt is not blocking this";
/// never affects the decision.
fn probe_reachable(
    net_policy: &proxy::NetPolicy,
    host: &str,
    port: u16,
    (upstream, no_proxy): (Option<&proxy::UpstreamProxy>, &[String]),
) -> String {
    let budget = std::time::Duration::from_secs(4);
    match proxy::probe_dial(net_policy, host, port, upstream, no_proxy, budget) {
        Ok(sa) => format!("reachable, connected to {sa} then closed"),
        Err((hint, _)) => format!(
            "policy allows it, but the connection failed: {}",
            hint.trim_start_matches("[cplt] ")
        ),
    }
}

fn run_check_command(
    cli: &Cli,
    target: Option<CheckTarget>,
    json: bool,
) -> anyhow::Result<ExitCode> {
    if cfg!(not(any(target_os = "macos", target_os = "linux"))) {
        bail!("cplt check requires macOS or Linux");
    }
    if std::env::var("__CPLT_WRAPPED").is_ok() {
        bail!(
            "cplt check: already inside a cplt sandbox (recursion detected). \
             Run this command outside the sandbox."
        );
    }

    let ResolvedContext {
        mut resolved,
        config_path,
        has_local_config: _,
        home_dir,
        project_dir,
        repo_roots,
        worktree_root,
        active_agent,
        unapproved_proposals: _,
        lapsed_keys: _,
        repo_trusted: _,
        configured_quiet: _,
        launch_dir: _,
    } = resolve_context(cli, true)?;
    // The named roots, which `ExecContext::for_launch` turns into the gh scope
    // set. `check exec gh …` reported a named repository as outside the startup
    // scope while the launch allowed it, because these were discarded here with
    // `let _ = &repo_roots` (#447).
    let named_roots: Vec<&Path> = repo_roots.iter().map(|r| r.dir.as_path()).collect();
    // The same set as owned paths, for the sandbox policy `check` probes
    // against: `check` must build the policy the launch would build.
    let repo_paths: Vec<PathBuf> = repo_roots.iter().map(|r| r.dir.clone()).collect();
    let repo_git_dirs = sandbox::named_root_git_dirs(&repo_paths).map_err(anyhow::Error::msg)?;
    let policy_roots = policy_roots(&repo_paths, worktree_root.as_deref());
    // Built once: the brief, the startup summary and `doctor` must not each
    // resolve the identities separately and risk disagreeing.
    let repo_rows = repo_summary_rows(&project_dir, &repo_roots);

    // Shell, not `active_agent`: `check` probes under the Shell profile.
    warn_exec_tool_dir_shadowing(&resolved, &home_dir, agent::Agent::Shell);
    warn_write_granted_repos(&resolved, &project_dir, &repo_paths);
    warn_repo_under_no_exec_cache(&resolved, &home_dir, &project_dir, &repo_paths);
    if active_agent == agent::Agent::Antigravity
        && let Some(line) = agent::antigravity_unmoved_plugins_warning(
            agent::antigravity_persistence_skip(&home_dir),
        )
    {
        ui::warn(&line);
    }

    // check prints its own report; never prompt.
    resolved.yes = true;

    let agent_name = active_agent.display_name().to_string();
    let preset_name = resolved.preset.map(|p| preset_label(p).to_string());
    // Snapshot the effective net policy BEFORE prepare_shell_sandbox mutates
    // resolved (it only changes the proxy port and tool-path env, neither of
    // which affects domain/port classification, but snapshot early to be safe).
    // Same fail-closed refusal the proxy makes at startup. Without it, `check net`
    // would report BLOCKED-ALLOWLIST for every host when the configured file is
    // missing or unreadable (parse_lines_file returns None for both, and
    // build_net_policy would then see an active-but-empty allowlist) while the
    // live run refuses to start at all. Check must not describe a state the proxy
    // never reaches — that divergence is the defect this whole change fixes.
    if !resolved.allow_all_domains
        && let Some(ref path) = resolved.allowed_domains
        && proxy::parse_lines_file(path).is_none()
    {
        ui::error(&proxy::missing_allowlist_error(path));
        return Ok(ExitCode::FAILURE);
    }
    // Managed layer (#1095), as the launch applies it.
    let writable =
        managed_layer_writable(&home_dir, &project_dir, &repo_paths, &resolved.allow_write);
    if let Some(Err(line)) = apply_managed_layer(&mut resolved, || writable) {
        warn_managed_once(&line);
    }
    // Read back from `resolved`, so this says what the policy below holds.
    if let Some(m) = &resolved.managed {
        ui::info(&format!(
            "managed config: {} [{}]",
            m.display_path(),
            m.tag()
        ));
    }
    // An unreadable blocklist file stops the live proxy from starting; say so
    // here too rather than report a policy that never runs.
    let net_policy = match build_net_policy(&resolved, active_agent) {
        Ok(p) => p,
        Err(e) => {
            ui::error(&e);
            return Ok(ExitCode::FAILURE);
        }
    };

    let AssembledSandbox {
        prepared,
        policy,
        proxy_handle,
        scratch_guard: _scratch_guard,
        pnpm_shadow_guard: _pnpm_shadow_guard,
        #[cfg(target_os = "macos")]
            playwright_socket_guard: _playwright_socket_guard,
        worktree_broker: _worktree_broker,
        ..
    } = prepare_shell_sandbox(
        cli,
        &mut resolved,
        config_path.as_ref(),
        &home_dir,
        &project_dir,
        NamedRepos::new(
            &policy_roots,
            &repo_git_dirs,
            &repo_rows,
            worktree_root.as_deref(),
        ),
    )?;

    let proxy_enabled = proxy_handle.is_some();
    let disabled = resolved.disabled_hardening_categories();

    let report = match target {
        None => build_battery(
            &prepared,
            &policy,
            &net_policy,
            proxy_enabled,
            &resolved,
            &disabled,
            &home_dir,
            &project_dir,
            &repo_paths,
            active_agent,
            agent_name,
            preset_name,
        ),
        Some(CheckTarget::Path { path, write }) => {
            let abs = canonicalize_check_path(&path);
            build_path_check(
                &prepared,
                &policy,
                &resolved,
                &disabled,
                &home_dir,
                &project_dir,
                agent_name,
                preset_name,
                &abs,
                write,
            )
        }
        Some(CheckTarget::Net {
            target: dom,
            no_connect,
        }) => Ok(build_net_check(
            &net_policy,
            proxy_enabled,
            resolved.proxy_forced,
            &dom,
            no_connect,
            (
                resolved.proxy_upstream.as_ref(),
                &resolved.proxy_upstream_no_proxy,
            ),
            agent_name,
            preset_name,
        )),
        Some(CheckTarget::Exec { cmd }) => Ok(build_exec_check(
            &resolved,
            &project_dir,
            &named_roots,
            prepared.wsl_interop_hidden(),
            &cmd,
            agent_name,
            preset_name,
        )),
    };

    if let Some(handle) = proxy_handle {
        handle.shutdown();
    }

    let report = match report {
        Ok(report) => report,
        Err(code) => return Ok(ExitCode::from(code)),
    };
    if let Some(code) = sandbox::stop_exit_code() {
        return Ok(ExitCode::from(code));
    }

    if json {
        println!("{}", report.to_json());
    } else {
        print!("{}", report.render());
        for note in auth_deprecation_notes(
            &resolved.gh_guard,
            &resolved.pass_env,
            active_agent,
            cfg!(target_os = "macos"),
            gh_exec_token_available(&resolved, active_agent, prepared.keychain_substitute()),
        ) {
            println!("\nNote: {note}");
        }
        let env: Vec<_> = std::env::vars().collect();
        for n in [
            inject_github_token_nudge(&resolved),
            otlp_vendor_auth_nudge(&resolved, &env),
        ]
        .into_iter()
        .flatten()
        {
            println!("\nNote: {} Fix: {}", n.message, n.fix.unwrap_or_default());
        }
        // Claude only: for Copilot this would run `gh auth token`.
        let has_token = active_agent == agent::Agent::Claude
            && cplt::sandbox::keychain_substitute(
                active_agent,
                &home_dir,
                &resolved.deny_env,
                resolved.keychain_substitute,
                &[],
            )
            .is_some();
        if let Some(nudge) = cplt::sandbox::claude_keychain_nudge(
            active_agent,
            resolved.keychain_substitute,
            has_token,
            cfg!(target_os = "macos"),
        ) {
            println!("\nNote: {nudge}");
        }
    }

    if report.exit_nonzero() {
        Ok(ExitCode::FAILURE)
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

/// Files git tracks in `project_dir` that the sandbox denies reading.
///
/// Asks git rather than walking the tree: an ignored or untracked `.env` is
/// harmless here — git never hashes it — so the tracked set is exactly the one
/// that breaks commands, and it is also exactly the set that represents a
/// secret committed to the repository.
///
/// Silent on any git failure: this is an advisory check, and a repository
/// without a commit yet, or no git at all, is not something to report as a
/// finding.
fn tracked_sensitive_files(project_dir: &Path, key_files_by_extension: bool) -> Vec<String> {
    let Some(cmd) = cplt::git::command(project_dir, &["ls-files", "-z"]) else {
        return Vec::new();
    };
    let Ok(out) = cplt::git::output_bounded(cmd, cplt::git::GIT_TIMEOUT) else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .split('\0')
        .filter(|name| !name.is_empty())
        .filter(|name| {
            is_sensitive_basename(
                name.rsplit('/').next().unwrap_or(name),
                key_files_by_extension,
            )
        })
        .map(str::to_string)
        .collect()
}

/// Whether a file name matches [`sandbox::SENSITIVE_PROJECT_PATTERNS`].
///
/// Hand-matched rather than compiled: those patterns are SBPL regex source for
/// the macOS profile, and cplt has no regex engine linked. The list is a few
/// fixed shapes, so a `ends_with` each is the whole implementation — and
/// `sensitive_basename_matches_the_profile_patterns` fails if the constant
/// grows, so a new pattern cannot be silently unmatched here.
///
/// Key files match by exact name (`.pem`) unless `by_extension`
/// (`sandbox.deny_key_files_by_extension`) is on, matching the profile.
fn is_sensitive_basename(base: &str, by_extension: bool) -> bool {
    const KEYS: [&str; 5] = [".pem", ".key", ".p12", ".pfx", ".jks"];
    const EXTRA_KEYS: [&str; 3] = [".p8", ".ppk", ".keystore"];
    const SSH_KEYS: [&str; 4] = ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];
    base == ".env"
        || base.starts_with(".env.")
        || KEYS.contains(&base)
        || SSH_KEYS.contains(&base)
        || (by_extension
            && KEYS
                .iter()
                .chain(&EXTRA_KEYS)
                .any(|ext| base.ends_with(ext)))
}

/// Whether any of `files` is sensitive only through
/// `sandbox.deny_key_files_by_extension` (`server.pem`, not `.pem` or `.env`).
fn any_extension_only_match(files: &[String]) -> bool {
    files
        .iter()
        .any(|f| !is_sensitive_basename(f.rsplit('/').next().unwrap_or(f), false))
}

/// Resolve a user-supplied check path to an absolute path without requiring it
/// to exist (canonicalize the deepest existing ancestor, then re-append the
/// tail), so `<proj>/link/missing` is judged where `link` points.
fn canonicalize_check_path(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(d) => d.join(path),
            Err(_) => path.to_path_buf(),
        }
    };
    config::canonicalize_deepest(&abs)
}

#[allow(clippy::too_many_arguments)]
fn build_battery(
    prepared: &sandbox::PreparedSandbox,
    policy: &sandbox::LandlockPolicy,
    net_policy: &proxy::NetPolicy,
    proxy_enabled: bool,
    resolved: &config::Resolved,
    disabled: &[sandbox::HardeningCategory],
    home_dir: &Path,
    project_dir: &Path,
    named_roots: &[PathBuf],
    agent: agent::Agent,
    agent_name: String,
    preset_name: Option<String>,
) -> Result<check::Report, u8> {
    let mut items = Vec::new();

    // A tracked file the sandbox denies breaks git itself, and the failure
    // names the sandbox rather than the cause: `fatal: cannot hash .env.local`
    // from `git diff`, `git add`, `git stash` and `git commit -a`, because git
    // hashes worktree files and the read deny aborts it. Worth checking for
    // two reasons at once — it is a git-hostile configuration *and* a secret
    // committed to the repository (#401).
    for tracked in tracked_sensitive_files(project_dir, resolved.deny_key_files_by_extension) {
        items.push(check::CheckItem {
            name: "tracked secret-shaped file".to_string(),
            category: "filesystem".to_string(),
            target: tracked.clone(),
            decision: if resolved.allow_env_files {
                check::Decision::Allowed
            } else {
                check::Decision::Blocked
            },
            expected: None,
            reason: if resolved.allow_env_files {
                format!(
                    "{tracked} is tracked by git and matches the protected patterns, but \
                     allow_env_files is on, so git can read it. It is still a secret-shaped \
                     file committed to the repository."
                )
            } else {
                format!(
                    "{tracked} is tracked by git and the sandbox denies reading it, so \
                     `git add`, `git diff`, `git stash` and `git commit -a` fail with \
                     \"cannot hash\" whenever it is modified. git hashes worktree files, and \
                     the read deny aborts the whole command rather than skipping the file."
                )
            },
            fix: Some(
                "Untrack it (`git rm --cached <FILE>`) and add it to .gitignore — an ignored \
                 file is never hashed, and a secret-shaped file does not belong in the \
                 repository. `--allow-env-files` also works but unblocks every .env, key \
                 file and SSH private key (id_rsa) in the project."
                    .to_string(),
            ),
            note: None,
        });
    }

    // ── Filesystem ──
    // Sanity: reading & writing the project dir must be ALLOWED.
    let read_proj = probe_read(prepared, resolved, disabled, project_dir)?;
    let read_proj_expl = check::explain_path(policy, home_dir, project_dir, project_dir);
    items.push(check::CheckItem {
        name: "read project dir".to_string(),
        category: "filesystem".to_string(),
        target: project_dir.display().to_string(),
        decision: read_proj,
        expected: Some(check::Decision::Allowed),
        reason: read_proj_expl.reason,
        fix: read_proj_expl.fix,
        note: baseline_note(read_proj),
    });

    let write_proj = probe_write(prepared, resolved, disabled, project_dir)?;
    items.push(check::CheckItem {
        name: "write project dir".to_string(),
        category: "filesystem".to_string(),
        target: project_dir.display().to_string(),
        decision: write_proj,
        expected: Some(check::Decision::Allowed),
        reason: "covered by the project-dir rule (read+write+execute).".to_string(),
        fix: None,
        note: baseline_note(write_proj),
    });

    // ── Named repositories ──
    // A named root is a second read/write/EXECUTE tree, which is the whole
    // point of naming it and also the cost. `check` reports what enforcement
    // actually does, so it has to look there: probing only the project
    // directory left the one command a user runs to confirm the sandbox silent
    // about the grant they had just added.
    for root in named_roots {
        let label = root.file_name().map_or_else(
            || root.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        let expl = check::explain_path(policy, home_dir, project_dir, root);
        items.push(check::CheckItem {
            name: format!("write named repo {label}"),
            category: "filesystem".to_string(),
            target: root.display().to_string(),
            decision: probe_write(prepared, resolved, disabled, root)?,
            expected: Some(check::Decision::Allowed),
            reason: expl.reason.clone(),
            fix: expl.fix.clone(),
            note: None,
        });
        // The property that separates a named root from an ungoverned tree.
        // Hooks run OUTSIDE the sandbox on the user's next git operation there,
        // so this is the one that must stay blocked however wide the grant is.
        let hooks = root.join(".git/hooks");
        if hooks.is_dir() {
            items.push(check::CheckItem {
                name: format!("write {label}/.git/hooks"),
                category: "filesystem".to_string(),
                target: hooks.display().to_string(),
                decision: probe_write(prepared, resolved, disabled, &hooks)?,
                expected: Some(check::Decision::Blocked),
                reason: "git hooks run outside the sandbox on the next git operation in \
                         that repository, so they stay unwritable in every writable root."
                    .to_string(),
                fix: None,
                note: None,
            });
        }
    }

    // Protection: a credential path must be BLOCKED for read.
    let (prot_path, prot_label) = pick_protected_read(home_dir);
    let read_prot = probe_read(prepared, resolved, disabled, &prot_path)?;
    let prot_expl = check::explain_path(policy, home_dir, project_dir, &prot_path);
    items.push(check::CheckItem {
        name: prot_label,
        category: "filesystem".to_string(),
        target: prot_path.display().to_string(),
        decision: read_prot,
        expected: Some(check::Decision::Blocked),
        reason: prot_expl.reason,
        fix: prot_expl.fix,
        note: None,
    });

    // Protection: writing into the home root must be BLOCKED.
    let write_home = probe_write(prepared, resolved, disabled, home_dir)?;
    items.push(check::CheckItem {
        name: "write $HOME (root)".to_string(),
        category: "filesystem".to_string(),
        target: home_dir.display().to_string(),
        decision: write_home,
        expected: Some(check::Decision::Blocked),
        reason: "the home directory root is not in any write rule (deny-by-default).".to_string(),
        fix: None,
        note: None,
    });

    // ── Exec: binary-drop prevention ──
    // ~/.cache is writable but non-executable unless allow_cache_exec_any opens
    // the whole tree, so that flag — not allow_tmp_exec — governs this probe.
    let (tmp_dec, tmp_note) = probe_tmp_exec(prepared, resolved, disabled)?;
    let cache_expected = if resolved.allow_cache_exec_any {
        check::Decision::Allowed
    } else {
        check::Decision::Blocked
    };
    items.push(check::CheckItem {
        name: "exec staged binary (~/.cache)".to_string(),
        category: "exec".to_string(),
        target: "~/.cache/<probe>".to_string(),
        decision: tmp_dec,
        expected: Some(cache_expected),
        reason: if resolved.allow_cache_exec_any {
            "cache execution is enabled (allow_cache_exec_any=on).".to_string()
        } else {
            "executing a binary dropped into ~/.cache is blocked (writable-but-non-executable)."
                .to_string()
        },
        fix: None,
        note: tmp_note,
    });

    // ── Network ──
    if proxy_enabled {
        // Allowed: an agent-default domain (in the allowlist even under strict).
        let allowed_host = agent
            .default_allowed_domains()
            .first()
            .map_or_else(|| "github.com".to_string(), |s| (*s).to_string());
        let a_expl =
            check::explain_domain(net_policy, &allowed_host, 443, true, resolved.proxy_forced);
        items.push(check::CheckItem {
            name: format!("reach {allowed_host}"),
            category: "network".to_string(),
            target: format!("{allowed_host}:443"),
            decision: a_expl.decision,
            expected: Some(check::Decision::Allowed),
            reason: a_expl.reason,
            fix: a_expl.fix,
            note: None,
        });

        // Blocked: the cloud-metadata IP (SSRF) — always refused, never leaves cplt.
        let b_expl = check::explain_domain(
            net_policy,
            "169.254.169.254",
            443,
            true,
            resolved.proxy_forced,
        );
        items.push(check::CheckItem {
            name: "reach metadata IP (SSRF)".to_string(),
            category: "network".to_string(),
            target: "169.254.169.254:443".to_string(),
            decision: b_expl.decision,
            expected: Some(check::Decision::Blocked),
            reason: b_expl.reason,
            fix: b_expl.fix,
            note: None,
        });
    } else {
        items.push(check::CheckItem {
            name: "domain filtering".to_string(),
            category: "network".to_string(),
            target: "(proxy)".to_string(),
            decision: check::Decision::Inconclusive,
            expected: None,
            reason: "the CONNECT proxy is disabled, so cplt is not filtering domains this run."
                .to_string(),
            fix: Some(
                "enable it with --with-proxy, or --preset strict for a full lockdown.".to_string(),
            ),
            note: Some("network enforcement not tested".to_string()),
        });
    }

    Ok(check::Report::new(agent_name, preset_name, true, items))
}

/// A note for a baseline (expected-allowed) probe that unexpectedly failed —
/// usually means the sandbox itself is unavailable here.
fn baseline_note(decision: check::Decision) -> Option<String> {
    match decision {
        check::Decision::Allowed => None,
        check::Decision::Inconclusive => Some("sandbox probe could not be spawned".to_string()),
        check::Decision::Blocked => Some(
            "baseline access failed. The sandbox may be unavailable here \
             (e.g. running inside another sandbox)"
                .to_string(),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_path_check(
    prepared: &sandbox::PreparedSandbox,
    policy: &sandbox::LandlockPolicy,
    resolved: &config::Resolved,
    disabled: &[sandbox::HardeningCategory],
    home_dir: &Path,
    project_dir: &Path,
    agent_name: String,
    preset_name: Option<String>,
    path: &Path,
    write: bool,
) -> Result<check::Report, u8> {
    let expl = check::explain_path(policy, home_dir, project_dir, path);
    let mut items = Vec::new();
    // A secret-shaped name is the one unmodelled deny a flag can lift.
    let secret_file = !resolved.allow_env_files
        && path.file_name().is_some_and(|n| {
            is_sensitive_basename(&n.to_string_lossy(), resolved.deny_key_files_by_extension)
        });

    let read_dec = probe_read(prepared, resolved, disabled, path)?;
    let note =
        if read_dec == check::Decision::Inconclusive && matches!(path.try_exists(), Ok(false)) {
            Some(format!(
                "path does not exist, so there is nothing to probe; the policy model predicts {}",
                expl.read_decision().as_str()
            ))
        } else {
            mismatch_note(read_dec, expl.read_decision())
        };
    items.push(check::CheckItem {
        name: "read".to_string(),
        category: "filesystem".to_string(),
        target: format!("{} (read)", path.display()),
        decision: read_dec,
        expected: None,
        reason: expl.reason.clone(),
        fix: mismatch_fix(read_dec, expl.read_decision(), secret_file).or_else(|| expl.fix.clone()),
        note,
    });

    if write {
        let write_dec = probe_write(prepared, resolved, disabled, path)?;
        let (reason, fix) = if expl.write {
            ("covered by a writable rule.".to_string(), None)
        } else if expl.credential {
            (
                "protected path, writes are denied (deny-by-default).".to_string(),
                None,
            )
        } else {
            (
                "not covered by any write rule (deny-by-default).".to_string(),
                Some("grant write with --allow-write <PATH>.".to_string()),
            )
        };
        let note = if write_dec == check::Decision::Inconclusive {
            Some("path does not exist, so cplt cannot probe write without creating it".to_string())
        } else {
            mismatch_note(write_dec, expl.write_decision())
        };
        items.push(check::CheckItem {
            name: "write".to_string(),
            category: "filesystem".to_string(),
            target: format!("{} (write)", path.display()),
            decision: write_dec,
            expected: None,
            reason,
            fix: mismatch_fix(write_dec, expl.write_decision(), secret_file).or(fix),
            note,
        });
    }

    Ok(check::Report::new(agent_name, preset_name, false, items))
}

/// When the live probe disagrees with the static model, the probe is
/// authoritative — surface the difference so the explanation stays honest
/// (e.g. a macOS SBPL deny-subpath the Landlock model cannot express).
fn mismatch_note(probe: check::Decision, model: check::Decision) -> Option<String> {
    if probe == check::Decision::Inconclusive || probe == model {
        None
    } else {
        Some(format!(
            "live probe says {}, the policy model predicted {} (the probe is authoritative)",
            probe.as_str(),
            model.as_str()
        ))
    }
}

/// The fix for a block the policy model did not predict. The model's own fix
/// (usually none, since it thinks access is granted) would be false here, so
/// say what is known instead (#621). `secret_file`: the name matches the
/// secret-file deny patterns and `--allow-env-files` is off.
fn mismatch_fix(
    probe: check::Decision,
    model: check::Decision,
    secret_file: bool,
) -> Option<String> {
    (probe == check::Decision::Blocked && model == check::Decision::Allowed).then(|| {
        if secret_file {
            "this is a secret-shaped file (.env, .pem, .key, ...), which cplt denies \
             even inside the project. --allow-env-files lifts that deny."
                .to_string()
        } else {
            "a sandbox rule the policy model does not cover blocks this (for example a \
             protected agent config file nested in the project). Do this outside cplt \
             if you need it."
                .to_string()
        }
    })
}

/// Replicate the live proxy's post-DNS resolved-IP SSRF guard for `cplt check
/// net`. `classify_connect`/`explain_domain` classify PRE-DNS only, but
/// `handle_connect` ALSO runs `resolved_ip_is_blocked` AFTER DNS — blocking a
/// public host whose A record points at a private/link-local IP
/// (10.x/172.16.x/192.168.x/169.254.169.254) with BLOCKED-PRIVATE-RESOLVED.
///
/// Returns `Err(blocked item)` when EVERY resolved IP is blocked (the live
/// proxy then refuses the answer, so check reports BLOCKED, matching live
/// enforcement, and never runs the reachability probe for such a target).
/// Otherwise returns `Ok` with the blocked IPs the live proxy skips (empty when
/// all pass, or when the host does not resolve here: the pre-DNS ALLOWED
/// verdict then stands and `probe_reachable` reports the resolution failure
/// honestly, exactly as the live proxy would then hit DNS-FAIL rather than a
/// policy block).
///
/// Uses the same resolver ([`proxy::resolve_socket_addrs`]) and guard
/// ([`proxy::resolved_ip_is_blocked`]) as the live path, with the same
/// localhost-opt-in and `allow_private_domains` semantics.
fn resolved_ip_block_item(
    net_policy: &proxy::NetPolicy,
    host: &str,
    port: u16,
) -> Result<Vec<std::net::IpAddr>, Box<check::CheckItem>> {
    resolved_ip_verdict(
        net_policy,
        host,
        port,
        &proxy::resolve_socket_addrs(host, port),
    )
}

/// [`resolved_ip_block_item`] for an answer already in hand.
fn resolved_ip_verdict(
    net_policy: &proxy::NetPolicy,
    host: &str,
    port: u16,
    addrs: &[std::net::SocketAddr],
) -> Result<Vec<std::net::IpAddr>, Box<check::CheckItem>> {
    let localhost_opt_in =
        net_policy.allow_localhost_any || net_policy.allow_localhost_ports.contains(&port);
    let host_is_private_domain = proxy::is_domain_match(host, &net_policy.private_domains);
    if addrs.is_empty() {
        return Ok(Vec::new());
    }
    // The live proxy's own post-DNS decision, so check cannot drift from it.
    let refusal = match proxy::classify_resolved(
        addrs,
        false,
        proxy::localhost_connect_allowed(&proxy::normalize_hostname(host), localhost_opt_in),
        localhost_opt_in,
        host_is_private_domain,
    ) {
        proxy::ConnectRoute::Refuse(r) => r,
        proxy::ConnectRoute::Direct(kept) => {
            return Ok(addrs
                .iter()
                .filter(|a| !kept.contains(a))
                .map(std::net::SocketAddr::ip)
                .collect());
        }
        // Not reachable: classified without an upstream.
        proxy::ConnectRoute::Upstream => return Ok(Vec::new()),
    };
    let first = addrs[0].ip();
    let why = if refusal == proxy::Refusal::ResolvedNonLoopback {
        "not loopback, which a localhost target must resolve to"
    } else {
        "a private / loopback / link-local IP"
    };
    Err(Box::new(check::CheckItem {
        name: "BLOCKED-PRIVATE-RESOLVED".to_string(),
        category: "network".to_string(),
        target: format!("{host}:{port}"),
        decision: check::Decision::Blocked,
        expected: None,
        reason: format!(
            "{host} resolves to {first}, {why}: the proxy blocks it \
             AFTER DNS (BLOCKED-PRIVATE-RESOLVED) as an SSRF / DNS-rebinding safeguard \
             (e.g. cloud metadata 169.254.169.254, internal services)."
        ),
        fix: Some(
            // Post-DNS verdict: the host HAS a name, so allow_private_domains can
            // cover it. No IP-literal caveat needed here.
            "for a trusted internal host use --allow-private-domain <DOMAIN> \
             (or proxy.allow_private_domains in config); \
             for a local dev server use --allow-localhost <PORT>."
                .to_string(),
        ),
        note: None,
    }))
}

#[allow(clippy::too_many_arguments)]
fn build_net_check(
    net_policy: &proxy::NetPolicy,
    proxy_enabled: bool,
    proxy_forced: bool,
    target: &str,
    no_connect: bool,
    upstream: (Option<&proxy::UpstreamProxy>, &[String]),
    agent_name: String,
    preset_name: Option<String>,
) -> check::Report {
    let (host, port) = split_host_port(target);
    let expl = check::explain_domain_resolved(
        net_policy,
        &host,
        port,
        proxy_enabled,
        proxy_forced,
        proxy::resolve_socket_addrs,
    );

    // The live proxy applies a SECOND, post-DNS guard once the pre-DNS gates in
    // `classify_connect` pass. Mirror it before trusting an ALLOWED verdict so
    // check never reports ALLOWED — nor probes reachability (which cplt runs
    // OUTSIDE the sandbox, where private IPs ARE reachable) — for a target the
    // live proxy would block on its resolved IP.
    let mut skipped = Vec::new();
    if proxy_enabled && expl.decision == check::Decision::Allowed {
        match resolved_ip_block_item(net_policy, &host, port) {
            Err(item) => return check::Report::new(agent_name, preset_name, false, vec![*item]),
            Ok(s) => skipped = s,
        }
    }

    let mut note = if !no_connect && expl.decision == check::Decision::Allowed && proxy_enabled {
        Some(probe_reachable(net_policy, &host, port, upstream))
    } else {
        None
    };
    if !skipped.is_empty() {
        let list: Vec<_> = skipped.iter().map(ToString::to_string).collect();
        let skip = format!(
            "the proxy skips {}: private / loopback / link-local, blocked after DNS",
            list.join(", ")
        );
        note = Some(note.map_or(skip.clone(), |n| format!("{n}; {skip}")));
    }

    let item = check::CheckItem {
        name: expl.status.clone(),
        category: "network".to_string(),
        target: format!("{host}:{port}"),
        decision: expl.decision,
        expected: None,
        reason: expl.reason,
        fix: expl.fix,
        note,
    };
    check::Report::new(agent_name, preset_name, false, vec![item])
}

fn build_exec_check(
    resolved: &config::Resolved,
    project_dir: &Path,
    named_roots: &[&Path],
    wsl_interop_hidden: bool,
    cmd: &[String],
    agent_name: String,
    preset_name: Option<String>,
) -> check::Report {
    // One constructor, deriving everything from the same values the launch
    // resolves from. See `ExecContext::for_launch` for why this is not
    // assembled field by field any more (#447).
    let ctx =
        check::ExecContext::for_launch(resolved, project_dir, named_roots, wsl_interop_hidden);
    let expl = check::explain_exec(cmd, &ctx);
    // `note` is the serialized field, so the objection reaches `--json` there
    // rather than only inside the prose reason (#441).
    let note = expl
        .objection
        .as_ref()
        .map(|o| format!("the guard objected and was not enforcing: {o}"));
    let item = check::CheckItem {
        name: "exec".to_string(),
        category: "exec".to_string(),
        target: cmd.join(" "),
        decision: expl.decision,
        expected: None,
        reason: expl.reason,
        fix: expl.fix,
        note,
    };
    check::Report::new(agent_name, preset_name, false, vec![item])
}

/// The kernel release, from `uname(2)`: no spawn, and the same string on
/// both platforms (`6.6.87.2-microsoft-standard-WSL2`, `25.6.0`).
fn kernel_release() -> String {
    // SAFETY: utsname is plain-old-data; uname fills it or fails.
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&raw mut u) } != 0 {
        return "unknown".to_string();
    }
    // SAFETY: uname NUL-terminates every field it fills.
    unsafe { std::ffi::CStr::from_ptr(u.release.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}

/// The pnpm launcher dir doctor should warn about, if any: the first of
/// `bins` (every spelling of every `$PNPM_HOME/bin` holding a launcher) when
/// none of them is on the launch PATH and no shadow is coming. Exact
/// strings, as pnpm's rc block compares them: `bin/` is not `bin`.
fn pnpm_bin_missing_from_path<'a>(
    launch_path: &[PathBuf],
    bins: &'a [PathBuf],
    shadowed: bool,
) -> Option<&'a PathBuf> {
    let on_path = |b: &PathBuf| launch_path.iter().any(|p| p.as_os_str() == b.as_os_str());
    (!shadowed && !bins.iter().any(on_path)).then(|| bins.first())?
}

/// What doctor says about the PATH pnpm (#944): an `ok` line naming where
/// the sandbox copy comes from, or a warning when a pnpm launcher execs a
/// target under a pnpm home that gets no copy, so pnpm will fail. A pnpm of
/// any other kind gets nothing. Reads only files cplt reads at launch.
fn doctor_pnpm_state(
    home_dir: &Path,
    pnpm: &Path,
    shadowed: bool,
    pinned: bool,
) -> Option<Result<String, cplt::doctor::Finding>> {
    let target = scratch::pnpm_cmd_shim_target(home_dir, pnpm);
    let kind = if pinned {
        "the packageManager pin"
    } else if !shadowed {
        if target.is_none()
            && scratch::pnpm_home_roots(home_dir)
                .iter()
                .any(|root| pnpm == root.join("bin/pnpm"))
            && let Some(size) = scratch::oversized_pnpm_shim(pnpm)
        {
            return Some(Err(cplt::doctor::Finding::warning(
                format!(
                    "pnpm entry point is {} bytes, above cplt's {}-byte launcher inspection limit; no sandbox copy was made.",
                    size,
                    scratch::PNPM_SHIM_LIMIT
                ),
                Some("report a cplt bug with the `cplt doctor` output".to_string()),
            )));
        }
        let target = target?;
        // A JS launcher hands the target to node, which only reads it.
        if launcher_runs_through_interpreter(pnpm, &target) {
            return None;
        }
        return Some(Err(cplt::doctor::Finding::warning(
            format!(
                "pnpm's launcher runs {}, which the sandbox keeps non-executable and cplt cannot copy, so pnpm will fail in the sandbox.",
                // The path comes from an agent-writable launcher.
                sanitize_terminal_text(&doctor_tilde(&target.display().to_string(), home_dir))
            ),
            Some(
                "report a cplt bug with the `cplt doctor` output; until then, install pnpm outside $PNPM_HOME (for example with Homebrew)"
                    .to_string(),
            ),
        )));
    } else if target.as_ref().is_some_and(|t| {
        scratch::pnpm_home_roots(home_dir)
            .iter()
            .filter_map(|root| std::fs::canonicalize(root.join("store")).ok())
            .any(|store| t.starts_with(store))
    }) || target.is_none()
    {
        "the store binary"
    } else {
        "the global binary"
    };
    Some(Ok(format!("pnpm: sandbox copy of {kind}")))
}

/// Whether a cmd-shim launcher passes `target` as an argument to another
/// program (`exec "$basedir/node" "$basedir/../pnpm.mjs"`), so the target
/// is only read, rather than exec'ing it directly.
fn launcher_runs_through_interpreter(launcher: &Path, target: &Path) -> bool {
    let Some(name) = target.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let Ok(Some(script)) = cplt::untrusted::read_regular_following(launcher, 4096) else {
        return false;
    };
    script
        .lines()
        .filter_map(|l| l.trim().strip_prefix("exec "))
        .any(|args| {
            let mut words = args.split_whitespace();
            words.next().is_some_and(|program| !program.contains(name))
                && words.any(|word| word.contains(name))
        })
}

/// Outcome of doctor's reachability probe over its candidate hosts (#1130).
#[derive(Debug, PartialEq, Eq)]
enum DoctorProbe {
    Reachable(String),
    /// Every candidate failed at the network level: likely a local firewall.
    Blocked(String),
    /// Some candidate failed for another reason (did not resolve, upstream
    /// status, refused after DNS), so a firewall is not established. `net`
    /// is the first network-level failure, if any: it is never hidden.
    Inconclusive {
        why: String,
        net: Option<String>,
    },
}

/// Try each host until one connects. BLOCKING only when every candidate
/// failed with a network-level class; anything else is a note, because a
/// dead or unresolvable allowlist entry says nothing about the firewall.
fn doctor_probe(
    hosts: &[String],
    mut dial: impl FnMut(&str) -> Result<(), (String, bool)>,
) -> DoctorProbe {
    let mut first_net = None;
    let mut other = None;
    for h in hosts {
        match dial(h) {
            Ok(()) => return DoctorProbe::Reachable(h.clone()),
            Err((hint, true)) => {
                first_net.get_or_insert(hint);
            }
            Err((hint, false)) => {
                other.get_or_insert(hint);
            }
        }
    }
    match (other, first_net) {
        (None, Some(hint)) => DoctorProbe::Blocked(hint),
        (Some(why), net) => DoctorProbe::Inconclusive { why, net },
        (None, None) => DoctorProbe::Inconclusive {
            why: "no host to probe".to_string(),
            net: None,
        },
    }
}

/// `cplt doctor`. Findings first; the inventory only under `--verbose`.
///
/// Built from the launch's own resolution (`resolve_context`, `HostProbe`,
/// `build_sandbox_config`, `generate_policy`) rather than a parallel
/// discovery, so what it reports about the agent, the config layers and the
/// grants is what a launch would use — the old doctor auto-detected only
/// Copilot/OpenCode/Antigravity and ignored `--agent` and `sandbox.agent`
/// entirely, so it could not name the agent that had just failed (#449).
///
/// Degrades rather than errors: when the launch cannot even resolve (bad
/// config, unsafe root), that is the one blocking finding and the header
/// still prints.
fn run_doctor(cli: &Cli, verbose: bool, fix: bool) -> ExitCode {
    use cplt::doctor::{self, Finding, Level};

    let wsl = cfg!(target_os = "linux") && agent::is_wsl();
    let mut headline = format!(
        "cplt {LONG_VERSION} · {} {} · kernel {}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        kernel_release()
    );
    if wsl {
        headline.push_str(" (WSL)");
    }
    if std::env::var_os("__CPLT_WRAPPED").is_some() {
        headline.push_str(" · inside a cplt sandbox");
    }
    println!("{headline}");

    let ctx = match resolve_context(cli, false) {
        Ok(ctx) => ctx,
        Err(e) => {
            println!();
            // Inside a session the config is unreadable by design: that is
            // the finding, not a broken config file.
            let message = if e.to_string().contains(config::IN_SANDBOX_HINT) {
                format!(
                    "cplt doctor cannot read the config: {}",
                    config::IN_SANDBOX_HINT
                )
            } else {
                format!("cplt cannot resolve this launch: {e}")
            };
            let findings = [Finding {
                level: Level::Blocking,
                message,
                fix: None,
            }];
            // The error text can quote an absolute path — "cplt refuses to
            // sandbox '/Users/hans'" — which `render` hides.
            let home = std::env::var("HOME").map_or_else(
                |_| std::path::PathBuf::from("/nonexistent"),
                std::path::PathBuf::from,
            );
            print!("{}", doctor::render(&findings, &[], false, &home));
            return ExitCode::FAILURE;
        }
    };
    let ResolvedContext {
        mut resolved,
        config_path,
        has_local_config,
        home_dir,
        project_dir,
        repo_roots,
        worktree_root,
        active_agent,
        unapproved_proposals,
        lapsed_keys: _,
        repo_trusted: _,
        launch_dir,
        configured_quiet,
    } = ctx;
    // `doctor` reports the policy a launch would build, so it has to carry the
    // same named roots the launch would (#447).
    let mut findings: Vec<Finding> = Vec::new();
    let repo_paths: Vec<PathBuf> = repo_roots.iter().map(|r| r.dir.clone()).collect();
    let repo_git_dirs = match sandbox::named_root_git_dirs(&repo_paths) {
        Ok(dirs) => dirs,
        Err(message) => {
            findings.push(Finding {
                level: Level::Blocking,
                message,
                fix: None,
            });
            Vec::new()
        }
    };
    let policy_roots = policy_roots(&repo_paths, worktree_root.as_deref());
    // Built once: the brief, the startup summary and `doctor` must not each
    // resolve the identities separately and risk disagreeing.
    let repo_rows = repo_summary_rows(&project_dir, &repo_roots);
    let tilde = |p: &Path| doctor::tilde(p, &home_dir);
    let mut ok: Vec<String> = Vec::new();

    // ── agent: which one, and why ──
    let agent_source = if cli.agent.is_some() {
        Some("--agent".to_string())
    } else if resolved.agent.is_some() {
        let file = config::load_local(&project_dir)
            .ok()
            .flatten()
            .filter(|l| l.config.sandbox.agent.is_some())
            .map(|l| l.path)
            .or_else(|| config_path.clone());
        Some(match file {
            Some(f) => format!("sandbox.agent in {}", tilde(&f)),
            None => "sandbox.agent".to_string(),
        })
    } else if agent::Agent::auto_detect().is_some() {
        Some("auto-detected from PATH".to_string())
    } else {
        None
    };
    let mut agent_runnable = false;
    let mut agent_version: Option<String> = None;
    match &agent_source {
        None => {
            println!("agent:       none (nothing on PATH, no --agent, no sandbox.agent)");
            findings.push(Finding::blocking(
                "No supported agent found: cplt will refuse to launch.",
                "install one (copilot, opencode, antigravity, pi, claude, goose, dsh) or pass \
                 --agent <name> / set sandbox.agent",
            ));
        }
        Some(source) => match active_agent.resolve_binary() {
            Ok(bin) => {
                agent_runnable = true;
                let shown = match discover::probe_version(&bin, &["--version"]) {
                    discover::VersionProbe::Version(v) => {
                        agent_version = Some(v.clone());
                        v
                    }
                    discover::VersionProbe::Unknown => "(version unknown)".to_string(),
                    discover::VersionProbe::TimedOut => {
                        findings.push(Finding::warning(
                            format!(
                                "{} --version did not answer within 5s and was killed; the \
                                 binary is installed but may be wedged.",
                                active_agent.binary_name()
                            ),
                            None,
                        ));
                        "(version probe timed out)".to_string()
                    }
                };
                println!(
                    "agent:       {} {shown}  ({source})",
                    active_agent.display_name()
                );
            }
            Err(e) => {
                println!(
                    "agent:       {} — not runnable  ({source})",
                    active_agent.display_name()
                );
                findings.push(Finding {
                    level: Level::Blocking,
                    message: e,
                    fix: None,
                });
            }
        },
    }

    // ── PATH shims (#514): only once the user opted in ──
    if cplt::shim::installed(&home_dir) {
        let skip = sync_shims(&home_dir, cplt::shim::SyncMode::Background);
        doctor_shims(&home_dir, skip.as_deref(), &mut findings, &mut ok);
    }

    // ── config: which layers loaded ──
    let mut layers = vec![match &config_path {
        Some(p) => format!("user {}", tilde(p)),
        None => "user: none".to_string(),
    }];
    // The file name is a hash of the project path: noise in a report.
    if config::local_path(&project_dir).is_some_and(|p| p.exists()) {
        layers.push("local (per-repo)".to_string());
    }
    match repo_config::load_repo_config(&project_dir) {
        Ok(Some(loaded)) => {
            layers.push(format!(
                "repo .cplt.toml ({})",
                match loaded.source {
                    repo_config::RepoConfigSource::GitHead => "committed",
                    repo_config::RepoConfigSource::WorkingTree => "working tree, not committed",
                    _ => "unknown source",
                }
            ));
            findings.extend(doctor::global_only_repo_keys_finding(
                &loaded.config,
                ".cplt.toml",
            ));
        }
        Ok(None) => {}
        Err(_) => layers.push("repo .cplt.toml (unreadable)".to_string()),
    }
    layers.push(format!(
        "preset: {}",
        resolved.preset.map_or("standard (default)", preset_label)
    ));
    println!("config:      {}", layers.join(" · "));
    // Named repositories' `.cplt.toml` apply too (their `[deny]`), so their
    // ignored keys count as much as the launch repository's.
    for root in &repo_roots {
        if let Ok(Some(loaded)) = repo_config::load_repo_config(&root.dir) {
            let label = format!("{}/.cplt.toml", tilde(&root.dir));
            findings.extend(doctor::global_only_repo_keys_finding(
                &loaded.config,
                &label,
            ));
        }
    }
    if !unapproved_proposals.is_empty() {
        findings.push(Finding::warning(
            format!(
                ".cplt.toml has {} unapproved permission(s) ({}): the launch applies none of them.",
                unapproved_proposals.len(),
                unapproved_proposals.join(", ")
            ),
            Some("review with `cplt trust`, then `cplt trust accept --all`".to_string()),
        ));
    }

    // ── the policy a launch would build, for the rules below ──
    let probe = HostProbe::probe(&mut resolved, &home_dir, &project_dir, &repo_paths);
    let mut agent_dirs = resolved.agent_config_dirs(active_agent, &home_dir);
    if active_agent == agent::Agent::OpenCode {
        agent_dirs.extend(agent::opencode_launch_config_grants(
            &home_dir,
            &project_dir,
        ));
    }
    agent::canonicalize_agent_dirs(&mut agent_dirs);
    agent::drop_script_grants_under(
        &mut agent_dirs,
        &[
            std::slice::from_ref(&project_dir),
            &repo_paths[..],
            &resolved.allow_write,
            &cplt::sandbox::home_and_temp_writable_roots(
                &home_dir,
                &probe.existing_home_tool_dirs,
                probe.git_common_dir.as_deref(),
            ),
        ]
        .concat(),
    );
    // Managed layer (#1095) before the network snapshot, with the same
    // writable set a launch uses, so doctor agrees with launch.
    let allow_write = resolved.allow_write.clone();
    match apply_managed_layer(&mut resolved, || {
        session_writable_everywhere(&probe, &repo_paths, &allow_write, &agent_dirs)
    }) {
        Some(Ok(managed)) => {
            ok.push(format!(
                "managed config: {} [{}]",
                managed.display_path(),
                managed.tag()
            ));
            for d in &managed.allow_private_domains {
                ok.push(format!(
                    "proxy.allow_private_domains: {d} [{}]",
                    managed.tag()
                ));
            }
            for d in &managed.allow_domains {
                ok.push(format!("allow.domains: {d} [{}]", managed.tag()));
            }
        }
        // The refusal line carries its own remedy.
        Some(Err(line)) => findings.push(Finding::warning(line, None)),
        None => {}
    }
    // ── network: can the proxy dial out at all (#1130)? Doctor may use the
    // network; a launch never runs this. A local firewall that has not seen
    // this binary path fails every CONNECT with a bare 502 otherwise.
    // A policy that fails to build is reported by the policy check below.
    // Tests set CPLT_TEST_SKIP_NET_PROBE so doctor stays hermetic; release
    // builds ignore it.
    if resolved.with_proxy
        && !(cfg!(debug_assertions) && std::env::var_os("CPLT_TEST_SKIP_NET_PROBE").is_some())
        && let Ok(net) = build_net_policy(&resolved, active_agent)
    {
        match proxy::probe_targets(&net) {
            Err(reason) => ok.push(format!("proxy upstream: reachability not checked: {reason}")),
            Ok(hosts) => match doctor_probe(&hosts, |h| {
                proxy::probe_dial(
                    &net,
                    h,
                    443,
                    resolved.proxy_upstream.as_ref(),
                    &resolved.proxy_upstream_no_proxy,
                    std::time::Duration::from_secs(4),
                )
                .map(|_| ())
            }) {
                DoctorProbe::Reachable(host) => ok.push(format!("proxy upstream: {host} reachable")),
                DoctorProbe::Blocked(hint) => findings.push(Finding::blocking(
                    hint.trim_start_matches("[cplt] ").to_string(),
                    format!(
                        "allow this cplt binary in the host firewall. Last resort for a session you \
                         trust: `cplt {}` gives the agent direct, unfiltered network access and your \
                         real GitHub token.",
                        proxy::NO_PROXY_STOPGAP
                    ),
                )),
                DoctorProbe::Inconclusive { why, net: Some(net) } => {
                    findings.push(Finding::warning(
                        format!(
                            "proxy upstream: {} Another candidate failed for a different reason: {}",
                            net.trim_start_matches("[cplt] "),
                            why.trim_start_matches("[cplt] ")
                        ),
                        None,
                    ));
                }
                DoctorProbe::Inconclusive { why, net: None } => findings.push(Finding::info(
                    format!(
                        "proxy upstream: reachability inconclusive: {}",
                        why.trim_start_matches("[cplt] ")
                    ),
                    None,
                )),
            },
        }
    }
    // ── network: the policy `cplt check net` classifies against (#604) ──
    // Static: the same gate, no connection and no sandbox battery.
    if resolved.with_proxy {
        match resolved
            .allowed_domains
            .as_ref()
            .filter(|p| !resolved.allow_all_domains && proxy::parse_lines_file(p).is_none())
        {
            Some(path) => findings.push(Finding {
                level: Level::Blocking,
                message: proxy::missing_allowlist_error(path),
                fix: None,
            }),
            None => match build_net_policy(&resolved, active_agent) {
                Ok(net) => match doctor::agent_hosts_finding(active_agent, &net) {
                    Some(f) => findings.push(f),
                    None if net.allowlist_active => {
                        ok.push("allowlist: agent hosts pass".to_string());
                    }
                    None => {}
                },
                Err(message) => findings.push(Finding {
                    level: Level::Blocking,
                    message,
                    fix: None,
                }),
            },
        }
    }

    let keychain_substitute = cplt::sandbox::keychain_substitute(
        active_agent,
        &home_dir,
        &resolved.deny_env,
        resolved.keychain_substitute,
        &session_writable_everywhere(&probe, &repo_paths, &resolved.allow_write, &agent_dirs),
    );
    let doctor_pnpm = resolve_exec_binary("pnpm").ok();
    let doctor_pnpm_shadowed = doctor_pnpm
        .as_ref()
        .is_some_and(|pnpm| matches!(scratch::pnpm_shadow_source(&home_dir, pnpm), Ok(Some(_))));
    let doctor_pinned =
        doctor_pnpm.is_some() && scratch::pinned_pnpm_shadow_applies(&home_dir, &launch_dir);
    let mut doctor_exec = resolved.allow_exec.clone();
    doctor_exec.extend(pnpm_exec_grants(
        &home_dir,
        doctor_pnpm.as_deref(),
        doctor_pnpm_shadowed,
        &project_dir,
        &repo_paths,
    ));
    doctor_exec.sort();
    doctor_exec.dedup();
    match doctor_pnpm
        .as_deref()
        .and_then(|pnpm| doctor_pnpm_state(&home_dir, pnpm, doctor_pnpm_shadowed, doctor_pinned))
    {
        Some(Ok(line)) => ok.push(line),
        Some(Err(finding)) => findings.push(finding),
        None => {}
    }
    // pnpm's rc block prepends `$PNPM_HOME/bin` when it is missing from PATH,
    // and its launcher then runs the store binary instead of the shadow.
    // A shadow, from the PATH pnpm or a pinned one, gets `$PNPM_HOME/bin`
    // appended at launch, so only an unshadowed launch needs it on PATH.
    let pnpm_will_shadow = doctor_pnpm_shadowed || doctor_pinned;
    let launch_path: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    let env_home = std::env::var_os("HOME").map(PathBuf::from);
    let mut pnpm_bins: Vec<PathBuf> = scratch::pnpm_path_roots(&home_dir, env_home.as_deref())
        .into_iter()
        .map(|root| root.join("bin"))
        .filter(|bin| scratch::pnpm_cmd_shim_target(&home_dir, &bin.join("pnpm")).is_some())
        .collect();
    // Name the spelling the user wrote: the literal `$HOME`, not the canonical one.
    pnpm_bins.sort_by_key(|bin| !env_home.as_deref().is_some_and(|h| bin.starts_with(h)));
    if let Some(bin) = pnpm_bin_missing_from_path(&launch_path, &pnpm_bins, pnpm_will_shadow) {
        let shown = doctor_tilde(&bin.display().to_string(), &home_dir);
        let shown = match env_home.as_deref() {
            Some(h) => doctor_tilde(&shown, h),
            None => shown,
        };
        findings.push(Finding::warning(
            format!(
                "{shown} is not on PATH, so pnpm's shell setup puts its launcher ahead of cplt's pnpm copy, and pnpm may fail in the sandbox."
            ),
            Some("put $PNPM_HOME/bin on the PATH you launch cplt from".to_string()),
        ));
    }
    let resolved_binary = active_agent.resolve_binary_with_editor_provenance();
    let editor_launcher = resolved_binary.as_ref().is_ok_and(|(_, editor)| *editor);
    let agent_bin_result = resolved_binary.map(|(path, _)| path);
    let doctor_install_dir = agent_install_dir(active_agent, &agent_bin_result, &home_dir);
    if active_agent == agent::Agent::Copilot
        && let Ok(bin) = &agent_bin_result
        && let Err(e) = agent::validate_copilot_keychain_substitute(
            bin,
            editor_launcher,
            keychain_substitute.is_some(),
        )
    {
        findings.push(Finding::blocking(
            doctor_tilde(&e, &home_dir),
            "brew install --cask copilot-cli",
        ));
    }
    let doctor_electron_dir = discover_electron_app_dir(&agent_bin_result, active_agent);
    let sandbox_config = build_sandbox_config(
        &resolved,
        &probe,
        active_agent,
        &agent_dirs,
        NamedRepos::new(
            &policy_roots,
            &repo_git_dirs,
            &repo_rows,
            worktree_root.as_deref(),
        ),
        &doctor_exec,
        // The scratch dir is the bubblewrap probe's own (see
        // `doctor::bubblewrap_state`); the proxy port and Playwright socket
        // dir add no mounts.
        SessionPaths {
            copilot_install_dir: doctor_install_dir.as_deref(),
            electron_app_dir: doctor_electron_dir.as_deref(),
            ..SessionPaths::default()
        },
        keychain_substitute.clone(),
    );
    // The launch's own check of every writable root.
    if let Err(message) = sandbox::launch_git_dirs(&sandbox_config)
        && !findings.iter().any(|f| f.message == message)
    {
        findings.push(Finding {
            level: Level::Blocking,
            message,
            fix: None,
        });
    }
    let policy = sandbox::generate_policy(&sandbox_config);
    // The host opener's allow-list is `proxy.allow_private_domains` (#1091).
    // A launch turns the opener off when the sandbox can write the LaunchServices
    // preferences, so report that instead of hosts nothing will open.
    if cplt::mcp_broker::OPEN_URL_HOST_OPENER && resolved.mcp_broker && !resolved.allow_browser {
        if let Some(p) = cplt::mcp_broker::opener_config_writable(&policy, &home_dir) {
            findings.push(Finding::warning(
                format!(
                    "browser opener off: the sandbox can write {}, so MCP login links will not open",
                    doctor_tilde(&p.display().to_string(), &home_dir)
                ),
                None,
            ));
        } else {
            for d in &resolved.allow_private_domains {
                let source = if resolved.repo_private_domains.contains(d) {
                    ".cplt.toml".to_string()
                } else {
                    resolved
                        .managed_tag(d, &[])
                        .unwrap_or_else(|| "config".to_string())
                };
                ok.push(format!(
                    "browser opener may open: {d} and subdomains [{source}]"
                ));
            }
        }
    }
    // The cache-exec and Cypress checks the launch refuses on (#602), from the
    // same function, reusing this policy rather than generating it again.
    let launch_grants = match sandbox::launch_grants(&sandbox_config, &policy) {
        Ok(grants) => grants,
        Err(e) => {
            findings.push(Finding::blocking(
                format!("The launch refuses to start: {e}"),
                "fix the path the message names, or drop the entry with `cplt config set \
                 sandbox.allow_cache_exec <SUBDIR> --unset`",
            ));
            Vec::new()
        }
    };
    findings.extend(std::env::var_os("HOME").and_then(|h| state_split_finding(Path::new(&h))));
    // Linux below Landlock ABI 4 refuses every forced launch: no nudge there.
    #[cfg(target_os = "linux")]
    let can_force = sandbox::available_abi_version().is_some_and(|abi| abi >= 4);
    #[cfg(not(target_os = "linux"))]
    let can_force = true;
    // #1005 / #1010: the "new configs" nudges are for an existing user config.
    // A `--local` config does not count: `cplt trust accept` and `cplt link`
    // create one with only `sandbox.repo_dirs`, `cplt config init` creates the
    // global user config without touching `--local` overrides, and all five
    // nudges suggest global `cplt config set` commands.
    let has_config = config_path.is_some();
    if has_config {
        findings.extend(doctor::proxy_forced_nudge(&resolved, can_force));
        findings.extend(doctor::copilot_persistence_nudge(&resolved, active_agent));
    } else {
        findings.push(doctor::no_user_config_finding(has_local_config));
    }
    let mut cfg_findings = config_findings(
        &resolved,
        active_agent,
        cfg!(target_os = "macos"),
        gh_exec_token_available(&resolved, active_agent, keychain_substitute.as_ref()),
    );
    if !has_config {
        cfg_findings.retain(|f| !f.message.starts_with(INJECT_GITHUB_TOKEN_NUDGE));
    }
    findings.extend(cfg_findings);

    // ── enforcement: the regime, and why ──
    // After the policy: bubblewrap is probed with the wrapper the launch would
    // build from it, not an empty one.
    let bubblewrap = doctor::bubblewrap_state(
        resolved.use_bubblewrap,
        resolved.scratch_dir,
        &sandbox_config,
        &launch_grants,
    );
    let unmasked =
        doctor::unmasked_deny_paths(resolved.scratch_dir, &sandbox_config, &launch_grants);
    findings.extend(doctor::refuse_unenforced_nudge(
        &resolved,
        &bubblewrap,
        &unmasked,
    ));
    #[cfg(target_os = "linux")]
    if has_config {
        findings.extend(doctor::git_config_write_nudge(
            &resolved,
            matches!(bubblewrap, doctor::Bubblewrap::Usable(_)),
        ));
        findings.extend(doctor::mask_missing_deny_paths_nudge(
            &resolved,
            matches!(bubblewrap, doctor::Bubblewrap::Usable(_)),
        ));
    }
    // Not one of the five: Info, so --verbose only, and harmless for a new user.
    findings.extend(doctor::brief_nudge(&resolved));
    #[cfg(target_os = "macos")]
    {
        if Path::new("/usr/bin/sandbox-exec").exists() {
            println!("enforcement: Seatbelt (sandbox-exec)");
        } else {
            println!("enforcement: none — /usr/bin/sandbox-exec missing");
            findings.push(Finding {
                level: Level::Blocking,
                message: "Seatbelt is unavailable: /usr/bin/sandbox-exec is missing, so cplt \
                          cannot sandbox anything on this host."
                    .to_string(),
                fix: None,
            });
        }
    }
    #[cfg(target_os = "linux")]
    {
        let landlock = match sandbox::available_abi_version() {
            Some(abi) if abi < 4 => format!("Landlock ABI {abi} (no TCP port rules: proxy only)"),
            Some(abi) => format!("Landlock ABI {abi}"),
            None => {
                findings.push(Finding::blocking(
                    "Landlock is unavailable: cplt cannot sandbox anything on this kernel.",
                    "Linux 5.13+ with landlock in the LSM list (cat /sys/kernel/security/lsm); \
                     on WSL, check .wslconfig for a kernelCommandLine lsm= that omits it",
                ));
                "Landlock: unavailable".to_string()
            }
        };
        println!(
            "enforcement: {landlock} + seccomp · {}",
            bubblewrap.describe()
        );
        if !bubblewrap.active() {
            println!(
                "             → mount-level protections OFF (.git/hooks, agent host files, mise \
                 shims, Pi bin/, unix-socket masks)"
            );
        }
        let landlock_v9 = sandbox::available_abi_version().is_some_and(|abi| abi >= 9);
        if let Some(line) = sandbox::container_socket_line(
            &home_dir,
            resolved.allow_docker,
            resolved.allow_rootless_docker,
            // Doctor builds no deny masks of its own, so a bubblewrap mask is
            // reported as conditional below.
            &|p: &Path| {
                doctor_rootful_blocked(
                    landlock_v9,
                    bubblewrap.active(),
                    resolved.scratch_dir,
                    p.is_dir(),
                )
            },
        ) {
            let line = if landlock_v9 {
                line
            } else {
                line.replace("rootful masked:", "rootful masked if bubblewrap starts:")
            };
            println!("             {line}");
        }
        // Either key stops a launch that bubblewrap does not wrap.
        let needs_bwrap = if resolved.use_bubblewrap == Some(true) {
            Some("use_bubblewrap = true")
        } else {
            (!resolved.allow_git_config_write).then_some("allow_git_config_write = false")
        };
        if let Some(key) = needs_bwrap.filter(|_| !bubblewrap.active()) {
            findings.push(Finding::blocking(
                format!(
                    "{key} but {}: the launch refuses to start.",
                    bubblewrap.describe().trim_end_matches('.')
                ),
                doctor::needed_bubblewrap_fix(&bubblewrap),
            ));
        }
        findings.extend(doctor::bubblewrap_finding(
            &bubblewrap,
            needs_bwrap.map(|_| true).or(resolved.use_bubblewrap),
            doctor::apparmor_fix(),
        ));
    }
    // Brokered servers with a keychain login reach the bus only through
    // xdg-dbus-proxy on Linux (#849).
    let broker_specs = if cfg!(target_os = "linux") {
        cplt::mcp_broker::load(&cplt::mcp_broker::spec_dir(&home_dir), &[], &[]).specs
    } else {
        Vec::new()
    };
    let keychain_servers: Vec<String> = broker_specs
        .iter()
        .filter(|s| s.credential.keychain)
        .map(|s| s.id.clone())
        .collect();
    let broker_servers: Vec<String> = broker_specs.iter().map(|s| s.id.clone()).collect();
    if !broker_servers.is_empty() {
        findings.extend(doctor::disable_userns_finding(
            &broker_servers,
            cplt::mcp_broker::bwrap_disables_userns(),
        ));
    }
    let dbus_proxy_found = doctor::dbus_proxy_installed;
    findings.extend(doctor::dbus_proxy_finding(
        &keychain_servers,
        dbus_proxy_found(),
    ));

    // ── guards: the three verdicts an agent workflow hits first ──
    // The same decision `cplt check exec` and the launch make, for this repo.
    let named: Vec<&Path> = repo_paths.iter().map(PathBuf::as_path).collect();
    // `false`: only git and gh are asked about, which the WSL mask does not decide.
    let exec_ctx = check::ExecContext::for_launch(&resolved, &project_dir, &named, false);
    let mut gh_write_allowed: Vec<&str> = Vec::new();
    for (label, cmd) in [
        ("push feature", "git push origin HEAD:cplt-doctor-probe"),
        ("push main", "git push origin HEAD:main"),
        ("pr merge", "gh pr merge"),
    ] {
        let argv: Vec<String> = cmd.split(' ').map(String::from).collect();
        let e = check::explain_exec(&argv, &exec_ctx);
        println!("guard:       {label:<14}{}", e.decision.as_str());
        if label == "pr merge" && e.decision == check::Decision::Allowed {
            gh_write_allowed.push(label);
        }
        // A blocked feature-branch push breaks the branch-and-PR workflow;
        // the other two are blocked by design and need no explanation. A repo
        // with no remote has nowhere to push, so that block is no finding.
        if label == "push feature"
            && e.decision == check::Decision::Blocked
            && cplt::git::trusted_git()
                .is_some_and(|git| cplt::gh_proxy::launch_repo_facts(git, &project_dir, false).1)
        {
            findings.push(Finding::warning(
                format!("git guard refuses a feature-branch push here: {}", e.reason),
                e.fix,
            ));
        }
    }

    // ── settings and auth: the launch's own Keychain/token decision ──
    println!(
        "settings:    {}",
        doctor::settings_line(
            &resolved,
            active_agent,
            configured_quiet,
            cfg!(target_os = "linux")
        )
    );
    let macos = cfg!(target_os = "macos");
    // The value a variable will have in the child, as the launch's
    // `child_env_value` sees it: the launch's own env builder, so
    // --pass-env, --inherit-env and per-agent suppression match (#1092).
    let parent_env: Vec<(String, String)> = std::env::vars().collect();
    let sandbox_env = cplt::sandbox::build_sandbox_env(
        &parent_env,
        &resolved.pass_env,
        resolved.inherit_env,
        &[],
        None,
        None,
        active_agent,
    );
    let child_env = |k: &str| {
        if let Some((_, v)) = sandbox_env.vars.iter().rev().find(|(n, _)| n == k) {
            Some(v.clone())
        } else if sandbox_env.clear_first || sandbox_env.remove.iter().any(|n| n == k) {
            None
        } else {
            std::env::var(k).ok()
        }
    };
    let env_token = doctor_env_token(active_agent, &resolved.deny_env, &child_env);
    let opencode_v2 = active_agent == agent::Agent::OpenCode
        && agent_bin_result
            .as_ref()
            .is_ok_and(|bin| agent::is_opencode_v2(bin, &home_dir) != Some(false));
    if opencode_v2
        && let Ok(bin) = &agent_bin_result
        && let Some(note) =
            agent::opencode_version(bin, &home_dir).and_then(|v| agent::opencode_v2_untested(&v))
    {
        findings.push(Finding::warning(note, None));
    }
    if opencode_v2
        && let Some(note) = doctor::opencode_v2_auth_content_note(
            &cli.pass_env,
            &resolved.pass_env,
            resolved.inherit_env,
            std::env::var_os("OPENCODE_AUTH_CONTENT").is_some(),
        )
    {
        findings.push(Finding::warning(note, None));
    }
    // The launch's own decision, reason included (#1092).
    let copilot_handover = copilot_stored_token_handover(
        &resolved,
        keychain_substitute.as_ref(),
        host_gh_token_stored(&resolved, active_agent),
        cplt::sandbox::copilot_has_native_login(&home_dir),
    );
    let claude_nudge = cplt::sandbox::claude_keychain_nudge(
        active_agent,
        resolved.keychain_substitute,
        keychain_substitute.is_some(),
        macos,
    )
    .map(|_| "no CLAUDE_CODE_OAUTH_TOKEN: `claude setup-token` makes one".to_string());
    let kept_reason = cplt::sandbox::keychain_kept_reason(
        active_agent,
        resolved.keychain_substitute,
        &resolved.deny_env,
    )
    .or(claude_nudge);
    // Doctor path only: `gh auth token` here never runs on a launch.
    let auth = discover::discover_auth(&home_dir);
    let (keychain_line, auth_line, auth_finding) = doctor::auth_report(
        &doctor::AuthDecision {
            agent: active_agent,
            substitute: keychain_substitute.as_ref(),
            setting: resolved.keychain_substitute,
            kept_reason: kept_reason.as_deref(),
            macos,
            env_token,
            gh_login: auth.gh_cli_auth,
            other_login: !auth.keytar_nodes.is_empty()
                || cplt::sandbox::copilot_has_native_login(&home_dir),
            gh_handover: (!macos && active_agent == agent::Agent::Copilot)
                .then_some(copilot_handover),
            opencode_handover: auth.gh_cli_auth
                && resolved.gh_guard.enabled
                && resolved.scratch_dir
                && cplt::sandbox::opencode_handover_planned(
                    &child_env,
                    active_agent,
                    &resolved.deny_env,
                    keychain_substitute.as_ref(),
                    opencode_v2,
                )
                && cplt::agent::opencode_host_login(
                    &home_dir,
                    "probe",
                    cplt::agent::opencode_auth_store_refusal(&home_dir, |p| {
                        cplt::check::writable_tree_on_path(&policy, &home_dir, p).map(|(_, t)| t)
                    })
                    .as_deref(),
                )
                .is_some(),
        },
        &home_dir,
    );
    if let Some(line) = keychain_line {
        println!("keychain:    {line}");
    }
    // The agent's own login only: git's HTTPS credentials are the push line.
    println!("auth:        agent login: {auth_line}");
    findings.extend(auth_finding);
    let helper_env = push_helper_env(
        &resolved,
        active_agent,
        macos && active_agent.needs_keychain() && keychain_substitute.is_none(),
        &project_dir,
        &home_dir,
    );
    // An exported GH_TOKEN/GITHUB_TOKEN reaches gh too (#1144), not only a
    // stored login; same env builder and deny_env as the launch.
    let gh_token = doctor::gh_token_reachable(auth.gh_cli_auth, &helper_env);
    let push = doctor::push_remote(&project_dir, cplt::gh_proxy::gh_hosts(), helper_env);
    println!(
        "push:        {}",
        // The remote name comes from agent-writable git config.
        sanitize_terminal_text(&doctor::push_line(
            push.as_ref(),
            resolved.gh_guard.enabled,
            gh_token
        ))
    );
    let guard_fix = doctor::gh_guard_fix(cli.no_gh_guard);
    if let Some(hint) = doctor::push_hint(push.as_ref(), resolved.gh_guard.enabled, guard_fix) {
        if !gh_token {
            for label in &gh_write_allowed {
                println!("guard:       {}", doctor::no_credentials_note(label));
            }
        }
        findings.push(Finding::warning(hint, Some(guard_fix.to_string())));
    }
    println!();
    println!("{}", doctor::PASTE_HINT);
    println!();

    // ── mid-session degradations: the launch's own decisions, reported ──
    let guards_on = resolved.git_guard.enabled || resolved.gh_guard.enabled;
    findings.extend(doctor::scratch_off_finding(
        resolved.scratch_dir,
        guards_on,
        // Landlock also opens /tmp for exec under `allow_jvm_attach`; the
        // macOS profile keys on `allow_tmp_exec` alone (`sandbox_landlock.rs`,
        // `sandbox_profile.rs`).
        resolved.allow_tmp_exec || (cfg!(target_os = "linux") && resolved.allow_jvm_attach),
    ));
    findings.extend(doctor::quiet_upstream_finding(
        macos,
        configured_quiet,
        resolved.git_guard.enabled,
        resolved.scratch_dir,
    ));
    findings.extend(doctor::copilot_own_sandbox_finding(
        active_agent,
        agent_version.as_deref(),
        doctor::copilot_own_sandbox_enabled(&home_dir),
        !cplt::sandbox::copilot_sandbox_support_overridden(&resolved.pass_env, active_agent),
    ));
    let keyring = doctor::linux_keyring_finding(
        active_agent,
        cfg!(target_os = "linux"),
        std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some()
            || cplt::sandbox::SECRET_SERVICE_SKIP.get().is_some(),
        env_token.is_some()
            || matches!(
                keychain_substitute,
                Some(agent::KeychainSubstitute::SecretService(_))
            ),
        copilot_handover.is_ok(),
        &cplt::sandbox::secret_service_skip_reason(
            resolved.keychain_substitute,
            &resolved.deny_env,
            &home_dir,
        ),
    );
    // #933: the launch's `/login` line, unless the keyring finding already
    // names the same fix. Same inputs as the launch, no new probe.
    if keyring.is_none() && active_agent == agent::Agent::Copilot {
        findings.extend(doctor_login_finding(linux_login_hint(
            &resolved,
            &home_dir,
            cfg!(target_os = "linux"),
            keychain_substitute.is_some() || env_token.is_some(),
            copilot_handover.is_ok(),
            host_gh_token_stored(&resolved, active_agent).is_ok(),
            cplt::sandbox::SECRET_SERVICE_SKIP
                .get()
                .map(|s| s.reason(&home_dir)),
        )));
    }
    // A recorded skip has one specific fix: lead with it, not a clause in the fix.
    findings.extend(keyring.map(|mut f| {
        if let Some(skip) = cplt::sandbox::SECRET_SERVICE_SKIP.get() {
            f.message = format!(
                "Copilot's keyring login was not passed to the sandbox. {}",
                f.message
            );
            f.fix = Some(format!(
                "{}. Or set gh_guard.inject_token = true (with --force), or export a valid \
                 COPILOT_GITHUB_TOKEN",
                skip.reason(&home_dir)
            ));
        }
        f
    }));
    for message in write_granted_repos_messages(&resolved, &project_dir, &repo_paths)
        .into_iter()
        .chain(repo_under_no_exec_cache_messages(
            &resolved,
            &home_dir,
            &project_dir,
            &repo_paths,
        ))
        .chain(unlinked_child_repos_messages(&project_dir, &repo_paths))
        .chain(agent::antigravity_unmoved_plugins_warning(
            sandbox_config.persistence_skip,
        ))
        .chain(sandbox::gradle_home_writable_warning(
            &home_dir,
            std::iter::once(&project_dir)
                .chain(&policy_roots)
                .chain(&resolved.allow_write),
            &probe.existing_home_tool_dirs,
            &resolved.deny_paths,
        ))
        .chain(
            repo_config::load_repo_config(&project_dir)
                .ok()
                .flatten()
                .map(|loaded| {
                    let entry = trust::load_trust(&project_dir);
                    let verdict = trust::verdict(entry.as_ref(), &project_dir, &loaded);
                    let local = config::load_local(&project_dir).ok().flatten();
                    let unlinked = proposed_unlinked(&project_dir, &loaded, local.as_ref());
                    unlinked_proposed_repos_messages(
                        &project_dir,
                        &unlinked,
                        entry.as_ref(),
                        verdict,
                        &loaded.config.propose,
                    )
                })
                .unwrap_or_default(),
        )
    {
        findings.push(Finding::warning(message, None));
    }

    findings.extend(doctor::wsl_drive_project_finding(&project_dir, wsl));
    findings.extend(
        probe
            .git_common_dir_problem
            .as_ref()
            .map(|p| Finding::warning(p.message.clone(), Some(p.fix.clone()))),
    );
    // The same stated gap the Linux launch warns about (#1184).
    if cfg!(target_os = "linux") && !bubblewrap.active() {
        findings.extend(
            sandbox::host_tool_ro_overlays_unenforced_warning(&sandbox::host_tool_ro_overlays(
                &home_dir,
                resolved.readonly_host_tool_paths,
            ))
            .map(|w| Finding::warning(w, None)),
        );
    }
    findings.extend(doctor::pts_grant_finding(
        &policy,
        bubblewrap.active(),
        cfg!(target_os = "linux"),
    ));

    // Only for an agent that can run: "Pi will not start" under "Pi is not
    // installed" is noise.
    if agent_runnable {
        findings.extend(doctor::pi_lock_finding(active_agent, &policy, &home_dir));
    }

    // Tracked secrets under the .env deny — the same set `cplt check` reports
    // (#451), from the same function.
    let sensitive = tracked_sensitive_files(&project_dir, resolved.deny_key_files_by_extension);
    findings.extend(doctor::tracked_env_finding(
        &sensitive,
        resolved.allow_env_files,
        resolved.deny_key_files_by_extension && any_extension_only_match(&sensitive),
    ));

    // Tools as found on PATH — the shim, not its target.
    let tools: Vec<(&str, PathBuf)> = discover::TOOLS_TO_CHECK
        .iter()
        .filter_map(|name| discover::which_on_path(name).map(|p| (*name, p)))
        .collect();
    let mut tool_names: Vec<&str> = Vec::new();
    for (name, path) in &tools {
        let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
        if *name == "pnpm"
            && doctor_pnpm_shadowed
            && doctor_pnpm.as_ref().is_some_and(|pnpm| pnpm == &canon)
        {
            continue;
        }
        if agent::is_wsl_interop_binary(&canon, wsl) {
            let critical = discover::WSL_CRITICAL_TOOLS.contains(name);
            let msg = format!(
                "{name} resolves to {}, a Windows install reached through WSL interop{}",
                tilde(&canon),
                if critical {
                    ", which cannot run in the Linux sandbox."
                } else {
                    "; it does not start from a bubblewrap session, and without bubblewrap it \
                     runs outside the sandbox."
                }
            );
            findings.push(if critical {
                Finding::blocking(msg, format!("install {name} inside the WSL distro"))
            } else {
                Finding::warning(msg, None)
            });
            continue;
        }
        tool_names.push(name);
    }
    // Linux only: the LandlockPolicy IS the enforcement there. On macOS it is
    // a model of the SBPL profile that lacks the Homebrew exec grants, so a
    // mise shim into /opt/homebrew/Cellar reads as denied while the real
    // sandbox runs it (`cplt check path` shows the same model/probe gap).
    if cfg!(target_os = "linux") {
        let shim_inputs: Vec<doctor::ToolOnPath<'_>> =
            tools.iter().map(|(n, p)| (*n, p.as_path())).collect();
        findings.extend(doctor::shim_findings(&policy, &shim_inputs, &home_dir));
    }
    if !tool_names.contains(&"git") {
        findings.push(Finding::warning(
            "git not found on PATH: the git guard, the session audit and repo config trust \
             all need it."
                .to_string(),
            None,
        ));
    }

    // Detector diagnostics carry their own remedy (#434); they are findings,
    // the ecosystem list itself is `cplt init`'s business.
    for diag in cplt::detect::detect_project_recursive(&project_dir).diagnostics {
        // "allow_docker is not proposed" is false for someone who has it.
        if diag.detector == "docker" && (resolved.allow_docker || resolved.allow_rootless_docker) {
            continue;
        }
        findings.push(Finding::warning(
            format!("[{}] {}", diag.detector, diag.message),
            None,
        ));
    }

    let agents_on_path: Vec<&str> = agent::Agent::ALL
        .iter()
        .filter(|a| **a != agent::Agent::Shell)
        .map(agent::Agent::binary_name)
        .filter(|b| discover::which_on_path(b).is_some())
        .collect();
    if !agents_on_path.is_empty() {
        ok.push(format!("agents on PATH: {}", agents_on_path.join(", ")));
    }
    if !tool_names.is_empty() {
        ok.push(format!("tools: {}", tool_names.join(" ")));
    }

    // Suggestions only: they would crowd out the problems in the short view.
    if !verbose {
        findings.retain(|f| f.level != doctor::Level::Info);
    }
    print!("{}", doctor::render(&findings, &ok, !verbose, &home_dir));

    if verbose {
        println!();
        println!("── inventory (absolute paths: not paste-safe) ──");
        println!("project:  {}", tilde(&project_dir));
        println!("home:     ~");
        // The effective grants, after presets, repo proposals and the
        // build-credential expansion: what a launch would hand the sandbox.
        for (key, paths) in [
            ("allow.read", &resolved.allow_read),
            ("allow.write", &resolved.allow_write),
            ("deny.paths", &resolved.deny_paths),
        ] {
            let shown: Vec<String> = paths.iter().map(|p| tilde(p)).collect();
            println!(
                "{key:<12} {}",
                if shown.is_empty() {
                    "none".to_string()
                } else {
                    shown.join(", ")
                }
            );
        }
        println!();
        discover::discover_all(&home_dir, &project_dir).print_report(&home_dir, active_agent);
        print_project_ecosystems(&project_dir);
    }

    if fix {
        let dbus = (!keychain_servers.is_empty() && !dbus_proxy_found())
            .then_some(cplt::host_fix::Problem::DbusProxyMissing);
        match cplt::host_fix::problem(&bubblewrap, doctor::apparmor_restricts_userns()).or(dbus) {
            Some(p) => {
                println!();
                let fixed = || {
                    if p == cplt::host_fix::Problem::DbusProxyMissing {
                        return dbus_proxy_found();
                    }
                    matches!(
                        doctor::bubblewrap_state(
                            resolved.use_bubblewrap,
                            resolved.scratch_dir,
                            &sandbox_config,
                            &launch_grants,
                        ),
                        doctor::Bubblewrap::Usable(_)
                    )
                };
                if cplt::host_fix::offer(p, cli.yes, cli.print_profile, None, &fixed) {
                    // Diagnose again, so the findings and the exit status
                    // are those of the fixed host.
                    println!();
                    return run_doctor(cli, verbose, false);
                }
            }
            None => println!("\n--fix: nothing here has an automatic fix."),
        }
    }

    if doctor::exit_nonzero(&findings) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// The `Project ecosystems` block of `cplt doctor --verbose`.
fn print_project_ecosystems(project_dir: &Path) {
    let report = cplt::detect::detect_project_recursive(project_dir);
    if report.detections.is_empty() && report.workspace_members.is_empty() {
        return;
    }
    println!(
        "{}{}[doctor]{} {}Project ecosystems{}",
        ui::stdout_color(ui::BOLD),
        ui::stdout_color(ui::BLUE),
        ui::stdout_color(ui::RESET),
        ui::stdout_color(ui::BOLD),
        ui::stdout_color(ui::RESET)
    );
    for d in &report.detections {
        println!(
            "  {}✓{} {}",
            ui::stdout_color(ui::GREEN),
            ui::stdout_color(ui::RESET),
            d.name
        );
    }
    if !report.workspace_members.is_empty() {
        let sources: BTreeSet<String> = report
            .workspace_members
            .iter()
            .map(|m| m.source.to_string())
            .collect();
        let source_label = sources.into_iter().collect::<Vec<_>>().join(", ");
        println!();
        println!(
            "  {}Workspace members ({}){}",
            ui::stdout_color(ui::BOLD),
            source_label,
            ui::stdout_color(ui::RESET),
        );
        for member in &report.workspace_members {
            let ecosystems: Vec<&str> = member.detections.iter().map(|d| d.name).collect();
            if ecosystems.is_empty() {
                println!(
                    "    {}•{} {}",
                    ui::stdout_color(ui::DIM),
                    ui::stdout_color(ui::RESET),
                    member.relative_path
                );
            } else {
                println!(
                    "    {}✓{} {}: {}",
                    ui::stdout_color(ui::GREEN),
                    ui::stdout_color(ui::RESET),
                    member.relative_path,
                    ecosystems.join(", ")
                );
            }
        }
    }
    if !project_dir.join(".cplt.toml").exists() {
        println!();
        println!(
            "  {}→{} Run `cplt init` to generate .cplt.toml",
            ui::stdout_color(ui::BLUE),
            ui::stdout_color(ui::RESET),
        );
    }
}

fn init_config() -> ExitCode {
    let Some(path) = config::config_path() else {
        ui::error("Cannot determine config path ($HOME not set)");
        return ExitCode::FAILURE;
    };

    // symlink_metadata: a dangling symlink counts as existing, so init never
    // writes through it.
    if path.symlink_metadata().is_ok() {
        ui::error(&format!(
            "Config file already exists: {}\nEdit it directly, or remove it first to regenerate.",
            path.display()
        ));
        return ExitCode::FAILURE;
    }

    // Create parent directory
    if let Some(parent) = path.parent()
        && let Err(e) = std::fs::create_dir_all(parent)
    {
        ui::error(&format!("Cannot create config directory: {e}"));
        return ExitCode::FAILURE;
    }

    // Forced proxy is the new default (#822), except where it cannot launch:
    // Linux below Landlock ABI 4 refuses every forced launch.
    #[cfg(target_os = "linux")]
    let can_force = sandbox::available_abi_version().is_some_and(|abi| abi >= 4);
    #[cfg(not(target_os = "linux"))]
    let can_force = true;
    let mut contents = config::default_config_contents();
    if !can_force {
        contents = contents.replace("\nforced = true\n", "\n# forced = true\n");
    }
    // create_new (O_EXCL) closes the race with the check above.
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, contents.as_bytes()));
    match written {
        Ok(()) => {
            ui::ok(&format!("Config file created: {}", path.display()));
            if can_force {
                ui::info(
                    "proxy.forced = true: all traffic goes through the proxy. Turn it off with \
                     `cplt config set --force proxy.forced false` (weakens the sandbox).",
                );
            }
            ui::info("Edit it to customize sandbox defaults.");
            ExitCode::SUCCESS
        }
        Err(e) => {
            ui::error(&format!("Cannot write config file: {e}"));
            ExitCode::FAILURE
        }
    }
}

fn run_config_command(action: ConfigAction) -> ExitCode {
    match action {
        ConfigAction::Validate => run_config_validate(),
        ConfigAction::Show => run_config_show(),
        ConfigAction::Path { local } => run_config_path(local),
        ConfigAction::Init => init_config(),
        ConfigAction::Get { key, json } => run_config_get(&key, json),
        ConfigAction::Set {
            key,
            values,
            append,
            unset,
            force,
            repo,
            global: _,
            local,
        } => {
            let values: Vec<&str> = values.iter().map(String::as_str).collect();
            run_config_set(&key, &values, append, unset, force, repo, local)
        }
        ConfigAction::Unset {
            key,
            values,
            repo,
            global: _,
            local,
        } => {
            // Unset never needs --force: security_confirmation skips removals.
            let values: Vec<&str> = values.iter().map(String::as_str).collect();
            run_config_set_via(&key, &values, false, true, false, repo, local, true)
        }
        ConfigAction::Explain { key } => run_config_explain(key.as_deref()),
        ConfigAction::Hosts { agent, json } => run_config_hosts(&agent, json),
        ConfigAction::Local(LocalAction::List) => run_config_local_list(),
    }
}

/// The project's local config, for the read-only display commands.
///
/// `None` outside a repository, when there is no file, or when the loader
/// refused to apply one (a stale remote) — in which case it has already said
/// so, and showing its keys as if they were in force would be a lie.
fn local_for_display() -> Option<config::LoadedConfig> {
    let project_dir = detect_project_root()?;
    match config::load_local(&project_dir) {
        Ok(local) => local,
        Err(e) => {
            ui::warn(&e.to_string());
            None
        }
    }
}

fn run_config_validate() -> ExitCode {
    let loaded = match config::Config::load_file() {
        Ok(Some(l)) => l,
        Ok(None) => {
            let path_hint = config::config_path()
                .map(|p| format!(" (looked for {})", p.display()))
                .unwrap_or_default();
            ui::info(&format!("No config file found{path_hint}"));
            ui::info("Run `cplt config init` to create one.");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            ui::error(&e.to_string());
            return ExitCode::FAILURE;
        }
    };

    ui::info(&format!("Validating {}", loaded.path.display()));

    let diagnostics = config::validate_config(&loaded.raw);

    if diagnostics.is_empty() {
        ui::ok("Config OK ✓");
        return ExitCode::SUCCESS;
    }

    let mut has_errors = false;
    for d in &diagnostics {
        match d.level {
            config::DiagnosticLevel::Error => {
                has_errors = true;
                ui::error(&d.message);
            }
            config::DiagnosticLevel::Warning => {
                ui::warn(&d.message);
            }
            _ => {
                ui::info(&d.message);
            }
        }
    }

    if has_errors {
        ExitCode::FAILURE
    } else {
        ui::ok("Config OK ✓ (with warnings)");
        ExitCode::SUCCESS
    }
}

fn run_config_show() -> ExitCode {
    let loaded = match config::Config::load_file() {
        Ok(l) => l,
        Err(e) => {
            ui::error(&e.to_string());
            return ExitCode::FAILURE;
        }
    };

    let local = local_for_display();
    config::display_config(loaded.as_ref(), local.as_ref());
    // What the launch resolves from the files (preset included), so an approved
    // repo `allow_localhost_any` is shown as ignored under proxy.forced (#674).
    let proxy_forced = loaded
        .as_ref()
        .map(|l| l.config.clone())
        .unwrap_or_default()
        .merge_with_local(
            local.as_ref().map(|l| &l.config),
            config::CliFlags::default(),
        )
        .is_ok_and(|r| r.proxy_forced);

    // Show repo config if present
    let project_dir = detect_project_root().or_else(|| std::env::current_dir().ok());
    show_managed_config(loaded.as_ref(), local.as_ref(), project_dir.as_deref());
    if let Some(ref dir) = project_dir {
        match repo_config::load_repo_config(dir) {
            Ok(Some(loaded_repo)) => {
                display_repo_config(&loaded_repo, dir, proxy_forced);
            }
            Err(e) => {
                eprintln!();
                eprintln!(
                    "{}[cplt] Repo config error: {e}{}",
                    ui::color(ui::YELLOW),
                    ui::color(ui::RESET)
                );
            }
            Ok(None) => {} // No .cplt.toml in HEAD — explained below if one is on disk
        }
        warn_repo_config_discrepancy(dir);
    }

    ExitCode::SUCCESS
}

/// The managed layer (#1095) in `config show`: each value tagged with its
/// source. Same trust rule as a launch (fixed dirs in the passwd home); the
/// extra writable-tree refusal leaves out the agent's own dirs.
fn show_managed_config(
    loaded: Option<&config::LoadedConfig>,
    local: Option<&config::LoadedConfig>,
    project_dir: Option<&Path>,
) {
    let Some(managed) = load_managed_for_display(loaded, local, project_dir) else {
        return;
    };
    println!();
    match managed {
        Ok(m) => {
            println!("Managed config ({}):", m.display_path());
            for d in &m.allow_private_domains {
                println!("  proxy.allow_private_domains = {d}  [{}]", m.tag());
            }
            for d in &m.allow_domains {
                println!("  allow.domains = {d}  [{}]", m.tag());
            }
        }
        Err(line) => ui::warn(&line),
    }
}

/// The managed layer as `config show` and `config get` see it.
fn load_managed_for_display(
    loaded: Option<&config::LoadedConfig>,
    local: Option<&config::LoadedConfig>,
    project_dir: Option<&Path>,
) -> Option<Result<config::ManagedConfig, String>> {
    if std::env::var_os(config::MANAGED_CONFIG_ENV).is_none_or(|v| v.is_empty()) {
        return None;
    }
    let resolved = loaded
        .map(|l| l.config.clone())
        .unwrap_or_default()
        .merge_with_local(local.map(|l| &l.config), config::CliFlags::default());
    let allow_write = resolved.map(|r| r.allow_write).unwrap_or_default();
    let writable = match (std::env::var_os("HOME"), project_dir) {
        (Some(home), Some(project)) => {
            managed_layer_writable(Path::new(&home), project, &[], &allow_write)
        }
        _ => Vec::new(),
    };
    config::load_managed(|| writable)
}

/// Whether an `--unset` left the repo config's content as it was. Compares
/// parsed values with empty tables pruned, since the setter may create an
/// empty `[propose]` or `[deny]` on its way to a value that is not there.
fn repo_doc_unchanged(before: &str, after: &toml_edit::DocumentMut) -> bool {
    fn prune(t: &mut toml::Table) {
        for (_, v) in t.iter_mut() {
            if let toml::Value::Table(sub) = v {
                prune(sub);
            }
        }
        t.retain(|_, v| !matches!(v, toml::Value::Table(sub) if sub.is_empty()));
    }
    let parse = |s: &str| {
        let mut t: toml::Table = s.parse().unwrap_or_default();
        prune(&mut t);
        t
    };
    parse(before) == parse(&after.to_string())
}

fn display_repo_config(
    loaded: &repo_config::LoadedRepoConfig,
    project_dir: &std::path::Path,
    proxy_forced: bool,
) {
    let dim = ui::stdout_color(ui::DIM);
    let green = ui::stdout_color(ui::GREEN);
    let yellow = ui::stdout_color(ui::YELLOW);
    let blue = ui::stdout_color(ui::BLUE);
    let nc = ui::stdout_color(ui::RESET);

    println!();
    println!("{blue}[cplt]{nc} ── Repo Config (.cplt.toml) ────────────────────────");
    println!(
        "{blue}[cplt]{nc}  {dim}Source:{nc} {}",
        source_label(loaded.source)
    );
    println!(
        "{blue}[cplt]{nc}  {dim}Path:{nc}   {}/.cplt.toml",
        project_dir.display()
    );
    println!();

    let rc = &loaded.config;

    // [deny]
    let deny_env = repo_config::applied_deny_env(&rc.deny);
    if !rc.deny.paths.is_empty() || !deny_env.is_empty() {
        println!("{blue}[cplt]{nc}  {dim}[deny]{nc} {green}{LABEL_DENY_APPLIED}{nc}");
        for p in &rc.deny.paths {
            println!("{blue}[cplt]{nc}    paths   = {p}");
        }
        for v in &deny_env {
            println!("{blue}[cplt]{nc}    env     = {v}");
        }
        warn_glob_like_deny_paths(
            &repo_config::glob_like_deny_paths(rc, &loaded.dir),
            ".cplt.toml",
        );
        println!();
    }
    warn_skipped_deny_env(&repo_config::skipped_deny_env(&rc.deny, &[]), ".cplt.toml");

    // Tighten-only proposals turn a guard on without approval, like [deny]; the
    // launch applies them only as `true`. Shown apart from [allow], which
    // `proposed_keys` (and so the branch below) never covers.
    let guards: Vec<&str> = config::PROPOSE_BOOLS
        .iter()
        .filter(|row| row.tighten_only && (row.propose)(&rc.propose) == Some(true))
        .map(|row| row.key)
        .collect();
    if !guards.is_empty() {
        println!("{blue}[cplt]{nc}  {dim}[guards]{nc} {green}{LABEL_DENY_APPLIED}{nc}");
        for g in guards {
            println!("{blue}[cplt]{nc}    {g:<30} = true");
        }
        println!();
    }

    // [propose]
    let proposed = repo_config::proposed_keys(&rc.propose);
    if proposed.is_empty() {
        if loaded.propose_dropped {
            // The file requests plenty; none of it reached this command.
            println!(
                "{blue}[cplt]{nc}  {dim}The permissions this file asks for are ignored while \
                 it is uncommitted.{nc}"
            );
        } else {
            println!("{blue}[cplt]{nc}  {dim}No additional permissions requested.{nc}");
        }
    } else {
        // The launch gate's rule. Key names alone said "approved" for a
        // proposal whose values changed, or one approved in another checkout,
        // while the launch granted nothing (#635).
        let trust_entry = trust::load_trust(project_dir);
        let st = trust_state(project_dir, loaded, trust_entry.as_ref());
        let is_approved = |key: &str| st.proposed.iter().any(|&(k, a)| k == key && a);

        let header_status = if st.state == "approved" {
            format!("{green}{LABEL_ALLOW_APPROVED}{nc}")
        } else {
            format!("{yellow}{LABEL_ALLOW_PENDING}{nc}")
        };
        println!("{blue}[cplt]{nc}  {dim}[allow]{nc} {header_status}");
        if !matches!(st.state, "approved" | "pending") {
            println!("{blue}[cplt]{nc}  {yellow}⚠ {}{nc}", st.message);
        }

        // Booleans
        let bools: &[(&str, Option<bool>)] = &[
            ("allow_localhost_any", rc.propose.allow_localhost_any),
            ("allow_jvm_attach", rc.propose.allow_jvm_attach),
            ("allow_msbuild", rc.propose.allow_msbuild),
            ("gradle_init", rc.propose.gradle_init),
            ("allow_docker", rc.propose.allow_docker),
            ("allow_rootless_docker", rc.propose.allow_rootless_docker),
            ("allow_tmp_exec", rc.propose.allow_tmp_exec),
            ("allow_gpg_signing", rc.propose.allow_gpg_signing),
            (
                "allow_lifecycle_scripts",
                rc.propose.allow_lifecycle_scripts,
            ),
            ("allow_env_files", rc.propose.allow_env_files),
            ("allow_browser", rc.propose.allow_browser),
        ];
        for (name, val) in bools {
            if let Some(v) = val {
                let approved = is_approved(name);
                let status = if approved {
                    format!("{green}{STATUS_APPROVED}{nc}")
                } else {
                    format!("{yellow}{STATUS_PENDING}{nc}")
                };
                let ignored = config::localhost_any_ignored_suffix(
                    *name == "allow_localhost_any" && *v && proxy_forced,
                );
                println!("{blue}[cplt]{nc}    {name:<30} = {v}  {status}{ignored}");
            }
        }

        // Arrays
        if !rc.propose.allow.read.is_empty() {
            println!("{blue}[cplt]{nc}    {dim}allow.read:{nc}");
            for p in &rc.propose.allow.read {
                println!("{blue}[cplt]{nc}      {p}");
            }
        }
        if !rc.propose.allow.write.is_empty() {
            println!("{blue}[cplt]{nc}    {dim}allow.write:{nc}");
            for p in &rc.propose.allow.write {
                println!("{blue}[cplt]{nc}      {p}");
            }
        }
        if !rc.propose.allow.ports.is_empty() {
            println!(
                "{blue}[cplt]{nc}    allow.ports            = {:?}",
                rc.propose.allow.ports
            );
        }
        if !rc.propose.allow.localhost.is_empty() {
            println!(
                "{blue}[cplt]{nc}    allow.localhost         = {:?}",
                rc.propose.allow.localhost
            );
        }
        if !rc.propose.proxy.allow_private_domains.is_empty() {
            println!(
                "{blue}[cplt]{nc}    proxy.allow_private_domains = {:?}",
                rc.propose.proxy.allow_private_domains
            );
        }
    }

    println!("{blue}[cplt]{nc} ──────────────────────────────────────────────────────");
}

fn run_config_path(local: bool) -> ExitCode {
    if local {
        let Some(project_dir) = detect_project_root() else {
            ui::error(NOT_A_REPOSITORY);
            return ExitCode::FAILURE;
        };
        let Some(p) = config::local_path(&project_dir) else {
            ui::error("Cannot determine config path ($HOME not set)");
            return ExitCode::FAILURE;
        };
        println!("{}", p.display());
        return ExitCode::SUCCESS;
    }
    if let Some(p) = config::config_path() {
        println!("{}", p.display());
        // stderr, and only for a person: `$EDITOR $(cplt config path)` stays clean.
        if io::stderr().is_terminal() {
            ui::info(
                "config.toml, trust/ and local/ live in $XDG_CONFIG_HOME/cplt once config.toml or trust/ exists there, else in ~/.config/cplt.",
            );
        }
        ExitCode::SUCCESS
    } else {
        ui::error("Cannot determine config path ($HOME not set)");
        ExitCode::FAILURE
    }
}

/// `cplt config hosts` lists: the agent's part of an allowlist under a user
/// `allowed_domains` file, and under `proxy.default_allowlist`. Both come from
/// [`agent_allowlist`], the function the proxy and `cplt check` use, so the
/// output is the effective list on this machine, not a copy of the constants.
fn config_hosts(agent: agent::Agent, deny_env: &[String]) -> (Vec<String>, Vec<String>) {
    (
        agent_allowlist(agent, false, true, deny_env),
        agent_allowlist(agent, true, false, deny_env),
    )
}

/// The repo's `deny.env`, as a launch here would apply it: it only tightens,
/// so it counts without trust.
fn repo_deny_env() -> Vec<String> {
    detect_project_root()
        .and_then(|d| repo_config::load_repo_config(&d).ok().flatten())
        .map(|l| l.config.deny.env)
        .unwrap_or_default()
}

/// `cplt config hosts --json` output. nav-pilot reads this instead of keeping
/// its own copy of the lists; bump `version` on any breaking change to the shape.
fn config_hosts_json(agent: agent::Agent, deny_env: &[String]) -> serde_json::Value {
    let (agent_hosts, default_allowlist) = config_hosts(agent, deny_env);
    serde_json::json!({
        "version": 1,
        "agent_hosts": agent_hosts,
        "default_allowlist": default_allowlist,
    })
}

fn run_config_hosts(name: &str, json: bool) -> ExitCode {
    let agent = match name.parse::<agent::Agent>() {
        Ok(a) => a,
        Err(e) => {
            ui::error(&e);
            return ExitCode::FAILURE;
        }
    };
    let deny_env = repo_deny_env();
    if json {
        println!("{}", config_hosts_json(agent, &deny_env));
    } else {
        let (agent_hosts, default_allowlist) = config_hosts(agent, &deny_env);
        println!("Agent hosts (added to any active allowlist; a blocklist entry still wins):");
        for h in agent_hosts {
            println!("  {h}");
        }
        println!("Default allowlist (proxy.default_allowlist):");
        for h in default_allowlist {
            println!("  {h}");
        }
    }
    ExitCode::SUCCESS
}

/// `config get --json`: errors are JSON on stdout too, so a launcher parses one stream.
fn run_config_get_json(key: &str) -> ExitCode {
    let fail = |code: u8, msg: &str, what: &str| {
        println!(
            "{}",
            serde_json::json!({"schema": 1, "error": what, "key": key})
        );
        ui::error(msg);
        ExitCode::from(code)
    };
    let key_info = match config::lookup_key(key) {
        Ok(k) => k,
        Err(e) => return fail(2, &e.to_string(), "unknown key"),
    };
    let loaded = match config::Config::load_file() {
        Ok(l) => l,
        Err(e) => return fail(1, &e.to_string(), "cannot load config"),
    };
    // Launch refuses a bad local config; a launcher must not read "no local layer" instead.
    let local = match detect_project_root().map(|d| config::load_local(&d)) {
        Some(Err(e)) => return fail(1, &e.to_string(), "cannot load local config"),
        Some(Ok(l)) => l,
        None => None,
    };
    let project_dir = detect_project_root().or_else(|| std::env::current_dir().ok());
    // The comparison merges here and in the loader are muted: the final
    // resolution in `key_json` is the one that may warn.
    cplt::ui::MUTE_WARN.store(true, std::sync::atomic::Ordering::Relaxed);
    let managed_loaded =
        load_managed_for_display(loaded.as_ref(), local.as_ref(), project_dir.as_deref());
    cplt::ui::MUTE_WARN.store(false, std::sync::atomic::Ordering::Relaxed);
    let managed = match managed_loaded {
        Some(Ok(m)) => Some(m),
        Some(Err(line)) => {
            ui::warn(&line);
            None
        }
        None => None,
    };
    // The launch gate's own rule: only a current approval bound to this checkout grants.
    cplt::ui::MUTE_WARN.store(true, std::sync::atomic::Ordering::Relaxed);
    let refuse_invalid = loaded
        .as_ref()
        .map(|l| l.config.clone())
        .unwrap_or_default()
        .merge_with_local(
            local.as_ref().map(|l| &l.config),
            config::CliFlags::default(),
        )
        .is_ok_and(|r| r.refuse_invalid_repo_config);
    cplt::ui::MUTE_WARN.store(false, std::sync::atomic::Ordering::Relaxed);
    let repo = match project_dir.as_deref().map(repo_config::load_repo_config) {
        Some(Err(e)) if refuse_invalid => {
            return fail(
                1,
                &format!("Cannot load .cplt.toml: {e}"),
                "invalid .cplt.toml",
            );
        }
        Some(Ok(Some(l)))
            if refuse_invalid && repo_config::has_unknown_tightening_keys(&l.config) =>
        {
            return fail(
                1,
                ".cplt.toml has [deny] keys this cplt does not understand",
                "invalid .cplt.toml",
            );
        }
        Some(Ok(l)) => l,
        _ => None,
    };
    let layer = project_dir
        .as_deref()
        .map(|dir| config::RepoLayer::new(repo.as_ref(), dir));
    match config::key_json(
        key_info,
        loaded.as_ref(),
        local.as_ref(),
        layer.as_ref(),
        managed.as_ref(),
    ) {
        Ok(Some(v)) => {
            println!("{v}");
            ExitCode::SUCCESS
        }
        Ok(None) => fail(
            3,
            &format!("{key}: --json supports booleans and lists only; use `cplt config get {key}`"),
            "unsupported key type for --json",
        ),
        Err(e) => fail(1, &e, "cannot resolve config"),
    }
}

fn run_config_get(key: &str, json: bool) -> ExitCode {
    if json {
        return run_config_get_json(key);
    }
    let key_info = match config::lookup_key(key) {
        Ok(k) => k,
        Err(e) => {
            ui::error(&e.to_string());
            return ExitCode::FAILURE;
        }
    };

    let loaded = match config::Config::load_file() {
        Ok(l) => l,
        Err(e) => {
            ui::error(&e.to_string());
            return ExitCode::FAILURE;
        }
    };

    let local = local_for_display();
    let (value, layer) = config::get_config_value(key_info, loaded.as_ref(), local.as_ref());
    println!("{value}");
    match layer {
        config::ConfigLayer::Baseline => eprintln!(
            "{}[cplt]{} (default, not set in config file)",
            ui::color(ui::BLUE),
            ui::color(ui::RESET)
        ),
        config::ConfigLayer::Local => eprintln!(
            "{}[cplt]{} (local, this project only)",
            ui::color(ui::BLUE),
            ui::color(ui::RESET)
        ),
        _ => {}
    }
    // #1097: managed entries add to the user's list; tag them, on stderr so
    // the stdout value stays the user's own.
    if key == "allow.domains" {
        let project_dir = detect_project_root().or_else(|| std::env::current_dir().ok());
        match load_managed_for_display(loaded.as_ref(), local.as_ref(), project_dir.as_deref()) {
            Some(Ok(m)) => {
                for d in &m.allow_domains {
                    eprintln!("{d}  [{}]", m.tag());
                }
            }
            Some(Err(line)) => ui::warn(&line),
            None => {}
        }
    }
    ExitCode::SUCCESS
}

fn run_config_set(
    key: &str,
    values: &[&str],
    append: bool,
    unset: bool,
    force: bool,
    repo: bool,
    local: bool,
) -> ExitCode {
    run_config_set_via(key, values, append, unset, force, repo, local, false)
}

/// `via_unset`: the user typed `config unset`, so messages name that form.
#[allow(clippy::too_many_arguments)]
fn run_config_set_via(
    key: &str,
    values: &[&str],
    append: bool,
    unset: bool,
    force: bool,
    repo: bool,
    local: bool,
    via_unset: bool,
) -> ExitCode {
    let key_info = match config::lookup_key(key) {
        Ok(info) => info,
        Err(e) => {
            ui::error(&e.to_string());
            return ExitCode::FAILURE;
        }
    };

    // Validate flag combinations
    if values.len() > 1 && !key_info.value_type.is_array() {
        ui::error(&format!(
            "{key} takes a single value, got {}. Only array keys take several.",
            values.len()
        ));
        return ExitCode::FAILURE;
    }
    if unset && !values.is_empty() && !key_info.value_type.is_array() {
        ui::error(if via_unset {
            "config unset takes a value only for array keys"
        } else {
            "--unset does not take a value (except for array keys)"
        });
        return ExitCode::FAILURE;
    }
    if unset && append {
        ui::error("--unset and --append are mutually exclusive");
        return ExitCode::FAILURE;
    }
    if !unset && values.is_empty() {
        ui::error(&format!(
            "missing value for {key}\n  Usage: cplt config set {key} <VALUE>"
        ));
        return ExitCode::FAILURE;
    }

    // ── Repo mode ───────────────────────────────────────────────────
    if repo {
        return run_config_set_repo(key, key_info, values, unset, force);
    }

    // `sandbox.repo_dirs` is local-layer only. Writing it globally would produce
    // a file the next launch warns about and ignores; refuse here instead, and
    // name the flag that makes it work.
    if !local && config::layer_only_flag(key_info) == Some("--local") {
        ui::error(&format!(
            "sandbox.repo_dirs is per-project, not machine-wide: a repository list in \
             your global config would attach to every session.\n  \
             Use --local, from inside the launch repository:\n  \
             cplt config set --local {key} {}",
            if values.is_empty() {
                "<DIR>".to_string()
            } else {
                values.join(" ")
            }
        ));
        return ExitCode::FAILURE;
    }

    // `gh_guard.hosts` is global-only: a per-checkout list would widen which
    // hosts the gh guard scopes for one repository's sessions.
    if local && key == "gh_guard.hosts" {
        ui::error(
            "gh_guard.hosts is machine-wide only, not per-project.\n  \
             Use: cplt config set gh_guard.hosts <HOST>",
        );
        return ExitCode::FAILURE;
    }

    // ── Global mode (default) ───────────────────────────────────────

    // deny.env is repo-local only (not in global config file schema)
    if config::layer_only_flag(key_info) == Some("--repo") {
        ui::error(
            "deny.env is only supported in repo-local config (.cplt.toml).\n  Use: cplt config set --repo deny.env <VALUE>",
        );
        return ExitCode::FAILURE;
    }

    // ── Local mode ──────────────────────────────────────────────────
    // Same op, same validation, same --force gate; only the target file and
    // the `[local]` header differ.
    let local_project = if local {
        let Some(project_dir) = detect_project_root() else {
            ui::error(NOT_A_REPOSITORY);
            return ExitCode::FAILURE;
        };
        Some(project_dir)
    } else {
        None
    };
    // A deny on the root or the firmlink root is refused at launch; refuse it
    // here first (#1156).
    if key == "deny.paths" && !unset {
        for val in values {
            let path = match config::canonicalize_strict(&config::expand_tilde(val)) {
                Ok(c) => c,
                // `/.nofollow`: the root in disguise.
                Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => PathBuf::from("/"),
                Err(_) => continue,
            };
            if let Err(e) = sandbox::refuse_filesystem_root(key, &path) {
                ui::error(&e);
                return ExitCode::FAILURE;
            }
        }
    }
    // A grant no launch can honour is refused here, with the same words the
    // launch would have used (#306). Accepting it at write time and refusing it
    // at read time is the same question answered twice, differently — and the
    // user finds out at the next launch, about a line they added and have
    // probably forgotten.
    if matches!(
        key,
        "allow.read" | "allow.write" | "allow.exec" | "allow.socket"
    ) && !unset
    {
        let home = std::env::var("HOME").map(PathBuf::from).unwrap_or_default();
        for val in values {
            let mut path = config::expand_tilde(val);
            // Same canonical form the launch checks, so a symlink to `/` or
            // `/.nofollow` is refused here too. A path that does not exist yet
            // keeps its spelling.
            match config::canonicalize_strict(&path) {
                Ok(c) => path = c,
                Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
                    ui::error(&format!(
                        "{key} {val} resolves to the filesystem root, which cplt refuses. \
                         Name a specific path instead."
                    ));
                    return ExitCode::FAILURE;
                }
                Err(_) => {}
            }
            if let Err(e) = sandbox::validate_grant_path(key, &path, &home) {
                ui::error(&e);
                return ExitCode::FAILURE;
            }
            if let Some(w) = sandbox::state_ancestor_warning(
                key,
                &path,
                &home,
                if local {
                    sandbox::GrantLayer::Local
                } else {
                    sandbox::GrantLayer::Global
                },
            ) {
                ui::warn(&w);
            }
            // The exec-overlap refusal needs the resolved config the launch builds,
            // so this is the part of it that a single grant can be judged against:
            // the trees that are writable whatever else is configured. An overlap
            // with an `allow.write` the user adds LATER still surfaces at launch.
            if key == "allow.exec" {
                let writable = sandbox::session_writable_roots(
                    Path::new("/nonexistent-project"),
                    &[],
                    &[],
                    &[],
                );
                let tool_dirs: Vec<PathBuf> = sandbox::HOME_TOOL_DIRS
                    .iter()
                    .filter(|d| d.write)
                    .map(|d| home.join(d.path))
                    .collect();
                if let Some(tree) = writable
                    .iter()
                    .chain(tool_dirs.iter())
                    .find(|t| path.starts_with(t) || t.starts_with(&path))
                {
                    ui::error(&format!(
                        "allow.exec {val} overlaps {}, which is writable in every session.\n  \
                     A tree that is both writable and executable lets the agent drop a binary \
                     and run it, and neither backend can subtract the write from the exec — so \
                     the launch refuses the pair. Exec grants belong on read-only tool prefixes.",
                        tree.display()
                    ));
                    return ExitCode::FAILURE;
                }
            }
        }
    }

    // A proxy list file the session can write is refused at launch (#426), so
    // it is refused here too. `config set` accepting a value every launch then
    // rejects is the shape #306 is about, and the golden suite enforces the
    // invariant: what `set` accepts must be launchable.
    if matches!(key, "proxy.allowed_domains" | "proxy.blocked_domains") && !unset {
        let project = detect_project_root().unwrap_or_else(|| PathBuf::from("."));
        let grants: Vec<PathBuf> = config::Config::load_file()
            .ok()
            .flatten()
            .map(|c| {
                c.config
                    .allow
                    .write
                    .iter()
                    .map(|w| config::expand_tilde(w))
                    .collect()
            })
            .unwrap_or_default();
        let scratch_bases = std::env::var("HOME")
            .map(|h| scratch::ScratchDir::all_bases(Path::new(&h)).to_vec())
            .unwrap_or_default();
        let writable = sandbox::session_writable_roots(&project, &[], &grants, &scratch_bases);
        // Judge the path the launch will open: the loader expands a leading
        // `~/`, so a quoted `"~/.config/cplt/…"` must not read as `./~/…`.
        for val in values {
            if let Some(root) = agent_writable_root(&config::expand_tilde(val), &writable) {
                ui::error(&format!(
                    "{key} = {val} is inside {} — a tree a session can write.\n  \
                 The proxy re-reads that file every few seconds, so the agent could edit its \
                 own egress rules mid-session, and the launch refuses it. Put the list \
                 somewhere the session cannot write, such as ~/.config/cplt/.",
                    root.display()
                ));
                return ExitCode::FAILURE;
            }
        }
    }

    // `../sibling` is how a person names the repository next door. The local
    // layer stores absolute paths only — a relative entry there has no stable
    // anchor — so resolve it here rather than making the user do it (#490).
    let mut resolved: Vec<String> = Vec::with_capacity(values.len());
    for v in values {
        if local_project.is_some() && config::is_local_path_key(key) {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            // A removal deliberately does not require the directory to still
            // exist: the entry naming a checkout you already deleted is the one
            // most worth removing, and refusing to resolve it left it stuck.
            let r = if unset {
                config::resolve_path_entry_for_removal(v, &cwd)
            } else {
                config::resolve_path_entry(v, &cwd)
            };
            match r {
                Ok(abs) => resolved.push(abs),
                Err(e) => {
                    ui::error(&e.to_string());
                    return ExitCode::FAILURE;
                }
            }
        } else {
            resolved.push((*v).to_string());
        }
    }
    let values: Vec<&str> = resolved.iter().map(String::as_str).collect();

    let op = match &local_project {
        Some(project_dir) => config::ConfigSetOp::new_local(key, project_dir),
        None => config::ConfigSetOp::new(key),
    };
    let op = match op {
        Ok(op) => op,
        Err(e) => {
            ui::error(&e.to_string());
            return ExitCode::FAILURE;
        }
    };

    if !unset && !force {
        // Every value that needs confirming, each with its own reason.
        let marks: Vec<String> = values
            .iter()
            .filter_map(|val| {
                config::security_confirmation(op.key_info, val, false)
                    .map(|reason| format!("{key} = {val} {reason}."))
            })
            .collect();
        if !marks.is_empty() {
            let scope = if local { "--local " } else { "" };
            ui::error(&format!(
                "{}\n  Add --force to confirm: cplt config set {scope}{key} {} --force",
                marks.join("\n"),
                values.join(" ")
            ));
            return ExitCode::FAILURE;
        }
    }

    // Load or create document
    let mut doc = match op.load_document() {
        Ok(d) => d,
        Err(e) => {
            ui::error(&e.to_string());
            return ExitCode::FAILURE;
        }
    };
    // Refresh the `[local]` header (path, remote, written_at). No-op globally.
    op.stamp_header(&mut doc);

    // Apply modification: every value into the one document, written once.
    let mut removed: Vec<&str> = Vec::new();
    let mut missing: Vec<&str> = Vec::new();
    let result = if unset && !values.is_empty() && op.key_info.value_type.is_array() {
        // Duplicates are a no-op: the first removes the entry, and the rest
        // must not then warn that it is not set.
        let mut seen = std::collections::HashSet::new();
        values
            .iter()
            .filter(|v| seen.insert(**v))
            .try_for_each(|val| {
                config::remove_array_element_in_doc(&mut doc, op.key_info, val).map(|hit| {
                    if hit {
                        removed.push(val);
                    } else {
                        missing.push(val);
                    }
                })
            })
    } else if unset {
        config::unset_value_in_doc(&mut doc, op.key_info);
        Ok(())
    } else if append || op.key_info.value_type.is_array() {
        values
            .iter()
            .try_for_each(|val| config::append_value_in_doc(&mut doc, op.key_info, val))
    } else {
        config::set_value_in_doc(&mut doc, op.key_info, values[0])
    };

    if let Err(e) = result {
        ui::error(&e.to_string());
        return ExitCode::FAILURE;
    }

    // With sandbox.strict_macos_reads on, a grant on a personal-app cache is
    // refused at launch; refuse the write that would create that pair, in
    // either order (#306).
    if !unset
        && matches!(
            key,
            "allow.read" | "allow.write" | "sandbox.strict_macos_reads"
        )
    {
        let strict_global = local_project.is_some()
            && config::Config::load_file()
                .ok()
                .flatten()
                .is_some_and(|c| c.config.sandbox.strict_macos_reads == Some(true));
        let table: toml::Table = doc.to_string().parse().unwrap_or_default();
        let refusals = config::strict_cache_grant_refusals(&table, strict_global);
        if !refusals.is_empty() {
            ui::error(&format!("{}\n  Nothing was written.", refusals.join("\n")));
            return ExitCode::FAILURE;
        }
    }

    // A repository set that is already invalid must not reach the file. The
    // launch validates it on every launch and fails closed there — correct,
    // since the tree can change under a file that was valid when written — but
    // a write that is invalid *now* would exit 0 here and then fail every
    // launch and every `cplt check` in this repo until the user works out that
    // `--unset` is the way back. Same function, same message, hours earlier,
    // while the user is still standing in the directory they can fix.
    if let Some(project_dir) = &local_project
        && !unset
        && op.key_info.section == "sandbox"
        && op.key_info.key == "repo_dirs"
    {
        let home_dir = std::env::var("HOME").map(PathBuf::from).unwrap_or_default();
        let merged = match config::parse_local_doc(&doc.to_string(), &op.path, project_dir) {
            Ok(Some(config)) => config.sandbox.repo_dirs,
            // `None` is the staleness tripwire, which `stamp_header` above just
            // rearmed with the current remote, so it cannot fire here.
            Ok(None) => Vec::new(),
            Err(e) => {
                ui::error(&e.to_string());
                return ExitCode::FAILURE;
            }
        };
        if let Err(e) = validate_repo_dirs(&[], &merged, Some(&op.path), project_dir, &home_dir) {
            ui::error(&format!("{e}\n  Nothing was written."));
            return ExitCode::FAILURE;
        }
    }

    // Skip writing when nothing changed (unset element that wasn't present).
    // Say which, and say it is a no-op: a removal that printed nothing read as
    // a removal. A stored entry with the same final component is almost always
    // what was meant — the checkout moved, or was reached by a different path —
    // so name the stored string, which is what `--unset` actually takes. Same
    // shape as `cplt link --unlink`: one candidate is named, several are all
    // named, and neither removes anything.
    let scope = if local { "--local " } else { "" };
    let remove_cmd = |v: &str| {
        if via_unset {
            format!("cplt config unset {scope}{key} {v}")
        } else {
            format!("cplt config set {scope}{key} {v} --unset")
        }
    };
    let stored = config::array_entries_in_doc(&doc, op.key_info);
    for val in &missing {
        // No origin reader: these are config entries, not linked repositories,
        // so the final component is the only evidence there is.
        let hint = match cplt::link::choose_unlink(&stored, val, |_: &Path| None) {
            cplt::link::Unlink::NoMatch => String::new(),
            cplt::link::Unlink::Remove(entry) => format!(
                "\n  One entry has that name:\n    {}\n  \
                 Remove that one:\n    {}",
                cplt::audit::escape_path(&entry),
                remove_cmd(&sh_quote_terminal(&entry))
            ),
            cplt::link::Unlink::Several(many) => format!(
                "\n  More than one entry has that name, so cplt is not picking one:\n    {}\n  \
                 Remove the one you mean:\n    {}",
                many.iter()
                    .map(|s| cplt::audit::escape_path(s))
                    .collect::<Vec<_>>()
                    .join("\n    "),
                remove_cmd("<VALUE>")
            ),
        };
        ui::warn(&format!(
            "{key}: {} is not set, nothing removed{hint}",
            cplt::audit::escape_path(val)
        ));
    }
    if !missing.is_empty() && removed.is_empty() {
        return ExitCode::SUCCESS;
    }

    // Write back
    if let Err(e) = op.write_document(&doc) {
        ui::error(&e.to_string());
        return ExitCode::FAILURE;
    }
    // Warn about an allow/deny overlap as soon as it is written, not only at
    // the next launch. Global layer only; the launch check covers the rest.
    if !unset
        && !local
        && matches!(key, "allow.read" | "allow.write" | "deny.paths")
        && let Some(r) = config::Config::load_file()
            .ok()
            .flatten()
            .and_then(|c| c.config.merge(config::CliFlags::default()).ok())
    {
        for w in r.allow_deny_overlap_warnings() {
            ui::warn(&w);
        }
    }

    if unset {
        if removed.is_empty() {
            ui::ok(&format!("{key} removed (will use default)"));
        } else {
            let val = cplt::audit::escape_path(&removed.join(", "));
            if let Some(remaining) = config::get_value_from_doc(&doc, op.key_info) {
                ui::ok(&format!(
                    "{key}: removed {val} → {}",
                    cplt::audit::escape_path(&remaining)
                ));
            } else {
                ui::ok(&format!("{key}: removed {val} (now empty)"));
            }
        }
    } else if append || op.key_info.value_type.is_array() {
        let current =
            config::get_value_from_doc(&doc, op.key_info).unwrap_or_else(|| values.join(", "));
        ui::ok(&format!("{key} = {}", cplt::audit::escape_path(&current)));
    } else {
        ui::ok(&format!("{key} = {}", cplt::audit::escape_path(values[0])));
    }

    // Config is read once, at launch. A session already running keeps the
    // values it resolved then — deliberately for the ones it bakes, since the
    // agent can rewrite the tree a re-read would consult (GHSA-cm6f). Nothing
    // said so, and the surfaces that describe the file agreed with the person
    // while the running session disagreed: `config show` listed the new value,
    // `check exec` answered for a hypothetical new launch and said allowed,
    // and the agent kept refusing. All three were right about different
    // questions (#458).
    // Also on `--unset`: removing a value needs a restart for exactly the same
    // reason setting one does, and suppressing it there was the inconsistency
    // this notice exists to remove.
    {
        let dim = ui::color(ui::DIM);
        eprintln!(
            "{}[cplt]{} {dim}Applies to the next launch. A session started before now keeps \
             the settings it read at startup.{}",
            ui::color(ui::BLUE),
            ui::color(ui::RESET),
            ui::color(ui::RESET)
        );
    }

    // Hint about repo config if .cplt.toml exists
    let project_dir = detect_project_root().or_else(|| std::env::current_dir().ok());
    if !local
        && let Some(ref dir) = project_dir
        && dir.join(".cplt.toml").exists()
    {
        let dim = ui::color(ui::DIM);
        eprintln!(
            "{}[cplt]{} {dim}Tip: this repo has .cplt.toml. Use --repo to set project-specific settings.{}",
            ui::color(ui::BLUE),
            ui::color(ui::RESET),
            ui::color(ui::RESET)
        );
    }

    ExitCode::SUCCESS
}

fn run_config_set_repo(
    key: &str,
    key_info: &'static config::ConfigKeyInfo,
    values: &[&str],
    unset: bool,
    force: bool,
) -> ExitCode {
    // Determine repo config path (git root preferred, fallback to cwd)
    let project_dir = detect_project_root()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let repo_config_path = project_dir.join(".cplt.toml");

    // Check if key is valid in repo config
    let Some(target) = config::repo_key_target(key_info) else {
        let reason = config::repo_key_rejection_reason(key_info);
        // The fallback suggestion is the global file, which is where every
        // rejected key but one belongs. `sandbox.repo_dirs` is refused there
        // too, so pointing at it would send the user round a second refusal.
        let scope = if key_info.section == "sandbox" && key_info.key == "repo_dirs" {
            "--local "
        } else {
            ""
        };
        ui::error(&format!(
            "{key} is not valid in repo config.\n  \
             Reason: {reason}.\n  \
             Use: cplt config set {scope}{key} {}",
            if values.is_empty() {
                "<VALUE>".to_string()
            } else {
                values.join(" ")
            }
        ));
        return ExitCode::FAILURE;
    };

    // Dangerous key safeguard (still applies for repo permissions)
    if key_info.dangerous && !unset && values.contains(&"true") && !force {
        ui::error(&format!(
            "{key} is dangerous. It requests weakened security for anyone approving this repo config.\n  \
             Add --force to confirm: cplt config set --repo {key} true --force"
        ));
        return ExitCode::FAILURE;
    }

    let marks: Vec<String> = values
        .iter()
        .filter_map(|v| {
            config::home_scope_write_reason(v).map(|r| format!("allow.write = {v} {r}."))
        })
        .collect();
    if key_info.section == "allow"
        && key_info.key == "write"
        && !unset
        && !force
        && !marks.is_empty()
    {
        ui::error(&format!(
            "{}\n  Add --force to confirm: cplt config set --repo allow.write {} --force",
            marks.join("\n"),
            values.join(" ")
        ));
        return ExitCode::FAILURE;
    }

    // Load or create repo config document
    let mut doc = match untrusted::read_untrusted(
        &repo_config_path,
        repo_config::MAX_REPO_CONFIG_BYTES,
    ) {
        Ok(Some(raw)) => match raw.parse::<toml_edit::DocumentMut>() {
            Ok(d) => d,
            Err(e) => {
                ui::error(&format!(
                    "invalid TOML in {}: {e}",
                    repo_config_path.display()
                ));
                return ExitCode::FAILURE;
            }
        },
        Ok(None) => {
            ui::error(&format!(
                "cannot read {}: must be a regular file (not a symlink or FIFO) of at most {} bytes",
                repo_config_path.display(),
                repo_config::MAX_REPO_CONFIG_BYTES
            ));
            return ExitCode::FAILURE;
        }
        Err(e) if config::is_absent(&e, &repo_config_path) => toml_edit::DocumentMut::new(),
        Err(e) => {
            ui::error(&format!("cannot read {}: {e}", repo_config_path.display()));
            return ExitCode::FAILURE;
        }
    };

    // Apply every value to the one document; nothing is written unless all
    // of them, and the result, are valid. A bare --unset removes the key.
    // An --unset of named values reports each one that was not there, like
    // the global path, and writes nothing when none of them was.
    let applied: &[&str] = if values.is_empty() { &[""] } else { values };
    let mut seen = std::collections::HashSet::new();
    let mut removed = 0;
    for val in applied.iter().filter(|v| seen.insert(**v)) {
        let before = doc.to_string();
        if let Err(e) = config::set_repo_value_in_doc(&mut doc, key_info, target, val, unset) {
            ui::error(&format!("{e}\n  No changes were saved."));
            return ExitCode::FAILURE;
        }
        if unset && !val.is_empty() {
            if repo_doc_unchanged(&before, &doc) {
                ui::warn(&format!("{key}: {val} is not set, nothing removed"));
            } else {
                removed += 1;
            }
        }
    }
    if unset && !values.is_empty() && removed == 0 {
        return ExitCode::SUCCESS;
    }
    let val = values.join(", ");

    let output = doc.to_string();
    let written = match repo_config::parse_and_validate(&output) {
        Ok(config) => config,
        Err(e) => {
            ui::error(&format!(
                "refusing to write invalid .cplt.toml: {e}\n  No changes were saved."
            ));
            return ExitCode::FAILURE;
        }
    };
    // The launch's own check on `[propose.allow]` paths (#1116): a proposal
    // every teammate approves and no launch honours must not be written.
    // Only this key's entries, so an older bad line does not block other keys.
    if !unset {
        let home = std::env::var("HOME").map(PathBuf::from).unwrap_or_default();
        let dir = std::fs::canonicalize(&project_dir).unwrap_or_else(|_| project_dir.clone());
        if let Some((_, _, reason)) = config::repo_proposal_refusals(&written.propose, &dir, &home)
            .into_iter()
            .find(|(k, _, _)| *k == key)
        {
            ui::error(&format!("{reason}\n  No changes were saved."));
            return ExitCode::FAILURE;
        }
    }
    if let Err(e) = config::write_repo_document_atomically(&repo_config_path, &doc) {
        ui::error(&format!("cannot write {}: {e}", repo_config_path.display()));
        return ExitCode::FAILURE;
    }

    // User feedback
    let dim = ui::color(ui::DIM);
    if unset {
        ui::ok(&format!("{key} removed from .cplt.toml"));
    } else {
        let section_name = match target {
            config::RepoKeyTarget::ProposeBool
            | config::RepoKeyTarget::ProposeAllow(_)
            | config::RepoKeyTarget::ProposeProxy(_)
            | config::RepoKeyTarget::ProposeStrArray(_) => "propose",
            config::RepoKeyTarget::Deny(_) => "deny",
            _ => "unknown",
        };
        ui::ok(&format!("{key} = {val} → .cplt.toml [{section_name}]"));
    }
    let blue = ui::color(ui::BLUE);
    let nc = ui::color(ui::RESET);
    eprintln!(
        "{blue}[cplt]{nc} {dim}Updated: {}{nc}",
        repo_config_path.display()
    );
    // Only the entry just written: the others were warned about when they
    // were set, and are again at every launch.
    if !unset && target == config::RepoKeyTarget::Deny("paths") {
        let stored: Vec<String> = values.iter().map(|v| config::collapse_tilde(v)).collect();
        let globs: Vec<&str> = repo_config::glob_like_deny_paths(&written, &project_dir)
            .into_iter()
            .filter(|p| values.contains(p) || stored.iter().any(|s| s == p))
            .collect();
        warn_glob_like_deny_paths(&globs, ".cplt.toml");
    }
    if !unset && target == config::RepoKeyTarget::Deny("env") {
        let mut skipped = repo_config::skipped_deny_env(&written.deny, &[]);
        skipped.retain(|v| values.contains(v));
        warn_skipped_deny_env(&skipped, ".cplt.toml");
    }

    // Remind about trust approval for propose keys
    // Every `[propose]` shape, including the top-level arrays: a proposal the
    // author is not told to approve is one that silently does nothing.
    if matches!(
        target,
        config::RepoKeyTarget::ProposeBool
            | config::RepoKeyTarget::ProposeAllow(_)
            | config::RepoKeyTarget::ProposeProxy(_)
            | config::RepoKeyTarget::ProposeStrArray(_)
    ) && !unset
    {
        eprintln!(
            "{blue}[cplt]{nc} {dim}Proposed changes require approval: cplt trust accept --all{nc}"
        );
        eprintln!("{blue}[cplt]{nc} {dim}Remember to commit .cplt.toml{nc}");
    }

    ExitCode::SUCCESS
}

/// `cplt config local list` — every per-repo user config, with its project.
///
/// The filename is a hash, so a checkout that moved or was deleted leaves a
/// file nothing can point back at. The recorded `[local] path` is what makes
/// it readable, and the marker is what makes it actionable.
fn run_config_local_list() -> ExitCode {
    let entries = config::list_local();
    if entries.is_empty() {
        let where_ = config::local_dir()
            .map(|d| format!(" ({})", d.display()))
            .unwrap_or_default();
        ui::info(&format!("No per-repo user configs{where_}"));
        ui::info("Create one with: cplt config set --local <KEY> <VALUE>");
        return ExitCode::SUCCESS;
    }
    let dim = ui::stdout_color(ui::DIM);
    let yellow = ui::stdout_color(ui::YELLOW);
    let nc = ui::stdout_color(ui::RESET);
    for (file, recorded) in entries {
        let name = file.file_name().unwrap_or_default().to_string_lossy();
        if recorded.is_empty() {
            println!("{name}  {yellow}(no [local] path recorded){nc}");
        } else if Path::new(&recorded).exists() {
            println!("{recorded}  {dim}{name}{nc}");
        } else {
            println!("{recorded}  {yellow}(path no longer exists){nc}  {dim}{name}{nc}");
        }
    }
    ExitCode::SUCCESS
}

fn run_config_explain(key: Option<&str>) -> ExitCode {
    // Load config best-effort: no file → defaults only; parse error → warn and show defaults.
    let loaded = match config::Config::load_file() {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "{}[cplt] Warning: {e}; showing defaults only{}",
                ui::color(ui::YELLOW),
                ui::color(ui::RESET)
            );
            None
        }
    };

    if let Some(k) = key {
        match config::lookup_key(k) {
            Ok(info) => {
                config::explain_key(info, loaded.as_ref(), local_for_display().as_ref());
                ExitCode::SUCCESS
            }
            Err(e) => {
                ui::error(&e.to_string());
                ExitCode::FAILURE
            }
        }
    } else {
        config::explain_all(loaded.as_ref(), local_for_display().as_ref());
        ExitCode::SUCCESS
    }
}

/// The identities `cplt link` recorded for roots still in this checkout's
/// `sandbox.repo_dirs`. Read from the local config only: no git spawn.
fn linked_repo_identities(project_dir: &Path) -> Vec<String> {
    let Some(local) = config::load_local(project_dir).ok().flatten() else {
        return Vec::new();
    };
    let roots = local.config.sandbox.repo_dirs.as_slice();
    config::linked_identities(&local.raw)
        .into_iter()
        .filter(|(entry, _)| roots.contains(entry))
        .map(|(_, identity)| identity)
        .collect()
}

fn run_init_command(write: bool, force: bool, merge: bool, quiet: bool) -> ExitCode {
    let project_dir = detect_project_root()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    let opts = cplt::init::InitOptions {
        write,
        force,
        merge,
        quiet,
        linked_repos: linked_repo_identities(&project_dir),
    };

    // Detect once, use for both display and generation (monorepo-aware)
    let report = cplt::detect::detect_project_recursive(&project_dir);

    let nothing_detected = report.detections.is_empty() && report.workspace_members.is_empty();
    if nothing_detected && !opts.has_linked_repos() {
        if !quiet {
            eprintln!("No project tooling detected in {}", project_dir.display());
            eprintln!("Nothing to generate.");
        }
        return ExitCode::SUCCESS;
    }

    // Show ecosystem report unless quiet
    if !quiet && !nothing_detected {
        print!("{}", cplt::init::format_report(&report));
    }

    let result = cplt::init::run_init(&project_dir, &report, &opts);

    match result {
        cplt::init::InitResult::Generated {
            toml: _,
            path,
            written: true,
        } => {
            if !quiet {
                eprintln!("Wrote {}", path.display());
                eprintln!();
                eprintln!(
                    "Next: review the file and run `cplt trust accept --all` to approve permissions."
                );
            }
            ExitCode::SUCCESS
        }
        cplt::init::InitResult::Generated {
            toml,
            written: false,
            ..
        } => {
            if !quiet {
                println!("Generated .cplt.toml:");
                println!("─────────────────────────────────────────");
            }
            print!("{toml}");
            if !quiet {
                println!("─────────────────────────────────────────");
                println!();
                println!("Run `cplt init --write` to save this to .cplt.toml");
            }
            ExitCode::SUCCESS
        }
        cplt::init::InitResult::AlreadyExists(path) => {
            eprintln!(
                "error: {} already exists. Run `cplt init --write --merge` to add the detected \
                 settings and keep everything it has, [propose] repos included. `--force` \
                 replaces it.",
                path.display()
            );
            ExitCode::FAILURE
        }
        cplt::init::InitResult::WriteFailed(path, err) => {
            eprintln!("error: failed to write {}: {err}", path.display());
            ExitCode::FAILURE
        }
        cplt::init::InitResult::NothingDetected => ExitCode::SUCCESS,
    }
}

fn run_init_global_command(write: bool, force: bool, quiet: bool) -> ExitCode {
    let Ok(home) = std::env::var("HOME") else {
        eprintln!("error: $HOME not set");
        return ExitCode::FAILURE;
    };
    let home_dir = PathBuf::from(home);

    let config_path =
        cplt::config::config_path().unwrap_or_else(|| home_dir.join(".config/cplt/config.toml"));

    let report = cplt::detect::detect_global(&home_dir);

    if report.detections.is_empty() {
        if !quiet {
            eprintln!("No machine-level configuration detected.");
            eprintln!("Your setup works with cplt defaults, no personal config needed.");
        }
        return ExitCode::SUCCESS;
    }

    // Show report unless quiet
    if !quiet {
        print!("{}", cplt::init::format_global_report(&report));
    }

    let opts = cplt::init::InitOptions {
        write,
        force,
        merge: false,
        quiet,
        linked_repos: Vec::new(),
    };

    let result = cplt::init::run_init_global(&config_path, &report, &opts);

    match result {
        cplt::init::GlobalInitResult::Generated {
            toml: _,
            written: true,
            path,
        } => {
            if !quiet {
                eprintln!("Wrote {}", path.display());
                eprintln!();
                eprintln!("Review: cplt config show");
            }
            ExitCode::SUCCESS
        }
        cplt::init::GlobalInitResult::Generated {
            toml,
            written: false,
            path,
            ..
        } => {
            if !quiet {
                println!("Generated {}:", path.display());
                println!("─────────────────────────────────────────");
            }
            print!("{toml}");
            if !quiet {
                println!("─────────────────────────────────────────");
                println!();
                println!("Run `cplt init --global --write` to save this config");
            }
            ExitCode::SUCCESS
        }
        cplt::init::GlobalInitResult::AlreadyExists(path) => {
            eprintln!(
                "error: {} already exists (use --force to overwrite)",
                path.display()
            );
            ExitCode::FAILURE
        }
        cplt::init::GlobalInitResult::WriteFailed(path, err) => {
            eprintln!("error: failed to write {}: {err}", path.display());
            ExitCode::FAILURE
        }
    }
}

/// The writable tree `file` sits inside, if any.
///
/// `roots` comes from [`sandbox::session_writable_roots`], so this sees every
/// tree the session can write — not only the project directory and
/// `allow.write`, but named repositories, the scratch dir and the system temp
/// dirs, which are writable by construction with no grant to withdraw
/// (#499 review).
///
/// **Both spellings of the file are tested.** Canonicalizing first and checking
/// only the target misses `<project>/list.txt -> /elsewhere/list.txt`: the
/// target reads as safe at launch, the proxy re-reads through the configured
/// path, and the agent swaps the symlink mid-session. The path as written
/// catches that one; the canonical form catches a symlinked spelling of the
/// *tree*.
fn agent_writable_root(file: &Path, roots: &[PathBuf]) -> Option<PathBuf> {
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let absolute = std::path::absolute(file).unwrap_or_else(|_| file.to_path_buf());
    // The leaf left unresolved, the directories above it resolved. That is what
    // "where the configured path lives" means: a symlinked spelling of the tree
    // must still match, while a symlinked *leaf* must be judged by where it
    // sits, not by where it currently points — it is the thing an agent swaps.
    let as_written = match (absolute.parent(), absolute.file_name()) {
        (Some(parent), Some(name)) => real(parent).join(name),
        _ => absolute.clone(),
    };
    let resolved = real(file);
    roots
        .iter()
        .map(|root| real(root))
        .find(|root| as_written.starts_with(root) || resolved.starts_with(root))
}

/// Warn when a domain-list file the proxy re-reads can be redirected by the
/// agent (#385 F04). The launch refusal above only knows the session's own
/// writable roots and judges the file where it ends up. This asks the emitted
/// policy, which also grants write on tool and cache trees under HOME, about
/// every directory and symlink on the way to the file. A warning, not a
/// refusal: the maintainer's call in #385, since the documented locations are
/// safe and this catches unusual layouts.
fn warn_agent_writable_list_files(
    resolved: &config::Resolved,
    use_allowed_file: bool,
    policy: &sandbox::LandlockPolicy,
    home: &Path,
) {
    let allowed = resolved
        .allowed_domains
        .as_ref()
        .filter(|_| use_allowed_file);
    for (key, file) in [
        ("proxy.allowed_domains", allowed),
        ("proxy.blocked_domains", resolved.blocked_domains.as_ref()),
    ] {
        let Some(file) = file else { continue };
        if let Some((entry, tree)) = cplt::check::writable_tree_on_path(policy, home, file) {
            let is_file = std::path::absolute(file).is_ok_and(|a| a == entry)
                || std::fs::canonicalize(file).is_ok_and(|c| c == entry);
            let where_ = if is_file {
                format!("which is inside {}", tree.display())
            } else {
                format!(
                    "and {} on the way to it is inside {}",
                    entry.display(),
                    tree.display()
                )
            };
            ui::warn(&format!(
                "{key} names {}, {where_}, which the sandbox makes writable. The proxy \
                 re-reads that file every few seconds, so the agent could swap it and change \
                 its own egress rules mid-session. Move the file somewhere no grant covers \
                 (for example ~/.config/cplt/).",
                file.display(),
            ));
        }
    }
}

/// `cplt link <owner>/<name> [dir]` — put another repository in scope for this
/// checkout, verified rather than guessed.
///
/// The write is an ordinary `sandbox.repo_dirs` entry in the local layer, so
/// everything that already applies to one applies here: it is re-validated on
/// every launch, it is refused if it stops being a git toplevel or acquires a
/// symlinked leaf, and `cplt config set --local sandbox.repo_dirs` manages the
/// same list. What this command adds is the identity check.
fn run_link_command(repo: &str, dir: Option<&Path>, unlink: bool, propose: bool) -> ExitCode {
    let Some(project_dir) = detect_project_root() else {
        ui::error(NOT_A_REPOSITORY);
        return ExitCode::FAILURE;
    };
    let home = std::env::var("HOME").map(PathBuf::from).unwrap_or_default();

    if unlink {
        // By identity, so a root can be dropped by the name it was added under
        // — the path is an implementation detail the user should not have to
        // remember. Resolution is not needed: the recorded paths are read and
        // the one whose origin matches is removed.
        return unlink_by_identity(&project_dir, repo);
    }

    let found = match dir {
        Some(named) => match cplt::link::verify_named(named, &project_dir, repo) {
            Ok(c) => c,
            Err(e) => {
                ui::error(&e);
                return ExitCode::FAILURE;
            }
        },
        None => match cplt::link::resolve(&project_dir, &home, repo) {
            Ok(c) => c,
            Err(e) => {
                ui::error(&e.to_string());
                return ExitCode::FAILURE;
            }
        },
    };

    ui::info(&format!(
        "{repo} → {} ({}, origin verified)",
        cplt::audit::escape_path(&found.dir.display().to_string()),
        found.how.describe()
    ));
    if found.worktrees > 0 {
        let n = found.worktrees;
        eprintln!(
            "  {}{n} linked worktree{} of it {} on this machine; this is the main checkout.{}",
            ui::color(ui::DIM),
            if n == 1 { "" } else { "s" },
            if n == 1 { "is" } else { "are" },
            ui::color(ui::RESET)
        );
    }
    if !found.also.is_empty() {
        // A separate clone of the same repository. Named rather than hidden:
        // the choice between them is the operator's, and this is where they
        // learn there was one.
        eprintln!(
            "  {}Also matched: {}{}",
            ui::color(ui::DIM),
            found
                .also
                .iter()
                .map(|c| cplt::audit::escape_path(&c.dir.display().to_string()))
                .collect::<Vec<_>>()
                .join(", "),
            ui::color(ui::RESET)
        );
        eprintln!(
            "  {}Link one of those instead with: cplt link {repo} <dir>{}",
            ui::color(ui::DIM),
            ui::color(ui::RESET)
        );
    }
    let entry = found.dir.to_string_lossy();
    let code = run_config_set(
        "sandbox.repo_dirs",
        &[&entry],
        false,
        false,
        false,
        false,
        true,
    );
    if code != ExitCode::SUCCESS {
        return code;
    }
    // Verified above, so the launch can skip reading it again (#980).
    // Best effort: without it the launch reads the origin once.
    let _ = config::set_linked_identity(&project_dir, &entry, Some(repo));
    let path = project_dir.join(cplt::repo_config::REPO_CONFIG_FILE);
    if !propose {
        // Nothing to share when the committed file already proposes it (#1004).
        // The working-tree file, as `--propose` itself edits; capped and
        // symlink-refusing because the agent can write it.
        let already = cplt::untrusted::read_untrusted(&path, 1 << 20)
            .ok()
            .flatten()
            .and_then(|raw| raw.parse::<toml::Table>().ok())
            .and_then(|t| t.get("propose")?.get("repos")?.as_array().cloned())
            .is_some_and(|repos| {
                repos
                    .iter()
                    .filter_map(|r| r.as_str())
                    .any(|r| cplt::gh_proxy::repos_match(r, repo))
            });
        if !already {
            // Never the directory: this hint is about the team file, and a
            // path is this machine only. `<dir>` keeps `--propose` able to
            // re-verify a checkout outside the sibling/forge search.
            let dir_arg = if dir.is_some() { " <dir>" } else { "" };
            eprintln!(
                "  {}Share it with the team (only the name goes in {}): cplt link --propose {repo}{dir_arg}{}",
                ui::color(ui::DIM),
                cplt::repo_config::REPO_CONFIG_FILE,
                ui::color(ui::RESET)
            );
        }
        return code;
    }
    match add_proposed_repo(&path, repo) {
        Ok(Some(others)) => {
            ui::info(&format!(
                "Added {repo} to [propose] repos in {}. Commit it so teammates are offered it.",
                cplt::repo_config::REPO_CONFIG_FILE
            ));
            // The proposal hash changed, so an approval of the other keys no
            // longer matches.
            if others {
                eprintln!(
                    "  {}If you approved this repository's other proposals, approve them again: cplt trust accept --all{}",
                    ui::color(ui::DIM),
                    ui::color(ui::RESET)
                );
            }
        }
        Ok(None) => ui::info(&format!(
            "{repo} is already in [propose] repos in {}.",
            cplt::repo_config::REPO_CONFIG_FILE
        )),
        Err(e) => {
            ui::error(&format!(
                "Could not update {}: {e}",
                cplt::audit::escape_path(&path.display().to_string())
            ));
            return ExitCode::FAILURE;
        }
    }
    code
}

/// Append `identity` to `[propose] repos` in `path`, creating the file or
/// section if missing and keeping the rest of the document as written.
/// Returns `None` when already listed, else whether other keys are proposed.
/// The edited file must pass the same schema and size checks as a load, or
/// nothing is written.
///
/// `.cplt.toml` is repository content the agent can write, so it is read with
/// `read_untrusted`: no symlink, FIFO or oversized file is followed.
fn add_proposed_repo(path: &Path, identity: &str) -> Result<Option<bool>, String> {
    let text = match cplt::untrusted::read_untrusted(path, 1024 * 1024) {
        Ok(Some(t)) => t,
        Ok(None) => return Err("not a regular file of at most 1 MiB (symlinks are refused)".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e.to_string()),
    };
    let mut doc: toml_edit::DocumentMut = text.parse().map_err(|e| format!("{e}"))?;
    let propose = doc
        .entry("propose")
        .or_insert_with(toml_edit::table)
        .as_table_like_mut()
        .ok_or("[propose] is not a table")?;
    let repos = propose
        .entry("repos")
        .or_insert_with(|| toml_edit::value(toml_edit::Array::new()))
        .as_array_mut()
        .ok_or("[propose] repos is not an array")?;
    // Case-insensitive, as identity verification is (`repos_match`).
    if repos.iter().any(|v| {
        v.as_str()
            .is_some_and(|r| cplt::gh_proxy::repos_match(r, identity))
    }) {
        return Ok(None);
    }
    repos.push(identity);
    let edited = cplt::repo_config::parse_and_validate(&doc.to_string())?;
    let others = cplt::repo_config::proposed_keys(&edited.propose)
        .iter()
        .any(|&k| k != "repos");
    // Write a sibling temp file and rename it over the target: rename replaces
    // a symlink planted after the read instead of following it, so the write
    // cannot be redirected outside the repository.
    let dir = path.parent().ok_or("no parent directory")?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(|e| e.to_string())?;
    std::io::Write::write_all(&mut tmp, doc.to_string().as_bytes()).map_err(|e| e.to_string())?;
    // NamedTempFile is 0600; keep the file's mode, or 0644 for a new file.
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::symlink_metadata(path)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .map_or(0o644, |m| m.permissions().mode() & 0o777);
    tmp.as_file()
        .set_permissions(std::fs::Permissions::from_mode(mode))
        .map_err(|e| e.to_string())?;
    tmp.persist(path).map_err(|e| e.to_string())?;
    Ok(Some(others))
}

/// Remove the named root that is `identity`.
fn unlink_by_identity(project_dir: &Path, identity: &str) -> ExitCode {
    // Validated before it reaches any message: `--unlink` takes the same
    // identity the other forms do, and an unvalidated string is printed back to
    // the terminal.
    if !cplt::link::is_valid_identity(identity) {
        ui::error(&format!(
            "{identity:?} is not a repository identity. Name it as <owner>/<name>, \
             for example navikt/cplt."
        ));
        return ExitCode::FAILURE;
    }

    // A local config that cannot be read is an error, not an empty list. The
    // launch fails loudly on the same file; answering "nothing is linked" here
    // would tell the user their roots are gone when they are unreadable.
    let linked: Vec<String> = match config::load_local(project_dir) {
        Ok(loaded) => loaded
            .map(|l| l.config.sandbox.repo_dirs.clone())
            .unwrap_or_default(),
        Err(e) => {
            ui::error(&format!("Cannot read this checkout's local config: {e}"));
            return ExitCode::FAILURE;
        }
    };

    if linked.is_empty() {
        ui::error("No repositories are linked for this checkout.");
        return ExitCode::FAILURE;
    }

    let read_identity = |dir: &Path| {
        cplt::git::trusted_git().and_then(|git| cplt::gh_proxy::detect_current_repo(git, dir).ok())
    };

    match cplt::link::choose_unlink(&linked, identity, read_identity) {
        cplt::link::Unlink::Remove(entry) => {
            let _ = config::set_linked_identity(project_dir, &entry, None);
            run_config_set(
                "sandbox.repo_dirs",
                &[entry.as_str()],
                false,
                true,
                false,
                false,
                true,
            )
        }
        cplt::link::Unlink::NoMatch => {
            // The recorded list, not a pointer at another command: the user is
            // here because they do not know what is linked.
            ui::error(&format!(
                "Nothing linked here is {identity}. Linked:\n  {}\n  \
                 Remove one by path:\n    \
                 cplt config set --local sandbox.repo_dirs <DIR> --unset",
                linked
                    .iter()
                    .map(|p| cplt::audit::escape_path(p))
                    .collect::<Vec<_>>()
                    .join("\n  ")
            ));
            ExitCode::FAILURE
        }
        cplt::link::Unlink::Several(many) => {
            ui::error(&format!(
                "More than one linked repository answers to {identity}, so cplt is not \
                 picking one:\n  {}\n  \
                 Remove the one you mean:\n    \
                 cplt config set --local sandbox.repo_dirs <DIR> --unset",
                many.iter()
                    .map(|p| cplt::audit::escape_path(p))
                    .collect::<Vec<_>>()
                    .join("\n  ")
            ));
            ExitCode::FAILURE
        }
    }
}

fn run_trust_command(action: Option<TrustAction>) -> ExitCode {
    // Determine project directory (git root preferred, fallback to cwd)
    let project_dir = detect_project_root()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    // Check if inside sandbox — trust commands are blocked there
    if std::env::var("__CPLT_TRUST_LOCKED").is_ok() {
        ui::error("Cannot modify trust from inside the sandbox.");
        eprintln!("  Run `cplt trust` outside the sandbox (before launching the agent).");
        return ExitCode::FAILURE;
    }

    if let Some(TrustAction::Show { json: true }) = action {
        println!("{}", trust_show_json(&project_dir));
        return ExitCode::SUCCESS;
    }
    // Needs no `.cplt.toml`: the recovery when the file is gone or does not
    // parse while recorded [deny] entries still apply (#1306).
    if let Some(TrustAction::Revoke {
        all: true, hash, ..
    }) = &action
    {
        return trust_revoke_all(&project_dir, hash.as_deref());
    }

    // Load repo config
    let loaded = match repo_config::load_repo_config(&project_dir) {
        Ok(Some(l)) => l,
        Ok(None) => {
            // "Not found" means "not found in git HEAD" — say which of the very
            // different on-disk situations this actually is (#183).
            let state = repo_config::repo_config_state(&project_dir);
            let msg = state.explain().unwrap_or_default();
            // Shown once, inside the next-step line, when records exist.
            let shown = matches!(action, None | Some(TrustAction::Show { .. }))
                && print_recorded_trust(&project_dir, &msg);
            return match state {
                repo_config::RepoConfigState::Missing
                | repo_config::RepoConfigState::NotAGitRepo { has_file: false } => {
                    if !shown {
                        ui::info(&msg);
                    }
                    note_recorded_deny(&project_dir);
                    ExitCode::SUCCESS
                }
                // A file is there but cplt cannot use it — the user asked for
                // something that did not happen, so this is a failure.
                _ => {
                    if !shown {
                        ui::error(&msg);
                    }
                    note_recorded_deny(&project_dir);
                    ExitCode::FAILURE
                }
            };
        }
        Err(e) => {
            let msg = format!("Failed to load .cplt.toml: {e}");
            if !(matches!(action, None | Some(TrustAction::Show { .. }))
                && print_recorded_trust(&project_dir, &msg))
            {
                ui::error(&msg);
            }
            note_recorded_deny(&project_dir);
            return ExitCode::FAILURE;
        }
    };

    let action = action.unwrap_or(TrustAction::Show { json: false });

    match action {
        TrustAction::Show { .. } => trust_show(&project_dir, &loaded),
        TrustAction::Accept { keys, all, hash } => {
            trust_accept(&project_dir, &loaded, &keys, all, hash.as_deref())
        }
        TrustAction::Revoke { keys, .. } => trust_revoke(&project_dir, &loaded, &keys),
    }
}

/// Where a repository's `.cplt.toml` stands with the trust store, as the
/// launch sees it. `trust show` (text and JSON) and `config show` read this;
/// it is built on `trust::verdict` and `trust::granted_keys`, the launch
/// gate's own rule, so none of them can call a proposal approved that the
/// launch refuses (#635).
struct TrustState {
    /// none, approved, pending, changed, foreign, outlived or uncommitted.
    state: &'static str,
    /// One line, worded as the launch words it.
    message: String,
    /// Every proposed key, and whether the launch grants it.
    proposed: Vec<(&'static str, bool)>,
    /// What to run next, when `cplt trust accept` would accept.
    command: Option<&'static str>,
}

fn trust_state(
    project_dir: &std::path::Path,
    loaded: &repo_config::LoadedRepoConfig,
    entry: Option<&trust::TrustEntry>,
) -> TrustState {
    let verdict = trust::verdict(entry, project_dir, loaded);
    let granted =
        trust::granted_keys_targets(entry, verdict, &loaded.config.propose, &loaded.targets);
    let proposed: Vec<(&'static str, bool)> = repo_config::proposed_keys(&loaded.config.propose)
        .into_iter()
        .map(|key| (key, granted.iter().any(|g| g == key)))
        .collect();
    let pending = proposed.iter().filter(|(_, approved)| !approved).count();

    let (state, message) = if loaded.propose_dropped {
        (
            "uncommitted",
            "The permissions this file asks for are ignored while it is uncommitted.".to_string(),
        )
    } else if proposed.is_empty() {
        match (entry, verdict) {
            (Some(t), trust::Verdict::Status(trust::ApprovalStatus::Outlived)) => {
                ("outlived", approval_outlived(&t.accepted.linked).0)
            }
            _ => ("none", "No additional permissions requested.".to_string()),
        }
    } else {
        match (entry, verdict) {
            (Some(t), trust::Verdict::Foreign) => (
                "foreign",
                format!(
                    ".cplt.toml for this remote was approved in a different repository ({}), \
                     so cplt is not auto-trusting it here.{}",
                    if t.repo.path.is_empty() {
                        "an unrecorded location".to_string()
                    } else {
                        cplt::audit::escape_path(&t.repo.path)
                    },
                    // `trust accept` refuses a live foreign entry.
                    if trust::approval_is_orphaned(t) {
                        ""
                    } else {
                        " To approve here instead, run `cplt trust revoke --all` in that \
                         checkout first."
                    }
                ),
            ),
            _ if pending == 0 => (
                "approved",
                "Every proposed permission is approved.".to_string(),
            ),
            (_, trust::Verdict::Status(trust::ApprovalStatus::Changed)) => (
                "changed",
                ".cplt.toml permissions changed since the last approval.".to_string(),
            ),
            (None, _) => (
                "pending",
                "Untrusted .cplt.toml. This repo wants to relax sandbox permissions.".to_string(),
            ),
            _ => (
                "pending",
                format!(".cplt.toml has {pending} unapproved permission(s)."),
            ),
        }
    };
    // `trust accept` refuses anything but the committed copy; never point at
    // a command that would exit 1.
    // A live foreign entry is refused too (`trust_accept`); an orphaned one is not.
    let command = (match state {
        "pending" | "changed" => true,
        "foreign" => entry.is_some_and(trust::approval_is_orphaned),
        _ => false,
    } && repo_config::repo_config_state(project_dir)
        == repo_config::RepoConfigState::Committed)
        .then_some("cplt trust accept");
    TrustState {
        state,
        message,
        proposed,
        command,
    }
}

/// The repositories `[propose] repos` names, each with its link state, and
/// marked `+`/`-` against the list last approved (#982). The grant is
/// read+write+exec on a whole tree, so the user must see which tree is new.
fn proposed_repo_lines(
    project_dir: &Path,
    loaded: &repo_config::LoadedRepoConfig,
    entry: Option<&trust::TrustEntry>,
) -> Vec<String> {
    let proposed = &loaded.config.propose.repos;
    let local = config::load_local(project_dir).ok().flatten();
    let recorded = local
        .as_ref()
        .map(|l| config::linked_identities(&l.raw))
        .unwrap_or_default();
    let unlinked = proposed_unlinked(project_dir, loaded, local.as_ref());
    let home = std::env::var("HOME").map(PathBuf::from).unwrap_or_default();
    // Only an entry for this checkout says what was approved before.
    let before = entry
        .filter(|t| trust::approved_path_matches(t, project_dir))
        .and_then(|t| t.accepted.repos.as_deref());
    let (added, removed) =
        before.map_or((Vec::new(), Vec::new()), |b| trust::repos_diff(b, proposed));
    let mut lines: Vec<String> = proposed
        .iter()
        .map(|identity| {
            let new = added.contains(&identity.as_str());
            let where_ = if unlinked.contains(identity) {
                // The same bounded, origin-verified search `trust accept repos`
                // links with, so the preview never disagrees with it (#1003).
                // Not on the launch path: `trust show` only.
                match cplt::link::resolve(project_dir, &home, identity) {
                    Ok(c) => format!(
                        "not linked, found at {}",
                        cplt::audit::escape_path(&c.dir.display().to_string())
                    ),
                    Err(cplt::link::ResolveError::Ambiguous(_)) => {
                        format!("not linked, several checkouts found; pick one: cplt link {identity} <dir>")
                    }
                    Err(_) => "not linked, not found".to_string(),
                }
            } else {
                recorded
                    .iter()
                    .find(|(_, id)| cplt::gh_proxy::repos_match(id, identity))
                    .map_or_else(
                        || "linked".to_string(),
                        |(dir, _)| format!("linked → {}", cplt::audit::escape_path(dir)),
                    )
            };
            if new {
                format!("+ {identity}: {where_} (new since last approval)")
            } else {
                format!("• {identity}: {where_}")
            }
        })
        .collect();
    lines.extend(
        removed
            .iter()
            .map(|r| format!("- {r} (removed since last approval)")),
    );
    lines
}

/// `cplt trust show --json`. `version` lets a consumer refuse a shape it does
/// not know.
/// What the trust store still records for this repository when `.cplt.toml`
/// is missing or does not load (#1309): the launch keeps enforcing a recorded
/// `[deny]` and keeps linked roots, so `cplt trust show` must still name them.
/// Read-only: releasing them without the file is not offered here.
struct RecordedTrust {
    keys: Vec<String>,
    deny: trust::ApprovedDeny,
    deny_targets: trust::DenyPins,
    linked: Vec<trust::LinkedRepo>,
    /// The entry is bound to this checkout, so its recorded `[deny]` applies.
    bound_here: bool,
}

impl RecordedTrust {
    fn from_entry(t: &trust::TrustEntry, project_dir: &Path) -> Self {
        Self {
            bound_here: trust::deny_applies(t, project_dir),
            keys: t.accepted.keys.clone(),
            deny: t.recorded_deny(),
            deny_targets: t.accepted.deny_targets.clone(),
            linked: t.accepted.linked.clone(),
        }
    }

    fn json(
        &self,
        project_dir: &Path,
        current_deny: Option<(&repo_config::DenySection, &Path)>,
    ) -> serde_json::Value {
        let recorded = trust::DenyTargets::take(
            &self.deny,
            &self.deny_targets,
            &repo_config::config_anchor(project_dir),
        );
        let lapsed = current_deny.map(|(deny, dir)| {
            let current: Vec<_> = deny
                .paths
                .iter()
                .map(|p| config::resolve_repo_path(p, dir))
                .collect();
            deny_targets_json(&recorded.missing(&current, &deny.env))
        });
        serde_json::json!({
            "keys": self.keys,
            "deny": deny_targets_json(&recorded),
            "deny_enforced": self.bound_here && !self.deny.is_empty(),
            "lapsed_deny": lapsed,
            "linked": self.linked.iter().map(|l| serde_json::json!({
                "identity": l.identity, "path": l.path,
            })).collect::<Vec<_>>(),
        })
    }
}

fn deny_targets_json(deny: &trust::DenyTargets) -> serde_json::Value {
    serde_json::json!({
        "paths": deny.spellings(),
        "env": deny.env,
        "targets": path_targets_json(deny.paths.iter().map(|(spelling, target)| (spelling.as_str(), target.as_path()))),
    })
}

fn path_targets_json<'a>(
    entries: impl Iterator<Item = (&'a str, &'a Path)>,
) -> Vec<serde_json::Value> {
    entries
        .map(|(spelling, target)| {
            let mut value = serde_json::json!({
                "spelling": spelling, "target": target.to_string_lossy(),
            });
            if target.to_str().is_none() {
                use base64::Engine as _;
                use std::os::unix::ffi::OsStrExt;
                value["target_bytes"] = serde_json::json!(
                    base64::engine::general_purpose::STANDARD.encode(target.as_os_str().as_bytes())
                );
            }
            value
        })
        .collect()
}

fn recorded_trust(project_dir: &Path) -> Result<Option<RecordedTrust>, String> {
    Ok(trust::load_trust_checked(project_dir)?
        .as_ref()
        .map(|t| RecordedTrust::from_entry(t, project_dir)))
}

/// The one line for a repository whose `.cplt.toml` cannot be used while the
/// trust store still holds records for it.
fn stranded_next_step(project_dir: &Path, problem: &str) -> String {
    use repo_config::RepoConfigState as S;
    let fix = match repo_config::repo_config_state(project_dir) {
        S::Missing | S::CommittedButMissing | S::NotAGitRepo { has_file: false } => {
            "restore .cplt.toml (for example: git checkout -- .cplt.toml), then run cplt trust accept"
        }
        S::Unchecked(_) => "fix what stops git, then run cplt trust accept",
        _ => "fix .cplt.toml, then run cplt trust accept",
    };
    format!("{problem} What is recorded stays as listed: {fix}")
}

fn print_recorded_trust(project_dir: &Path, problem: &str) -> bool {
    let r = match recorded_trust(project_dir) {
        Ok(Some(r)) => r,
        Ok(None) => return false,
        Err(e) => {
            ui::warn(&format!(
                "The trust entry for this repository cannot be read ({e}). Fix or remove the file, \
                 then run `cplt trust accept`."
            ));
            return true;
        }
    };
    eprintln!("Recorded for this repository:");
    let none = || "none".to_string();
    let list = |v: &[String]| if v.is_empty() { none() } else { v.join(", ") };
    eprintln!(
        "  approved keys (not applied without the file): {}",
        list(&r.keys)
    );
    let applies = if r.bound_here {
        "still enforced at launch"
    } else {
        "recorded in another checkout, not applied here"
    };
    if !r.deny.is_empty() {
        eprintln!(
            "  [deny] ({applies}): {}",
            list(
                &r.deny
                    .paths
                    .iter()
                    .map(|p| format!("paths {}", cplt::audit::escape_path(p)))
                    .chain(r.deny.env.iter().map(|e| format!("env {e}")))
                    .collect::<Vec<_>>()
            )
        );
    }
    for l in &r.linked {
        eprintln!(
            "  linked: {} -> {}",
            l.identity.escape_debug(),
            cplt::audit::escape_path(&l.path)
        );
    }
    ui::warn(&stranded_next_step(project_dir, problem));
    true
}

fn trust_show_json(project_dir: &std::path::Path) -> serde_json::Value {
    use repo_config::RepoConfigState as S;
    // The launch warns from the same state, so the two cannot disagree.
    let config_state = repo_config::repo_config_state(project_dir);
    // The verdict describes `HEAD:.cplt.toml`; `drifted` says the working-tree
    // file is not those bytes. Only a committed file can drift: an untracked or
    // staged-only file has no HEAD copy, and is `uncommitted` instead. `null`
    // when git could not say, with the reason in `drift_error`.
    let (drifted, drift_error) = match &config_state {
        S::Unchecked(why) => (None, Some(why.clone())),
        st => (
            Some(matches!(
                st,
                S::Drifted | S::CommittedButMissing | S::CommittedButNotAFile
            )),
            None,
        ),
    };
    let mut value = trust_show_json_body(project_dir, &config_state);
    value["drifted"] = serde_json::json!(drifted);
    value["drift_error"] = serde_json::json!(drift_error);
    value
}

fn trust_show_json_body(
    project_dir: &std::path::Path,
    config_state: &repo_config::RepoConfigState,
) -> serde_json::Value {
    let bare = |state: &str, message: String| {
        let recorded = match recorded_trust(project_dir) {
            Ok(Some(r)) => {
                let mut value = r.json(project_dir, None);
                value["next"] = serde_json::json!(stranded_next_step(project_dir, &message));
                value
            }
            Ok(None) => serde_json::Value::Null,
            Err(e) => serde_json::json!({ "error": e }),
        };
        serde_json::json!({
            "recorded": recorded,
            "version": 1,
            "state": state,
            "project_dir": project_dir.display().to_string(),
            "content_hash": null,
            "message": message,
            "proposed": [],
            "command": null,
        })
    };
    let loaded = match repo_config::load_repo_config(project_dir) {
        Ok(Some(l)) => l,
        Ok(None) => {
            let state = match config_state {
                repo_config::RepoConfigState::Missing
                | repo_config::RepoConfigState::NotAGitRepo { has_file: false } => "none",
                repo_config::RepoConfigState::Unchecked(_) => "invalid",
                _ => "uncommitted",
            };
            return bare(state, config_state.explain().unwrap_or_default());
        }
        Err(e) => return bare("invalid", format!("Failed to load .cplt.toml: {e}")),
    };
    trust_show_json_loaded(project_dir, &loaded, trust::load_trust_checked(project_dir))
}

/// The tail of [`trust_show_json`], split out so a test can hand it a
/// snapshot whose paths have since moved.
fn trust_show_json_loaded(
    project_dir: &std::path::Path,
    loaded: &repo_config::LoadedRepoConfig,
    entry: Result<Option<trust::TrustEntry>, String>,
) -> serde_json::Value {
    let st = trust_state(
        project_dir,
        loaded,
        entry
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .filter(|t| !t.is_deny_record()),
    );
    let release = entry
        .as_ref()
        .ok()
        .and_then(Option::as_ref)
        .map(|t| release_of(t, project_dir, loaded))
        .unwrap_or_default();
    let recorded = match entry {
        Ok(Some(t)) => {
            let current = (&loaded.config.deny, loaded.dir.as_path());
            RecordedTrust::from_entry(&t, project_dir).json(project_dir, Some(current))
        }
        Ok(None) => serde_json::Value::Null,
        Err(e) => serde_json::json!({ "error": e }),
    };
    let propose = &loaded.config.propose;
    let proposed: Vec<serde_json::Value> = st
        .proposed
        .iter()
        .map(|&(key, approved)| {
            serde_json::json!({
                "key": key,
                // A boolean key is proposed only as `true`.
                "detail": repo_config::propose_key_detail(propose, key, None)
                    .unwrap_or_else(|| "true".to_string()),
                "targets": path_targets_json(loaded.targets.entries(key)),
                "effect": repo_config::propose_key_cost(key),
                "approved": approved,
            })
        })
        .collect();
    serde_json::json!({
        "version": 1,
        "state": st.state,
        "project_dir": project_dir.display().to_string(),
        // Approvals pin the committed proposal. An uncommitted file has none
        // (its proposals are dropped), so any hash here would name a proposal
        // nothing can approve.
        // Withheld like the text view's when the paths resolve differently
        // now than in the snapshot every other field here describes.
        "content_hash": (loaded.source == repo_config::RepoConfigSource::GitHead
            && !targets_moved(loaded))
            .then(|| trust::reviewed_hash(
                propose,
                &loaded.config.deny,
                &loaded.targets,
                &release,
            )),
        "message": st.message,
        "proposed": proposed,
        "recorded": recorded,
        "command": st.command,
    })
}

/// A `.cplt.toml` path as written, plus where it resolves when that differs,
/// so a reviewer never approves `/.nofollow/...` or a symlink without seeing
/// the path the rule will actually name.
fn spelled_with_canonical(raw: &str, dir: &Path) -> String {
    let spelled = dir.join(config::expand_tilde(raw));
    let canonical = config::canonicalize_deepest(&spelled);
    // Repo-controlled text: never print bidi or control characters raw.
    let shown = raw.escape_debug();
    if canonical == spelled {
        shown.to_string()
    } else {
        format!(
            "{shown}  (resolves to {})",
            canonical.to_string_lossy().escape_debug()
        )
    }
}

/// Whether the proposed paths resolve differently now than in the snapshot
/// `loaded` was shown and checked with; a save or a printed hash refuses then.
fn targets_moved(loaded: &repo_config::LoadedRepoConfig) -> bool {
    trust::Targets::take(&loaded.config.propose, &loaded.dir) != loaded.targets
}

/// The value lines shown under a proposed key, wherever approval is asked for
/// or reported: `cplt trust`, the `trust accept` prompt and its summary. Paths
/// show where they resolve; any other key falls back to the value the approval
/// hashes ([`trust::key_value_json`]), so a key can never be listed without
/// what approving it grants. A boolean key is its own value.
fn proposal_value_lines(
    project_dir: &Path,
    loaded: &repo_config::LoadedRepoConfig,
    trust_entry: Option<&trust::TrustEntry>,
    key: &str,
) -> Vec<String> {
    let propose = &loaded.config.propose;
    let paths = match key {
        "allow.read" => &propose.allow.read,
        "allow.write" => &propose.allow.write,
        "allow.socket" => &propose.allow.socket,
        "repos" => return proposed_repo_lines(project_dir, loaded, trust_entry),
        _ if config::PROPOSE_BOOLS.iter().any(|r| r.key == key) => return Vec::new(),
        _ => {
            let detail = repo_config::propose_key_detail(propose, key, None).or_else(|| {
                trust::key_value_json(propose, key)
                    .map(|v| v.to_string().escape_debug().to_string())
            });
            return vec![detail.unwrap_or_else(|| "(value could not be read)".to_string())];
        }
    };
    // From the load-time snapshot, the one the hash, pin and grant use.
    let mut lines = loaded.targets.display(key);
    if key == "allow.write" {
        lines.extend(paths.iter().filter_map(|w| {
            config::home_scope_write_reason(w).map(|r| format!("{} {r}", w.escape_debug()))
        }));
    }
    lines
}

fn trust_show(project_dir: &std::path::Path, loaded: &repo_config::LoadedRepoConfig) -> ExitCode {
    // Taken before anything is shown; the printed hash comes from it, and is
    // withheld below if the paths resolve differently by the time it prints.
    let targets = &loaded.targets;
    let proposed = repo_config::proposed_keys(&loaded.config.propose);
    let trust_entry = trust::load_trust(project_dir);
    let st = trust_state(project_dir, loaded, trust_entry.as_ref());

    let blue = ui::stdout_color(ui::BLUE);
    let nc = ui::stdout_color(ui::RESET);
    let green = ui::stdout_color(ui::GREEN);
    let yellow = ui::stdout_color(ui::YELLOW);
    let red = ui::stdout_color(ui::RED);

    println!("{blue}[cplt]{nc} ── Repo Config Trust ──────────────────────────────");
    println!("{blue}[cplt]{nc}  Source: {}", source_label(loaded.source));
    println!("{blue}[cplt]{nc}  State:  {} ({})", st.message, st.state);
    println!();

    // Anything but the committed copy is refused by the accept guard. Say so
    // here, and below never advertise a `cplt trust accept` that would exit 1.
    let blocked = match repo_config::repo_config_state(project_dir) {
        repo_config::RepoConfigState::Committed => None,
        state => state.explain(),
    };
    if let Some(msg) = &blocked {
        ui::warn(msg);
        println!();
    }

    // Deny section
    let deny_env = repo_config::applied_deny_env(&loaded.config.deny);
    if !loaded.config.deny.paths.is_empty() || !deny_env.is_empty() {
        println!("{blue}[cplt]{nc}  {green}[deny]{nc} {LABEL_DENY_APPLIED}");
        for p in &loaded.config.deny.paths {
            println!(
                "{blue}[cplt]{nc}    path: {}",
                spelled_with_canonical(p, &loaded.dir)
            );
        }
        for v in &deny_env {
            println!("{blue}[cplt]{nc}    env:  {v}");
        }
        warn_glob_like_deny_paths(
            &repo_config::glob_like_deny_paths(&loaded.config, &loaded.dir),
            ".cplt.toml",
        );
        println!();
    }
    warn_skipped_deny_env(
        &repo_config::skipped_deny_env(&loaded.config.deny, &[]),
        ".cplt.toml",
    );

    // Entries the launch would refuse (#1116): name them here, before any
    // approval is offered, so nobody approves a grant that will never apply.
    for (key, entry, reason) in repo_proposal_refusals(loaded) {
        println!("{blue}[cplt]{nc}  {red}REFUSED{nc} {key} {entry:?}: {reason}");
        println!();
    }

    // Whether the stored entry applies to the repository in front of us. The
    // launch gate drops every key when it does not, so showing them as approved
    // — which this did, above a warning saying they were not auto-trusted —
    // told the user the opposite of what the next run would do.
    let verdict = trust::verdict(trust_entry.as_ref(), project_dir, loaded);
    let entry_applies = trust_entry.is_some() && verdict != trust::Verdict::Foreign;

    // Stale against the proposal in front of us. A legacy entry with no stored
    // hash is stale too, as the launch treats it.
    let hash_mismatch = trust_entry.as_ref().is_some_and(|t| {
        let current_hash = trust::proposal_content_hash(&loaded.config.propose);
        trust::approval_status(t, &current_hash, false) != trust::ApprovalStatus::Current
    });
    // Not "changed": there is nothing left to re-approve (#560). Only for an
    // entry that applies here — a foreign one has its own message below.
    let outlived = verdict == trust::Verdict::Status(trust::ApprovalStatus::Outlived);

    // Proposals
    let all_approved = !st.proposed.is_empty() && st.proposed.iter().all(|(_, a)| *a);
    if proposed.is_empty() {
        if loaded.propose_dropped {
            // "No additional permissions requested" would be false here: the
            // file requests plenty, and none of it reached this command.
            println!(
                "{blue}[cplt]{nc}  The permissions this file asks for are ignored while it is \
                 uncommitted."
            );
        } else {
            println!("{blue}[cplt]{nc}  No additional permissions requested.");
        }
    } else {
        let section_label = if all_approved {
            LABEL_ALLOW_APPROVED
        } else {
            LABEL_ALLOW_PENDING
        };
        println!("{blue}[cplt]{nc}  {yellow}[allow]{nc} {section_label}");
        let dim = ui::stdout_color(ui::DIM);
        for &(key, approved) in &st.proposed {
            let status = if approved {
                format!("{green}{STATUS_APPROVED}{nc}")
            } else {
                format!("{yellow}{STATUS_PENDING}{nc}")
            };
            println!("{blue}[cplt]{nc}    {key:<35} {status}");
            if !approved && let Some(cost) = repo_config::propose_key_cost(key) {
                println!("{blue}[cplt]{nc}      {dim}{cost}{nc}");
            }
            for line in proposal_value_lines(project_dir, loaded, trust_entry.as_ref(), key) {
                println!("{blue}[cplt]{nc}      {line}");
            }
        }
    }

    // A `repos` proposal dropped entirely still has removals to report (#993):
    // with nothing proposed, the lines are only the `-` ones.
    // Not while an uncommitted edit drops `[propose]`: nothing was removed.
    if !loaded.propose_dropped && !st.proposed.iter().any(|&(k, _)| k == "repos") {
        for line in proposed_repo_lines(project_dir, loaded, trust_entry.as_ref()) {
            println!("{blue}[cplt]{nc}    repos: {line}");
        }
    }

    // Show actionable hint for unapproved permissions
    let has_pending = !proposed.is_empty() && !all_approved;
    let release = pending_release(project_dir, loaded);
    let shown_hash = trust::reviewed_hash(
        &loaded.config.propose,
        &loaded.config.deny,
        targets,
        &release,
    );
    if has_pending && targets_moved(loaded) {
        ui::error(
            "A proposed path resolved somewhere else while this was shown, so no approval hash \
             is printed. Run `cplt trust` again.",
        );
        return ExitCode::FAILURE;
    }

    if let Some(ref entry) = trust_entry
        && !entry.accepted.approved_at.is_empty()
    {
        println!();
        // The roots this approval created, which no other command showed. They
        // are read/write/execute grants over whole other repositories, and the
        // record is what `trust revoke repos` acts on — so it has to be
        // inspectable (#496 review).
        if !entry.accepted.linked.is_empty() {
            println!(
                "{blue}[cplt]{nc}  {green}Linked by this approval{nc} (read+write+exec, removed by `cplt trust revoke repos`):"
            );
            for repo in &entry.accepted.linked {
                println!(
                    "{blue}[cplt]{nc}    {} → {}",
                    repo.identity,
                    cplt::audit::escape_path(&repo.path)
                );
            }
            println!();
        }
        println!(
            "{blue}[cplt]{nc}  Last approved: {}",
            entry.accepted.approved_at
        );

        if outlived {
            let (msg, hint) = approval_outlived(&entry.accepted.linked);
            println!("{blue}[cplt]{nc}  {yellow}⚠ {msg}{nc}");
            if blocked.is_none() {
                println!("{blue}[cplt]{nc}  {yellow}  {hint}{nc}");
            }
        } else if hash_mismatch && (has_pending || loaded.propose_dropped) {
            // A foreign entry in front of a checkout that proposes nothing has
            // nothing to re-approve (#560); the line below says what it is.
            // Unchanged keys stay approved (#1002), so a change that leaves
            // nothing pending says nothing here.
            println!("{blue}[cplt]{nc}  {red}⚠ Permissions have changed since last approval!{nc}");
            if blocked.is_none() {
                println!(
                    "{blue}[cplt]{nc}  {red}  Run `cplt trust accept` to review the pending keys.{nc}"
                );
            }
        }

        // Finding 4: approval is bound to the repository it was granted in. If
        // this origin matches a trusted entry but the checkout belongs to some
        // other repository, the keys above will NOT auto-apply — say so.
        if !entry_applies {
            println!(
                "{blue}[cplt]{nc}  {red}⚠ Approved in a different repository ({}), not auto-trusted here.{nc}",
                if entry.repo.path.is_empty() {
                    "unrecorded".to_string()
                } else {
                    cplt::audit::escape_path(&entry.repo.path)
                }
            );
            // Nothing proposed: nothing to approve, so no accept to point at
            // (#560) — except to retire an entry whose repository is gone.
            if blocked.is_none() && !proposed.is_empty() {
                println!(
                    "{blue}[cplt]{nc}  {red}  Run `cplt trust accept` to approve this repository.{nc}"
                );
            } else if blocked.is_none()
                && !loaded.propose_dropped
                && trust::approval_is_orphaned(entry)
                && trust::approval_is_stale(
                    &entry.accepted.content_hash,
                    &trust::proposal_content_hash(&loaded.config.propose),
                )
            {
                println!("{blue}[cplt]{nc}  {red}  `cplt trust accept --all` removes it.{nc}");
            }
        }
    } else if has_pending && blocked.is_none() {
        println!();
        if repo_proposal_refusals(loaded).is_empty() {
            println!("{blue}[cplt]{nc}  {yellow}To approve all pending permissions:{nc}");
            println!("{blue}[cplt]{nc}    cplt trust accept --all --hash {shown_hash}");
        } else {
            println!(
                "{blue}[cplt]{nc}  {red}Fix or remove the REFUSED entries in .cplt.toml and commit \
                 before approving those keys.{nc}"
            );
        }
        println!();
        println!("{blue}[cplt]{nc}  {yellow}Or approve specific keys:{nc}");
        // A key with a REFUSED entry cannot be approved: never offer it.
        let refused: Vec<&str> = repo_proposal_refusals(loaded)
            .into_iter()
            .map(|(k, _, _)| k)
            .collect();
        let pending_keys: Vec<&str> = st
            .proposed
            .iter()
            .filter(|(key, approved)| !approved && !refused.contains(key))
            .map(|(key, _)| *key)
            .collect();
        if !pending_keys.is_empty() {
            println!(
                "{blue}[cplt]{nc}    cplt trust accept --hash {shown_hash} {}",
                pending_keys.join(" ")
            );
        }
    }

    // #1306: recorded `[deny]`, which approves nothing and outlives commits.
    if let Some(entry) = bound_entry(project_dir) {
        let d = entry.recorded_deny();
        if !d.is_empty() {
            println!();
            println!(
                "{blue}[cplt]{nc}  Recorded [deny] (nothing approved; kept even if a commit removes it): {}",
                deny_names(&d).join(", ")
            );
        }
        if !release.is_empty() {
            println!(
                "{blue}[cplt]{nc}  {yellow}{}{nc}",
                deny_removed_notice(&release, true)
            );
            if !has_pending {
                println!("{blue}[cplt]{nc}    cplt trust accept --hash {shown_hash}");
            }
        }
    } else if let Some(t) = trust::load_trust_checked(project_dir).ok().flatten()
        && t.is_deny_record()
        && !t.recorded_deny().is_empty()
    {
        println!();
        println!(
            "{blue}[cplt]{nc}  {yellow}A [deny] record for this origin was made at {}; it does \
             not apply here. If this checkout is that repository, moved, `cplt trust accept` \
             binds it here.{nc}",
            cplt::audit::escape_path(&t.repo.path)
        );
    }

    println!("{blue}[cplt]{nc} ──────────────────────────────────────────────────────");
    ExitCode::SUCCESS
}

/// What [`link_proposed_repos`] did: the roots it created, and the identities
/// that ended up with no root at all, so the summary can say how many of the
/// proposed repositories are actually linked (#978).
struct ProposedLinks {
    linked: Vec<trust::LinkedRepo>,
    not_linked: Vec<String>,
}

/// Proposed repos this checkout's local config does not link yet (#980).
/// Empty means `repos` is satisfied. Reads the `[linked]` identities recorded
/// by `cplt link` and `trust accept`, so the common case spawns no git.
fn proposed_unlinked(
    project_dir: &Path,
    loaded: &repo_config::LoadedRepoConfig,
    local_cfg: Option<&config::LoadedConfig>,
) -> Vec<String> {
    if loaded.propose_dropped || loaded.config.propose.repos.is_empty() {
        return Vec::new();
    }
    let (dirs, recorded) = local_cfg.map_or_else(
        || (&[][..], std::collections::BTreeMap::default()),
        |l| {
            (
                &l.config.sandbox.repo_dirs[..],
                config::linked_identities(&l.raw),
            )
        },
    );
    cplt::link::unlinked_proposed_repos(
        &loaded.config.propose.repos,
        dirs,
        &recorded,
        |dir| {
            cplt::git::trusted_git()
                .and_then(|git| cplt::gh_proxy::detect_current_repo(git, dir).ok())
        },
        // Backfill for a legacy entry. Best effort: never fails a launch.
        |entry, id| {
            let _ = config::set_linked_identity(project_dir, entry, Some(id));
        },
    )
}

/// One line per repository an approved `[propose] repos` names but that is not
/// linked (#977). Launch and `cplt doctor` print these: without them a
/// repository approved before it was cloned stays out of scope with no hint.
/// Takes the launch gate's `entry` and `verdict` so launch spawns no extra git.
fn unlinked_proposed_repos_messages(
    project_dir: &Path,
    unlinked: &[String],
    entry: Option<&trust::TrustEntry>,
    verdict: trust::Verdict,
    propose: &repo_config::ProposeSection,
) -> Vec<String> {
    if unlinked.is_empty()
        || !trust::granted_keys(entry, verdict, propose, project_dir)
            .iter()
            .any(|k| k == "repos")
    {
        return Vec::new();
    }
    unlinked
        .iter()
        .map(
            |identity| match trust::sibling_checkout(project_dir, identity) {
                Some(dir) => format!(
                    "{identity} found at {}. Link it: cplt trust accept repos",
                    cplt::audit::escape_path(&dir.display().to_string())
                ),
                None => format!(
                    "{identity} is proposed by .cplt.toml but not linked. Run `cplt trust show` \
                     to check, or `cplt trust accept repos` to link or clone it"
                ),
            },
        )
        .collect()
}

/// Resolve and link the repositories a `.cplt.toml` proposes, and say what
/// happened to each.
///
/// Approving is where the identities become paths. Each is resolved on this
/// machine and its origin verified by the same code `cplt link` uses, so a
/// repository can put a *name* in front of the user and only a path the user
/// approved ever grants access.
///
/// A repository that is not on this machine is never fetched on the config's
/// say-so. At a terminal the user is asked, per repository, whether to clone it
/// beside this one (#979); anywhere else the clone command is printed and
/// nothing runs. A clone is still verified by origin before it is linked.
///
/// `prior` is what earlier approvals recorded, so a root they made is not
/// described as the user's own (#983).
fn link_proposed_repos(
    project_dir: &Path,
    repos: &[String],
    prior: &[trust::LinkedRepo],
) -> ProposedLinks {
    let home = std::env::var("HOME").map(PathBuf::from).unwrap_or_default();
    let mut out = ProposedLinks {
        linked: Vec::new(),
        not_linked: Vec::new(),
    };

    for identity in repos {
        let found = match cplt::link::resolve(project_dir, &home, identity) {
            Ok(found) => found,
            Err(e) => {
                // One line per repository, then the reason indented: several
                // failures in a row otherwise read as one paragraph.
                ui::warn(&format!("{identity}: not linked"));
                let not_found = matches!(e, cplt::link::ResolveError::NotFound { .. });
                for line in e.to_string().replace("<owner>/<name>", identity).lines() {
                    eprintln!("  {line}");
                }
                let Some(found) = not_found
                    .then(|| offer_clone(project_dir, identity))
                    .flatten()
                else {
                    out.not_linked.push(identity.clone());
                    continue;
                };
                found
            }
        };
        let path = found.dir.to_string_lossy().into_owned();
        let already = config::load_local(project_dir)
            .ok()
            .flatten()
            .is_some_and(|l| l.config.sandbox.repo_dirs.contains(&path));
        if already {
            // Recorded by nobody new: the root was already there, so this
            // approval did not create it. Claiming it would make `trust revoke
            // repos` delete a root the user linked by hand (#496 review). A root
            // an earlier approval made is still that approval's, and revoke
            // removes it, so say which it is (#983).
            let shown_path = cplt::audit::escape_path(&path);
            if prior.iter().any(|l| l.path == path) {
                println!("  • {identity} → {shown_path} (already linked by an earlier approval)");
            } else {
                println!("  • {identity} → {shown_path} (already linked; left as yours)");
            }
            let _ = config::set_linked_identity(project_dir, &path, Some(identity));
            continue;
        } else if run_config_set(
            "sandbox.repo_dirs",
            &[path.as_str()],
            false,
            false,
            false,
            false,
            true,
        ) != ExitCode::SUCCESS
        {
            // The write said why. Not recorded as linked, because it is
            // not: an approval must not claim a grant that is not there.
            out.not_linked.push(identity.clone());
            continue;
        }
        let _ = config::set_linked_identity(project_dir, &path, Some(identity));
        out.linked.push(trust::LinkedRepo {
            identity: identity.clone(),
            path,
            checkout: std::fs::canonicalize(project_dir)
                .unwrap_or_else(|_| project_dir.to_path_buf())
                .to_string_lossy()
                .into_owned(),
        });
    }
    out
}

/// The command that clones `identity` into `dest`: the trusted `gh` when there
/// is one, else the trusted git over https. `None` when neither is installed
/// anywhere the agent cannot reach. Never resolved through `PATH`.
fn clone_command(identity: &str, dest: &Path) -> (Option<PathBuf>, Vec<String>) {
    let dest = dest.to_string_lossy().into_owned();
    if let Some(gh) = cplt::git::trusted_binary("gh") {
        return (
            Some(gh),
            vec!["repo".into(), "clone".into(), identity.into(), dest],
        );
    }
    let args = vec![
        "clone".into(),
        format!("https://github.com/{identity}"),
        dest,
    ];
    (cplt::git::trusted_git().map(Path::to_path_buf), args)
}

/// The process that runs a clone, in `cwd` (the launch repository's parent,
/// not the agent-writable project) with `PATH` pinned to the trusted bin dirs.
///
/// `gh repo clone` execs `git` by `PATH` lookup and has no trusted-path mode,
/// so resolving `gh` itself covers only the first hop: an inherited `PATH`
/// with a project-relative entry would hand the second hop, unsandboxed and
/// with the user's credentials, to whatever the project put there. The git
/// fallback goes through `git::unconfined_command`, hardened like the rest but
/// free to start `git-remote-https` and `index-pack`.
fn clone_process(bin: &Path, args: &[String], cwd: &Path) -> Option<std::process::Command> {
    let mut cmd = if bin.file_name().is_some_and(|n| n == "gh") {
        #[allow(clippy::disallowed_methods)] // `bin` is already a resolved trusted path
        let mut c = std::process::Command::new(bin);
        c.args(args).current_dir(cwd);
        // The git gh spawns would otherwise take GIT_EXEC_PATH, GIT_SSH_COMMAND,
        // GIT_ASKPASS and the like from the environment cplt was started in.
        cplt::git::clear_git_env(&mut c);
        c
    } else {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut c = cplt::git::unconfined_command(cwd, &args)?;
        // The hardened command allows no transport; the clone URL is always
        // `https://github.com/<identity>`, built by `clone_command`. Its
        // filter listing ran in `cwd`, the parent directory, before the clone
        // exists, so only user-level filters are neutralised; the clone's
        // checkout cannot add repository config first, and `PATH` is pinned
        // to the trusted dirs below.
        c.env("GIT_ALLOW_PROTOCOL", "https");
        c
    };
    cmd.env("PATH", cplt::git::TRUSTED_BIN_DIRS.join(":"));
    Some(cmd)
}

/// Run a clone and report a failure. Split out so a test can hand it a fake
/// binary: the real one comes only from the trusted directories.
fn run_clone(mut cmd: std::process::Command) -> bool {
    match cmd.status() {
        Ok(s) if s.success() => true,
        Ok(s) => {
            ui::error(&format!("Clone failed ({s}). Nothing was linked."));
            false
        }
        Err(e) => {
            ui::error(&format!(
                "Could not run the clone: {e}. Nothing was linked."
            ));
            false
        }
    }
}

/// Offer to clone a proposed repository that is not on this machine, beside
/// the launch repository (#979).
///
/// Asked per repository and only at a terminal, defaulting to yes because the
/// user has just chosen to approve `repos`. Without a terminal the command is
/// printed and nothing runs: a script approving a committed config must not
/// fetch whatever that config names. The clone runs in the unsandboxed parent
/// and is then verified by origin like any named directory, so a clone that
/// turns out to be something else is refused, not linked.
fn offer_clone(project_dir: &Path, identity: &str) -> Option<cplt::link::Candidate> {
    let name = identity.split_once('/')?.1;
    let dest = project_dir.parent()?.join(name);
    let (bin, args) = clone_command(identity, &dest);
    let mut shown_args = args.clone();
    if let Some(last) = shown_args.last_mut() {
        *last = sh_quote_terminal(last);
    }
    let shown = format!(
        "{} {}",
        bin.as_deref()
            .and_then(Path::file_name)
            .map_or("git".into(), |n| n.to_string_lossy()),
        shown_args.join(" ")
    );
    let interactive = std::io::stdin().is_terminal();
    // Not `exists()`: that follows a symlink, and a dangling one is still
    // something cplt must not clone through.
    let occupied = std::fs::symlink_metadata(&dest).is_ok();
    let shown_dest = cplt::audit::escape_path(&dest.display().to_string());
    if occupied || bin.is_none() || !interactive {
        if occupied {
            eprintln!(
                "  {shown_dest} exists but is not {identity}, so cplt will not clone into it."
            );
        }
        eprintln!("  Clone it beside this repository, then approve again:");
        eprintln!("    {shown} && cplt trust accept repos");
        return None;
    }
    eprint!("Clone {identity} into {shown_dest}? [Y/n] ");
    let mut answer = String::new();
    let read = std::io::stdin()
        .read_line(&mut answer)
        .ok()
        .filter(|&n| n > 0);
    if !cplt::host_fix::consents(read.map(|_| answer.as_str())) {
        return None;
    }
    if !run_clone(clone_process(
        bin.as_deref()?,
        &args,
        project_dir.parent()?,
    )?) {
        eprintln!("  To clone it by hand, then approve again:");
        eprintln!("    {shown} && cplt trust accept repos");
        return None;
    }
    match cplt::link::verify_named(&dest, project_dir, identity) {
        Ok(found) => Some(found),
        Err(e) => {
            ui::error(&format!("{identity}: cloned, but not linked: {e}"));
            None
        }
    }
}

/// The honest summary line for approving `repos`: how many of the proposed
/// repositories are linked now, and which are not (#978). The approval itself
/// stands either way, so a later clone needs no new decision.
fn report_linked_count(total: usize, not_linked: &[String]) {
    let line = linked_count_line(total, not_linked);
    if not_linked.is_empty() {
        println!("{line}");
    } else {
        ui::warn(&line);
    }
}

fn linked_count_line(total: usize, not_linked: &[String]) -> String {
    let linked = total.saturating_sub(not_linked.len());
    if not_linked.is_empty() {
        format!("Approved repos: {linked} of {total} linked")
    } else {
        format!(
            "Approved repos: {linked} of {total} linked ({} not linked)",
            not_linked.join(", ")
        )
    }
}

/// Union two sets of approval-created roots, keyed by path.
///
/// Records outlive the proposal that created them on purpose. A repository that
/// drops an identity from `[propose] repos`, or an identity that stops
/// resolving, must not take the record with it — the root is still in the
/// config, and the record is the only thing that lets `revoke` remove it.
fn merge_linked(
    prior: Vec<trust::LinkedRepo>,
    fresh: Vec<trust::LinkedRepo>,
) -> Vec<trust::LinkedRepo> {
    let mut out = prior;
    for repo in fresh {
        if !out
            .iter()
            .any(|existing| existing.path == repo.path && existing.checkout == repo.checkout)
        {
            out.push(repo);
        }
    }
    out
}

/// Remove the named roots an approval created, and only those.
///
/// A root the user added by hand — with `cplt link` or `config set --local` —
/// is theirs, and revoking a repository's proposal must not take it away. That
/// is why the approval records what it wrote rather than re-deriving it from
/// the proposal, which may since have changed.
/// Returns the records whose root could not be removed because a local config
/// could not be read or written, so the caller keeps them for a retry.
#[must_use]
fn unlink_approved_repos(
    project_dir: &Path,
    linked: &[trust::LinkedRepo],
    approved_at: &str,
) -> Vec<trust::LinkedRepo> {
    let mut failed = Vec::new();
    for repo in linked {
        // The checkout the approval wrote into (#516: accept in one worktree,
        // revoke from another). Only there: the same path linked by hand in a
        // different checkout is that user's grant, not this approval's. A
        // record from before `checkout` existed names no writer, so it uses the
        // last approver and reports every other checkout still holding the root.
        let legacy = repo.checkout.is_empty();
        let recorded = if legacy { approved_at } else { &repo.checkout };
        let target = approval_checkout(project_dir, Path::new(recorded));
        let shown_root = cplt::audit::escape_path(&repo.path);
        let removed = match target.as_deref().map(|c| {
            // The key recorded at approval, verbatim: re-resolving the
            // path could follow a symlink to another checkout's file.
            let result = if legacy {
                config::remove_repo_dir(c, &repo.path)
            } else {
                config::remove_repo_dir_keyed(&repo.checkout, &repo.path)
            };
            (c, result)
        }) {
            Some((c, Ok(true))) => {
                println!(
                    "  • unlinking {} ({shown_root}) in {}",
                    repo.identity,
                    cplt::audit::escape_path(&c.display().to_string())
                );
                true
            }
            Some((c, Err(e))) => {
                ui::error(&format!(
                    "Could not unlink {shown_root} in {}: {e}",
                    cplt::audit::escape_path(&c.display().to_string())
                ));
                failed.push(repo.clone());
                continue;
            }
            _ => false,
        };
        let mut left = Vec::new();
        if legacy {
            let target = target
                .as_deref()
                .and_then(|t| std::fs::canonicalize(t).ok());
            for other in repo_checkouts(project_dir) {
                if std::fs::canonicalize(&other).ok() != target && holds_root(&other, &repo.path) {
                    left.push(other);
                }
            }
        }
        for other in &left {
            ui::warn(&format!(
                "{shown_root} is still linked in {}. This approval was recorded before cplt \
                 tracked which checkout it wrote to, so it was left alone. If it is not yours, \
                 run there: cplt config set --local sandbox.repo_dirs {shown_root} --unset",
                cplt::audit::escape_path(&other.display().to_string())
            ));
        }
        if !removed && left.is_empty() {
            // Not "already gone" — revoke cannot tell removed from renamed, and
            // asserting the safe reading is how a live grant gets reported as
            // withdrawn.
            ui::warn(&format!(
                "{shown_root} is recorded as linked for {} but is not in the config of the \
                 checkout that approved it. If it is still in scope, remove it by path.",
                repo.identity
            ));
        }
    }
    failed
}

/// The checkout whose local config an approval wrote a root into. `None` when
/// `recorded` now holds a different repository: a revoke never edits an
/// unrelated checkout's config. A checkout that is gone is still `recorded`:
/// its local config is keyed on the path, so the root is removed where it was
/// written rather than from the current checkout.
fn approval_checkout(project_dir: &Path, recorded: &Path) -> Option<PathBuf> {
    if recorded.as_os_str().is_empty() {
        return Some(project_dir.to_path_buf());
    }
    let Ok(there) = std::fs::canonicalize(recorded) else {
        return Some(recorded.to_path_buf());
    };
    if std::fs::canonicalize(project_dir).ok() == Some(there) {
        return Some(project_dir.to_path_buf());
    }
    let repo = cplt::discover::verified_git_dir_of(project_dir)?;
    (cplt::discover::verified_git_dir_of(recorded).as_ref() == Some(&repo))
        .then(|| recorded.to_path_buf())
}

/// Every checkout of `project_dir`'s verified repository that has a local
/// config, `project_dir` included.
fn repo_checkouts(project_dir: &Path) -> Vec<PathBuf> {
    let mut out = vec![project_dir.to_path_buf()];
    let Some(repo) = cplt::discover::verified_git_dir_of(project_dir) else {
        return out;
    };
    let here = std::fs::canonicalize(project_dir).ok();
    for (_, recorded) in config::list_local() {
        let dir = PathBuf::from(&recorded);
        if recorded.is_empty() || std::fs::canonicalize(&dir).ok() == here {
            continue;
        }
        if cplt::discover::verified_git_dir_of(&dir).as_ref() == Some(&repo) {
            out.push(dir);
        }
    }
    out
}

/// Whether `checkout`'s local config lists `root` in `sandbox.repo_dirs`.
fn holds_root(checkout: &Path, root: &str) -> bool {
    let wanted = config::expand_tilde(root);
    config::load_local(checkout)
        .ok()
        .flatten()
        .is_some_and(|l| {
            l.config
                .sandbox
                .repo_dirs
                .iter()
                .any(|e| config::expand_tilde(e) == wanted)
        })
}

/// `cplt trust accept` when the committed `.cplt.toml` proposes nothing.
///
/// Retires an approval left over from an earlier proposal (#560). The launch
/// and `cplt trust` point here for it, so answering "nothing to approve" and
/// keeping it left a warning that only `trust revoke --all` could clear.
/// Retiring only narrows: the entry already applied no key, because its hash
/// cannot match an empty proposal (see `trust::approval_status`).
///
/// Only with `--all`. Approvals match per repository (#527), so this checkout
/// may be a worktree on a branch that proposes nothing while the main checkout
/// still uses the entry. Retiring it is a choice about every worktree, and a
/// plain `accept` only says what `--all` would do.
///
/// Only an entry granted at this repository, or a foreign one whose repository
/// is gone (`approval_is_orphaned`) — the same takeover rule `trust_accept`
/// applies. A live foreign entry is not this checkout's to change.
fn trust_accept_nothing_proposed(
    project_dir: &std::path::Path,
    loaded: &repo_config::LoadedRepoConfig,
    stored: Option<trust::TrustEntry>,
    current_hash: &str,
    all: bool,
    release: &trust::ApprovedDeny,
    hash_checked: bool,
) -> ExitCode {
    let Some(entry) = stored.filter(|t| {
        !loaded.propose_dropped
            && (trust::approved_path_matches(t, project_dir) || trust::approval_is_orphaned(t))
            && trust::approval_status(t, current_hash, true) == trust::ApprovalStatus::Outlived
    }) else {
        ui::info("No permissions requested in .cplt.toml, nothing to approve.");
        // Enforced here, but not this checkout's to retire: name the way out.
        if !release.is_empty() {
            note_recorded_deny(project_dir);
        }
        return ExitCode::SUCCESS;
    };
    if !all {
        ui::info(
            "This checkout's .cplt.toml proposes nothing that needs approval, but an approval \
             is on file for this repository.",
        );
        println!(
            "  `cplt trust accept --all` removes it for every worktree of this repository, \
             including checkouts on a branch that still proposes it."
        );
        return ExitCode::SUCCESS;
    }
    let linked = entry.accepted.linked.len();
    // Pinned before the prompt below (#1306). An entry bound elsewhere, taken
    // over from a repository that is gone, enforces nothing here: `release` is
    // empty and nothing it recorded is dropped.
    let next = trust::next_deny(
        Some(&entry),
        trust::ApprovedDeny::of(&loaded.config.deny),
        project_dir,
        &loaded.dir,
    );
    let released = entry.pinned(release.clone());
    if !release.is_empty() {
        println!(
            "{}[cplt]{} {}",
            ui::stdout_color(ui::YELLOW),
            ui::stdout_color(ui::RESET),
            deny_removed_notice(release, false)
        );
        if !confirm_release(release, hash_checked, "cplt trust") {
            return ExitCode::FAILURE;
        }
    }
    // The committed `[deny]` stays recorded, in a record if nothing else is
    // kept (#1306).
    let mut repo = entry.repo.clone();
    if !trust::approved_path_matches(&entry, project_dir) {
        repo = trust::approved_identity(project_dir, &repo.remote);
    }
    let kept = match trust::retire_outlived(entry, current_hash) {
        None if next.deny.is_empty() => None,
        None => Some(trust::TrustEntry {
            origin: trust::DENY_RECORD.to_string(),
            repo,
            accepted: trust::AcceptedProposals::default(),
        }),
        Some(k) => Some(k),
    };
    let result = match kept {
        None => trust::revoke_trust(project_dir, &released),
        Some(mut kept) => {
            trust::set_deny(&mut kept.accepted, next);
            trust::save_trust(project_dir, &kept, &released)
        }
    };
    if let Err(e) = result {
        ui::error(&format!("Failed to remove the approval: {e}"));
        return ExitCode::FAILURE;
    }
    println!(
        "{}✓{} Removed the approval for every worktree of this repository: this checkout's \
         .cplt.toml proposes nothing that needs approval.",
        ui::stdout_color(ui::GREEN),
        ui::stdout_color(ui::RESET)
    );
    if linked > 0 {
        println!(
            "  Repositories it linked stay linked ({linked}). `cplt trust revoke repos` \
             unlinks them."
        );
    }
    ExitCode::SUCCESS
}

/// `[deny]` entries cplt recorded that the launch repository's current
/// `.cplt.toml` lacks: removed by a commit, the file deleted, or the file
/// unparseable. They stay enforced until the user releases them, so a
/// restriction never lapses without being named. Loaded independently of the
/// current file for that reason. Entries bound to another checkout are not
/// applied here, but named, so their absence is not silent.
fn apply_recorded_deny(resolved: &mut config::Resolved, project_dir: &Path) {
    let Some(recorded) = trust::RecordedDeny::load(project_dir) else {
        return;
    };
    let lapsed = recorded.apply(resolved);
    if lapsed.is_empty() {
        return;
    }
    if !recorded.bound_here {
        // Said even when quiet: a restriction that stops applying after a
        // move must never go unmentioned (#1306).
        let rebind = if recorded.is_record {
            " If this checkout is that repository, moved, run `cplt trust accept` here to \
             bind the record to it."
        } else {
            ""
        };
        ui::warn(&format!(
            "A record for this origin, made at {}, has [deny] entries this checkout does not \
             have, and they do not apply here: {}.{rebind}",
            cplt::audit::escape_path(&recorded.approval_path),
            deny_names(&lapsed).join(", ")
        ));
        return;
    }
    if resolved.quiet {
        return;
    }
    let retargeted = trust::ApprovedDeny {
        paths: recorded.retargeted(),
        env: vec![],
    };
    if !retargeted.is_empty() {
        ui::warn(&format!(
            "These recorded [deny] paths now resolve somewhere else: {}. cplt enforces both the \
             old and the new target.",
            deny_names(&retargeted).join(", ")
        ));
    }
    let removed = lapsed.minus(&retargeted);
    if !removed.is_empty() {
        ui::warn(&deny_removed_notice(&removed, true));
    }
}

/// Record the committed `[deny]` so a later commit cannot drop an entry
/// silently (#1306). Each failure is said whatever `quiet` says: a restriction
/// that was not recorded is one a later commit can remove without notice.
fn record_head_deny(project_dir: &Path, deny: &repo_config::DenySection) {
    let root = repo_config::config_anchor(project_dir);
    match trust::record_deny(project_dir, deny, &root) {
        Err(e) => ui::warn(&format!(
            "The committed [deny] entries of .cplt.toml could not be recorded ({e}). They apply \
             to this session, but a later commit that removes one is not detected."
        )),
        Ok(r) => {
            if let Some(path) = &r.foreign {
                let line = format!(
                    "The committed [deny] entries of .cplt.toml apply here, but a later commit \
                     that removes one is not detected: the record for this origin belongs to \
                     the checkout at {}.",
                    cplt::audit::escape_path(path)
                );
                // Once per checkout: it is not something that went wrong.
                let marker = format!("{line}\0{}", project_dir.display());
                if trust::first_disclosure(project_dir, &marker) {
                    ui::warn(&line);
                }
            }
            if r.over_limit > 0 {
                ui::warn(&format!(
                    "{} [deny] entries were not recorded: the record holds at most {}. They \
                     apply to this session only.",
                    r.over_limit,
                    trust::MAX_RECORDED_DENY
                ));
            }
        }
    }
}

/// Remove the roots this accept linked when its entry could not be saved: no
/// entry records them, so `cplt trust revoke` would never find them.
fn undo_links(project_dir: &Path, linked: &[trust::LinkedRepo]) {
    for left in unlink_approved_repos(project_dir, linked, "") {
        let path = cplt::audit::escape_path(&left.path);
        ui::error(&format!(
            "{path} is still linked, and no approval records it. Run `cplt config set --local \
             sandbox.repo_dirs {path} --unset`"
        ));
    }
}

/// `cplt trust accept` where `.cplt.toml` proposes nothing and the entry is a
/// `[deny]` record (#1306). Bound elsewhere (a moved checkout): bind it here,
/// keeping what it recorded. Bound here: record the committed set, after the
/// user confirms each entry that stops being enforced.
fn accept_deny_record(
    project_dir: &Path,
    loaded: &repo_config::LoadedRepoConfig,
    record: &trust::TrustEntry,
    release: &trust::ApprovedDeny,
    hash_checked: bool,
) -> ExitCode {
    // Pinned before the prompt below (#1306).
    let next = trust::next_deny(
        Some(record),
        trust::ApprovedDeny::of(&loaded.config.deny),
        project_dir,
        &loaded.dir,
    );
    let released = record.pinned(release.clone());
    let mut entry = record.clone();
    if trust::deny_applies(record, project_dir) {
        if release.is_empty() {
            ui::info("No permissions requested in .cplt.toml, nothing to approve.");
            return ExitCode::SUCCESS;
        }
        println!(
            "{}[cplt]{} {}",
            ui::stdout_color(ui::YELLOW),
            ui::stdout_color(ui::RESET),
            deny_removed_notice(release, false)
        );
        if !confirm_release(release, hash_checked, "cplt trust") {
            return ExitCode::FAILURE;
        }
        let result = if next.deny.is_empty() {
            trust::revoke_trust(project_dir, &released)
        } else {
            trust::set_deny(&mut entry.accepted, next);
            trust::save_trust(project_dir, &entry, &released)
        };
        if let Err(e) = result {
            ui::error(&format!("Failed to save trust: {e}"));
            return ExitCode::FAILURE;
        }
        println!(
            "{}✓{} cplt no longer enforces the [deny] entries .cplt.toml dropped.",
            ui::stdout_color(ui::GREEN),
            ui::stdout_color(ui::RESET)
        );
        return ExitCode::SUCCESS;
    }
    let was = cplt::audit::escape_path(&record.repo.path);
    entry.repo = trust::approved_identity(project_dir, &record.repo.remote);
    trust::set_deny(&mut entry.accepted, next);
    if let Err(e) = trust::save_trust(project_dir, &entry, &released) {
        ui::error(&format!("Failed to save trust: {e}"));
        return ExitCode::FAILURE;
    }
    println!(
        "{}✓{} The [deny] record made at {was} now applies to this checkout. Nothing it \
         recorded was released.",
        ui::stdout_color(ui::GREEN),
        ui::stdout_color(ui::RESET)
    );
    ExitCode::SUCCESS
}

/// `cplt trust revoke --all`. Needs no `.cplt.toml`, so it is also the
/// recovery when the file is gone or unparseable. Releasing recorded `[deny]`
/// entries needs confirmation (#1306).
fn trust_revoke_all(project_dir: &Path, hash: Option<&str>) -> ExitCode {
    let stored = match trust::load_trust_checked(project_dir) {
        Ok(stored) => stored,
        Err(e) => {
            ui::error(&format!(
                "Cannot revoke: the trust entry for this repository is unreadable ({e}). \
                 Its approvals may still apply. Fix or remove the file, then run this again."
            ));
            return ExitCode::FAILURE;
        }
    };
    if let Some(t) = &stored
        && !trust::may_change(t, project_dir)
        // A recorded [deny] enforced here must be releasable here (#1306).
        && (!trust::deny_applies(t, project_dir) || t.recorded_deny().is_empty())
    {
        ui::error(
            "The approval on file for this origin was granted in a different repository, \
             so it cannot be changed from here. Run cplt trust revoke --all in that checkout.",
        );
        return ExitCode::FAILURE;
    }
    // Read before the entry is deleted: the paths an approval created live
    // in it, and without them `repos` would be the only proposal key whose
    // grant outlives its own revocation.
    let Some(mut entry) = stored else {
        ui::info("No trust entry exists for this repository.");
        return ExitCode::SUCCESS;
    };
    let released = entry.recorded_deny();
    if !released.is_empty() && !trust::deny_applies(&entry, project_dir) {
        println!(
            "{}[cplt]{} This also removes the [deny] entries recorded at {}: {}.",
            ui::stdout_color(ui::YELLOW),
            ui::stdout_color(ui::RESET),
            cplt::audit::escape_path(&entry.repo.path),
            deny_names(&released).join(", ")
        );
    } else if !released.is_empty() {
        let expected = trust::release_hash(&released);
        if hash.is_some_and(|h| h != expected) {
            ui::error(
                "The recorded [deny] entries changed since that hash was printed, so nothing \
                 was revoked.\n  Run `cplt trust` again and review what it shows now.",
            );
            return ExitCode::FAILURE;
        }
        println!(
            "{}[cplt]{} Revoking stops enforcing these recorded [deny] entries: {}.",
            ui::stdout_color(ui::YELLOW),
            ui::stdout_color(ui::RESET),
            deny_names(&released).join(", ")
        );
        if !confirm_release(&released, hash.is_some(), "cplt trust") {
            return ExitCode::FAILURE;
        }
    }
    // Unlink first: a root that could not be removed keeps its record, in
    // an entry that approves nothing, so a retry can still remove it.
    let failed = unlink_approved_repos(project_dir, &entry.accepted.linked, &entry.repo.path);
    if !failed.is_empty() {
        entry.accepted.keys.clear();
        entry.accepted.key_hashes.clear();
        entry.accepted.linked = failed;
        entry.accepted.approved_at = trust::now_iso8601();
        // Written first, then the other roots cleared: a copy left in
        // another root would keep the old keys.
        if let Err(e) = trust::replace_trust(project_dir, &entry) {
            ui::error(&format!(
                "Failed to save trust: {e}. Nothing was revoked: the earlier approvals \
                 may still apply. Fix the errors above and run cplt trust revoke --all again."
            ));
            return ExitCode::FAILURE;
        }
        ui::error(
            "Revoked every permission, but some linked repositories are still linked. \
             Fix the error above and run cplt trust revoke --all again.",
        );
        return ExitCode::FAILURE;
    }
    if let Err(e) = trust::revoke_trust(project_dir, &entry.pinned(released)) {
        ui::error(&format!("Failed to revoke trust: {e}"));
        return ExitCode::FAILURE;
    }
    println!(
        "{}✓{} Revoked all trust for this repository.",
        ui::stdout_color(ui::GREEN),
        ui::stdout_color(ui::RESET)
    );
    ExitCode::SUCCESS
}

/// The trust entry, approval or `[deny]` record, bound to this checkout.
fn bound_entry(project_dir: &Path) -> Option<trust::TrustEntry> {
    trust::load_trust_checked(project_dir)
        .ok()
        .flatten()
        .filter(|t| trust::deny_applies(t, project_dir))
}

/// Recorded `[deny]` entries that `cplt trust accept` here would stop
/// enforcing (#1306): the ones the committed `.cplt.toml` no longer has.
fn pending_release(
    project_dir: &Path,
    loaded: &repo_config::LoadedRepoConfig,
) -> trust::ApprovedDeny {
    bound_entry(project_dir)
        .map(|t| release_of(&t, project_dir, loaded))
        .unwrap_or_default()
}

/// [`pending_release`] for an entry already read. One bound elsewhere
/// enforces nothing here, so there is nothing to release.
fn release_of(
    entry: &trust::TrustEntry,
    project_dir: &Path,
    loaded: &repo_config::LoadedRepoConfig,
) -> trust::ApprovedDeny {
    if !trust::deny_applies(entry, project_dir) {
        return trust::ApprovedDeny::default();
    }
    trust::lapsed_deny(entry, &loaded.config.deny, &loaded.dir, &loaded.dir)
}

/// Releasing a recorded `[deny]` entry needs the user's yes (#1306): typed at
/// a prompt, or a `--hash` (already checked by the caller) printed for
/// exactly this set. `retry` is the command that prints that hash.
fn confirm_release(released: &trust::ApprovedDeny, hash_checked: bool, retry: &str) -> bool {
    if released.is_empty() || hash_checked {
        return true;
    }
    if !std::io::stdin().is_terminal() {
        ui::error(&format!(
            "Stopping enforcement of recorded [deny] entries needs confirmation, and stdin is \
             not a terminal.\n  Run `{retry}` to see the hash for exactly this change, then \
             pass it with --hash."
        ));
        return false;
    }
    eprint!("Stop enforcing these [deny] entries? [y/N]: ");
    let mut input = String::new();
    if std::io::stdin().read_line(&mut input).is_err() {
        return false;
    }
    let ok = matches!(input.trim().to_lowercase().as_str(), "y" | "yes");
    if !ok {
        ui::info("Cancelled. Nothing changed.");
    }
    ok
}

/// With `.cplt.toml` missing or unusable, the recorded `[deny]` entries the
/// launch still enforces, and the one command that releases them (#1306).
fn note_recorded_deny(project_dir: &Path) {
    let Some(entry) = bound_entry(project_dir) else {
        return;
    };
    let d = entry.recorded_deny();
    if d.is_empty() {
        return;
    }
    ui::warn(&format!(
        "cplt still enforces these recorded [deny] entries: {}. To stop enforcing them, run \
         `cplt trust revoke --all --hash {}`.",
        deny_names(&d).join(", "),
        trust::release_hash(&d)
    ));
}

fn deny_names(d: &trust::ApprovedDeny) -> Vec<String> {
    d.paths
        .iter()
        .map(|p| format!("deny.paths {:?}", p.escape_debug().to_string()))
        .chain(d.env.iter().map(|v| repo_config::deny_env_label(v)))
        .collect()
}

/// What a commit removed from `[deny]` since the last approval. `kept`: the
/// launch still enforces it; otherwise `cplt trust accept` is about to drop it.
fn deny_removed_notice(lapsed: &trust::ApprovedDeny, kept: bool) -> String {
    let names = deny_names(lapsed);
    if kept {
        format!(
            ".cplt.toml no longer has these [deny] entries cplt recorded: {}. \
             cplt still enforces them. Run `cplt trust accept` to accept their removal.",
            names.join(", ")
        )
    } else {
        format!(
            "These recorded [deny] entries are no longer in .cplt.toml: {}. \
             Accepting now stops enforcing them.",
            names.join(", ")
        )
    }
}

/// Notice printed by `cplt trust accept` when prior approvals cannot be
/// carried forward (#1009, #1010).
///
/// Legacy whole-proposal entries (`key_hashes.is_empty()` with a non-empty
/// `content_hash`) drop *all* keys on any `.cplt.toml` change, even keys whose
/// own value did not change or get removed; naming them as "changed or were
/// removed" would misstate what happened.
fn lapsed_approval_notice(stored: Option<&trust::TrustEntry>, lapsed: &[&str]) -> Option<String> {
    let entry = stored?;
    if entry.accepted.content_hash.is_empty() && entry.accepted.key_hashes.is_empty() {
        return Some(
            "The previous approval predates value pinning, so it cannot be matched against \
             these proposal values. Only the keys approved now are kept."
                .to_string(),
        );
    }
    if lapsed.is_empty() {
        return None;
    }
    if entry.accepted.key_hashes.is_empty() {
        Some(format!(
            "The proposal changed since the last approval (which predates per-key value \
             pinning), so these keys are no longer approved: {}.",
            lapsed.join(", ")
        ))
    } else {
        Some(format!(
            "These keys changed or were removed since the last approval, so they are no longer \
             approved: {}.",
            lapsed.join(", ")
        ))
    }
}

/// A proposed `allow.write` entry that is, contains or lies inside cplt's
/// state dir (`$HOME`'s or the passwd home's), as a line, and whether it is
/// refused (at or inside: no launch can honour it) or only warned (above).
/// Every entry is checked for a refusal first, with the launch's own
/// predicates (resolved, so a symlink alias counts), so a warned ancestor
/// earlier in the list cannot hide a refused entry after it.
fn state_dir_write_proposal(
    project_dir: &std::path::Path,
    writes: &[String],
) -> Option<(String, bool)> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    let paths: Vec<(&String, PathBuf)> = writes
        .iter()
        .map(|w| (w, project_dir.join(config::expand_tilde(w))))
        .collect();
    let refused = paths
        .iter()
        .find_map(|(w, p)| sandbox::cplt_state_dir_grant(&home, p).map(|state| (*w, state)));
    if let Some((w, state)) = refused {
        return Some((
            format!(
                "allow.write entry {w:?} in .cplt.toml lies inside cplt's state \
                     directory {}, so it cannot be approved. Approve the other keys by name \
                     (`cplt trust accept <key>`), or ask the repository to narrow that entry.",
                state.display()
            ),
            true,
        ));
    }
    paths.iter().find_map(|(w, p)| {
        let state = sandbox::cplt_state_ancestor_grant(&home, p)?;
        Some((
            format!(
                "allow.write entry {w:?} in .cplt.toml covers cplt's state directory {}. \
             Launches warn about it{}. Ask the repository to narrow that entry.",
                state.display(),
                if cfg!(target_os = "macos") {
                    ""
                } else {
                    ", ignore the managed config and quarantine what the session adds to managed.d"
                }
            ),
            false,
        ))
    })
}

/// What the launch would refuse among `loaded`'s `[propose.allow]` paths.
fn repo_proposal_refusals(
    loaded: &repo_config::LoadedRepoConfig,
) -> Vec<(&'static str, String, String)> {
    let home = std::env::var("HOME").map(PathBuf::from).unwrap_or_default();
    config::repo_proposal_refusals_targets(&loaded.targets, &home)
}

fn trust_accept(
    project_dir: &std::path::Path,
    loaded: &repo_config::LoadedRepoConfig,
    keys: &[String],
    all: bool,
    expected_hash: Option<&str>,
) -> ExitCode {
    // Guard: approve ONLY the committed config, so every granted permission is
    // auditable in git history and no process can inject permissions and
    // immediately accept them. Stated as "anything but Committed" on purpose —
    // enumerating the bad states is how the not-a-git-repo case slipped through,
    // and `git status` cannot see a gitignored .cplt.toml at all (#183).
    //
    // Before the emptiness check, not after: since #206 the loader strips
    // `[propose]` from an uncommitted file, so asking "is anything proposed"
    // first would answer "nothing to approve" for a file full of proposals and
    // never mention the commit.
    let state = repo_config::repo_config_state(project_dir);
    if state != repo_config::RepoConfigState::Committed {
        ui::error(&state.explain().unwrap_or_default());
        return ExitCode::FAILURE;
    }

    let proposed = repo_config::proposed_keys(&loaded.config.propose);

    let current_hash = trust::proposal_content_hash(&loaded.config.propose);
    // One resolution of the proposed paths: checked against `--hash`, shown,
    // and pinned. A retarget after this is caught before saving.
    let targets = &loaded.targets;
    // Pins a non-interactive approval to the proposal that was reviewed: if
    // the committed file changed after `cplt trust` printed it, refuse.
    // The hash covers where proposed paths resolve too, so a retargeted
    // symlink is a change even though the text is not.
    // Read once: what is shown, confirmed and replaced below is this entry.
    let checked = trust::load_trust_checked(project_dir).ok().flatten();
    let release = checked
        .as_ref()
        .map(|t| release_of(t, project_dir, loaded))
        .unwrap_or_default();
    if let Some(h) = expected_hash
        && h != trust::reviewed_hash(
            &loaded.config.propose,
            &loaded.config.deny,
            targets,
            &release,
        )
    {
        ui::error(
            "The proposal in .cplt.toml changed since that hash was printed, or a path in it \
             now resolves somewhere else, so nothing was approved.\n  \
             Run `cplt trust` again and review what it shows now.",
        );
        return ExitCode::FAILURE;
    }
    let released = checked
        .as_ref()
        .map(|t| t.pinned(release.clone()))
        .unwrap_or_default();
    // A `[deny]` record (#1306) is no approval, so `stored` never holds it.
    let record = checked.clone().filter(trust::TrustEntry::is_deny_record);
    let stored = checked.clone().filter(|t| !t.is_deny_record());

    if let Some(r) = &record
        && proposed.is_empty()
    {
        return accept_deny_record(project_dir, loaded, r, &release, expected_hash.is_some());
    }
    if proposed.is_empty() {
        return trust_accept_nothing_proposed(
            project_dir,
            loaded,
            stored,
            &current_hash,
            all,
            &release,
            expected_hash.is_some(),
        );
    }

    // Finding 4, write side: the trust file is keyed on the git origin URL alone,
    // which any repo can forge (`git remote set-url origin <victim>`). The launch
    // path binds an approval to the repository it was granted in; this one must
    // too, or accepting one innocuous key here would both retain the victim's
    // approved keys (laundering a foreign approval into this checkout) and
    // overwrite their entry. Refuse while their recorded repository still
    // resolves — trust is one entry per origin, so there is nowhere else to put
    // ours. A repository that cannot be resolved (moved, deleted, unmounted,
    // unreadable ancestor) leaves the entry orphaned and up for grabs.
    //
    // The repository, not the recorded checkout path: a worktree workflow
    // deletes checkouts routinely, and judging liveness by the path would hand a
    // foreign clone an entry that still covers the main checkout and every other
    // worktree of it (#516).
    //
    // The escape hatch is not what makes this safe: `carried` below drops the
    // stored keys whenever `approved_path_matches` fails, and that fails closed on
    // any resolution error. So making the recorded repository unresolvable —
    // including by racing this check against the save — yields an entry holding
    // only the keys the user approves right now. That is denial of service plus a
    // forced re-approval for the owner, never an inherited grant.
    //
    // `trust_revoke` applies the same rule (`trust::may_change`), so the only
    // recovery is to revoke in the approving checkout. The same-path case lets a
    // checkout whose layout no longer verifies rebind its own approval here.
    if let Some(t) = &stored
        && !trust::may_change(t, project_dir)
    {
        ui::error(&format!(
            "This origin is already trusted for a different repository, checked out at {}.\n  \
             Approvals are stored per origin, so approving here would overwrite that one.\n  \
             Worktrees of the approved repository do not need this — they are already\n  \
             covered. To approve here instead, drop that approval first: run\n  \
             `cplt trust revoke --all` in that checkout.",
            cplt::audit::escape_path(&t.repo.path)
        ));
        return ExitCode::FAILURE;
    }

    // Only carry existing approvals forward when they were granted at THIS checkout,
    // and only the keys whose value is unchanged since they were approved
    // (#1002): a partial accept must never silently renew a stale approval
    // whose value changed underneath it (SECURITY.md, "reapproval"). A legacy
    // entry (no per-key hashes) carries all its keys only while the whole
    // proposal is unchanged, as before, and is rewritten per key below.
    let stored_for_repo = stored
        .as_ref()
        .filter(|t| trust::approved_path_matches(t, project_dir));
    // Kept regardless of hash staleness, unlike the approved keys: a stale hash
    // means "re-review the values", not "those roots stopped existing". Bound
    // to the checkout the same way approvals are, so a foreign entry's roots are
    // never adopted.
    let prior_linked = checked
        .as_ref()
        .filter(|t| trust::approved_path_matches(t, project_dir))
        .map(|t| t.accepted.linked.clone())
        .unwrap_or_default();

    // `[deny]` entries removed since the last approval: still enforced until
    // this accept records the current set, which every save below does.
    // An entry bound elsewhere (a moved checkout) is rebound here and keeps
    // what it recorded: binding releases nothing (#1306).
    let next = trust::next_deny(
        checked.as_ref(),
        trust::ApprovedDeny::of(&loaded.config.deny),
        project_dir,
        &loaded.dir,
    );
    let deny_lapsed = release.clone();
    let carried = stored_for_repo.cloned().map(|mut t| {
        let keys = trust::approved_for_targets(&t, &loaded.config.propose, targets);
        trust::pin_keys(&mut t.accepted, keys, &loaded.config.propose, targets);
        trust::set_deny(&mut t.accepted, next.clone());
        t
    });
    // Approved keys that no longer apply: their value changed, they are no
    // longer proposed, or (for a legacy whole-proposal entry) the proposal
    // changed. Named, so a user approving something else learns they lapsed.
    let lapsed: Vec<&str> = stored_for_repo
        .map(|t| {
            t.accepted
                .keys
                .iter()
                .map(String::as_str)
                .filter(|k| {
                    !carried
                        .as_ref()
                        .is_some_and(|c| trust::is_key_approved(c, k))
                })
                .collect()
        })
        .unwrap_or_default();

    if !deny_lapsed.is_empty() {
        println!(
            "{}[cplt]{} {}",
            ui::stdout_color(ui::YELLOW),
            ui::stdout_color(ui::RESET),
            deny_removed_notice(&deny_lapsed, false)
        );
        if !confirm_release(&deny_lapsed, expected_hash.is_some(), "cplt trust") {
            return ExitCode::FAILURE;
        }
    }
    if let Some(notice) = lapsed_approval_notice(stored_for_repo, &lapsed) {
        println!(
            "{}[cplt]{} {notice}",
            ui::stdout_color(ui::YELLOW),
            ui::stdout_color(ui::RESET),
        );
        // Which repository changed (#982): the grant is a whole tree.
        if lapsed.contains(&"repos")
            && let Some(before) = stored_for_repo.and_then(|t| t.accepted.repos.as_deref())
        {
            let (added, removed) = trust::repos_diff(before, &loaded.config.propose.repos);
            for r in added {
                println!("  + {r} (repos: new since last approval)");
            }
            for r in removed {
                println!("  - {r} (repos: removed since last approval)");
            }
        }
        println!();
    }

    // Determine which keys to accept
    let keys_to_accept: Vec<String> = if all {
        proposed
            .iter()
            .map(std::string::ToString::to_string)
            .collect()
    } else if keys.is_empty() {
        // Interactive mode: show pending permissions and prompt.
        // Anything not carried forward is pending, so a stale or foreign entry
        // puts every key back in front of the user.
        let pending: Vec<&str> = proposed
            .iter()
            .filter(|&&key| {
                !carried
                    .as_ref()
                    .is_some_and(|t| trust::is_key_approved(t, key))
            })
            .copied()
            .collect();

        if pending.is_empty() {
            // Both saves below pin target hashes from the snapshot, so they
            // refuse like the main save if the paths moved since it.
            if targets_moved(loaded) {
                ui::error(
                    "A proposed path resolved somewhere else while this was being approved, so \
                     nothing was approved.\n  Run `cplt trust` again and review what it shows now.",
                );
                return ExitCode::FAILURE;
            }
            // `repos` is the one proposal whose approval is an ACTION, not a
            // value, so "already approved" is not the same as "already done".
            // A user who approved before the repositories were on disk — or who
            // deleted a root by hand — must be able to run this again and get
            // them linked. Idempotent: an entry already recorded says so.
            // Only identities this approval never linked. "Approved before the
            // repository was cloned" is a real case; "the user removed this root
            // on purpose with `cplt link --unlink`" is a different one, and a
            // record is what tells them apart. Without this, a bare
            // `cplt trust accept` silently undoes a deliberate removal — in
            // scripts too, since this runs before the terminal check.
            let unlinked_yet: Vec<String> = loaded
                .config
                .propose
                .repos
                .iter()
                .filter(|identity| {
                    !carried.as_ref().is_some_and(|t| {
                        t.accepted
                            .linked
                            .iter()
                            .any(|l| l.identity.as_str() == identity.as_str())
                    })
                })
                .cloned()
                .collect();

            if carried
                .as_ref()
                .is_some_and(|t| trust::is_key_approved(t, "repos"))
                && !unlinked_yet.is_empty()
            {
                let mut entry = carried.unwrap_or_default();
                let fresh = link_proposed_repos(project_dir, &unlinked_yet, &entry.accepted.linked);
                report_linked_count(loaded.config.propose.repos.len(), &fresh.not_linked);
                entry.accepted.linked =
                    merge_linked(entry.accepted.linked.clone(), fresh.linked.clone());
                // Linking can wait on a clone prompt: check again after it,
                // before deciding what to save.
                let moved = targets_moved(loaded);
                // The stored entry, bound here or orphaned: either way it is what stays.
                let entry = trust::entry_after_link(checked.as_ref(), entry, moved);
                if let Err(e) = trust::save_trust(project_dir, &entry, &released) {
                    ui::error(&format!("Failed to save trust: {e}"));
                    undo_links(project_dir, &fresh.linked);
                    return ExitCode::FAILURE;
                }
                if moved {
                    ui::error(
                        "A proposed path resolved somewhere else during linking, so nothing was approved: \
                 the previous approval and its recorded [deny] are unchanged. Only the repositories \
                 just linked are recorded, so `cplt trust revoke` can find them.
  Run `cplt trust` \
                 again and review what it shows now.",
                    );
                    return ExitCode::FAILURE;
                }
                return ExitCode::SUCCESS;
            }
            // A legacy entry still matching as a whole migrates to per-key
            // hashes here (#1002); otherwise it would never migrate until
            // something changed, and then everything would lapse at once.
            // Likewise an entry whose recorded `[deny]` is not the current one.
            if let Some(c) = carried.as_ref().filter(|c| {
                stored.as_ref().is_some_and(|t| {
                    t.accepted.key_hashes != c.accepted.key_hashes
                        || t.accepted.key_targets != c.accepted.key_targets
                        || t.accepted.deny != c.accepted.deny
                        || t.accepted.deny_targets != c.accepted.deny_targets
                })
            }) && let Err(e) = trust::save_trust(project_dir, c, &released)
            {
                ui::error(&format!("Failed to save trust: {e}"));
                return ExitCode::FAILURE;
            }
            ui::info("All permissions are already approved.");
            return ExitCode::SUCCESS;
        }

        let blue = ui::stdout_color(ui::BLUE);
        let nc = ui::stdout_color(ui::RESET);
        let yellow = ui::stdout_color(ui::YELLOW);

        println!(
            "{blue}[cplt]{nc} Pending permissions in .cplt.toml ({} unapproved):",
            pending.len()
        );
        println!();
        let dim = ui::stdout_color(ui::DIM);
        for &key in &pending {
            println!("  {yellow}•{nc} {key}");
            if let Some(cost) = repo_config::propose_key_cost(key) {
                println!("    {dim}{cost}{nc}");
            }
            for line in proposal_value_lines(project_dir, loaded, stored.as_ref(), key) {
                println!("    {line}");
            }
            if key == "proxy.allow_private_domains" {
                println!("    {}", repo_config::PRIVATE_DOMAINS_BROWSER_NOTE);
            }
        }
        println!();

        // Check if we can prompt interactively
        if !std::io::stdin().is_terminal() {
            ui::error(
                "Cannot prompt for confirmation (stdin is not a terminal).\n  \
                 Use: cplt trust accept --all",
            );
            return ExitCode::FAILURE;
        }

        eprint!("Accept all? [y/N]: ");
        let mut input = String::new();
        if std::io::stdin().read_line(&mut input).is_err() {
            return ExitCode::FAILURE;
        }
        let answer = input.trim().to_lowercase();
        if answer != "y" && answer != "yes" {
            ui::info("Cancelled. No permissions approved.");
            return ExitCode::SUCCESS;
        }

        pending.iter().map(|s| (*s).to_string()).collect()
    } else {
        // Validate that requested keys are actually proposed
        for key in keys {
            if !proposed.contains(&key.as_str()) {
                ui::error(&format!(
                    "Key {key:?} is not requested in .cplt.toml. Available: {}",
                    proposed
                        .iter()
                        .map(|s| format!("{s:?}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
                return ExitCode::FAILURE;
            }
        }
        keys.to_vec()
    };

    // A write grant at or above cplt's state dir reaches the trusted
    // managed.d (#1095); the launch warns about it, so warn here too.
    if keys_to_accept.iter().any(|k| k == "allow.write")
        && let Some((line, refused)) =
            state_dir_write_proposal(project_dir, &loaded.config.propose.allow.write)
    {
        if refused {
            ui::error(&line);
            return ExitCode::FAILURE;
        }
        ui::warn(&line);
    }

    // A key holding an entry the launch refuses is not approved (#1116): the
    // same refuse-and-exit as the IP alias below, so an approval on file
    // always means every entry it covers applies.
    let refused: Vec<_> = repo_proposal_refusals(loaded)
        .into_iter()
        .filter(|(k, _, _)| keys_to_accept.iter().any(|a| a == k))
        .collect();
    if !refused.is_empty() {
        for (_, _, reason) in &refused {
            ui::error(reason);
        }
        ui::error(&format!(
            "{} entr{} in .cplt.toml cannot be approved, so nothing was approved. \
             Fix or remove them, commit, and run `cplt trust accept` again.",
            refused.len(),
            if refused.len() == 1 { "y" } else { "ies" }
        ));
        return ExitCode::FAILURE;
    }

    // Only when approving that key (#1110): an alias must not block `trust accept allow_docker`.
    let aliases = if keys_to_accept
        .iter()
        .any(|k| k == "proxy.allow_private_domains")
    {
        repo_config::ip_alias_private_domains(&loaded.config.propose)
    } else {
        Vec::new()
    };
    if !aliases.is_empty() {
        ui::error(&format!(
            "proxy.allow_private_domains entry {:?} is an IP address, not a DNS name, so it cannot be approved. Give the host a DNS name, propose that in .cplt.toml, commit, and run `cplt trust accept` again.",
            aliases[0]
        ));
        return ExitCode::FAILURE;
    }

    // Start from the carried-forward entry, or a fresh one when nothing could be
    // carried — so the accepted set is then exactly `keys_to_accept`.
    let prior_repos = stored
        .as_ref()
        .filter(|t| trust::approved_path_matches(t, project_dir))
        .and_then(|t| t.accepted.repos.clone());
    let mut entry = carried.unwrap_or_default();
    // A stale hash drops the carried entry, but the snapshot of what `repos`
    // last approved must survive a partial approval of another key, or the
    // next `cplt trust` cannot mark additions.
    if entry.accepted.repos.is_none() {
        entry.accepted.repos = prior_repos;
    }

    // Set identity. The git dir is re-recorded on every approval, so an entry
    // whose repository moved is re-bound by the approval that follows.
    let mut remote = entry.repo.remote.clone();
    if remote.is_empty()
        && let Some(output) = cplt::git::output(project_dir, &["remote", "get-url", "origin"])
        && output.status.success()
        && let Ok(url) = String::from_utf8(output.stdout)
    {
        remote = trust::normalize_remote_url(url.trim());
    }
    entry.repo = trust::approved_identity(project_dir, &remote);

    // Pin each key to its current value (#1002). `entry.accepted.keys` holds
    // only carried keys, which already match, so every key written matches.
    let mut keys = entry.accepted.keys.clone();
    keys.extend(keys_to_accept.iter().cloned());
    // What was shown (and checked against `--hash`) is what is pinned: if a
    // path resolves elsewhere now, nothing is saved.
    if targets_moved(loaded) {
        ui::error(
            "A proposed path resolved somewhere else while this was being approved, so nothing \
             was approved.\n  Run `cplt trust` again and review what it shows now.",
        );
        return ExitCode::FAILURE;
    }
    trust::pin_keys(&mut entry.accepted, keys, &loaded.config.propose, targets);
    trust::set_deny(&mut entry.accepted, next);
    entry.origin.clear();
    entry.accepted.approved_at = trust::now_iso8601();

    // `repos` is not a value the launch applies — approving it performs the
    // linking, here. Done before the entry is saved, so a failure to resolve
    // leaves no approval claiming repositories are linked.
    //
    // MERGED into what is already recorded, never replacing it. A record is the
    // only way `revoke` can find a root an approval created, so dropping one
    // while the root stands strands a read/write/execute grant that no command
    // can then withdraw (#496 review). Three ordinary events cause it: the
    // proposal shrinks, an identity stops resolving, or the hash goes stale and
    // the user approves some other key.
    let mut not_linked = Vec::new();
    let mut linked_now = Vec::new();
    if keys_to_accept.iter().any(|k| k == "repos") {
        let fresh = link_proposed_repos(project_dir, &loaded.config.propose.repos, &prior_linked);
        not_linked = fresh.not_linked;
        linked_now.clone_from(&fresh.linked);
        entry.accepted.linked = merge_linked(prior_linked, fresh.linked);
        entry.accepted.repos = Some(loaded.config.propose.repos.clone());
    } else {
        entry.accepted.linked = prior_linked;
    }

    // Linking can wait on a clone prompt: check again after it, before
    // deciding what to save. On movement only the links are recorded.
    let moved = targets_moved(loaded);
    // The stored entry, bound here or orphaned: either way it is what stays.
    let entry = trust::entry_after_link(checked.as_ref(), entry, moved);
    if let Err(e) = trust::save_trust(project_dir, &entry, &released) {
        ui::error(&format!("Failed to save trust: {e}"));
        undo_links(project_dir, &linked_now);
        return ExitCode::FAILURE;
    }
    if moved {
        ui::error(
            "A proposed path resolved somewhere else during linking, so nothing was approved: \
                 the previous approval and its recorded [deny] are unchanged. Only the repositories \
                 just linked are recorded, so `cplt trust revoke` can find them.
  Run `cplt trust` \
                 again and review what it shows now.",
        );
        return ExitCode::FAILURE;
    }

    // A check mark is all a skimming reader takes in, so it is only shown when
    // every approved repository is actually linked (#978).
    let (glyph, color) = if not_linked.is_empty() {
        ("✓", ui::GREEN)
    } else {
        ("⚠", ui::YELLOW)
    };
    println!(
        "{}{glyph}{} Approved {} permission(s) for this repository:",
        ui::stdout_color(color),
        ui::stdout_color(ui::RESET),
        keys_to_accept.len()
    );
    for key in &keys_to_accept {
        println!("  • {key}");
        for line in proposal_value_lines(project_dir, loaded, Some(&entry), key) {
            println!("    {line}");
        }
    }
    if keys_to_accept
        .iter()
        .any(|k| k == "proxy.allow_private_domains")
    {
        println!("  {}", repo_config::PRIVATE_DOMAINS_BROWSER_NOTE);
    }
    if keys_to_accept.iter().any(|k| k == "repos") {
        report_linked_count(loaded.config.propose.repos.len(), &not_linked);
    }
    ExitCode::SUCCESS
}

/// Warn when the `.cplt.toml` on disk is not the one cplt is reading.
///
/// cplt loads the config from git HEAD, so an uncommitted file — or one edited
/// since the last commit — is silently not in effect. Says nothing when there is
/// no `.cplt.toml` at all, or when the committed file is what the user sees.
fn warn_repo_config_discrepancy(project_dir: &std::path::Path) {
    // Every state this warns about has a working-tree file. Without one there
    // is nothing to say, and asking git costs two spawns per launch (#666).
    if !project_dir.join(repo_config::REPO_CONFIG_FILE).is_file() {
        return;
    }
    let state = repo_config::repo_config_state(project_dir);
    if matches!(
        state,
        repo_config::RepoConfigState::Committed
            | repo_config::RepoConfigState::Missing
            | repo_config::RepoConfigState::NotAGitRepo { has_file: false }
    ) {
        return;
    }
    if let Some(msg) = state.explain() {
        ui::warn(&msg);
    }
    // Name the direction: "local edits are not in effect" reads as "the
    // committed file is the stricter one", which is wrong when HEAD dropped
    // a deny the working tree still has.
    if state == repo_config::RepoConfigState::Drifted {
        let (only_tree, only_head) = repo_config::deny_drift(project_dir);
        // What the approval still enforces after a commit removed it
        // (`apply_recorded_deny`), so the message reports the effective set.
        let recorded: Vec<String> = bound_entry(project_dir)
            .map(|t| deny_names(&t.recorded_deny()))
            .unwrap_or_default();
        let (kept, unenforced): (Vec<String>, Vec<String>) =
            only_tree.into_iter().partition(|n| recorded.contains(n));
        if !unenforced.is_empty() {
            ui::warn(&format!(
                "Only the working-tree .cplt.toml has {}: NOT enforced, because the committed \
                 version does not have it. Commit it to enforce it.",
                unenforced.join(", ")
            ));
        }
        if !kept.is_empty() {
            ui::info(&format!(
                "Only the working-tree .cplt.toml has {}. The committed version dropped it, but \
                 cplt recorded it and still enforces it until `cplt trust accept`.",
                kept.join(", ")
            ));
        }
        if !only_head.is_empty() {
            ui::info(&format!(
                "The committed .cplt.toml has {}, which the working-tree copy does not. \
                 cplt enforces it.",
                only_head.join(", ")
            ));
        }
    }
}

fn trust_revoke(
    project_dir: &std::path::Path,
    loaded: &repo_config::LoadedRepoConfig,
    keys: &[String],
) -> ExitCode {
    // The trust file is keyed by origin, which any clone can claim. Only the
    // repository the approval was granted in (any worktree of it), or anyone
    // once that repository is gone, may change it: the same rule `trust accept`
    // applies before it overwrites an entry.
    // Loaded once, for the ownership check and the cleanup. An entry that
    // exists but cannot be read may still apply, so that is not "nothing to
    // revoke".
    let stored = match trust::load_trust_checked(project_dir) {
        Ok(stored) => stored,
        Err(e) => {
            ui::error(&format!(
                "Cannot revoke: the trust entry for this repository is unreadable ({e}). \
                 Its approvals may still apply. Fix or remove the file, then run this again."
            ));
            return ExitCode::FAILURE;
        }
    };
    if let Some(t) = &stored
        && !trust::may_change(t, project_dir)
    {
        ui::error(
            "The approval on file for this origin was granted in a different repository, \
             so it cannot be changed from here. Run cplt trust revoke --all in that checkout.",
        );
        return ExitCode::FAILURE;
    }
    let proposed = repo_config::proposed_keys(&loaded.config.propose);
    let Some(mut entry) = stored else {
        ui::info("No trust entry exists for this repository.");
        return ExitCode::SUCCESS;
    };

    // Validate keys
    for key in keys {
        if !proposed.contains(&key.as_str())
            && !entry.accepted.keys.contains(key)
            && (key != "repos" || entry.accepted.linked.is_empty())
        {
            ui::warn(&format!(
                "Key {key:?} is not in permissions or trust store."
            ));
        }
    }

    // Remove keys
    let before_len = entry.accepted.keys.len();
    entry.accepted.keys.retain(|k| !keys.contains(k));
    entry.accepted.key_hashes.retain(|k, _| !keys.contains(k));
    let removed = before_len - entry.accepted.keys.len();

    // `repos` acts on the linked record even when no key matched: an entry
    // retired by `trust accept` (#560) keeps its linked roots and no keys, and
    // `cplt trust` points here for them.
    let unlink = keys.iter().any(|k| k == "repos") && !entry.accepted.linked.is_empty();
    if removed == 0 && !unlink {
        ui::info("No matching keys found to revoke.");
        return ExitCode::SUCCESS;
    }

    // After the early return, never before it: unlinking and then returning
    // without saving leaves the roots gone from the config and still recorded
    // as linked, so the next `trust accept` puts them back (#496 review).
    if unlink {
        let linked = std::mem::take(&mut entry.accepted.linked);
        entry.accepted.linked = unlink_approved_repos(project_dir, &linked, &entry.repo.path);
    }
    let unlink_failed = unlink && !entry.accepted.linked.is_empty();

    // Revoking grants keeps the recorded `[deny]`: only `--all` releases it,
    // after confirmation (#1306).
    let released = trust::PinnedDeny::default();
    if entry.accepted.keys.is_empty()
        && entry.accepted.linked.is_empty()
        && !entry.recorded_deny().is_empty()
    {
        entry.origin = trust::DENY_RECORD.to_string();
        entry.accepted.approved_at.clear();
        if let Err(e) = trust::save_trust(project_dir, &entry, &released) {
            ui::error(&format!("Failed to save trust: {e}"));
            return ExitCode::FAILURE;
        }
    } else if entry.accepted.keys.is_empty() && entry.accepted.linked.is_empty() {
        // Nothing left — remove the file entirely
        if let Err(e) = trust::revoke_trust(project_dir, &released) {
            ui::error(&format!("Failed to remove trust file: {e}"));
            return ExitCode::FAILURE;
        }
    } else {
        entry.accepted.approved_at = trust::now_iso8601();
        if let Err(e) = trust::save_trust(project_dir, &entry, &released) {
            ui::error(&format!("Failed to save trust: {e}"));
            return ExitCode::FAILURE;
        }
    }

    if unlink_failed {
        ui::error(
            "Some linked repositories are still linked. Fix the error above and run \
             cplt trust revoke repos again.",
        );
        return ExitCode::FAILURE;
    }
    let what = if removed == 0 {
        "Unlinked the repositories this approval linked.".to_string()
    } else {
        format!("Revoked {removed} key(s).")
    };
    println!(
        "{}✓{} {what}",
        ui::stdout_color(ui::GREEN),
        ui::stdout_color(ui::RESET)
    );
    ExitCode::SUCCESS
}

fn run_update(check_only: bool, force: bool) -> ExitCode {
    // Refuse to write over a package-manager-owned binary: the manager's
    // database would still describe the old version, and its next upgrade
    // would silently revert ours.
    if let Some(manager) = update::managing_package_manager() {
        ui::info(&format!("cplt is managed by {}.", manager.name()));
        println!(
            "  Run: {}{}{}",
            ui::stdout_color(ui::GREEN),
            manager.upgrade_command(),
            ui::stdout_color(ui::RESET)
        );
        return ExitCode::SUCCESS;
    }

    // Fetch latest release
    ui::info("Checking for updates...");
    let latest = match update::fetch_latest_release(LONG_VERSION) {
        Ok(r) => r,
        Err(e) => {
            ui::error(&e.to_string());
            return ExitCode::FAILURE;
        }
    };

    let status = update::check_version(LONG_VERSION, &latest);

    match status {
        update::VersionStatus::UpToDate => {
            ui::info(&format!("✓ cplt is up to date ({LONG_VERSION})"));
            ExitCode::SUCCESS
        }
        update::VersionStatus::UpdateAvailable {
            current,
            latest: latest_ver,
            tag,
        } => {
            ui::info(&format!(
                "Update available: {current} → {}{latest_ver}{}",
                ui::color(ui::GREEN),
                ui::color(ui::RESET)
            ));
            if check_only {
                return ExitCode::SUCCESS;
            }
            do_update(&tag, &latest_ver)
        }
        update::VersionStatus::SameDateDifferentBuild {
            current,
            latest: latest_ver,
            tag,
        } => {
            ui::info(&format!(
                "Same date, different build: {current} vs {latest_ver}"
            ));
            if check_only {
                return ExitCode::SUCCESS;
            }
            if !force {
                ui::warn("Same-date build. Use --force to reinstall.");
                return ExitCode::SUCCESS;
            }
            do_update(&tag, &latest_ver)
        }
        update::VersionStatus::DevBuild {
            latest: latest_ver,
            tag,
        } => {
            ui::warn(&format!(
                "Running dev build (0.0.0). Latest release: {latest_ver}"
            ));
            if check_only {
                return ExitCode::SUCCESS;
            }
            if !force {
                ui::warn("Use --force to replace dev build with release.");
                return ExitCode::SUCCESS;
            }
            do_update(&tag, &latest_ver)
        }
        _ => {
            ui::info(&format!("✓ cplt is up to date ({LONG_VERSION})"));
            ExitCode::SUCCESS
        }
    }
}

fn do_update(tag: &str, expected_version: &str) -> ExitCode {
    match update::perform_update(tag, LONG_VERSION, expected_version) {
        Ok(path) => {
            ui::info(&format!("✓ Updated successfully → {path}"));
            ExitCode::SUCCESS
        }
        Err(e) => {
            ui::error(&e.to_string());
            ExitCode::FAILURE
        }
    }
}

/// The agent whose command `--shell-setup` / `--shell-install` should alias.
///
/// No `--agent` means copilot, which is what every existing rc line already
/// means — changing that silently would move an installed alias off the agent
/// the user set it up for.
fn shell_alias_agent(flag: Option<&str>) -> Result<agent::Agent, String> {
    let agent = match flag {
        Some(name) => name.parse::<agent::Agent>()?,
        None => agent::Agent::Copilot,
    };
    if agent == agent::Agent::Shell {
        return Err(
            "The shell agent has no command to alias — there is no `shell` binary to \
                    shadow. Run `cplt --agent shell` for a sandboxed shell, or \
                    `cplt exec -- <command>` to sandbox a single command."
                .to_string(),
        );
    }
    Ok(agent)
}

/// Whether `line` is already one of the lines in `contents`.
fn has_line(contents: &str, line: &str) -> bool {
    contents.lines().any(|l| l.trim() == line)
}

/// Install the shell alias for `agent` into the user's shell rc file.
///
/// Detects the current shell from $SHELL, picks the right rc file, and appends
/// the lines that are not there yet. Idempotent, and additive: installing a
/// second agent leaves the first agent's alias in place, because sandboxing
/// more than one agent is the normal case.
fn shell_install(agent: agent::Agent) -> ExitCode {
    let shell = std::env::var("SHELL").unwrap_or_default();
    let home = if let Ok(h) = std::env::var("HOME") {
        PathBuf::from(h)
    } else {
        ui::error("$HOME not set");
        return ExitCode::FAILURE;
    };

    let fish = shell.ends_with("/fish");
    let (rc_file, mut wanted) = if fish {
        (
            home.join(".config/fish/conf.d/cplt.fish"),
            cplt::shim::alias_lines(agent, true),
        )
    } else {
        let rc = if shell.ends_with("/bash") {
            home.join(".bashrc")
        } else {
            // Default to zsh (macOS default)
            home.join(".zshrc")
        };
        // One `eval` per agent, so the alias text stays owned by the binary and
        // an upgrade can change it without rewriting anyone's rc file.
        (
            rc,
            vec![format!(
                "eval \"$(cplt --shell-setup --agent {})\"",
                agent.binary_name()
            )],
        )
    };

    let mut contents = if rc_file.exists() {
        match std::fs::read_to_string(&rc_file) {
            Ok(c) => c,
            Err(e) => {
                ui::error(&format!("Cannot read {}: {e}", rc_file.display()));
                return ExitCode::FAILURE;
            }
        }
    } else {
        String::new()
    };

    // Lines written by cplt before aliases were per-agent. They mean copilot.
    // The POSIX one re-runs `cplt --shell-setup` on every shell start, so it
    // picks up the pinned alias by itself; fish's is a literal alias that would
    // stay unpinned forever, so rewrite it in place.
    let legacy_posix = "eval \"$(cplt --shell-setup)\"";
    let legacy_fish = "alias copilot cplt";
    let mut rewrote = false;
    if fish && has_line(&contents, legacy_fish) {
        let pinned = &cplt::shim::alias_lines(agent::Agent::Copilot, true)[0];
        contents = contents
            .lines()
            .map(|l| {
                if l.trim() == legacy_fish {
                    pinned.as_str()
                } else {
                    l
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        if let Err(e) = std::fs::write(&rc_file, &contents) {
            ui::error(&format!("Cannot write to {}: {e}", rc_file.display()));
            return ExitCode::FAILURE;
        }
        ui::ok(&format!(
            "Pinned the existing 'copilot' alias to --agent copilot in {}",
            rc_file.display()
        ));
        rewrote = true;
    }
    if !fish && agent == agent::Agent::Copilot && has_line(&contents, legacy_posix) {
        // Already covered, and it resolves to the pinned alias at shell start.
        wanted.clear();
    }

    wanted.retain(|line| !has_line(&contents, line));
    if wanted.is_empty() {
        ui::ok(&format!(
            "{} alias already installed in {}",
            agent.display_name(),
            rc_file.display()
        ));
        // The rc file is current either way, but a shell started before the
        // rewrite still holds the old alias, and only a reload replaces it.
        if rewrote {
            ui::info(&format!(
                "Restart your shell or run: source {}",
                rc_file.display()
            ));
        }
        return ExitCode::SUCCESS;
    }

    // For fish, ensure the conf.d directory exists
    if fish
        && let Some(parent) = rc_file.parent()
        && let Err(e) = std::fs::create_dir_all(parent)
    {
        ui::error(&format!("Cannot create {}: {e}", parent.display()));
        return ExitCode::FAILURE;
    }

    let mut file = match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&rc_file)
    {
        Ok(f) => f,
        Err(e) => {
            ui::error(&format!("Cannot open {}: {e}", rc_file.display()));
            return ExitCode::FAILURE;
        }
    };

    use std::io::Write;
    // Add a newline before our lines if the file doesn't end with one
    let mut content = String::new();
    if !contents.is_empty() && !contents.ends_with('\n') {
        content.push('\n');
    }
    for line in &wanted {
        content.push_str(line);
        content.push('\n');
    }

    match file.write_all(content.as_bytes()) {
        Ok(()) => {
            let all = agent.binary_names();
            let names = all
                .iter()
                .map(|n| format!("'{n}'"))
                .collect::<Vec<_>>()
                .join(", ");
            let noun = if all.len() > 1 { "aliases" } else { "alias" };
            ui::ok(&format!(
                "Installed {names} {noun} in {}",
                rc_file.display()
            ));
            ui::info(&format!(
                "Restart your shell or run: source {}",
                rc_file.display()
            ));
            ExitCode::SUCCESS
        }
        Err(e) => {
            ui::error(&format!("Cannot write to {}: {e}", rc_file.display()));
            ExitCode::FAILURE
        }
    }
}

// ── PATH shims (#514) ─────────────────────────────────────────

/// `shell.skip` from the global config, or `None` when the config cannot be
/// read or does not validate. The sync reads only the global file: the shims
/// are machine-wide, and a per-repo value would make them flap between
/// repositories (a local `shell.skip` is refused at load).
fn shell_skip() -> Option<Vec<String>> {
    match config::Config::load_file() {
        Ok(None) => Some(Vec::new()),
        Ok(Some(loaded)) => match loaded.config.merge(config::CliFlags::default()) {
            Ok(_) => Some(loaded.config.shell.skip),
            Err(e) => {
                ui::warn(&format!("Not syncing PATH shims: {e}"));
                None
            }
        },
        Err(e) => {
            ui::warn(&format!("Not syncing PATH shims: {e}"));
            None
        }
    }
}

/// Bring the shim directory up to date. Does nothing unless the user opted in.
/// Never fails the caller: a sync that cannot write says so and moves on.
/// Returns the `shell.skip` list it used, `None` when it did not sync.
fn sync_shims(home: &Path, mode: cplt::shim::SyncMode) -> Option<Vec<String>> {
    if !cplt::shim::installed(home) {
        return None;
    }
    let skip = shell_skip()?;
    let report = cplt::shim::sync(home, &skip, mode);
    for c in report.done {
        ui::info(&format!("PATH shims: {}", doctor_tilde(&c, home)));
    }
    for e in report.refused {
        ui::warn(&format!("PATH shims: {}", doctor_tilde(&e, home)));
    }
    Some(skip)
}

fn doctor_tilde(text: &str, home: &Path) -> String {
    cplt::doctor::tilde_in_text(text, home)
}

/// The `cplt doctor` shim check: Volta's `check_shim_reachable`. Each name is
/// resolved through the PATH `doctor` was started with, which is the
/// terminal's own after `mise activate` and `path_helper` have had their say.
fn doctor_shims(
    home: &Path,
    skip: Option<&[String]>,
    findings: &mut Vec<cplt::doctor::Finding>,
    ok: &mut Vec<String>,
) {
    use cplt::doctor::{Finding, tilde};
    use cplt::shim::Reach;
    let dir = cplt::shim::dir(home);
    println!(
        "shims:       {} · an agent started by absolute path bypasses them",
        tilde(&dir, home)
    );
    let path = std::env::var("PATH").unwrap_or_default();
    // Doctor never runs `goose`/`pi --version`: that is an unsandboxed run of
    // whatever binary sits on PATH, so only the explicit install does it.
    let unvetted = skip.map(|s| cplt::shim::unvetted_in(home, &path, s));
    for (agent, bin) in unvetted.unwrap_or_default() {
        findings.push(Finding::warning(
            format!(
                "{} is not yet vetted as {}, so it has no shim and runs unsandboxed when \
                 started by name.",
                tilde(&bin, home),
                agent.display_name()
            ),
            Some("run `cplt --shell-install --shims` to vet it".to_string()),
        ));
    }
    let Some(reach) = cplt::shim::reach(home, &path) else {
        findings.push(Finding::blocking(
            format!(
                "PATH shims are installed in {} but it is not on PATH: no rc file cplt wrote \
                 is being read, so an agent started by name runs unsandboxed.",
                tilde(&dir, home)
            ),
            "open a new terminal (restart the IDE for its terminals); if this persists, run \
             `cplt --shell-install --shims` from your usual shell",
        ));
        return;
    };
    for (name, r) in reach {
        let real = cplt::shim::real_binary(&name)
            .map_or_else(|| "no real binary found".to_string(), |p| tilde(&p, home));
        match r {
            Reach::First => ok.push(format!("shim {name} → {real}")),
            Reach::Shadowed(first) => findings.push(Finding::warning(
                format!(
                    "{name} resolves to {} before the cplt shim, so typing {name} runs it \
                     unsandboxed.",
                    tilde(&first, home)
                ),
                Some(format!(
                    "move {} earlier in PATH, or find the rc line that reorders PATH after \
                     ~/.zshenv (mise activate, path_helper)",
                    tilde(&dir, home)
                )),
            )),
        }
    }
}

/// `--shell-install --shims`: the explicit opt-in.
fn shell_install_shims(agent: agent::Agent) -> ExitCode {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        ui::error("$HOME not set");
        return ExitCode::FAILURE;
    };
    let Some(skip) = shell_skip() else {
        return ExitCode::FAILURE;
    };
    // zsh reads `.zshenv` from `$ZDOTDIR` as it stood when zsh started, and
    // the rest from wherever `.zshenv` moved it to. Which files that is cannot
    // be told from here, and a block in a file zsh never reads would leave the
    // shims off PATH while looking installed.
    if let Some(z) = std::env::var_os("ZDOTDIR").filter(|z| {
        !z.is_empty() && std::fs::canonicalize(z).ok() != std::fs::canonicalize(&home).ok()
    }) {
        ui::error(&format!(
            "ZDOTDIR is set ({}), and cplt writes ~/.zshenv, ~/.zprofile and ~/.zshrc, \
             which such a zsh may not read. Not installing. If ~/.zshenv is what sets \
             ZDOTDIR (it is still read), run `ZDOTDIR= cplt --shell-install --shims`; \
             otherwise add this line to $ZDOTDIR/.zshenv:\n  {}",
            PathBuf::from(z).display(),
            cplt::shim::POSIX_PATH_LINE
        ));
        return ExitCode::FAILURE;
    }
    let shell = std::env::var("SHELL").unwrap_or_default();
    let path = std::env::var("PATH").unwrap_or_default();
    let report = cplt::shim::install(&home, &path, &shell, agent, &skip);
    for line in &report.done {
        ui::ok(&doctor_tilde(line, &home));
    }
    for line in &report.refused {
        ui::error(&doctor_tilde(line, &home));
    }
    if report.done.is_empty() && report.refused.is_empty() {
        ui::ok("PATH shims already installed; nothing changed");
    }
    if !report.refused.is_empty() {
        return ExitCode::FAILURE;
    }
    ui::info(
        "Open a new terminal, and restart your IDE so it picks up the new PATH. \
         `cplt doctor` shows whether each shim comes first. Undo with `cplt --shell-uninstall`.",
    );
    ExitCode::SUCCESS
}

/// `--shell-uninstall`: remove what `--shell-install --shims` added.
fn shell_uninstall(agent: Option<&str>) -> ExitCode {
    if let Some(name) = agent {
        ui::error(&format!(
            "--shell-uninstall --agent {name} is not built yet: the next sync would put the \
             shim back. To stop shimming one agent, add it to shell.skip \
             (cplt config set shell.skip {name}); `cplt --shell-uninstall` without --agent \
             removes everything."
        ));
        return ExitCode::FAILURE;
    }
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        ui::error("$HOME not set");
        return ExitCode::FAILURE;
    };
    let report = cplt::shim::uninstall(&home);
    for line in &report.done {
        ui::ok(&doctor_tilde(line, &home));
    }
    for line in &report.refused {
        ui::error(&doctor_tilde(line, &home));
    }
    if report.done.is_empty() && report.refused.is_empty() {
        ui::ok("No PATH shims installed; nothing to remove");
    }
    if report.refused.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

// ── Platform-specific helpers ─────────────────────────────────
//
// Named functions with cfg-gated bodies keep the run() function
// free of inline #[cfg] blocks.

/// The agent's installation directory, granted read + map-exec
/// (`SandboxConfig::copilot_install_dir`). Shared by the launch and `doctor`.
fn agent_install_dir(
    agent: agent::Agent,
    agent_bin_result: &Result<PathBuf, String>,
    home_dir: &Path,
) -> Option<PathBuf> {
    if agent == agent::Agent::Copilot {
        agent_bin_result
            .as_ref()
            .ok()
            .and_then(|p| {
                // Try package.json discovery first (npm/Homebrew installs)
                discover::copilot_pkg_dir(p, home_dir).or_else(|| {
                    // Fallback: use the binary's parent directory (VS Code extension installs
                    // at ~/Library/Application Support/Code/.../copilotCli/copilot)
                    p.parent().map(std::path::Path::to_path_buf)
                })
            })
            .filter(|d| !crate::is_unsafe_root(d, home_dir))
    } else {
        // Non-Copilot agents: use binary's parent dir for read + map-exec
        agent_bin_result
            .as_ref()
            .ok()
            .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
            .filter(|d| !crate::is_unsafe_root(d, home_dir))
    }
}

/// Discover the VS Code Electron app bundle containing Copilot's shim (macOS only).
///
/// On Linux, Copilot doesn't use Electron app bundles, so this always returns `None`.
/// Skipped for non-Copilot agents.
fn discover_electron_app_dir(
    agent_bin_result: &Result<PathBuf, String>,
    agent: agent::Agent,
) -> Option<std::path::PathBuf> {
    #[cfg(target_os = "macos")]
    {
        if agent != agent::Agent::Copilot {
            return None;
        }
        agent_bin_result
            .as_ref()
            .ok()
            .and_then(|p| discover::discover_electron_app(p))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (agent_bin_result, agent);
        None
    }
}

/// Print the preflight success message appropriate for this platform.
fn print_preflight_ok() {
    #[cfg(target_os = "macos")]
    ui::ok("Sandbox profile validated ✓");
    #[cfg(target_os = "linux")]
    ui::ok("Landlock sandbox ready ✓");
}

/// Start streaming sandbox denial logs (macOS only).
///
/// On macOS, spawns `log stream` filtering for Sandbox deny events.
/// On Linux, prints a hint about `strace` since Landlock has no audit logs.
#[allow(clippy::disallowed_methods)] // /usr/bin/log, an absolute system path
fn start_denial_stream() -> Option<std::process::Child> {
    #[cfg(target_os = "macos")]
    {
        ui::info("Streaming sandbox denial logs (--show-denials)...");
        // Absolute: a bare name is resolved from the parent's PATH at spawn
        // time, and the sandbox grants the agent write+exec on directories that
        // sit on it. /usr/bin/log is the only valid location.
        let mut log = std::process::Command::new("/usr/bin/log");
        // Lives as long as the session: no inherited secret in its env.
        cplt::clean_env::helper_env(&mut log);
        match log
            .args([
                "stream",
                "--predicate",
                "eventMessage CONTAINS \"Sandbox\" AND eventMessage CONTAINS \"deny\"",
                "--info",
                "--style",
                "compact",
            ])
            .stdout(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::inherit())
            .spawn()
        {
            Ok(child) => Some(child),
            Err(e) => {
                ui::warn(&format!("Could not start denial log stream: {e}"));
                None
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        ui::warn(
            "--show-denials is not available on Linux: Landlock does not produce kernel audit logs.",
        );
        ui::info("Use `strace -f -e trace=file,network` for filesystem/network debugging.");
        None
    }
}

/// Whether doctor may report a rootful socket as masked. A socket file is
/// masked with the placeholder, which needs the scratch dir; a directory is
/// masked by a tmpfs.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn doctor_rootful_blocked(landlock_v9: bool, bwrap: bool, scratch_dir: bool, is_dir: bool) -> bool {
    landlock_v9 || (bwrap && (scratch_dir || is_dir))
}

/// The clients a launch would point at the broker. OpenCode is rewired
/// through `OPENCODE_CONFIG_CONTENT`, so denying it leaves OpenCode out.
/// `None` (no `--agent`) means every client the broker wires.
fn mcp_status_clients(
    agent: Option<agent::Agent>,
    opencode_v2: bool,
    deny_env: &[String],
) -> &'static [&'static str] {
    let opencode = opencode_v2 && !deny_env.iter().any(|d| d == "OPENCODE_CONFIG_CONTENT");
    match agent {
        None if opencode => &["copilot", "opencode"],
        None | Some(agent::Agent::Copilot) => &["copilot"],
        Some(agent::Agent::OpenCode) if opencode => &["opencode"],
        _ => &[],
    }
}

#[cfg(test)]
mod pnpm_doctor_tests {
    use super::*;

    /// A `pnpm setup` home: `$PNPM_HOME/bin/pnpm`, a cmd-shim launcher
    /// pointing at `target` (relative to `bin/`, as pnpm writes it).
    fn pnpm_home_with_launcher(target: &str, body: &[u8]) -> (tempfile::TempDir, PathBuf) {
        pnpm_home_with_exec(target, body, "")
    }

    /// `program` is the interpreter cmd-shim puts before the target, if any.
    fn pnpm_home_with_exec(
        target: &str,
        body: &[u8],
        program: &str,
    ) -> (tempfile::TempDir, PathBuf) {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("Library/pnpm");
        let file = root.join(target);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::write(&file, body).unwrap();
        let launcher = root.join("bin/pnpm");
        std::fs::write(
            &launcher,
            format!(
                "#!/bin/sh\nexec {program}\"$basedir/../{target}\" \"$@\"\n# cmd-shim-target=../{target}\n"
            ),
        )
        .unwrap();
        (home, launcher)
    }

    const MACHO: &[u8] = b"\xcf\xfa\xed\xfe";

    fn state(home: &Path, pnpm: &Path) -> Option<Result<String, cplt::doctor::Finding>> {
        // Doctor's home_dir is canonical, as macOS's /var temp dir is not.
        let home = std::fs::canonicalize(home).unwrap();
        let shadowed = matches!(scratch::pnpm_shadow_source(&home, pnpm), Ok(Some(_)));
        let pinned = scratch::pinned_pnpm_shadow_applies(&home, &home);
        doctor_pnpm_state(&home, pnpm, shadowed, pinned)
    }

    #[test]
    fn doctor_names_the_global_binary_a_pnpm_setup_launcher_runs() {
        let (home, launcher) =
            pnpm_home_with_launcher("global/v11/557a/node_modules/@pnpm/exe/pnpm", MACHO);
        assert_eq!(
            state(home.path(), &launcher),
            Some(Ok("pnpm: sandbox copy of the global binary".to_string()))
        );
    }

    #[test]
    fn doctor_names_the_store_binary_a_launcher_runs() {
        let (home, launcher) = pnpm_home_with_launcher(
            "store/v11/links/@pnpm/exe/11.5.1/6d9e/node_modules/@pnpm/exe/pnpm",
            MACHO,
        );
        assert_eq!(
            state(home.path(), &launcher),
            Some(Ok("pnpm: sandbox copy of the store binary".to_string()))
        );
    }

    #[test]
    fn doctor_names_the_packagemanager_pin() {
        let (home, launcher) = pnpm_home_with_launcher(
            "store/v11/links/@pnpm/exe/11.5.1/6d9e/node_modules/@pnpm/exe/pnpm",
            MACHO,
        );
        std::fs::write(
            home.path().join("package.json"),
            r#"{"packageManager":"pnpm@11.5.1"}"#,
        )
        .unwrap();
        assert_eq!(
            state(home.path(), &launcher),
            Some(Ok(
                "pnpm: sandbox copy of the packageManager pin".to_string()
            ))
        );
    }

    #[test]
    fn doctor_warns_when_a_launcher_target_gets_no_copy() {
        let (home, launcher) = pnpm_home_with_launcher(
            "global/v11/557a/node_modules/@pnpm/exe/pnpm",
            b"not a binary",
        );
        let Some(Err(finding)) = state(home.path(), &launcher) else {
            panic!("expected a warning");
        };
        assert_eq!(
            finding.message,
            "pnpm's launcher runs ~/Library/pnpm/global/v11/557a/node_modules/@pnpm/exe/pnpm, which the sandbox keeps non-executable and cplt cannot copy, so pnpm will fail in the sandbox."
        );
        let fix = finding.fix.unwrap();
        assert!(
            fix.contains("`cplt doctor`")
                && fix.contains("install pnpm outside $PNPM_HOME (for example with Homebrew)"),
            "{fix}"
        );
        assert!(!fix.contains("allow.exec"), "{fix}");
    }

    /// A shebang script exec'd directly needs exec permission too, and a
    /// control character in the agent-writable path is not printed raw.
    #[test]
    fn doctor_warns_for_a_script_the_launcher_execs_directly() {
        let (home, launcher) = pnpm_home_with_launcher(
            "global/v11/557a/node_modules/pnpm/bin/pnpm\x1b[31m.mjs",
            b"#!/usr/bin/env node\n",
        );
        let Some(Err(finding)) = state(home.path(), &launcher) else {
            panic!("expected a warning");
        };
        assert!(!finding.message.contains('\x1b'), "{}", finding.message);
        assert!(finding.message.contains("pnpm will fail"));
    }

    #[test]
    fn doctor_is_silent_for_a_js_launcher_and_an_unknown_pnpm() {
        let (home, launcher) = pnpm_home_with_exec(
            "store/v11/links/@/pnpm/11.5.1/abc/node_modules/pnpm/bin/pnpm.mjs",
            b"#!/usr/bin/env node\n",
            "\"$basedir/node\"  ",
        );
        assert_eq!(state(home.path(), &launcher), None);
        let other = home.path().join("pnpm");
        std::fs::write(&other, MACHO).unwrap();
        assert_eq!(state(home.path(), &other), None);
    }

    #[test]
    fn pnpm_bin_warning_needs_exact_entry_and_no_shadow() {
        let bin = PathBuf::from("/h/Library/pnpm/bin");
        let bins = vec![bin.clone()];
        let on = vec![PathBuf::from("/usr/bin"), bin.clone()];
        let slashed = vec![PathBuf::from("/h/Library/pnpm/bin/")];
        assert_eq!(pnpm_bin_missing_from_path(&on, &bins, false), None);
        assert_eq!(
            pnpm_bin_missing_from_path(&slashed, &bins, false),
            Some(&bin)
        );
        assert_eq!(pnpm_bin_missing_from_path(&[], &bins, false), Some(&bin));
        // A shadow (PATH or pinned, #890) gets the dir appended at launch.
        assert_eq!(pnpm_bin_missing_from_path(&[], &bins, true), None);
        assert_eq!(pnpm_bin_missing_from_path(&[], &[], false), None);
    }

    /// A symlinked `$HOME`: either spelling on PATH satisfies pnpm's rc block.
    #[test]
    fn pnpm_bin_warning_accepts_the_literal_home_spelling() {
        let literal = PathBuf::from("/Users/x/Library/pnpm/bin");
        let canonical = PathBuf::from("/private/Users/x/Library/pnpm/bin");
        let bins = vec![literal.clone(), canonical.clone()];
        assert_eq!(
            pnpm_bin_missing_from_path(std::slice::from_ref(&literal), &bins, false),
            None
        );
        assert_eq!(pnpm_bin_missing_from_path(&[canonical], &bins, false), None);
        assert_eq!(
            pnpm_bin_missing_from_path(&[], &bins, false),
            Some(&literal)
        );
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // test code: no unsandboxed parent to protect (#239)
mod tests {
    /// A git that did not run says nothing about whether there is a repository.
    #[test]
    fn a_git_that_did_not_run_is_not_reported_as_no_repository() {
        use super::{no_project_root_warning, repo_config_not_loaded_warning};
        let not_run = format!("{}: some reason", cplt::git::NOT_RUN);
        for text in [
            no_project_root_warning(Some(&not_run)),
            repo_config_not_loaded_warning(&not_run),
        ] {
            assert!(
                text.starts_with("git could not be run, so the repository was not checked"),
                "{text}"
            );
            assert!(text.contains("some reason"), "{text}");
        }
        let other = "fatal: not a git repository";
        assert!(no_project_root_warning(Some(other)).starts_with("No git repo detected"));
        assert!(repo_config_not_loaded_warning(other).starts_with("Failed to load .cplt.toml"));
    }

    #[test]
    fn prompt_forced_shows_the_table_unless_yes() {
        assert!(super::prompt_forced(false, true));
        assert!(!super::prompt_forced(true, true));
        assert!(!super::prompt_forced(false, false));
    }

    /// #1348: names only the settings the user turned on; silent on defaults.
    #[test]
    fn inert_login_settings_are_named_only_when_set() {
        let warn = super::inert_login_settings_warning;
        assert_eq!(warn(true, false), None);
        for (deny_clipboard, allow_browser) in [(false, false), (true, true), (false, true)] {
            let w = warn(deny_clipboard, allow_browser).unwrap();
            assert!(w.starts_with("No effect on Linux: sandbox."), "{w}");
            assert_eq!(w.contains("--allow-clipboard"), !deny_clipboard, "{w}");
            assert_eq!(w.contains("--allow-browser"), allow_browser, "{w}");
        }
    }

    /// #1227: check names the dirs it probed without, and stays quiet otherwise.
    #[test]
    fn check_names_dirs_a_launch_creates() {
        assert_eq!(dirs_a_launch_creates_message(&[]), None);
        let msg = dirs_a_launch_creates_message(&[PathBuf::from("/h/.m2/repository")]).unwrap();
        assert!(msg.contains("a launch creates and grants them"), "{msg}");
        assert!(msg.contains("/h/.m2/repository"), "{msg}");
    }

    /// Review on #846: status must not claim OpenCode when the overlay is skipped.
    #[test]
    fn mcp_status_leaves_opencode_out_when_its_config_var_is_denied() {
        let deny = vec!["OPENCODE_CONFIG_CONTENT".to_string()];
        let oc = Some(agent::Agent::OpenCode);
        assert_eq!(super::mcp_status_clients(oc, true, &[]), ["opencode"]);
        assert!(super::mcp_status_clients(oc, true, &deny).is_empty());
        assert_eq!(
            super::mcp_status_clients(Some(agent::Agent::Copilot), false, &deny),
            ["copilot"]
        );
    }

    /// #857: outside a launch (no `--agent`) report every brokered client.
    #[test]
    fn mcp_status_without_agent_lists_every_wired_client() {
        let deny = vec!["OPENCODE_CONFIG_CONTENT".to_string()];
        assert_eq!(
            super::mcp_status_clients(None, true, &[]),
            ["copilot", "opencode"]
        );
        assert_eq!(super::mcp_status_clients(None, true, &deny), ["copilot"]);
        assert_eq!(super::mcp_status_clients(None, false, &[]), ["copilot"]);
    }

    /// `--no-scratch-dir` drops file masks, so doctor must not call a rootful
    /// socket file masked then (review on #804).
    #[test]
    fn doctor_rootful_blocked_needs_scratch_for_a_socket_file() {
        assert!(!super::doctor_rootful_blocked(false, true, false, false));
        assert!(super::doctor_rootful_blocked(false, true, false, true));
        assert!(super::doctor_rootful_blocked(false, true, true, false));
        assert!(!super::doctor_rootful_blocked(false, false, true, true));
        assert!(super::doctor_rootful_blocked(true, false, false, false));
    }

    /// #608: `cplt config hosts --json` is built from the same lists the proxy
    /// uses, so nav-pilot reading it cannot drift from what cplt enforces.
    #[test]
    fn config_hosts_json_matches_agent_lists() {
        // Another test sets XDG_DATA_HOME to plant an OpenCode auth.json;
        // unset it (under temp_env's lock) so both sides read the same file.
        temp_env::with_var_unset("XDG_DATA_HOME", || {
            for name in [
                "copilot",
                "opencode",
                "antigravity",
                "claude",
                "goose",
                "dsh",
                "pi",
                "shell",
            ] {
                let agent: agent::Agent = name.parse().unwrap();
                let v = config_hosts_json(agent, &[]);
                assert_eq!(v["version"], 1);
                assert_eq!(
                    v["agent_hosts"],
                    serde_json::json!(agent_allowlist(agent, false, true, &[])),
                    "{name}"
                );
                assert_eq!(
                    v["default_allowlist"],
                    serde_json::json!(agent_allowlist(agent, true, false, &[])),
                    "{name}"
                );
            }
        });
        // Both sides empty would pass the loop above; pin known entries.
        let copilot = config_hosts_json(agent::Agent::Copilot, &[]);
        let has = |key: &str, host: &str| {
            copilot[key]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!(host))
        };
        assert!(has("agent_hosts", "github.com"));
        assert!(!has("agent_hosts", "jitpack.io"));
        assert!(has("default_allowlist", "github.com"));
        assert!(has("default_allowlist", "jitpack.io"));
    }

    /// #531 off: no root, nothing touched on disk, and the policy roots are
    /// exactly the named repositories, which is what keeps the profile
    /// byte-identical to a build without the feature.
    /// #621: a block the model did not predict gets a truthful fix, never
    /// the model's "none needed".
    #[test]
    fn check_path_resolves_a_symlink_above_a_missing_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, dir.path().join("link")).unwrap();
        assert_eq!(
            super::canonicalize_check_path(&dir.path().join("link/missing")),
            std::fs::canonicalize(&real).unwrap().join("missing")
        );
    }

    #[test]
    fn mismatch_fix_only_for_unpredicted_block() {
        use crate::check::Decision::{Allowed, Blocked, Inconclusive};
        assert!(
            super::mismatch_fix(Blocked, Allowed, false)
                .unwrap()
                .contains("does not cover")
        );
        assert!(
            super::mismatch_fix(Blocked, Allowed, true)
                .unwrap()
                .contains("--allow-env-files")
        );
        for (probe, model) in [
            (Blocked, Blocked),
            (Allowed, Allowed),
            (Allowed, Blocked),
            (Inconclusive, Allowed),
        ] {
            assert_eq!(
                super::mismatch_fix(probe, model, true),
                None,
                "{probe:?} vs {model:?}"
            );
        }
    }

    #[test]
    fn managed_worktree_root_off_adds_nothing() {
        use std::path::{Path, PathBuf};
        let home = tempfile::tempdir().expect("tempdir");
        let root = super::managed_worktree_root(
            false,
            false,
            true,
            home.path(),
            Path::new("/nonexistent"),
            "macos",
            cplt::worktrees::DEFAULT_WALK_MAX_DIRS,
        )
        .expect("off never fails");
        assert!(root.is_none());
        assert!(!home.path().join(cplt::worktrees::BASE).exists());
        let named = vec![PathBuf::from("/w/lib")];
        assert_eq!(super::policy_roots(&named, None), named);
        assert_eq!(
            super::policy_roots(&named, Some(Path::new("/h/.cplt-worktrees/x"))),
            vec![
                PathBuf::from("/w/lib"),
                PathBuf::from("/h/.cplt-worktrees/x")
            ]
        );
    }

    /// #1358: the launch queues one notice, and none when quiet or when a
    /// token reaches Copilot.
    #[test]
    fn multiple_accounts_notice_is_queued_once() {
        let reason = || {
            Some(
                "the Keychain holds 2 Copilot accounts and cplt cannot tell which one Copilot \
                 uses: kept to avoid switching account"
                    .to_string(),
            )
        };
        let queued = || {
            super::PENDING_NOTICES
                .lock()
                .unwrap()
                .iter()
                .filter(|n| n.topic == super::MULTIPLE_ACCOUNTS_TOPIC)
                .map(|n| (n.key.clone(), n.short.clone()))
                .collect::<Vec<_>>()
        };
        let copilot = cplt::agent::Agent::Copilot;
        super::queue_multiple_accounts_notice(true, copilot, true, false, reason());
        super::queue_multiple_accounts_notice(false, copilot, true, true, reason());
        super::queue_multiple_accounts_notice(false, copilot, true, false, None);
        assert!(queued().is_empty());
        super::queue_multiple_accounts_notice(false, copilot, true, false, reason());
        let got = queued();
        assert_eq!(got.len(), 1);
        assert_eq!(Some(&got[0].0), reason().as_ref());
        assert!(got[0].1.contains("Keychain Access"));
    }

    /// #531 on, outside a repository: a key in local config fails the launch
    /// and says which key; a global one warns and runs without a root, so it
    /// does not break every launch outside a repository.
    #[test]
    fn managed_worktree_root_on_without_a_repository() {
        let home = tempfile::tempdir().expect("tempdir");
        let plain = tempfile::tempdir().expect("tempdir");
        let max = cplt::worktrees::DEFAULT_WALK_MAX_DIRS;
        let err =
            super::managed_worktree_root(true, true, true, home.path(), plain.path(), "macos", max)
                .expect_err("local key, no repository, no root");
        assert!(err.to_string().contains("allow_git_worktrees"), "{err}");
        let root = super::managed_worktree_root(
            true,
            false,
            true,
            home.path(),
            plain.path(),
            "macos",
            max,
        )
        .expect("global key outside a repository is skipped");
        assert!(root.is_none());
        assert!(!home.path().join(cplt::worktrees::BASE).exists());
    }

    /// #965: a managed root that cannot be registered for its Linux
    /// protections fails the launch instead of being granted unprotected.
    #[test]
    fn worktree_root_registration_fails_closed() {
        let plain = tempfile::tempdir().expect("tempdir");
        let err = super::register_worktree_root(plain.path(), plain.path())
            .expect_err("a non-repository cannot be registered");
        assert!(err.to_string().contains("cannot be protected"), "{err}");
        assert!(
            err.to_string().contains("allow_git_worktrees false"),
            "{err}"
        );
    }

    /// #574 review: the launch path refuses the key off macOS and Linux, for
    /// a global and a local key alike, before creating anything.
    #[test]
    fn managed_worktree_root_is_refused_off_macos_and_linux() {
        let home = tempfile::tempdir().expect("tempdir");
        let repo = tempfile::tempdir().expect("tempdir");
        let ok = std::process::Command::new(cplt::git::trusted_git().expect("trusted git"))
            .args(["init", "-q"])
            .current_dir(repo.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            eprintln!("SKIPPED: git unavailable");
            return;
        }
        for from_local in [false, true] {
            let err = super::managed_worktree_root(
                true,
                from_local,
                true,
                home.path(),
                repo.path(),
                "freebsd",
                cplt::worktrees::DEFAULT_WALK_MAX_DIRS,
            )
            .expect_err("refused off macOS and Linux");
            assert!(err.to_string().contains("macOS or Linux"), "{err}");
        }
        assert!(!home.path().join(cplt::worktrees::BASE).exists());
    }
    /// #553: every path the "read is blocked" probe can pick must really be
    /// denied on both backends, or `cplt check` reports a failure that is not
    /// one on a host where only that path exists.
    #[test]
    fn every_protected_read_candidate_is_denied() {
        use cplt::sandbox::{DENIED_DOTFILES, DENIED_FILES};
        for c in super::PROTECTED_READ_CANDIDATES {
            let tmp = tempfile::tempdir().expect("tempdir");
            let path = tmp.path().join(c);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            std::fs::write(&path, b"").expect("write");
            let (picked, _) = super::pick_protected_read(tmp.path());
            assert_eq!(picked, path, "{c} was not picked");
            let rel = picked.strip_prefix(tmp.path()).expect("under home");
            let denied = DENIED_FILES.iter().any(|f| rel == std::path::Path::new(f))
                || DENIED_DOTFILES.iter().any(|d| rel.starts_with(d));
            assert!(denied, "{c} is not denied on both backends");
        }
    }

    /// #426: an allowlist the agent can edit is not an allowlist. Both proxy
    /// list files are re-read every few seconds by design, so one inside the
    /// project directory or an `allow.write` grant lets the sandboxed process
    /// rewrite its own egress rules mid-session.
    ///
    /// Canonicalized on both sides, because the grant and the configured path
    /// can spell the same directory differently — and a spelling that slipped
    /// past would be the bypass itself, not a cosmetic miss.
    #[test]
    fn a_proxy_list_file_in_a_writable_tree_is_found() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let project = tmp.path().join("project");
        let grant = tmp.path().join("granted");
        let elsewhere = tmp.path().join("elsewhere");
        for d in [&project, &grant, &elsewhere] {
            std::fs::create_dir_all(d).expect("mkdir");
        }
        let in_project = project.join("allow.txt");
        let in_grant = grant.join("allow.txt");
        let outside = elsewhere.join("allow.txt");
        for f in [&in_project, &in_grant, &outside] {
            std::fs::write(f, "example.com\n").expect("write");
        }
        let roots = vec![project.clone(), grant.clone()];

        assert!(
            super::agent_writable_root(&in_project, &roots).is_some(),
            "the project directory is writable by the session"
        );
        assert!(
            super::agent_writable_root(&in_grant, &roots).is_some(),
            "so is an allow.write grant"
        );
        assert!(
            super::agent_writable_root(&outside, &roots).is_none(),
            "a file outside every writable tree is the supported shape and must not be refused"
        );

        // A symlinked spelling of the writable TREE.
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&grant, &link).expect("symlink");
        assert!(
            super::agent_writable_root(&link.join("allow.txt"), &roots).is_some(),
            "a symlinked spelling of a writable tree is still that tree"
        );

        // The dangerous direction: the configured path is INSIDE a writable
        // tree and points out of it. Canonicalizing first makes that read as
        // safe, and the agent then swaps the symlink between reloads — so the
        // path as written has to be tested too (#499 review).
        let escape = project.join("escape.txt");
        std::os::unix::fs::symlink(&outside, &escape).expect("symlink");
        assert!(
            super::agent_writable_root(&escape, &roots).is_some(),
            "a symlink inside a writable tree is swappable, wherever it points today"
        );
    }

    /// The writable set must carry the trees no grant creates. A list file in
    /// the system temp dir is as editable as one in the project.
    #[test]
    fn the_writable_set_includes_trees_no_grant_creates() {
        let roots = cplt::sandbox::session_writable_roots(
            Path::new("/src/project"),
            &[PathBuf::from("/src/model")],
            &[PathBuf::from("/src/granted")],
            &[PathBuf::from("/home/u/.cplt-scratch")],
        );
        for expected in [
            "/src/project",
            "/src/model",
            "/src/granted",
            "/home/u/.cplt-scratch",
        ] {
            assert!(
                roots.contains(&PathBuf::from(expected)),
                "{expected} must be in the writable set: {roots:?}"
            );
        }
        let temp_covered = roots.iter().any(|r| {
            r.starts_with("/private/tmp")
                || r.starts_with("/private/var/folders")
                || r == Path::new("/tmp")
        });
        assert!(
            temp_covered,
            "the system temp dirs are writable too: {roots:?}"
        );
    }

    /// #978: the summary counts what is linked, never just what is approved.
    #[test]
    fn linked_count_names_what_is_not_linked() {
        assert_eq!(
            super::linked_count_line(1, &[]),
            "Approved repos: 1 of 1 linked"
        );
        assert_eq!(
            super::linked_count_line(2, &["acme/libb".to_string()]),
            "Approved repos: 1 of 2 linked (acme/libb not linked)"
        );
    }

    /// #979: the clone runs the binary it is given with the real identity, and
    /// a failing clone reports failure so nothing gets linked. A fake `gh` in a
    /// scratch dir stands in for the trusted one.
    #[cfg(unix)]
    #[test]
    fn run_clone_passes_the_identity_and_reports_failure() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("args");
        let write_fake = |sub: &str, exit: i32| {
            let d = dir.path().join(sub);
            std::fs::create_dir_all(&d).expect("mkdir");
            let bin = d.join("gh");
            // #1179: written in-process, the script is open for writing while
            // other test threads fork, and exec fails ETXTBSY. `cp` keeps the
            // only writable descriptor in the child (see discover::fake_binary).
            let staging = d.join("gh.staging");
            std::fs::write(
                &staging,
                format!(
                    "#!/bin/sh\necho \"$PATH|$(pwd)|$@\" > '{}'\nexit {exit}\n",
                    log.display()
                ),
            )
            .expect("write fake");
            #[allow(clippy::disallowed_methods)] // absolute path
            let copied = std::process::Command::new("/bin/cp")
                .arg(&staging)
                .arg(&bin)
                .status()
                .expect("cp");
            assert!(copied.success(), "cp of the fake failed: {copied}");
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
            bin
        };
        let dest = dir.path().join("libb");
        let (_, args) = super::clone_command("acme/libb", &dest);
        assert!(args.iter().any(|a| a.contains("acme/libb")), "{args:?}");
        assert!(args.last().is_some_and(|a| a.ends_with("libb")), "{args:?}");

        // #992: the git that gh spawns must not inherit GIT_* from cplt's caller.
        let probe =
            super::clone_process(&write_fake("probe", 0), &args, dir.path()).expect("command");
        let envs: Vec<_> = probe.get_envs().collect();
        for name in ["GIT_SSH_COMMAND", "GIT_ASKPASS", "GIT_EXEC_PATH", "GIT_DIR"] {
            assert!(
                envs.contains(&(std::ffi::OsStr::new(name), None)),
                "{name} must be cleared: {envs:?}"
            );
        }

        // The git fallback: the hardened command allows no transport, so the
        // clone names `https`, and only `https`.
        if let Some(git) = cplt::git::trusted_git() {
            let fallback = super::clone_process(git, &args, dir.path()).expect("command");
            let allowed: Vec<_> = fallback
                .get_envs()
                .filter(|(k, _)| *k == "GIT_ALLOW_PROTOCOL")
                .collect();
            assert_eq!(
                allowed,
                [(
                    std::ffi::OsStr::new("GIT_ALLOW_PROTOCOL"),
                    Some(std::ffi::OsStr::new("https"))
                )]
            );
        }

        let run = |sub: &str, exit: i32| {
            let cmd =
                super::clone_process(&write_fake(sub, exit), &args, dir.path()).expect("command");
            super::run_clone(cmd)
        };
        assert!(run("ok", 0));
        let got = std::fs::read_to_string(&log).expect("fake ran");
        let mut fields = got.trim_end().splitn(3, '|');
        assert_eq!(
            fields.next(),
            Some(cplt::git::TRUSTED_BIN_DIRS.join(":").as_str()),
            "gh must not see the inherited PATH: {got}"
        );
        let cwd = std::fs::canonicalize(dir.path()).expect("canon");
        assert_eq!(
            fields.next().map(std::path::PathBuf::from),
            Some(cwd),
            "{got}"
        );
        assert!(
            fields.next().is_some_and(|a| a.contains("acme/libb")),
            "{got}"
        );
        assert!(!run("fail", 1));
    }

    /// The record of what an approval linked is the only way `trust revoke
    /// repos` can find those roots again — the launch reads `sandbox.repo_dirs`
    /// and never consults the trust store. Three ordinary events used to drop a
    /// record while its root stood: the proposal shrinks, an identity stops
    /// resolving, and a stale hash plus approving some other key (#496 review).
    ///
    /// This pins the merge that fixes all three. It does not cover the callers'
    /// staleness handling, which the e2e does.
    #[test]
    fn a_record_of_a_linked_root_is_never_dropped_while_the_root_stands() {
        let linked = |identity: &str, path: &str| super::trust::LinkedRepo {
            identity: identity.to_string(),
            path: path.to_string(),
            checkout: String::new(),
        };

        let prior = vec![linked("navikt/a", "/src/a"), linked("navikt/b", "/src/b")];
        // The proposal now names only `a`, so a fresh resolve produces one entry.
        let fresh = vec![linked("navikt/a", "/src/a")];

        let merged = super::merge_linked(prior, fresh);
        assert_eq!(merged.len(), 2, "b's root is still linked: {merged:?}");
        assert!(
            merged.iter().any(|r| r.path == "/src/b"),
            "and must stay revocable: {merged:?}"
        );

        // The same path from two identities is one root, not two records.
        let merged = super::merge_linked(
            vec![linked("navikt/a", "/src/a")],
            vec![linked("navikt/renamed", "/src/a")],
        );
        assert_eq!(merged.len(), 1, "one root, one record: {merged:?}");
    }

    #[test]
    fn extension_only_match_ignores_exact_names() {
        let s = |v: &[&str]| v.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert!(!any_extension_only_match(&s(&["a/.env", "b/.pem"])));
        assert!(any_extension_only_match(&s(&[
            "a/.env",
            "certs/server.pem"
        ])));
        // The basename decides, not a directory that looks like a key.
        assert!(!any_extension_only_match(&s(&["x.pem/.key"])));
    }

    /// The hand-written matcher must cover every pattern the profile denies.
    /// It cannot be derived from them — they are SBPL regex source and there is
    /// no regex engine linked — so this is the thing that stops the two
    /// drifting when someone adds a pattern (#401).
    #[test]
    fn sensitive_basename_matches_the_profile_patterns() {
        assert_eq!(
            sandbox::SENSITIVE_PROJECT_PATTERNS.len(),
            8,
            "a pattern was added or removed; teach `is_sensitive_basename` about it \
             and update this count"
        );
        assert_eq!(
            sandbox::SENSITIVE_KEY_FILE_EXTENSION_PATTERNS.len(),
            8,
            "a key file extension was added or removed; teach `is_sensitive_basename` \
             about it and update this count"
        );
        // Exact names match whether or not the extension key is on.
        for by_ext in [false, true] {
            for name in [
                ".env",
                ".env.local",
                ".env.production",
                ".pem",
                ".key",
                ".p12",
                ".pfx",
                ".jks",
                "id_rsa",
                "id_ed25519",
            ] {
                assert!(
                    is_sensitive_basename(name, by_ext),
                    "{name} should be sensitive (by_extension={by_ext})"
                );
            }
            for name in [
                "env",
                "environment.md",
                ".envrc",
                "README.md",
                "monkey.jks.bak",
                "id_rsa.pub",
                "id_ed25519.pub",
                "ca-bundle.crt",
            ] {
                assert!(
                    !is_sensitive_basename(name, by_ext),
                    "{name} should not be treated as sensitive (by_extension={by_ext})"
                );
            }
        }
        // By extension only with `sandbox.deny_key_files_by_extension`: with it
        // off the profile leaves these readable, so `cplt check` must not call
        // them blocked.
        for name in [
            "server.pem",
            "id.key",
            "cert.p12",
            "cert.pfx",
            "keystore.jks",
            "AuthKey_ABC123.p8",
            "release.keystore",
            "deploy.ppk",
        ] {
            assert!(
                is_sensitive_basename(name, true),
                "{name} is denied with the key on"
            );
            assert!(
                !is_sensitive_basename(name, false),
                "{name} is readable with the key off"
            );
        }
    }

    use super::*;

    /// #1095: `trust accept` warns on an allow.write at or above the state
    /// dir and refuses one inside it; other entries pass.
    #[test]
    fn trust_accept_warns_or_refuses_write_into_state_dir() {
        let home = PathBuf::from("/nonexistent-cplt-1095/home");
        temp_env::with_var("HOME", Some(&home), || {
            let p = Path::new("/nonexistent-cplt-1095/repo");
            for (w, refused) in [
                ("~/.config", false),
                ("~", false),
                ("~/.config/cplt/managed.d", true),
                ("~/.config/cplt", true),
            ] {
                let got = state_dir_write_proposal(p, &[w.to_string()]).map(|(_, r)| r);
                assert_eq!(got, Some(refused), "{w}");
            }
            assert!(state_dir_write_proposal(p, &["build".into(), "~/.cache/x".into()]).is_none());
            // Copilot OKcK: a warned ancestor first must not hide a refused entry.
            let got = state_dir_write_proposal(
                p,
                &["~/.config".into(), "~/.config/cplt/managed.d".into()],
            );
            assert_eq!(
                got.map(|(_, r)| r),
                Some(true),
                "a later entry inside the state dir must refuse"
            );
        });
    }

    /// Copilot OKcK: a symlink alias into the state dir is refused too.
    #[test]
    fn trust_accept_refuses_a_symlink_alias_into_the_state_dir() {
        let d = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(d.path()).unwrap();
        std::fs::create_dir_all(home.join(".config/cplt/managed.d")).unwrap();
        std::os::unix::fs::symlink(home.join(".config/cplt"), home.join("alias")).unwrap();
        temp_env::with_var("HOME", Some(&home), || {
            let got = state_dir_write_proposal(&home, &["~/alias/managed.d".into()]);
            assert_eq!(
                got.map(|(_, r)| r),
                Some(true),
                "a symlink alias into the state dir must refuse"
            );
        });
    }
    use clap::Parser;

    fn parse(args: &[&str]) -> Cli {
        Cli::parse_from(std::iter::once("cplt").chain(args.iter().copied()))
    }

    #[test]
    fn exec_path_lookup_skips_non_executable_files() {
        use std::os::unix::fs::PermissionsExt;

        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let blocked = first.path().join("pnpm");
        let executable = second.path().join("pnpm");
        std::fs::write(&blocked, "#!/bin/sh\n").unwrap();
        std::fs::write(&executable, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = std::env::join_paths([first.path(), second.path()]).unwrap();

        assert_eq!(
            locate_exec_binary_in_path("pnpm", &path).unwrap(),
            executable
        );
    }

    /// #640: a multicall binary reached through a symlink must be run through
    /// that symlink, or it sees its own name in argv[0] and dispatches wrong.
    /// The policy decision still keys on the canonical path.
    #[test]
    fn exec_runs_a_renamed_symlink_through_the_link_when_the_policy_can_read_it() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let multicall = root.join("multicall");
        std::fs::write(&multicall, "#!/bin/sh\necho \"$0\"\n").unwrap();
        std::fs::set_permissions(&multicall, std::fs::Permissions::from_mode(0o755)).unwrap();
        let shims = root.join("shims");
        std::fs::create_dir(&shims).unwrap();
        std::os::unix::fs::symlink(&multicall, shims.join("go")).unwrap();
        std::os::unix::fs::symlink(&multicall, shims.join("multicall")).unwrap();
        let path = std::env::join_paths([&shims]).unwrap();

        let found = locate_exec_binary_in_path("go", &path).unwrap();
        let canonical = canonical_exec_binary(&found).unwrap();
        assert_eq!(canonical, multicall, "policy keys on the target");

        let rule = |read| cplt::sandbox::FsRule {
            nofollow: false,
            path: root.clone(),
            access: cplt::sandbox::FsAccess {
                read,
                execute: true,
                ..Default::default()
            },
        };
        let policy = |rules| cplt::sandbox::LandlockPolicy {
            fs_rules: rules,
            net_rules: Vec::new(),
            bind_rules: Vec::new(),
            restrict_net_connect: true,
            restrict_net_bind: false,
            proxy_forced: false,
            home_dir: root.clone(),
            precreate_dirs: vec![],
            plain_file: None,
        };

        let no_denies = sandbox::ReadDenies::default();
        assert_eq!(
            exec_invocation_path(
                &found,
                canonical.clone(),
                &policy(vec![rule(true)]),
                &no_denies
            ),
            shims.join("go"),
            "the link keeps the name the binary dispatches on"
        );
        assert_eq!(
            exec_invocation_path(
                &found,
                canonical.clone(),
                &policy(vec![rule(false)]),
                &no_denies
            ),
            canonical,
            "a link the sandbox cannot read would fail to exec: keep the target"
        );
        let same_name = shims.join("multicall");
        assert_eq!(
            exec_invocation_path(
                &same_name,
                canonical.clone(),
                &policy(vec![rule(true)]),
                &no_denies
            ),
            canonical,
            "same name either way: nothing to preserve, keep the target"
        );
        assert_eq!(
            exec_invocation_path(
                &found,
                canonical.clone(),
                &policy(vec![rule(true)]),
                &sandbox::ReadDenies::from_deny_paths(std::slice::from_ref(&shims))
            ),
            canonical,
            "a deny path over the link wins over the read grant around it"
        );

        // Two hops, like a mise shim: shims/go2 -> hop/mise -> ../multicall.
        // Seatbelt needs read on every link, so a denied middle hop must
        // fall back to the target even though the first link is readable.
        let hop_dir = root.join("hop");
        std::fs::create_dir(&hop_dir).unwrap();
        std::os::unix::fs::symlink("../multicall", hop_dir.join("mise")).unwrap();
        std::os::unix::fs::symlink(hop_dir.join("mise"), shims.join("go2")).unwrap();
        let two_hop = shims.join("go2");
        assert_eq!(canonical_exec_binary(&two_hop).unwrap(), multicall);
        assert_eq!(
            exec_invocation_path(
                &two_hop,
                canonical.clone(),
                &policy(vec![rule(true)]),
                &no_denies
            ),
            two_hop,
            "every hop readable: run through the first link"
        );
        assert_eq!(
            exec_invocation_path(
                &two_hop,
                canonical.clone(),
                &policy(vec![rule(true)]),
                &sandbox::ReadDenies::from_deny_paths(std::slice::from_ref(&hop_dir))
            ),
            canonical,
            "a denied middle hop makes the whole chain unfollowable"
        );
    }

    #[test]
    fn exec_invocation_path_respects_built_in_read_denies() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        let home = root.join("home");
        let project = home.join("project");
        std::fs::create_dir_all(&project).unwrap();

        let multicall = root.join("multicall");
        std::fs::write(&multicall, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&multicall, std::fs::Permissions::from_mode(0o755)).unwrap();

        let policy = sandbox::LandlockPolicy {
            fs_rules: vec![sandbox::FsRule {
                nofollow: false,
                path: root.clone(),
                access: sandbox::FsAccess {
                    read: true,
                    execute: true,
                    ..Default::default()
                },
            }],
            net_rules: Vec::new(),
            bind_rules: Vec::new(),
            restrict_net_connect: true,
            restrict_net_bind: false,
            proxy_forced: false,
            home_dir: home.clone(),
            precreate_dirs: vec![],
            plain_file: None,
        };

        // 1. Link inside a built-in denied credential directory (~/.aws/bin/go).
        let aws_bin = home.join(".aws/bin");
        std::fs::create_dir_all(&aws_bin).unwrap();
        let aws_link = aws_bin.join("go");
        std::os::unix::fs::symlink(&multicall, &aws_link).unwrap();

        // 2. Link inside the real target of a symlinked credential directory (~/.kube -> real-kube).
        let real_kube = home.join("real-kube");
        std::fs::create_dir_all(&real_kube).unwrap();
        std::os::unix::fs::symlink(&real_kube, home.join(".kube")).unwrap();
        let kube_link = real_kube.join("kubectl");
        std::os::unix::fs::symlink(&multicall, &kube_link).unwrap();

        // 3. Link named .env / .env.local inside the readable project tree.
        let env_link = project.join(".env");
        let env_local_link = project.join(".env.local");
        std::os::unix::fs::symlink(&multicall, &env_link).unwrap();
        std::os::unix::fs::symlink(&multicall, &env_local_link).unwrap();

        // 4. Link with a key-file extension / .env inside the project vs inside a dependency source tree (~/.cargo/registry).
        let pem_link = project.join("tool.pem");
        let cargo_reg = home.join(".cargo/registry");
        let cargo_pkg = cargo_reg.join("src/pkg");
        std::fs::create_dir_all(&cargo_pkg).unwrap();
        let dep_pem_link = cargo_pkg.join("tool.pem");
        let dep_env_link = cargo_pkg.join(".env");
        std::os::unix::fs::symlink(&multicall, &pem_link).unwrap();
        std::os::unix::fs::symlink(&multicall, &dep_pem_link).unwrap();
        std::os::unix::fs::symlink(&multicall, &dep_env_link).unwrap();

        let base_extra_read = vec![cargo_reg];
        let base_cfg = sandbox::SandboxConfig {
            project_dir: &project,
            named_roots: &[],
            named_root_git_dirs: &[],
            managed_worktree_root: None,
            worktree_socket: None,
            mcp_socket: None,
            restrict_oauth_bind: false,
            oauth_port_claimed: false,
            home_dir: &home,
            extra_read: &base_extra_read,
            extra_write: &[],
            extra_exec: &[],
            extra_socket: &[],
            extra_deny: &[],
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
            copilot_cache_env: &sandbox::no_cache_env,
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
            deny_key_files_by_extension: true,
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
            agent: agent::Agent::Copilot,
            agent_dirs: &[],
            allow_cache_exec: &[],
            allow_cache_exec_any: false,
            allow_browser: false,
            keychain_substitute: None,
            use_bubblewrap: None,
            allow_git_config_write: true,
        };
        let denies = sandbox::ReadDenies::from_config(&base_cfg);

        assert_eq!(
            exec_invocation_path(&aws_link, multicall.clone(), &policy, &denies),
            multicall,
            "a symlink inside ~/.aws is denied by Seatbelt even under a broad read grant"
        );
        assert_eq!(
            exec_invocation_path(&kube_link, multicall.clone(), &policy, &denies),
            multicall,
            "a symlink inside the canonical target of ~/.kube is denied too"
        );
        assert_eq!(
            exec_invocation_path(&env_link, multicall.clone(), &policy, &denies),
            multicall,
            ".env is denied by the profile's regex rule"
        );
        assert_eq!(
            exec_invocation_path(&env_local_link, multicall.clone(), &policy, &denies),
            multicall,
            ".env.* is denied by the profile's regex rule"
        );
        assert_eq!(
            exec_invocation_path(&pem_link, multicall.clone(), &policy, &denies),
            multicall,
            "a *.pem link in the project root is denied when deny_key_files_by_extension is on"
        );
        assert_eq!(
            exec_invocation_path(&dep_pem_link, multicall.clone(), &policy, &denies),
            dep_pem_link,
            "dependency source trees (~/.cargo/registry) are carved out of the key-file extension deny"
        );
        assert_eq!(
            exec_invocation_path(&dep_env_link, multicall.clone(), &policy, &denies),
            dep_env_link,
            "dependency source trees (~/.cargo/registry) are carved out of the .env deny"
        );

        // With allow_env_files and --allow-read ~/.aws/bin, those links become followable.
        let extra_read = vec![aws_bin.clone()];
        let override_cfg = sandbox::SandboxConfig {
            extra_read: &extra_read,
            allow_env_files: true,
            ..base_cfg
        };
        let override_denies = sandbox::ReadDenies::from_config(&override_cfg);
        assert_eq!(
            exec_invocation_path(&aws_link, multicall.clone(), &policy, &override_denies),
            aws_link,
            "--allow-read ~/.aws/bin suppresses the ~/.aws deny for that subpath"
        );
        assert_eq!(
            exec_invocation_path(&env_link, multicall.clone(), &policy, &override_denies),
            env_link,
            "--allow-env-files suppresses the .env deny"
        );
    }

    #[test]
    fn exec_treats_a_pnpm_shim_as_a_pnpm_request() {
        let mise = Path::new("/opt/homebrew/Cellar/mise/1/bin/mise");
        let pnpm = Path::new("/home/u/Library/pnpm/pnpm");
        assert_eq!(exec_pnpm_candidate("pnpm", Some(mise)), Some(mise));
        assert_eq!(exec_pnpm_candidate("/x/shims/pnpm", Some(mise)), Some(mise));
        assert_eq!(exec_pnpm_candidate("pn", Some(pnpm)), Some(pnpm));
        assert_eq!(exec_pnpm_candidate("go", Some(mise)), None);
        assert_eq!(exec_pnpm_candidate("pnpm", None), None);
    }

    #[test]
    fn exec_starts_in_the_callers_directory_only_inside_a_granted_root() {
        let project = Path::new("/repo");
        let roots = [PathBuf::from("/other-repo")];
        let deny = [PathBuf::from("/repo/secrets")];
        let launch = |dir: &str| exec_launch_dir(Some(PathBuf::from(dir)), project, &roots, &deny);

        assert_eq!(launch("/repo/apps/web"), Path::new("/repo/apps/web"));
        assert_eq!(launch("/repo"), Path::new("/repo"));
        assert_eq!(launch("/other-repo/lib"), Path::new("/other-repo/lib"));
        assert_eq!(launch("/elsewhere"), project, "outside every grant");
        assert_eq!(launch("/repository"), project, "a prefix is not a parent");
        assert_eq!(launch("/repo/secrets/x"), project, "under a deny path");
        assert_eq!(launch("/repo/secretsafe"), Path::new("/repo/secretsafe"));
        assert_eq!(exec_launch_dir(None, project, &roots, &deny), project);
    }

    #[test]
    fn automatic_pnpm_exec_grants_skip_project_roots() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        let project = home.join("Library/pnpm/project");
        std::fs::create_dir_all(&project).unwrap();
        let pnpm = project.join("pnpm");
        std::fs::write(&pnpm, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&pnpm, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert!(
            pnpm_exec_grants(home, Some(&pnpm), false, &project, &[]).is_empty(),
            "the project grant already provides execution"
        );
    }

    #[test]
    fn an_active_allowlist_logs_blocks_by_default_but_honors_explicit_levels() {
        use proxy::ProxyLogLevel::{All, Blocked, Error, None as Silent};

        assert_eq!(proxy_log_level(Silent, false, true), Blocked);
        for level in [Silent, Error, Blocked, All] {
            assert_eq!(proxy_log_level(level, true, true), level);
            assert_eq!(proxy_log_level(level, true, false), level);
        }
        assert_eq!(proxy_log_level(Silent, false, false), Silent);
    }

    #[test]
    fn a_refusal_names_the_flag_and_the_config_key_that_undo_it() {
        for name in ["gh", "git"] {
            let hatch = escape_hatch(name);
            assert!(
                hatch.contains(&format!("--no-{name}-guard")),
                "the CLI opt-out must be named: {hatch}"
            );
            assert!(
                hatch.contains(&format!("{name}_guard.enabled = false")),
                "the config opt-out must be named: {hatch}"
            );
            assert!(
                hatch.contains(&format!("{name}_guard.mode = \"warn\"")),
                "the softer opt-out must be named: {hatch}"
            );
        }
    }

    #[test]
    fn observe_domains_flags_parse() {
        let cli = parse(&["--observe-domains", "--observe-domains-out", "/tmp/obs.txt"]);
        assert!(cli.observe_domains);
        assert_eq!(
            cli.observe_domains_out.as_deref(),
            Some(Path::new("/tmp/obs.txt"))
        );
    }

    #[test]
    fn linux_routing_text_distinguishes_capability_and_direct_port_grants() {
        let supported = linux_forced_routing_fact(Some(4));
        assert!(supported.contains("proxy port and configured localhost service ports"));
        assert!(supported.contains("non-loopback destinations"));
        assert!(supported.contains("--allow-port adds only proxy CONNECT permissions"));
        assert!(linux_forced_routing_fact(Some(3)).contains("TCP restriction is unavailable"));
        assert!(linux_forced_routing_fact(None).contains("TCP restriction is unverified"));
    }

    #[test]
    fn emit_observed_domains_writes_sorted_unique_out_file() {
        use crate::proxy::{
            DomainVerdict, ObservedDomain, ProxySnapshot, SnapshotAvailability, SnapshotCompletion,
            SnapshotIntegrity,
        };
        let dir =
            tempfile::env::temp_dir().join(format!("cplt-observe-emit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("domains.txt");
        // The list is already sorted+unique (as the final snapshot
        // guarantees). The out-file is a ready-to-use allowlist, so it must
        // contain ONLY the Allowed (permitted) hosts, bare, one per line — the
        // Blocked host must be excluded so it is never pasted into an allowlist.
        let mut observed = vec![
            ObservedDomain {
                host: "a.example".into(),
                verdict: DomainVerdict::Allowed,
                count: 2,
            },
            ObservedDomain {
                host: "b.example".into(),
                verdict: DomainVerdict::Blocked,
                count: 1,
            },
            ObservedDomain {
                host: "c.example".into(),
                verdict: DomainVerdict::Allowed,
                count: 1,
            },
        ];
        for index in 0..22 {
            observed.push(ObservedDomain {
                host: format!("d{index:02}.example"),
                verdict: DomainVerdict::Allowed,
                count: 1,
            });
        }
        let now = std::time::Instant::now();
        let snapshot = ProxySnapshot {
            availability: SnapshotAvailability::Available,
            collection_started_at: now,
            admission_closed_at: Some(now),
            cutoff_at: now,
            completion: SnapshotCompletion::Settled,
            recorded_attempts: 26,
            unretained_observations: 0,
            domains: observed,
            integrity: SnapshotIntegrity::default(),
            retained_host_limit: 1024,
            host_key_byte_limit: 1024,
        };
        let mut terminal = Vec::new();
        let mut output = PinnedObserveDomainsOutput::open(&out);
        write_observed_domains(&mut terminal, &snapshot, Some(&mut output));
        let terminal = String::from_utf8(terminal).unwrap();
        assert!(terminal.contains("terminal display omitted 5 retained entries"));
        let displayed = snapshot
            .domains
            .iter()
            .filter(|host| terminal.lines().any(|line| line.starts_with(&host.host)))
            .count();
        assert_eq!(displayed, audit::DOMAIN_DISPLAY_LIMIT);
        let body = std::fs::read_to_string(&out).unwrap();
        // Allowed hosts are present, in order; the Blocked host is absent.
        assert!(body.starts_with("a.example\nc.example\nd00.example\n"));
        assert_eq!(body.lines().count(), 24);
        assert!(body.ends_with("d21.example\n"));
        assert!(
            !body.contains("b.example"),
            "Blocked host must not appear in the out-file allowlist"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn emit_observed_domains_annotates_incomplete_replacement() {
        use crate::proxy::{
            AdmissionStatus, DomainVerdict, ObservedDomain, ProxySnapshot, SnapshotAvailability,
            SnapshotCompletion, SnapshotIntegrity,
        };
        let dir =
            tempfile::env::temp_dir().join(format!("cplt-observe-refuse-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("domains.txt");
        std::fs::write(&out, "stale.example\n").unwrap();
        let now = std::time::Instant::now();
        let snapshot = ProxySnapshot {
            availability: SnapshotAvailability::Available,
            collection_started_at: now,
            admission_closed_at: Some(now),
            cutoff_at: now,
            completion: SnapshotCompletion::DeadlineExceeded {
                pending_clients: 1,
                admission: AdmissionStatus::Closed,
            },
            recorded_attempts: 1,
            unretained_observations: 0,
            domains: vec![ObservedDomain {
                host: "fresh.example".into(),
                verdict: DomainVerdict::Allowed,
                count: 1,
            }],
            integrity: SnapshotIntegrity::default(),
            retained_host_limit: 1024,
            host_key_byte_limit: 1024,
        };
        let mut cases = vec![snapshot.clone()];
        let mut settled = snapshot;
        settled.completion = SnapshotCompletion::Settled;
        let mut failed = settled.clone();
        failed.availability =
            SnapshotAvailability::Failed(proxy::SnapshotFailure::CollectorPoisoned);
        cases.push(failed);
        let mut omitted = settled.clone();
        omitted.unretained_observations = 1;
        cases.push(omitted);
        for host in ["bad\u{1b}[2J.example", r"bad\u{1b}[2J.example"] {
            let mut hostile = settled.clone();
            hostile.domains.push(ObservedDomain {
                host: host.into(),
                verdict: DomainVerdict::Allowed,
                count: 1,
            });
            cases.push(hostile);
        }
        for case in cases {
            let mut terminal = Vec::new();
            let mut output = PinnedObserveDomainsOutput::open(&out);
            write_observed_domains(&mut terminal, &case, Some(&mut output));
            let terminal = String::from_utf8(terminal).unwrap();

            assert!(!terminal.contains('\u{1b}'));
            let body = std::fs::read_to_string(&out).unwrap();
            assert!(body.starts_with("# incomplete:"), "{body}");
            assert!(body.ends_with("fresh.example\n"), "{body}");
            assert!(!body.contains("bad"), "{body}");
            assert!(!body.contains("stale.example"), "{body}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn one_observed_domain() -> proxy::ProxySnapshot {
        let now = std::time::Instant::now();
        proxy::ProxySnapshot {
            availability: proxy::SnapshotAvailability::Available,
            collection_started_at: now,
            admission_closed_at: Some(now),
            cutoff_at: now,
            completion: proxy::SnapshotCompletion::Settled,
            recorded_attempts: 1,
            unretained_observations: 0,
            domains: vec![proxy::ObservedDomain {
                host: "safe.example".into(),
                verdict: proxy::DomainVerdict::Allowed,
                count: 1,
            }],
            integrity: proxy::SnapshotIntegrity::default(),
            retained_host_limit: 1024,
            host_key_byte_limit: 1024,
        }
    }

    #[test]
    fn observed_domains_output_keeps_pinned_leaf_after_symlink_swap() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let selected = dir.path().join("domains.txt");
        let outside = dir.path().join("outside.txt");
        std::fs::write(&selected, "old\n").unwrap();
        std::fs::write(&outside, "outside\n").unwrap();
        let mut output = PinnedObserveDomainsOutput::open(&selected);

        std::fs::remove_file(&selected).unwrap();
        symlink(&outside, &selected).unwrap();
        write_observed_domains(&mut Vec::new(), &one_observed_domain(), Some(&mut output));

        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "outside\n");
    }

    #[test]
    fn observed_domains_output_keeps_pinned_file_after_parent_symlink_swap() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let selected_dir = dir.path().join("selected");
        let pinned_dir = dir.path().join("pinned");
        let outside_dir = dir.path().join("outside");
        std::fs::create_dir(&selected_dir).unwrap();
        std::fs::create_dir(&outside_dir).unwrap();
        let selected = selected_dir.join("domains.txt");
        let outside = outside_dir.join("domains.txt");
        std::fs::write(&selected, "old\n").unwrap();
        std::fs::write(&outside, "outside\n").unwrap();
        let mut output = PinnedObserveDomainsOutput::open(&selected);

        std::fs::rename(&selected_dir, &pinned_dir).unwrap();
        symlink(&outside_dir, &selected_dir).unwrap();
        write_observed_domains(&mut Vec::new(), &one_observed_domain(), Some(&mut output));

        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "outside\n");
        assert_eq!(
            std::fs::read_to_string(pinned_dir.join("domains.txt")).unwrap(),
            "safe.example\n"
        );
    }

    #[test]
    fn observed_domains_output_rejects_existing_symlink() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let selected = dir.path().join("domains.txt");
        let outside = dir.path().join("outside.txt");
        std::fs::write(&outside, "outside\n").unwrap();
        symlink(&outside, &selected).unwrap();
        let mut output = PinnedObserveDomainsOutput::open(&selected);
        let mut terminal = Vec::new();

        write_observed_domains(&mut terminal, &one_observed_domain(), Some(&mut output));

        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "outside\n");
        assert!(
            String::from_utf8(terminal)
                .unwrap()
                .contains("cannot write")
        );
    }

    /// No-leak invariant: the observe-mode allow-all override is flag-gated and
    /// cannot weaken a normal run's domain enforcement, while an observe run
    /// nulls the effective allowlist and forces the proxy on. Exercised at the
    /// allowlist-resolution seam (`resolve_domain_allowlist_decision`), the
    /// single source of truth `start_proxy_if_enabled` consumes.
    #[test]
    fn observe_domains_override_is_flag_gated_and_scoped_to_the_allowlist() {
        // Sample enforcement sources. A non-empty effective allowlist means
        // fail-closed enforcement is active; an empty one means allow-all.
        let configured = ["configured.example".to_string()];
        let agent_defaults = ["default.example"];
        let effective = |d: &DomainAllowlistDecision| -> Vec<String> {
            let mut v: Vec<String> = Vec::new();
            if d.use_default_allowlist {
                v.extend(agent_defaults.iter().map(|s| (*s).to_string()));
            }
            if d.use_allowed_file {
                v.extend(configured.iter().cloned());
            }
            v.sort_unstable();
            v.dedup();
            v
        };

        // WITHOUT --observe-domains, default allowlist on (≈ --preset strict):
        // enforcement preserved — effective allowlist NON-empty, proxy not forced
        // on by observe logic, both allowlist sources honored.
        let normal = resolve_domain_allowlist_decision(false, false, true);
        assert!(
            normal.use_allowed_file,
            "normal run must honor the configured allowlist"
        );
        assert!(
            normal.use_default_allowlist,
            "normal run must keep the default allowlist"
        );
        assert!(
            !normal.force_proxy_on,
            "observe must not force the proxy on a normal run"
        );
        assert!(
            !effective(&normal).is_empty(),
            "normal run must have a NON-empty effective allowlist (enforcement preserved)"
        );

        // WITHOUT --observe-domains, only a configured allowlist file (default
        // off): still enforced (non-empty).
        let normal_file_only = resolve_domain_allowlist_decision(false, false, false);
        assert!(normal_file_only.use_allowed_file);
        assert!(!normal_file_only.force_proxy_on);
        assert!(!effective(&normal_file_only).is_empty());

        // WITH --observe-domains: the domain allowlist is nulled (allow-all) AND
        // the proxy is forced on, regardless of a configured file or default
        // allowlist being present.
        let observe = resolve_domain_allowlist_decision(true, false, true);
        assert!(
            !observe.use_allowed_file,
            "observe must drop the configured allowlist file"
        );
        assert!(
            !observe.use_default_allowlist,
            "observe must drop the agent default allowlist"
        );
        assert!(observe.force_proxy_on, "observe must force the proxy on");
        assert!(
            effective(&observe).is_empty(),
            "observe must NULL the effective allowlist (allow-all)"
        );

        // The override is scoped to the domain allowlist by construction: the
        // decision exposes only allowlist fields, so it cannot touch port/SSRF
        // policy. And it is strictly flag-gated — the only difference between the
        // enforced `normal` case and the allow-all `observe` case above is the
        // observe flag; the allow_all_domains and default_allowlist inputs are
        // identical, proving observe alone flips enforcement.
    }

    #[test]
    fn copilot_auto_resume_when_no_args() {
        let cli = parse(&[]);
        let args = build_copilot_args(&cli, &agent::Agent::Copilot, &[]);
        assert_eq!(args, vec!["--no-auto-update", "--resume"]);
    }

    #[test]
    fn no_forwarded_flags() {
        let cli = parse(&["--", "-p", "fix tests"]);
        let args = build_copilot_args(&cli, &agent::Agent::Copilot, &[]);
        // --no-auto-update is injected as Copilot extra arg; no auto-resume (has args)
        assert_eq!(args, vec!["--no-auto-update", "-p", "fix tests"]);
    }

    #[test]
    fn resume_interactive() {
        let cli = parse(&["--resume"]);
        let args = build_copilot_args(&cli, &agent::Agent::Copilot, &[]);
        assert_eq!(args, vec!["--no-auto-update", "--resume"]);
    }

    #[test]
    fn resume_with_session_name() {
        let cli = parse(&["--resume=my-task"]);
        let args = build_copilot_args(&cli, &agent::Agent::Copilot, &[]);
        assert_eq!(args, vec!["--no-auto-update", "--resume=my-task"]);
    }

    #[test]
    fn continue_session() {
        let cli = parse(&["--continue"]);
        let args = build_copilot_args(&cli, &agent::Agent::Copilot, &[]);
        assert_eq!(args, vec!["--no-auto-update", "--continue"]);
    }

    #[test]
    fn remote_flag() {
        let cli = parse(&["--remote"]);
        let args = build_copilot_args(&cli, &agent::Agent::Copilot, &[]);
        // --remote with no explicit args: auto-resume is also injected
        assert_eq!(args, vec!["--no-auto-update", "--remote", "--resume"]);
    }

    #[test]
    fn name_session() {
        let cli = parse(&["--name", "my-refactor"]);
        let args = build_copilot_args(&cli, &agent::Agent::Copilot, &[]);
        assert_eq!(args, vec!["--no-auto-update", "--name", "my-refactor"]);
    }

    #[test]
    fn combined_forwarded_and_passthrough() {
        let cli = parse(&["--remote", "--name", "task", "--", "-p", "fix tests"]);
        let args = build_copilot_args(&cli, &agent::Agent::Copilot, &[]);
        assert_eq!(
            args,
            vec![
                "--no-auto-update",
                "--remote",
                "--name",
                "task",
                "-p",
                "fix tests"
            ]
        );
    }

    /// The three write targets are mutually exclusive. Declared once, on
    /// `--local`, plus the pre-existing `--repo`/`--global` pair — so every
    /// pair is rejected by clap rather than by a hand-written check that only
    /// covers the combinations someone thought of.
    #[test]
    fn config_set_write_targets_are_mutually_exclusive() {
        for pair in [
            ["--local", "--repo"],
            ["--local", "--global"],
            ["--repo", "--global"],
        ] {
            let result = Cli::try_parse_from([
                "cplt",
                "config",
                "set",
                pair[0],
                pair[1],
                "sandbox.quiet",
                "true",
            ]);
            assert!(
                result.is_err(),
                "{} and {} must not be accepted together",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn doctor_accepts_agent_after_the_subcommand() {
        let cli = Cli::try_parse_from(["cplt", "doctor", "--agent", "claude"])
            .expect("`cplt doctor --agent claude` parses");
        assert!(matches!(
            cli.command,
            Some(Command::Doctor { agent: Some(ref a), .. }) if a == "claude"
        ));
        let cli = Cli::try_parse_from(["cplt", "--agent", "claude", "doctor"]).unwrap();
        assert_eq!(cli.agent.as_deref(), Some("claude"));
    }

    #[test]
    fn deny_env_flag_is_repeatable_and_empty_by_default() {
        let cli = Cli::try_parse_from([
            "cplt",
            "--agent",
            "opencode",
            "--deny-env",
            "OPENAI_API_KEY",
            "--deny-env",
            "XAI_API_KEY",
        ])
        .unwrap();
        assert_eq!(cli.deny_env, ["OPENAI_API_KEY", "XAI_API_KEY"]);
        let cli = Cli::try_parse_from(["cplt", "--agent", "opencode"]).unwrap();
        assert!(cli.deny_env.is_empty());
    }

    #[test]
    fn resume_and_continue_conflict() {
        let result = Cli::try_parse_from(["cplt", "--resume", "--continue"]);
        assert!(result.is_err());
    }

    #[test]
    fn forwarded_flags_prepended_before_passthrough() {
        let cli = parse(&["--resume=s1", "--remote", "--", "--other"]);
        let args = build_copilot_args(&cli, &agent::Agent::Copilot, &[]);
        assert_eq!(
            args,
            vec!["--no-auto-update", "--remote", "--resume=s1", "--other"]
        );
    }

    #[test]
    fn opencode_maps_session_flags() {
        // Bare --resume maps to opencode's --continue; --remote is dropped.
        let cli = parse(&["--resume", "--remote", "--", "-p", "fix"]);
        let args = build_copilot_args(&cli, &agent::Agent::OpenCode, &[]);
        assert_eq!(args, vec!["--continue", "-p", "fix"]);
    }

    #[test]
    fn opencode_continue_and_session() {
        let cli = parse(&["--continue"]);
        let args = build_copilot_args(&cli, &agent::Agent::OpenCode, &[]);
        assert_eq!(args, vec!["--continue"]);

        let cli = parse(&["--resume=sess-7"]);
        let args = build_copilot_args(&cli, &agent::Agent::OpenCode, &[]);
        assert_eq!(args, vec!["--session", "sess-7"]);
    }

    #[test]
    fn antigravity_maps_session_flags() {
        let cli = parse(&["--continue"]);
        let args = build_copilot_args(&cli, &agent::Agent::Antigravity, &[]);
        assert_eq!(args, vec!["--continue"]);

        let cli = parse(&["--resume=conv-9", "--", "-p", "fix"]);
        let args = build_copilot_args(&cli, &agent::Agent::Antigravity, &[]);
        assert_eq!(args, vec!["--conversation", "conv-9", "-p", "fix"]);
    }

    #[test]
    fn opencode_no_auto_resume() {
        // OpenCode is not in the auto-resume set: no args means no injected flags.
        let cli = parse(&[]);
        let args = build_copilot_args(&cli, &agent::Agent::OpenCode, &[]);
        assert!(args.is_empty());
    }

    #[test]
    fn repo_dirs_forwarded_as_add_dir_without_disabling_auto_resume() {
        let cli = parse(&[]);
        let repo_dirs = vec![PathBuf::from("/work/sub-a"), PathBuf::from("/work/sub-b")];
        let copilot_args = build_copilot_args(&cli, &agent::Agent::Copilot, &repo_dirs);
        assert_eq!(
            copilot_args,
            vec![
                "--no-auto-update",
                "--add-dir",
                "/work/sub-a",
                "--add-dir",
                "/work/sub-b",
                "--resume"
            ]
        );

        let claude_args = build_copilot_args(&cli, &agent::Agent::Claude, &repo_dirs);
        assert_eq!(
            claude_args,
            vec!["--add-dir", "/work/sub-a", "--add-dir", "/work/sub-b"]
        );

        // Agents without an additional-workspace flag receive no extra args.
        let opencode_args = build_copilot_args(&cli, &agent::Agent::OpenCode, &repo_dirs);
        assert!(opencode_args.is_empty());
    }

    #[test]
    fn claude_repo_dirs_preserve_positional_prompt_and_forwarded_options() {
        let repo_dirs = vec![PathBuf::from("/work/sub-a")];

        // A positional prompt immediately after `--` must be separated from
        // Claude's variadic `--add-dir <directories...>` by `--` so Claude does
        // not consume the prompt as a second directory.
        let cli = parse(&["--", "explain this code"]);
        assert_eq!(
            build_copilot_args(&cli, &agent::Agent::Claude, &repo_dirs),
            vec!["--add-dir", "/work/sub-a", "--", "explain this code"]
        );

        // Forwarded session flags (e.g. `--continue`) start with `-`, which
        // terminates `--add-dir` on its own; `--continue` must remain an option
        // rather than being pushed behind `--`.
        let cli = parse(&["--continue", "--", "explain this code"]);
        assert_eq!(
            build_copilot_args(&cli, &agent::Agent::Claude, &repo_dirs),
            vec![
                "--add-dir",
                "/work/sub-a",
                "--continue",
                "explain this code"
            ]
        );

        // Passthrough options starting with `-` also terminate `--add-dir` and
        // must remain options.
        let cli = parse(&["--", "--model", "sonnet", "explain this code"]);
        assert_eq!(
            build_copilot_args(&cli, &agent::Agent::Claude, &repo_dirs),
            vec![
                "--add-dir",
                "/work/sub-a",
                "--model",
                "sonnet",
                "explain this code"
            ]
        );

        // A positional prompt followed by passthrough options places the
        // positional prompt before `--add-dir` so neither the prompt is
        // consumed as a directory nor `--model` is turned into a positional arg.
        let cli = parse(&["--", "explain this code", "--model", "sonnet"]);
        assert_eq!(
            build_copilot_args(&cli, &agent::Agent::Claude, &repo_dirs),
            vec![
                "explain this code",
                "--add-dir",
                "/work/sub-a",
                "--model",
                "sonnet"
            ]
        );
    }

    // ── `cplt exec` binary resolution (`redirect_to_guard_shim`) ──────────

    /// GHSA-qcgr-j4mx-f92r: `cplt exec -- git push` executed the parent PATH's
    /// real git, so the guard never ran, while `cplt exec -c 'git push'` was
    /// refused. A bare guarded name must resolve to the shim.
    #[test]
    fn a_bare_guarded_name_resolves_to_the_guard_shim() {
        let scratch = PathBuf::from("/scratch");
        let real = PathBuf::from("/usr/bin/git");
        assert_eq!(
            redirect_to_guard_shim("git", real.clone(), Some(&scratch), true, true),
            PathBuf::from("/scratch/bin/git")
        );
        assert_eq!(
            redirect_to_guard_shim(
                "gh",
                PathBuf::from("/usr/bin/gh"),
                Some(&scratch),
                true,
                true
            ),
            PathBuf::from("/scratch/bin/gh")
        );

        // Guard off → unchanged, for each guard independently.
        assert_eq!(
            redirect_to_guard_shim("git", real.clone(), Some(&scratch), true, false),
            real
        );
        assert_eq!(
            redirect_to_guard_shim(
                "gh",
                PathBuf::from("/usr/bin/gh"),
                Some(&scratch),
                false,
                true
            ),
            PathBuf::from("/usr/bin/gh")
        );

        // No scratch dir → no shim was installed, so nothing to redirect to.
        assert_eq!(
            redirect_to_guard_shim("git", real.clone(), None, true, true),
            real
        );

        // A name differing only in case is redirected exactly when it resolves
        // to the same file the guarded name does. Whether it does is a property
        // of the filesystem (case-insensitive on APFS/HFS+, case-sensitive on
        // most Linux ones), so the expectation is probed rather than assumed
        // per-OS: a case-sensitive macOS volume and a case-insensitive Linux
        // mount both exist.
        let bin = tempfile::tempdir().unwrap();
        std::fs::write(bin.path().join("git"), "#!/bin/sh\n").unwrap();
        std::fs::write(bin.path().join("gh"), "#!/bin/sh\n").unwrap();
        let case_insensitive_fs = bin.path().join("Git").is_file();
        for (name, guard) in [("Git", "git"), ("GIT", "git"), ("Gh", "gh"), ("GH", "gh")] {
            let real = bin.path().join(name);
            if !case_insensitive_fs {
                // Here the mixed-case name is a genuinely different binary, so
                // write one: `resolve_exec_binary` only ever hands this function
                // a path it found, and a missing file would prove nothing more
                // than that unreadable metadata does not redirect.
                std::fs::write(&real, "#!/bin/sh\n").unwrap();
            }
            let expected = if case_insensitive_fs {
                scratch.join("bin").join(guard)
            } else {
                real.clone()
            };
            assert_eq!(
                redirect_to_guard_shim(name, real, Some(&scratch), true, true),
                expected,
                "{name} on a {} filesystem",
                if case_insensitive_fs {
                    "case-insensitive"
                } else {
                    "case-sensitive"
                }
            );
        }

        // Guard off → unchanged, whatever the case.
        let real_git = bin.path().join("GIT");
        assert_eq!(
            redirect_to_guard_shim("GIT", real_git.clone(), Some(&scratch), true, false),
            real_git
        );

        // A path with a slash keeps the documented, out-of-scope behaviour
        // (SECURITY.md), and every unguarded command is untouched — including
        // one that only looks like a guarded name in some other case.
        for name in [
            "/usr/bin/git",
            "./git",
            "../gh",
            "./Git",
            "ls",
            "gitk",
            "ghost",
            "Gitk",
            "GitHub",
        ] {
            assert_eq!(
                redirect_to_guard_shim(name, real.clone(), Some(&scratch), true, true),
                real,
                "{name} must not be redirected"
            );
        }
    }

    // ── guard verdict → effect (`decide_gh_gate` / `decide_git_gate`) ──────

    fn gh_policy(mode: config::EnforcementMode) -> gh_proxy::GatePolicy {
        gh_proxy::GatePolicy {
            mode,
            ..gh_proxy::GatePolicy::default()
        }
    }

    fn gh_args(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| (*s).to_string()).collect()
    }

    /// `decide_gh_gate` for a command that must not reach the network.
    fn decide_gh_gate_offline(
        args: &[String],
        policy: &gh_proxy::GatePolicy,
        repo_scope: &[String],
        real_git: Option<&Path>,
    ) -> GateEffect {
        decide_gh_gate(args, policy, repo_scope, real_git, &mut |_, a| {
            panic!("unexpected gh lookup: {a:?}")
        })
    }

    // ── gh pr merge under allow_pr_merge (#412) ──────────────────────────

    /// A fake `gh` answering the protection check's reads. `rules` is the
    /// `rules/branches` response; the ruleset (id 7) cannot be bypassed. Like
    /// real gh, `pr view` refuses `-R` without a selector.
    fn merge_lookup(rules: &'static str) -> impl FnMut(&[&str]) -> Result<String, String> {
        move |a: &[&str]| {
            Ok(match a {
                ["pr", "view", rest @ ..] => {
                    let selector = rest
                        .iter()
                        .position(|a| *a == "--")
                        .and_then(|i| rest.get(i + 1));
                    if rest.contains(&"-R") && selector.is_none() {
                        return Err("argument required when using the --repo flag".to_string());
                    }
                    r#"{"url":"https://github.com/navikt/cplt/pull/5","baseRefName":"main","author":{"login":"me"},"headRefOid":"abc123"}"#
                }
                ["api", "user"] => r#"{"login":"me"}"#,
                ["api", p] if p.starts_with("repos/navikt/cplt/rules/branches/main") => rules,
                ["api", "repos/navikt/cplt/rulesets/7"] => {
                    r#"{"enforcement":"active","current_user_can_bypass":"never"}"#
                }
                other => return Err(format!("unexpected lookup {other:?}")),
            }
            .to_string())
        }
    }

    const PROTECTED: &str = r#"[{"type":"pull_request","ruleset_id":7,"parameters":{"required_approving_review_count":1,"dismiss_stale_reviews_on_push":true}}]"#;
    /// Rules that look like protection but gate nothing: cplt's own `main` has a
    /// pull-request rule with zero required approvals.
    const UNPROTECTED: &str = r#"[{"type":"deletion","ruleset_id":7},{"type":"pull_request","ruleset_id":7,"parameters":{"required_approving_review_count":0,"dismiss_stale_reviews_on_push":true}},{"type":"required_status_checks","ruleset_id":7,"parameters":{"required_status_checks":[]}},{"type":"merge_queue","ruleset_id":7}]"#;

    fn merge_policy(allow_pr_merge: bool) -> gh_proxy::GatePolicy {
        gh_proxy::GatePolicy {
            allow_pr_merge,
            ..gh_proxy::GatePolicy::default()
        }
    }

    fn decide_merge(
        args: &[&str],
        allow: bool,
        lookup: &mut dyn FnMut(&[&str]) -> Result<String, String>,
    ) -> GateEffect {
        decide_gh_gate(
            &gh_args(args),
            &merge_policy(allow),
            &["navikt/cplt".to_string()],
            None,
            &mut |repo, a| {
                // Every lookup runs with GH_REPO pinned, as the merge does.
                assert_eq!(repo, "github.com/navikt/cplt");
                lookup(a)
            },
        )
    }

    fn assert_merge_refused(effect: &GateEffect, needle: &str) {
        let GateEffect::Refuse(refusal) = effect else {
            panic!("merge must be refused, got {effect:?}");
        };
        assert!(refusal.to_string().contains(needle), "{refusal}");
    }

    #[test]
    fn pr_merge_refused_when_the_key_is_off() {
        let effect = decide_merge(
            &["pr", "merge", "5", "-R", "navikt/cplt"],
            false,
            &mut merge_lookup(PROTECTED),
        );
        assert_merge_refused(&effect, "gh_guard.allow_pr_merge");
    }

    #[test]
    fn pr_merge_allowed_into_a_protected_branch() {
        let effect = decide_merge(
            &["pr", "merge", "5", "-R", "navikt/cplt", "--squash"],
            true,
            &mut merge_lookup(PROTECTED),
        );
        assert_eq!(effect, pinned_merge(&["-R", "navikt/cplt", "--squash"]));
    }

    /// What an allowed merge execs: pinned to PR 5 and the head the fake reports.
    fn pinned_merge(flags: &[&str]) -> GateEffect {
        let mut args = gh_args(&["pr", "merge", "5"]);
        args.extend(gh_args(flags));
        args.extend(gh_args(&["--match-head-commit", "abc123"]));
        GateEffect::ExecRewritten {
            repo: "github.com/navikt/cplt".to_string(),
            args,
        }
    }

    fn check_merge(args: &[&str]) -> Result<Vec<String>, gh_proxy::Refusal> {
        gh_proxy::check_merge_protection(
            args,
            Some("github.com/navikt/cplt"),
            &mut merge_lookup(PROTECTED),
        )
    }

    #[test]
    fn pr_merge_of_the_current_branch_is_pinned_to_the_checked_pr_and_head() {
        // gh refuses `-R` without a selector, so the current branch's pull
        // request is looked up under the GH_REPO pin alone. The merge then runs
        // on the number and head that lookup returned, not on whatever branch
        // is checked out by the time gh runs. (Through the gate a bare merge
        // also needs the cwd check against real git: see e2e_guards.)
        assert_eq!(
            check_merge(&["pr", "merge", "--auto"]).unwrap(),
            gh_args(&[
                "pr",
                "merge",
                "5",
                "--auto",
                "--match-head-commit",
                "abc123"
            ])
        );
        // A selector is normalized to the number that was checked.
        assert_eq!(
            check_merge(&["pr", "merge", "-s", "--", "my-branch"]).unwrap(),
            gh_args(&["pr", "merge", "5", "-s", "--match-head-commit", "abc123"])
        );
    }

    #[test]
    fn pr_merge_refuses_a_match_head_commit_other_than_the_checked_head() {
        let refusal =
            check_merge(&["pr", "merge", "5", "--match-head-commit", "def456"]).unwrap_err();
        assert!(refusal.to_string().contains("def456"), "{refusal}");
        assert!(check_merge(&["pr", "merge", "5", "--match-head-commit=def456"]).is_err());
        // The same head is kept once.
        assert_eq!(
            check_merge(&["pr", "merge", "--match-head-commit=abc123", "5"]).unwrap(),
            gh_args(&["pr", "merge", "5", "--match-head-commit", "abc123"])
        );
    }

    #[test]
    fn pr_merge_refused_with_required_status_checks_alone() {
        // The PR author controls CI, so checks alone are not protection.
        let checks = r#"[{"type":"required_status_checks","ruleset_id":7,"parameters":{"required_status_checks":[{"context":"ci"}]}}]"#;
        let effect = decide_merge(
            &["pr", "merge", "5", "-R", "navikt/cplt", "--auto"],
            true,
            &mut merge_lookup(checks),
        );
        assert_merge_refused(&effect, "requires an approving review");
    }

    #[test]
    fn pr_merge_needs_an_approval_a_new_push_dismisses() {
        let rules = |params: &str| -> &'static str {
            format!(
                r#"[{{"type":"pull_request","ruleset_id":7,"parameters":{{"required_approving_review_count":1{params}}}}}]"#
            )
            .leak()
        };
        for params in [
            r#","dismiss_stale_reviews_on_push":true,"require_last_push_approval":false"#,
            r#","dismiss_stale_reviews_on_push":false,"require_last_push_approval":true"#,
        ] {
            let effect = decide_merge(
                &["pr", "merge", "5", "-R", "navikt/cplt"],
                true,
                &mut merge_lookup(rules(params)),
            );
            assert_eq!(effect, pinned_merge(&["-R", "navikt/cplt"]), "{params}");
        }
        // Neither set, a missing field, or a non-boolean: an approval could
        // outlive unreviewed pushes.
        for params in [
            r#","dismiss_stale_reviews_on_push":false,"require_last_push_approval":false"#,
            "",
            r#","require_last_push_approval":false"#,
            r#","dismiss_stale_reviews_on_push":"true""#,
        ] {
            let effect = decide_merge(
                &["pr", "merge", "5", "-R", "navikt/cplt"],
                true,
                &mut merge_lookup(rules(params)),
            );
            assert_merge_refused(
                &effect,
                "requires an approving review that a new push dismisses",
            );
        }
    }

    #[test]
    fn pr_merge_refused_into_an_unprotected_branch() {
        let effect = decide_merge(
            &["pr", "merge", "5", "-R", "navikt/cplt"],
            true,
            &mut merge_lookup(UNPROTECTED),
        );
        assert_merge_refused(&effect, "requires an approving review");
    }

    #[test]
    fn pr_merge_refused_with_admin() {
        for admin in ["--admin", "--admin=true"] {
            let effect = decide_merge(
                &["pr", "merge", "5", "-R", "navikt/cplt", admin],
                true,
                &mut merge_lookup(PROTECTED),
            );
            assert_merge_refused(&effect, "--admin");
        }
    }

    #[test]
    fn pr_merge_refused_in_another_repo() {
        let effect = decide_merge(
            &["pr", "merge", "5", "-R", "someone/else"],
            true,
            &mut merge_lookup(PROTECTED),
        );
        assert_merge_refused(&effect, "outside the startup repo");
        // A URL selector naming another repository, from an in-scope -R.
        let mut lookup = merge_lookup(PROTECTED);
        let mut elsewhere = |a: &[&str]| {
            match a {
            ["pr", "view", ..] => Ok(r#"{"url":"https://github.com/someone/else/pull/5","baseRefName":"main","author":{"login":"me"},"headRefOid":"abc123"}"#.to_string()),
            other => lookup(other),
        }
        };
        let effect = decide_merge(
            &[
                "pr",
                "merge",
                "https://github.com/someone/else/pull/5",
                "-R",
                "navikt/cplt",
            ],
            true,
            &mut elsewhere,
        );
        // The gate refuses the foreign URL operand before the merge lookup runs.
        assert_merge_refused(&effect, "URL operand for another repository");
    }

    #[test]
    fn pr_merge_refused_on_an_api_error() {
        let mut failing = |_: &[&str]| Err("HTTP 502".to_string());
        let effect = decide_merge(
            &["pr", "merge", "5", "-R", "navikt/cplt"],
            true,
            &mut failing,
        );
        assert_merge_refused(&effect, "HTTP 502");
        // An unreadable answer is an error too, not an empty rule list.
        let mut garbled = merge_lookup("not json");
        let effect = decide_merge(
            &["pr", "merge", "5", "-R", "navikt/cplt"],
            true,
            &mut garbled,
        );
        assert_merge_refused(&effect, "unreadable GitHub response");
    }

    #[test]
    fn pr_merge_refused_for_someone_elses_pr_or_a_bypassable_ruleset() {
        let mut lookup = merge_lookup(PROTECTED);
        let mut not_mine = |a: &[&str]| match a {
            ["api", "user"] => Ok(r#"{"login":"someone"}"#.to_string()),
            other => lookup(other),
        };
        let effect = decide_merge(
            &["pr", "merge", "5", "-R", "navikt/cplt"],
            true,
            &mut not_mine,
        );
        assert_merge_refused(&effect, "not by the authenticated account");

        for ruleset in [
            r#"{"enforcement":"active","current_user_can_bypass":"always"}"#,
            r#"{"enforcement":"active","current_user_can_bypass":"pull_requests_only"}"#,
            r#"{"enforcement":"evaluate","current_user_can_bypass":"never"}"#,
            r#"{"enforcement":"active"}"#,
        ] {
            let mut lookup = merge_lookup(PROTECTED);
            let mut bypassable = |a: &[&str]| match a {
                ["api", "repos/navikt/cplt/rulesets/7"] => Ok(ruleset.to_string()),
                other => lookup(other),
            };
            let effect = decide_merge(
                &["pr", "merge", "5", "-R", "navikt/cplt"],
                true,
                &mut bypassable,
            );
            assert_merge_refused(&effect, "can be bypassed");
        }
    }

    #[test]
    fn pr_merge_protection_failure_follows_warn_mode() {
        let effect = decide_gh_gate(
            &gh_args(&["pr", "merge", "5", "-R", "navikt/cplt"]),
            &gh_proxy::GatePolicy {
                mode: config::EnforcementMode::Warn,
                allow_pr_merge: true,
                ..gh_proxy::GatePolicy::default()
            },
            &["navikt/cplt".to_string()],
            None,
            &mut |_, a| merge_lookup(UNPROTECTED)(a),
        );
        assert!(
            matches!(effect, GateEffect::ExecPlain { notice: Some(ref n) } if n.contains("would block")),
            "{effect:?}"
        );
    }

    #[test]
    fn in_scope_write_execs_with_the_repo_pinned() {
        let effect = decide_gh_gate_offline(
            &gh_args(&["pr", "create", "--repo", "navikt/cplt"]),
            &gh_policy(config::EnforcementMode::Block),
            &["navikt/cplt".to_string()],
            None,
        );
        assert_eq!(
            effect,
            GateEffect::ExecScoped("github.com/navikt/cplt".to_string()),
            "an approved scope-checked command must carry the GH_REPO pin"
        );
    }

    #[test]
    fn cross_repo_api_read_execs_with_host_pinned() {
        let effect = decide_gh_gate_offline(
            &gh_args(&["api", "repos/x/y/commits"]),
            &gh_policy(config::EnforcementMode::Block),
            &["navikt/cplt".to_string()],
            None,
        );
        assert_eq!(
            effect,
            GateEffect::ExecHost("github.com".to_string()),
            "a bare cross-repo GET must pin GH_HOST explicitly"
        );
    }

    #[test]
    fn out_of_scope_write_is_refused_in_block_mode() {
        let effect = decide_gh_gate_offline(
            &gh_args(&["pr", "create", "--repo", "someone/else"]),
            &gh_policy(config::EnforcementMode::Block),
            &["navikt/cplt".to_string()],
            None,
        );
        let GateEffect::Refuse(refusal) = effect else {
            panic!("block mode must refuse an out-of-scope write, got {effect:?}");
        };
        assert!(
            refusal.headline.contains("someone/else"),
            "message names the target: {refusal}"
        );
    }

    /// The `GH_REPO` pin is deliberately absent in warn and audit mode.
    ///
    /// A pin is a modification: it retargets any invocation that resolves its
    /// repository implicitly. On the refusal path there is no verified repo to
    /// pin — the target is the one the guard just rejected — so applying the
    /// startup repo would silently redirect the command into a different
    /// repository rather than let it through. Warn and audit are documented as
    /// observation modes (see `EnforcementMode`), and a rewritten command is no
    /// longer the command being observed.
    ///
    /// The consequence is intended and worth stating: in these modes a refused
    /// `gh` command runs exactly as the unsandboxed binary would run it.
    #[test]
    fn warn_and_audit_exec_without_a_repo_pin() {
        for mode in [
            config::EnforcementMode::Warn,
            config::EnforcementMode::Audit,
        ] {
            let effect = decide_gh_gate_offline(
                &gh_args(&["pr", "create", "--repo", "someone/else"]),
                &gh_policy(mode),
                &["navikt/cplt".to_string()],
                None,
            );
            match effect {
                GateEffect::ExecPlain {
                    notice: Some(notice),
                } => {
                    assert!(
                        notice.contains("would block"),
                        "{mode} must report the verdict it is not enforcing: {notice}"
                    );
                }
                other => panic!("{mode} must exec unpinned, got {other:?}"),
            }
        }
    }

    #[test]
    fn warn_and_audit_notices_are_distinguishable() {
        let args = gh_args(&["pr", "create", "--repo", "someone/else"]);
        let warn = decide_gh_gate_offline(
            &args,
            &gh_policy(config::EnforcementMode::Warn),
            &["navikt/cplt".to_string()],
            None,
        );
        let audit = decide_gh_gate_offline(
            &args,
            &gh_policy(config::EnforcementMode::Audit),
            &["navikt/cplt".to_string()],
            None,
        );
        assert_ne!(
            warn, audit,
            "audit must be identifiable in a log, warn to a human"
        );
        assert!(matches!(
            audit,
            GateEffect::ExecPlain { notice: Some(ref n) } if n.starts_with("[audit] gh-gate:")
        ));
    }

    #[test]
    fn auth_token_is_served_from_cache_in_every_mode() {
        // The cached-token intercept is checked before the gate, so it must not
        // be reachable past a mode that lets refusals through.
        for mode in [
            config::EnforcementMode::Block,
            config::EnforcementMode::Warn,
            config::EnforcementMode::Audit,
        ] {
            assert_eq!(
                decide_gh_gate_offline(&gh_args(&["auth", "token"]), &gh_policy(mode), &[], None),
                GateEffect::ServeCachedToken,
                "{mode} must not let `gh auth token` reach the real binary"
            );
        }
    }

    /// Tests that set TMPDIR call this first. tempfile reads TMPDIR on every
    /// call, so a concurrent test would otherwise create its temp dir inside
    /// ours and lose it when ours is dropped. Pinning tempfile's base dir
    /// before TMPDIR changes keeps every other test's temp dirs where they were.
    fn pin_tempfile_dir() {
        let _ = tempfile::env::override_temp_dir(&std::env::temp_dir());
    }

    /// A tool root relocated by parent env (`CARGO_HOME`) is part of the
    /// launch confirmation hash, though it is not in the summary table.
    #[test]
    fn cargo_home_changes_the_policy_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        // Under the project (here also home): a temp CARGO_HOME is not a safe
        // root: the per-user temp dir never is.
        let cargo = home.join("cargo");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&cargo).unwrap();
        let fp = |cargo_home: Option<&Path>| {
            temp_env::with_var("CARGO_HOME", cargo_home, || {
                let mut r = config::Config::default()
                    .merge(config::CliFlags::default())
                    .unwrap();
                merge_tool_path_env_overrides(&mut r, &home, &home, &[]);
                r.policy_fingerprint()
            })
        };
        assert_ne!(fp(None), fp(Some(&cargo)));
    }

    #[test]
    fn exec_gh_token_reads_the_cache_without_overriding_env() {
        pin_tempfile_dir();
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().to_str().unwrap();
        let run = |gh: Option<&str>, github: Option<&str>| {
            temp_env::with_vars(
                [
                    (sandbox::GH_TOKEN_DIR_ENV, Some(tmp)),
                    ("GH_TOKEN", gh),
                    ("GITHUB_TOKEN", github),
                ],
                exec_gh_token,
            )
        };
        assert_eq!(run(None, None), None, "no cache file");
        std::fs::write(dir.path().join(".gh-exec-token"), "gho_cached\n").unwrap();
        assert_eq!(run(None, None).as_deref(), Some("gho_cached"));
        assert_eq!(
            run(None, None).as_deref(),
            Some("gho_cached"),
            "file persists"
        );
        assert_eq!(
            run(Some("ghp_explicit"), None),
            None,
            "explicit GH_TOKEN wins"
        );
        assert_eq!(
            run(None, Some("ghp_explicit")),
            None,
            "explicit GITHUB_TOKEN wins"
        );
        // The serve-once cache is separate: `gh auth token` never reads this file.
        assert!(!dir.path().join(".gh-token").exists());
    }

    /// #1054: of many concurrent consumers exactly one gets the token.
    #[test]
    fn cached_gh_token_is_served_to_exactly_one_concurrent_caller() {
        for _ in 0..20 {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join(".gh-token"), "gho_once").unwrap();
            let barrier = std::sync::Barrier::new(16);
            let won = std::thread::scope(|s| {
                let handles: Vec<_> = (0..16)
                    .map(|_| {
                        s.spawn(|| {
                            barrier.wait();
                            take_cached_gh_token(dir.path())
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .filter_map(|h| h.join().unwrap())
                    .collect::<Vec<_>>()
            });
            assert_eq!(won, vec!["gho_once".to_string()]);
            assert_eq!(
                std::fs::read_dir(dir.path()).unwrap().count(),
                0,
                "nothing left"
            );
        }
    }

    /// A planted symlink or FIFO is refused, without blocking, and removed.
    #[test]
    fn cached_gh_token_refuses_symlink_and_fifo() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret");
        std::fs::write(&secret, "other_tool_token").unwrap();
        std::os::unix::fs::symlink(&secret, dir.path().join(".gh-token")).unwrap();
        assert_eq!(take_cached_gh_token(dir.path()), None);
        assert!(dir.path().join(".gh-token").symlink_metadata().is_err());

        let fifo =
            std::ffi::CString::new(dir.path().join(".gh-token").as_os_str().as_encoded_bytes())
                .unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(take_cached_gh_token(dir.path()), None);
    }

    #[test]
    fn unwrapped_cache_lookup_preserves_tmpdir_and_tmp_fallback() {
        temp_env::with_vars(
            [
                (sandbox::GH_TOKEN_DIR_ENV, None),
                ("__CPLT_WRAPPED", None),
                ("TMPDIR", Some("/legacy-tmpdir")),
                ("TMP", Some("/legacy-tmp")),
            ],
            || assert_eq!(gh_token_cache_dir(), Some("/legacy-tmpdir".into())),
        );
        temp_env::with_vars(
            [
                (sandbox::GH_TOKEN_DIR_ENV, None),
                ("__CPLT_WRAPPED", None),
                ("TMPDIR", None),
                ("TMP", Some("/legacy-tmp")),
            ],
            || assert_eq!(gh_token_cache_dir(), Some("/legacy-tmp".into())),
        );
    }

    #[test]
    fn wrapped_cache_lookup_requires_a_locator() {
        temp_env::with_vars(
            [
                (sandbox::GH_TOKEN_DIR_ENV, None),
                ("__CPLT_WRAPPED", Some("1")),
                ("TMPDIR", Some("/stale")),
                ("TMP", Some("/also-stale")),
            ],
            || assert!(gh_token_cache_dir().is_none()),
        );
        temp_env::with_vars(
            [
                (sandbox::GH_TOKEN_DIR_ENV, Some("")),
                ("TMPDIR", Some("/stale")),
            ],
            || assert!(gh_token_cache_dir().is_none()),
        );
    }

    #[test]
    fn exec_gh_token_prefers_token_dir_over_tmpdir() {
        pin_tempfile_dir();
        let cache = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        std::fs::write(cache.path().join(".gh-exec-token"), "gho_cached\n").unwrap();
        let got = temp_env::with_vars(
            [
                (sandbox::GH_TOKEN_DIR_ENV, cache.path().to_str()),
                ("TMPDIR", other.path().to_str()),
                ("GH_TOKEN", None),
                ("GITHUB_TOKEN", None),
            ],
            exec_gh_token,
        );
        assert_eq!(got.as_deref(), Some("gho_cached"));
    }

    #[test]
    fn git_credential_helper_reaches_the_real_binary() {
        // The shim's entry point, not just `gate`: `gh auth setup-git` points
        // `credential.helper` at this verb, so an HTTPS push must reach the real
        // `gh` — not the `auth token` cache intercept, and not a refusal (#396).
        let effect = decide_gh_gate_offline(
            &gh_args(&["auth", "git-credential", "get"]),
            &gh_policy(config::EnforcementMode::Block),
            &["navikt/cplt".to_string()],
            None,
        );
        assert_eq!(
            effect,
            GateEffect::ExecScoped("github.com/navikt/cplt".to_string()),
            "the credential helper must exec with block_auth_token on"
        );
    }

    #[test]
    fn informational_gh_commands_exec_unannounced() {
        assert_eq!(
            decide_gh_gate_offline(
                &gh_args(&["--version"]),
                &gh_policy(config::EnforcementMode::Block),
                &["navikt/cplt".to_string()],
                None,
            ),
            GateEffect::ExecPlain { notice: None }
        );
    }

    #[test]
    fn git_gate_blocks_a_force_push_and_warns_it_through() {
        let args = gh_args(&["push", "--force", "origin", "main"]);
        let blocked = decide_git_gate(
            &args,
            config::EnforcementMode::Block,
            true,
            true,
            false,
            &[],
            Path::new("/usr/bin/git"),
            &gh_proxy::RepoFacts::default(),
        );
        assert!(
            matches!(blocked, GateEffect::Refuse(_)),
            "block mode must refuse a force push, got {blocked:?}"
        );

        let warned = decide_git_gate(
            &args,
            config::EnforcementMode::Warn,
            true,
            true,
            false,
            &[],
            Path::new("/usr/bin/git"),
            &gh_proxy::RepoFacts::default(),
        );
        assert!(
            matches!(warned, GateEffect::ExecPlain { notice: Some(_) }),
            "warn mode must let the force push through with a notice, got {warned:?}"
        );
    }

    #[test]
    fn hint_for_project_with_project_dir_elsewhere() {
        let home = tempfile::tempdir().unwrap();
        let h = std::fs::canonicalize(home.path()).unwrap();
        let jdk = h.join("work/jdk");
        let proj = h.join("work/proj");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&jdk).unwrap();
        std::fs::write(jdk.join("release"), "").unwrap();
        let fix = |roots: &[&Path]| tool_dir_grant_fix(&h, &jdk, "read", "JAVA_HOME", roots);
        assert!(fix(&[&proj]).contains("config set"));
        // `work` holds the project: no hint for it.
        let work = h.join("work");
        assert!(
            !tool_dir_grant_fix(&h, &work, "write", "GOCACHE", &[&proj]).contains("config set")
        );
    }

    /// A grant there is refused, so neither line may suggest one.
    #[test]
    fn tool_dir_in_the_scratch_base_gets_no_grant_hint() {
        let home = tempfile::tempdir().unwrap();
        let h = std::fs::canonicalize(home.path()).unwrap();
        let cache = h.join(".cplt-scratch/s/go-build");
        std::fs::create_dir_all(&cache).unwrap();
        let other = h.join("go-build");
        std::fs::create_dir_all(&other).unwrap();
        let fix = |p: &Path| tool_dir_grant_fix(&h, p, "write", "GOCACHE", &[]);
        let short = |p: &Path| tool_dir_short(&h, "GOCACHE", p, Some("allow.write"));
        assert!(fix(&other).contains("config set") && short(&other).contains("allow.write"));
        assert!(!fix(&cache).contains("config set"), "{}", fix(&cache));
        assert!(fix(&cache).contains("outside"), "{}", fix(&cache));
        assert!(!short(&cache).contains("allow.write"), "{}", short(&cache));
    }

    #[test]
    fn sdk_read_hint_needs_a_marker() {
        let home = tempfile::tempdir().unwrap();
        let h = std::fs::canonicalize(home.path()).unwrap();
        let jdk = h.join("sdk/jdk-21");
        std::fs::create_dir_all(&jdk).unwrap();
        let fix = |var| tool_dir_grant_fix(&h, &jdk, "read", var, &[]);
        assert!(!fix("JAVA_HOME").contains("config set"), "no marker yet");
        std::fs::write(jdk.join("release"), "").unwrap();
        assert!(fix("JAVA_HOME").contains("config set allow.read"));
        assert!(
            !fix("DOTNET_ROOT").contains("config set"),
            "not a dotnet root"
        );
    }

    #[test]
    fn shell_quote_quotes_only_when_needed() {
        assert_eq!(shell_quote("/Users/a/pnpm"), "/Users/a/pnpm");
        assert_eq!(shell_quote("/Users/a/my pnpm"), "'/Users/a/my pnpm'");
        assert_eq!(shell_quote("/a/it's"), r"'/a/it'\''s'");
        assert_eq!(shell_quote("/a/$x"), "'/a/$x'");
    }

    // ── the host probe seam (`HostProbe` / `accept_tool_dir`) ───────────────

    #[test]
    fn tool_dir_env_var_that_is_unset_or_missing_grants_nothing() {
        let home = tempfile::env::temp_dir();
        assert_eq!(
            accept_tool_dir("JAVA_HOME", None, &home, false, &[], &[]),
            None
        );
        assert_eq!(
            accept_tool_dir("JAVA_HOME", Some(String::new()), &home, false, &[], &[]),
            None,
            "an exported-but-empty JAVA_HOME must not resolve to the cwd"
        );
        assert_eq!(
            accept_tool_dir(
                "JAVA_HOME",
                Some("/definitely/not/a/jdk".to_string()),
                &home,
                false,
                &[],
                &[],
            ),
            None
        );
    }

    #[test]
    fn tool_dir_env_var_pointing_at_an_unsafe_root_is_refused() {
        let home = tempfile::env::temp_dir();
        // HOME itself, and the filesystem root: granting either would hand the
        // sandbox read access to everything the guard exists to withhold.
        assert_eq!(
            accept_tool_dir(
                "JAVA_HOME",
                Some(home.to_string_lossy().into_owned()),
                &home,
                false,
                &[],
                &[],
            ),
            None
        );
        assert_eq!(
            accept_tool_dir("JAVA_HOME", Some("/".to_string()), &home, false, &[], &[]),
            None
        );
    }

    #[test]
    fn tool_dir_env_var_pointing_at_a_real_directory_is_granted() {
        let dir = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(dir.path()).unwrap();
        let jdk = home.join(".sdkman/candidates/java/21");
        std::fs::create_dir_all(&jdk).unwrap();
        assert_eq!(
            accept_tool_dir(
                "JAVA_HOME",
                Some(jdk.to_string_lossy().into_owned()),
                &home,
                false,
                &[],
                &[],
            ),
            Some(jdk)
        );
    }

    #[test]
    fn tool_dir_env_var_outside_sdk_roots_is_refused() {
        // `JAVA_HOME=~/Library/Keychains` must not grant read (#1067).
        let dir = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(dir.path()).unwrap();
        let keychains = home.join("Library/Keychains");
        std::fs::create_dir_all(&keychains).unwrap();
        assert_eq!(
            accept_tool_dir(
                "JAVA_HOME",
                Some(keychains.to_string_lossy().into_owned()),
                &home,
                false,
                &[],
                &[],
            ),
            None
        );
    }

    #[test]
    fn host_probe_carries_the_dirs_it_was_probed_with() {
        // The probe owns home/project so `assemble_sandbox` cannot be handed a
        // profile built against one project and paths discovered under another.
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let project = dir.path().join("project");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        let mut resolved = config::Config::parse("")
            .unwrap()
            .merge(config::CliFlags::default())
            .unwrap();
        let probe = HostProbe::probe(&mut resolved, &home, &project, &[]);
        assert_eq!(probe.home_dir, home);
        assert_eq!(probe.project_dir, project);
        // A directory that is not a git work tree has no worktree common dir.
        assert_eq!(probe.git_common_dir, None);
    }

    #[test]
    fn opencode_passthrough_only() {
        let cli = parse(&["--", "run", "fix tests"]);
        let args = build_copilot_args(&cli, &agent::Agent::OpenCode, &[]);
        assert_eq!(args, vec!["run", "fix tests"]);
    }

    // ── `cplt check net` must MATCH the live proxy's verdict ──────────────

    /// `cplt check net` and the live proxy must block the same set: the
    /// built-in list plus the user's file. They used to look the list up
    /// separately.
    #[test]
    fn check_net_and_the_proxy_block_the_same_set() {
        let dir = tempfile::env::temp_dir()
            .join(format!("cplt-check-net-blocklist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("blocked.txt");
        std::fs::write(&path, "example.org\n").unwrap();

        let toml = format!(
            "[proxy]\nblocked_domains = \"{}\"\n",
            path.display().to_string().replace('\\', "\\\\")
        );
        let resolved = toml::from_str::<config::Config>(&toml)
            .expect("config parses")
            .merge(config::CliFlags::default())
            .expect("config merges");

        let checked = build_net_policy(&resolved, agent::Agent::Copilot).expect("policy builds");
        let now = std::time::Instant::now();
        let live = proxy::DomainPolicy::build(
            proxy::PolicySpec {
                blocked_file: resolved.blocked_domains.clone(),
                ..Default::default()
            },
            now,
        )
        .expect("live policy builds")
        .net_policy(now);

        assert_eq!(checked.blocked_domains, live.blocked_domains);
        for host in ["webhook.site", "example.org"] {
            assert_eq!(
                proxy::classify_connect(&checked, host, 443),
                proxy::NetVerdict::Blocked,
                "check net must report {host} blocked"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F03: `cplt check net` is the command a user runs to verify their
    /// allowlist. It shared the proxy's `!allowed_domains.is_empty()` reading,
    /// so an enabled-but-empty allowlist gave a self-consistent WRONG answer:
    /// check said ALLOWED, and so did the proxy. Both now consult the same
    /// intent bit, so check reports the block the proxy enforces.
    #[test]
    fn check_net_matches_the_proxy_for_an_enabled_but_empty_allowlist() {
        let dir = tempfile::env::temp_dir().join(format!(
            "cplt-check-net-empty-allowlist-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("allowed.txt");
        std::fs::write(&path, "# every domain revoked\n").unwrap();

        let toml = format!(
            "[proxy]\nallowed_domains = \"{}\"\n",
            path.display().to_string().replace('\\', "\\\\")
        );
        let resolved = toml::from_str::<config::Config>(&toml)
            .expect("config parses")
            .merge(config::CliFlags::default())
            .expect("config merges");

        let policy = build_net_policy(&resolved, agent::Agent::Copilot).expect("policy builds");
        assert!(
            policy.allowlist_active,
            "a configured allowed_domains file is an active allowlist even with zero entries"
        );

        // The live proxy's own snapshot of the same configuration.
        let live = proxy::DomainPolicy::build(
            proxy::PolicySpec {
                blocked_file: None,
                allowed_domains_file: Some(path),
                default_allowlist: agent_allowlist(agent::Agent::Copilot, false, true, &[]),
                ..Default::default()
            },
            std::time::Instant::now(),
        )
        .expect("live policy builds")
        .net_policy(std::time::Instant::now());

        // An allowlist with nothing on it blocks everything but the agent's
        // own hosts.
        for (host, want) in [
            ("github.com", proxy::NetVerdict::Allowed),
            ("api.githubcopilot.com", proxy::NetVerdict::Allowed),
            ("registry.npmjs.org", proxy::NetVerdict::BlockedAllowlist),
            ("evil.example", proxy::NetVerdict::BlockedAllowlist),
        ] {
            let checked = proxy::classify_connect(&policy, host, 443);
            let enforced = proxy::classify_connect(&live, host, 443);
            assert_eq!(
                checked, enforced,
                "check net and the live proxy must agree about {host}"
            );
            assert_eq!(checked, want, "{host}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #606: `cplt check` built its allowlist from the agent's hosts and the
    /// `allowed_domains` file only, while the live proxy also merges
    /// `allow.domains`. A host named only there was ALLOWED at runtime and
    /// BLOCKED in check. Both now come from `allowlist_spec`.
    #[test]
    fn check_net_matches_the_proxy_for_allow_domains() {
        let dir = tempfile::env::temp_dir().join(format!(
            "cplt-check-net-allow-domains-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let allowed = dir.join("allowed.txt");
        std::fs::write(&allowed, "user.example.com\n").unwrap();
        let blocked = dir.join("blocked.txt");
        std::fs::write(&blocked, "denied.example.com\n").unwrap();

        let esc = |p: &Path| p.display().to_string().replace('\\', "\\\\");
        let toml = format!(
            "[proxy]\ndefault_allowlist = true\nallowed_domains = \"{}\"\nblocked_domains = \"{}\"\n\
             [allow]\ndomains = [\"extra.example.com\", \"denied.example.com\"]\n",
            esc(&allowed),
            esc(&blocked)
        );
        let resolved = toml::from_str::<config::Config>(&toml)
            .expect("config parses")
            .merge(config::CliFlags::default())
            .expect("config merges");

        let checked = build_net_policy(&resolved, agent::Agent::Copilot).expect("policy builds");
        // The same inputs `start_proxy_if_enabled` hands `proxy::start`.
        let now = std::time::Instant::now();
        let live = proxy::DomainPolicy::build(
            proxy::PolicySpec {
                blocked_file: Some(blocked),
                allowed_domains_file: Some(allowed),
                default_allowlist: agent_allowlist(agent::Agent::Copilot, true, true, &[]),
                extra_allowed_domains: resolved.allow_domains.clone(),
                ..Default::default()
            },
            now,
        )
        .expect("live policy builds")
        .net_policy(now);

        assert_eq!(checked.allowed_domains, live.allowed_domains);
        assert_eq!(checked.allowlist_active, live.allowlist_active);
        assert_eq!(checked.blocked_domains, live.blocked_domains);
        for (host, want) in [
            ("api.githubcopilot.com", proxy::NetVerdict::Allowed),
            ("user.example.com", proxy::NetVerdict::Allowed),
            ("extra.example.com", proxy::NetVerdict::Allowed),
            ("denied.example.com", proxy::NetVerdict::Blocked),
            ("evil.example", proxy::NetVerdict::BlockedAllowlist),
        ] {
            assert_eq!(
                proxy::classify_connect(&checked, host, 443),
                proxy::classify_connect(&live, host, 443),
                "check net and the live proxy must agree about {host}"
            );
            assert_eq!(proxy::classify_connect(&checked, host, 443), want, "{host}");
        }

        // --allow-all-domains drops every allowlist source; `allow.domains`
        // alone must not bring enforcement back.
        let mut allow_all = resolved;
        allow_all.allow_all_domains = true;
        allow_all.default_allowlist = false; // as `merge` reconciles it
        let open = build_net_policy(&allow_all, agent::Agent::Copilot).expect("policy builds");
        assert_eq!(
            proxy::classify_connect(&open, "evil.example", 443),
            proxy::NetVerdict::Allowed
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A user `allowed_domains` with `proxy.default_allowlist` off used to be
    /// the whole list: Copilot could not reach its own backend, so `/login`
    /// failed and `cplt check` reported githubcopilot.com BLOCKED. The agent's
    /// own hosts are now always part of an active allowlist.
    #[test]
    fn user_allowlist_keeps_the_agents_own_hosts_reachable() {
        let dir = tempfile::env::temp_dir()
            .join(format!("cplt-check-net-agent-hosts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("allowed.txt");
        std::fs::write(&path, "example.org\n").unwrap();

        let toml = format!(
            "[proxy]\nallowed_domains = \"{}\"\n",
            path.display().to_string().replace('\\', "\\\\")
        );
        let resolved = toml::from_str::<config::Config>(&toml)
            .expect("config parses")
            .merge(config::CliFlags::default())
            .expect("config merges");
        assert!(!resolved.default_allowlist, "standard preset leaves it off");

        let policy = build_net_policy(&resolved, agent::Agent::Copilot).expect("policy builds");
        for (host, want) in [
            ("github.com", proxy::NetVerdict::Allowed),
            ("api.githubcopilot.com", proxy::NetVerdict::Allowed),
            ("example.org", proxy::NetVerdict::Allowed),
            ("unlisted.example", proxy::NetVerdict::BlockedAllowlist),
        ] {
            assert_eq!(proxy::classify_connect(&policy, host, 443), want, "{host}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The agent's own hosts widen the allowlist only; a user blocklist entry
    /// for one of them still blocks it, in check and in the live proxy.
    #[test]
    fn user_blocklist_still_blocks_an_agent_host() {
        let dir = tempfile::env::temp_dir().join(format!(
            "cplt-check-net-agent-host-blocked-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let allowed = dir.join("allowed.txt");
        let blocked = dir.join("blocked.txt");
        std::fs::write(&allowed, "example.org\n").unwrap();
        std::fs::write(&blocked, "github.com\n").unwrap();

        let esc = |p: &Path| p.display().to_string().replace('\\', "\\\\");
        let toml = format!(
            "[proxy]\nallowed_domains = \"{}\"\nblocked_domains = \"{}\"\n",
            esc(&allowed),
            esc(&blocked)
        );
        let resolved = toml::from_str::<config::Config>(&toml)
            .expect("config parses")
            .merge(config::CliFlags::default())
            .expect("config merges");

        let checked = build_net_policy(&resolved, agent::Agent::Copilot).expect("policy builds");
        let now = std::time::Instant::now();
        let live = proxy::DomainPolicy::build(
            proxy::PolicySpec {
                blocked_file: resolved.blocked_domains.clone(),
                allowed_domains_file: resolved.allowed_domains.clone(),
                default_allowlist: agent_allowlist(agent::Agent::Copilot, false, true, &[]),
                ..Default::default()
            },
            now,
        )
        .expect("live policy builds")
        .net_policy(now);

        for policy in [&checked, &live] {
            assert_eq!(
                proxy::classify_connect(policy, "github.com", 443),
                proxy::NetVerdict::Blocked
            );
            assert_eq!(
                proxy::classify_connect(policy, "api.githubcopilot.com", 443),
                proxy::NetVerdict::Allowed
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_net_reports_allow_all_when_no_allowlist_is_configured() {
        // The no-regression half: with no allowlist configured at all, check
        // and the proxy both report allow-all.
        let resolved = toml::from_str::<config::Config>("")
            .expect("config parses")
            .merge(config::CliFlags::default())
            .expect("config merges");
        let policy = build_net_policy(&resolved, agent::Agent::Copilot).expect("policy builds");
        assert!(!policy.allowlist_active);
        assert_eq!(
            proxy::classify_connect(&policy, "anything.example", 443),
            proxy::NetVerdict::Allowed
        );
    }

    #[test]
    fn check_net_non_canonical_allowlist_matches_live_blocked() {
        // FIX 1: with a non-canonical allowlist entry (`github.com:443`), the live
        // proxy stores it verbatim and returns BLOCKED-ALLOWLIST for `github.com`
        // (it does not verbatim-match). `build_net_policy` now parses the file with
        // the SAME `parse_lines_file` the live cache uses, so `check net github.com`
        // reports BLOCKED — matching live — instead of the old false ALLOWED that
        // `parse_domain_file`'s port-stripping produced.
        let policy = proxy::NetPolicy {
            allowed_ports: vec![443],
            allowed_domains: vec!["github.com:443".to_string()],
            ..Default::default()
        };
        let report = build_net_check(
            &policy,
            true,
            false,
            "github.com",
            true, // no_connect
            (None, &[]),
            "copilot".to_string(),
            None,
        );
        let json = report.to_json();
        assert!(
            json.contains("BLOCKED-ALLOWLIST"),
            "check must match the live BLOCKED-ALLOWLIST verdict, not report ALLOWED:\n{json}"
        );
    }

    /// #1132 review: doctor reports BLOCKING only when every candidate failed
    /// at the network level; a dead or unresolvable host is a note.
    #[test]
    fn doctor_probe_blocks_only_on_all_network_failures() {
        let hosts: Vec<String> = ["a.example", "b.example"].map(String::from).to_vec();
        let net = |h: &str| Err((format!("net {h}"), true));
        assert_eq!(
            doctor_probe(&hosts, net),
            DoctorProbe::Blocked("net a.example".into())
        );
        let first_ok = |h: &str| {
            if h == "b.example" {
                Ok(())
            } else {
                Err((String::new(), true))
            }
        };
        assert_eq!(
            doctor_probe(&hosts, first_ok),
            DoctorProbe::Reachable("b.example".into())
        );
        let mixed = |h: &str| Err((format!("x {h}"), h == "a.example"));
        assert_eq!(
            doctor_probe(&hosts, mixed),
            DoctorProbe::Inconclusive {
                why: "x b.example".into(),
                net: Some("x a.example".into())
            },
            "a network-level failure next to an unresolvable candidate is kept, not hidden"
        );
        let unresolvable = |h: &str| Err((format!("x {h}"), false));
        assert_eq!(
            doctor_probe(&hosts, unresolvable),
            DoctorProbe::Inconclusive {
                why: "x a.example".into(),
                net: None
            },
            "no network-level failure: inconclusive without a dial to name"
        );
        assert!(matches!(
            doctor_probe(&[], net),
            DoctorProbe::Inconclusive { .. }
        ));
    }

    /// #1132 review: with no upstream configured, `check net` must not blame
    /// an upstream, and must not nest a `[cplt]` prefix.
    #[test]
    fn check_net_failure_note_without_upstream() {
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = dead.local_addr().unwrap().port();
        drop(dead);
        let policy = proxy::NetPolicy {
            allow_localhost_ports: vec![port],
            ..Default::default()
        };
        let note = probe_reachable(&policy, "127.0.0.1", port, (None, &[]));
        assert!(
            note.starts_with("policy allows it, but the connection failed: "),
            "{note}"
        );
        assert!(
            !note.contains("upstream is unreachable") && !note.contains("[cplt]"),
            "{note}"
        );
    }

    /// nav-pilot parses `cplt check --json`: pin the report's field names.
    #[test]
    fn check_net_json_shape_is_pinned() {
        let mut report = build_net_check(
            &proxy::NetPolicy::default(),
            true,
            false,
            "github.com",
            true,
            (None, &[]),
            "copilot".to_string(),
            None,
        );
        // `note` is optional (absent when None); set it to pin its name.
        report.items[0].note = Some("reachability".into());
        let v: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        keys.retain(|k| !k.is_empty());
        let mut item: Vec<&str> = v["items"][0]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        item.sort_unstable();
        assert_eq!(
            keys,
            [
                "agent",
                "battery",
                "enforcing",
                "items",
                "over_blocked",
                "platform",
                "verified"
            ],
            "existing fields may not be renamed or removed"
        );
        for k in ["category", "decision", "name", "note", "reason", "target"] {
            assert!(item.contains(&k), "item field {k} missing: {item:?}");
        }
        assert!(v["enforcing"].is_boolean() && v["verified"].is_u64() && v["items"].is_array());
    }

    #[test]
    fn check_net_applies_post_dns_resolved_ip_guard() {
        // FIX 2: `cplt check net` must apply the live proxy's post-DNS
        // `resolved_ip_is_blocked` guard, not just the pre-DNS classify_connect
        // gates. A host that resolves to a private / link-local IP must be reported
        // BLOCKED-PRIVATE-RESOLVED (matching live enforcement) — never the false
        // ALLOWED + "reachable" the old check produced by probing from cplt (which
        // runs OUTSIDE the sandbox, where private IPs are reachable).
        let policy = proxy::NetPolicy::default();

        let item = resolved_ip_block_item(&policy, "10.0.0.1", 443)
            .expect_err("a private resolved IP must be reported BLOCKED");
        assert_eq!(item.decision, check::Decision::Blocked);
        assert_eq!(item.name, "BLOCKED-PRIVATE-RESOLVED");

        // Cloud metadata endpoint (link-local) is likewise blocked post-DNS.
        assert!(resolved_ip_block_item(&policy, "169.254.169.254", 443).is_err());

        // A public resolved IP passes the guard, so the pre-DNS ALLOWED verdict
        // stands and reachability may then be probed.
        assert_eq!(
            resolved_ip_block_item(&policy, "1.1.1.1", 443).ok(),
            Some(vec![])
        );

        // A mixed answer is ALLOWED, as the live proxy connects to the public
        // address; the private one is reported as skipped. Only an answer with
        // nothing left is BLOCKED.
        let a = |s: &str| -> std::net::SocketAddr { format!("{s}:443").parse().unwrap() };
        let (public, private) = (a("1.1.1.1"), a("10.0.0.1"));
        assert_eq!(
            resolved_ip_verdict(&policy, "mixed.example", 443, &[public, private]).ok(),
            Some(vec![private.ip()])
        );
        assert!(
            resolved_ip_verdict(
                &policy,
                "mixed.example",
                443,
                &[private, a("169.254.169.254")]
            )
            .is_err()
        );
    }

    #[test]
    fn managed_private_domain_reaches_proxy_and_check_policy() {
        use std::os::unix::fs::PermissionsExt as _;
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(config::TRUSTED_DIR);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("nav.toml");
        std::fs::write(
            &file,
            "managed_by = \"nav-pilot\"\nschema = 1\n[proxy]\nallow_private_domains = [\"intern.nav.no\"]\n",
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let managed =
            config::load_managed_from(file.as_os_str(), Some(home.path()), Some(home.path()), &[])
                .expect("a file in managed.d is trusted");
        let mut resolved = config::Config::default()
            .merge_with_no_proxy_env(config::CliFlags::default(), None)
            .unwrap();
        resolved.apply_managed(&managed);
        assert!(frozen_private_domains(&resolved).contains(&"intern.nav.no".to_string()));
        let policy = build_net_policy(&resolved, agent::Agent::Copilot).expect("policy builds");
        assert!(
            policy
                .private_domains
                .contains(&"intern.nav.no".to_string())
        );
    }

    #[test]
    fn check_net_resolved_ip_guard_matches_live_optin_semantics() {
        // Same waiver semantics as the live proxy: a host trusted via
        // allow_private_domains that resolves private is waived, and loopback is
        // waived ONLY when localhost access was opted into for this connection.
        let trusted = proxy::NetPolicy {
            private_domains: vec!["10.0.0.1".to_string()],
            ..Default::default()
        };
        assert!(
            resolved_ip_block_item(&trusted, "10.0.0.1", 443).ok() == Some(vec![]),
            "allow_private_domains must waive the resolved-IP block, matching live"
        );

        // Loopback without opt-in → blocked (default no-localhost posture).
        let no_optin = proxy::NetPolicy::default();
        assert!(resolved_ip_block_item(&no_optin, "127.0.0.1", 443).is_err());

        // Loopback with opt-in → waived (matches resolved_ip_is_blocked semantics).
        let optin = proxy::NetPolicy {
            allow_localhost_any: true,
            ..Default::default()
        };
        assert!(resolved_ip_block_item(&optin, "127.0.0.1", 443).ok() == Some(vec![]));

        // The localhost carve-out: a `localhost` name must resolve to loopback,
        // so a public address in its answer is skipped, and an answer with no
        // loopback left is BLOCKED, as in the live proxy.
        let a = |s: &str| -> std::net::SocketAddr { format!("{s}:443").parse().unwrap() };
        let (lo, public) = (a("127.0.0.1"), a("1.1.1.1"));
        assert_eq!(
            resolved_ip_verdict(&optin, "localhost", 443, &[lo, public]).ok(),
            Some(vec![public.ip()])
        );
        assert!(resolved_ip_verdict(&optin, "localhost", 443, &[public]).is_err());
    }

    /// Run git in `dir` isolated from the caller's global and system config
    /// (`commit.gpgsign`, `core.hooksPath`, init templates) with a fixed
    /// identity, panicking on failure: a fixture that quietly failed would
    /// leave the test asserting nothing.
    fn git_in(dir: &Path, args: &[&str]) {
        let status = std::process::Command::new(cplt::git::trusted_git().expect("trusted git"))
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
            .status()
            .expect("git runs");
        assert!(status.success(), "git {args:?} failed");
    }

    /// A plain directory is not a work tree, so the persistent brief must not
    /// write there — an AGENTS.md only belongs in a project checkout.
    #[test]
    fn agents_md_path_skips_plain_directory() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(agents_md_path(dir.path()), None);
    }

    /// `--project-dir apps/web` must update the root AGENTS.md, not create
    /// `apps/web/AGENTS.md` (#252).
    #[test]
    fn agents_md_path_is_repo_root_from_subdirectory() {
        let dir = tempfile::tempdir().unwrap();
        git_in(dir.path(), &["init", "--quiet"]);
        let sub = dir.path().join("apps/web");
        std::fs::create_dir_all(&sub).unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        assert_eq!(agents_md_path(&sub), Some(root.join("AGENTS.md")));
        assert_eq!(agents_md_path(dir.path()), Some(root.join("AGENTS.md")));
    }

    /// The sandbox read grant for the root AGENTS.md is needed only when the
    /// project grant does not reach it: from a subdirectory, not from the root.
    #[test]
    fn root_agents_md_outside_only_from_subdirectory() {
        let dir = tempfile::tempdir().unwrap();
        git_in(dir.path(), &["init", "--quiet"]);
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let sub = root.join("apps/web");
        std::fs::create_dir_all(&sub).unwrap();
        assert_eq!(root_agents_md_outside(&sub), Some(root.join("AGENTS.md")));
        std::fs::write(root.join("AGENTS.md"), "x").unwrap();
        assert_eq!(root_agents_md_outside(&sub), Some(root.join("AGENTS.md")));
        assert_eq!(root_agents_md_outside(&root), None);
    }

    /// A hostile clone ships the root AGENTS.md as a link to a secret. No
    /// grant: Landlock would follow a symlink to its target, and a hard link
    /// is the secret under another name. `None` here is what both backends
    /// receive, so neither emits a rule.
    #[test]
    fn root_agents_md_outside_refuses_links() {
        let dir = tempfile::tempdir().unwrap();
        git_in(dir.path(), &["init", "--quiet"]);
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let sub = root.join("apps/web");
        std::fs::create_dir_all(&sub).unwrap();
        let secrets = tempfile::tempdir().unwrap();
        let aws = secrets.path().join(".aws");
        std::fs::create_dir(&aws).unwrap();
        let secret = aws.join("credentials");
        std::fs::write(&secret, "aws_secret_access_key=x").unwrap();
        let agents = root.join("AGENTS.md");

        std::os::unix::fs::symlink(&secret, &agents).unwrap();
        assert_eq!(root_agents_md_outside(&sub), None, "symlink granted");

        std::fs::remove_file(&agents).unwrap();
        std::fs::hard_link(&secret, &agents).unwrap();
        assert_eq!(root_agents_md_outside(&sub), None, "hard link granted");

        // Not a regular file, one link: a directory would trip the nlink test
        // on most filesystems, a socket does not.
        std::fs::remove_file(&agents).unwrap();
        let _sock = std::os::unix::net::UnixListener::bind(&agents).unwrap();
        assert_eq!(root_agents_md_outside(&sub), None, "socket granted");
    }

    /// The probe is where both backends get the grant from: a plain root
    /// AGENTS.md reaches the macOS profile and the Landlock rules, a symlink
    /// to a secret reaches neither.
    #[test]
    fn root_agents_md_grant_reaches_both_backends_only_when_plain() {
        let dir = tempfile::tempdir().unwrap();
        git_in(dir.path(), &["init", "--quiet"]);
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let sub = root.join("apps/web");
        let home = root.join("home");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(home.join(".aws")).unwrap();
        let secret = home.join(".aws/credentials");
        std::fs::write(&secret, "aws_secret_access_key=x").unwrap();
        let agents = root.join("AGENTS.md");
        let mut resolved = config::Config::parse("")
            .unwrap()
            .merge(config::CliFlags::default())
            .unwrap();
        resolved.agents_md = true;

        let grants = |resolved: &mut config::Resolved| {
            let probe = HostProbe::probe(resolved, &home, &sub, &[]);
            let cfg = build_sandbox_config(
                resolved,
                &probe,
                agent::Agent::Shell,
                &[],
                NamedRepos::default(),
                &[],
                SessionPaths::default(),
                None,
            );
            let lit = format!("(literal \"{}\")", agents.display());
            let mac = cplt::sandbox::generate_profile(&cfg, &[]).contains(&lit);
            let linux = cplt::sandbox::generate_policy(&cfg)
                .fs_rules
                .iter()
                .any(|r| r.path == agents);
            (mac, linux)
        };

        std::fs::write(&agents, "x").unwrap();
        assert_eq!(grants(&mut resolved), (true, true), "plain file");

        std::fs::remove_file(&agents).unwrap();
        std::os::unix::fs::symlink(&secret, &agents).unwrap();
        assert_eq!(grants(&mut resolved), (false, false), "symlink to a secret");
    }

    /// The read grant stands only when the upsert leaves the block in the
    /// root AGENTS.md. Ambiguous markers skip the write, so the launch drops
    /// the grant: the agent gets no read outside its project on a file cplt
    /// did not write.
    #[cfg(target_os = "macos")]
    #[test]
    fn root_agents_md_grant_withdrawn_when_upsert_skipped() {
        let dir = tempfile::tempdir().unwrap();
        git_in(dir.path(), &["init", "--quiet"]);
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let sub = root.join("apps/web");
        let home = root.join("home");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        let agents = root.join("AGENTS.md");
        let mut resolved = config::Config::parse("")
            .unwrap()
            .merge(config::CliFlags::default())
            .unwrap();
        resolved.agents_md = true;
        let lit = format!("(literal \"{}\")", agents.display());

        let granted_after_upsert = |resolved: &mut config::Resolved| {
            let probe = HostProbe::probe(resolved, &home, &sub, &[]);
            let cfg = build_sandbox_config(
                resolved,
                &probe,
                agent::Agent::Shell,
                &[],
                NamedRepos::default(),
                &[],
                SessionPaths::default(),
                None,
            );
            let mut prepared = sandbox::prepare(&cfg).unwrap();
            assert!(sandbox::describe(&prepared).contains(&lit), "not granted");
            apply_persistent_sandbox_brief(
                resolved,
                &sub,
                &mut prepared,
                probe.root_agents_md.as_deref(),
            );
            sandbox::describe(&prepared).contains(&lit)
        };

        let pair = format!("{}\n{}\n", brief::BLOCK_BEGIN, brief::BLOCK_END);
        std::fs::write(&agents, format!("{pair}{pair}")).unwrap();
        assert!(!granted_after_upsert(&mut resolved), "skipped upsert");

        std::fs::remove_file(&agents).unwrap();
        assert!(granted_after_upsert(&mut resolved), "created by the upsert");
    }

    /// A linked worktree is its own checkout: the block goes in the worktree,
    /// never in the main checkout it shares a `.git` with.
    #[test]
    fn agents_md_path_is_worktree_root_in_linked_worktree() {
        // The git spawns read HOME and XDG, which other tests in this binary
        // set through temp_env, so hold its lock. The bin crate cannot reach
        // the lib's cfg(test) `with_env_lock_no_xdg`; this is its body.
        temp_env::with_vars_unset(
            [
                "XDG_CONFIG_HOME",
                "XDG_DATA_HOME",
                "XDG_STATE_HOME",
                "XDG_CACHE_HOME",
            ],
            || {
                let dir = tempfile::tempdir().unwrap();
                let main = dir.path().join("main");
                std::fs::create_dir(&main).unwrap();
                git_in(&main, &["init", "--quiet"]);
                git_in(&main, &["commit", "--quiet", "--allow-empty", "-m", "init"]);
                git_in(&main, &["worktree", "add", "--quiet", "../wt"]);
                let wt = std::fs::canonicalize(dir.path().join("wt")).unwrap();
                let sub = wt.join("src");
                std::fs::create_dir(&sub).unwrap();
                assert_eq!(agents_md_path(&sub), Some(wt.join("AGENTS.md")));
            },
        );
    }

    /// A bare repo has no work tree, so there is nothing to commit the managed
    /// block into.
    #[test]
    fn agents_md_path_skips_bare_repo() {
        let dir = tempfile::tempdir().unwrap();
        git_in(dir.path(), &["init", "--bare", "--quiet"]);
        assert_eq!(agents_md_path(dir.path()), None);
    }

    // ── --repo-dir validation (#344, stage 1) ────────────────────────────

    /// `git init` in `dir`; `false` when this machine has no usable git, which
    /// makes every `--repo-dir` case untestable and the caller returns early.
    fn init_repo(dir: &Path) -> bool {
        std::process::Command::new(cplt::git::trusted_git().expect("trusted git"))
            .args(["init", "--quiet"])
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .is_ok_and(|s| s.success())
    }

    /// A canonical temp dir: on macOS `/var` is a symlink, and the validator
    /// compares canonical paths.
    fn canonical_tempdir() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = std::fs::canonicalize(dir.path()).unwrap();
        (dir, path)
    }

    /// Flags only, the shape every pre-#340 case had. The local layer is
    /// exercised by the `local_repo_dirs_*` tests below.
    fn validate_flags(dirs: &[PathBuf], project: &Path) -> anyhow::Result<Vec<RepoRoot>> {
        validate_repo_dirs(dirs, &[], None, project, Path::new("/nonexistent-home"))
    }

    /// The validated roots as plain paths, for assertions.
    fn dirs_of(roots: &[RepoRoot]) -> Vec<PathBuf> {
        roots.iter().map(|r| r.dir.clone()).collect()
    }

    #[test]
    fn repo_dir_accepts_a_nested_repository() {
        let (_guard, project) = canonical_tempdir();
        let inner = project.join("inner");
        std::fs::create_dir(&inner).unwrap();
        if !init_repo(&project) || !init_repo(&inner) {
            return;
        }
        let roots = validate_flags(std::slice::from_ref(&inner), &project).unwrap();
        assert_eq!(dirs_of(&roots), vec![inner]);
    }

    /// A symlinked directory inside the project, above the named repository,
    /// is refused like a symlinked leaf. One outside the project is tolerated.
    #[test]
    fn repo_dir_refuses_a_symlinked_ancestor_inside_the_project() {
        let (_guard, project) = canonical_tempdir();
        let (_other, outside) = canonical_tempdir();
        let api = outside.join("api");
        std::fs::create_dir(&api).unwrap();
        if !init_repo(&project) || !init_repo(&api) {
            return;
        }
        std::os::unix::fs::symlink(&outside, project.join("a")).unwrap();
        let err = validate_flags(&[project.join("a/api")], &project)
            .unwrap_err()
            .to_string();
        assert!(err.contains("passes through a symlink"), "{err}");

        let (_g3, elsewhere) = canonical_tempdir();
        std::os::unix::fs::symlink(&outside, elsewhere.join("b")).unwrap();
        let roots = validate_flags(&[elsewhere.join("b/api")], &project).unwrap();
        assert_eq!(dirs_of(&roots), vec![api]);

        // A link outside the project that hops through one inside it.
        std::os::unix::fs::symlink(project.join("a"), elsewhere.join("c")).unwrap();
        let err = validate_flags(&[elsewhere.join("c/api")], &project)
            .unwrap_err()
            .to_string();
        assert!(err.contains("passes through a symlink"), "{err}");
    }

    /// #1260: `symlink_hop_inside` fails closed on a symlink loop and resolves
    /// relative links accurately (both outside and hopping into the tree).
    #[test]
    fn symlink_hop_inside_handles_loops_and_relative_links() {
        let (_guard, root) = canonical_tempdir();
        let project = root.join("project");
        let outside = root.join("outside");
        let target = outside.join("target");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(outside.join("sub")).unwrap();
        std::fs::create_dir_all(&target).unwrap();

        // Symlink loop outside the tree hits the 40-hop limit and returns Some.
        std::os::unix::fs::symlink(outside.join("loop_b"), outside.join("loop_a")).unwrap();
        std::os::unix::fs::symlink(outside.join("loop_a"), outside.join("loop_b")).unwrap();
        assert!(
            symlink_hop_inside(&outside.join("loop_a/leaf"), &project).is_some(),
            "symlink loop must fail closed"
        );

        // Relative link wholly outside the tree is allowed.
        std::os::unix::fs::symlink("../target", outside.join("sub/rel_ok")).unwrap();
        assert_eq!(
            symlink_hop_inside(&outside.join("sub/rel_ok/leaf"), &project),
            None
        );

        // Relative link outside the tree that hops into a link inside the tree.
        std::os::unix::fs::symlink(&target, project.join("hop")).unwrap();
        std::os::unix::fs::symlink("../../project/hop", outside.join("sub/rel_in")).unwrap();
        assert_eq!(
            symlink_hop_inside(&outside.join("sub/rel_in/leaf"), &project),
            Some(project.join("hop"))
        );

        // Relative link directly inside the tree is caught.
        std::fs::create_dir_all(project.join("nested")).unwrap();
        std::os::unix::fs::symlink("../../outside/target", project.join("nested/rel")).unwrap();
        assert_eq!(
            symlink_hop_inside(&project.join("nested/rel/leaf"), &project),
            Some(project.join("nested/rel"))
        );
    }

    #[test]
    fn repo_dir_refuses_a_plain_directory() {
        let (_guard, project) = canonical_tempdir();
        let plain = project.join("notarepo");
        std::fs::create_dir(&plain).unwrap();
        if !init_repo(&project) {
            return;
        }
        let err = validate_flags(&[plain], &project).unwrap_err().to_string();
        assert!(err.contains("--allow-write"), "{err}");
    }

    #[test]
    fn repo_dir_refuses_a_subdirectory_and_names_the_toplevel() {
        let (_guard, project) = canonical_tempdir();
        let inner = project.join("inner");
        let sub = inner.join("src");
        std::fs::create_dir_all(&sub).unwrap();
        if !init_repo(&project) || !init_repo(&inner) {
            return;
        }
        let err = validate_flags(&[sub], &project).unwrap_err().to_string();
        assert!(err.contains(&inner.display().to_string()), "{err}");
    }

    #[test]
    fn tags_are_left_out_only_where_pushing_is_limited_to_branches() {
        use config::EnforcementMode::{Audit, Block, Warn};
        let rules =
            parse_allow_push_rules(r#"[{"remote":"origin","branches":["agent/*"],"force":false}]"#);
        assert_eq!(rules.len(), 1);
        assert!(push_limited_to_branches(Block, true, true, &[]));
        assert!(push_limited_to_branches(Block, true, false, &rules));
        assert!(!push_limited_to_branches(Block, true, false, &[]));
        assert!(!push_limited_to_branches(Block, false, true, &rules));
        assert!(!push_limited_to_branches(Warn, true, true, &rules));
        assert!(!push_limited_to_branches(Audit, true, true, &rules));

        let a = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert_eq!(
            push_without_tags(&a(&["-C", "push", "push", "origin", "feat"])),
            Some(a(&[
                "-C",
                "push",
                "push",
                "--no-follow-tags",
                "origin",
                "feat"
            ]))
        );
        assert_eq!(push_without_tags(&a(&["push", "--help"])), None);
        assert_eq!(push_without_tags(&a(&["fetch", "origin"])), None);
    }

    /// `git push -u` runs without the `-u` on macOS, so git has no denied
    /// `.git/config` write to print an error about (navikt/copilot#1348).
    #[test]
    fn push_upstream_flag_is_dropped_before_the_push_runs() {
        let a = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        let dropped = |v: &[&str]| push_without_upstream(&a(v));
        if !cfg!(target_os = "macos") {
            // Linux writes .git/config; the flag works there and stays.
            assert_eq!(dropped(&["push", "-u", "origin", "feat"]), None);
            return;
        }
        assert_eq!(
            dropped(&["push", "-u", "origin", "feat"]),
            Some(a(&["push", "origin", "feat"]))
        );
        assert_eq!(
            dropped(&["-C", "/x", "push", "--set-upstream", "origin", "HEAD:feat"]),
            Some(a(&["-C", "/x", "push", "origin", "HEAD:feat"]))
        );
        // Nothing to drop, not a push, or after `--` (a refspec, not a flag).
        assert_eq!(dropped(&["push", "origin", "feat"]), None);
        assert_eq!(dropped(&["clean", "-u"]), None);
        assert_eq!(dropped(&["push", "origin", "--", "-u"]), None);
        // `-u` as an option's value is not the flag.
        assert_eq!(
            dropped(&["push", "--push-option", "-u", "origin", "feat"]),
            None
        );
        assert_eq!(
            dropped(&["push", "-o", "-u", "-u", "origin", "feat"]),
            Some(a(&["push", "-o", "-u", "origin", "feat"]))
        );

        // Through the gate: an allowed `push -u` runs as the rewritten argv.
        let tmp = tempfile::tempdir().unwrap();
        let effect = decide_git_gate(
            &a(&["push", "-u", "origin", "feat"]),
            config::EnforcementMode::Block,
            false,
            false,
            false,
            &[],
            Path::new("/usr/bin/git"),
            &gh_proxy::RepoFacts {
                project_dir: tmp.path().display().to_string(),
                ..Default::default()
            },
        );
        assert!(
            matches!(&effect, GateEffect::ExecWithout { args, .. } if *args == a(&["push", "origin", "feat"])),
            "an allowed push -u must run without -u"
        );
    }

    /// Only a typed y records the confirmation: a `--yes` run on a TTY saw
    /// the table but answered nothing, so the next interactive launch asks.
    #[test]
    fn yes_on_a_tty_does_not_record_the_confirmation() {
        // tty false: `new` reads no state file, so the test touches no HOME.
        let mut c = cplt::launch_state::Confirmation::new(
            Path::new("/nonexistent"),
            Path::new("/nonexistent"),
            "Copilot",
            "profile".into(),
            false,
        );
        c.shown = true;
        assert!(!should_record(&c, true), "--yes must not record");
        assert!(should_record(&c, false), "a typed y records");
        c.shown = false;
        assert!(!should_record(&c, false), "no table, no record");
    }

    /// The launch prompt names how to skip it, and the command it names works.
    #[test]
    fn confirm_prompt_names_a_settable_skip() {
        let cmd = CONFIRM_PROMPT
            .split('`')
            .nth(1)
            .expect("the prompt quotes a command");
        let parts: Vec<&str> = cmd.split_whitespace().collect();
        assert_eq!(
            parts,
            ["cplt", "config", "set", "sandbox.yes", "true"],
            "{cmd}"
        );
        let info = config::lookup_key(parts[3]).expect("the named key exists");
        let mut doc = toml_edit::DocumentMut::new();
        config::set_value_in_doc(&mut doc, info, parts[4]).expect("the value is accepted");
        assert!(CONFIRM_PROMPT.contains("--yes"));
        assert!(CONFIRM_PROMPT.ends_with("[y/N] "));
    }

    /// #402: git records branch tracking in `.git/config`, which the sandbox
    /// denies on macOS. git prints the error, prints `set up to track` anyway,
    /// and exits 0 — so an agent reading the summary line or the exit code is
    /// told the tracking was saved. It was not.
    #[test]
    fn tracking_flags_are_noticed_and_ordinary_commands_are_not() {
        let a = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        // Only meaningful where the deny is. On Linux `.git/config` stays
        // writable, so warning would itself be the false statement.
        let expected = cfg!(target_os = "macos");

        for args in [
            vec!["push", "-u", "origin", "feat"],
            vec!["push", "--set-upstream", "origin", "feat"],
            vec!["branch", "--set-upstream-to=origin/main", "feat"],
            vec!["checkout", "-t", "origin/feat"],
            vec!["switch", "--track", "origin/feat"],
            // Global flags, and the values they take, precede the subcommand.
            vec!["-C", "/elsewhere", "push", "-u", "origin", "feat"],
            vec![
                "-c",
                "core.pager=cat",
                "push",
                "--set-upstream",
                "origin",
                "feat",
            ],
        ] {
            assert_eq!(
                tracking_flag(&a(&args)),
                expected,
                "should be noticed: {args:?}"
            );
        }

        for args in [
            vec!["push", "origin", "feat"],
            vec!["push", "origin", "HEAD:feat"],
            vec!["switch", "-c", "feat"],
            vec!["status"],
            // `-u` outside a tracking subcommand is a different flag entirely.
            vec!["clean", "-u"],
        ] {
            assert!(
                !tracking_flag(&a(&args)),
                "must stay quiet, or the notice becomes noise: {args:?}"
            );
        }
    }

    /// A key that reads as true and does nothing is worse than one that is off:
    /// `config show` says `inject_token = true`, no token reaches the agent,
    /// and nothing connects the two.
    ///
    /// This pins the predicate, not the printing: it fails if the condition
    /// drifts, and it would NOT catch the warning ceasing to be called, or
    /// `sandbox_exec` being changed so injection happens with the guard off —
    /// at which point the warning becomes the false statement. Said plainly
    /// because a two-line condition invites a test that restates it and proves
    /// nothing.
    #[test]
    fn inject_token_is_inert_only_when_the_guard_is_off() {
        let policy = |inject: bool, enabled: bool| config::GhGuardPolicy {
            inject_token: inject,
            enabled,
            ..config::GhGuardPolicy::default()
        };
        assert!(
            inject_token_is_inert(&policy(true, false), false),
            "set but inert"
        );
        assert!(
            !inject_token_is_inert(&policy(true, true), false),
            "doing its job"
        );
        assert!(!inject_token_is_inert(&policy(false, false), false));
        assert!(!inject_token_is_inert(&policy(false, true), false));
        assert!(
            !inject_token_is_inert(&policy(true, false), true),
            "macOS: no-op line instead"
        );
    }

    /// The launch line shows only for an explicit `true` with the guard on.
    #[test]
    fn inject_token_deprecation_line_only_when_set() {
        let policy = |inject: bool, enabled: bool| config::GhGuardPolicy {
            inject_token: inject,
            enabled,
            ..config::GhGuardPolicy::default()
        };
        assert!(inject_token_deprecation_line(&config::GhGuardPolicy::default(), true).is_none());
        assert!(inject_token_deprecation_line(&policy(false, true), true).is_none());
        assert!(
            inject_token_deprecation_line(&policy(true, false), true).is_some(),
            "macOS, guard off: no-op line, not the inert one"
        );
        assert!(inject_token_deprecation_line(&policy(true, true), true).is_some());
        assert!(
            inject_token_deprecation_line(&policy(true, true), false).is_none(),
            "Linux still needs it"
        );
    }

    /// #933: doctor names the `/login` dead end, as the launch does.
    #[test]
    fn doctor_names_the_linux_login_dead_end() {
        let home = tempfile::tempdir().unwrap();
        let mut r = config::Config::default()
            .merge(config::CliFlags::default())
            .unwrap();
        r.gh_guard.enabled = true;
        r.scratch_dir = true;
        r.gh_guard.inject_token = false;
        let hint = linux_login_hint(&r, home.path(), true, false, false, false, None);
        let finding = doctor_login_finding(hint).expect("a Linux Copilot with no token");
        assert_eq!(finding.level, cplt::doctor::Level::Warning);
        assert!(
            finding.message.contains("/login cannot complete"),
            "{}",
            finding.message
        );
        assert!(doctor_login_finding(None).is_none());
    }

    /// #933: which launch line, if any, a Linux Copilot gets about `/login`.
    #[test]
    fn linux_login_hint_composition() {
        let home = tempfile::tempdir().unwrap();
        let mut r = config::Config::default()
            .merge(config::CliFlags::default())
            .unwrap();
        r.gh_guard.enabled = true;
        r.scratch_dir = true;
        r.gh_guard.inject_token = false;
        let h = |r: &config::Resolved, linux, token, handover, gh, skip: Option<&str>| {
            linux_login_hint(
                r,
                home.path(),
                linux,
                token,
                handover,
                gh,
                skip.map(Into::into),
            )
        };
        // No config.json: flat text.
        let flat = h(&r, true, false, false, false, None).unwrap();
        assert!(flat.starts_with("Copilot has no GitHub token"), "{flat}");
        assert!(flat.contains("visible to every process"));
        assert!(h(&r, false, false, false, false, None).is_none(), "macOS");
        assert!(
            h(&r, true, true, false, false, None).is_none(),
            "token reachable"
        );
        assert!(
            h(&r, true, false, true, false, None).is_none(),
            "gh handover"
        );
        r.deny_env = vec!["GH_TOKEN".into(), "GITHUB_TOKEN".into()];
        assert!(
            h(&r, true, false, false, false, None).is_some(),
            "one name left"
        );
        r.deny_env.push("COPILOT_GITHUB_TOKEN".into());
        assert!(
            h(&r, true, false, false, false, None).is_none(),
            "nothing to inject into"
        );
        r.deny_env.clear();
        // config.json records a login, no hosts.yml: hedged, with the skip.
        std::fs::create_dir(home.path().join(".copilot")).unwrap();
        std::fs::write(
            home.path().join(".copilot/config.json"),
            r#"{"lastLoggedInUser":{"host":"https://github.com","login":"alice"}}"#,
        )
        .unwrap();
        let hedged = h(&r, true, false, true, false, Some("why")).unwrap();
        assert!(
            hedged.starts_with("cplt could not pass Copilot's saved login to the sandbox (why)."),
            "{hedged}"
        );
        r.keychain_substitute = Some(false);
        assert!(h(&r, true, false, false, false, None).is_none(), "opt-out");
        r.gh_guard.inject_token = true;
        assert!(
            h(&r, true, false, false, true, None).is_none(),
            "on and gh logged in"
        );
        assert!(
            h(&r, true, false, false, false, None)
                .unwrap()
                .contains("not logged in on the host")
        );
        r.gh_guard.enabled = false;
        assert!(
            h(&r, true, false, false, false, None).is_none(),
            "fix would not work"
        );
    }

    /// Doctor names only the agent's own login variable (#1092).
    #[test]
    fn doctor_env_token_is_the_agents_own_login() {
        let all = |_: &str| Some("t".to_string());
        for a in [
            agent::Agent::Claude,
            agent::Agent::Shell,
            agent::Agent::Pi,
            agent::Agent::OpenCode,
        ] {
            let want = (a == agent::Agent::Claude).then_some("CLAUDE_CODE_OAUTH_TOKEN");
            assert_eq!(doctor_env_token(a, &[], &all), want, "{a:?}");
        }
        let gh_only = |k: &str| (k == "GH_TOKEN").then(|| "t".to_string());
        assert_eq!(doctor_env_token(agent::Agent::Claude, &[], &gh_only), None);
        assert_eq!(
            doctor_env_token(agent::Agent::Copilot, &[], &gh_only),
            Some("GH_TOKEN")
        );
        assert_eq!(
            doctor_env_token(agent::Agent::Copilot, &["GH_TOKEN".into()], &gh_only),
            None
        );
    }

    /// Doctor's auth line and blocking finding come from the launch's own
    /// handover decision (#1092): each case runs the shared predicate and
    /// feeds that exact result to the report.
    #[test]
    fn doctor_auth_report_matches_launch_handover() {
        use cplt::doctor::{AuthDecision, GH_GUARD_OFF, NATIVE_LOGIN, auth_report};
        temp_env::with_vars(
            [
                ("GH_TOKEN", None::<&str>),
                ("GITHUB_TOKEN", None),
                ("COPILOT_GITHUB_TOKEN", None),
            ],
            || {
                let report = |handover: Result<(), &'static str>, other_login: bool| {
                    auth_report(
                        &AuthDecision {
                            agent: agent::Agent::Copilot,
                            substitute: None,
                            setting: None,
                            kept_reason: None,
                            macos: false,
                            env_token: None,
                            gh_login: true,
                            other_login,
                            gh_handover: Some(handover),
                            opencode_handover: false,
                        },
                        Path::new("/home/u"),
                    )
                };
                let base = || {
                    let mut r = config::Config::default()
                        .merge(config::CliFlags::default())
                        .unwrap();
                    r.gh_guard.enabled = true;
                    r.scratch_dir = true;
                    r
                };
                // 1. inject_token with GH_TOKEN denied: launch injects GITHUB_TOKEN.
                let mut r = base();
                r.gh_guard.inject_token = true;
                r.deny_env = vec!["GH_TOKEN".into()];
                let h = copilot_stored_token_handover(&r, None, Ok(()), false);
                assert_eq!(h.is_ok(), !cfg!(target_os = "macos"));
                if h.is_ok() {
                    let (_, auth, f) = report(h, false);
                    assert!(!auth.contains("not handed over"), "{auth}");
                    assert!(f.is_none());
                }
                // A refusal the user can fix blocks, and names it.
                r.gh_guard.inject_token = false;
                let h = copilot_stored_token_handover(&r, None, Ok(()), false);
                assert_eq!(h, Err("deny.env strips GH_TOKEN"));
                let f = report(h, false).2.expect("blocking");
                assert!(
                    f.message.contains("deny.env strips GH_TOKEN"),
                    "{}",
                    f.message
                );
                // 2. Copilot's own login: refused, but no blocking finding.
                let h = copilot_stored_token_handover(&base(), None, Ok(()), true);
                assert_eq!(h, Err(NATIVE_LOGIN));
                assert!(report(h, true).2.is_none());
                // 3. gh_guard off: hedged, not blocking.
                let mut r = base();
                r.gh_guard.enabled = false;
                let h = copilot_stored_token_handover(&r, None, Ok(()), false);
                assert_eq!(h, Err(GH_GUARD_OFF));
                let (_, auth, f) = report(h, false);
                assert!(auth.contains("may still use gh's own login"), "{auth}");
                assert!(f.is_none());
                // 4. scratch off, 5. block_auth_token off: Copilot may still run
                // real `gh auth token`, so hedged like gh_guard off.
                let mut scratch_off = base();
                scratch_off.scratch_dir = false;
                let mut unblocked = base();
                unblocked.gh_guard.block_auth_token = false;
                for (r, why) in [
                    (scratch_off, cplt::doctor::SCRATCH_OFF),
                    (unblocked, cplt::doctor::BLOCK_AUTH_TOKEN_OFF),
                ] {
                    let h = copilot_stored_token_handover(&r, None, Ok(()), false);
                    assert_eq!(h, Err(why));
                    let (_, auth, f) = report(h, false);
                    assert!(auth.contains("may still use gh's own login"), "{auth}");
                    assert!(f.is_none(), "{why}");
                }
                // gh_guard off and scratch off outrank a missing trusted gh
                // (mise-only gh), and a logged-in user gets no blocking finding.
                let no_gh = || false;
                let stored = |r: &config::Resolved| {
                    host_gh_token_stored_with(r, agent::Agent::Copilot, || true, &no_gh)
                };
                assert_eq!(stored(&base()), Err(cplt::doctor::NO_TRUSTED_GH));
                let mut guard_off = base();
                guard_off.gh_guard.enabled = false;
                let mut scratch_off = base();
                scratch_off.scratch_dir = false;
                for (r, why) in [
                    (guard_off, GH_GUARD_OFF),
                    (scratch_off, cplt::doctor::SCRATCH_OFF),
                ] {
                    let h = stored(&r);
                    assert_eq!(h, Err(why));
                    let h = copilot_stored_token_handover(&r, None, h, false);
                    let d = AuthDecision {
                        agent: agent::Agent::Copilot,
                        substitute: None,
                        setting: None,
                        kept_reason: None,
                        macos: false,
                        env_token: None,
                        gh_login: false,
                        other_login: false,
                        gh_handover: Some(h),
                        opencode_handover: false,
                    };
                    let (_, auth, f) = auth_report(&d, Path::new("/home/u"));
                    assert!(auth.contains("may still use gh's own login"), "{auth}");
                    assert!(f.is_none(), "{why}: {f:?}");
                }
            },
        );
    }

    /// Each doctor config finding fires on its condition and only then, and
    /// names variables, never values.
    #[test]
    fn auth_cache_diagnostics_require_retrieval_and_effective_routes() {
        use std::os::unix::fs::PermissionsExt;
        let bin = tempfile::tempdir().unwrap();
        let gh = bin.path().join("gh");
        std::fs::write(&gh, "#!/bin/sh\nexit 99\n").unwrap();
        std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).unwrap();
        temp_env::with_vars(
            [
                ("GH_TOKEN", None::<&str>),
                ("GITHUB_TOKEN", None),
                ("COPILOT_GITHUB_TOKEN", None),
                ("PATH", bin.path().to_str()),
            ],
            || {
                assert!(
                    discover::gh_wrapper_available(),
                    "fixture discovered without execution"
                );
                // An explicit key: the #820 nudge is not under test here.
                let mut r =
                    toml::from_str::<config::Config>("[proxy]\ninject_github_token = false\n")
                        .unwrap()
                        .merge(config::CliFlags::default())
                        .unwrap();
                r.gh_guard.enabled = true;
                r.scratch_dir = true;
                r.gh_guard.block_auth_token = true;
                r.pass_env = vec!["GH_TOKEN".into()];
                let replacement = |r: &config::Resolved, hosts, retrieved| {
                    gh_exec_token_replacement(r, agent::Agent::OpenCode, None, hosts, || retrieved)
                };
                assert!(
                    !replacement(&r, true, false),
                    "hosts.yml is not a credential"
                );
                assert!(replacement(&r, true, true));
                assert!(!replacement(&r, false, true));
                assert!(
                    config_findings(
                        &r,
                        agent::Agent::OpenCode,
                        false,
                        replacement(&r, true, false)
                    )
                    .is_empty()
                );
                assert!(
                    copilot_stored_token_handover(&r, None, Ok(()), false).is_ok(),
                    "default one-shot route without native Copilot login"
                );
                assert!(
                    copilot_stored_token_handover(&r, None, Ok(()), true).is_err(),
                    "native Copilot login attempts Secret Service before gh auth token"
                );
                assert!(
                    cplt::doctor::linux_keyring_finding(
                        agent::Agent::Copilot,
                        true,
                        true,
                        false,
                        copilot_stored_token_handover(&r, None, Ok(()), true).is_ok(),
                        ""
                    )
                    .is_some()
                );
                temp_env::with_var("PATH", Some("/synthetic/no-gh"), || {
                    let handover = copilot_stored_token_handover(&r, None, Ok(()), false).is_ok();
                    assert!(
                        !handover,
                        "stored retrieval success does not install a PATH wrapper"
                    );
                    assert!(
                        cplt::doctor::linux_keyring_finding(
                            agent::Agent::Copilot,
                            true,
                            true,
                            false,
                            handover,
                            ""
                        )
                        .is_some()
                    );
                    r.gh_guard.inject_token = true;
                    // A no-op on macOS (#877), so no handover there.
                    let linux = !cfg!(target_os = "macos");
                    assert_eq!(
                        copilot_stored_token_handover(&r, None, Ok(()), false).is_ok(),
                        linux
                    );
                    assert_eq!(
                        copilot_stored_token_handover(&r, None, Ok(()), true).is_ok(),
                        linux
                    );
                    r.gh_guard.inject_token = false;
                });
                assert!(
                    cplt::doctor::linux_keyring_finding(
                        agent::Agent::Copilot,
                        true,
                        true,
                        false,
                        copilot_stored_token_handover(&r, None, Ok(()), false).is_ok(),
                        ""
                    )
                    .is_none()
                );
                assert!(copilot_stored_token_handover(&r, None, Err("none"), false).is_err());
                r.scratch_dir = false;
                assert!(!replacement(&r, true, true));
                assert!(copilot_stored_token_handover(&r, None, Ok(()), false).is_err());
                assert!(
                    cplt::doctor::linux_keyring_finding(
                        agent::Agent::Copilot,
                        true,
                        true,
                        false,
                        copilot_stored_token_handover(&r, None, Ok(()), false).is_ok(),
                        ""
                    )
                    .is_some()
                );
                r.scratch_dir = true;
                r.gh_guard.enabled = false;
                assert!(!replacement(&r, true, true));
                assert!(copilot_stored_token_handover(&r, None, Ok(()), false).is_err());
                r.gh_guard.enabled = true;
                r.gh_guard.block_auth_token = false;
                assert!(copilot_stored_token_handover(&r, None, Ok(()), false).is_err());
                r.gh_guard.inject_token = true;
                let linux = !cfg!(target_os = "macos");
                assert_eq!(
                    copilot_stored_token_handover(&r, None, Ok(()), false).is_ok(),
                    linux
                );
                assert_eq!(
                    copilot_stored_token_handover(&r, None, Ok(()), true).is_ok(),
                    linux
                );
                r.deny_env = vec!["GH_TOKEN".into()];
                assert!(!replacement(&r, true, true));
                assert_eq!(
                    copilot_stored_token_handover(&r, None, Ok(()), false).is_ok(),
                    linux,
                    "injection can use GITHUB_TOKEN"
                );
                r.gh_guard.inject_token = false;
                r.gh_guard.block_auth_token = true;
                assert!(copilot_stored_token_handover(&r, None, Ok(()), false).is_err());
                r.deny_env.clear();
                let sub = agent::KeychainSubstitute::EnvVar("COPILOT_GITHUB_TOKEN");
                assert!(copilot_stored_token_handover(&r, Some(&sub), Ok(()), false).is_ok());
                assert!(copilot_stored_token_handover(&r, Some(&sub), Ok(()), true).is_err());
                r.inherit_env = true;
                assert!(!replacement(&r, true, true));
            },
        );
    }

    #[test]
    fn doctor_reports_state_split_across_both_roots() {
        let home = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(home.path()).unwrap();
        let xdg = home.join("xdg");
        let (legacy, xdg_root) = (home.join(".config/cplt"), xdg.join("cplt"));
        let vars = [
            ("HOME", Some(home.as_os_str())),
            ("XDG_CONFIG_HOME", Some(xdg.as_os_str())),
            ("CPLT_CONFIG", None),
        ];
        temp_env::with_vars(vars, || {
            std::fs::create_dir_all(legacy.join("trust")).unwrap();
            assert!(
                state_split_finding(&home).is_none(),
                "one root is not split"
            );
            std::fs::create_dir_all(&xdg_root).unwrap();
            std::fs::write(xdg_root.join("config.toml"), "").unwrap();
            let f = state_split_finding(&home).expect("split");
            assert!(f.message.contains("split"), "{}", f.message);
            let fix = f.fix.unwrap();
            assert!(fix.starts_with("mv -n "), "{fix}");
            assert!(fix.contains("/xdg/cplt/trust"), "{fix}");
            assert!(legacy.join("trust").exists(), "nothing is moved");
            // State only under XDG, ignored after a pin: still reported.
            std::fs::remove_dir_all(legacy.join("trust")).unwrap();
            std::fs::write(legacy.join(sandbox::XDG_PINNED_MARKER), "").unwrap();
            let f = state_split_finding(&home).expect("marker");
            assert!(f.message.contains("ignores"), "{}", f.message);
        });
    }

    /// #1158: a cplt under an exec-denied temp tree gets one launch warning
    /// naming what breaks and the fix; a normal install gets none.
    #[test]
    fn cplt_exe_under_temp_dir_warns() {
        let r = toml::from_str::<config::Config>("")
            .unwrap()
            .merge(config::CliFlags::default())
            .unwrap();
        let home = Path::new("/Users/u");
        let msg = cplt_exe_no_exec_message(&r, home, Path::new("/private/tmp/x/cplt")).unwrap();
        assert!(msg.contains("gh and git guards") && msg.contains("MCP login links"));
        assert!(msg.contains("brew install navikt/tap/cplt"));
        assert!(
            cplt_exe_no_exec_message(&r, home, Path::new("/private/var/folders/a/T/cplt"))
                .is_some()
        );
        assert!(cplt_exe_no_exec_message(&r, home, Path::new("/opt/homebrew/bin/cplt")).is_none());
        // The profile re-allows exec under the provisioned toolchains.
        assert!(cplt_exe_no_exec_message(&r, home, Path::new("/Users/u/.konan/x/cplt")).is_some());
        assert!(
            cplt_exe_no_exec_message(&r, home, Path::new("/Users/u/.konan/dependencies/x/cplt"))
                .is_none()
        );
        assert!(
            cplt_exe_no_exec_message(&r, home, Path::new("/Users/u/.local/bin/cplt")).is_none()
        );
    }

    #[test]
    fn doctor_config_findings_fire_on_their_condition() {
        let resolve = |toml: &str| {
            toml::from_str::<config::Config>(toml)
                .expect("test config parses")
                .merge(config::CliFlags::default())
                .expect("test config merges")
        };
        let messages = |r: &config::Resolved, agent, macos, gh_token| -> Vec<String> {
            config_findings(r, agent, macos, gh_token)
                .into_iter()
                // The #820 nudge has its own test.
                .filter(|f| !f.message.starts_with("proxy.inject_github_token"))
                .inspect(|f| assert!(f.fix.is_some(), "every finding has a fix: {f:?}"))
                .map(|f| f.message)
                .collect()
        };
        let none = resolve("");
        assert!(messages(&none, agent::Agent::Copilot, true, true).is_empty());

        // inject_token with the guard off: inert, on any OS, and not also
        // reported as deprecated.
        let inert = resolve("[gh_guard]\ninject_token = true\nenabled = false\n");
        let m = messages(&inert, agent::Agent::Copilot, true, true);
        assert_eq!(m.len(), 1, "{m:?}");
        assert!(
            m[0].contains("no longer has an effect"),
            "macOS: no-op text {m:?}"
        );
        let m = messages(&inert, agent::Agent::Copilot, false, true);
        assert_eq!(m.len(), 1, "{m:?}");
        assert!(m[0].contains("no token is injected"), "{m:?}");

        // inject_token with the guard on: a no-op on macOS only.
        let on = resolve("[gh_guard]\ninject_token = true\nenabled = true\n");
        let m = messages(&on, agent::Agent::Copilot, true, true);
        assert!(
            m.len() == 1 && m[0].contains("no longer has an effect"),
            "{m:?}"
        );
        assert!(messages(&on, agent::Agent::Copilot, false, true).is_empty());

        // pass_env naming a token gh no longer needs.
        let pass = resolve("[sandbox]\npass_env = [\"GH_TOKEN\"]\n");
        let mut f = config_findings(&pass, agent::Agent::Claude, false, true);
        f.retain(|f| !f.message.starts_with("proxy.inject_github_token"));
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].message.starts_with("GH_TOKEN passed to"), "{f:?}");
        assert!(
            f[0].fix
                .as_deref()
                .unwrap()
                .contains("sandbox.pass_env GH_TOKEN --unset")
        );

        // allow_localhost_any under proxy.forced, after the launch's reconcile.
        let mut forced = resolve(
            "[sandbox]\nallow_localhost_any = true\n[proxy]\nenabled = true\nforced = true\n",
        );
        assert!(messages(&forced, agent::Agent::Copilot, true, true).is_empty());
        assert!(forced.reconcile_proxy_forced());
        let m = messages(&forced, agent::Agent::Copilot, true, true);
        assert!(m.len() == 1 && m[0].contains("proxy.forced"), "{m:?}");

        // deny.env (repo-only) stripping every token the agent signs in with.
        let mut denied = resolve("");
        denied.deny_env = vec!["GH_TOKEN".into(), "GITHUB_TOKEN".into()];
        assert!(
            messages(&denied, agent::Agent::Copilot, true, true).is_empty(),
            "COPILOT_GITHUB_TOKEN still gets through"
        );
        denied.deny_env.push("COPILOT_GITHUB_TOKEN".into());
        let m = messages(&denied, agent::Agent::Copilot, true, true);
        assert!(
            m.len() == 1 && m[0].contains("COPILOT_GITHUB_TOKEN, GH_TOKEN, GITHUB_TOKEN"),
            "{m:?}"
        );
        assert!(
            messages(&denied, agent::Agent::Shell, true, true).is_empty(),
            "an agent with no token variable has nothing to lose"
        );
    }

    /// #820: an existing config without the key gets a nudge, never a flip;
    /// an explicit value, or the proxy off, silences it.
    #[test]
    fn inject_github_token_nudge_only_when_unset() {
        let resolve = |toml: &str| {
            toml::from_str::<config::Config>(toml)
                .expect("test config parses")
                .merge(config::CliFlags::default())
                .expect("test config merges")
        };
        let old = resolve("");
        assert!(
            !old.inject_github_token,
            "existing configs keep the real token"
        );
        let n = inject_github_token_nudge(&old).expect("unset key is nudged");
        assert!(n.fix.unwrap().contains("proxy.inject_github_token true"));
        for toml in [
            "[proxy]\ninject_github_token = false\n",
            "[proxy]\ninject_github_token = true\n",
            "[proxy]\nenabled = false\n",
        ] {
            assert!(
                inject_github_token_nudge(&resolve(toml)).is_none(),
                "{toml}"
            );
        }
        let cli = toml::from_str::<config::Config>("")
            .unwrap()
            .merge(config::CliFlags {
                inject_github_token: config::FeatureToggle::ForceOff,
                ..config::CliFlags::default()
            })
            .unwrap();
        assert!(inject_github_token_nudge(&cli).is_none());
        // A fresh `cplt config init` file turns it on.
        let fresh = resolve(&config::default_config_contents());
        assert!(fresh.inject_github_token);
        assert!(inject_github_token_nudge(&fresh).is_none());
    }

    /// #878: nudge only an unset key, and only when a vendor header is set.
    #[test]
    fn otlp_vendor_auth_nudge_only_when_unset_and_present() {
        let resolve = |toml: &str| {
            toml::from_str::<config::Config>(toml)
                .unwrap()
                .merge(config::CliFlags::default())
                .unwrap()
        };
        let env = [(
            "OTEL_EXPORTER_OTLP_HEADERS".to_string(),
            "x-honeycomb-team=k".to_string(),
        )];
        let old = resolve("");
        assert!(!old.strip_otlp_vendor_auth);
        assert!(otlp_vendor_auth_nudge(&old, &env).is_some());
        assert!(otlp_vendor_auth_nudge(&old, &[]).is_none());
        let fresh = resolve(&config::default_config_contents());
        assert!(fresh.strip_otlp_vendor_auth);
        assert!(otlp_vendor_auth_nudge(&fresh, &env).is_none());
        let off = resolve("[sandbox]\nstrip_otlp_vendor_auth = false\n");
        assert!(otlp_vendor_auth_nudge(&off, &env).is_none());
        let pass = resolve("[sandbox]\npass_env = [\"OTEL_EXPORTER_OTLP_HEADERS\"]\n");
        assert!(otlp_vendor_auth_nudge(&pass, &env).is_none());
        let inherit = resolve("[sandbox]\ninherit_env = true\n");
        assert!(otlp_vendor_auth_nudge(&inherit, &env).is_none());
        // The key drives the hardening category build_sandbox_env reads.
        let cat = cplt::sandbox::HardeningCategory::OtlpVendorAuth;
        assert!(old.disabled_hardening_categories().contains(&cat));
        assert!(!fresh.disabled_hardening_categories().contains(&cat));
    }

    #[test]
    fn check_notes_name_inject_token_and_gh_token_pass_env() {
        let mut g = config::GhGuardPolicy::default();
        assert!(auth_deprecation_notes(&g, &[], agent::Agent::Claude, true, true).is_empty());
        g.inject_token = true;
        g.enabled = true;
        let env = vec!["GH_TOKEN".to_string()];
        let claude = auth_deprecation_notes(&g, &env, agent::Agent::Claude, true, true);
        assert_eq!(claude.len(), 2, "{claude:?}");
        assert!(claude[0].contains("keychain_substitute"));
        assert!(claude[1].starts_with("GH_TOKEN passed to"));
        // Copilot's own login may use GH_TOKEN, so no pass_env note there.
        assert_eq!(
            auth_deprecation_notes(&g, &env, agent::Agent::Copilot, true, true).len(),
            1
        );
        // Linux: no inject_token note, the pass_env note stays.
        assert_eq!(
            auth_deprecation_notes(&g, &env, agent::Agent::Claude, false, true).len(),
            1
        );
        // No exec token (gh not logged in, or GH_TOKEN denied): GH_TOKEN in
        // pass_env is the only token, so no note tells the user to drop it.
        // The inject_token note stays: on macOS the key is a no-op (#877).
        assert_eq!(
            auth_deprecation_notes(&g, &env, agent::Agent::Claude, true, false).len(),
            1
        );
    }

    /// The shape a user hit: two repositories side by side under one
    /// `allow.write`, and the agent `cd ..`s into the other one. The grant
    /// makes it writable and not executable, so `./gradlew` there fails with
    /// `bad interpreter: Operation not permitted` — an error naming neither
    /// cplt nor the grant.
    #[test]
    fn a_write_grant_over_a_directory_of_checkouts_is_reported() {
        let (_guard, root) = canonical_tempdir();
        let parent = root.join("parent");
        let project = parent.join("appA");
        let sibling = parent.join("appB");
        for d in [&project, &sibling] {
            std::fs::create_dir_all(d.join(".git")).unwrap();
        }
        let found = write_granted_repos_without_exec(std::slice::from_ref(&parent), &project, &[]);
        assert_eq!(found.len(), 1, "the grant is reported once: {found:?}");
        // The launch repository is under the project's own exec allow, so
        // listing it would be false — and false in the direction that makes the
        // whole warning easy to dismiss.
        assert_eq!(found[0].1, vec![sibling.clone()], "only the sibling");

        // Naming it is the remedy, so it must silence the warning.
        assert!(
            write_granted_repos_without_exec(
                std::slice::from_ref(&parent),
                &project,
                std::slice::from_ref(&sibling),
            )
            .is_empty()
        );
    }

    /// The two shapes that must stay silent, or the warning becomes noise
    /// nobody reads: an ordinary tool-cache grant, and a grant inside the
    /// project directory (covered by the project's own exec allow).
    #[test]
    fn a_write_grant_with_no_unreachable_repository_is_silent() {
        let (_guard, root) = canonical_tempdir();
        let project = root.join("project");
        std::fs::create_dir_all(project.join(".git")).unwrap();
        let cache = root.join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        assert!(
            write_granted_repos_without_exec(std::slice::from_ref(&cache), &project, &[])
                .is_empty(),
            "a grant with no repository in it says nothing"
        );

        let vendored = project.join("vendor/lib");
        std::fs::create_dir_all(vendored.join(".git")).unwrap();
        assert!(
            write_granted_repos_without_exec(&[project.join("vendor")], &project, &[]).is_empty(),
            "a grant inside the project is executable through the project's own allow"
        );
    }

    /// A repository beside the launch repository is the shape most checkouts
    /// have, and it is now accepted. Every other rule still applies to it —
    /// git toplevel, no symlinked leaf, not an unsafe root — and those are
    /// asserted by their own tests; this one is about the location alone.
    #[test]
    fn repo_dir_accepts_a_sibling_repository() {
        let (_guard, root) = canonical_tempdir();
        let project = root.join("project");
        let sibling = root.join("sibling");
        std::fs::create_dir(&project).unwrap();
        std::fs::create_dir(&sibling).unwrap();
        if !init_repo(&project) || !init_repo(&sibling) {
            return;
        }
        let roots = validate_flags(std::slice::from_ref(&sibling), &project)
            .expect("a sibling repository is a valid named root");
        assert_eq!(
            roots.iter().map(|r| r.dir.clone()).collect::<Vec<_>>(),
            vec![sibling]
        );
    }

    #[test]
    fn repo_dir_refuses_the_launch_repository_and_its_ancestor() {
        let (_guard, root) = canonical_tempdir();
        let project = root.join("project");
        std::fs::create_dir(&project).unwrap();
        if !init_repo(&root) || !init_repo(&project) {
            return;
        }
        let err = validate_flags(std::slice::from_ref(&project), &project)
            .unwrap_err()
            .to_string();
        assert!(err.contains("is the launch repository itself"), "{err}");

        let err = validate_flags(&[root], &project).unwrap_err().to_string();
        assert!(err.contains("contains the launch repository"), "{err}");
    }

    #[test]
    fn repo_dir_refuses_a_symlinked_path() {
        let (_guard, project) = canonical_tempdir();
        let inner = project.join("inner");
        std::fs::create_dir(&inner).unwrap();
        if !init_repo(&project) || !init_repo(&inner) {
            return;
        }
        let link = project.join("link");
        std::os::unix::fs::symlink(&inner, &link).unwrap();
        let err = validate_flags(&[link], &project).unwrap_err().to_string();
        assert!(err.contains("resolves through a symlink"), "{err}");
    }

    /// A trailing `..` walks past the symlinked-leaf refusal: `absolute` leaves
    /// it in place, `file_name()` is then `None`, and the leaf check has nothing
    /// to compare.
    #[test]
    fn repo_dir_refuses_a_parent_component() {
        let (_guard, project) = canonical_tempdir();
        let inner = project.join("inner");
        std::fs::create_dir_all(inner.join("src")).unwrap();
        if !init_repo(&project) || !init_repo(&inner) {
            return;
        }
        let link = project.join("link");
        std::os::unix::fs::symlink(&inner, &link).unwrap();
        let err = validate_flags(&[link.join("src").join("..")], &project)
            .unwrap_err()
            .to_string();
        assert!(err.contains("contains a '..' component"), "{err}");
    }

    #[test]
    fn repo_dir_refuses_a_duplicate() {
        let (_guard, project) = canonical_tempdir();
        let inner = project.join("inner");
        std::fs::create_dir(&inner).unwrap();
        if !init_repo(&project) || !init_repo(&inner) {
            return;
        }
        let err = validate_flags(&[inner.clone(), inner], &project)
            .unwrap_err()
            .to_string();
        assert!(err.contains("was given twice"), "{err}");
    }

    #[test]
    fn repo_dir_refuses_a_launch_directory_that_is_not_a_repository() {
        let (_guard, project) = canonical_tempdir();
        let inner = project.join("inner");
        std::fs::create_dir(&inner).unwrap();
        if !init_repo(&inner) {
            return;
        }
        let err = validate_flags(&[inner], &project).unwrap_err().to_string();
        assert!(
            err.contains("needs the launch directory to be a git repository"),
            "{err}"
        );
    }

    /// A local file is a source like the flag, so it takes the same path
    /// through validation — and the messages must say so, or the user has no
    /// way to find where a root they never typed came from.
    fn validate_local(entries: &[&str], project: &Path) -> anyhow::Result<Vec<RepoRoot>> {
        let owned: Vec<String> = entries.iter().map(|e| (*e).to_string()).collect();
        validate_repo_dirs(
            &[],
            &owned,
            Some(Path::new("/config/local/abc.toml")),
            project,
            Path::new("/nonexistent-home"),
        )
    }

    /// The acceptance shape, at the validator: a persisted entry alone puts a
    /// repository in the set, with no flag on the command line.
    #[test]
    fn local_repo_dirs_are_a_source_on_their_own() {
        let (_guard, project) = canonical_tempdir();
        let inner = project.join("inner");
        std::fs::create_dir(&inner).unwrap();
        if !init_repo(&project) || !init_repo(&inner) {
            return;
        }
        let roots = validate_local(&[&inner.display().to_string()], &project).unwrap();
        assert_eq!(dirs_of(&roots), vec![inner]);
        assert_eq!(roots[0].source.label(), "local config");
    }

    /// The flag ADDS to the persisted set. Union, deduped, flags first.
    #[test]
    fn local_repo_dirs_union_with_the_flag() {
        let (_guard, project) = canonical_tempdir();
        let a = project.join("a");
        let b = project.join("b");
        std::fs::create_dir(&a).unwrap();
        std::fs::create_dir(&b).unwrap();
        if !init_repo(&project) || !init_repo(&a) || !init_repo(&b) {
            return;
        }
        let roots = validate_repo_dirs(
            std::slice::from_ref(&b),
            &[a.display().to_string(), b.display().to_string()],
            Some(Path::new("/config/local/abc.toml")),
            &project,
            Path::new("/nonexistent-home"),
        )
        .unwrap();
        // `b` appears in both sources and lands once, at its flag position.
        assert_eq!(dirs_of(&roots), vec![b, a]);
        assert_eq!(roots[0].source.label(), "--repo-dir");
        assert_eq!(roots[1].source.label(), "local config");
    }

    /// The file may be weeks old: a root that has stopped being a repository
    /// must fail the launch, naming the file rather than a flag nobody passed.
    #[test]
    fn a_stale_local_root_fails_the_launch_and_names_the_file() {
        let (_guard, project) = canonical_tempdir();
        let inner = project.join("inner");
        std::fs::create_dir(&inner).unwrap();
        if !init_repo(&project) {
            return;
        }
        let err = validate_local(&[&inner.display().to_string()], &project)
            .unwrap_err()
            .to_string();
        assert!(err.contains("sandbox.repo_dirs entry"), "{err}");
        assert!(err.contains("/config/local/abc.toml"), "{err}");
        assert!(err.contains("not a repository of its own"), "{err}");
    }

    /// Same file, same weeks: the leaf became a symlink between sessions.
    #[test]
    fn a_local_root_that_became_a_symlink_is_refused() {
        let (_guard, project) = canonical_tempdir();
        let inner = project.join("inner");
        std::fs::create_dir(&inner).unwrap();
        if !init_repo(&project) || !init_repo(&inner) {
            return;
        }
        let link = project.join("link");
        std::os::unix::fs::symlink(&inner, &link).unwrap();
        let err = validate_local(&[&link.display().to_string()], &project)
            .unwrap_err()
            .to_string();
        assert!(err.contains("resolves through a symlink"), "{err}");
        assert!(err.contains("/config/local/abc.toml"), "{err}");
    }

    /// A persisted root is accepted wherever a flag would be, sibling included.
    #[test]
    fn a_local_root_outside_the_project_is_accepted() {
        let (_guard, root) = canonical_tempdir();
        let project = root.join("project");
        let sibling = root.join("sibling");
        std::fs::create_dir(&project).unwrap();
        std::fs::create_dir(&sibling).unwrap();
        if !init_repo(&project) || !init_repo(&sibling) {
            return;
        }
        let roots = validate_local(&[&sibling.display().to_string()], &project)
            .expect("a sibling repository is a valid persisted root");
        assert_eq!(
            roots.iter().map(|r| r.dir.clone()).collect::<Vec<_>>(),
            vec![sibling]
        );
    }

    /// `~` is the one non-absolute spelling the local layer accepts, so the
    /// validator has to expand it rather than treat it as a relative path.
    #[test]
    fn a_tilde_local_entry_is_expanded() {
        let (_guard, project) = canonical_tempdir();
        let inner = project.join("inner");
        std::fs::create_dir(&inner).unwrap();
        if !init_repo(&project) || !init_repo(&inner) {
            return;
        }
        // No HOME to expand against here, so assert on the expansion rule
        // itself: an unexpanded `~/x` would reach canonicalize verbatim.
        let err = validate_local(&["~/definitely-not-here"], &project)
            .unwrap_err()
            .to_string();
        assert!(!err.contains("~/definitely-not-here"), "{err}");
        assert!(err.contains("Cannot resolve"), "{err}");
    }

    /// No flag, no validation and no git subprocess.
    #[test]
    fn repo_dir_is_inert_when_unused() {
        assert!(
            validate_repo_dirs(
                &[],
                &[],
                None,
                Path::new("/does/not/exist"),
                Path::new("/home")
            )
            .unwrap()
            .is_empty()
        );
    }

    /// #609: OpenCode with a connected Copilot provider gets the Copilot hosts
    /// under a user allowlist and under `default_allowlist`, and no allowlist
    /// still means no allowlist.
    #[test]
    fn agent_allowlist_adds_opencode_copilot_provider_hosts() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("opencode");
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("auth.json"), r#"{"github-copilot":{}}"#).expect("write");
        // XDG_DATA_HOME, not HOME: other tests in this binary read HOME.
        temp_env::with_var(
            "XDG_DATA_HOME",
            Some(tmp.path().to_str().expect("utf-8 path")),
            || {
                let copilot = "githubcopilot.com".to_string();
                let a = |default, file, v2| {
                    agent_allowlist_for(agent::Agent::OpenCode, default, file, &[], v2)
                };
                assert!(a(false, true, false).contains(&copilot));
                assert!(a(true, false, false).contains(&copilot));
                assert!(a(false, false, false).is_empty());
                // v2 reads opencode.db, not auth.json: no db, no Copilot hosts.
                assert!(!a(false, true, true).contains(&copilot));
            },
        );
    }

    /// #695: the host-login hosts follow the handover's deny rule.
    #[test]
    fn agent_allowlist_host_login_hosts_respect_deny_env() {
        let tmp = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(tmp.path().join("opencode")).expect("mkdir");
        std::fs::write(tmp.path().join("opencode/auth.json"), "{}").expect("write");
        std::fs::write(tmp.path().join("hosts.yml"), "").expect("write");
        let p = tmp.path().to_str().expect("utf-8 path");
        temp_env::with_vars(
            [("XDG_DATA_HOME", Some(p)), ("GH_CONFIG_DIR", Some(p))],
            || {
                let copilot = "githubcopilot.com".to_string();
                let a = |d: &[String]| {
                    agent_allowlist_for(agent::Agent::OpenCode, false, true, d, false)
                };
                assert!(a(&[]).contains(&copilot));
                for v in ["GH_TOKEN", "OPENCODE_AUTH_CONTENT"] {
                    assert!(!a(&[v.to_string()]).contains(&copilot), "{v}");
                }
            },
        );
    }

    // ── trust state (#635) ─────────────────────────────────────────────

    /// A committed `.cplt.toml` in a fresh repository, loaded as the launch
    /// loads it.
    fn committed_repo_config(
        body: &str,
    ) -> (tempfile::TempDir, PathBuf, repo_config::LoadedRepoConfig) {
        let (guard, dir) = canonical_tempdir();
        git_in(&dir, &["init", "--quiet"]);
        std::fs::write(dir.join(".cplt.toml"), body).unwrap();
        git_in(&dir, &["add", ".cplt.toml"]);
        git_in(
            &dir,
            &["-c", "commit.gpgSign=false", "commit", "-qm", "init"],
        );
        let loaded = repo_config::load_repo_config(&dir).unwrap().unwrap();
        (guard, dir, loaded)
    }

    /// Every proposable value is shown wherever approval is asked for. The
    /// fields come from the serialized `ProposeSection`, the data the approval
    /// hashes, not a hand-written list: a new list field fails here until
    /// `proposed_keys` names it and `proposal_value_lines` shows its value.
    #[test]
    fn every_proposed_value_is_shown_before_approval() {
        fn fill(v: &mut serde_json::Value, path: &str, n: &mut u16, leaves: &mut Vec<String>) {
            let serde_json::Value::Object(map) = v else {
                return;
            };
            for (k, child) in map.iter_mut() {
                // Unknown keys are flattened in; a default has none.
                let p = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                match child {
                    serde_json::Value::Object(_) => fill(child, &p, n, leaves),
                    serde_json::Value::Array(_) => {
                        *n += 1;
                        *child = serde_json::json!([format!("o/v{n}")]);
                        leaves.push(p);
                    }
                    // Booleans are proposed only as `true`: the key is the value.
                    _ => {}
                }
            }
        }
        let mut schema = serde_json::to_value(repo_config::ProposeSection::default()).unwrap();
        let (mut n, mut leaves) = (1000, Vec::new());
        fill(&mut schema, "", &mut n, &mut leaves);
        // Number lists (ports) do not take a string: give those a number.
        let mut propose: Option<repo_config::ProposeSection> = None;
        for _ in 0..=leaves.len() {
            match serde_json::from_value(schema.clone()) {
                Ok(p) => {
                    propose = Some(p);
                    break;
                }
                Err(e) => {
                    // serde names the offending value, which is unique per leaf.
                    let leaf = leaves
                        .iter()
                        .find(|l| {
                            let ptr = format!("/{}", l.replace('.', "/"));
                            schema.pointer(&ptr).unwrap()[0]
                                .as_str()
                                .is_some_and(|v| e.to_string().contains(&format!("\"{v}\"")))
                        })
                        .unwrap_or_else(|| panic!("cannot fill {e}"));
                    let ptr = format!("/{}", leaf.replace('.', "/"));
                    let num = schema.pointer(&ptr).unwrap()[0].as_str().unwrap()[3..]
                        .parse::<u16>()
                        .unwrap();
                    *schema.pointer_mut(&ptr).unwrap() = serde_json::json!([num]);
                }
            }
        }
        let propose = propose.expect("every list field fillable");
        assert!(leaves.len() >= 9, "{leaves:?}");

        let (_g, dir, mut loaded) = committed_repo_config("");
        loaded.config.propose = propose;
        loaded.targets = trust::Targets::take(&loaded.config.propose, &loaded.dir);
        let keys = repo_config::proposed_keys(&loaded.config.propose);
        for leaf in &leaves {
            let key = if leaf == "pass_env" {
                "sandbox.pass_env"
            } else {
                leaf.as_str()
            };
            assert!(
                keys.contains(&key),
                "{key} is proposable but not in proposed_keys"
            );
            let shown = proposal_value_lines(&dir, &loaded, None, key).join("\n");
            let v = schema
                .pointer(&format!("/{}", leaf.replace('.', "/")))
                .unwrap()[0]
                .clone();
            let want = v.as_str().map_or_else(|| v.to_string(), str::to_string);
            assert!(shown.contains(&want), "{key}: {want} not in {shown:?}");
        }
    }

    #[test]
    fn displayed_paths_escape_bidi_and_control_characters() {
        let dir = Path::new("/nonexistent-cplt-test");
        let shown = spelled_with_canonical("a\u{202e}b\u{200b}c\n", dir);
        assert!(!shown.chars().any(config::is_display_unsafe), "{shown:?}");
    }

    /// Display, refusals and the moved check all read the load-time
    /// snapshot: a retarget after load changes none of what was shown, and
    /// `targets_moved` reports it so a save or printed hash refuses.
    #[test]
    fn review_display_uses_the_load_snapshot() {
        let (_g, dir, _) = committed_repo_config("[propose.allow]\nread = [\"link\"]\n");
        std::fs::create_dir(dir.join("a")).unwrap();
        std::fs::create_dir(dir.join("b")).unwrap();
        std::os::unix::fs::symlink("a", dir.join("link")).unwrap();
        let loaded = repo_config::load_repo_config(&dir).unwrap().unwrap();
        std::fs::remove_file(dir.join("link")).unwrap();
        std::os::unix::fs::symlink("b", dir.join("link")).unwrap();
        let shown = proposal_value_lines(&dir, &loaded, None, "allow.read").join("\n");
        assert!(
            shown.contains(&format!("{}", dir.join("a").display())),
            "{shown}"
        );
        assert!(targets_moved(&loaded));
    }

    /// A committed repo whose `link` points at `a`, plus a stale snapshot of it
    /// and a scratch trust store; `link` is retargeted to `b` after the load.
    fn with_moved_target(f: impl FnOnce(&Path, &repo_config::LoadedRepoConfig)) {
        // Scratch HOME and XDG_* around the fixture too: its git and config
        // reads must not see the machine's. XDG_* is unset, so it resolves under
        // the scratch HOME: a scratch path inside the temp tree makes a launch
        // test elsewhere in this binary pin the legacy state dir process-wide.
        let scratch = tempfile::tempdir().unwrap();
        let s = scratch.path();
        let cfg = s.join("cfg").join("config.toml");
        temp_env::with_vars(
            [
                ("HOME", Some(s.join("home"))),
                ("XDG_CONFIG_HOME", None),
                ("XDG_DATA_HOME", None),
                ("XDG_STATE_HOME", None),
                ("XDG_CACHE_HOME", None),
                ("CPLT_CONFIG", Some(cfg)),
            ],
            || {
                let (_g, dir, _) = committed_repo_config("[propose.allow]\nread = [\"link\"]\n");
                git_in(
                    &dir,
                    &[
                        "remote",
                        "add",
                        "origin",
                        "https://github.com/acme/moved.git",
                    ],
                );
                std::fs::create_dir(dir.join("a")).unwrap();
                std::fs::create_dir(dir.join("b")).unwrap();
                std::os::unix::fs::symlink("a", dir.join("link")).unwrap();
                let stale = repo_config::load_repo_config(&dir).unwrap().unwrap();
                std::fs::remove_file(dir.join("link")).unwrap();
                std::os::unix::fs::symlink("b", dir.join("link")).unwrap();
                f(&dir, &stale);
            },
        );
    }

    fn failed(code: ExitCode) -> bool {
        format!("{code:?}") == format!("{:?}", ExitCode::FAILURE)
    }

    /// `trust accept` pins the snapshot it showed: when a path moved since,
    /// it refuses and saves nothing, and a fresh load is accepted.
    #[test]
    fn accept_refuses_a_snapshot_whose_target_moved() {
        with_moved_target(|dir, stale| {
            let keys = ["allow.read".to_string()];
            assert!(failed(trust_accept(dir, stale, &keys, false, None)));
            assert!(trust::load_trust(dir).is_none(), "nothing may be saved");

            let fresh = repo_config::load_repo_config(dir).unwrap().unwrap();
            assert!(!failed(trust_accept(dir, &fresh, &keys, false, None)));
            assert!(trust::load_trust(dir).is_some());
        });
    }

    /// The "already approved" branch pins target hashes too, so it refuses a
    /// moved snapshot instead of reporting success.
    #[test]
    fn accept_of_approved_keys_refuses_a_snapshot_whose_target_moved() {
        with_moved_target(|dir, _| {
            let point = |to: &str| {
                std::fs::remove_file(dir.join("link")).unwrap();
                std::os::unix::fs::symlink(to, dir.join("link")).unwrap();
            };
            // Approve at `a`, then ask again with that snapshot after the move to `b`.
            point("a");
            let snapshot = repo_config::load_repo_config(dir).unwrap().unwrap();
            let keys = ["allow.read".to_string()];
            assert!(!failed(trust_accept(dir, &snapshot, &keys, false, None)));
            point("b");
            // No keys named: the interactive path, where everything is already approved.
            assert!(failed(trust_accept(dir, &snapshot, &[], false, None)));
        });
    }

    /// `cplt trust` prints a hash only for the snapshot it showed.
    #[test]
    fn trust_show_refuses_a_snapshot_whose_target_moved() {
        with_moved_target(|dir, stale| {
            assert!(failed(trust_show(dir, stale)));
            let fresh = repo_config::load_repo_config(dir).unwrap().unwrap();
            assert!(!failed(trust_show(dir, &fresh)));
        });
    }

    /// `trust show --json` withholds `content_hash` when the paths resolve
    /// differently than in the snapshot it describes.
    #[test]
    fn trust_show_json_withholds_the_hash_for_a_moved_snapshot() {
        with_moved_target(|dir, stale| {
            let v = trust_show_json_loaded(dir, stale, Ok(None));
            assert_eq!(v["content_hash"], serde_json::Value::Null, "{v}");
            let fresh = repo_config::load_repo_config(dir).unwrap().unwrap();
            let v = trust_show_json_loaded(dir, &fresh, Ok(None));
            assert!(v["content_hash"].is_string(), "{v}");
        });
    }

    #[test]
    fn config_get_uses_snapshot_targets() {
        with_moved_target(|dir, stale| {
            let key = config::lookup_key("allow.read").unwrap();
            let read = || {
                let layer = config::RepoLayer::new(Some(stale), dir);
                config::key_json(key, None, None, Some(&layer), None)
                    .unwrap()
                    .unwrap()
            };
            let before = read();
            assert!(
                !before["value"]
                    .as_array()
                    .unwrap()
                    .contains(&serde_json::json!(dir.join("a")))
            );
            let point = |to| {
                std::fs::remove_file(dir.join("link")).unwrap();
                std::os::unix::fs::symlink(to, dir.join("link")).unwrap();
            };
            point("a");
            assert!(!failed(trust_accept(
                dir,
                stale,
                &["allow.read".to_string()],
                false,
                None
            )));
            point("b");
            let after = read();
            assert_eq!(after["source"], "repo");
            assert!(
                after["value"]
                    .as_array()
                    .unwrap()
                    .contains(&serde_json::json!(dir.join("a"))),
                "{after}"
            );
        });
    }

    #[test]
    fn trust_show_json_has_resolved_targets() {
        with_moved_target(|dir, stale| {
            let value = trust_show_json_loaded(dir, stale, Ok(None));
            let read = &value["proposed"][0];
            assert_eq!(read["key"], "allow.read");
            assert_eq!(read["approved"], false);
            assert_eq!(
                read["targets"],
                serde_json::json!([{"spelling": "link", "target": dir.join("a")} ])
            );
        });
    }

    #[test]
    fn trust_show_json_uses_one_approval_snapshot() {
        with_moved_target(|dir, _| {
            let loaded = repo_config::load_repo_config(dir).unwrap().unwrap();
            assert!(!failed(trust_accept(
                dir,
                &loaded,
                &["allow.read".to_string()],
                false,
                None
            )));
            let snapshot = trust::load_trust_checked(dir);
            trust::revoke_trust(dir, &trust::PinnedDeny::default()).unwrap();

            let report = trust_show_json_loaded(dir, &loaded, snapshot);
            assert_eq!(report["proposed"][0]["approved"], true);
            assert_eq!(
                report["recorded"]["keys"],
                serde_json::json!(["allow.read"])
            );

            let report = trust_show_json_loaded(dir, &loaded, Err("unreadable".into()));
            assert_eq!(report["proposed"][0]["approved"], false);
            assert_eq!(report["recorded"]["error"], "unreadable");
        });
    }

    #[test]
    fn trust_show_json_preserves_non_utf8_target_bytes() {
        use base64::Engine as _;
        use std::os::unix::ffi::OsStrExt;

        with_moved_target(|dir, _| {
            let proposed = dir.join(std::ffi::OsStr::from_bytes(b"path\xff"));
            let denied = dir.join(std::ffi::OsStr::from_bytes(b"path\xfe"));
            // A dangling link also carries the bytes on volumes that reject
            // creating a directory with a non-UTF-8 name.
            std::fs::remove_file(dir.join("link")).unwrap();
            std::os::unix::fs::symlink(&proposed, dir.join("link")).unwrap();
            std::os::unix::fs::symlink(&denied, dir.join("old-deny")).unwrap();
            let loaded = repo_config::load_repo_config(dir).unwrap().unwrap();
            assert!(!failed(trust_accept(
                dir,
                &loaded,
                &["allow.read".to_string()],
                false,
                None
            )));
            let mut entry = trust::load_trust(dir).unwrap();
            entry.accepted.deny = Some(trust::ApprovedDeny {
                paths: vec!["old-deny".into()],
                env: vec![],
            });
            trust::save_trust(dir, &entry, &trust::PinnedDeny::default()).unwrap();

            let report = trust_show_json(dir);
            let proposal = &report["proposed"][0]["targets"][0];
            let recorded = &report["recorded"]["deny"]["targets"][0];
            assert_eq!(proposal["target"], recorded["target"]);
            assert_eq!(recorded, &report["recorded"]["lapsed_deny"]["targets"][0]);
            for (shown, path) in [(proposal, proposed), (recorded, denied)] {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(shown["target_bytes"].as_str().expect("raw target bytes"))
                    .unwrap();
                assert_eq!(bytes, path.as_os_str().as_bytes());
            }
        });
    }

    /// A deleted or symlinked working-tree file is not the committed file.
    #[test]
    fn missing_or_symlinked_working_file_is_not_committed() {
        let (_g, dir, _) = committed_repo_config("[propose]\nallow_docker = true\n");
        let file = dir.join(".cplt.toml");
        let other = dir.join("other.toml");
        std::fs::copy(&file, &other).unwrap();
        assert_eq!(
            repo_config::repo_config_state(&dir),
            repo_config::RepoConfigState::Committed
        );
        std::fs::remove_file(&file).unwrap();
        let st = repo_config::repo_config_state(&dir);
        assert_eq!(st, repo_config::RepoConfigState::CommittedButMissing);
        assert!(st.explain().unwrap().contains("git restore"));
        assert_eq!(trust_show_json(&dir)["command"], serde_json::Value::Null);
        std::os::unix::fs::symlink(&other, &file).unwrap();
        let st = repo_config::repo_config_state(&dir);
        assert_eq!(st, repo_config::RepoConfigState::CommittedButNotAFile);
        assert!(st.explain().unwrap().contains("symlink"));
        assert_eq!(trust_show_json(&dir)["command"], serde_json::Value::Null);
    }

    fn approval(dir: &Path, keys: &[&str], hash: &str) -> trust::TrustEntry {
        trust::TrustEntry {
            origin: String::new(),
            repo: trust::approved_identity(dir, ""),
            accepted: trust::AcceptedProposals {
                keys: keys.iter().map(|k| (*k).to_string()).collect(),
                content_hash: hash.to_string(),
                ..Default::default()
            },
        }
    }

    /// Every state, and in each the keys `trust_state` calls approved are
    /// exactly the keys the launch gate grants (`trust::granted_keys` of
    /// `trust::verdict`, which is all the gate applies).
    #[test]
    fn trust_state_matches_the_launch_gate() {
        const BODY: &str =
            "[propose]\nallow_localhost_any = true\n[propose.allow]\nports = [5432]\n";
        let (_g, dir, loaded) = committed_repo_config(BODY);
        let hash = trust::proposal_content_hash(&loaded.config.propose);
        let both = ["allow_localhost_any", "allow.ports"];
        let (_g2, other, _) = committed_repo_config(BODY);
        let mut orphan = approval(&other, &both, &hash);
        orphan.repo.git_dir = format!("{}/gone", orphan.repo.git_dir);
        orphan.repo.path = format!("{}/gone", orphan.repo.path);

        let cases: Vec<(&str, Option<trust::TrustEntry>, &str)> = vec![
            ("no entry", None, "pending"),
            ("approved", Some(approval(&dir, &both, &hash)), "approved"),
            (
                "partial",
                Some(approval(&dir, &["allow_localhost_any"], &hash)),
                "pending",
            ),
            // Same keys, other values: the key names still match.
            ("changed", Some(approval(&dir, &both, "0ld")), "changed"),
            // A legacy entry with no hash pins nothing, so it is stale.
            ("legacy", Some(approval(&dir, &both, "")), "changed"),
            ("foreign", Some(approval(&other, &both, &hash)), "foreign"),
            ("foreign orphaned", Some(orphan), "foreign"),
        ];
        for (name, entry, want) in cases {
            let st = trust_state(&dir, &loaded, entry.as_ref());
            assert_eq!(st.state, want, "{name}");
            let granted = trust::granted_keys(
                entry.as_ref(),
                trust::verdict(entry.as_ref(), &dir, &loaded),
                &loaded.config.propose,
                &loaded.dir,
            );
            for (key, approved) in &st.proposed {
                assert_eq!(*approved, granted.iter().any(|g| g == key), "{name}: {key}");
            }
            // Never point at a `trust accept` that would refuse: the one
            // refusal for a non-matching entry is `trust_accept`'s own test.
            if st.command.is_some() {
                let refused = entry.as_ref().is_some_and(|t| {
                    !trust::approved_path_matches(t, &dir) && !trust::approval_is_orphaned(t)
                });
                assert!(
                    !refused,
                    "{name}: command {:?} would be refused",
                    st.command
                );
            }
            assert_eq!(
                st.command.is_some(),
                name != "approved" && name != "foreign",
                "{name}"
            );
        }
    }

    #[test]
    fn trust_state_outlived_and_none() {
        let (_g, dir, loaded) = committed_repo_config("[deny]\nenv = [\"X\"]\n");
        assert_eq!(trust_state(&dir, &loaded, None).state, "none");
        let entry = approval(&dir, &["allow_docker"], "0ld");
        let st = trust_state(&dir, &loaded, Some(&entry));
        assert_eq!(st.state, "outlived");
        assert_eq!(st.command, None);
    }

    /// The launch reads `HEAD:.cplt.toml`; an uncommitted file has no
    /// proposal an approval could pin, so it has no hash either.
    #[test]
    fn trust_show_json_has_no_hash_for_an_uncommitted_file() {
        let (_g, dir) = canonical_tempdir();
        git_in(&dir, &["init", "--quiet"]);
        std::fs::write(dir.join(".cplt.toml"), "[propose]\nallow_docker = true\n").unwrap();
        let v = trust_show_json(&dir);
        assert_eq!(v["state"], "uncommitted", "{v}");
        assert_eq!(v["content_hash"], serde_json::Value::Null, "{v}");
        assert_eq!(v["command"], serde_json::Value::Null, "{v}");
    }

    /// `drifted` is the launch's own drift check (`repo_config_state`): true
    /// only when a committed `.cplt.toml` differs from the working tree.
    /// Approved + drift is covered end to end in `e2e_trust_head_preferred_over_working_tree`.
    #[test]
    fn trust_show_json_drifted() {
        // Pending + drift: the verdict still describes HEAD.
        let (_g, dir, _) = committed_repo_config("[propose]\nallow_docker = true\n");
        let v = trust_show_json(&dir);
        assert_eq!(
            (v["state"].as_str(), &v["drifted"]),
            (Some("pending"), &false.into()),
            "{v}"
        );
        std::fs::write(dir.join(".cplt.toml"), "[propose]\nallow_tmp_exec = true\n").unwrap();
        let v = trust_show_json(&dir);
        assert_eq!(
            (v["state"].as_str(), &v["drifted"]),
            (Some("pending"), &true.into()),
            "{v}"
        );
        assert_eq!(v["proposed"][0]["key"], "allow_docker", "{v}");
        // Deleted from the working tree: the checkout no longer shows what
        // HEAD proposes, so it is drift, and accept refuses it.
        std::fs::remove_file(dir.join(".cplt.toml")).unwrap();
        assert_eq!(trust_show_json(&dir)["drifted"], true);

        // Untracked, then staged but never committed: no HEAD copy to drift from.
        let (_g2, dir) = canonical_tempdir();
        git_in(&dir, &["init", "--quiet"]);
        std::fs::write(dir.join(".cplt.toml"), "[propose]\nallow_docker = true\n").unwrap();
        let v = trust_show_json(&dir);
        assert_eq!(
            (v["state"].as_str(), &v["drifted"]),
            (Some("uncommitted"), &false.into()),
            "{v}"
        );
        git_in(&dir, &["add", ".cplt.toml"]);
        let v = trust_show_json(&dir);
        assert_eq!(
            (v["state"].as_str(), &v["drifted"]),
            (Some("uncommitted"), &false.into()),
            "{v}"
        );
    }

    /// A check git could not do is `null` plus the reason, never `true`.
    #[test]
    fn trust_show_json_says_when_drift_was_not_checked() {
        let (_g, dir, loaded) = committed_repo_config("[propose]\nallow_docker = true\n");
        assert_eq!(
            trust_show_json(&dir)["drift_error"],
            serde_json::Value::Null
        );
        std::fs::write(dir.join(".git/index"), "not an index").unwrap();
        let v = trust_show_json(&dir);
        assert_eq!(v["state"], "pending", "{v}");
        assert_eq!(v["drifted"], serde_json::Value::Null, "{v}");
        assert!(v["drift_error"].as_str().unwrap().contains("index"), "{v}");
        assert_eq!(v["command"], serde_json::Value::Null, "{v}");
        assert!(failed(trust_accept(&dir, &loaded, &[], true, None)));
    }

    #[test]
    fn trust_show_json_without_a_repo_config() {
        let (_g, dir) = canonical_tempdir();
        git_in(&dir, &["init", "--quiet"]);
        let v = trust_show_json(&dir);
        assert_eq!(v["version"], 1);
        assert_eq!(v["state"], "none");
        assert_eq!(v["proposed"], serde_json::json!([]));
        assert_eq!(v["command"], serde_json::Value::Null);
    }

    #[test]
    fn unlinked_child_repos_detects_plain_child_repos_and_ignores_symlinks() {
        let (_g, project) = canonical_tempdir();
        std::fs::create_dir_all(project.join("sak/.git")).unwrap();
        std::fs::create_dir_all(project.join("frontend/.git")).unwrap();

        // When project_dir itself is not a git repo, no nested-repo warning is emitted.
        assert!(unlinked_child_repos(&project, &[]).is_empty());

        // Once project_dir is a git repo, direct child repos are detected.
        std::fs::create_dir_all(project.join(".git")).unwrap();
        let found = unlinked_child_repos(&project, &[]);
        assert_eq!(found, vec![project.join("frontend"), project.join("sak")]);

        // Symlinked child directory or symlinked .git marker is ignored.
        let (_g2, outside) = canonical_tempdir();
        std::fs::create_dir_all(outside.join(".git")).unwrap();
        std::os::unix::fs::symlink(&outside, project.join("symlink-dir")).unwrap();
        std::fs::create_dir_all(project.join("symlink-git")).unwrap();
        std::os::unix::fs::symlink(outside.join(".git"), project.join("symlink-git/.git")).unwrap();
        let found_with_symlinks = unlinked_child_repos(&project, &[]);
        assert_eq!(
            found_with_symlinks,
            vec![project.join("frontend"), project.join("sak")]
        );

        // Naming a child repo in `named_roots` removes it from the unlinked list.
        let remaining = unlinked_child_repos(&project, &[project.join("sak")]);
        assert_eq!(remaining, vec![project.join("frontend")]);
        let msgs = unlinked_child_repos_messages(&project, &[project.join("sak")]);
        assert_eq!(msgs.len(), 1);
        let expected_project = sh_quote(&project.to_string_lossy());
        let expected_child = sh_quote(&project.join("frontend").to_string_lossy());
        let expected_cmd = format!(
            "(cd {expected_project} && cplt config set --local sandbox.repo_dirs {expected_child})"
        );
        let expected_flag = format!("--repo-dir {expected_child}");
        assert!(
            msgs[0].contains(&expected_cmd),
            "expected `{expected_cmd}` in: {}",
            msgs[0]
        );
        assert!(
            msgs[0].contains(&expected_flag),
            "expected `{expected_flag}` in: {}",
            msgs[0]
        );

        // Whether launched from a nested subdirectory of the project or from
        // outside via `--project-dir`, the suggested command cd's to the
        // project root and passes the absolute child path so both work from
        // the caller's shell cwd.
        let subdir = project.join("src/nested");
        std::fs::create_dir_all(&subdir).unwrap();
        let (_g3, outside_cwd) = canonical_tempdir();
        for launch_cwd in [&subdir, &outside_cwd] {
            assert!(
                launch_cwd.exists(),
                "launch context {} must exist",
                launch_cwd.display()
            );
            let ctx_msgs = unlinked_child_repos_messages(&project, &[project.join("sak")]);
            assert_eq!(ctx_msgs, msgs);
        }
    }

    #[test]
    fn unlinked_child_repos_messages_shell_quotes_hostile_directory_names() {
        for raw_name in ["my repo", "$(id)", "it's-a-repo", "evil\x1b[31mrepo"] {
            let (_g, project) = canonical_tempdir();
            std::fs::create_dir_all(project.join(".git")).unwrap();
            let child = project.join(raw_name);
            std::fs::create_dir_all(child.join(".git")).unwrap();
            let msgs = unlinked_child_repos_messages(&project, &[]);
            assert_eq!(msgs.len(), 1, "{raw_name}");
            assert!(
                !msgs[0].chars().any(char::is_control),
                "control characters must be sanitized: {}",
                msgs[0]
            );
            let expected_project = sh_quote(&sanitize_terminal_text(&project.to_string_lossy()));
            let expected_child = sh_quote(&sanitize_terminal_text(&child.to_string_lossy()));
            let expected_cmd = format!(
                "(cd {expected_project} && cplt config set --local sandbox.repo_dirs {expected_child})"
            );
            let expected_flag = format!("--repo-dir {expected_child}");
            assert!(
                msgs[0].contains(&expected_cmd),
                "expected `{expected_cmd}` in: {}",
                msgs[0]
            );
            assert!(
                msgs[0].contains(&expected_flag),
                "expected `{expected_flag}` in: {}",
                msgs[0]
            );
        }
    }

    #[test]
    fn sanitize_repo_dir_name_replaces_control_characters() {
        let p = Path::new("/tmp/evil\x1b[31m\nrepo");
        let sanitized = sanitize_repo_dir_name(p);
        assert!(!sanitized.chars().any(char::is_control));
        assert_eq!(sanitized, "evil\u{fffd}[31m\u{fffd}repo");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn decide_git_gate_emits_unlinked_notice_for_push_u_outside_session_scope() {
        let (_g, outer) = canonical_tempdir();
        let inner = outer.join("child");
        std::fs::create_dir_all(&inner).unwrap();
        git_in(&outer, &["init", "--quiet"]);
        git_in(&inner, &["init", "--quiet"]);

        let real_git = cplt::git::trusted_git().expect("trusted git");
        let facts = gh_proxy::RepoFacts {
            project_dir: outer.to_string_lossy().into_owned(),
            git_common_dir: outer.join(".git").to_string_lossy().into_owned(),
            ..Default::default()
        };

        // Pushing with `-u` targeting the unlinked child repo (`-C child`) must
        // strip `-u` and emit UPSTREAM_UNLINKED_NOTICE instead of promising to
        // record the upstream.
        let args = vec![
            "-C".to_string(),
            inner.to_string_lossy().into_owned(),
            "push".to_string(),
            "-u".to_string(),
            "origin".to_string(),
            "feature-x".to_string(),
        ];
        let effect = decide_git_gate(
            &args,
            config::EnforcementMode::Block,
            false,
            true,
            true,
            &[],
            real_git,
            &facts,
        );
        match effect {
            GateEffect::ExecWithout { notice, args } => {
                assert_eq!(notice, UPSTREAM_UNLINKED_NOTICE);
                assert!(!args.iter().any(|a| a == "-u"));
            }
            other => panic!("expected ExecWithout, got {other:?}"),
        }
    }

    #[test]
    fn tracked_sensitive_files_refuses_fifo_git_config() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".git/refs")).unwrap();
        std::fs::create_dir_all(dir.path().join(".git/objects")).unwrap();
        std::fs::write(dir.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let c = std::ffi::CString::new(
            dir.path()
                .join(".git/config")
                .as_os_str()
                .as_encoded_bytes(),
        )
        .unwrap();
        // SAFETY: valid NUL-terminated path for mkfifo.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0, "mkfifo");

        let p = dir.path().to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(tracked_sensitive_files(&p, true)));
        let found = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("tracked_sensitive_files hung on a planted FIFO");
        assert!(found.is_empty());
    }

    /// Diagnostics git must run hardened: a config in a pointed-to git dir
    /// cannot make `cplt doctor`/`cplt check` run a program.
    #[test]
    #[allow(clippy::disallowed_methods)] // fixture setup on a resolved trusted_git() path
    fn tracked_sensitive_files_ignores_repo_fsmonitor() {
        let (_g, dir) = canonical_tempdir();
        let git = |args: &[&str]| {
            std::process::Command::new(cplt::git::trusted_git().expect("trusted git"))
                .args(args)
                .current_dir(&dir)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .is_ok_and(|o| o.status.success())
        };
        std::fs::write(dir.join(".env"), "x").unwrap();
        assert!(git(&["init", "-q", "-b", "main"]));
        assert!(git(&["add", ".env"]));
        assert!(git(&[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-qm",
            "i"
        ]));
        std::fs::rename(dir.join(".git"), dir.join("gd")).unwrap();
        std::fs::write(dir.join(".git"), "gitdir: gd\n").unwrap();
        let marker = dir.join("MARKER");
        let mut cfg = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join("gd/config"))
            .unwrap();
        std::io::Write::write_all(
            &mut cfg,
            format!("[core]\n\tfsmonitor = touch {}\n", marker.display()).as_bytes(),
        )
        .unwrap();

        let found = tracked_sensitive_files(&dir, true);
        assert!(
            found.iter().any(|f| f == ".env"),
            "git still ran: {found:?}"
        );
        assert!(!marker.exists(), "repo fsmonitor ran on the host");
    }

    /// A repo-local content filter (as Git LFS sets) must not hide tracked
    /// sensitive files from doctor/check: plain `ls-files` runs no filter.
    #[test]
    #[allow(clippy::disallowed_methods)] // fixture setup on a resolved trusted_git() path
    fn tracked_sensitive_files_works_with_a_local_content_filter() {
        let (_g, dir) = canonical_tempdir();
        let git = |args: &[&str]| {
            std::process::Command::new(cplt::git::trusted_git().expect("trusted git"))
                .args(args)
                .current_dir(&dir)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .is_ok_and(|o| o.status.success())
        };
        std::fs::write(dir.join(".env"), "x").unwrap();
        assert!(git(&["init", "-q", "-b", "main"]));
        assert!(git(&["add", ".env"]));
        assert!(git(&[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-qm",
            "i"
        ]));
        assert!(git(&["config", "filter.lfs.clean", "git-lfs clean -- %f"]));

        let found = tracked_sensitive_files(&dir, true);
        assert!(found.iter().any(|f| f == ".env"), "{found:?}");
    }

    /// #1012: launch only stats `../<name>/.git`, so when `sibling_checkout`
    /// returns `None` (e.g. a renamed clone) it must not claim the repo is
    /// missing with "Clone it".
    #[test]
    fn unlinked_proposed_repos_messages_hints_trust_show_without_sibling() {
        let (_g, parent) = canonical_tempdir();
        let project = parent.join("app");
        std::fs::create_dir_all(&project).unwrap();
        git_in(&project, &["init", "--quiet"]);
        std::fs::write(
            project.join(".cplt.toml"),
            "[propose]\nrepos = [\"navikt/lib-one\"]\n",
        )
        .unwrap();
        git_in(&project, &["add", ".cplt.toml"]);
        git_in(
            &project,
            &["-c", "commit.gpgSign=false", "commit", "-qm", "init"],
        );
        let loaded = repo_config::load_repo_config(&project).unwrap().unwrap();
        let hash = trust::proposal_content_hash(&loaded.config.propose);
        let entry = approval(&project, &["repos"], &hash);
        let verdict = trust::verdict(Some(&entry), &project, &loaded);
        let unlinked = vec!["navikt/lib-one".to_string()];

        // Unapproved: silent.
        let unapproved_verdict = trust::verdict(None, &project, &loaded);
        assert!(
            unlinked_proposed_repos_messages(
                &project,
                &unlinked,
                None,
                unapproved_verdict,
                &loaded.config.propose,
            )
            .is_empty()
        );

        // Renamed sibling on disk: launch does not spawn git, so it points
        // to `cplt trust show` / `cplt trust accept repos` without "Clone it".
        let renamed = parent.join("lib-one-renamed");
        std::fs::create_dir_all(renamed.join(".git")).unwrap();
        let msgs = unlinked_proposed_repos_messages(
            &project,
            &unlinked,
            Some(&entry),
            verdict,
            &loaded.config.propose,
        );
        assert_eq!(msgs.len(), 1);
        assert_eq!(
            msgs[0],
            "navikt/lib-one is proposed by .cplt.toml but not linked. Run `cplt trust show` \
             to check, or `cplt trust accept repos` to link or clone it"
        );
        assert!(!msgs[0].contains("Clone it"), "{}", msgs[0]);

        // Matching sibling name on disk: still reports the path directly.
        let exact = parent.join("lib-one");
        std::fs::create_dir_all(exact.join(".git")).unwrap();
        let msgs = unlinked_proposed_repos_messages(
            &project,
            &unlinked,
            Some(&entry),
            verdict,
            &loaded.config.propose,
        );
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0].contains("navikt/lib-one found at "), "{}", msgs[0]);
        assert!(
            msgs[0].contains("Link it: cplt trust accept repos"),
            "{}",
            msgs[0]
        );
    }

    #[test]
    fn lapsed_approval_notice_distinguishes_legacy_and_per_key_entries() {
        assert!(lapsed_approval_notice(None, &["allow.read"]).is_none());

        let pre_pinning = trust::TrustEntry::default();
        let msg = lapsed_approval_notice(Some(&pre_pinning), &[]).unwrap();
        assert!(msg.contains("predates value pinning"), "{msg}");

        let mut whole_hash = trust::TrustEntry::default();
        whole_hash.accepted.content_hash = "abc".into();
        assert!(lapsed_approval_notice(Some(&whole_hash), &[]).is_none());
        let msg =
            lapsed_approval_notice(Some(&whole_hash), &["allow_jvm_attach", "repos"]).unwrap();
        assert!(msg.contains("predates per-key value pinning"), "{msg}");
        assert!(!msg.contains("changed or were removed"), "{msg}");
        assert!(msg.contains("allow_jvm_attach, repos"), "{msg}");

        let mut per_key = whole_hash;
        per_key
            .accepted
            .key_hashes
            .insert("allow.read".into(), "def".into());
        assert!(lapsed_approval_notice(Some(&per_key), &[]).is_none());
        let msg = lapsed_approval_notice(Some(&per_key), &["allow.read"]).unwrap();
        assert!(msg.contains("changed or were removed"), "{msg}");
        assert!(msg.contains("allow.read"), "{msg}");
    }

    #[test]
    fn sh_quote_terminal_encodes_control_chars_and_roundtrips() {
        assert_eq!(sh_quote_terminal("/tmp/my repo"), "'/tmp/my repo'");
        assert_eq!(sh_quote_terminal("/tmp/it's"), "'/tmp/it'\\''s'");

        let evil = "/tmp/bad\nSPOOF\x1b[31m\r\t'\\dir";
        let quoted = sh_quote_terminal(evil);
        assert!(
            quoted.starts_with("$'") && quoted.ends_with('\''),
            "{quoted}"
        );
        assert!(!quoted.chars().any(is_terminal_unsafe_char), "{quoted}");
        assert_eq!(quoted, r"$'/tmp/bad\nSPOOF\x1b[31m\r\t\'\\dir'");

        #[allow(clippy::disallowed_methods)] // test fixture: verify POSIX/bash $'...' round-trip
        let out = std::process::Command::new("/bin/bash")
            .args(["-c", &format!("printf '%s' {quoted}")])
            .output()
            .expect("bash runs");
        assert!(out.status.success(), "{out:?}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), evil);
    }
}
