//! Config key metadata registry (names, types, docs).

use super::error::ConfigError;
use super::types::{CliFlags, Config, FeatureToggle, PresetBaseline, Resolved};
use super::validation::suggest_key;

// ── Config key registry (for get/set) ────────────────────────────────

/// The type of a config value, used for parsing and display.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub enum ConfigValueType {
    Bool,
    U16,
    U64,
    Str,
    U16Array,
    StrArray,
    /// Array of TOML tables (e.g. `[[git_guard.allow_push]]`).
    ArrayOfTables,
}

impl ConfigValueType {
    pub fn is_array(self) -> bool {
        matches!(self, Self::U16Array | Self::StrArray | Self::ArrayOfTables)
    }
}

/// Metadata about a single config key.
#[derive(Debug, Clone)]
pub struct ConfigKeyInfo {
    pub section: &'static str,
    pub key: &'static str,
    pub value_type: ConfigValueType,
    pub dangerous: bool,
    /// Default value as displayed to the user.
    pub default_display: &'static str,
    /// Human-readable description of what this key does.
    pub description: &'static str,
}

/// All known config keys with their metadata.
pub(super) const CONFIG_KEYS: &[ConfigKeyInfo] = &[
    // [proxy]
    ConfigKeyInfo {
        section: "proxy",
        key: "enabled",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "true",
        description: "Enable the CONNECT proxy for outbound HTTPS traffic logging and domain filtering.",
    },
    ConfigKeyInfo {
        section: "proxy",
        key: "forced",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "Force all egress through the proxy: make the proxy mandatory and restrict kernel-level egress to the proxy port only (no direct *:443). Fails closed if the proxy cannot start.",
    },
    ConfigKeyInfo {
        section: "proxy",
        key: "deny_dns",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "macOS, with proxy.forced only: deny the agent the system resolver (the mDNSResponder socket and its Mach services), so names are looked up only by the proxy and a DNS query cannot carry data out. Tools that resolve a name before using the proxy stop working; see docs/known-impacts.md. No effect on Linux.",
    },
    ConfigKeyInfo {
        section: "proxy",
        key: "netns",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "Linux with Bubblewrap only: run the agent in its own network namespace. The only way out is the cplt proxy, so direct TCP, UDP and DNS are blocked by the kernel. Needs the proxy and the scratch dir; refuses the launch if the namespace cannot be set up. allow.localhost and allow_localhost_any have no effect under it, since host loopback is out of reach. No effect on macOS.",
    },
    ConfigKeyInfo {
        section: "proxy",
        key: "inject_github_token",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "Give the agent a placeholder GitHub token; the proxy puts the real one back for GitHub hosts only (TLS terminated with a per-session CA). Refuses the launch if setup fails. `cplt config init` writes it as true; without the key it is off.",
    },
    ConfigKeyInfo {
        section: "proxy",
        key: "port",
        value_type: ConfigValueType::U16,
        dangerous: false,
        default_display: "0",
        description: "Local port for the CONNECT proxy listener.",
    },
    ConfigKeyInfo {
        section: "proxy",
        key: "blocked_domains",
        value_type: ConfigValueType::Str,
        dangerous: false,
        default_display: "",
        description: "Path to a file listing domains to block through the proxy (one per line).",
    },
    ConfigKeyInfo {
        section: "proxy",
        key: "allowed_domains",
        value_type: ConfigValueType::Str,
        dangerous: false,
        default_display: "",
        description: "Path to a file listing the only domains allowed through the proxy (allowlist mode).",
    },
    ConfigKeyInfo {
        section: "proxy",
        key: "default_allowlist",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "Fail-closed networking (opt-in): restrict egress to the agent's built-in default allowlist (e.g. GitHub Copilot infrastructure + package registries) merged with allowed_domains; block all other domains. Override for one run with --allow-all-domains.",
    },
    ConfigKeyInfo {
        section: "proxy",
        key: "log_file",
        value_type: ConfigValueType::Str,
        dangerous: false,
        default_display: "",
        description: "Path to write proxy connection logs (CONNECT requests and outcomes).",
    },
    ConfigKeyInfo {
        section: "proxy",
        key: "log_level",
        value_type: ConfigValueType::Str,
        dangerous: false,
        default_display: "none",
        description: "Stderr verbosity for proxy events: \"none\" (silent), \"error\" (DNS/connect failures), \"blocked\" (errors + blocked connections), \"all\" (everything including CONNECTED). With an allowlist, an unset level shows blocked connections; an explicit \"none\" stays silent. The separate log_file records everything.",
    },
    ConfigKeyInfo {
        section: "proxy",
        key: "timeout",
        value_type: ConfigValueType::U64,
        dangerous: false,
        default_display: "60",
        description: "Timeout in seconds for proxy request/header reads. Established tunnels may idle up to 1h.",
    },
    ConfigKeyInfo {
        section: "proxy",
        key: "upstream",
        value_type: ConfigValueType::Str,
        dangerous: false,
        default_display: "",
        description: "Upstream (corporate) proxy URL to forward CONNECT tunnels through, e.g. \"http://corporate-proxy.example.com:8080\". cplt still enforces all domain filtering, logging, and port checks before forwarding. Optional basic-auth userinfo is supported; only the http scheme is supported.",
    },
    ConfigKeyInfo {
        section: "proxy",
        key: "upstream_no_proxy",
        value_type: ConfigValueType::StrArray,
        dangerous: false,
        default_display: "[]",
        description: "Hosts that BYPASS the upstream proxy and are connected to directly (like NO_PROXY). Only meaningful with proxy.upstream. Suffix matching: \"example.com\" covers all subdomains; CIDR/IP ranges are NOT honored. Merged additively with the ambient NO_PROXY/no_proxy environment. All of cplt's domain/port/SSRF filtering still applies, so an internal host that resolves to a private IP is BLOCKED (403) unless you ALSO add it to proxy.allow_private_domains.",
    },
    ConfigKeyInfo {
        section: "proxy",
        key: "allow_private_domains",
        value_type: ConfigValueType::StrArray,
        dangerous: false,
        default_display: "[]",
        description: "Domains allowed to resolve to private/internal IPs (opt-in DNS-rebinding bypass). Use for corporate intranet services. Suffix matching: \"intern.nav.no\" covers all subdomains.",
    },
    // [allow]
    ConfigKeyInfo {
        section: "allow",
        key: "read",
        value_type: ConfigValueType::StrArray,
        dangerous: false,
        default_display: "[]",
        description: "Extra directories to allow read access (e.g., shared libraries outside the project).",
    },
    ConfigKeyInfo {
        section: "allow",
        key: "write",
        value_type: ConfigValueType::StrArray,
        dangerous: false,
        default_display: "[]",
        description: "Extra directories to allow write access (use sparingly, the project dir is already writable).",
    },
    ConfigKeyInfo {
        section: "allow",
        key: "exec",
        value_type: ConfigValueType::StrArray,
        dangerous: true,
        default_display: "[]",
        description: "\u{26a0}\u{fe0f}  DANGEROUS: Trees the agent may execute binaries from (e.g. a relocated Homebrew prefix). Read + execute, never write. Refused for an unsafe root (/, /tmp, $HOME and its parents, the platform system dirs) and for any tree that overlaps a writable one \u{2014} writable + executable is a binary-drop path.",
    },
    ConfigKeyInfo {
        section: "allow",
        key: "socket",
        value_type: ConfigValueType::StrArray,
        dangerous: false,
        default_display: "[]",
        description: "Unix socket paths to allow access to.",
    },
    ConfigKeyInfo {
        section: "allow",
        key: "domains",
        value_type: ConfigValueType::StrArray,
        dangerous: false,
        default_display: "[]",
        description: "Domains to add to the proxy allowlist. Adds to an allowlist already in force; does not turn one on.",
    },
    ConfigKeyInfo {
        section: "allow",
        key: "ports",
        value_type: ConfigValueType::U16Array,
        dangerous: false,
        default_display: "[]",
        description: "Additional outbound ports to allow (443 is always allowed).",
    },
    ConfigKeyInfo {
        section: "allow",
        key: "localhost",
        value_type: ConfigValueType::U16Array,
        dangerous: false,
        default_display: "[]",
        description: "Specific localhost ports to allow outbound connections to (e.g., local dev servers).",
    },
    // [deny]
    ConfigKeyInfo {
        section: "deny",
        key: "paths",
        value_type: ConfigValueType::StrArray,
        dangerous: false,
        default_display: "[]",
        description: "Extra paths to deny access to (overrides project-dir allows for sensitive subdirs). Each entry is one literal path: globs such as `**/*.pem` are not expanded.",
    },
    ConfigKeyInfo {
        section: "deny",
        key: "env",
        value_type: ConfigValueType::StrArray,
        dangerous: false,
        default_display: "[]",
        description: "Environment variables to strip from the sandbox (repo-local only: tightens env filtering).",
    },
    // [sandbox]
    ConfigKeyInfo {
        section: "sandbox",
        key: "agent",
        value_type: ConfigValueType::Str,
        dangerous: false,
        default_display: "",
        description: "Preferred AI coding agent (copilot, opencode, antigravity, pi, claude, goose, dsh, shell). Auto-detected from PATH if not set.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "preset",
        value_type: ConfigValueType::Str,
        dangerous: false,
        default_display: "standard",
        description: "Security posture baseline: \"standard\" (the default: both guards on in block mode, the git guard scoped to the default branch), \"strict\" (all toggles off, every push blocked, proxy.forced and proxy.default_allowlist on), \"permissive\" or \"full-trust\" (both guards off, sandbox toggles loosened). Individual keys/flags override it.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "validate",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "true",
        description: "Validate the sandbox profile with sandbox-exec before launching Copilot.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "github_mcp_proxy",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "true",
        description: "OpenCode v2: route a GitHub MCP entry through a host-side read-only proxy holding the gh login.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "mcp_broker",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "true",
        description: "Run the local MCP servers that have a broker spec in ~/.config/cplt/mcp/ (written by nav-pilot) on the host, behind cplt's tool policy, instead of inside the sandbox. macOS, and Linux under Bubblewrap. Turn one off for a run with --no-mcp-broker <id>.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "strip_otlp_vendor_auth",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "Also strip x-honeycomb-team, api-key, x-api-key and dd-api-key from OTEL_EXPORTER_OTLP_*HEADERS, like Authorization. --pass-env keeps the raw value. Written as true by `cplt config init`.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "brief",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "Write the per-session agent-facing sandbox brief (CPLT_BRIEF.md) to the scratch dir and point Copilot, OpenCode and Claude Code at it. On in configs written by `cplt config init`.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "agents_md",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "EXPERIMENTAL: Also inject the managed cplt sandbox block into the project's AGENTS.md on launch (writes into the repo). Requires sandbox.brief. Unstable — may change or be removed in a future release.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "allow_env_files",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "Allow Copilot to read .env, .pem, .key files in the project directory.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "allow_localhost_any",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "Allow outbound connections to any localhost port (for local dev servers).",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "pass_env",
        value_type: ConfigValueType::StrArray,
        dangerous: false,
        default_display: "[]",
        description: "Extra environment variables to pass through to the sandbox (exact names).",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "repo_dirs",
        value_type: ConfigValueType::StrArray,
        dangerous: false,
        default_display: "[]",
        description: "Additional repositories this project spans (local config only: cplt config set --local). Relative paths are resolved when set; stored absolute and re-validated on every launch.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "inherit_env",
        value_type: ConfigValueType::Bool,
        dangerous: true,
        default_display: "false",
        description: "⚠️  DANGEROUS: Pass ALL environment variables instead of the safe allowlist. May leak secrets.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "allow_lifecycle_scripts",
        value_type: ConfigValueType::Bool,
        dangerous: true,
        default_display: "false",
        description: "Allow npm/yarn/pnpm lifecycle scripts (postinstall, prepare, etc.) to run.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "allow_gpg_signing",
        value_type: ConfigValueType::Bool,
        dangerous: true,
        default_display: "false",
        description: "⚠️  DANGEROUS: Allow GPG commit/tag signing. Exposes the GPG agent socket for signature requests. Private keys stay protected.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "allow_tmp_exec",
        value_type: ConfigValueType::Bool,
        dangerous: true,
        default_display: "false",
        description: "⚠️  DANGEROUS: Allow executing binaries from /tmp and /var/folders. Weakens code-exec isolation.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "scratch_dir",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "true",
        description: "Create a per-session scratch directory and redirect TMPDIR into it.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "audit",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "true",
        description: "Print the post-session project-change and network audit reports (net file changes vs a pinned baseline commit). Suppressed by quiet.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "use_bubblewrap",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "auto-detect",
        description: "Linux only: wrap the sandbox in Bubblewrap namespaces (PID/IPC/UTS/cgroup/user + private /tmp) for defense-in-depth. Unset = auto-detect with fallback to Landlock-only.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "quiet",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "Hide the startup configuration summary (sandbox rules, network, env info) and the exit audit. Without sandbox.yes, cplt asks for confirmation every launch, since the summary is hidden.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "yes",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "Skip the confirmation prompt at startup (equivalent to --yes).",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "deny_clipboard",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "true",
        description: "Deny the macOS clipboard (com.apple.pasteboard) to the agent, so `pbpaste` cannot read whatever was last copied. Override for one run with --allow-clipboard. No effect on Linux.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "allow_jvm_attach",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "Allow JVM Attach API unix sockets for ByteBuddy/MockK/Mockito inline mocking.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "allow_msbuild",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "Allow MSBuild worker-node unix sockets for `dotnet build` (not the persistent MSBuild Server).",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "gradle_init",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "Install a cplt-managed Gradle init script in the Gradle user home ($GRADLE_USER_HOME/init.d/ or ~/.gradle/init.d/cplt-sandbox.gradle) that applies the preferIPv4Stack workaround inside the sandbox. Inert outside sandbox builds.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "deny_nested_git",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "macOS only: refuse to create a .git file, directory or symlink anywhere below a writable root, so a session cannot plant a repository whose config runs on the host (#576). Breaks `git worktree add` and fixtures that create a .git inside the project. No effect on Linux, where the session-end check is the only cover.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "readonly_host_tool_paths",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "Keep tool downloads and settings that the host runs later read-only in the sandbox: ~/.gradle/wrapper, ~/.m2/wrapper, ~/.konan, ~/.cache/pre-commit, ~/.dotnet/tools, ~/.nuget/NuGet and ~/.nuget/plugins. A sandboxed ./gradlew or ./mvnw can then not download what is missing, and pre-commit hooks fail inside the sandbox: run the command once outside cplt. The last four need Bubblewrap on Linux.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "refuse_unenforced",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "Linux only: refuse to launch when a deny.paths / --deny-path entry cannot be enforced (no usable bubblewrap, or a path under /proc, /dev, /sys or /tmp), or when Landlock is below ABI v4 and no proxy is configured. A deny path that does not exist only warns. On in new configs; without the key cplt warns and launches. Set it to false to launch with the warning (#386).",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "refuse_cache_exec_links",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "Linux only: refuse to launch when an allow_cache_exec entry reaches its directory through a symlink inside ~/.cache, instead of granting the link's target with a warning. The agent can write ~/.cache, so it can plant or re-point such a link for the next launch. A symlinked ~/.cache itself is not affected.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "strict_macos_reads",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "macOS only: optional stricter macOS read scope. Preference reads are limited to the global, Security and CFNetwork domains, so other applications' settings are not readable. /private/var/folders is narrowed to this user's temp (T) and cache (C) dirs. The personal-app cache denies under ~/Library/Caches stay in force under a broader allow.read or allow.write, and a grant naming such a cache is refused. A tool that reads another app's preference domain sees it as unset. No effect on Linux.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "deny_key_files_by_extension",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "macOS only: inside the project and every granted tree (--repo-dir, allow.write, allow.read), deny .pem, .key, .p12, .pfx, .jks, .p8, .ppk and .keystore files by extension (server.pem, tls.key), not only files named exactly .pem. Breaks anything there that reads a key or certificate: a local HTTPS dev server, key fixtures in tests, a project virtualenv's certifi/cacert.pem (pip and requests fail TLS), and system CA bundles if a grant covers /etc or /opt/homebrew. No effect on Linux.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "protect_pnpm_config",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "Keep pnpm's global config dir (~/.config/pnpm, or $XDG_CONFIG_HOME/pnpm) read-only and deny its token files, auth.ini (pnpm 11+) and rc (pnpm 10 and older). Breaks pnpm installs from a private registry whose token is only in those files, and `pnpm config set --global` / `pnpm login` inside the sandbox. config.yaml stays readable. Re-allow a token file with allow.read.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "refuse_invalid_repo_config",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "Refuse to launch when a repository's .cplt.toml cannot be loaded or has a [deny] key this cplt does not recognize, naming the problem, instead of warning and launching without those [deny] rules. Covers the launch repository and every named repository. Catches broken files, not an adversarial session.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "skip_untrusted_opencode_config",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "OpenCode only: in a repository whose .cplt.toml has no current `cplt trust` approval, set OPENCODE_DISABLE_PROJECT_CONFIG, so OpenCode skips the repository's opencode.json(c), .opencode directories (plugins, agents, commands), skills and project AGENTS.md. Your global OpenCode config still loads (on OpenCode 1.x, global skills in ~/.claude/skills and ~/.agents/skills do not). An approved repository keeps today's behaviour.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "deny_copilot_dir_exec",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "Linux only: stop granting execute on ~/.copilot, so the writable directory Copilot keeps its config in is not also a place to run a dropped binary from (#324). Copilot runs its bundled tools from ~/.cache/copilot/pkg. Breaks a plugin, MCP server, LSP server or hook launched as a program stored under ~/.copilot. No effect on macOS, where the launch warns instead.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "mask_missing_deny_paths",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false (true in new configs)",
        description: "Linux only: when an agent's host-persistence directory (for example ~/.copilot/agents/ or Pi's extensions/) does not exist at launch, mount an empty read-only directory there, so the agent cannot create it for a later host session to load. The agent sees an empty directory instead of a missing one. No effect on macOS, which denies the path whether or not it exists.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "allow_copilot_host_persistence",
        value_type: ConfigValueType::Bool,
        dangerous: true,
        default_display: "true (false in new configs)",
        description: "Copilot only: keep ~/.copilot/agents/ and ~/.copilot/permissions-config.json writable inside the sandbox. A custom agent there can start an MCP server command when a later host session selects it, and saved tool approvals skip prompts in later host sessions (#906). Set false to deny both writes: saving a tool approval inside cplt then fails for that session, and you add custom agents from a host shell.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "allow_docker",
        value_type: ConfigValueType::Bool,
        dangerous: true,
        default_display: "false",
        description: "⚠️  DANGEROUS: Allow Docker/Colima/OrbStack access. Exposes daemon socket and ~/.docker config. Container mounts bypass sandbox.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "allow_rootless_docker",
        value_type: ConfigValueType::Bool,
        dangerous: true,
        default_display: "false",
        description: "⚠️  DANGEROUS: Linux only. Allow the rootless Docker/Podman sockets under $XDG_RUNTIME_DIR, keep the rootful ones masked. A rootless container runs as you, outside the sandbox. No ~/.docker grant. allow_docker wins if both are set. No effect on macOS.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "allow_cache_exec",
        value_type: ConfigValueType::StrArray,
        dangerous: false,
        default_display: "[]",
        description: "~/Library/Caches subdirs to allow exec from (e.g. [\"ms-playwright\"] for Playwright browsers).",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "allow_cache_exec_any",
        value_type: ConfigValueType::Bool,
        dangerous: true,
        default_display: "false",
        description: "⚠️  DANGEROUS: Allow exec from ALL ~/Library/Caches subdirs. Prefer allow_cache_exec with specific subdirs.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "allow_browser",
        value_type: ConfigValueType::Bool,
        dangerous: true,
        default_display: "false",
        description: "⚠️  DANGEROUS: Launch Services grant for OAuth code flows. Lets the agent launch ANY application outside the sandbox, via launchd. Cannot be scoped. No effect on Linux.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "keychain_substitute",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "true for Copilot and Claude, false for other agents",
        description: "Drop the macOS Keychain grant when the agent has a credential it can reach without it (Copilot uses `gh auth token`, Claude uses CLAUDE_CODE_OAUTH_TOKEN; both keep the grant without one). On Linux, for Copilot, reads Copilot's Secret Service login with `secret-tool` and passes it as COPILOT_GITHUB_TOKEN.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "allow_build_credentials",
        value_type: ConfigValueType::Bool,
        dangerous: true,
        default_display: "false",
        description: "\u{26a0}\u{fe0f}  DANGEROUS: Let the agent read ~/.npmrc, ~/.gradle/gradle.properties and ~/.m2/settings.xml (the files only; read-only on macOS; on Linux the Maven and Gradle files are readable either way, not writable). Exposes every registry token in them, not only the one the project uses.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "allow_git_worktrees",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "Grant read, write and execute on a cplt-owned directory for this repository's sub-agent worktrees (~/.cplt-worktrees/<id>, exported as CPLT_WORKTREE_ROOT). When CPLT_WORKTREE_SOCKET is set, create worktrees with `cplt worktree add <name> <ref>` under the session read policy; protected files must match the launch checkout and HEAD. An unavailable broker warns without removing the managed root. Worktrees and branches persist after the session. macOS and Linux; Linux needs Bubblewrap, which makes each worktree's .git pointer, admin links and protected files read-only, see SECURITY.md. User config only; .cplt.toml cannot propose it.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "allow_git_config_write",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "true",
        description: "Linux: let the agent write .git/config, so in-session `git config` and `git remote` work. A written .git/config can set core.hooksPath or core.fsmonitor, which run unsandboxed on your next git command. New configs set it to false: .git/config is then bound read-only, and the launch refuses without bubblewrap. Unset keeps it writable. macOS always denies the write. User config only.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "worktree_walk_max_dirs",
        value_type: ConfigValueType::U64,
        dangerous: false,
        default_display: "100000",
        description: "With allow_git_worktrees on: how many directories the check of the worktree root visits at launch and session end. Past it the launch refuses to start, since a .git beyond it would go unseen. Raise it for large dependency trees.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "gh_proxy",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "DEPRECATED: use [gh_guard] section instead. Enables gh CLI proxy.",
    },
    ConfigKeyInfo {
        section: "sandbox",
        key: "git_push_prevention",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "false",
        description: "DEPRECATED: use [git_guard] section instead. Enables git push prevention.",
    },
    // [gh_guard]
    ConfigKeyInfo {
        section: "gh_guard",
        key: "enabled",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "true",
        description: "Enable gh CLI proxy that blocks destructive GitHub operations (delete repo, merge PR, etc.).",
    },
    ConfigKeyInfo {
        section: "gh_guard",
        key: "mode",
        value_type: ConfigValueType::Str,
        dangerous: false,
        default_display: "block",
        description: "Enforcement mode: \"block\" (deny and exit), \"warn\" (print warning, allow), or \"audit\" (silent log).",
    },
    ConfigKeyInfo {
        section: "gh_guard",
        key: "scope_check",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "true",
        description: "Enforce same-repo check. Blocks operations targeting other repositories via the -R flag.",
    },
    ConfigKeyInfo {
        section: "gh_guard",
        key: "block_auth_token",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "true",
        description: "Block 'gh auth token' command to prevent credential exfiltration.",
    },
    ConfigKeyInfo {
        section: "gh_guard",
        key: "inject_token",
        value_type: ConfigValueType::Bool,
        // `config set` already refuses this without `--force` (see
        // `security_confirmation`), so leaving it unmarked here meant the tool
        // demanded a force-confirm to enable it and then displayed it as
        // unremarkable. A user hit exactly that and asked why.
        dangerous: true,
        default_display: "false",
        description: "DEPRECATED: no effect on macOS, where gh gets its token from the gh guard, Copilot from sandbox.keychain_substitute. Linux native credential access depends on the backend and agent version; use explicit environment handover when needed. On Linux, injects the gh token into Copilot's environment. Requires gh_guard.enabled and sandbox.scratch_dir.",
    },
    ConfigKeyInfo {
        section: "gh_guard",
        key: "unknown_command",
        value_type: ConfigValueType::Str,
        dangerous: false,
        default_display: "block",
        description: "Policy for commands not in the classification table: \"block\" (default-deny) or \"allow\" (permissive).",
    },
    ConfigKeyInfo {
        section: "gh_guard",
        key: "allow_api_write",
        value_type: ConfigValueType::Bool,
        // Same disagreement, same fix.
        dangerous: true,
        default_display: "false",
        description: "Allow 'gh api' write operations (POST/PATCH/PUT and input flags). Writes are scope-checked to the current repo. Does not affect `gh api graphql`.",
    },
    ConfigKeyInfo {
        section: "gh_guard",
        key: "allow_pr_merge",
        value_type: ConfigValueType::Bool,
        dangerous: true,
        default_display: "false",
        description: "Allow 'gh pr merge' of the account's own PRs, in scope, into a branch where an active ruleset the account cannot bypass requires an approving review that a new push dismisses. '--admin' is always refused.",
    },
    ConfigKeyInfo {
        section: "gh_guard",
        key: "hosts",
        value_type: ConfigValueType::StrArray,
        dangerous: false,
        default_display: "[\"github.com\"]",
        description: "GitHub hostnames whose remotes the gh guard scopes, e.g. [\"github.com\", \"example.ghe.com\"]. Bare hostnames only. Global config only. The host must also be reachable through the proxy (allowed_domains under strict networking); cplt does not add it.",
    },
    ConfigKeyInfo {
        section: "gh_guard",
        key: "allow_extensions",
        value_type: ConfigValueType::StrArray,
        dangerous: true,
        default_display: "[]",
        description: "gh extensions the gh guard lets run, by the word after 'gh' (e.g. [\"dash\"] for gh dash). Any other word that is not a gh built-in is refused, since it may be an alias. A listed extension runs with the gh token. Global config only.",
    },
    // [git_guard]
    ConfigKeyInfo {
        section: "git_guard",
        key: "enabled",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "true",
        description: "Intercept git push, request-pull and send-pack. What happens to an intercepted command is `mode`: block (default) refuses it, warn prints and runs it.",
    },
    ConfigKeyInfo {
        section: "git_guard",
        key: "mode",
        value_type: ConfigValueType::Str,
        dangerous: false,
        default_display: "block",
        description: "Enforcement mode: \"block\" (default: deny and exit), \"warn\" (print warning, allow), or \"audit\" (silent log).",
    },
    ConfigKeyInfo {
        section: "git_guard",
        key: "prevent_push",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "true",
        description: "Treat git push, request-pull and send-pack as violations. `mode` decides what a violation costs.",
    },
    ConfigKeyInfo {
        section: "git_guard",
        key: "prevent_force_push",
        value_type: ConfigValueType::Bool,
        dangerous: false,
        default_display: "true",
        description: "Block force push (only meaningful when prevent_push is false).",
    },
    ConfigKeyInfo {
        section: "git_guard",
        key: "protect_default_branch_only",
        value_type: ConfigValueType::Bool,
        // Not dangerous since #386: it is the shipped default outside `strict`,
        // and a key that is on by default cannot also be the key that demands
        // --force to turn on. The value that tightens the guard here is `false`.
        dangerous: false,
        default_display: "true",
        description: "Only block pushes to the default branch (main/master), the default outside --preset strict. Set false to block every push.",
    },
    ConfigKeyInfo {
        section: "git_guard",
        key: "allow_push",
        value_type: ConfigValueType::ArrayOfTables,
        dangerous: true,
        default_display: "[]",
        description: "Structured push exceptions. Each entry specifies remote/branches/force conditions under which push is allowed.",
    },
    // [shell]
    ConfigKeyInfo {
        section: "shell",
        key: "skip",
        value_type: ConfigValueType::StrArray,
        dangerous: false,
        default_display: "[]",
        description: "Agents the PATH shim sync leaves out (e.g. [\"goose\"] when your goose is pressly/goose, the migration tool). Only matters after `cplt --shell-install --shims`.",
    },
];

/// The only layer that can set this key, when it is not settable everywhere.
///
/// One rule, two readers: `config set` refuses the wrong layer with it, and
/// `config explain` builds its `Set:` line from it. They disagreed — `explain`
/// printed `cplt config set sandbox.repo_dirs <value>` for a key whose only
/// outcome globally is a refusal, contradicting its own description two lines
/// above (#438). Generated from the key rather than special-cased, so a new
/// layer-restricted key cannot print advice that cannot work.
#[must_use]
pub fn layer_only_flag(key_info: &ConfigKeyInfo) -> Option<&'static str> {
    match (key_info.section, key_info.key) {
        // A repository list in the global config would attach to every session.
        ("sandbox", "repo_dirs") => Some("--local"),
        // Not in the global file's schema at all; it lives in `.cplt.toml`.
        ("deny", "env") => Some("--repo"),
        _ => None,
    }
}

/// Sections removed from the registry, with the message shown when one is
/// still named — by `cplt config set/get` or by a config file left on disk.
///
/// A key with no consumer must not be quietly accepted (AGENTS.md, "No silent
/// grants"), and once removed it must not degrade into a bare "unknown key"
/// either: someone who set it believed it did something, and the message is
/// the only place that can say otherwise.
pub(super) const REMOVED_SECTIONS: &[(&str, &str)] = &[(
    "audit",
    "the [audit] section was removed: nothing ever read it, so setting it only \
     looked like it turned auditing on (issue #309). Nothing replaces it yet. \
     Two working keys are often what people wanted: 'sandbox.audit' (the \
     post-session project-change report, on by default) and 'proxy.log_file' \
     (one line per proxied CONNECT). Delete the [audit] section from your config",
)];

/// The removal message for a section, if it was removed.
pub(super) fn removed_section(section: &str) -> Option<&'static str> {
    REMOVED_SECTIONS
        .iter()
        .find(|(name, _)| *name == section)
        .map(|(_, message)| *message)
}

/// Returns all registered config keys. Used by tests to ensure every key is
/// covered by `config show` output and other config commands.
pub fn all_config_keys() -> &'static [ConfigKeyInfo] {
    CONFIG_KEYS
}

/// Look up a config key by "section.key" dotted notation.
pub fn lookup_key(dotted: &str) -> Result<&'static ConfigKeyInfo, ConfigError> {
    let (section, key) = dotted.split_once('.').ok_or_else(|| {
        ConfigError::Validation(format!(
            "invalid key format '{dotted}': expected section.key (e.g., sandbox.quiet)"
        ))
    })?;

    if let Some(message) = removed_section(section) {
        return Err(ConfigError::Validation(message.to_string()));
    }

    CONFIG_KEYS
        .iter()
        .find(|k| k.section == section && k.key == key)
        .ok_or_else(|| {
            // Try to give a helpful suggestion
            let all_dotted: Vec<String> = CONFIG_KEYS
                .iter()
                .map(|k| format!("{}.{}", k.section, k.key))
                .collect();
            let all_refs: Vec<&str> = all_dotted.iter().map(std::string::String::as_str).collect();
            let suggestion = suggest_key(dotted, &all_refs);
            let hint = suggestion
                .map(|s| format!("\n  Did you mean '{s}'?"))
                .unwrap_or_default();
            ConfigError::Validation(format!(
                "unknown config key '{dotted}'{hint}\n  Valid keys: {}",
                all_dotted.join(", ")
            ))
        })
}

pub(super) fn type_label(vt: ConfigValueType) -> &'static str {
    match vt {
        ConfigValueType::Bool => "bool",
        ConfigValueType::U16 => "integer (1-65535)",
        ConfigValueType::U64 => "integer",
        ConfigValueType::Str => "string",
        ConfigValueType::U16Array => "integer array",
        ConfigValueType::StrArray => "string array",
        ConfigValueType::ArrayOfTables => "array of tables",
    }
}

// ── Boolean precedence, driven by the key registry ───────────────────

/// The one precedence rule for every boolean setting in cplt:
///
/// > explicit CLI flag > config file value > preset baseline > hardcoded default
///
/// Every boolean key resolves through this function and nowhere else. Writing
/// the ladder once is the point: the failure mode it removes is a hand-written
/// chain that silently drops a layer (typically the preset baseline), which in
/// a sandbox means a restriction the user asked for quietly not applying.
///
/// Keys with no preset baseline pass their hardcoded default as `baseline` —
/// the bottom layer is always supplied, never omitted.
///
/// Returns the layer the value came from as well as the value. That is not
/// decoration: `config show` and `cplt settings` have to say *which* file a
/// setting came from, and a second resolution path built to answer that
/// question is exactly the drift this table exists to prevent.
fn resolve_bool(
    cli: FeatureToggle,
    local: Option<bool>,
    config: Option<bool>,
    baseline: bool,
) -> (bool, ConfigLayer) {
    if let Some(v) = cli.to_option() {
        (v, ConfigLayer::Cli)
    } else if let Some(v) = local {
        (v, ConfigLayer::Local)
    } else if let Some(v) = config {
        (v, ConfigLayer::Global)
    } else {
        (baseline, ConfigLayer::Baseline)
    }
}

/// Which layer of the precedence ladder supplied a resolved boolean.
///
/// Low to high: `Baseline` < `Global` < `Repo` < `Local` < `Cli`.
///
/// There is deliberately no `Preset` variant. A preset is not a layer — its
/// content is chosen by another key's resolved value and it only ever moves the
/// *baseline*, so naming it here would claim a rung the resolution does not
/// have. `Baseline` means "nothing explicit said otherwise", preset or
/// hardcoded default alike.
///
/// `Repo` is not produced by [`resolve_bool`]: an approved `.cplt.toml`
/// proposal is applied after the merge, in `Resolved::apply_repo_config`, which
/// stamps it there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigLayer {
    /// Hardcoded default, or the preset baseline that moved it.
    Baseline,
    /// `~/.config/cplt/config.toml`.
    Global,
    /// An approved `[propose]` key from the repository's `.cplt.toml`.
    Repo,
    /// The per-repo user file under `~/.config/cplt/local/` (#340).
    Local,
    /// An explicit CLI flag.
    Cli,
}

impl std::fmt::Display for ConfigLayer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Baseline => "default",
            Self::Global => "global",
            Self::Repo => "repo",
            Self::Local => "local",
            Self::Cli => "cli",
        })
    }
}

/// A registry row for a boolean config key: which key it is, and how to read
/// its final value back off a [`Resolved`].
///
/// `resolved` exists so a consumer reporting the *effective* value reads it
/// from this table instead of keeping its own parallel list of keys — a list
/// that drifts, silently, behind a catch-all arm. `cplt settings` is the only
/// such consumer today; `config show` renders the config file, not the
/// resolved result, so it has no use for this.
pub struct BoolKeyRow {
    pub section: &'static str,
    pub key: &'static str,
    pub resolved: fn(&Resolved) -> bool,
}

/// Look up the boolean registry row for a config key, if it has one.
pub fn bool_key(section: &str, key: &str) -> Option<&'static BoolKeyRow> {
    BOOL_KEYS
        .iter()
        .find(|row| row.section == section && row.key == key)
}

impl ResolvedBools {
    /// Which layer supplied `section.key`, or `None` for a key that is not a
    /// boolean on the ladder.
    ///
    /// The same answer `Resolved::bool_layer` gives after the merge, available
    /// to a caller that only resolved the booleans — `config show`, which
    /// renders the config files rather than a full merge, and must still name
    /// the layer each value came from.
    pub fn layer(&self, section: &str, key: &str) -> Option<ConfigLayer> {
        let index = BOOL_KEYS
            .iter()
            .position(|row| row.section == section && row.key == key)?;
        self.layers.get(index).copied()
    }
}

macro_rules! bool_keys {
    ($(
        $(#[$meta:meta])*
        $field:ident, $section:literal, $key:literal,
            cli = $cli:expr,
            config = $config:expr,
            baseline = $baseline:expr,
            resolved = $resolved:expr;
    )*) => {
        /// Every boolean setting after the precedence ladder has been applied.
        ///
        /// Built once per run by [`ResolvedBools::resolve`]; `Config::merge`
        /// copies the fields into [`Resolved`]. Nothing here is resolved by
        /// hand.
        #[derive(Debug, Clone)]
        pub struct ResolvedBools {
            $( $(#[$meta])* pub $field: bool, )*
            /// The layer each key resolved from, in `BOOL_KEYS` order.
            pub layers: Vec<ConfigLayer>,
        }

        /// Registry rows for every boolean key, in declaration order.
        pub static BOOL_KEYS: &[BoolKeyRow] = &[
            $( BoolKeyRow {
                section: $section,
                key: $key,
                resolved: $resolved,
            }, )*
        ];

        impl ResolvedBools {
            /// Resolve every boolean key through [`resolve_bool`].
            pub(super) fn resolve(
                cli: &CliFlags,
                local: Option<&Config>,
                config: &Config,
                baseline: PresetBaseline,
            ) -> Self {
                $( let $field = resolve_bool(
                    ($cli)(cli),
                    local.and_then($config),
                    ($config)(config),
                    ($baseline)(baseline),
                ); )*
                Self {
                    layers: vec![ $( $field.1, )* ],
                    $( $field: $field.0, )*
                }
            }
        }
    };
}

// Columns: struct field, config section, config key, then the three layers and
// the read-back accessor.
//
// `cli` projects the CLI layer onto a `FeatureToggle`. A key with a proper
// `--x`/`--no-x` pair carries one directly. A ONE-WAY flag — one that can only
// push the value in one direction, because the opposite flag does not exist —
// is written with a literal `false` on the side it lacks, and its row says so
// in a `one-way` doc comment. That is the point of the column: one-way-ness
// used to be implied by the shape of an `if cli.x { true } else { .. }` in
// `merge` and stated nowhere. The set of one-way keys is pinned by
// `precedence::one_way_cli_flags_are_declared_as_such`, so growing or losing
// one is a test failure, not a silent change. A config-only key passes
// `UseDefault`.
//
// `baseline` is `|b| b.<field>` for the nine preset-controlled keys and a
// literal for the rest. It is a required column: a key cannot be declared
// without stating its bottom layer.
//
// The LOCAL layer (#340) has no column of its own on purpose. It reads the same
// key out of a second `Config` — the per-repo user file — so the `config`
// accessor IS the local accessor, applied to a different struct. A duplicate
// column would be 32 copied closures that can only ever drift; the one place it
// would matter, `gh_guard.enabled`'s legacy `sandbox.gh_proxy` fold, is exactly
// where a copy going stale would be a silent grant.
bool_keys! {
    with_proxy, "proxy", "enabled",
        cli = |c: &CliFlags| c.proxy,
        config = |c: &Config| c.proxy.enabled,
        baseline = |_: PresetBaseline| true,
        resolved = |r: &Resolved| r.with_proxy;

    proxy_forced, "proxy", "forced",
        cli = |c: &CliFlags| c.proxy_forced,
        config = |c: &Config| c.proxy.forced,
        baseline = |b: PresetBaseline| b.proxy_forced,
        resolved = |r: &Resolved| r.proxy_forced;

    /// Config-only (#653). Takes effect only together with `proxy_forced`.
    deny_dns, "proxy", "deny_dns",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.proxy.deny_dns,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.deny_dns;

    /// Config-only (#114). Linux + bubblewrap only.
    netns, "proxy", "netns",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.proxy.netns,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.netns;

    inject_github_token, "proxy", "inject_github_token",
        cli = |c: &CliFlags| c.inject_github_token,
        config = |c: &Config| c.proxy.inject_github_token,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.inject_github_token;

    default_allowlist, "proxy", "default_allowlist",
        cli = |c: &CliFlags| c.default_allowlist,
        config = |c: &Config| c.proxy.default_allowlist,
        baseline = |b: PresetBaseline| b.default_allowlist,
        resolved = |r: &Resolved| r.default_allowlist;

    /// `sandbox.validate`, stored inverted on `Resolved` as `no_validate`.
    /// One-way in the OFF direction: `--no-validate` only, no `--validate`.
    validate, "sandbox", "validate",
        cli = |c: &CliFlags| FeatureToggle::from_pair(false, c.no_validate),
        config = |c: &Config| c.sandbox.validate,
        baseline = |_: PresetBaseline| true,
        resolved = |r: &Resolved| !r.no_validate;

    github_mcp_proxy, "sandbox", "github_mcp_proxy",
        cli = |c: &CliFlags| c.github_mcp_proxy,
        config = |c: &Config| c.sandbox.github_mcp_proxy,
        baseline = |_: PresetBaseline| true,
        resolved = |r: &Resolved| r.github_mcp_proxy;

    /// Config-only; `--no-mcp-broker <id>` turns off one server per run.
    mcp_broker, "sandbox", "mcp_broker",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.sandbox.mcp_broker,
        baseline = |_: PresetBaseline| true,
        resolved = |r: &Resolved| r.mcp_broker;

    /// Config-only (#878). Seeded true by `cplt config init`.
    strip_otlp_vendor_auth, "sandbox", "strip_otlp_vendor_auth",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.sandbox.strip_otlp_vendor_auth,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.strip_otlp_vendor_auth;

    brief, "sandbox", "brief",
        cli = |c: &CliFlags| c.brief,
        config = |c: &Config| c.sandbox.brief,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.brief;

    /// Raw value only. `Config::merge` additionally gates the AGENTS.md block
    /// on `brief`, so `Resolved::agents_md` can be false while this is true.
    agents_md, "sandbox", "agents_md",
        cli = |c: &CliFlags| c.agents_md,
        config = |c: &Config| c.sandbox.agents_md,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.agents_md;

    allow_env_files, "sandbox", "allow_env_files",
        cli = |c: &CliFlags| c.allow_env_files,
        config = |c: &Config| c.sandbox.allow_env_files,
        baseline = |b: PresetBaseline| b.allow_env_files,
        resolved = |r: &Resolved| r.allow_env_files;

    allow_localhost_any, "sandbox", "allow_localhost_any",
        cli = |c: &CliFlags| c.allow_localhost_any,
        config = |c: &Config| c.sandbox.allow_localhost_any,
        baseline = |b: PresetBaseline| b.allow_localhost_any,
        resolved = |r: &Resolved| r.allow_localhost_any;

    /// One-way: `--inherit-env` turns it on, there is no `--no-inherit-env`.
    inherit_env, "sandbox", "inherit_env",
        cli = |c: &CliFlags| FeatureToggle::from_pair(c.inherit_env, false),
        config = |c: &Config| c.sandbox.inherit_env,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.inherit_env;

    allow_lifecycle_scripts, "sandbox", "allow_lifecycle_scripts",
        cli = |c: &CliFlags| c.allow_lifecycle_scripts,
        config = |c: &Config| c.sandbox.allow_lifecycle_scripts,
        baseline = |b: PresetBaseline| b.allow_lifecycle_scripts,
        resolved = |r: &Resolved| r.allow_lifecycle_scripts;

    /// Default-on since #147's clipboard hardening: `--deny-clipboard` still
    /// exists and is now a no-op restatement of the default, and
    /// `--allow-clipboard` is the flag that does something.
    deny_clipboard, "sandbox", "deny_clipboard",
        cli = |c: &CliFlags| c.deny_clipboard,
        config = |c: &Config| c.sandbox.deny_clipboard,
        baseline = |_: PresetBaseline| true,
        resolved = |r: &Resolved| r.deny_clipboard;

    /// One-way: `--allow-gpg-signing` only. A config `true` cannot be undone
    /// for a single run.
    allow_gpg_signing, "sandbox", "allow_gpg_signing",
        cli = |c: &CliFlags| FeatureToggle::from_pair(c.allow_gpg_signing, false),
        config = |c: &Config| c.sandbox.allow_gpg_signing,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.allow_gpg_signing;

    allow_tmp_exec, "sandbox", "allow_tmp_exec",
        cli = |c: &CliFlags| c.allow_tmp_exec,
        config = |c: &Config| c.sandbox.allow_tmp_exec,
        baseline = |b: PresetBaseline| b.allow_tmp_exec,
        resolved = |r: &Resolved| r.allow_tmp_exec;

    scratch_dir, "sandbox", "scratch_dir",
        cli = |c: &CliFlags| c.scratch,
        config = |c: &Config| c.sandbox.scratch_dir,
        baseline = |_: PresetBaseline| true,
        resolved = |r: &Resolved| r.scratch_dir;

    /// One-way in the OFF direction: `--no-audit` only, no `--audit`.
    audit, "sandbox", "audit",
        cli = |c: &CliFlags| c.audit,
        config = |c: &Config| c.sandbox.audit,
        baseline = |_: PresetBaseline| true,
        resolved = |r: &Resolved| r.audit;

    quiet, "sandbox", "quiet",
        cli = |c: &CliFlags| c.quiet,
        config = |c: &Config| c.sandbox.quiet,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.quiet;

    yes, "sandbox", "yes",
        cli = |c: &CliFlags| c.yes,
        config = |c: &Config| c.sandbox.yes,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.yes;

    /// One-way: `--allow-jvm-attach` only.
    allow_jvm_attach, "sandbox", "allow_jvm_attach",
        cli = |c: &CliFlags| FeatureToggle::from_pair(c.allow_jvm_attach, false),
        config = |c: &Config| c.sandbox.allow_jvm_attach,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.allow_jvm_attach;

    /// One-way: `--allow-msbuild` only.
    allow_msbuild, "sandbox", "allow_msbuild",
        cli = |c: &CliFlags| FeatureToggle::from_pair(c.allow_msbuild, false),
        config = |c: &Config| c.sandbox.allow_msbuild,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.allow_msbuild;

    /// Config-only: writes into the Gradle user home, so there is deliberately
    /// no CLI flag to turn it on for one run.
    gradle_init, "sandbox", "gradle_init",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.sandbox.gradle_init,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.gradle_init;

    /// Config-only and off by default (staged rollout, #576): it breaks
    /// `git worktree add` inside the project.
    deny_nested_git, "sandbox", "deny_nested_git",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.sandbox.deny_nested_git,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.deny_nested_git;

    /// Config-only and off by default (staged rollout, #264): it breaks a
    /// sandboxed first download of a wrapper distribution or
    /// Kotlin/Native toolchain, and pre-commit hooks inside the sandbox.
    readonly_host_tool_paths, "sandbox", "readonly_host_tool_paths",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.sandbox.readonly_host_tool_paths,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.readonly_host_tool_paths;

    /// Config-only and off by default (staged rollout, #264): it breaks a
    /// cache-exec entry that is a symlink out of `~/.cache`.
    refuse_cache_exec_links, "sandbox", "refuse_cache_exec_links",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.sandbox.refuse_cache_exec_links,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.refuse_cache_exec_links;

    /// Config-only; `config init` writes `true` (#386). Unset keeps the
    /// warning, so existing configs launch as before.
    refuse_unenforced, "sandbox", "refuse_unenforced",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.sandbox.refuse_unenforced,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.refuse_unenforced;

    /// Config-only and off by default (staged rollout): it hides preference
    /// domains and temp files some tools may read today.
    strict_macos_reads, "sandbox", "strict_macos_reads",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.sandbox.strict_macos_reads,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.strict_macos_reads;

    /// Config-only and off by default (staged rollout): it blocks key and
    /// certificate files that are readable today, such as a dev server's
    /// `localhost.pem`.
    deny_key_files_by_extension, "sandbox", "deny_key_files_by_extension",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.sandbox.deny_key_files_by_extension,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.deny_key_files_by_extension;

    /// Config-only and off by default (staged rollout, #264): it withholds
    /// pnpm registry tokens a private-registry install may need.
    protect_pnpm_config, "sandbox", "protect_pnpm_config",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.sandbox.protect_pnpm_config,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.protect_pnpm_config;

    /// Config-only and off by default (staged rollout, #385 M-01): with it on,
    /// a typo in a committed `.cplt.toml` stops every launch in that repo.
    refuse_invalid_repo_config, "sandbox", "refuse_invalid_repo_config",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.sandbox.refuse_invalid_repo_config,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.refuse_invalid_repo_config;

    /// Config-only and off by default (#732): it drops a repository's own
    /// OpenCode config and plugins until the repository is trusted.
    skip_untrusted_opencode_config, "sandbox", "skip_untrusted_opencode_config",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.sandbox.skip_untrusted_opencode_config,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.skip_untrusted_opencode_config;

    /// Config-only and off by default (staged rollout, #324): it withdraws a
    /// grant a plugin or MCP server stored under `~/.copilot` may rely on.
    deny_copilot_dir_exec, "sandbox", "deny_copilot_dir_exec",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.sandbox.deny_copilot_dir_exec,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.deny_copilot_dir_exec;

    /// Unset keeps today's writable paths (#906); `cplt config init` writes
    /// false, so new configs get the deny.
    allow_copilot_host_persistence, "sandbox", "allow_copilot_host_persistence",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.sandbox.allow_copilot_host_persistence,
        baseline = |_: PresetBaseline| true,
        resolved = |r: &Resolved| r.allow_copilot_host_persistence;

    /// Unset keeps today's behaviour (a missing deny dir is not masked);
    /// `cplt config init` writes true.
    mask_missing_deny_paths, "sandbox", "mask_missing_deny_paths",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.sandbox.mask_missing_deny_paths,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.mask_missing_deny_paths;

    allow_docker, "sandbox", "allow_docker",
        cli = |c: &CliFlags| c.allow_docker,
        config = |c: &Config| c.sandbox.allow_docker,
        baseline = |b: PresetBaseline| b.allow_docker,
        resolved = |r: &Resolved| r.allow_docker;

    /// Not in any preset (#782): full-trust already has `allow_docker`.
    allow_rootless_docker, "sandbox", "allow_rootless_docker",
        cli = |c: &CliFlags| c.allow_rootless_docker,
        config = |c: &Config| c.sandbox.allow_rootless_docker,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.allow_rootless_docker;

    /// One-way: `--allow-cache-exec-any` only.
    allow_cache_exec_any, "sandbox", "allow_cache_exec_any",
        cli = |c: &CliFlags| FeatureToggle::from_pair(c.allow_cache_exec_any, false),
        config = |c: &Config| c.sandbox.allow_cache_exec_any,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.allow_cache_exec_any;

    /// One-way: `--allow-browser` only.
    allow_browser, "sandbox", "allow_browser",
        cli = |c: &CliFlags| FeatureToggle::from_pair(c.allow_browser, false),
        config = |c: &Config| c.sandbox.allow_browser,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.allow_browser;

    /// Experimental, config-only (#242).
    keychain_substitute, "sandbox", "keychain_substitute",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.sandbox.keychain_substitute,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.keychain_substitute.unwrap_or(false);

    /// Config-only (#463): a credential grant belongs in reviewed config,
    /// not in a flag typed once.
    allow_build_credentials, "sandbox", "allow_build_credentials",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.sandbox.allow_build_credentials,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.allow_build_credentials;

    /// Config-only (#531): grants a new executable tree outside the checkout,
    /// so there is deliberately no CLI flag and no `[propose]` key.
    allow_git_worktrees, "sandbox", "allow_git_worktrees",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.sandbox.allow_git_worktrees,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.allow_git_worktrees;

    /// Config-only (#386). Baseline `true` keeps existing Linux configs as
    /// they were; `cplt config init` writes `false`.
    allow_git_config_write, "sandbox", "allow_git_config_write",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.sandbox.allow_git_config_write,
        baseline = |_: PresetBaseline| true,
        resolved = |r: &Resolved| r.allow_git_config_write;

    /// The config layer folds in the deprecated `sandbox.gh_proxy` spelling.
    gh_guard_enabled, "gh_guard", "enabled",
        cli = |c: &CliFlags| c.gh_guard,
        config = |c: &Config| c.gh_guard.enabled.or(c.sandbox.gh_proxy),
        baseline = |b: PresetBaseline| b.gh_guard_enabled,
        resolved = |r: &Resolved| r.gh_guard.enabled;

    gh_scope_check, "gh_guard", "scope_check",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.gh_guard.scope_check,
        baseline = |_: PresetBaseline| true,
        resolved = |r: &Resolved| r.gh_guard.scope_check;

    gh_block_auth_token, "gh_guard", "block_auth_token",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.gh_guard.block_auth_token,
        baseline = |_: PresetBaseline| true,
        resolved = |r: &Resolved| r.gh_guard.block_auth_token;

    gh_inject_token, "gh_guard", "inject_token",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.gh_guard.inject_token,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.gh_guard.inject_token;

    gh_allow_api_write, "gh_guard", "allow_api_write",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.gh_guard.allow_api_write,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.gh_guard.allow_api_write;

    gh_allow_pr_merge, "gh_guard", "allow_pr_merge",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.gh_guard.allow_pr_merge,
        baseline = |_: PresetBaseline| false,
        resolved = |r: &Resolved| r.gh_guard.allow_pr_merge;

    /// The config layer folds in the deprecated `sandbox.git_push_prevention`
    /// spelling.
    git_guard_enabled, "git_guard", "enabled",
        cli = |c: &CliFlags| c.git_push_prevention,
        config = |c: &Config| c.git_guard.enabled.or(c.sandbox.git_push_prevention),
        baseline = |b: PresetBaseline| b.git_guard_enabled,
        resolved = |r: &Resolved| r.git_guard.enabled;

    git_prevent_push, "git_guard", "prevent_push",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.git_guard.prevent_push,
        baseline = |_: PresetBaseline| true,
        resolved = |r: &Resolved| r.git_guard.prevent_push;

    git_prevent_force_push, "git_guard", "prevent_force_push",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.git_guard.prevent_force_push,
        baseline = |_: PresetBaseline| true,
        resolved = |r: &Resolved| r.git_guard.prevent_force_push;

    git_protect_default_branch_only, "git_guard", "protect_default_branch_only",
        cli = |_: &CliFlags| FeatureToggle::UseDefault,
        config = |c: &Config| c.git_guard.protect_default_branch_only,
        baseline = |b: PresetBaseline| b.git_protect_default_branch_only,
        resolved = |r: &Resolved| r.git_guard.protect_default_branch_only;
}

/// Boolean registry keys deliberately absent from [`BOOL_KEYS`], with the
/// reason. Pinned by a test so a *new* boolean key cannot be added to the
/// registry without either joining the ladder or being listed here.
#[cfg(test)]
pub(super) const BOOL_KEYS_EXEMPT: &[(&str, &str, &str)] = &[
    (
        "sandbox",
        "gh_proxy",
        "deprecated spelling of gh_guard.enabled; folded into that key's config layer",
    ),
    (
        "sandbox",
        "git_push_prevention",
        "deprecated spelling of git_guard.enabled; folded into that key's config layer",
    ),
    (
        "sandbox",
        "use_bubblewrap",
        "resolves to Option<bool>, not bool: `None` means auto-detect, a third \
         state the bool ladder cannot express",
    ),
];

#[cfg(test)]
mod tests {
    /// #438: `explain` printed a `Set:` line the key would refuse, so the
    /// advice and the description two lines above contradicted each other.
    /// Both readers take the flag from here now, so they cannot disagree.
    #[test]
    fn layer_only_keys_are_the_ones_config_set_refuses_globally() {
        let repo_dirs = lookup_key("sandbox.repo_dirs").expect("key should exist");
        assert_eq!(layer_only_flag(repo_dirs), Some("--local"));

        let deny_env = lookup_key("deny.env").expect("key should exist");
        assert_eq!(layer_only_flag(deny_env), Some("--repo"));

        // Everything else is settable globally, which is what the plain
        // `cplt config set <key>` form in `explain` promises.
        for key in all_config_keys() {
            let dotted = format!("{}.{}", key.section, key.key);
            if dotted == "sandbox.repo_dirs" || dotted == "deny.env" {
                continue;
            }
            assert_eq!(
                layer_only_flag(key),
                None,
                "{dotted} is restricted to a layer but `explain` would still print the \
                 plain form; add it here so both readers agree"
            );
        }
    }

    use super::*;

    /// A key missing from docs/configuration.md is one a reader of the docs
    /// cannot find; twenty-one older keys drifted out that way.
    #[test]
    fn every_key_is_named_in_configuration_docs() {
        let docs = include_str!("../../docs/configuration.md");
        let missing: Vec<String> = all_config_keys()
            .iter()
            .map(|k| format!("{}.{}", k.section, k.key))
            .filter(|dotted| !docs.contains(&format!("`{dotted}`")))
            .collect();
        assert!(
            missing.is_empty(),
            "not in docs/configuration.md: {missing:?}"
        );
    }

    #[test]
    fn lookup_key_valid_keys() {
        assert!(lookup_key("sandbox.quiet").is_ok());
        assert!(lookup_key("sandbox.allow_jvm_attach").is_ok());
        assert!(lookup_key("sandbox.allow_msbuild").is_ok());
        assert!(lookup_key("proxy.port").is_ok());
        assert!(lookup_key("allow.ports").is_ok());
        assert!(lookup_key("deny.paths").is_ok());
    }

    #[test]
    fn lookup_key_invalid_format() {
        assert!(lookup_key("nope").is_err());
        assert!(lookup_key("a.b.c").is_err());
        assert!(lookup_key("").is_err());
    }

    #[test]
    fn lookup_key_unknown_suggests() {
        let err = lookup_key("sandbox.queit").unwrap_err();
        assert!(
            err.to_string().contains("quiet"),
            "should suggest 'quiet': {err}"
        );
    }

    #[test]
    fn lookup_key_unknown_section() {
        let err = lookup_key("bogus.key").unwrap_err();
        assert!(err.to_string().contains("unknown config key"), "{err}");
    }

    #[test]
    fn dangerous_keys_are_marked() {
        let inherit = lookup_key("sandbox.inherit_env").unwrap();
        assert!(inherit.dangerous);
        let tmp_exec = lookup_key("sandbox.allow_tmp_exec").unwrap();
        assert!(tmp_exec.dangerous);
        let build_creds = lookup_key("sandbox.allow_build_credentials").unwrap();
        assert!(build_creds.dangerous);
        assert_eq!(build_creds.default_display, "false");
        assert!(
            super::super::repo::repo_key_target(build_creds).is_none(),
            "a repo must not be able to propose the user's registry tokens"
        );

        let quiet = lookup_key("sandbox.quiet").unwrap();
        assert!(!quiet.dangerous);
    }
}
