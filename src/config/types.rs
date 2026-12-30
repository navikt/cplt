//! Configuration types: structs, enums, and defaults.

use serde::Deserialize;
use std::path::PathBuf;

/// Tri-state for CLI flag pairs like `--with-proxy` / `--no-proxy`.
///
/// Keeps Clap's two boolean flags but converts them to a single value
/// at the merge boundary. `from_pair()` rejects contradictory inputs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum FeatureToggle {
    /// Explicitly enabled via CLI flag (e.g. `--with-proxy`).
    ForceOn,
    /// Explicitly disabled via CLI flag (e.g. `--no-proxy`).
    ForceOff,
    /// Neither flag given — use config file value or hardcoded default.
    #[default]
    UseDefault,
}

impl FeatureToggle {
    /// Convert a Clap boolean pair into a `FeatureToggle`.
    ///
    /// Clap's `conflicts_with` should prevent both being true, but we
    /// handle it defensively: `off` wins if both are set.
    pub fn from_pair(on: bool, off: bool) -> Self {
        match (on, off) {
            (_, true) => Self::ForceOff,
            (true, false) => Self::ForceOn,
            (false, false) => Self::UseDefault,
        }
    }

    /// Resolve to a concrete bool given the config/default value.
    pub fn resolve(self, config_default: bool) -> bool {
        match self {
            Self::ForceOn => true,
            Self::ForceOff => false,
            Self::UseDefault => config_default,
        }
    }

    /// Project onto a tri-state `Option<bool>` for options whose config layer
    /// is itself tri-state (`Some(true)`/`Some(false)`/`None`) rather than a
    /// plain bool with a hardcoded default.
    ///
    /// `ForceOn`/`ForceOff` are explicit CLI overrides; `UseDefault` yields
    /// `None` so the caller can fall through to the config value (e.g. via
    /// `.or(config_value)`). Preserves the "off wins if both flags are set"
    /// convention of `from_pair`, since a contradictory pair resolves to
    /// `ForceOff` → `Some(false)`.
    pub fn to_option(self) -> Option<bool> {
        match self {
            Self::ForceOn => Some(true),
            Self::ForceOff => Some(false),
            Self::UseDefault => None,
        }
    }
}

/// Default config directory relative to $HOME.
pub(super) const CONFIG_DIR: &str = ".config/cplt";
pub(super) const CONFIG_FILE: &str = "config.toml";

/// Top-level config file structure.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Schema/format version for forward compatibility (default: 1).
    pub config_version: Option<u32>,
    pub proxy: ProxyConfig,
    pub allow: AllowConfig,
    pub deny: DenyConfig,
    pub sandbox: SandboxConfig,
    pub gh_guard: GhGuardConfig,
    pub git_guard: GitGuardConfig,
    pub shell: ShellConfig,
}

/// `[shell]`: the opt-in PATH shims (#514).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct ShellConfig {
    /// Agents the shim sync must not shim, by `--agent` or command name. For a
    /// binary that shares an agent's name but is not that agent, when the
    /// version probe gets it wrong.
    pub skip: Vec<String>,
}

/// Enforcement mode for security gates — controls rollout aggressiveness.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum EnforcementMode {
    /// Hard block: command is denied and process exits non-zero.
    #[default]
    Block,
    /// Warn: prints a warning to stderr but allows the command through.
    /// Use during initial adoption to discover what would break.
    Warn,
    /// Audit: allows the command through but logs the decision to stderr.
    /// Use in CI or when collecting telemetry before enabling enforcement.
    Audit,
}

impl std::fmt::Display for EnforcementMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Block => write!(f, "block"),
            Self::Warn => write!(f, "warn"),
            Self::Audit => write!(f, "audit"),
        }
    }
}

impl<'de> Deserialize<'de> for EnforcementMode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "block" => Ok(Self::Block),
            "warn" => Ok(Self::Warn),
            "audit" => Ok(Self::Audit),
            other => Err(serde::de::Error::custom(format!(
                "invalid mode '{other}': expected \"block\", \"warn\", or \"audit\""
            ))),
        }
    }
}

/// Policy for unknown (unclassified) gh CLI commands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UnknownCommandPolicy {
    /// Block unknown commands (secure default — new gh commands are denied until classified).
    #[default]
    Block,
    /// Allow unknown commands to pass through (permissive — use during testing/adoption).
    Allow,
}

impl std::fmt::Display for UnknownCommandPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Block => write!(f, "block"),
            Self::Allow => write!(f, "allow"),
        }
    }
}

impl<'de> Deserialize<'de> for UnknownCommandPolicy {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "block" => Ok(Self::Block),
            "allow" => Ok(Self::Allow),
            other => Err(serde::de::Error::custom(format!(
                "invalid unknown_command value '{other}': expected \"block\" or \"allow\""
            ))),
        }
    }
}

/// Named policy preset — a security *posture*, not just a filesystem/exec
/// permission profile. Sets a baseline across two axes with one flag/key:
/// the five sandbox toggles AND the safety features (`gh_guard`, `git_guard`,
/// forced-proxy egress). Individual flags and config values still override the
/// baseline (see the merge logic in `loading.rs`).
///
/// `Standard` is the default posture and carries cplt's hardcoded defaults:
/// all five toggles off, gh_guard and git_guard **on** (git_guard in `block`
/// mode, scoped to the default branch), no forced proxy and no default
/// allowlist. Passing no preset behaves exactly like `standard`. `Strict` adds
/// forced-proxy egress, the fail-closed allowlist, and widens the git guard to
/// every push. `Permissive` and
/// `FullTrust` weaken the sandbox and turn both guards back off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Preset {
    /// Locked down. No localhost, env files, tmp exec, docker, or lifecycle
    /// scripts, AND gh_guard + git_guard (blocking every push) + forced-proxy
    /// egress + the fail-closed default allowlist on.
    Strict,
    /// The default posture. Scratch dir stays on, all five toggles off, both
    /// guards on (git_guard blocks pushes to the default branch and force
    /// pushes), no forced proxy.
    Standard,
    /// Developer-friendly. Localhost, tmp exec, and lifecycle scripts on.
    Permissive,
    /// Everything allowed (equivalent to enabling all five toggles).
    #[value(name = "full-trust")]
    FullTrust,
}

/// The baseline a [`Preset`] establishes: the five sandbox toggles plus the
/// four safety features (gh_guard, git_guard, forced proxy, default allowlist).
/// The toggles
/// *weaken* the sandbox (dangerous when on); the safety features *harden* it
/// (never dangerous). Only [`enabled_dangerous_names`](Self::enabled_dangerous_names)
/// — keyed on the five toggles — gates the `--force`/validate safeguards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresetBaseline {
    pub allow_localhost_any: bool,
    pub allow_env_files: bool,
    pub allow_tmp_exec: bool,
    pub allow_docker: bool,
    pub allow_lifecycle_scripts: bool,
    /// Safety feature: gate `gh`/GitHub-API traffic through the guard.
    pub gh_guard_enabled: bool,
    /// Safety feature: block dangerous `git` operations (push/force-push).
    pub git_guard_enabled: bool,
    /// Enforcement mode for the git guard when the config does not set one.
    /// `Standard` and `Strict` both block (#386): two guards in one product
    /// with opposite defaults was the inconsistency, and the weaker default sat
    /// on the operation with the worse blast radius. The presets that turn the
    /// guard off entirely keep a value here, but it is never read.
    pub git_guard_mode: EnforcementMode,
    /// Refuse pushes to the remote's default branch only, leaving feature
    /// branches alone, when the config does not set it. On under `Standard`
    /// (#386): `prevent_push` is on, so blocking without this would deny every
    /// push until the user writes an `allow_push` rule. Off under `Strict`,
    /// which denies every push by design.
    pub git_protect_default_branch_only: bool,
    /// Safety feature: mandatory proxy, kernel egress locked to the proxy port.
    pub proxy_forced: bool,
    /// Safety feature: fail-closed domain allowlist (#52). Restricts egress to
    /// the agent's built-in default allowlist merged with any `allowed_domains`;
    /// every other domain is blocked. Combined with `proxy_forced` this makes
    /// `strict` a full network lockdown (forced egress + domain filtering).
    pub default_allowlist: bool,
}

impl PresetBaseline {
    /// Human-readable names of the toggles this baseline turns **on**, in a
    /// stable display order. Every one of these five toggles is treated as
    /// dangerous when set explicitly (each has `dangerous: true` in the
    /// registry and its own `config validate` warning), so this doubles as
    /// "the dangerous settings this preset enables" — used to warn about and
    /// name exactly what a dangerous preset turns on.
    ///
    /// Deriving the list from the actual toggle values means a preset warning
    /// can never drift out of sync with what [`Preset::baseline`] enables.
    pub fn enabled_dangerous_names(self) -> Vec<&'static str> {
        let mut names = Vec::new();
        if self.allow_tmp_exec {
            names.push("tmp-exec");
        }
        if self.allow_localhost_any {
            names.push("localhost-any");
        }
        if self.allow_lifecycle_scripts {
            names.push("lifecycle-scripts");
        }
        if self.allow_docker {
            names.push("docker");
        }
        if self.allow_env_files {
            names.push("env-files");
        }
        names
    }

    /// Baseline value for a config key controlled by this preset, if any.
    #[must_use]
    pub fn value_for_key(self, section: &str, key: &str) -> Option<String> {
        let Self {
            allow_localhost_any,
            allow_env_files,
            allow_tmp_exec,
            allow_docker,
            allow_lifecycle_scripts,
            gh_guard_enabled,
            git_guard_enabled,
            git_guard_mode,
            git_protect_default_branch_only,
            proxy_forced,
            default_allowlist,
        } = self;
        match (section, key) {
            ("proxy", "forced") => Some(proxy_forced.to_string()),
            ("proxy", "default_allowlist") => Some(default_allowlist.to_string()),
            ("sandbox", "allow_env_files") => Some(allow_env_files.to_string()),
            ("sandbox", "allow_localhost_any") => Some(allow_localhost_any.to_string()),
            ("sandbox", "allow_lifecycle_scripts") => Some(allow_lifecycle_scripts.to_string()),
            ("sandbox", "allow_tmp_exec") => Some(allow_tmp_exec.to_string()),
            ("sandbox", "allow_docker") => Some(allow_docker.to_string()),
            ("gh_guard", "enabled") => Some(gh_guard_enabled.to_string()),
            ("git_guard", "enabled") => Some(git_guard_enabled.to_string()),
            ("git_guard", "mode") => Some(git_guard_mode.to_string()),
            ("git_guard", "protect_default_branch_only") => {
                Some(git_protect_default_branch_only.to_string())
            }
            _ => None,
        }
    }
}

impl Preset {
    /// Parse a preset from its canonical string name (as used in the config
    /// file and on the CLI). Shared by `Deserialize` and by
    /// validation/`config set` so the accepted names cannot drift between
    /// parsing paths.
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "strict" => Some(Self::Strict),
            "standard" => Some(Self::Standard),
            "permissive" => Some(Self::Permissive),
            "full-trust" => Some(Self::FullTrust),
            _ => None,
        }
    }

    /// The dangerous sandbox toggles this preset enables, by name. Empty for
    /// `strict`/`standard` (no-op baselines); non-empty for `permissive` and
    /// `full-trust`. A non-empty result means the preset weakens the sandbox
    /// and should trigger the same dangerous-setting safeguards as the
    /// individual toggles it turns on.
    pub fn enabled_dangerous_names(self) -> Vec<&'static str> {
        self.baseline().enabled_dangerous_names()
    }

    /// Map the preset to its baseline values (five sandbox toggles + four
    /// safety features).
    ///
    /// `Strict` and `Standard` share the same five *toggle* values (all off),
    /// both enable gh_guard and git_guard, and both put the git guard in
    /// `block` mode; they differ in that `Standard` blocks only pushes to the
    /// default branch, while `Strict` blocks every push and additionally forces
    /// proxy egress and turns on the fail-closed default allowlist — a full
    /// network lockdown.
    /// `Standard` carries cplt's hardcoded defaults. The scratch dir is not a preset-controlled toggle
    /// and stays at its default (on) for every preset.
    pub fn baseline(self) -> PresetBaseline {
        match self {
            Self::Strict => PresetBaseline {
                allow_localhost_any: false,
                allow_env_files: false,
                allow_tmp_exec: false,
                allow_docker: false,
                allow_lifecycle_scripts: false,
                gh_guard_enabled: true,
                git_guard_enabled: true,
                git_guard_mode: EnforcementMode::Block,
                git_protect_default_branch_only: false,
                proxy_forced: true,
                default_allowlist: true,
            },
            Self::Standard => PresetBaseline {
                allow_localhost_any: false,
                allow_env_files: false,
                allow_tmp_exec: false,
                allow_docker: false,
                allow_lifecycle_scripts: false,
                gh_guard_enabled: true,
                git_guard_enabled: true,
                git_guard_mode: EnforcementMode::Block,
                git_protect_default_branch_only: true,
                proxy_forced: false,
                default_allowlist: false,
            },
            Self::Permissive => PresetBaseline {
                allow_localhost_any: true,
                allow_env_files: false,
                allow_tmp_exec: true,
                allow_docker: false,
                allow_lifecycle_scripts: true,
                gh_guard_enabled: false,
                git_guard_enabled: false,
                git_guard_mode: EnforcementMode::Warn,
                git_protect_default_branch_only: false,
                proxy_forced: false,
                default_allowlist: false,
            },
            Self::FullTrust => PresetBaseline {
                allow_localhost_any: true,
                allow_env_files: true,
                allow_tmp_exec: true,
                allow_docker: true,
                allow_lifecycle_scripts: true,
                gh_guard_enabled: false,
                git_guard_enabled: false,
                git_guard_mode: EnforcementMode::Warn,
                git_protect_default_branch_only: false,
                proxy_forced: false,
                default_allowlist: false,
            },
        }
    }
}

impl std::fmt::Display for Preset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Strict => write!(f, "strict"),
            Self::Standard => write!(f, "standard"),
            Self::Permissive => write!(f, "permissive"),
            Self::FullTrust => write!(f, "full-trust"),
        }
    }
}

impl<'de> Deserialize<'de> for Preset {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Self::from_name(&s).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "invalid preset '{s}': expected \"strict\", \"standard\", \"permissive\", or \"full-trust\""
            ))
        })
    }
}

/// `[gh_guard]` — gh CLI command filtering for sandboxed agents.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct GhGuardConfig {
    /// Enable the gh CLI proxy (default: true; `--preset permissive` and
    /// `--preset full-trust` turn it back off).
    pub enabled: Option<bool>,
    /// Enforcement mode: "block" (default), "warn", or "audit".
    /// Controls how violations are handled across all gh proxy decisions.
    pub mode: Option<EnforcementMode>,
    /// Enforce repository scope checking for write operations (default: true).
    /// When enabled, commands like `gh pr merge -R other/repo` are blocked.
    pub scope_check: Option<bool>,
    /// Block `gh auth token` to prevent token exfiltration (default: true).
    pub block_auth_token: Option<bool>,
    /// Pre-extract GH_TOKEN before sandbox launch for Copilot agent (default: false).
    /// Only meaningful when block_auth_token is true — provides the token via env var
    /// while blocking the command that would expose it to arbitrary tools.
    pub inject_token: Option<bool>,
    /// Policy for commands not in the classification table (default: "block").
    /// "block" = secure default-deny; "allow" = permissive pass-through.
    pub unknown_command: Option<UnknownCommandPolicy>,
    /// Allow `gh api` write operations (POST/PATCH/PUT/DELETE and input flags).
    /// When true, write requests are scope-checked to the current repo.
    /// `gh api graphql` is not affected by this setting (default: false).
    pub allow_api_write: Option<bool>,
    /// Allow `gh pr merge` of the authenticated account's own pull requests
    /// into a branch whose rulesets require an approving review that a new push dismisses
    /// (default: false). `--admin` is always refused.
    pub allow_pr_merge: Option<bool>,
    /// GitHub hostnames whose remotes the guard scopes (default:
    /// `["github.com"]`), e.g. a GHE.com or GHES host. Global config only: a
    /// per-checkout file must not widen which hosts the agent can reach.
    pub hosts: Option<Vec<String>>,
    /// gh extensions (`gh <name>`) the guard lets run. A word that is not a gh
    /// built-in is otherwise refused, since it may be a user alias the agent
    /// defined. Global config only.
    pub allow_extensions: Option<Vec<String>>,
}

/// `[git_guard]` — git command prevention for sandboxed agents.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct GitGuardConfig {
    /// Enable git command interception (default: true; `--preset permissive`
    /// and `--preset full-trust` turn it back off).
    pub enabled: Option<bool>,
    /// Enforcement mode: "block" (default), "warn" (the default under
    /// `--preset permissive` and `--preset full-trust`), or "audit".
    pub mode: Option<EnforcementMode>,
    /// Block git push, request-pull, and send-pack (default: true).
    pub prevent_push: Option<bool>,
    /// Block git push --force/--force-with-lease (default: true).
    /// Only meaningful when prevent_push is false — blocks destructive pushes
    /// while allowing regular pushes.
    pub prevent_force_push: Option<bool>,
    /// Only protect default branch (main/master). Allows pushes to feature branches.
    /// When true, `prevent_push` only blocks pushes targeting main/master.
    pub protect_default_branch_only: Option<bool>,
    /// Structured push exceptions. Each entry specifies conditions under which
    /// push is allowed despite prevent_push being enabled.
    pub allow_push: Vec<GitPushRule>,
}

/// A structured rule that permits `git push` under specific conditions.
/// All specified fields must match (AND logic).
///
/// `deny_unknown_fields` is deliberate here, against the config loader's
/// otherwise-lenient collect-and-warn handling of unknown keys: a misspelled key
/// (`remto`, `brnach`) would silently drop its field to the default, widening the
/// rule — a mistyped `branches` becomes "all branches on that remote". For a
/// security allow-rule the safe failure is to reject the key at parse. The
/// forward-compat cost (an older binary refusing a config written for a newer
/// one) fails *closed*, which is the correct direction for a grant.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct GitPushRule {
    /// Remote name to allow pushing to (e.g. `"fork"`, `"origin"`).
    pub remote: Option<String>,
    /// Branch glob patterns to allow (e.g. `["agent/*", "copilot/*"]`).
    pub branches: Vec<String>,
    /// Allow force push in this rule (default: false).
    pub force: Option<bool>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    /// Enable the CONNECT proxy (default: true when not set in config).
    pub enabled: Option<bool>,
    /// Force all egress through the proxy (default: false).
    /// When true, the CONNECT proxy is mandatory and kernel-level egress is
    /// restricted to the proxy port only (no direct `*:443`). Fails closed:
    /// if the proxy cannot start, the agent is not launched. See #53.
    pub forced: Option<bool>,
    /// macOS: close the system resolver to the agent under `forced` (#653),
    /// so a name can only be looked up by the proxy (default: false).
    pub deny_dns: Option<bool>,
    /// Linux + bubblewrap: run the agent in its own network namespace whose
    /// only way out is the proxy (default: false, #114).
    pub netns: Option<bool>,
    /// Put the real GitHub token back in at the proxy and give the sandbox a
    /// placeholder (default: false, #820).
    pub inject_github_token: Option<bool>,
    /// Proxy listen port (default: 0, OS-assigned ephemeral port).
    pub port: Option<u16>,
    /// Path to blocked domains file.
    pub blocked_domains: Option<String>,
    /// Path to allowed domains file. When set, only listed domains (plus the agent's own hosts) are permitted.
    pub allowed_domains: Option<String>,
    /// Opt-in fail-closed networking (issue #52, default: false). When true, the
    /// proxy restricts egress to the running agent's built-in default allowlist
    /// (e.g. GitHub Copilot infra + package registries for Copilot) MERGED with
    /// any `allowed_domains` — every other domain is blocked. Overridden for a
    /// single run by `--allow-all-domains`. Enabling this does NOT change any
    /// other default; flipping the global default is tracked separately (#71).
    pub default_allowlist: Option<bool>,
    /// Path to write proxy audit log (one line per CONNECT).
    pub log_file: Option<String>,
    /// Stderr verbosity level: "none", "error", "blocked", "all" (default: "none").
    pub log_level: Option<String>,
    /// Domains allowed to resolve to private/internal IPs.
    /// For each listed domain, the post-DNS private IP check is skipped.
    /// Use for corporate internal services (e.g. "intern.nav.no").
    pub allow_private_domains: Option<Vec<String>>,
    /// Proxy read/write timeout in seconds (default: 60).
    pub timeout: Option<u64>,
    /// Upstream (corporate) proxy URL to forward CONNECT tunnels through,
    /// e.g. "http://corporate-proxy.example.com:8080". When set, cplt still
    /// enforces ALL of its domain filtering, logging, and port checks first,
    /// then forwards approved tunnels to this proxy instead of connecting
    /// directly. Optional basic-auth userinfo is supported
    /// ("http://user:pass@host:8080"); only the http scheme is supported.
    pub upstream: Option<String>,
    /// Hosts that BYPASS the upstream proxy and are connected to DIRECTLY by
    /// cplt (standard NO_PROXY behavior). Only meaningful when `upstream` is set
    /// — a no-op otherwise. Suffix matching (`example.com` covers all
    /// subdomains), like the other domain lists. Merged with any explicit CLI
    /// entries and the ambient `NO_PROXY`/`no_proxy` environment variable.
    /// A no-proxy host is still subject to ALL of cplt's filtering (domain
    /// allow/block, port policy, resolved-IP SSRF guard); it is simply connected
    /// directly instead of being forwarded to the corporate proxy.
    pub upstream_no_proxy: Option<Vec<String>>,
    /// Subscribable blocklists (issue #144, Phase 1). GLOBAL-only, tighten-only.
    /// Cached lists UNION into the effective blocklist. Rejected in repo config.
    pub subscriptions: SubscriptionsConfig,
}

/// `[proxy.subscriptions]` — subscribable domain lists (issue #144).
///
/// Phase 1 is BLOCKLIST subscriptions only: tighten-only, fail-open, low-risk.
/// This is GLOBAL-only config (`~/.config/cplt/config.toml`) — the repo config
/// schema has no `[proxy]` table, so a `.cplt.toml` can never add a subscription.
/// Allowlist subscriptions (security-critical, fail-closed) are a future feature.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct SubscriptionsConfig {
    /// Refresh cadence: "manual" (default), "daily", or "weekly".
    pub refresh: Option<String>,
    /// Blocklist subscription sources. Each entry is a bare URL string or a
    /// `{ url, sha256 }` table with an optional pinned hash (recommended).
    pub blocklists: Vec<BlocklistSource>,
}

/// One blocklist subscription source: a bare URL, or a table with an optional
/// pinned SHA256. Deserialized untagged so both TOML forms work:
///
/// ```toml
/// blocklists = [
///   "https://example.com/blocklist.txt",
///   { url = "https://example.com/pinned.txt", sha256 = "abc123..." },
/// ]
/// ```
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum BlocklistSource {
    /// A bare URL string (unpinned — loads because blocklists are tighten-only).
    Url(String),
    /// A URL with an optional pinned SHA256 (verified after download).
    Pinned {
        url: String,
        #[serde(default)]
        sha256: Option<String>,
    },
}

impl BlocklistSource {
    /// The subscription URL, regardless of form.
    pub fn url(&self) -> &str {
        match self {
            Self::Url(u) | Self::Pinned { url: u, .. } => u,
        }
    }

    /// The pinned SHA256, if any.
    pub fn sha256(&self) -> Option<&str> {
        match self {
            Self::Url(_) => None,
            Self::Pinned { sha256, .. } => sha256.as_deref(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct AllowConfig {
    /// Additional paths to allow reading.
    pub read: Vec<String>,
    /// Additional paths to allow writing.
    pub write: Vec<String>,
    /// Additional trees to allow executing binaries from (read + exec, never
    /// write). DANGEROUS: see `allow.exec` in the key registry.
    pub exec: Vec<String>,
    /// Unix socket paths to allow access to.
    pub socket: Vec<String>,
    /// Additional outbound TCP ports beyond 443.
    pub ports: Vec<u16>,
    /// Localhost ports to allow (localhost is blocked by default).
    pub localhost: Vec<u16>,
    /// Domains to add to the proxy allowlist (#482).
    ///
    /// Widens an allowlist that is already in force and does **not** turn one
    /// on. Every other `allow.*` key adds a permission without removing one —
    /// `allow.read` does not mean "only read this" — so this must not be the
    /// key that silently switches a session to fail-closed.
    pub domains: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct DenyConfig {
    /// Additional paths to explicitly deny.
    pub paths: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct SandboxConfig {
    /// Preferred AI coding agent (default: auto-detect from PATH).
    /// Use this instead of always passing --agent on the command line.
    pub agent: Option<String>,
    /// Named policy preset that sets a baseline for the five sandbox toggles
    /// (allow_localhost_any, allow_env_files, allow_tmp_exec, allow_docker,
    /// allow_lifecycle_scripts). Individual keys/flags still override it.
    /// One of "strict", "standard", "permissive", "full-trust". Default: none
    /// (equivalent to "standard" — a no-op baseline).
    pub preset: Option<Preset>,
    /// Run sandbox-exec validation test on startup (default: true).
    pub validate: Option<bool>,
    /// Write the per-session agent-facing sandbox brief to the scratch dir
    /// (default: false — opt-in). Enable with `--brief` or
    /// `sandbox.brief = true`.
    pub brief: Option<bool>,
    /// Route OpenCode's GitHub MCP entry through cplt's read-only proxy
    /// (default: true, #797).
    pub github_mcp_proxy: Option<bool>,
    /// Broker the local MCP servers that have a spec in
    /// `~/.config/cplt/mcp/` (default: true, #824).
    pub mcp_broker: Option<bool>,
    /// Also strip vendor auth headers (`x-honeycomb-team`, `api-key`,
    /// `x-api-key`, `dd-api-key`) from OTLP headers (#878). Unset: off, with a
    /// nudge; `cplt config init` writes true.
    pub strip_otlp_vendor_auth: Option<bool>,
    /// Also inject the managed sandbox block into the project's `AGENTS.md`
    /// (default: false — opt-in, since it writes into the user's repo).
    /// Requires `brief`: with the brief off, this never fires.
    pub agents_md: Option<bool>,
    /// Allow reading .env files and private keys in project dir (default: false).
    pub allow_env_files: Option<bool>,
    /// Allow all localhost outbound (default: false).
    pub allow_localhost_any: Option<bool>,
    /// Extra env vars to pass through to the sandbox (beyond the safe allowlist).
    pub pass_env: Vec<String>,
    /// Additional repositories this project spans, as `--repo-dir` would name
    /// them. LOCAL-LAYER ONLY: a machine-wide list in `~/.config/cplt/config.toml`
    /// would attach to every session, and a `.cplt.toml` naming other trees as
    /// project-grade roots would be a repo granting paths. `Config::load_file`
    /// warns and clears it for the global file; the repo schema cannot express
    /// it at all. Entries are absolute or `~/`-prefixed and are validated by
    /// `validate_repo_dirs` at launch, on every launch, exactly like the flag.
    pub repo_dirs: Vec<String>,
    /// Inherit ALL env vars instead of using the safe allowlist (default: false).
    /// DANGEROUS: exposes cloud credentials, npm tokens, database URLs, etc.
    pub inherit_env: Option<bool>,
    /// Allow npm/yarn/pnpm lifecycle scripts (postinstall hooks) to run (default: false).
    /// These are blocked by default to prevent supply chain attacks.
    pub allow_lifecycle_scripts: Option<bool>,
    /// Allow GPG commit/tag signing inside the sandbox (default: false).
    /// DANGEROUS: exposes GPG agent socket, allowing signature requests.
    /// Private keys remain protected — only the agent socket and public
    /// keyring are accessible. See SECURITY.md for risk analysis.
    pub allow_gpg_signing: Option<bool>,
    /// Deny the macOS pasteboard (`com.apple.pasteboard`) to the sandboxed
    /// agent (default: true). Whatever was last copied — a password out of a
    /// password manager, most of the time — is otherwise readable with a bare
    /// `pbpaste`. Turn it off with `--allow-clipboard` or `deny_clipboard =
    /// false`. No effect on Linux, which has no pasteboard Mach service.
    pub deny_clipboard: Option<bool>,
    /// Allow JVM Attach API unix sockets in /tmp (default: false).
    /// Needed for JVM testing frameworks that use runtime self-attach
    /// (MockK inline mocking, Mockito inline, ByteBuddy agent loading).
    /// Only allows sockets matching /tmp/.java_pid<PID> — SSH agent and
    /// all other unix sockets remain blocked.
    pub allow_jvm_attach: Option<bool>,
    /// Allow MSBuild worker-node unix sockets in /tmp (default: false).
    /// Needed for `dotnet build`, which forks worker nodes that communicate
    /// with the client over a Unix domain socket at /tmp/MSBuild<PID>.
    /// This does NOT allow the persistent MSBuild Server (MSBuildServer-<hash>),
    /// which stays blocked — reuse of that server is also disabled via
    /// DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER=1. SSH agent and all other unix
    /// sockets remain blocked.
    pub allow_msbuild: Option<bool>,
    /// Install a cplt-managed Gradle init script in the Gradle user home
    /// (`$GRADLE_USER_HOME/init.d/` or `~/.gradle/init.d/`) that applies the
    /// preferIPv4Stack workaround inside the sandbox (default: false).
    /// Opt-in: writes to a tool config dir, so it is off unless the
    /// user asks for it.
    pub gradle_init: Option<bool>,
    /// Deny creating a `.git` entry below a writable root (default: false,
    /// macOS only). See `sandbox_profile::emit_nested_gitdir_denies` (#576).
    pub deny_nested_git: Option<bool>,
    /// Keep host-run tool downloads and settings read-only in the sandbox
    /// (default: false, #264). See `sandbox_policy::READONLY_HOST_TOOL_TWINS`.
    pub readonly_host_tool_paths: Option<bool>,
    pub refuse_cache_exec_links: Option<bool>,
    /// Refuse a launch whose configured controls cannot be enforced here
    /// (#386). `config init` writes `true`; unset keeps the warning.
    pub refuse_unenforced: Option<bool>,
    /// Deny key files (`*.pem`, `*.key`, `*.keystore`, ...) by extension, not
    /// only files named exactly `.pem` (default: false, macOS only). See
    /// `SENSITIVE_KEY_FILE_EXTENSION_PATTERNS`.
    pub deny_key_files_by_extension: Option<bool>,
    /// Narrower macOS reads: named preference domains, per-user temp and
    /// cache dirs, cache denies after grants (default: false, macOS only).
    pub strict_macos_reads: Option<bool>,
    /// Keep pnpm's XDG config dir read-only and deny its token files
    /// (`auth.ini`, `rc`) (default: false). See `sandbox_policy::pnpm_config_dirs`.
    pub protect_pnpm_config: Option<bool>,
    /// Refuse to launch when a repository's `.cplt.toml` cannot be read or
    /// parsed, instead of warning and launching without its `[deny]`
    /// (default: false, #385 M-01).
    pub refuse_invalid_repo_config: Option<bool>,
    /// For an OpenCode launch in a repository with no `cplt trust` approval,
    /// set `OPENCODE_DISABLE_PROJECT_CONFIG` (default: false, #732).
    pub skip_untrusted_opencode_config: Option<bool>,
    /// Withdraw execve from `~/.copilot` (default: false, Linux only, #324).
    pub deny_copilot_dir_exec: Option<bool>,
    /// Keep `~/.copilot/agents/` and `permissions-config.json` writable
    /// (default: true for an unset key, false in new configs, #906).
    pub allow_copilot_host_persistence: Option<bool>,
    /// Linux: mask a missing agent host-persistence directory with an empty
    /// read-only mount (default: false for an unset key, true in new configs).
    pub mask_missing_deny_paths: Option<bool>,
    /// Allow Docker/Colima/OrbStack access inside the sandbox (default: false).
    /// DANGEROUS: Docker can mount any host path via container volumes, completely
    /// bypassing sandbox filesystem restrictions. Only enable if you trust the
    /// agent's container usage.
    pub allow_docker: Option<bool>,
    /// Allow only the rootless Docker/Podman sockets under `$XDG_RUNTIME_DIR`
    /// (default: false, Linux only, #782). DANGEROUS: a rootless container
    /// runs as you, outside the sandbox. `allow_docker` wins if both are set.
    pub allow_rootless_docker: Option<bool>,
    /// Allow process execution from system temp directories (default: false).
    /// DANGEROUS: re-enables exec from /private/tmp and /private/var/folders.
    pub allow_tmp_exec: Option<bool>,
    /// Specific ~/Library/Caches subdirectories to allow process execution from.
    /// e.g. `["ms-playwright", "pnpm/dlx"]` to allow Playwright and pnpm dlx caches.
    /// No exec is allowed from ~/Library/Caches by default (binary-drop staging risk).
    pub allow_cache_exec: Vec<String>,
    /// Allow process execution from ALL ~/Library/Caches subdirectories (default: false).
    /// DANGEROUS: much broader than allow_cache_exec — prefer specific subdirs.
    pub allow_cache_exec_any: Option<bool>,
    /// Let the sandboxed agent launch ANY application outside the sandbox
    /// (default: false).
    ///
    /// Granted for OAuth code flows, but Launch Services starts the target
    /// through launchd, outside the Seatbelt profile. Cannot be scoped: SBPL's
    /// `lsopen` takes no filter, and LSOpenCFURLRef() reaches it without the
    /// `open` binary (#251).
    pub allow_browser: Option<bool>,
    /// EXPERIMENTAL (default: false). Drop the macOS Keychain grant for runs
    /// where the agent has a credential it can reach without it (#242).
    ///
    /// Off by default on purpose: when this misjudges an agent the user can
    /// neither authenticate nor recover from inside the sandbox, because the
    /// recovery path *is* the credential store the trade just removed.
    pub keychain_substitute: Option<bool>,
    /// Grant read-only access to the three build-host credential files,
    /// `~/.npmrc`, `~/.gradle/gradle.properties` and `~/.m2/settings.xml`
    /// (default: false, #463). DANGEROUS: the agent can read every token in
    /// them, not only the one the project needs. Config-only.
    pub allow_build_credentials: Option<bool>,
    /// Grant a cplt-owned, per-repository directory for sub-agent worktrees
    /// (default: false, #531). Read, write and execute on
    /// `~/.cplt-worktrees/<fingerprint>`, exported as `CPLT_WORKTREE_ROOT`.
    /// User config only (global or local): `.cplt.toml` cannot propose it,
    /// because it grants a new executable tree outside the checkout.
    pub allow_git_worktrees: Option<bool>,
    /// Linux: let the agent write `.git/config` (#386). Unset keeps the old
    /// behaviour (writable); new configs write `false`, which re-binds it
    /// read-only under bubblewrap. macOS always denies the write.
    pub allow_git_config_write: Option<bool>,
    /// How many directories the worktree-link walk visits before it stops and
    /// fails the launch (default: 100000). Only read with
    /// `allow_git_worktrees` on.
    pub worktree_walk_max_dirs: Option<u64>,
    /// Enable per-session scratch directory for TMPDIR redirect (default: true).
    /// Creates an executable temp dir so tools like `go test` and `mise` can work.
    pub scratch_dir: Option<bool>,
    /// Print the post-session project-change and network audit reports (default: true).
    /// After the sandboxed agent exits, cplt diffs the working tree against a
    /// pinned baseline commit (captured before the run) and prints the net
    /// changes and bounded proxy CONNECT evidence to stderr. Suppressed by `quiet`.
    pub audit: Option<bool>,
    /// Use Bubblewrap for namespace isolation on Linux (default: auto-detect).
    /// - `true`: Always use bwrap (fail if unavailable)
    /// - `false`: Never use bwrap (Landlock+seccomp only)
    /// - Not set: Auto-detect and use if available (graceful degradation)
    pub use_bubblewrap: Option<bool>,
    /// Suppress the startup configuration summary and non-essential info messages.
    /// Errors and warnings are always shown. (default: false)
    pub quiet: Option<bool>,
    /// Skip the confirmation prompt at startup (default: false).
    /// Equivalent to always passing --yes on the command line.
    pub yes: Option<bool>,
    /// Enable the gh CLI proxy that blocks destructive GitHub operations (default: false).
    /// When enabled, a wrapper script intercepts `gh` commands and applies a policy that
    /// blocks destructive write operations (delete repo, merge PR, etc.) while allowing
    /// safe reads. Default-deny for unrecognized commands.
    pub gh_proxy: Option<bool>,
    /// Enable git push prevention (default: false).
    /// When enabled, a wrapper script intercepts `git` commands and blocks `push` and
    /// `request-pull` while allowing all other git operations.
    pub git_push_prevention: Option<bool>,
}

/// Resolved gh proxy policy — immutable once computed at sandbox launch.
/// Passed to the `gate()` function and baked into wrapper script flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GhGuardPolicy {
    pub enabled: bool,
    pub mode: EnforcementMode,
    pub scope_check: bool,
    pub block_auth_token: bool,
    pub inject_token: bool,
    pub unknown_command: UnknownCommandPolicy,
    /// Allow `gh api` write operations (POST/PATCH/PUT and input flags),
    /// scope-checked to the current repo. GraphQL remains blocked.
    pub allow_api_write: bool,
    /// Allow `gh pr merge` under the ruleset condition in
    /// `gh_proxy::check_merge_protection`.
    pub allow_pr_merge: bool,
    /// Explicit `gh_guard.hosts`, lowercased. An unset list scopes only
    /// github.com remotes and does not restrict extension pins.
    pub hosts: Option<Vec<String>>,
    /// gh extensions the guard lets run (`gh_guard.allow_extensions`). Global config only.
    pub allow_extensions: Vec<String>,
}

impl Default for GhGuardPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: EnforcementMode::Block,
            scope_check: true,
            block_auth_token: true,
            inject_token: false,
            unknown_command: UnknownCommandPolicy::Block,
            allow_api_write: false,
            allow_pr_merge: false,
            hosts: None,
            allow_extensions: Vec::new(),
        }
    }
}

/// Resolved git guard policy — immutable once computed at sandbox launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitGuardPolicy {
    pub enabled: bool,
    pub mode: EnforcementMode,
    pub prevent_push: bool,
    pub prevent_force_push: bool,
    pub protect_default_branch_only: bool,
    pub allow_push: Vec<ResolvedPushRule>,
}

impl Default for GitGuardPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: EnforcementMode::Block,
            prevent_push: true,
            prevent_force_push: true,
            protect_default_branch_only: false,
            allow_push: Vec::new(),
        }
    }
}

/// Resolved push rule (validated at config load time).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ResolvedPushRule {
    pub remote: Option<String>,
    pub branches: Vec<String>,
    pub force: bool,
    /// Normalized URL of `remote` as it resolved in the launch repository,
    /// filled in at wrapper-install time by
    /// [`crate::gh_proxy::resolve_push_rule_urls`]. Not a config key.
    ///
    /// A remote *name* is not a repository identity: every repo has an
    /// `origin`. Pinning the name to the URL it had at launch is what stops a
    /// rule written for this repo's `origin` from authorizing a push to some
    /// other repo's `origin` (#215). `None` means the name could not be
    /// resolved at launch; such a rule matches nothing, because a bare name
    /// would match every repository's remote of that name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// One row of the startup summary's `Repositories:` block.
///
/// Built by the launcher, which is where the trusted git and the validated
/// named roots both live; the summary only formats it. A persisted root — the
/// one the user has forgotten about — is exactly what this block exists to
/// make visible, so every row carries where it was named.
#[derive(Debug, Clone)]
pub struct RepoSummaryRow {
    /// `owner/name`, or a fallback when the origin is not a GitHub URL.
    pub name: String,
    /// The checkout on disk. Always shown: two checkouts of one repository are
    /// legal, so the name alone does not identify a row.
    pub path: std::path::PathBuf,
    /// Where the root was named: `launch repository`, `--repo-dir`, or
    /// `local config`.
    pub source: &'static str,
    /// Whether `name` is a real `owner/name` from a GitHub origin.
    ///
    /// A root whose origin is not a GitHub URL is a named root for files,
    /// `[deny]`, the audit and the git guard, and is **not** in the gh scope —
    /// the launch says so, and anything else describing the root has to agree
    /// or the agent is told it can target a repository `gh` will refuse.
    pub github: bool,
    /// What naming the root changed about file access.
    ///
    /// A root nested inside the project directory already inherited the
    /// project's grant, so naming it adds identity, not access. A root outside
    /// it is a new read/write/execute tree — a second place the agent can drop
    /// a binary and run it — and the summary has to say which of the two the
    /// operator is looking at, because they are the same row otherwise.
    pub grant: RepoGrant,
}

/// Whether a named root's grant is new, or inherited from the project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RepoGrant {
    /// The launch repository. Its grant is the project grant.
    Launch,
    /// Inside the project directory: no file access this session did not
    /// already have.
    Inherited,
    /// Outside the project directory: read, write and execute on a tree the
    /// session would not otherwise reach.
    NewTree,
}

impl RepoGrant {
    /// The summary's third column. Empty for the launch repository, whose
    /// source column already says what it is.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            RepoGrant::Launch => "",
            RepoGrant::Inherited => "inside the project directory, no new file access",
            RepoGrant::NewTree => "new read/write/exec tree",
        }
    }
}

/// Resolved configuration after merging config file + CLI flags.
/// All paths are expanded and canonicalized.
#[derive(Debug)]
pub struct Resolved {
    /// Which layer of the ladder supplied each boolean, in `BOOL_KEYS` order.
    /// Read it with [`Resolved::bool_layer`] rather than by index.
    pub bool_layers: Vec<crate::config::registry::ConfigLayer>,
    pub with_proxy: bool,
    /// Force all egress through the proxy (proxy mandatory, kernel egress
    /// restricted to the proxy port, fail-closed). See #53.
    pub proxy_forced: bool,
    /// `proxy.deny_dns` (#653), raw. Only takes effect with `proxy_forced`.
    pub deny_dns: bool,
    /// `proxy.netns` (#114), raw. Linux + bubblewrap only.
    pub netns: bool,
    /// Proxy-side GitHub token injection (#820).
    pub inject_github_token: bool,
    pub proxy_port: u16,
    pub blocked_domains: Option<PathBuf>,
    pub allowed_domains: Option<PathBuf>,
    /// Fail-closed networking opt-in (#52): restrict egress to the agent's
    /// built-in default allowlist merged with `allowed_domains`. Already
    /// reconciled with `--allow-all-domains` (which forces this off).
    pub default_allowlist: bool,
    /// Escape hatch (#52): force allow-all for this run, disabling BOTH the
    /// default allowlist and any explicit `allowed_domains` file.
    pub allow_all_domains: bool,
    pub proxy_log_file: Option<PathBuf>,
    pub proxy_log_level: crate::proxy::ProxyLogLevel,
    pub proxy_log_level_explicit: bool,
    pub proxy_timeout: std::time::Duration,
    /// Parsed upstream (corporate) proxy to forward CONNECT tunnels through.
    /// `None` = direct connections (unchanged behavior).
    pub proxy_upstream: Option<crate::proxy::UpstreamProxy>,
    /// Normalized hosts that bypass the upstream proxy and connect directly
    /// (NO_PROXY semantics). Merged from config, CLI, and the `NO_PROXY` env.
    /// A no-op when `proxy_upstream` is `None`.
    pub proxy_upstream_no_proxy: Vec<String>,
    /// Resolved blocklist subscriptions (issue #144, Phase 1). Empty blocklists
    /// = feature off (behaviour byte-identical to today). Cached lists are
    /// UNIONed into the effective blocklist. GLOBAL-only, tighten-only, fail-open.
    pub proxy_subscriptions: crate::subscriptions::SubscriptionSet,
    pub allow_private_domains: Vec<String>,
    /// The subset of `allow_private_domains` that came from a trust-approved
    /// `[propose.proxy] allow_private_domains` in the repo `.cplt.toml`.
    /// Tracked separately because nothing re-reads that source mid-session, so
    /// the proxy must not put these under its 5-second config reload (#186).
    pub repo_private_domains: Vec<String>,
    /// The managed layer (#1095) applied to this config, if any. Its domains
    /// are frozen for the session like the repo ones: nothing re-reads it.
    pub managed: Option<super::managed::ManagedConfig>,
    pub allow_read: Vec<PathBuf>,
    pub allow_write: Vec<PathBuf>,
    /// Which config layer wrote each explicit `allow_write` entry, so a
    /// refusal can name the command that removes it (#1095). Env-derived
    /// tool grants are not listed.
    pub allow_write_layers: Vec<(PathBuf, crate::sandbox::GrantLayer)>,
    /// Tool roots relocated by parent env (`CARGO_HOME`, ...), set by the host
    /// probe. Kept here so the launch confirmation hash covers them.
    pub tool_roots: Vec<crate::sandbox::ToolRoot>,
    /// The `--allow-write-state` grants (also in `allow_write`), as resolved
    /// once at launch; the exit audit leaves them out of its unaudited list.
    pub allow_write_state: Vec<PathBuf>,
    /// Trees the agent may execute binaries from (`allow.exec` / `--allow-exec`).
    /// Read + execute, never write — see `sandbox::validate_exec_grants`.
    pub allow_exec: Vec<PathBuf>,
    pub allow_socket: Vec<PathBuf>,
    pub deny_paths: Vec<PathBuf>,
    pub allow_ports: Vec<u16>,
    pub allow_localhost: Vec<u16>,
    /// Domains added to the proxy allowlist by `allow.domains` and by any
    /// trust-approved `[propose.allow] domains`. Widens an active allowlist;
    /// never activates one.
    pub allow_domains: Vec<String>,
    pub allow_localhost_any: bool,
    /// `allow_localhost_any` was asked for but `proxy.forced` turned it off
    /// (see [`Resolved::reconcile_proxy_forced`]), so `cplt doctor` can say so.
    pub localhost_any_ignored: bool,
    pub allow_env_files: bool,
    pub no_validate: bool,
    pub brief: bool,
    pub github_mcp_proxy: bool,
    pub mcp_broker: bool,
    pub strip_otlp_vendor_auth: bool,
    pub agents_md: bool,
    pub pass_env: Vec<String>,
    pub inherit_env: bool,
    pub allow_lifecycle_scripts: bool,
    pub allow_gpg_signing: bool,
    pub deny_clipboard: bool,
    pub allow_jvm_attach: bool,
    pub allow_msbuild: bool,
    pub gradle_init: bool,
    pub deny_nested_git: bool,
    pub readonly_host_tool_paths: bool,
    pub refuse_cache_exec_links: bool,
    pub refuse_unenforced: bool,
    pub deny_key_files_by_extension: bool,
    pub strict_macos_reads: bool,
    pub protect_pnpm_config: bool,
    pub refuse_invalid_repo_config: bool,
    pub skip_untrusted_opencode_config: bool,
    pub deny_copilot_dir_exec: bool,
    pub allow_copilot_host_persistence: bool,
    pub mask_missing_deny_paths: bool,
    pub allow_docker: bool,
    pub allow_rootless_docker: bool,
    pub allow_tmp_exec: bool,
    pub allow_cache_exec: Vec<String>,
    pub allow_cache_exec_any: bool,
    pub allow_browser: bool,
    /// Trade the macOS Keychain grant for a credential the agent can reach
    /// without it (`sandbox.keychain_substitute`). `None` = per-agent default,
    /// see [`crate::sandbox::keychain_substitute_enabled`].
    pub keychain_substitute: Option<bool>,
    /// `sandbox.allow_build_credentials` (#463). Expanded into `allow_read`
    /// by `sandbox::build_credential_grants` at probe time.
    pub allow_build_credentials: bool,
    /// `sandbox.allow_git_worktrees` (#531), default false.
    pub allow_git_worktrees: bool,
    /// `sandbox.allow_git_config_write` (#386). Baseline `true`, so an
    /// existing config keeps a writable `.git/config` on Linux.
    pub allow_git_config_write: bool,
    /// `sandbox.worktree_walk_max_dirs`, default
    /// [`crate::worktrees::DEFAULT_WALK_MAX_DIRS`].
    pub worktree_walk_max_dirs: usize,
    pub scratch_dir: bool,
    pub use_bubblewrap: Option<bool>,
    pub quiet: bool,
    /// Print the post-session project-change and network audit reports (default: true).
    pub audit: bool,
    pub yes: bool,
    pub gh_guard: GhGuardPolicy,
    pub git_guard: GitGuardPolicy,
    /// Active policy preset after merging CLI + config (None = no preset given).
    /// Purely informational — the baseline it implies is already applied to the
    /// individual toggle fields above. Used for the startup summary / config show.
    pub preset: Option<Preset>,
    /// Preferred agent from config (None = auto-detect).
    pub agent: Option<String>,
    /// Env vars to strip from the sandbox environment (from repo config [deny] section).
    pub deny_env: Vec<String>,
    /// Variables a repository's `deny.env` names and cplt sets itself: the
    /// user's own value is dropped, cplt's stays.
    pub drop_user_env: Vec<String>,
}

/// CLI flag values to merge with the config file.
///
/// Booleans default to `false` (secure default). The merge logic treats
/// `true` as an explicit CLI override.
#[derive(Debug, Default)]
pub struct CliFlags {
    /// Policy preset from `--preset` (None = not given). CLI wins over config.
    pub preset: Option<Preset>,
    pub proxy: FeatureToggle,
    pub proxy_forced: FeatureToggle,
    /// `--inject-github-token` / `--no-inject-github-token` (#820).
    pub inject_github_token: FeatureToggle,
    pub proxy_port: Option<u16>,
    pub blocked_domains: Option<PathBuf>,
    pub allowed_domains: Option<PathBuf>,
    /// `--default-allowlist` (on) vs `--allow-all-domains` (off); off wins.
    /// Resolved against `proxy.default_allowlist` config.
    pub default_allowlist: FeatureToggle,
    /// `--allow-all-domains`: force allow-all for this run (escape hatch).
    pub allow_all_domains: bool,
    pub proxy_log_file: Option<PathBuf>,
    pub proxy_log_level: Option<crate::proxy::ProxyLogLevel>,
    pub proxy_timeout: Option<u64>,
    /// Upstream proxy URL from `--proxy-upstream` (unparsed; validated in merge).
    pub proxy_upstream: Option<String>,
    /// Hosts to bypass the upstream proxy, from `--proxy-upstream-no-proxy`
    /// (repeatable). When non-empty, overrides the config list; the ambient
    /// `NO_PROXY` env is merged on top of whichever wins.
    pub proxy_upstream_no_proxy: Vec<String>,
    pub allow_private_domains: Vec<String>,
    pub allow_read: Vec<PathBuf>,
    pub allow_write: Vec<PathBuf>,
    pub allow_exec: Vec<PathBuf>,
    pub allow_socket: Vec<PathBuf>,
    pub deny_paths: Vec<PathBuf>,
    pub allow_ports: Vec<u16>,
    pub allow_localhost: Vec<u16>,
    /// Preset-controlled toggle: tri-state so `--no-allow-localhost-any` can
    /// force it off, overriding a permissive/full-trust preset baseline.
    pub allow_localhost_any: FeatureToggle,
    /// Preset-controlled toggle (see `allow_localhost_any`).
    pub allow_env_files: FeatureToggle,
    pub no_validate: bool,
    /// `--brief` / `--no-brief`: the agent-facing sandbox brief for this run.
    /// Tri-state so a config `sandbox.brief = true` can be turned off for one
    /// run without editing the config.
    pub brief: FeatureToggle,
    /// `--github-mcp-proxy` / `--no-github-mcp-proxy` (#797).
    pub github_mcp_proxy: FeatureToggle,
    /// `--agents-md` / `--no-agents-md`: the managed AGENTS.md block for this
    /// run. Still gated on `brief`, exactly like `sandbox.agents_md`, so
    /// `--no-brief` suppresses it too.
    pub agents_md: FeatureToggle,
    pub pass_env: Vec<String>,
    pub inherit_env: bool,
    /// Preset-controlled toggle (see `allow_localhost_any`).
    pub allow_lifecycle_scripts: FeatureToggle,
    pub allow_gpg_signing: bool,
    pub deny_clipboard: FeatureToggle,
    pub allow_jvm_attach: bool,
    pub allow_msbuild: bool,
    /// Preset-controlled toggle (see `allow_localhost_any`).
    pub allow_docker: FeatureToggle,
    pub allow_rootless_docker: FeatureToggle,
    /// Preset-controlled toggle (see `allow_localhost_any`).
    pub allow_tmp_exec: FeatureToggle,
    pub allow_cache_exec: Vec<String>,
    pub allow_cache_exec_any: bool,
    pub allow_browser: bool,
    pub scratch: FeatureToggle,
    pub use_bubblewrap: FeatureToggle,
    pub quiet: FeatureToggle,
    /// Post-session project-change and network audit reports (default on; `--no-audit` off).
    pub audit: FeatureToggle,
    pub yes: FeatureToggle,
    pub gh_guard: FeatureToggle,
    pub git_push_prevention: FeatureToggle,
}

/// Result of loading a config file from disk.
pub struct LoadedConfig {
    pub config: Config,
    pub path: PathBuf,
    /// Raw TOML text (retained for validation).
    pub raw: String,
}
