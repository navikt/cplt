//! Config file loading, parsing, and CLI-flag merging.

use std::path::{Path, PathBuf};

use super::error::ConfigError;
use super::path::{
    allow_path_credential_hop, config_dir, config_path, credential_hop_message, expand_tilde,
    lexically_normalized, resolve_allow_path, resolve_config_path, resolve_repo_path,
};
use super::registry::ConfigLayer;
use super::types::{
    CliFlags, Config, EnforcementMode, GhGuardPolicy, GitGuardPolicy, LoadedConfig, Preset,
    Resolved, ResolvedPushRule, UnknownCommandPolicy,
};
use crate::sandbox::{GrantLayer, HardeningCategory, validate_sbpl_path};
use crate::ui;

impl Config {
    /// Load config file without printing anything.
    /// Returns `None` if no config file exists (HOME unset or file absent).
    /// Returns `Err` if the file exists but can't be read or parsed.
    pub fn load_file() -> Result<Option<LoadedConfig>, ConfigError> {
        let Some(path) = config_path() else {
            return Ok(None);
        };

        // Only a missing file means "no config". Any other failure — EACCES on
        // the file or a parent, EIO, a symlink loop — stops the launch: running
        // with defaults would silently drop whatever the file restricts (#385).
        let raw = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) if super::error::is_absent(&e, &path) => return Ok(None),
            Err(e) => return Err(ConfigError::FileRead { path, source: e }),
        };

        // Forward-compatible load: unknown keys (e.g. options from a newer cplt
        // version, or typos) are collected and warned about but do NOT fail the
        // load. Validity is derived from the struct definitions via serde_ignored,
        // so there is no key list to keep in sync with the config schema.
        let (mut config, unknown_keys) = super::validation::deserialize_collecting_unknowns(&raw)
            .map_err(|e| ConfigError::TomlParse {
            path: path.display().to_string(),
            source: e,
        })?;

        // `sandbox.repo_dirs` is local-layer only. The global file is a serde
        // struct, so it parses the key happily and would otherwise be dropped
        // downstream without a word — a silent scope discrepancy between what
        // the file says and what the session spans. Say so and drop it.
        if !config.sandbox.repo_dirs.is_empty() {
            ui::warn(&format!(
                "sandbox.repo_dirs in {} is ignored: a machine-wide repository list \
                 would attach to every session. Set it per project instead:\n  \
                 cplt config set --local sandbox.repo_dirs <DIR>",
                path.display()
            ));
            config.sandbox.repo_dirs.clear();
        }

        for key_path in &unknown_keys {
            // describe_unknown_key already includes "in [section]"; append the
            // file and the ignored note without repeating "in".
            ui::warn(&format!(
                "{}, ignored ({})",
                super::validation::describe_unknown_key(key_path),
                path.display()
            ));
        }

        Ok(Some(LoadedConfig { config, path, raw }))
    }

    /// Parse config from a TOML string (no I/O, no side effects).
    pub fn parse(s: &str) -> Result<Self, ConfigError> {
        toml::from_str(s).map_err(ConfigError::Toml)
    }

    /// Merge config file values with CLI flags.
    ///
    /// Precedence rules:
    /// - Booleans: explicit CLI flag > config > default
    /// - Scalars: CLI (if Some) > config > hardcoded default
    /// - Lists: union of config + CLI (both contribute)
    ///
    /// Returns an error if a deny path from config cannot be resolved
    /// (security-critical: silently dropping deny rules is dangerous).
    pub fn merge(&self, cli: CliFlags) -> Result<Resolved, ConfigError> {
        self.merge_with_no_proxy_env(cli, no_proxy_env_value())
    }

    /// Merge with the per-repo user config (#340) as a layer above this one.
    ///
    /// The ladder is `Default/Preset < Repo < Global < Local < CLI`: an approved
    /// `.cplt.toml` proposal is applied after this merge and only where no
    /// explicit layer set the key, except a proposal that turns a guard on,
    /// which wins over an explicit `false` (`apply_repo_config`). Booleans
    /// see local and global as separate layers, so the resolver can name which
    /// one a value came from (`Resolved::bool_layer`). Scalars and lists are
    /// overlaid first — local `Some` wins, lists union — and the rest of
    /// `merge` reads the overlaid struct, so nothing below has to learn about
    /// the new layer.
    pub fn merge_with_local(
        &self,
        local: Option<&Config>,
        cli: CliFlags,
    ) -> Result<Resolved, ConfigError> {
        match local {
            None => self.merge_with_no_proxy_env(cli, no_proxy_env_value()),
            Some(local) => {
                self.overlay(local)
                    .merge_inner(self, Some(local), cli, no_proxy_env_value())
            }
        }
    }

    /// Same as [`merge`](Self::merge) but with the ambient `NO_PROXY`/`no_proxy`
    /// value injected explicitly rather than read from the process environment.
    ///
    /// `merge` is the normal entry point (it reads the real environment); this
    /// variant exists so tests can exercise the NO_PROXY-merge path
    /// deterministically without mutating process-global env — which is UB under
    /// concurrent test threads (edition 2024) and would clobber a developer's
    /// real setting. Pass `None` for "no ambient NO_PROXY".
    pub fn merge_with_no_proxy_env(
        &self,
        cli: CliFlags,
        no_proxy_env: Option<String>,
    ) -> Result<Resolved, ConfigError> {
        self.merge_local_with_no_proxy_env(None, cli, no_proxy_env)
    }

    /// [`merge_with_local`](Self::merge_with_local) with the ambient
    /// `NO_PROXY` injected, for the same reason the variant above exists.
    pub fn merge_local_with_no_proxy_env(
        &self,
        local: Option<&Config>,
        cli: CliFlags,
        no_proxy_env: Option<String>,
    ) -> Result<Resolved, ConfigError> {
        match local {
            None => self.merge_inner(self, None, cli, no_proxy_env),
            Some(local) => self
                .overlay(local)
                .merge_inner(self, Some(local), cli, no_proxy_env),
        }
    }

    /// The merge itself. `self` is the config to read scalars and lists from —
    /// already overlaid with `local` when there is one — and `local` is passed
    /// separately only so the boolean ladder can tell the two layers apart.
    /// `global` is the config before the overlay, so a grant set in both files
    /// is recorded against both (#1095).
    fn merge_inner(
        &self,
        global: &Config,
        local: Option<&Config>,
        cli: CliFlags,
        no_proxy_env: Option<String>,
    ) -> Result<Resolved, ConfigError> {
        // `shell.skip` names agents. A typo would be accepted and skip
        // nothing, leaving the shim the user meant to remove in place.
        if let Some(bad) = self.shell.skip.iter().find(|s| {
            !crate::shim::shimmable()
                .any(|a| a.binary_name() == s.as_str() || a.binary_names().contains(&s.as_str()))
        }) {
            let known: Vec<&str> = crate::shim::shimmable()
                .flat_map(|a| a.binary_names().iter().copied())
                .collect();
            return Err(ConfigError::Validation(format!(
                "shell.skip names {bad:?}, which is not a known cplt-shimmable agent (known: {})",
                known.join(", ")
            )));
        }
        // Policy preset: sets a BASELINE spanning two axes — the five sandbox
        // toggles below AND the three safety features (gh_guard, git_guard,
        // proxy.forced). Precedence for the preset itself: CLI (--preset) wins
        // over config ([sandbox] preset). The baseline it implies is the
        // *lowest* layer for each field — explicit individual CLI flags and
        // config values still override it (see each
        // `*.to_option().or(config).unwrap_or(baseline)` for toggles and the
        // `.resolve(config.or(...).unwrap_or(baseline))` for the guards/proxy).
        let preset = cli
            .preset
            .or_else(|| local.and_then(|l| l.sandbox.preset))
            .or(self.sandbox.preset);
        // No preset == "standard" == cplt's hardcoded defaults (all five
        // toggles off, no guards, no forced proxy). Only `strict` turns the
        // safety features on.
        let baseline = preset.unwrap_or(Preset::Standard).baseline();

        // Every boolean setting, resolved by the registry-driven ladder in
        // `registry.rs` (CLI flag > config > preset baseline > default). The
        // ladder is written once, there; nothing below re-implements it.
        let bools = super::registry::ResolvedBools::resolve(&cli, local, self, baseline);

        let with_proxy = bools.with_proxy;

        // Forced-proxy egress (#53): when true the proxy is mandatory and kernel
        // egress is locked to the proxy port. Orchestration in main.rs enforces
        // proxy-on + fail-closed; the conflict with an explicitly disabled proxy
        // is reported there, so `--preset strict` with `proxy.enabled = false`
        // fails closed rather than silently.
        let proxy_forced = bools.proxy_forced;

        // Port: CLI (if provided) > config > 0 (OS-assigned ephemeral port)
        let proxy_port = cli.proxy_port.or(self.proxy.port).unwrap_or(0);

        // Blocked domains file: CLI > config, else none. There is no default
        // file; the built-in list and subscriptions apply either way
        // (`proxy_domains::blocklist`).
        let blocked_domains = cli
            .blocked_domains
            .or_else(|| self.proxy.blocked_domains.as_ref().map(|s| expand_tilde(s)));

        // Allowed domains: CLI > config
        let allowed_domains = cli
            .allowed_domains
            .or_else(|| self.proxy.allowed_domains.as_ref().map(|s| expand_tilde(s)));

        // Fail-closed networking opt-in (#52). The CLI layer is a pair:
        // `--default-allowlist` is the ON side and `--allow-all-domains` the OFF
        // side (off wins), assembled into the `FeatureToggle` in main.rs.
        // `--allow-all-domains` additionally forces allow-all: main.rs uses
        // `allow_all_domains` to clear any explicit `allowed_domains` file for
        // the run.
        let default_allowlist = bools.default_allowlist;
        let allow_all_domains = cli.allow_all_domains;

        // Proxy log file: CLI > config
        let proxy_log_file = cli
            .proxy_log_file
            .or_else(|| self.proxy.log_file.as_ref().map(|s| expand_tilde(s)));

        // Proxy log level: CLI > config > default (none)
        let proxy_log_level_explicit =
            cli.proxy_log_level.is_some() || self.proxy.log_level.is_some();
        let proxy_log_level = if let Some(level) = cli.proxy_log_level {
            level
        } else if let Some(ref level_str) = self.proxy.log_level {
            level_str.parse::<crate::proxy::ProxyLogLevel>()?
        } else {
            crate::proxy::ProxyLogLevel::None
        };

        // Proxy timeout: CLI > config > default (60s)
        let proxy_timeout =
            std::time::Duration::from_secs(cli.proxy_timeout.or(self.proxy.timeout).unwrap_or(60));

        // Upstream (corporate) proxy: CLI > config. Parse+validate the URL here so
        // a malformed value fails config loading (fail-closed) rather than being
        // silently ignored at connection time.
        let proxy_upstream = match cli.proxy_upstream.or_else(|| self.proxy.upstream.clone()) {
            Some(url) => Some(
                crate::proxy::UpstreamProxy::parse(&url)
                    .map_err(|e| ConfigError::Validation(format!("proxy.upstream: {e}")))?,
            ),
            None => None,
        };

        // Upstream no-proxy list: hosts that BYPASS the upstream and connect
        // DIRECTLY (standard NO_PROXY behavior). CLI over config (mirrors
        // proxy.upstream's precedence), then MERGE the ambient NO_PROXY/no_proxy
        // env so an existing corporate setup works out of the box. Every entry is
        // normalized (lowercase, leading dots stripped; empty and bare `*`
        // dropped). This is a no-op at runtime when proxy.upstream is unset — the
        // list is only consulted on the upstream-forward branch of the proxy.
        let proxy_upstream_no_proxy = {
            let base: Vec<String> = if cli.proxy_upstream_no_proxy.is_empty() {
                self.proxy.upstream_no_proxy.clone().unwrap_or_default()
            } else {
                cli.proxy_upstream_no_proxy.clone()
            };
            let mut merged: Vec<String> = base
                .iter()
                .filter_map(|e| crate::proxy::normalize_no_proxy_entry(e))
                .collect();
            if let Some(env) = no_proxy_env {
                merged.extend(crate::proxy::parse_no_proxy_list(&env));
            }
            merged.sort_unstable();
            merged.dedup();
            merged
        };

        // Blocklist subscriptions (issue #144, Phase 1). GLOBAL-only, tighten-only.
        // Parsed here so an invalid `refresh` value fails config loading (a typo
        // is surfaced, not silently ignored). The cache lives under the cplt
        // config dir (`~/.config/cplt/subscriptions/`) — OUTSIDE the sandbox's
        // writable set, so the agent cannot poison it. When no blocklists are
        // configured the set is empty and networking is unchanged from today.
        let proxy_subscriptions = {
            let refresh = match self.proxy.subscriptions.refresh.as_deref() {
                Some(s) => crate::subscriptions::RefreshInterval::parse(s)
                    .map_err(|e| ConfigError::Validation(format!("proxy.subscriptions.{e}")))?,
                None => crate::subscriptions::RefreshInterval::Manual,
            };
            let mut blocklists = Vec::new();
            for entry in &self.proxy.subscriptions.blocklists {
                let url = entry.url().trim().to_string();
                if url.is_empty() {
                    return Err(ConfigError::Validation(
                        "proxy.subscriptions.blocklists entry has an empty url".to_string(),
                    ));
                }
                // Scheme allowlist, enforced at config-load time. Only https:// is
                // fetched in production; file:// is permitted for a local mirror /
                // offline + test path. Rejecting anything else here catches junk,
                // `http://`, and `-`-prefixed values (which curl would otherwise try
                // to parse as flags) before they ever reach the fetcher.
                if !(url.starts_with("https://") || url.starts_with("file://")) {
                    return Err(ConfigError::Validation(format!(
                        "proxy.subscriptions.blocklists url {url:?} must start with \
                         https:// (or file:// for a local mirror)"
                    )));
                }
                blocklists.push(crate::subscriptions::BlocklistSubscription {
                    url,
                    sha256: entry.sha256().map(|s| s.trim().to_ascii_lowercase()),
                });
            }
            let cache_dir = config_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join("subscriptions");
            crate::subscriptions::SubscriptionSet {
                refresh,
                blocklists,
                cache_dir,
            }
        };

        // Allow private domains: merge CLI + config list, sort+dedup.
        // Validates that entries are non-empty (empty string would bypass private IP
        // check for all domains that match is_domain_match("", _), which is none — but
        // reject it anyway for clarity).
        // Normalized (lowercase, no trailing dot) at ingest: `is_domain_match`
        // normalizes the hostname but compares it against the raw pattern, so an
        // un-normalized entry like "Intern.NAV.no" or "a.nav.no." would never
        // match anything — contradicting the documented case-insensitive,
        // trailing-dot-stripped matching. File-sourced lists are already
        // normalized by `parse_lines_file`; this is the config/CLI path.
        let mut allow_private_domains: Vec<String> = self
            .proxy
            .allow_private_domains
            .clone()
            .unwrap_or_default()
            .into_iter()
            .chain(cli.allow_private_domains)
            .map(|d| crate::proxy::normalize_hostname(&d))
            .collect();
        allow_private_domains.sort_unstable();
        allow_private_domains.dedup();
        // An IP literal or inet_aton alias is blocked before DNS whatever this
        // list says, so the entry would do nothing. Say so and drop it (#1102).
        allow_private_domains.retain(|d| {
            let alias = crate::proxy::is_ip_alias(d);
            if alias {
                ui::warn(&crate::proxy::ip_alias_ignored_msg(d));
            }
            !alias
        });
        for domain in &allow_private_domains {
            if domain.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "proxy.allow_private_domains entry must not be empty".to_string(),
                ));
            }
        }

        // Allow-read: merge config + CLI
        let config_dir = config_path().and_then(|p| p.parent().map(std::path::Path::to_path_buf));
        let mut allow_read: Vec<PathBuf> = Vec::new();
        for s in &self.allow.read {
            match resolve_allow_path(s, config_dir.as_ref()) {
                Ok(p) => allow_read.push(p),
                Err(e) => {
                    ui::warn(&format!("Warning: allow.read path {s:?}: {e}"));
                }
            }
        }
        allow_read.extend(cli.allow_read);

        // Allow-write: merge config + CLI
        let mut allow_write: Vec<PathBuf> = Vec::new();
        let mut allow_write_layers = Vec::new();
        for s in &self.allow.write {
            match resolve_allow_path(s, config_dir.as_ref()) {
                Ok(p) => {
                    // Every layer that sets it: removing it from one leaves the other.
                    let in_local = local.is_some_and(|l| l.allow.write.contains(s));
                    if !in_local || global.allow.write.contains(s) {
                        allow_write_layers.push((p.clone(), GrantLayer::Global));
                    }
                    if in_local {
                        allow_write_layers.push((p.clone(), GrantLayer::Local));
                    }
                    allow_write.push(p);
                }
                Err(e) => {
                    ui::warn(&format!("Warning: allow.write path {s:?}: {e}"));
                }
            }
        }
        allow_write_layers.extend(cli.allow_write.iter().map(|p| (p.clone(), GrantLayer::Cli)));
        allow_write.extend(cli.allow_write);

        // Allow-exec: merge config + CLI. Read + execute, never write; the
        // overlap-with-a-writable-grant refusal lives in `sandbox::prepare`,
        // the one choke point that also sees the project dir and the
        // env-derived write grants (`merge_tool_path_env_overrides`).
        let mut allow_exec: Vec<PathBuf> = Vec::new();
        for s in &self.allow.exec {
            match resolve_allow_path(s, config_dir.as_ref()) {
                Ok(p) => allow_exec.push(p),
                Err(e) => {
                    ui::warn(&format!("Warning: allow.exec path {s:?}: {e}"));
                }
            }
        }
        allow_exec.extend(cli.allow_exec);

        // Allow-socket: merge config + CLI
        let mut allow_socket: Vec<PathBuf> = Vec::new();
        for s in &self.allow.socket {
            match resolve_allow_path(s, config_dir.as_ref()) {
                Ok(p) => allow_socket.push(p),
                Err(e) => {
                    ui::warn(&format!("Warning: allow.socket path {s:?}: {e}"));
                }
            }
        }
        allow_socket.extend(cli.allow_socket);

        // Deny-paths: merge config + CLI
        // SECURITY: config deny paths MUST resolve — a silently dropped deny is dangerous
        let mut deny_paths: Vec<PathBuf> = Vec::new();
        for s in &self.deny.paths {
            match resolve_config_path(s, config_dir.as_ref()) {
                Ok(p) => deny_paths.push(p),
                Err(e) => {
                    return Err(ConfigError::Validation(format!(
                        "deny.paths entry {s:?} cannot be resolved: {e}\n\
                         Fix the path in your config or remove it. \
                         Silently dropping deny rules is a security risk."
                    )));
                }
            }
        }
        deny_paths.extend(cli.deny_paths);

        // Validation is stored inverted: the registry key is `sandbox.validate`
        // (default on), `Resolved` carries `no_validate`.
        let no_validate = !bools.validate;

        // Brief: off unless asked for. `--brief` turns it on for one run,
        // `sandbox.brief = true` for good. cplt writing files an agent then
        // reads is a behaviour change, not a default.
        //
        // `--no-brief` is the way back out for one run: without it, config-on
        // could only be undone by editing the config, which is no use in a
        // shared repo or a CI job. Flag beats config in both directions.
        let brief = bools.brief;
        // AGENTS.md injection additionally writes into the user's repo, so it
        // is a second opt-in gated on `brief` — with the brief off, the
        // AGENTS.md block can never be written, whichever layer turned the
        // brief off.
        let agents_md = brief && bools.agents_md;

        let allow_env_files = bools.allow_env_files;

        // Allow-ports: merge config + CLI
        let mut allow_ports = self.allow.ports.clone();
        allow_ports.extend(cli.allow_ports);
        allow_ports.sort_unstable();
        allow_ports.dedup();

        // Allow-localhost: merge config + CLI
        let mut allow_localhost = self.allow.localhost.clone();
        allow_localhost.extend(cli.allow_localhost);
        allow_localhost.sort_unstable();
        allow_localhost.dedup();

        // Allow-domains: config only, plus whatever the repo proposed and the
        // user approved (added later, in `apply_repo_config`). Normalized the
        // same way every other domain list is, so `Example.COM.` and
        // `example.com` are one entry.
        let mut allow_domains: Vec<String> = self
            .allow
            .domains
            .iter()
            .map(|d| crate::proxy::normalize_hostname(d))
            .filter(|d| !d.is_empty())
            .collect();
        allow_domains.sort();
        allow_domains.dedup();

        let allow_localhost_any = bools.allow_localhost_any;

        // Pass-env: merge config + CLI
        let mut pass_env = self.sandbox.pass_env.clone();
        pass_env.extend(cli.pass_env);
        pass_env.sort_unstable();
        pass_env.dedup();

        let inherit_env = bools.inherit_env;

        let allow_lifecycle_scripts = bools.allow_lifecycle_scripts;

        let allow_gpg_signing = bools.allow_gpg_signing;

        let deny_clipboard = bools.deny_clipboard;

        let allow_jvm_attach = bools.allow_jvm_attach;

        let allow_msbuild = bools.allow_msbuild;

        // Config-only opt-in: writes a cplt-managed file into the Gradle user
        // home, a behaviour change the user must explicitly ask for, so there is
        // no CLI flag.
        let gradle_init = bools.gradle_init;

        let deny_nested_git = bools.deny_nested_git;
        let readonly_host_tool_paths = bools.readonly_host_tool_paths;
        let refuse_cache_exec_links = bools.refuse_cache_exec_links;
        let refuse_unenforced = bools.refuse_unenforced;
        let deny_key_files_by_extension = bools.deny_key_files_by_extension;
        let strict_macos_reads = bools.strict_macos_reads;
        let protect_pnpm_config = bools.protect_pnpm_config;

        let refuse_invalid_repo_config = bools.refuse_invalid_repo_config;
        let skip_untrusted_opencode_config = bools.skip_untrusted_opencode_config;
        let deny_copilot_dir_exec = bools.deny_copilot_dir_exec;
        let allow_copilot_host_persistence = bools.allow_copilot_host_persistence;
        let mask_missing_deny_paths = bools.mask_missing_deny_paths;

        let allow_docker = bools.allow_docker;
        let allow_rootless_docker = bools.allow_rootless_docker;

        let allow_tmp_exec = bools.allow_tmp_exec;

        // Allow-cache-exec: merge config + CLI (list of subdir names)
        let mut allow_cache_exec = self.sandbox.allow_cache_exec.clone();
        allow_cache_exec.extend(cli.allow_cache_exec);
        allow_cache_exec.sort_unstable();
        allow_cache_exec.dedup();

        let allow_cache_exec_any = bools.allow_cache_exec_any;

        let allow_browser = bools.allow_browser;

        // Config-only (#242). Unset means the per-agent default (on for
        // Copilot); `false` keeps the Keychain grant exactly as `needs_keychain()` says.
        let _ = bools.keychain_substitute; // resolved per agent at launch
        let keychain_substitute = self.sandbox.keychain_substitute;
        let allow_git_worktrees = bools.allow_git_worktrees;
        let allow_git_config_write = bools.allow_git_config_write;
        let worktree_walk_max_dirs = self
            .sandbox
            .worktree_walk_max_dirs
            .map_or(crate::worktrees::DEFAULT_WALK_MAX_DIRS, |n| {
                usize::try_from(n).unwrap_or(usize::MAX)
            });

        // Config-only (#463). Expanded into `allow_read` at probe time, where
        // `$HOME` and the final deny list are known.
        let allow_build_credentials = bools.allow_build_credentials;

        let scratch_dir = bools.scratch_dir;

        // Use-bubblewrap: tri-state. --use-bubblewrap/--no-bubblewrap resolve via
        // FeatureToggle (off wins if both set); otherwise fall through to config,
        // then None (auto-detect).
        let use_bubblewrap = cli
            .use_bubblewrap
            .to_option()
            .or(self.sandbox.use_bubblewrap);

        let quiet = bools.quiet;
        let audit = bools.audit;
        let yes = bools.yes;

        // gh-guard. `gh_guard.enabled` folds in the deprecated
        // `sandbox.gh_proxy` spelling at the config layer of the ladder; the
        // sub-options are config-only booleans on the same ladder, so a future
        // `--gh-guard-no-scope-check` only has to grow a CLI column.
        let gh_guard = GhGuardPolicy {
            enabled: bools.gh_guard_enabled,
            mode: self.gh_guard.mode.unwrap_or(EnforcementMode::Block),
            scope_check: bools.gh_scope_check,
            block_auth_token: bools.gh_block_auth_token,
            inject_token: bools.gh_inject_token,
            unknown_command: self
                .gh_guard
                .unknown_command
                .unwrap_or(UnknownCommandPolicy::Block),
            allow_api_write: bools.gh_allow_api_write,
            allow_pr_merge: bools.gh_allow_pr_merge,
            hosts: match &self.gh_guard.hosts {
                Some(hosts) => {
                    super::validation::validate_gh_hosts(hosts)?;
                    Some(hosts.iter().map(|h| h.to_ascii_lowercase()).collect())
                }
                None => None,
            },
            allow_extensions: match &self.gh_guard.allow_extensions {
                Some(names) => {
                    names
                        .iter()
                        .try_for_each(|n| super::validation::validate_gh_extension(n))?;
                    names.clone()
                }
                None => Vec::new(),
            },
        };

        // An `allow_push` rule that names neither a remote nor any branch
        // constrains nothing: `matches_allow_push_rule` would return true for
        // every non-force push, silently defeating `prevent_push`. That is
        // never what the operator meant — most often it is a typo (`remto =`,
        // `brnach =`) whose misspelled key was dropped as unknown, leaving the
        // rule all-default. Refuse it at load time rather than let it grant
        // everything. (H-10; see the "No silent grants" doctrine in AGENTS.md.)
        for (i, r) in self.git_guard.allow_push.iter().enumerate() {
            if r.remote.is_none() && r.branches.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "git_guard.allow_push rule #{} constrains nothing (no `remote`, no `branches`) \
                     and would allow every non-force push, defeating prevent_push. \
                     Give it a `remote` and/or `branches`, or remove it. \
                     A dropped field is usually a misspelled key — check for typos.",
                    i + 1
                )));
            }
        }

        // git-guard. `git_guard.enabled` folds in the deprecated
        // `sandbox.git_push_prevention` spelling at the config layer.
        let git_guard = GitGuardPolicy {
            enabled: bools.git_guard_enabled,
            mode: self.git_guard.mode.unwrap_or(baseline.git_guard_mode),
            prevent_push: bools.git_prevent_push,
            prevent_force_push: bools.git_prevent_force_push,
            protect_default_branch_only: bools.git_protect_default_branch_only,
            allow_push: self
                .git_guard
                .allow_push
                .iter()
                .map(|r| ResolvedPushRule {
                    remote: r.remote.clone(),
                    branches: r.branches.clone(),
                    force: r.force.unwrap_or(false),
                    url: None,
                })
                .collect(),
        };

        // Validate all paths for SBPL injection characters
        for p in allow_read
            .iter()
            .chain(allow_write.iter())
            .chain(allow_exec.iter())
            .chain(allow_socket.iter())
            .chain(deny_paths.iter())
        {
            validate_sbpl_path(p)?;
        }
        // Validate cache exec subdirs — interpolated into SBPL string literals.
        // Reject chars that could break the profile and path-traversal components
        // that would escape ~/Library/Caches (e.g. "../Applications").
        for subdir in &allow_cache_exec {
            if subdir.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "allow_cache_exec subdir must not be empty (would grant exec to all of ~/Library/Caches)"
                        .to_string(),
                ));
            }
            for c in ['"', ')', '(', ';', '\\', '\n', '\r', '\0'] {
                if subdir.contains(c) {
                    return Err(ConfigError::Validation(format!(
                        "allow_cache_exec subdir {subdir:?} contains unsafe characters"
                    )));
                }
            }
            for component in subdir.trim_matches('/').split('/') {
                if component == ".." || component == "." {
                    return Err(ConfigError::Validation(format!(
                        "allow_cache_exec subdir {subdir:?} contains path traversal"
                    )));
                }
            }
        }

        Ok(Resolved {
            with_proxy,
            bool_layers: bools.layers.clone(),
            repo_private_domains: Vec::new(),
            managed: None,
            proxy_forced,
            deny_dns: bools.deny_dns,
            netns: bools.netns,
            inject_github_token: bools.inject_github_token,
            proxy_port,
            blocked_domains,
            allowed_domains,
            default_allowlist,
            allow_all_domains,
            proxy_log_file,
            proxy_log_level,
            proxy_log_level_explicit,
            proxy_timeout,
            proxy_upstream,
            proxy_upstream_no_proxy,
            proxy_subscriptions,
            allow_private_domains,
            allow_read,
            allow_write,
            allow_write_layers,
            tool_roots: Vec::new(),
            allow_write_state: Vec::new(),
            allow_exec,
            allow_socket,
            deny_paths,
            allow_ports,
            allow_localhost,
            allow_domains,
            allow_localhost_any,
            localhost_any_ignored: false,
            allow_env_files,
            no_validate,
            github_mcp_proxy: bools.github_mcp_proxy,
            mcp_broker: bools.mcp_broker,
            strip_otlp_vendor_auth: bools.strip_otlp_vendor_auth,
            brief,
            agents_md,
            pass_env,
            inherit_env,
            allow_lifecycle_scripts,
            allow_gpg_signing,
            deny_clipboard,
            allow_jvm_attach,
            allow_msbuild,
            gradle_init,
            deny_nested_git,
            readonly_host_tool_paths,
            refuse_cache_exec_links,
            refuse_unenforced,
            deny_key_files_by_extension,
            strict_macos_reads,
            protect_pnpm_config,
            refuse_invalid_repo_config,
            skip_untrusted_opencode_config,
            deny_copilot_dir_exec,
            allow_copilot_host_persistence,
            mask_missing_deny_paths,
            allow_docker,
            allow_rootless_docker,
            allow_tmp_exec,
            allow_cache_exec,
            allow_cache_exec_any,
            allow_browser,
            keychain_substitute,
            allow_build_credentials,
            allow_git_worktrees,
            allow_git_config_write,
            worktree_walk_max_dirs,
            scratch_dir,
            use_bubblewrap,
            quiet,
            audit,
            yes,
            gh_guard,
            git_guard,
            preset,
            agent: self.sandbox.agent.clone(),
            deny_env: Vec::new(),
            drop_user_env: Vec::new(),
        })
    }
}

/// Which `allow.write` grants overlap a path the unsandboxed parent executes.
///
/// Split out from [`Resolved::write_grants_over_trusted_bins`] so the predicate
/// can be tested against an injected list. Resolving the real binaries makes the
/// caller machine-dependent; the rule itself is not, and the rule is the part
/// worth pinning.
///
/// `extra` holds already-resolved binary paths (a Homebrew `bin/git` symlink
/// followed into `Cellar`, say) — matching those, rather than whole trusted
/// roots, is what keeps the warning off ordinary `/opt/homebrew/var` grants.
fn grants_over_trusted_paths(
    allow_write: &[PathBuf],
    extra: &[String],
) -> Vec<(PathBuf, Vec<String>)> {
    let paths: Vec<String> = crate::git::TRUSTED_BIN_DIRS
        .iter()
        .map(|d| (*d).to_string())
        .chain(extra.iter().cloned())
        .collect();
    grants_overlapping(allow_write, &paths)
}

/// The launch warning for an `allow.write` grant that shadows a tool directory
/// cplt grants execute on (see [`Resolved::write_grants_over_exec_tool_dirs`]).
///
/// Built here rather than at the call site so the wording — including the one
/// thing a format string gets wrong every time, pluralisation — is testable.
pub fn exec_tool_dir_warning(
    granted: &Path,
    dirs: &[String],
    home: &Path,
    agent_dirs: &[crate::agent::AgentDir],
) -> String {
    let list = dirs.join(", ");
    let noun = if dirs.len() == 1 {
        "directory"
    } else {
        "directories"
    };
    // Three ways the grant and the directory can overlap, and the user can only
    // act on the right one: the grant *is* the directory, sits inside it, or
    // swallows it. The first is the common shape for an agent config dir, whose
    // whole path is what someone puts in `allow.write`.
    let overlap = if dirs.len() == 1 && Path::new(&dirs[0]) == granted {
        format!("allow.write grants the executable {noun} {list} itself.")
    } else if dirs.iter().any(|d| granted.starts_with(d)) {
        format!(
            "allow.write grants {} — inside the executable tool directory {list}.",
            granted.display()
        )
    } else {
        format!(
            "allow.write grants {}, which contains the executable tool {noun} {list}.",
            granted.display()
        )
    };
    // The Linux half is only true where the *grant* is what pairs write with
    // execute. A directory already writable by default is write+execute on
    // Linux with or without the grant, so telling its owner to narrow the grant
    // to close a hole would send them after a hole the grant did not open.
    let (unchanged, gap): (Vec<&String>, Vec<&String>) = dirs
        .iter()
        .partition(|d| default_writable(Path::new(d.as_str()), home, agent_dirs));
    let join = |v: &[&String]| v.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ");
    use std::fmt::Write as _;
    let mut linux = String::new();
    if !gap.is_empty() {
        let stays = if gap.len() == 1 { "stays" } else { "stay" };
        let _ = write!(
            linux,
            " On Linux, Landlock cannot subtract a grant, so {} {stays} writable AND \
             executable instead — the hole this deny closes on macOS is left open there.",
            join(&gap)
        );
    }
    if !unchanged.is_empty() {
        let is = if unchanged.len() == 1 { "is" } else { "are" };
        let _ = write!(
            linux,
            " On Linux {} {is} writable by default, with or without this grant, so \
             nothing changes there and only macOS is affected.",
            join(&unchanged)
        );
    }
    format!(
        "{overlap}\n  \
         cplt denies execute across an allow.write tree, because a tree that is both \
         writable and executable lets an agent drop a binary and run it. On macOS that \
         deny is enforced, so binaries under the tool directory will not run in this \
         session.{linux}\n  \
         Narrow the write grant so it does not cover the tool directory, or use \
         allow.exec on a tree that does not overlap it."
    )
}

/// Is `path` writable by default — before any `allow.write` grant — through its
/// own rule or an ancestor's?
///
/// Landlock unions a path's ancestors rather than letting a later rule subtract
/// from an earlier one (see the `EXEC_IN_WRITABLE` and cache carve-out comments
/// in `sandbox_landlock.rs`), so a `process_exec` directory sitting under a
/// writable tree is already writable AND executable on Linux. Every agent
/// directory candidate #343 added has that shape: `~/.copilot` is `write: true`
/// itself, and `~/.cache/opencode/bin` inherits write from `~/.cache`.
/// `~/.pi/agent/bin` no longer does: Pi's root grant is read-only precisely so
/// that its managed binaries are not inside a writable tree.
///
/// Derived from the *write* side of the same three sources the exec candidates
/// come from, so it cannot drift into a second hand-maintained list.
fn default_writable(path: &Path, home: &Path, agent_dirs: &[crate::agent::AgentDir]) -> bool {
    crate::sandbox::HOME_TOOL_DIRS
        .iter()
        .filter(|d| d.write)
        .map(|d| home.join(d.path))
        .chain(
            crate::sandbox::app_dirs()
                .iter()
                .flat_map(|a| a.write_paths(home)),
        )
        .chain(
            agent_dirs
                .iter()
                .filter(|d| d.write)
                .map(|d| d.path.clone()),
        )
        .any(|w| path.starts_with(&w))
}

/// Which `allow.write` grants overlap one of `paths`, in either direction, as
/// `(granted path, every path it overlaps)`.
///
/// Both directions count. A grant *inside* one of the paths and a grant on an
/// ancestor of it are the same overlap seen from opposite ends, and the caller
/// needs both — only the wording of the advice differs.
fn grants_overlapping(allow_write: &[PathBuf], paths: &[String]) -> Vec<(PathBuf, Vec<String>)> {
    allow_write
        .iter()
        .filter_map(|granted| {
            let mut hit: Vec<String> = paths
                .iter()
                .filter(|d| {
                    let dir = Path::new(d);
                    dir.starts_with(granted) || granted.starts_with(dir)
                })
                .cloned()
                .collect();
            // A resolved binary usually lives under a bin dir, so one grant can
            // match both; report each path once. Sorted first because `dedup`
            // only collapses adjacent duplicates.
            hit.sort_unstable();
            hit.dedup();
            (!hit.is_empty()).then(|| (granted.clone(), hit))
        })
        .collect()
}

/// Read the ambient `NO_PROXY`/`no_proxy` environment value, if any. Kept as a
/// tiny standalone fn so there is a single place cplt reaches into the process
/// environment for upstream-proxy-bypass configuration. cplt runs OUTSIDE the
/// sandbox, so this reads the user's own shell environment — exactly the
/// existing corporate `NO_PROXY` setup we want to honor.
fn no_proxy_env_value() -> Option<String> {
    std::env::var("NO_PROXY")
        .or_else(|_| std::env::var("no_proxy"))
        .ok()
        .filter(|v| !v.trim().is_empty())
}

impl Resolved {
    /// Which layer supplied the resolved value of a boolean config key.
    ///
    /// `None` for a key that is not on the boolean ladder. This is the single
    /// provenance source for booleans: `config show`, `cplt settings` and the
    /// repo-proposal gate below all read it, so none of them needs a second
    /// resolution path that can disagree with the first.
    pub fn bool_layer(&self, section: &str, key: &str) -> Option<ConfigLayer> {
        let index = super::registry::BOOL_KEYS
            .iter()
            .position(|row| row.section == section && row.key == key)?;
        self.bool_layers.get(index).copied()
    }

    /// Whether loopback is open, or `sandbox.allow_localhost_any` was set at a
    /// layer above the baseline, so the user has answered the Gradle hint.
    #[must_use]
    pub fn localhost_any_decided(&self) -> bool {
        self.allow_localhost_any
            || self
                .bool_layer("sandbox", "allow_localhost_any")
                .is_some_and(|l| l != ConfigLayer::Baseline)
    }

    fn set_bool_layer(&mut self, section: &str, key: &str, layer: ConfigLayer) {
        if let Some(index) = super::registry::BOOL_KEYS
            .iter()
            .position(|row| row.section == section && row.key == key)
            && let Some(slot) = self.bool_layers.get_mut(index)
        {
            *slot = layer;
        }
    }

    /// Returns the hardening categories that are disabled by user configuration.
    pub fn disabled_hardening_categories(&self) -> Vec<HardeningCategory> {
        let mut disabled = Vec::new();
        if self.allow_lifecycle_scripts {
            disabled.push(HardeningCategory::LifecycleScripts);
        }
        if self.allow_gpg_signing {
            disabled.push(HardeningCategory::GitSigning);
        }
        if !self.strip_otlp_vendor_auth {
            disabled.push(HardeningCategory::OtlpVendorAuth);
        }
        disabled
    }

    /// Reconcile `proxy_forced` with `allow_localhost_any`, which are mutually
    /// exclusive.
    ///
    /// Security-critical (#53): `proxy_forced` locks kernel egress to the proxy
    /// port (Linux drops the default `*:443` Landlock allow; macOS SBPL pins
    /// `localhost:<proxy_port>`). `allow_localhost_any`, by contrast, disables
    /// kernel-level TCP-connect restriction *entirely* (Landlock net rules are
    /// port-based and cannot pin localhost, so honoring "any localhost port"
    /// means not restricting connect at all). Enforcing both would leave direct
    /// egress to any `host:443` wide open under the exact flag meant to close it.
    ///
    /// Rather than refuse to launch — `allow_localhost_any` is commonly set in
    /// user config or proposed by JVM/Gradle repos, so erroring would make
    /// `proxy.forced` unusable there — `proxy.forced` **wins**: this forces
    /// `allow_localhost_any` off so `restrict_net_connect` stays on and egress is
    /// actually locked. Returns `true` when it superseded `allow_localhost_any`
    /// (the caller should warn). Call AFTER `apply_repo_config` so it also
    /// overrides a repo-proposed value.
    #[must_use]
    pub fn reconcile_proxy_forced(&mut self) -> bool {
        if self.proxy_forced && self.allow_localhost_any {
            self.allow_localhost_any = false;
            self.localhost_any_ignored = true;
            return true;
        }
        false
    }

    /// Write grants that overlap [`crate::git::TRUSTED_BIN_DIRS`], as
    /// `(granted path, every trusted dir it overlaps)`. Empty is the normal case.
    ///
    /// Grouped by grant, not one row per pair: a grant on `/usr` or `/` overlaps
    /// several trusted directories at once, and that is still **one** thing the
    /// user has to go edit. Emitting a warning per pair would print the same
    /// advice six times for one line of config.
    ///
    /// `allow.write` accepts an absolute path as-is — `resolve_config_path`
    /// only expands `~` and canonicalizes — so nothing stops a grant on
    /// `/opt/homebrew/bin`, which is exactly what a user reaches for to make
    /// `brew install` work from inside the sandbox. cplt resolves its own
    /// `git`, `bwrap` and `sandbox-exec` from those directories and runs them
    /// in the **unsandboxed parent**, so such a grant hands the agent
    /// unsandboxed execution on the next launch and undoes the whole point of
    /// [`crate::git::trusted_binary`].
    ///
    /// A warning, not a refusal: erroring would break configs that work today.
    /// Call after `apply_repo_config`, so the repo-proposed grants are in too.
    ///
    /// Both directions of `starts_with` count. A grant *inside* a trusted dir
    /// is the direct hole; a grant on an ancestor (`/usr`, or `/`) is the same
    /// hole one level up.
    ///
    /// The *resolved* helper binaries count too, not just the bin dirs.
    /// `trusted_binary` follows a symlink and accepts any final target under
    /// [`crate::git::TRUSTED_BIN_ROOTS`], which is what makes Homebrew's
    /// `bin/git -> ../Cellar/git/*/bin/git` work — so a grant on the Cellar path
    /// that binary actually resolves to never touches a *bin* dir yet still lets
    /// the agent rewrite the file the parent executes.
    ///
    /// Matched against those resolved paths rather than the roots wholesale.
    /// The roots are an acceptance filter for symlink targets, and reusing them
    /// as a warning predicate fires on every ordinary grant under
    /// `/opt/homebrew` or `/usr/local` — `var/` for a brew-managed database,
    /// `lib/node_modules` for `npm -g` — none of which can reach the parent's
    /// git unless the bin symlink already points there. A warning nobody can
    /// act on is a warning everybody learns to skip.
    #[must_use]
    pub fn write_grants_over_trusted_bins(&self) -> Vec<(PathBuf, Vec<String>)> {
        // Resolution is filesystem-only (no spawn), so this is safe to do while
        // building the warning. `None` for a binary that is not installed.
        // Every helper the unsandboxed parent resolves this way and then
        // spawns. `mise`/`asdf` matter as much as git: `resolve_mise_shim`
        // runs them in the parent, and the warning text names mise explicitly,
        // so leaving them out promises coverage the check does not deliver.
        // `sandbox-exec` is absent deliberately — it is the fixed
        // /usr/bin/sandbox-exec, never resolved.
        let resolved: Vec<String> = ["git", "gh", "bwrap", "mise", "asdf"]
            .iter()
            .filter_map(|n| crate::git::trusted_binary(n))
            .map(|p| {
                std::fs::canonicalize(&p)
                    .unwrap_or(p)
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        grants_over_trusted_paths(&self.allow_write, &resolved)
    }

    /// Write grants that overlap a tool directory cplt grants *execute* on, as
    /// `(granted path, every exec tool dir it overlaps)`.
    ///
    /// Since #243 an `allow.write` tree is denied `process-exec` on macOS: a
    /// tree that is both writable and executable is a binary-drop staging path,
    /// and the deny is what stops a grant creating one. Nothing is dropped —
    /// the write grant is honoured in full — but the tree *loses* an execute
    /// right it had by default, and the two facts are invisible to each other.
    /// Someone who grants write on `~/.rustup` and finds rustup no longer runs
    /// has nothing pointing back here.
    ///
    /// So it is warned, not silent, and narrowly: only where a `process_exec`
    /// tool directory is actually shadowed. Warning on every writable tree
    /// would fire on the ordinary case and teach people to skip it.
    ///
    /// Best-effort by design. Tool candidates are existence-checked so an
    /// uninstalled tool never produces advice about a directory that is not
    /// there; agent candidates are not, because `assemble_sandbox` creates
    /// every one of them itself, after this runs. Existence-checking those
    /// would silence the warning on the first run after the grant is written —
    /// the one run where it is worth reading — and start it on some later
    /// session for no reason the user can see. Tool homes relocated by
    /// `CARGO_HOME` and friends are not resolved here — those become
    /// `ToolRoot`s rather than `allow.write` grants (#152), so they cannot be
    /// the grant this warning is about.
    ///
    /// `agent_dirs` is the agent's own directories, which lose execute the same
    /// way on macOS (#343): `~/.pi/agent/bin` and `~/.cache/opencode/bin` are
    /// `process_exec`, so `allow.write = ["~/.pi"]` withdraws exec from the
    /// managed binaries the agent expects to run. On Linux `~/.cache/opencode/bin`
    /// is already write+execute through the `~/.cache` ancestor union and the
    /// grant takes nothing away — [`exec_tool_dir_warning`] says which case each
    /// directory is. They are passed in rather than derived here because the set
    /// depends on which agent's profile is built, which `Resolved` does not know.
    #[must_use]
    pub fn write_grants_over_exec_tool_dirs(
        &self,
        home: &Path,
        agent_dirs: &[crate::agent::AgentDir],
    ) -> Vec<(PathBuf, Vec<String>)> {
        let dirs: Vec<String> = crate::sandbox::HOME_TOOL_DIRS
            .iter()
            .filter(|d| d.process_exec)
            .map(|d| home.join(d.path))
            .chain(
                crate::sandbox::app_dirs()
                    .iter()
                    .flat_map(|a| a.process_exec_paths(home)),
            )
            .filter(|p| p.exists())
            .chain(
                agent_dirs
                    .iter()
                    .filter(|d| d.process_exec)
                    .map(|d| d.path.clone()),
            )
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        grants_overlapping(&self.allow_write, &dirs)
    }

    /// The agent's config dirs as this run grants them, before canonicalisation:
    /// [`Agent::config_dirs`](crate::agent::Agent::config_dirs) with
    /// `sandbox.deny_copilot_dir_exec` applied. Linux only; macOS keeps
    /// `~/.copilot` as it was and warns at launch instead (#324).
    #[must_use]
    pub fn agent_config_dirs(
        &self,
        agent: crate::agent::Agent,
        home: &Path,
    ) -> Vec<crate::agent::AgentDir> {
        let mut dirs = agent.config_dirs(home);
        if cfg!(target_os = "linux") && self.deny_copilot_dir_exec && agent.needs_copilot_dir() {
            let matched = crate::agent::deny_copilot_dir_exec(&mut dirs, home);
            // A relocated config dir (a future COPILOT_HOME, say) must fail
            // loudly here rather than leave execute on without a word.
            debug_assert!(
                matched,
                "sandbox.deny_copilot_dir_exec: no ~/.copilot agent dir"
            );
        }
        dirs
    }

    /// Every rendered launch warning about an `allow.write` grant shadowing a
    /// directory this run grants execute on.
    ///
    /// Takes the agent whose profile is actually built, not the one auto-detected
    /// for the session. `cplt exec` and `cplt check` always build the Shell
    /// profile, so naming Copilot's `~/.copilot` there would blame a grant for
    /// an effect a session that never emits Copilot's rules cannot have (#343).
    #[must_use]
    pub fn exec_tool_dir_warnings(&self, home: &Path, agent: crate::agent::Agent) -> Vec<String> {
        let mut agent_dirs = self.agent_config_dirs(agent, home);
        crate::agent::canonicalize_agent_dirs(&mut agent_dirs);
        self.write_grants_over_exec_tool_dirs(home, &agent_dirs)
            .into_iter()
            .map(|(granted, dirs)| exec_tool_dir_warning(&granted, &dirs, home, &agent_dirs))
            .collect()
    }

    /// One warning per `allow.read`/`allow.write` entry that overlaps a
    /// `deny.paths` entry (same path, ancestor or descendant), naming both and
    /// what wins, the same on every platform since #1222. Both lines are honoured as far as the
    /// backend allows; the warning exists so neither is believed in full.
    #[must_use]
    pub fn allow_deny_overlap_warnings(&self) -> Vec<String> {
        let deny: Vec<String> = self
            .deny_paths
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let mut out = Vec::new();
        for (key, list) in [
            ("allow.read", &self.allow_read),
            ("allow.write", &self.allow_write),
        ] {
            for (allow, denies) in grants_overlapping(list, &deny) {
                for d in denies {
                    // A deny strictly inside the grant closes only itself; one
                    // at or above it closes the whole grant (#1222).
                    let mut winner = if Path::new(&d) != allow && Path::new(&d).starts_with(&allow)
                    {
                        format!(
                            "{d} is denied and the rest of {} stays granted",
                            allow.display()
                        )
                    } else {
                        format!("the deny wins and {} is not granted", allow.display())
                    };
                    if cfg!(target_os = "linux") {
                        winner.push_str(" (deny.paths needs bubblewrap on Linux)");
                    }
                    out.push(format!(
                        "{key} {} overlaps deny.paths {d}: {winner}. \
                         Remove one of the two entries to make the intent explicit.",
                        allow.display()
                    ));
                }
            }
        }
        out
    }

    /// Print comprehensive sandbox configuration summary to stderr.
    ///
    /// The full table shows every effective setting, defaults included, when
    /// `full` is set or the table differs from the last launch of this agent in
    /// this project. Otherwise one summary line plus every warning line: a
    /// widened boundary is never hidden, an unchanged one is not repeated.
    #[allow(clippy::too_many_arguments)]
    pub fn print_summary(
        &self,
        project_dir: &std::path::Path,
        home_dir: &std::path::Path,
        agent: crate::agent::Agent,
        keychain: Option<&crate::agent::KeychainSubstitute>,
        repos: &[super::types::RepoSummaryRow],
        worktree_root: Option<&std::path::Path>,
        full: bool,
        tty: bool,
    ) -> crate::launch_state::Confirmation {
        let blue = ui::color(ui::BLUE);
        let dim = ui::color(ui::DIM);
        let green = ui::color(ui::GREEN);
        let yellow = ui::color(ui::YELLOW);
        let nc = ui::color(ui::RESET);

        // Rendered into a buffer: the full table prints only when asked for or
        // when it differs from the last launch in this project (output policy,
        // CONTRIBUTING.md). Otherwise one line plus every warning line.
        let mut lines: Vec<String> = Vec::new();
        macro_rules! out {
            () => {
                lines.push(String::new())
            };
            ($($t:tt)*) => {
                lines.push(format!($($t)*))
            };
        }

        out!();
        out!("{blue}[cplt]{nc} ── Sandbox Configuration ─────────────────────────");
        out!();

        if let Some(preset) = self.preset {
            out!(
                "{blue}[cplt]{nc}  {dim}Preset:{nc}        {green}{preset}{nc}         {dim}baseline, individual flags still override{nc}"
            );
            out!();
        }

        // Repositories. Only when the session spans more than the launch repo:
        // with one repository the `Project:` line below already says it, and a
        // block restating it would be noise. With more than one, the source
        // column is the point — a root persisted in the local config is the one
        // nobody on this command line asked for.
        // More than one: with a single repository the `Project:` line below
        // already says it, and a one-row block restating it is noise. The rows
        // themselves always carry the launch repository — the brief needs it —
        // so the decision to skip belongs here rather than in the data.
        if repos.len() > 1 {
            let width = repos.iter().map(|r| r.name.len()).max().unwrap_or(0);
            let path_width = repos
                .iter()
                .map(|r| r.path.display().to_string().len())
                .max()
                .unwrap_or(0);
            out!("{blue}[cplt]{nc}  {dim}Repositories:{nc}");
            for row in repos {
                // The grant column is the one an operator has to read before
                // agreeing: a sibling root is a second writable-and-executable
                // tree, and it is otherwise indistinguishable from a nested one
                // that added no access at all.
                let grant = row.grant.label();
                let grant = if grant.is_empty() {
                    String::new()
                } else {
                    format!("   {dim}{grant}{nc}")
                };
                out!(
                    "{blue}[cplt]{nc}    {:width$}  {:path_width$}   {dim}{}{nc}{grant}",
                    row.name,
                    row.path.display().to_string(),
                    row.source
                );
            }
            out!();
        }

        // Filesystem
        out!("{blue}[cplt]{nc}  {dim}Filesystem:{nc}");
        out!(
            "{blue}[cplt]{nc}    Project:       {green}read/write{nc}  {}",
            project_dir.display()
        );
        // #531: a second read/write/execute tree, and one whose contents
        // outlive the session, so both facts are on the line.
        if let Some(root) = worktree_root {
            out!(
                "{blue}[cplt]{nc}    Worktrees:     {yellow}read/write/exec{nc} {}  {dim}$CPLT_WORKTREE_ROOT; worktrees and branches persist after the session{nc}",
                root.display()
            );
        }
        if !self.allow_read.is_empty() {
            for p in &self.allow_read {
                out!(
                    "{blue}[cplt]{nc}    Extra read:    {green}allowed{nc}     {}",
                    p.display()
                );
            }
        }
        if !self.allow_write.is_empty() {
            for p in &self.allow_write {
                out!(
                    "{blue}[cplt]{nc}    Extra write:   {yellow}allowed{nc}     {}",
                    p.display()
                );
            }
        }
        if !self.allow_socket.is_empty() {
            for p in &self.allow_socket {
                out!(
                    "{blue}[cplt]{nc}    Socket:        {yellow}allowed{nc}     {}",
                    p.display()
                );
            }
        }
        if !self.deny_paths.is_empty() {
            for p in &self.deny_paths {
                out!(
                    "{blue}[cplt]{nc}    Deny:          blocked     {}",
                    p.display()
                );
            }
        }
        if self.allow_env_files {
            out!(
                "{blue}[cplt]{nc}    .env/.pem/.key {yellow}allowed{nc}     {dim}(--allow-env-files){nc}"
            );
        } else {
            out!("{blue}[cplt]{nc}    .env/.pem/.key blocked     {dim}secrets protected{nc}");
            // The NAV bootstrap shape meets three separate refusals at three
            // separate moments, and this is the first one the operator hits.
            // #434 taught `init` and `doctor` to say all three at once; saying
            // nothing here left the connection to be made by the reader. The
            // detector is asked, never re-implemented.
            if let Some(driver) = crate::detect::nais_bootstrap_driver(project_dir) {
                out!(
                    "{blue}[cplt]{nc}                   {yellow}{driver}{nc} {dim}bootstraps this repo with the nais CLI: run it outside cplt, then{nc}"
                );
                out!(
                    "{blue}[cplt]{nc}                   {dim}sandbox.allow_env_files = true to read the .env it wrote (`cplt doctor` has all three refusals){nc}"
                );
            }
        }
        if self.allow_lifecycle_scripts {
            out!(
                "{blue}[cplt]{nc}    Lifecycle:     {yellow}allowed{nc}     {dim}(--allow-lifecycle-scripts){nc}"
            );
        } else {
            out!(
                "{blue}[cplt]{nc}    Lifecycle:     blocked     {dim}npm/yarn postinstall hooks{nc}"
            );
        }
        if !self.scratch_dir {
            out!(
                "{blue}[cplt]{nc}    Scratch dir:   disabled    {dim}TMPDIR not redirected (--no-scratch-dir){nc}"
            );
        }
        if self.allow_tmp_exec {
            let red = ui::color(ui::RED);
            out!(
                "{blue}[cplt]{nc}    Tmp exec:      {red}ALLOWED{nc}     {dim}⚠ /tmp + /var/folders exec enabled{nc}"
            );
        }
        if self.allow_cache_exec_any {
            let red = ui::color(ui::RED);
            out!(
                "{blue}[cplt]{nc}    Cache exec:    {red}ALLOWED{nc}     {dim}⚠ all ~/Library/Caches exec enabled{nc}"
            );
        } else if !self.allow_cache_exec.is_empty() {
            out!(
                "{blue}[cplt]{nc}    Cache exec:    {yellow}allowed{nc}     {dim}~/Library/Caches/{}{nc}",
                self.allow_cache_exec.join(", ~/Library/Caches/")
            );
        }
        if self.allow_gpg_signing {
            let red = ui::color(ui::RED);
            out!(
                "{blue}[cplt]{nc}    GPG signing:   {red}ALLOWED{nc}     {dim}⚠ agent socket exposed (--allow-gpg-signing){nc}"
            );
            out!("{blue}[cplt]{nc}    SSH/cloud:     blocked     {dim}~/.ssh, ~/.aws, ...{nc}");
        } else {
            out!(
                "{blue}[cplt]{nc}    SSH/GPG/cloud: blocked     {dim}~/.ssh, ~/.gnupg, ~/.aws, ...{nc}"
            );
        }
        if !self.allow_exec.is_empty() {
            let red = ui::color(ui::RED);
            out!(
                "{blue}[cplt]{nc}    Exec grants:   {red}ALLOWED{nc}     {dim}\u{26a0} {} (--allow-exec){nc}",
                self.allow_exec
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        if self.allow_build_credentials {
            let red = ui::color(ui::RED);
            out!(
                "{blue}[cplt]{nc}    Build creds:   {red}READABLE{nc}    {dim}\u{26a0} ~/.npmrc, ~/.gradle/gradle.properties, ~/.m2/settings.xml (sandbox.allow_build_credentials){nc}"
            );
        }
        if self.allow_docker {
            let red = ui::color(ui::RED);
            out!(
                "{blue}[cplt]{nc}    Docker:        {red}ALLOWED{nc}     {dim}⚠ container mounts bypass sandbox (--allow-docker){nc}"
            );
        } else if self.allow_rootless_docker {
            let red = ui::color(ui::RED);
            out!(
                "{blue}[cplt]{nc}    Docker:        {red}ROOTLESS{nc}    {dim}⚠ rootless containers run as you, outside the sandbox (--allow-rootless-docker){nc}"
            );
        }
        if self.allow_jvm_attach {
            out!(
                "{blue}[cplt]{nc}    JVM attach:    {yellow}allowed{nc}     {dim}.java_pid* sockets (--allow-jvm-attach){nc}"
            );
        }
        if self.allow_msbuild {
            out!(
                "{blue}[cplt]{nc}    MSBuild:       {yellow}allowed{nc}     {dim}MSBuild<pid> sockets (--allow-msbuild){nc}"
            );
        }
        // Inert elsewhere; the launch warns about it instead (#1348).
        if self.allow_browser && cfg!(target_os = "macos") {
            out!(
                "{blue}[cplt]{nc}    Browser:       {yellow}allowed{nc}     {dim}launches any app outside the sandbox (--allow-browser){nc}"
            );
        }
        if agent.needs_copilot_dir() {
            out!("{blue}[cplt]{nc}    Copilot dir:   {green}allowed{nc}     {dim}~/.copilot{nc}");
        }
        match agent {
            crate::agent::Agent::Copilot => {
                out!(
                    "{blue}[cplt]{nc}    Client cfg:    {yellow}writable{nc}    {dim}~/.copilot/{{config.json,settings*,agents/}}{nc}"
                );
            }
            crate::agent::Agent::OpenCode => {
                out!(
                    "{blue}[cplt]{nc}    Client cfg:    {yellow}writable{nc}    {dim}opencode.json(c), cli.json (if present), agent(s)/ in the default OpenCode config dir{nc}"
                );
            }
            _ => {}
        }
        #[cfg(not(target_os = "macos"))]
        if let Some(source) = keychain {
            // Linux has no Keychain grant; say which credential was handed over.
            out!(
                "{blue}[cplt]{nc}    Login:         {yellow}passed{nc}      {dim}{source} (in the agent's environment){nc}"
            );
        }
        if agent.needs_keychain() {
            // The launch's own decision, not a recomputation: for Copilot it can
            // rest on a `gh auth token` call this summary should not repeat.
            #[cfg(target_os = "macos")]
            if let Some(source) = keychain {
                // The whole-Keychain grant is dropped: the agent has a
                // credential it can reach without it (#242).
                out!(
                    "{blue}[cplt]{nc}    Keychain:      {green}denied{nc}      {dim}{source} used instead{nc}"
                );
            } else {
                // Key on for Copilot and still granted: say why, or the
                // user reads the key as broken (#277).
                let why = crate::sandbox::keychain_kept_reason(
                    agent,
                    self.keychain_substitute,
                    &self.deny_env,
                )
                .map(|why| format!(" ({why})"))
                .unwrap_or_default();
                out!(
                    "{blue}[cplt]{nc}    Keychain:      {yellow}allowed{nc}     {dim}~/Library/Keychains — every item {agent} can unlock{why}{nc}"
                );
            }
        }
        out!(
            "{blue}[cplt]{nc}    GH CLI config: {green}read-only{nc}   {dim}~/.config/gh/{{hosts,config}}.yml{nc}"
        );
        out!();

        // Network
        out!("{blue}[cplt]{nc}  {dim}Network:{nc}");
        if self.allow_ports.is_empty() {
            out!("{blue}[cplt]{nc}    Outbound:      {green}443{nc}          {dim}HTTPS only{nc}");
        } else {
            let ports: Vec<String> = self
                .allow_ports
                .iter()
                .map(std::string::ToString::to_string)
                .collect();
            out!(
                "{blue}[cplt]{nc}    Outbound:      {green}443, {}{nc}",
                ports.join(", ")
            );
        }
        if self.allow_localhost_any {
            let (color, state, note) = localhost_any_summary(cfg!(target_os = "linux"), self.netns);
            out!(
                "{blue}[cplt]{nc}    Localhost:     {}{state:<9}{nc}   {dim}{note}{nc}",
                ui::color(color)
            );
        } else if !self.allow_localhost.is_empty() {
            let ports: Vec<String> = self
                .allow_localhost
                .iter()
                .map(|p| format!(":{p}"))
                .collect();
            out!(
                "{blue}[cplt]{nc}    Localhost:     {yellow}{}{nc}",
                ports.join(", ")
            );
        } else {
            out!(
                "{blue}[cplt]{nc}    Localhost:     blocked     {dim}use --allow-localhost <PORT>{nc}"
            );
        }
        if self.with_proxy {
            let port_display = if self.proxy_port == 0 {
                "ephemeral".to_string()
            } else {
                format!("{}", self.proxy_port)
            };
            out!(
                "{blue}[cplt]{nc}    Proxy:         {green}on{nc}          {dim}localhost:{port_display}{nc}"
            );
            if self.allowed_domains.is_some() {
                out!(
                    "{blue}[cplt]{nc}    Allowlist:     {green}on{nc}          {dim}only listed domains + agent hosts{nc}"
                );
            }
            if !self.allow_private_domains.is_empty() {
                out!(
                    "{blue}[cplt]{nc}    Private:       {yellow}allowed{nc}     {dim}{}{}",
                    self.allow_private_domains.join(", "),
                    nc
                );
            }
            if let Some(ref up) = self.proxy_upstream {
                out!(
                    "{blue}[cplt]{nc}    Upstream:      {green}on{nc}          {dim}{}:{}{nc}",
                    up.host,
                    up.port
                );
            }
            if let Some(ref lf) = self.proxy_log_file {
                out!(
                    "{blue}[cplt]{nc}    Audit log:     {green}on{nc}          {dim}{}{nc}",
                    lf.display()
                );
            }
            if self.proxy_log_level != crate::proxy::ProxyLogLevel::None {
                out!(
                    "{blue}[cplt]{nc}    Log level:     {green}{}{nc}",
                    self.proxy_log_level.as_str()
                );
            }
        } else {
            out!("{blue}[cplt]{nc}    Proxy:         off         {dim}direct connections{nc}");
        }
        out!("{blue}[cplt]{nc}    SSH agent:     blocked     {dim}use HTTPS, not SSH{nc}");
        out!();

        // Environment
        out!("{blue}[cplt]{nc}  {dim}Environment:{nc}");
        if self.inherit_env {
            let red = ui::color(ui::RED);
            out!(
                "{blue}[cplt]{nc}    Mode:          {red}INHERITED{nc}   {dim}⚠ all env vars passed (--inherit-env){nc}"
            );
        } else if !self.pass_env.is_empty() {
            out!(
                "{blue}[cplt]{nc}    Mode:          {green}sanitized{nc}   {dim}allowlist + {} extra{nc}",
                self.pass_env.len()
            );
            for var in &self.pass_env {
                out!("{blue}[cplt]{nc}    Extra:         {yellow}{var}{nc}");
            }
        } else {
            out!(
                "{blue}[cplt]{nc}    Mode:          {green}sanitized{nc}   {dim}safe allowlist only{nc}"
            );
        }
        out!(
            "{blue}[cplt]{nc}    Stripped:      {dim}AWS_*, NPM_TOKEN, DATABASE_URL, SSH_AUTH_SOCK, ...{nc}"
        );
        if !self.deny_env.is_empty() {
            out!(
                "{blue}[cplt]{nc}    Denied env:    {dim}{}{nc}",
                self.deny_env.join(", ")
            );
        }
        out!();

        // Command guards
        if self.gh_guard.enabled || self.git_guard.enabled {
            out!("{blue}[cplt]{nc}  {dim}Command guards:{nc}");
            if self.gh_guard.enabled {
                if self.scratch_dir {
                    let policy_note = match self.gh_guard.unknown_command {
                        UnknownCommandPolicy::Block => "default-deny",
                        UnknownCommandPolicy::Allow => "permissive",
                    };
                    let mode_note = match self.gh_guard.mode {
                        EnforcementMode::Block => "",
                        EnforcementMode::Warn => " [WARN MODE]",
                        EnforcementMode::Audit => " [AUDIT MODE]",
                    };
                    out!(
                        "{blue}[cplt]{nc}    gh guard:      {green}on{nc}          {dim}{policy_note}, scope_check={}{mode_note}{nc}",
                        if self.gh_guard.scope_check {
                            "on"
                        } else {
                            "off"
                        }
                    );
                } else {
                    let yellow = ui::color(ui::YELLOW);
                    out!(
                        "{blue}[cplt]{nc}    gh guard:      {yellow}inactive{nc}    {dim}requires scratch_dir{nc}"
                    );
                }
            }
            if self.git_guard.enabled {
                if self.scratch_dir {
                    let mode_note = match self.git_guard.mode {
                        EnforcementMode::Block => "",
                        EnforcementMode::Warn => " [WARN MODE]",
                        EnforcementMode::Audit => " [AUDIT MODE]",
                    };
                    // #431: the line read "blocks git push" whatever
                    // `protect_default_branch_only` said, so an operator whose
                    // feature-branch pushes go through read the summary as
                    // wrong about the tool rather than as imprecise.
                    let scope_note = if self.git_guard.protect_default_branch_only {
                        "blocks git push to the default branch"
                    } else {
                        "blocks git push"
                    };
                    out!(
                        "{blue}[cplt]{nc}    git guard:     {green}on{nc}          {dim}{scope_note}{mode_note}{nc}"
                    );
                } else {
                    let yellow = ui::color(ui::YELLOW);
                    out!(
                        "{blue}[cplt]{nc}    git guard:     {yellow}inactive{nc}    {dim}requires scratch_dir{nc}"
                    );
                }
            }
            out!();
        }

        out!(
            "{blue}[cplt]{nc}  {dim}Home:{nc}           {}",
            home_dir.display()
        );
        if self.no_validate {
            out!("{blue}[cplt]{nc}  {dim}Validation:{nc}     skipped     {dim}(--no-validate){nc}");
        }
        out!("{blue}[cplt]{nc}  {dim}Full profile:{nc}   cplt --print-profile");
        out!("{blue}[cplt]{nc} ──────────────────────────────────────────────────────");

        // Compare what the table says, not how it looks: no colour codes (a
        // TTY and a pipe must agree), no ephemeral proxy port. The allowlist
        // file's mtime counts, since its content is not in the table.
        let port = format!("localhost:{}", self.proxy_port);
        let mut stable: Vec<String> = lines
            .iter()
            .map(|l| strip_ansi(l).replace(&port, "localhost:PORT"))
            .collect();
        stable.push(agent.display_name().to_string());
        let mut fields = vec![("table".to_string(), stable.join("\n"))];
        if let Some(path) = &self.allowed_domains {
            let mtime = std::fs::metadata(path).and_then(|m| m.modified()).ok();
            let line = format!("{} {mtime:?}", path.display());
            fields.push(("allowlist file".into(), line.clone()));
            stable.push(line);
        }
        // The table does not show every widening (domain lists, hardening
        // toggles), so the confirmation also covers every resolved setting.
        // ponytail: Debug output, so a new Resolved field is covered for free;
        // it may re-prompt once after an upgrade that changes the format.
        let fingerprint = self.policy_fingerprint();
        // Top-level fields sit at four spaces; deeper lines belong to the
        // field above them.
        for line in fingerprint.lines() {
            // A field starts with an identifier; `],` or `},` closes the one above.
            match line
                .strip_prefix("    ")
                .filter(|f| f.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_'))
            {
                Some(field) => fields.push((
                    field.split_once(':').map_or(field, |(n, _)| n).to_string(),
                    line.to_string(),
                )),
                None => {
                    if let Some((_, value)) = fields.last_mut() {
                        value.push('\n');
                        value.push_str(line);
                    }
                }
            }
        }
        stable.push(fingerprint);
        let stable = stable.join("\n");
        let mut confirm = crate::launch_state::Confirmation::new(
            home_dir,
            project_dir,
            agent.display_name(),
            stable,
            tty,
        )
        .with_fields(fields);
        // The full table once per change since the last accepted launch
        // (TTY or headless), and whenever there is a prompt.
        let changed = confirm.display_changed(home_dir, project_dir);
        if full || changed || (!self.yes && !confirm.confirmed) {
            confirm.shown = tty;
            if changed {
                // #1007: "table" is the whole table, printed in full right below.
                let mut names = confirm.changed_fields(home_dir, project_dir);
                names.retain(|n| n != "table");
                if !names.is_empty() {
                    eprintln!(
                        "{blue}[cplt]{nc} Changed since last launch: {}",
                        names.join(", ")
                    );
                }
            }
            for line in &lines {
                eprintln!("{line}");
            }
            return confirm;
        }
        eprintln!(
            "{blue}[cplt]{nc} {}",
            self.summary_line(agent, repos.len(), worktree_root.is_some())
        );
        for line in lines.iter().filter(|l| l.contains('\u{26a0}')) {
            eprintln!("{line}");
        }
        confirm
    }

    /// Every resolved setting, minus the per-launch proxy port and the
    /// UI-only fields, for the launch confirmation hash. `-y`, `--quiet` or
    /// `--no-audit` change what cplt prints, not what the agent can reach.
    /// `no_validate` stays: skipping the sandbox self-check deserves a prompt.
    #[must_use]
    pub fn policy_fingerprint(&self) -> String {
        const UI_ONLY: [&str; 5] = ["yes", "quiet", "audit", "brief", "bool_layers"];
        let pretty = format!("{self:#?}").replace(
            &format!("proxy_port: {},", self.proxy_port),
            "proxy_port: PORT,",
        );
        // Top-level fields sit at four spaces; deeper lines belong to the
        // field above them.
        let mut skip = false;
        pretty
            .lines()
            .filter(|l| {
                if let Some(field) = l.strip_prefix("    ").filter(|f| !f.starts_with(' ')) {
                    skip = field
                        .split_once(':')
                        .is_some_and(|(name, _)| UI_ONLY.contains(&name));
                }
                !skip
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The one-line steady-state summary: repositories, writable paths,
    /// network and guards. The table stays behind `--verbose`.
    fn summary_line(&self, agent: crate::agent::Agent, repos: usize, worktrees: bool) -> String {
        let mut write = vec!["project".to_string()];
        if worktrees {
            write.push("worktrees".into());
        }
        if !self.allow_write.is_empty() {
            write.push(format!("{} extra", self.allow_write.len()));
        }
        let mut ports = vec!["443".to_string()];
        ports.extend(self.allow_ports.iter().map(u16::to_string));
        let proxy = match (self.with_proxy, self.allowed_domains.is_some()) {
            (false, _) => "direct, no proxy",
            (true, false) => "via proxy",
            (true, true) => "via proxy + allowlist",
        };
        let guards: Vec<&str> = [
            (self.gh_guard.enabled && self.scratch_dir, "gh"),
            (self.git_guard.enabled && self.scratch_dir, "git"),
        ]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect();
        let guards = if guards.is_empty() {
            "none".to_string()
        } else {
            guards.join("+")
        };
        format!(
            "Sandbox for {}: {repos} repo{} · write: {} · network: {} {proxy} · guards: {guards} · unchanged since last launch (--verbose shows the table)",
            agent.display_name(),
            if repos == 1 { "" } else { "s" },
            write.join(", "),
            ports.join(",")
        )
    }

    /// Apply per-repo config (.cplt.toml) to the resolved configuration.
    ///
    /// - `[deny]` section is applied automatically (tightens the sandbox).
    /// - `[propose]` section only applies for keys that are approved in the trust store.
    ///
    /// Approved proposals are additive — they can set boolean flags to `true` but
    /// never override an explicit `true` back to `false`. Path/port proposals extend
    /// the existing lists.
    ///
    /// Path values (`deny.paths`, `propose.allow.read/write/socket`) are
    /// resolved against `config_dir` so a relative entry can never reach the
    /// sandbox unenforced. See `resolve_repo_path`.
    ///
    /// `config_dir` must be `LoadedRepoConfig::dir` — the directory the
    /// `.cplt.toml` was actually read from — NOT the project dir. Under
    /// `--project-dir <subdir>` the two differ: the config comes from the git
    /// root, so anchoring to the subdir would emit deny rules for directories
    /// the repo never named while looking perfectly enforced.
    ///
    /// Returns a list of unapproved proposal keys (for display to the user).
    /// Apply a repository's `[deny]` section, and nothing else.
    ///
    /// Separate from [`Self::apply_repo_config`] because it is the only half a
    /// repository other than the launch one gets. `[deny]` can only tighten
    /// (`SECURITY.md`), so it needs no approval, no trust entry and no content
    /// hash — there is no grant channel to open, and #206's bypass class does
    /// not multiply with the number of repositories in scope.
    ///
    /// `deny.paths` anchors to `config_dir`, so the union of N repositories'
    /// deny paths is exactly "each repository's deny applies inside that
    /// repository" — neither backend needs to tell the roots apart, and neither
    /// can: rules are absolute paths in one process-wide policy. `deny.env` is
    /// the exception and IS process-wide; a named repository stripping a
    /// variable strips it for the session, which is tightening and therefore
    /// allowed, but the caller says so out loud.
    pub fn apply_repo_deny(
        &mut self,
        repo_config: &crate::repo_config::RepoConfig,
        config_dir: &std::path::Path,
    ) {
        for path_str in &repo_config.deny.paths {
            let path = resolve_repo_path(path_str, config_dir);
            if let Some(m) = repo_deny_root_source(path_str, &path, config_dir) {
                ui::error(&m);
            }
            if !self.deny_paths.contains(&path) {
                self.deny_paths.push(path);
            }
        }
        // deny.env is stored separately — the caller must use it when building
        // the sandbox environment (strip these vars). We store them on the
        // resolved struct for that purpose. Names cplt sets itself are skipped,
        // and only the user's own value is dropped; one the user denied with
        // `--deny-env` is already in the list.
        self.deny_env
            .extend(crate::repo_config::applied_deny_env(&repo_config.deny));
        self.deny_env.sort_unstable();
        self.deny_env.dedup();
        self.drop_user_env.extend(
            repo_config
                .deny
                .env
                .iter()
                .filter(|v| crate::repo_config::drops_user_value(v))
                .cloned(),
        );
    }

    pub fn apply_repo_config(
        &mut self,
        repo_config: &crate::repo_config::RepoConfig,
        config_dir: &std::path::Path,
        approved_keys: &[&str],
    ) -> Vec<String> {
        let targets = crate::trust::Targets::take(&repo_config.propose, config_dir);
        self.apply_repo_config_resolved(repo_config, config_dir, approved_keys, &targets)
    }

    /// [`Self::apply_repo_config`], granting path proposals from `targets`:
    /// the snapshot the approval was checked against, never a second
    /// resolution that a symlink retargeted in between could change.
    pub fn apply_repo_config_resolved(
        &mut self,
        repo_config: &crate::repo_config::RepoConfig,
        config_dir: &std::path::Path,
        approved_keys: &[&str],
        targets: &crate::trust::Targets,
    ) -> Vec<String> {
        self.apply_repo_deny(repo_config, config_dir);

        // ── Propose section: only approved keys ──────────────────
        let is_approved = |key: &str| approved_keys.contains(&key);
        let all_proposed = crate::repo_config::proposed_keys(&repo_config.propose);

        // Boolean proposals, driven by `PROPOSE_BOOLS` (additive: false→true only).
        //
        // Two gates, and they pull in opposite directions:
        //
        // - A tighten-only row turns a guard ON. It is `[deny]`-shaped, so it
        //   needs no approval and no layer takes it back off — an accepted (or
        //   merely proposed) `gh_guard = true` survives `--no-gh-guard`.
        // - Every other row widens. It needs an approval, AND it must not
        //   quietly undo a decision the user made themselves: a repo `true`
        //   applies only where nothing explicit said otherwise. An explicit
        //   `false` in global config, in the local file, or on the CLI wins,
        //   which is what `bool_layer` is consulted for. #427, finding 6.
        for row in super::repo::PROPOSE_BOOLS {
            if (row.propose)(&repo_config.propose) != Some(true) {
                continue;
            }
            let (section, key) = row.ladder_key;
            // Already on: the row changes nothing, so it must not stamp its
            // provenance either. Attributing an unchanged value to the repo is
            // how `config show` comes to name the wrong file.
            if super::registry::bool_key(section, key).is_some_and(|r| (r.resolved)(self)) {
                continue;
            }
            if row.tighten_only {
                // Deliberate, but never silent: `--no-gh-guard` (or an explicit
                // `false` in global/local config) loses to a repo turning the
                // guard on, and the user has to be able to see that happen.
                if let Some(layer) = self
                    .bool_layer(section, key)
                    .filter(|l| *l != ConfigLayer::Baseline)
                {
                    ui::warn(&format!(
                        ".cplt.toml proposes {} = true, which turns a guard ON. \
                         That overrides your explicit {section}.{key} = false from the \
                         {layer} layer — a repo may always make the sandbox stricter.",
                        row.key
                    ));
                }
                (row.apply)(self);
                self.set_bool_layer(section, key, ConfigLayer::Repo);
                continue;
            }
            if !is_approved(row.key) {
                continue;
            }
            if self
                .bool_layer(section, key)
                .is_some_and(|l| l != ConfigLayer::Baseline)
            {
                continue;
            }
            (row.apply)(self);
            self.set_bool_layer(section, key, ConfigLayer::Repo);
        }

        // Path proposals
        if is_approved("allow.read") {
            for (path_str, resolved) in targets.entries("allow.read") {
                let Some(path) = checked_repo_allow_path(
                    path_str,
                    resolved.to_path_buf(),
                    config_dir,
                    "propose.allow.read",
                ) else {
                    continue;
                };
                if !self.allow_read.contains(&path) {
                    self.allow_read.push(path);
                }
            }
        }
        if is_approved("allow.write") {
            for (path_str, resolved) in targets.entries("allow.write") {
                let Some(path) = checked_repo_allow_path(
                    path_str,
                    resolved.to_path_buf(),
                    config_dir,
                    "propose.allow.write",
                ) else {
                    continue;
                };
                self.allow_write_layers
                    .push((path.clone(), GrantLayer::Repo));
                if !self.allow_write.contains(&path) {
                    self.allow_write.push(path);
                }
            }
        }
        if is_approved("allow.socket") {
            for (path_str, resolved) in targets.entries("allow.socket") {
                let Some(path) = checked_repo_allow_path(
                    path_str,
                    resolved.to_path_buf(),
                    config_dir,
                    "propose.allow.socket",
                ) else {
                    continue;
                };
                if !self.allow_socket.contains(&path) {
                    self.allow_socket.push(path);
                }
            }
        }

        // `pass_env` proposals (#443). The variable is read from the parent's
        // environment at launch, so what a repo can express here is a *name*,
        // never a value — and it does nothing until this machine's human has
        // accepted it.
        if is_approved("sandbox.pass_env") {
            for name in &repo_config.propose.pass_env {
                if !self.pass_env.contains(name) {
                    self.pass_env.push(name.clone());
                }
            }
            // The list is sorted and deduped when config and CLI are merged;
            // appending here would leave it neither, and every other proposal
            // that extends a list restores the invariant.
            self.pass_env.sort();
            self.pass_env.dedup();
        }

        // Port proposals
        if is_approved("allow.ports") {
            for &port in &repo_config.propose.allow.ports {
                if !self.allow_ports.contains(&port) {
                    self.allow_ports.push(port);
                }
            }
            self.allow_ports.sort_unstable();
            self.allow_ports.dedup();
        }
        if is_approved("allow.domains") {
            // Normalized and empty-filtered on the same rule as
            // `proxy.allow_private_domains` below: `.cplt.toml` validation
            // rejects "" but not "." or " ", which normalize to nothing.
            for domain in &repo_config.propose.allow.domains {
                let domain = crate::proxy::normalize_hostname(domain);
                if domain.is_empty() || self.allow_domains.contains(&domain) {
                    continue;
                }
                self.allow_domains.push(domain);
            }
            self.allow_domains.sort();
            self.allow_domains.dedup();
        }
        if is_approved("allow.localhost") {
            for &port in &repo_config.propose.allow.localhost {
                if !self.allow_localhost.contains(&port) {
                    self.allow_localhost.push(port);
                }
            }
            self.allow_localhost.sort_unstable();
            self.allow_localhost.dedup();
        }

        // Proxy proposals
        if is_approved("proxy.allow_private_domains") {
            for domain in &repo_config.propose.proxy.allow_private_domains {
                let domain = crate::proxy::normalize_hostname(domain);
                // The config/CLI path rejects empty entries above; `.cplt.toml`
                // validation rejects "" but not "." or " ", which normalize to
                // the same nothing. Skip them here so the two paths agree.
                if domain.is_empty() {
                    continue;
                }
                // `cplt trust accept` refuses an alias, but an approval on file
                // from before that rule still lists one. Warn and drop it, as the
                // config path does: the pre-DNS guard blocks it anyway (#1102).
                if crate::proxy::is_ip_alias(&domain) {
                    ui::warn(&crate::proxy::ip_alias_ignored_msg(&domain));
                    continue;
                }
                if !self.allow_private_domains.contains(&domain) {
                    self.allow_private_domains.push(domain.clone());
                }
                self.repo_private_domains.push(domain);
            }
            self.allow_private_domains.sort_unstable();
            self.allow_private_domains.dedup();
            self.repo_private_domains.sort_unstable();
            self.repo_private_domains.dedup();
        }

        // Return unapproved keys for display. `proposed_keys` already omits the
        // tighten-only rows, which applied without an approval — listing them as
        // pending would ask the user to approve something already in force.
        all_proposed
            .into_iter()
            .filter(|key| !is_approved(key))
            .map(std::string::ToString::to_string)
            .collect()
    }
}

/// Resolve an approved `propose.allow.*` path, refusing one that leaves the repo.
///
/// The trust store pins a hash of the `.cplt.toml` *bytes*
/// (`trust::proposal_content_hash`), so an approval only ever vouches for what
/// those bytes name. A relative entry names a location inside the repo. Once
/// paths are resolved, a committed symlink can make that entry point anywhere —
/// `allow.read = ["data"]` with `data -> ./safe` gets approved, a later commit
/// repoints `data -> /`, and the hash is unchanged because `.cplt.toml` is
/// unchanged. The stale approval would then grant read of `/` with no re-prompt.
///
/// So: a repo-anchored allow entry may only resolve to somewhere inside the
/// repo. Escaping is refused and reported, never silently applied.
///
/// Absolute and `~/` entries are exempt: they are written literally in
/// `.cplt.toml`, so the pinned hash does cover what they name.
///
/// Deny paths deliberately get no such check — `[deny]` needs no approval and
/// can only tighten, so a repointed deny symlink cannot escalate.
/// Name `.cplt.toml` as the source when a repo `[deny] paths` entry resolves
/// to a path the launch refuses (a committed symlink to `/`): the launch
/// refusal alone cannot say where the path came from (#1156). The entry is
/// still kept, so the launch refuses rather than dropping a deny.
fn repo_deny_root_source(path_str: &str, path: &Path, config_dir: &Path) -> Option<String> {
    crate::sandbox::refuse_filesystem_root("deny path", path)
        .err()
        .map(|e| {
            format!(
                "{} [deny] paths entry {path_str:?}: {e}",
                config_dir.join(".cplt.toml").display()
            )
        })
}

fn checked_repo_allow_path(
    path_str: &str,
    resolved: PathBuf,
    config_dir: &Path,
    key: &str,
) -> Option<PathBuf> {
    check_repo_allow_path(path_str, resolved, config_dir, key)
        .map_err(|e| ui::warn(&e))
        .ok()
}

/// Validate an already-resolved proposal target.
fn check_repo_allow_path(
    path_str: &str,
    resolved: PathBuf,
    config_dir: &Path,
    key: &str,
) -> Result<PathBuf, String> {
    // A committed symlink chooses the resolved name, and every message below
    // prints it: escape sequences or bidi overrides in it would rewrite the
    // trust display. Refused here, escaped, so no caller ever renders it raw.
    let shown = resolved.to_string_lossy();
    if shown.chars().any(super::is_display_unsafe) {
        return Err(format!(
            "{key} entry {path_str:?} resolves to a path with control or formatting characters \
             (\"{}\"), so cplt is ignoring it. Rename the target or name a different path.",
            shown.escape_debug()
        ));
    }
    // The macOS profile cannot name such a path and the launch refused it there
    // only, late and without naming .cplt.toml. Refused on every platform, so no
    // backend decides whether a team's proposal works.
    if let Err(e) = crate::sandbox::validate_sbpl_path(&resolved) {
        return Err(format!(
            "{key} entry {path_str:?} resolves to {}, which cplt cannot grant. {e}",
            shown.escape_debug()
        ));
    }
    // #551: `docs/hosts` approved, then repointed by the agent at
    // `../ssh/id_ed25519` in a repo that holds the linked `~/.ssh`, still
    // resolves inside the repository.
    let spelled = config_dir.join(lexically_normalized(&expand_tilde(path_str)));
    if super::nofollow_names_symlink(&spelled) {
        return Err(format!(
            "{key} entry {path_str:?} {}",
            super::NOFOLLOW_LINK_MESSAGE
        ));
    }
    if let Some(target) = allow_path_credential_hop(&spelled) {
        return Err(format!(
            "{key} entry {path_str:?} {}",
            credential_hop_message(&target)
        ));
    }
    if expand_tilde(path_str).is_relative() && !resolved.starts_with(config_dir) {
        return Err(format!(
            "{key} entry {path_str:?} resolves outside the repository ({}), so cplt is ignoring it.\n  \
             A symlink target is not covered by the trust approval, so a later commit could \
             repoint it without re-approval. Name the target directly in .cplt.toml if you \
             mean to grant it.",
            resolved.display()
        ));
    }
    Ok(resolved)
}

/// Every `[propose.allow]` path entry a launch would refuse, as
/// `(key, entry, reason)`. The one question `cplt config set --repo`,
/// `cplt trust` and the launch all ask (#1116): the launch drops an entry
/// [`checked_repo_allow_path`] refuses and refuses to start on one
/// [`crate::sandbox::validate_grant_path`] refuses, so a proposal either
/// check fails must never be written or approved.
/// [`repo_proposal_refusals`] over an already-resolved snapshot, so what is
/// validated is what is shown, pinned and granted.
pub fn repo_proposal_refusals_targets(
    targets: &crate::trust::Targets,
    home: &Path,
) -> Vec<(&'static str, String, String)> {
    let mut out = Vec::new();
    for key in crate::trust::PATH_KEYS {
        for (entry, resolved) in targets.entries(key) {
            let checked = check_repo_allow_path(
                entry,
                resolved.to_path_buf(),
                targets.dir(),
                &format!("propose.{key}"),
            )
            .and_then(|p| crate::sandbox::validate_grant_path(key, &p, home));
            if let Err(reason) = checked {
                out.push((key, entry.to_string(), reason));
            }
        }
    }
    out
}

pub fn repo_proposal_refusals(
    propose: &crate::repo_config::ProposeSection,
    config_dir: &Path,
    home: &Path,
) -> Vec<(&'static str, String, String)> {
    repo_proposal_refusals_targets(&crate::trust::Targets::take(propose, config_dir), home)
}

/// What `allow_localhost_any` opens, as `(colour, state, note)` for the summary.
/// Seatbelt can name localhost. Landlock rules are port-based, so on Linux the
/// flag lifts the whole TCP connect filter, with or without JVM attach. Under
/// `proxy.netns` the session has a loopback of its own and the flag opens nothing.
fn localhost_any_summary(linux: bool, netns: bool) -> (&'static str, &'static str, &'static str) {
    match (linux, netns) {
        (false, _) => (ui::YELLOW, "all ports", "(--allow-localhost-any)"),
        (true, false) => (
            ui::RED,
            "ALL TCP",
            "\u{26a0} --allow-localhost-any opens outbound TCP to every host on Linux",
        ),
        (true, true) => (
            ui::GREEN,
            "isolated",
            "--allow-localhost-any has no effect under proxy.netns",
        ),
    }
}

/// Drop ANSI SGR sequences (`ESC [ ... m`), the only ones `ui` emits.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    /// The launch confirmation must change with every widening the table
    /// hides, and not with the per-launch proxy port.
    /// #1200: only Linux opens more than localhost, and netns closes it again.
    #[test]
    fn localhost_any_summary_is_true_per_os() {
        let (_, mac, note) = localhost_any_summary(false, false);
        assert_eq!(mac, "all ports");
        assert!(
            !note.contains("TCP") && !note.contains('\u{26a0}'),
            "{note}"
        );
        assert_eq!(localhost_any_summary(false, true).1, "all ports");

        let (_, linux, note) = localhost_any_summary(true, false);
        assert_eq!(linux, "ALL TCP");
        // The marker keeps the line on launches that print no table.
        assert!(
            note.contains('\u{26a0}') && note.contains("every host"),
            "{note}"
        );

        let (_, netns, note) = localhost_any_summary(true, true);
        assert_eq!(netns, "isolated");
        assert!(note.contains("no effect"), "{note}");
    }

    #[test]
    fn policy_fingerprint_covers_widenings_not_the_port() {
        // `merge` reads HOME and XDG, which other tests set through
        // temp_env: hold its lock.
        let base = || {
            crate::with_env_lock_no_xdg(|| {
                Config::default()
                    .merge(CliFlags::default())
                    .expect("default config merges")
            })
        };
        let fp = base().policy_fingerprint();
        let mut r = base();
        r.proxy_port += 1;
        assert_eq!(r.policy_fingerprint(), fp, "proxy port");
        type Widen = fn(&mut Resolved);
        let widened: [(&str, Widen); 3] = [
            ("--allow-all-domains", |r| r.allow_all_domains = true),
            ("proxy.allow_domains", |r| {
                r.allow_domains.push("evil.example".into());
            }),
            ("hardening toggle", |r| {
                r.deny_nested_git = !r.deny_nested_git;
            }),
        ];
        for (name, widen) in widened {
            let mut r = base();
            widen(&mut r);
            assert_ne!(r.policy_fingerprint(), fp, "{name}");
        }
    }

    /// `-y`, `--quiet` and `--no-audit` change what cplt prints, not the
    /// boundary, so toggling them must not re-prompt.
    #[test]
    fn policy_fingerprint_ignores_ui_only_flags() {
        let fp = Config::default()
            .merge(CliFlags::default())
            .expect("default config merges")
            .policy_fingerprint();
        let ui = Config::default()
            .merge(CliFlags {
                yes: FeatureToggle::ForceOn,
                quiet: FeatureToggle::ForceOn,
                audit: FeatureToggle::ForceOff,
                ..CliFlags::default()
            })
            .expect("ui flags merge");
        assert_eq!(ui.policy_fingerprint(), fp);
        // Skipping the sandbox self-check is not UI-only: it must re-prompt.
        let skip = Config::default()
            .merge(CliFlags {
                no_validate: true,
                ..CliFlags::default()
            })
            .expect("--no-validate merges");
        assert_ne!(skip.policy_fingerprint(), fp, "--no-validate");
    }

    use super::super::types::{FeatureToggle, Preset};
    use super::*;

    #[test]
    fn default_config_is_valid_toml() {
        let config: Config = toml::from_str("").unwrap();
        assert!(config.proxy.enabled.is_none());
        assert!(config.proxy.port.is_none());
        assert!(config.allow.read.is_empty());
        assert!(config.deny.paths.is_empty());
        assert!(config.sandbox.validate.is_none());
    }

    #[test]
    fn parses_full_config() {
        let toml_str = r#"
[proxy]
enabled = true
port = 9090
blocked_domains = "~/my-blocklist.txt"

[allow]
read = ["/opt/homebrew/share"]
write = ["/tmp/sandbox-out"]

[deny]
paths = ["~/.config/gcloud"]

[sandbox]
validate = false
"#;
        let config: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(config.proxy.enabled, Some(true));
        assert_eq!(config.proxy.port, Some(9090));
        assert_eq!(
            config.proxy.blocked_domains,
            Some("~/my-blocklist.txt".to_string())
        );
        assert_eq!(config.allow.read, vec!["/opt/homebrew/share"]);
        assert_eq!(config.allow.write, vec!["/tmp/sandbox-out"]);
        assert_eq!(config.deny.paths, vec!["~/.config/gcloud"]);
        assert_eq!(config.sandbox.validate, Some(false));
    }

    #[test]
    fn partial_config_uses_defaults() {
        let toml_str = "[proxy]\nenabled = true\n";
        let config: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(config.proxy.enabled, Some(true));
        assert!(config.proxy.port.is_none());
        assert!(config.allow.read.is_empty());
    }

    #[test]
    fn empty_allow_push_rule_is_rejected() {
        // A rule with neither remote nor branches constrains nothing: it would
        // allow every non-force push and silently defeat prevent_push (H-10).
        let config: Config = toml::from_str(
            "[git_guard]\nprevent_push = true\n[[git_guard.allow_push]]\nforce = false\n",
        )
        .unwrap();
        let err = config.merge(CliFlags::default()).unwrap_err();
        assert!(
            matches!(err, ConfigError::Validation(ref m) if m.contains("constrains nothing")),
            "expected a validation error about an unconstrained rule, got {err:?}"
        );
    }

    #[test]
    fn mistyped_allow_push_key_is_rejected() {
        // `deny_unknown_fields` on GitPushRule rejects a misspelled key at parse
        // rather than dropping it to a default that widens the rule. An old
        // binary refusing a newer key fails closed — safe for an allow-rule.
        assert!(
            toml::from_str::<Config>(
                "[[git_guard.allow_push]]\nremto = \"fork\"\nbrnach = [\"agent/*\"]\n"
            )
            .is_err(),
            "a misspelled allow_push key must be rejected at parse"
        );
        // A misspelled `branches` alone (remote correct) is the fail-open the
        // empty-rule check would miss — deny_unknown_fields catches it too.
        assert!(
            toml::from_str::<Config>(
                "[[git_guard.allow_push]]\nremote = \"origin\"\nbrnach = [\"agent/*\"]\n"
            )
            .is_err(),
            "a partial typo that would widen the rule must be rejected at parse"
        );
    }

    #[test]
    fn valid_allow_push_rule_still_merges() {
        let config: Config = toml::from_str(
            "[[git_guard.allow_push]]\nremote = \"origin\"\nbranches = [\"agent/*\"]\n",
        )
        .unwrap();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert_eq!(resolved.git_guard.allow_push.len(), 1);
    }

    #[test]
    fn gradle_init_defaults_false_and_config_enables() {
        // Default: off (opt-in — cplt does not write tool config dirs unprompted)
        let resolved = Config::default().merge(CliFlags::default()).unwrap();
        assert!(!resolved.gradle_init);

        // Config opt-in
        let config: Config = toml::from_str("[sandbox]\ngradle_init = true\n").unwrap();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert!(resolved.gradle_init);
    }

    #[test]
    fn cli_proxy_flag_overrides_config() {
        let config: Config = toml::from_str("[proxy]\nenabled = false\n").unwrap();
        let resolved = config
            .merge(CliFlags {
                proxy: FeatureToggle::ForceOn,
                ..Default::default()
            })
            .unwrap();
        assert!(resolved.with_proxy);
    }

    #[test]
    fn no_proxy_flag_overrides_config_enabled() {
        let config: Config = toml::from_str("[proxy]\nenabled = true\n").unwrap();
        let resolved = config
            .merge(CliFlags {
                proxy: FeatureToggle::ForceOff,
                ..Default::default()
            })
            .unwrap();
        assert!(!resolved.with_proxy);
    }

    #[test]
    fn config_proxy_used_when_no_cli_flag() {
        let config: Config = toml::from_str("[proxy]\nenabled = true\n").unwrap();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert!(resolved.with_proxy);
    }

    #[test]
    fn cli_proxy_forced_flag_overrides_config_disabled() {
        let config: Config = toml::from_str("[proxy]\nforced = false\n").unwrap();
        let resolved = config
            .merge(CliFlags {
                proxy_forced: FeatureToggle::ForceOn,
                ..Default::default()
            })
            .unwrap();
        assert!(resolved.proxy_forced);
    }

    #[test]
    fn no_proxy_forced_flag_overrides_config_enabled() {
        let config: Config = toml::from_str("[proxy]\nforced = true\n").unwrap();
        let resolved = config
            .merge(CliFlags {
                proxy_forced: FeatureToggle::ForceOff,
                ..Default::default()
            })
            .unwrap();
        assert!(!resolved.proxy_forced);
    }

    #[test]
    fn config_proxy_forced_used_when_no_cli_flag() {
        let config: Config = toml::from_str("[proxy]\nforced = true\n").unwrap();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert!(resolved.proxy_forced);
    }

    // ── proxy.default_allowlist (#52) precedence ────────────────────────

    #[test]
    fn default_allowlist_off_by_default() {
        // Critical: no config, no flags => feature stays OFF (allow-all).
        let config: Config = toml::from_str("").unwrap();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert!(
            !resolved.default_allowlist,
            "default must be OFF (no behaviour change)"
        );
        assert!(!resolved.allow_all_domains);
    }

    #[test]
    fn config_default_allowlist_used_when_no_cli_flag() {
        let config: Config = toml::from_str("[proxy]\ndefault_allowlist = true\n").unwrap();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert!(resolved.default_allowlist);
    }

    #[test]
    fn cli_default_allowlist_overrides_config_disabled() {
        let config: Config = toml::from_str("[proxy]\ndefault_allowlist = false\n").unwrap();
        let resolved = config
            .merge(CliFlags {
                default_allowlist: FeatureToggle::ForceOn,
                ..Default::default()
            })
            .unwrap();
        assert!(resolved.default_allowlist);
    }

    #[test]
    fn allow_all_domains_overrides_config_enabled() {
        // --allow-all-domains is the OFF side of the toggle: it wins over the
        // config default AND records the escape-hatch flag.
        let config: Config = toml::from_str("[proxy]\ndefault_allowlist = true\n").unwrap();
        let resolved = config
            .merge(CliFlags {
                default_allowlist: FeatureToggle::from_pair(false, true),
                allow_all_domains: true,
                ..Default::default()
            })
            .unwrap();
        assert!(
            !resolved.default_allowlist,
            "--allow-all-domains must disable the default allowlist"
        );
        assert!(resolved.allow_all_domains);
    }

    #[test]
    fn proxy_forced_supersedes_allow_localhost_any() {
        // #53: proxy.forced (lock egress to proxy port) and allow_localhost_any
        // (disable kernel net restriction) are mutually exclusive. proxy.forced
        // wins: allow_localhost_any is forced off (so net restriction stays on)
        // rather than erroring, which would make proxy.forced unusable wherever
        // allow_localhost_any is set. The caller warns when this returns true.
        let config: Config =
            toml::from_str("[proxy]\nforced = true\n[sandbox]\nallow_localhost_any = true\n")
                .unwrap();
        let mut resolved = config.merge(CliFlags::default()).unwrap();
        assert!(resolved.proxy_forced);
        assert!(resolved.allow_localhost_any);
        assert!(
            resolved.reconcile_proxy_forced(),
            "must report that it superseded allow_localhost_any"
        );
        assert!(
            !resolved.allow_localhost_any,
            "allow_localhost_any must be forced off so net restriction stays on"
        );
    }

    #[test]
    fn proxy_forced_supersedes_repo_proposed_allow_localhost_any() {
        // Must supersede regardless of WHERE allow_localhost_any came from: here
        // it is enabled via an approved repo proposal, applied after merge —
        // exactly the silent-downgrade path the reconciliation must override.
        let config: Config = toml::from_str("[proxy]\nforced = true\n").unwrap();
        let mut resolved = config.merge(CliFlags::default()).unwrap();
        assert!(!resolved.reconcile_proxy_forced());
        let repo_config = crate::repo_config::RepoConfig {
            propose: crate::repo_config::ProposeSection {
                allow_localhost_any: Some(true),
                ..Default::default()
            },
            ..Default::default()
        };
        resolved.apply_repo_config(
            &repo_config,
            std::path::Path::new("/nonexistent-repo"),
            &["allow_localhost_any"],
        );
        assert!(resolved.allow_localhost_any);
        assert!(resolved.reconcile_proxy_forced());
        assert!(!resolved.allow_localhost_any);
    }

    #[test]
    fn proxy_forced_alone_supersedes_nothing() {
        let config: Config = toml::from_str("[proxy]\nforced = true\n").unwrap();
        let mut resolved = config.merge(CliFlags::default()).unwrap();
        assert!(!resolved.reconcile_proxy_forced());
    }

    #[test]
    fn allow_localhost_any_alone_is_untouched() {
        let config: Config = toml::from_str("[sandbox]\nallow_localhost_any = true\n").unwrap();
        let mut resolved = config.merge(CliFlags::default()).unwrap();
        assert!(resolved.allow_localhost_any);
        assert!(!resolved.proxy_forced);
        assert!(!resolved.reconcile_proxy_forced());
        assert!(
            resolved.allow_localhost_any,
            "allow_localhost_any must be preserved when proxy.forced is off"
        );
    }

    #[test]
    fn proxy_forced_defaults_false_when_neither_flag_nor_config() {
        let config = Config::default();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert!(!resolved.proxy_forced);
    }

    #[test]
    fn no_proxy_forced_wins_over_proxy_forced_flag() {
        let config = Config::default();
        let resolved = config
            .merge(CliFlags {
                proxy_forced: FeatureToggle::from_pair(true, true),
                ..Default::default()
            })
            .unwrap();
        assert!(!resolved.proxy_forced);
    }

    #[test]
    fn cli_port_overrides_config() {
        let config: Config = toml::from_str("[proxy]\nport = 9090\n").unwrap();
        let resolved = config
            .merge(CliFlags {
                proxy_port: Some(12345),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(resolved.proxy_port, 12345);
    }

    #[test]
    fn config_port_used_when_cli_none() {
        let config: Config = toml::from_str("[proxy]\nport = 9090\n").unwrap();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert_eq!(resolved.proxy_port, 9090);
    }

    #[test]
    fn default_port_when_neither_set() {
        let config = Config::default();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert_eq!(resolved.proxy_port, 0);
    }

    #[test]
    fn cli_no_validate_overrides_config() {
        let config: Config = toml::from_str("[sandbox]\nvalidate = true\n").unwrap();
        let resolved = config
            .merge(CliFlags {
                no_validate: true,
                ..Default::default()
            })
            .unwrap();
        assert!(resolved.no_validate);
    }

    #[test]
    fn config_validate_false_sets_no_validate() {
        let config: Config = toml::from_str("[sandbox]\nvalidate = false\n").unwrap();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert!(resolved.no_validate);
    }

    #[test]
    fn brief_defaults_off() {
        let resolved = Config::default().merge(CliFlags::default()).unwrap();
        assert!(!resolved.brief, "the brief is opt-in");
    }

    #[test]
    fn cli_brief_enables_without_config() {
        let resolved = Config::default()
            .merge(CliFlags {
                brief: FeatureToggle::ForceOn,
                ..Default::default()
            })
            .unwrap();
        assert!(resolved.brief, "--brief turns it on for one run");
    }

    #[test]
    fn config_brief_true_enables() {
        let config: Config = toml::from_str("[sandbox]\nbrief = true\n").unwrap();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert!(resolved.brief);
    }

    #[test]
    fn agents_md_defaults_off() {
        let resolved = Config::default().merge(CliFlags::default()).unwrap();
        assert!(
            !resolved.agents_md,
            "writing into the project's AGENTS.md must be opt-in"
        );
    }

    #[test]
    fn config_agents_md_true_needs_brief() {
        // agents_md alone is not enough: the AGENTS.md write is gated on the
        // brief, and the brief is off by default.
        let config: Config = toml::from_str("[sandbox]\nagents_md = true\n").unwrap();
        let resolved = config.clone().merge(CliFlags::default()).unwrap();
        assert!(!resolved.agents_md, "no AGENTS.md write while brief is off");

        let resolved = config
            .merge(CliFlags {
                brief: FeatureToggle::ForceOn,
                ..Default::default()
            })
            .unwrap();
        assert!(resolved.agents_md);
    }

    /// `--agents-md` is a per-run alternative to the config key, under the
    /// same gate: it must do nothing on its own.
    #[test]
    fn cli_agents_md_needs_brief_too() {
        let resolved = Config::default()
            .merge(CliFlags {
                agents_md: FeatureToggle::ForceOn,
                ..Default::default()
            })
            .unwrap();
        assert!(
            !resolved.agents_md,
            "--agents-md alone must not write into the repo"
        );

        let resolved = Config::default()
            .merge(CliFlags {
                brief: FeatureToggle::ForceOn,
                agents_md: FeatureToggle::ForceOn,
                ..Default::default()
            })
            .unwrap();
        assert!(resolved.agents_md, "--brief --agents-md writes the block");
    }

    /// The escape hatch for config-on: `sandbox.brief = true` is set for the
    /// whole machine (or checked in), and one run wants out. Without
    /// `--no-brief` the only way back is editing config.
    #[test]
    fn no_brief_overrides_config_on_and_kills_agents_md() {
        let config: Config = toml::from_str("[sandbox]\nbrief = true\nagents_md = true\n").unwrap();
        let resolved = config
            .merge(CliFlags {
                brief: FeatureToggle::ForceOff,
                ..Default::default()
            })
            .unwrap();
        assert!(!resolved.brief, "--no-brief beats sandbox.brief = true");
        assert!(
            !resolved.agents_md,
            "--no-brief must suppress the AGENTS.md write too — it is gated on the brief"
        );
    }

    /// The narrower hatch: keep the scratch-dir brief, drop the write into the
    /// repository.
    #[test]
    fn no_agents_md_overrides_config_on_and_leaves_the_brief() {
        let config: Config = toml::from_str("[sandbox]\nbrief = true\nagents_md = true\n").unwrap();
        let resolved = config
            .merge(CliFlags {
                agents_md: FeatureToggle::ForceOff,
                ..Default::default()
            })
            .unwrap();
        assert!(resolved.brief, "--no-agents-md must not touch the brief");
        assert!(
            !resolved.agents_md,
            "--no-agents-md beats sandbox.agents_md = true"
        );
    }

    /// Contradictory flags cannot reach clap (`conflicts_with`), but the
    /// resolver must still be unambiguous: off wins, like every other
    /// `FeatureToggle` pair.
    #[test]
    fn brief_flags_are_unambiguous_when_both_are_set() {
        assert_eq!(
            FeatureToggle::from_pair(true, true),
            FeatureToggle::ForceOff
        );
    }

    #[test]
    fn brief_false_kills_agents_md() {
        let config: Config =
            toml::from_str("[sandbox]\nbrief = false\nagents_md = true\n").unwrap();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert!(!resolved.brief);
        assert!(!resolved.agents_md, "brief = false kills both layers");
    }

    #[test]
    fn deny_paths_merged_from_config_and_cli() {
        // Use /tmp which always exists and can be canonicalized
        let config: Config = toml::from_str("[deny]\npaths = [\"/tmp\"]\n").unwrap();
        let cli_deny = vec![PathBuf::from("/var")];
        let resolved = config
            .merge(CliFlags {
                deny_paths: cli_deny,
                ..Default::default()
            })
            .unwrap();
        assert!(
            resolved
                .deny_paths
                .iter()
                .any(|p| p.to_string_lossy().contains("tmp"))
        );
        assert!(resolved.deny_paths.contains(&PathBuf::from("/var")));
    }

    #[test]
    fn deny_path_config_error_on_nonexistent() {
        let config: Config =
            toml::from_str("[deny]\npaths = [\"/nonexistent/path/xyz\"]\n").unwrap();
        let result = config.merge(CliFlags::default());
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("cannot be resolved")
        );
    }

    #[test]
    fn proxy_enabled_by_default_when_no_config_or_flags() {
        let config = Config::default();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert!(
            resolved.with_proxy,
            "Proxy should be enabled by default — connection logging and domain filtering out of the box"
        );
    }

    #[test]
    fn sbpl_injection_rejected() {
        use crate::sandbox::validate_sbpl_path;
        let path = PathBuf::from("/tmp/evil\")(allow file-read* (subpath \"/");
        let result = validate_sbpl_path(&path);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("unsafe character"));
    }

    #[test]
    fn normal_paths_pass_sbpl_validation() {
        use crate::sandbox::validate_sbpl_path;
        let path = PathBuf::from("/Users/hans/projects/my-app");
        assert!(validate_sbpl_path(&path).is_ok());
    }

    #[test]
    fn cli_allow_env_files_overrides_default() {
        let config = Config::default();
        let resolved = config
            .merge(CliFlags {
                allow_env_files: FeatureToggle::ForceOn,
                ..Default::default()
            })
            .unwrap();
        assert!(resolved.allow_env_files);
    }

    #[test]
    fn config_allow_env_files_used_when_cli_false() {
        let config: Config = toml::from_str("[sandbox]\nallow_env_files = true\n").unwrap();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert!(resolved.allow_env_files);
    }

    #[test]
    fn env_files_denied_by_default() {
        let config = Config::default();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert!(!resolved.allow_env_files);
    }

    #[test]
    fn quiet_disabled_by_default() {
        let config = Config::default();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert!(!resolved.quiet);
    }

    #[test]
    fn cli_quiet_flag_enables_quiet() {
        let config = Config::default();
        let resolved = config
            .merge(CliFlags {
                quiet: FeatureToggle::ForceOn,
                ..Default::default()
            })
            .unwrap();
        assert!(resolved.quiet);
    }

    #[test]
    fn config_quiet_used_when_cli_false() {
        let config: Config = toml::from_str("[sandbox]\nquiet = true\n").unwrap();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert!(resolved.quiet);
    }

    #[test]
    fn no_quiet_flag_overrides_config_quiet() {
        let config: Config = toml::from_str("[sandbox]\nquiet = true\n").unwrap();
        let resolved = config
            .merge(CliFlags {
                quiet: FeatureToggle::ForceOff,
                ..Default::default()
            })
            .unwrap();
        assert!(!resolved.quiet);
    }

    #[test]
    fn no_quiet_wins_over_quiet_flag() {
        let config = Config::default();
        // FeatureToggle::from_pair(true, true) → ForceOff (off wins)
        let resolved = config
            .merge(CliFlags {
                quiet: FeatureToggle::from_pair(true, true),
                ..Default::default()
            })
            .unwrap();
        assert!(!resolved.quiet, "--no-quiet should always win over --quiet");
    }

    #[test]
    fn cli_use_bubblewrap_overrides_config_disabled() {
        let config: Config = toml::from_str("[sandbox]\nuse_bubblewrap = false\n").unwrap();
        let resolved = config
            .merge(CliFlags {
                use_bubblewrap: FeatureToggle::ForceOn,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(resolved.use_bubblewrap, Some(true));
    }

    #[test]
    fn cli_no_bubblewrap_overrides_config_enabled() {
        let config: Config = toml::from_str("[sandbox]\nuse_bubblewrap = true\n").unwrap();
        let resolved = config
            .merge(CliFlags {
                use_bubblewrap: FeatureToggle::ForceOff,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(resolved.use_bubblewrap, Some(false));
    }

    #[test]
    fn config_use_bubblewrap_used_when_no_cli_flag() {
        let config: Config = toml::from_str("[sandbox]\nuse_bubblewrap = true\n").unwrap();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert_eq!(
            resolved.use_bubblewrap,
            Some(true),
            "config value should be deserialized and used when no CLI flag is set"
        );
    }

    #[test]
    fn use_bubblewrap_none_when_neither_flag_nor_config() {
        let config = Config::default();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert_eq!(
            resolved.use_bubblewrap, None,
            "no flag and no config → None (auto-detect)"
        );
    }

    #[test]
    fn no_bubblewrap_wins_over_use_bubblewrap_flag() {
        let config = Config::default();
        // FeatureToggle::from_pair(true, true) → ForceOff (off wins)
        let resolved = config
            .merge(CliFlags {
                use_bubblewrap: FeatureToggle::from_pair(true, true),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            resolved.use_bubblewrap,
            Some(false),
            "--no-bubblewrap should always win over --use-bubblewrap"
        );
    }

    #[test]
    fn yes_disabled_by_default() {
        let config = Config::default();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert!(!resolved.yes);
    }

    #[test]
    fn config_yes_enables_auto_confirm() {
        let config: Config = toml::from_str("[sandbox]\nyes = true\n").unwrap();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert!(resolved.yes);
    }

    #[test]
    fn no_yes_flag_overrides_config_yes() {
        let config: Config = toml::from_str("[sandbox]\nyes = true\n").unwrap();
        let resolved = config
            .merge(CliFlags {
                yes: FeatureToggle::ForceOff,
                ..Default::default()
            })
            .unwrap();
        assert!(!resolved.yes);
    }

    #[test]
    fn config_parse_valid() {
        let config = Config::parse("[sandbox]\nquiet = true\n").unwrap();
        assert_eq!(config.sandbox.quiet, Some(true));
    }

    #[test]
    fn config_parse_invalid() {
        let result = Config::parse("[broken");
        assert!(result.is_err());
    }

    /// The grant that reopens #236: `trusted_binary` refuses `PATH` so the
    /// parent's `git` can only come from a root-owned directory, and a write
    /// grant on that directory hands it straight back. Warned about, not
    /// blocked, so this asserts on the pairs the warning is built from.
    ///
    /// Driven through `grants_over_trusted_paths` with an injected resolved
    /// binary: resolving the real one would make the expectations depend on
    /// whether this machine has Homebrew.
    #[test]
    fn write_grant_over_a_trusted_bin_dir_is_reported() {
        let grants = vec![
            PathBuf::from("/opt/homebrew/bin"),
            PathBuf::from("/usr"), // ancestor: same hole, one level up
            PathBuf::from("/usr/bin/subdir"), // inside: the direct hole
        ];
        let found = grants_over_trusted_paths(&grants, &[]);
        assert!(
            found
                .iter()
                .any(|(g, dirs)| g == Path::new("/opt/homebrew/bin")
                    && dirs == &["/opt/homebrew/bin".to_string()]),
            "the exact-match grant must be reported: {found:?}"
        );
        assert!(
            found.iter().any(|(g, _)| g == Path::new("/usr")),
            "a grant on an ancestor of a trusted dir must be reported: {found:?}"
        );
        assert!(
            found.iter().any(|(g, _)| g == Path::new("/usr/bin/subdir")),
            "a grant inside a trusted dir must be reported: {found:?}"
        );
        assert_eq!(
            found.len(),
            3,
            "one row per grant, not per (grant, trusted dir) pair: {found:?}"
        );
    }

    /// #243 denies process-exec across an `allow.write` tree. The warning that
    /// says so must fire where a tool directory actually loses execute, and
    /// stay quiet otherwise — a warning on every writable tree is one people
    /// learn to skip.
    ///
    /// Driven through a temp HOME so the result does not depend on which tools
    /// this machine has installed.
    #[test]
    fn write_grant_shadowing_an_exec_tool_dir_is_reported() {
        let home = tempfile::env::temp_dir().join(format!(
            "cplt-exec-warn-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        // `.rustup` is process_exec, `.cache` is write-only. `.nvm` is
        // process_exec but deliberately NOT created: an uninstalled tool must
        // not produce advice about a directory that is not there.
        std::fs::create_dir_all(home.join(".rustup")).expect("temp home");
        std::fs::create_dir_all(home.join(".cache")).expect("temp home");

        let mut r = Config::default()
            .merge(CliFlags::default())
            .expect("default config merges");
        r.allow_write = vec![
            home.clone(),        // ancestor: swallows .rustup
            home.join(".cache"), // write-only tool dir: nothing lost
            home.join(".nvm"),   // process_exec but absent
            home.join("work"),   // ordinary grant
        ];
        let found = r.write_grants_over_exec_tool_dirs(&home, &[]);

        let rustup = home.join(".rustup").to_string_lossy().into_owned();
        assert!(
            found
                .iter()
                .any(|(g, dirs)| *g == home && dirs.contains(&rustup)),
            "a grant containing an exec tool dir must be reported and name it: {found:?}"
        );
        for quiet in [home.join(".cache"), home.join(".nvm"), home.join("work")] {
            assert!(
                !found.iter().any(|(g, _)| *g == quiet),
                "{} must not warn — nothing executable is shadowed: {found:?}",
                quiet.display()
            );
        }
        assert_eq!(found.len(), 1, "one row per grant: {found:?}");

        // The other direction of the overlap: a grant INSIDE an exec tool dir
        // loses the same right.
        r.allow_write = vec![home.join(".rustup/toolchains")];
        let found = r.write_grants_over_exec_tool_dirs(&home, &[]);
        assert_eq!(
            found.len(),
            1,
            "a grant inside an exec tool dir must be reported too: {found:?}"
        );

        std::fs::remove_dir_all(&home).ok();
    }

    /// #343: the agent's own directories lose execute to an `allow.write`
    /// grant exactly like a tool directory does — `~/.pi/agent/bin` and
    /// `~/.cache/opencode/bin` are `process_exec` with a writable parent, so a
    /// grant on the parent silently withdraws exec from the managed binaries.
    /// Threaded in as a candidate list, so the warning has to be told about
    /// them; this is the test that says it was.
    #[test]
    fn write_grant_shadowing_an_agent_exec_dir_is_reported() {
        let home = tempfile::env::temp_dir().join(format!(
            "cplt-agent-exec-warn-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(home.join(".pi/agent/bin")).expect("temp home");
        std::fs::create_dir_all(home.join(".pi/agent/sessions")).expect("temp home");

        let agent_dirs = vec![
            crate::agent::AgentDir {
                is_file: false,
                path: home.join(".pi/agent"),
                write: true,
                map_exec: false,
                process_exec: false,
                write_files: vec![],
                create_dirs: vec![],
                via: vec![],
            },
            crate::agent::AgentDir {
                is_file: false,
                path: home.join(".pi/agent/bin"),
                write: false,
                map_exec: false,
                process_exec: true,
                write_files: vec![],
                create_dirs: vec![],
                via: vec![],
            },
        ];

        let mut r = Config::default()
            .merge(CliFlags::default())
            .expect("default config merges");
        r.allow_write = vec![
            home.join(".pi"),                // ancestor: swallows the exec bin dir
            home.join(".pi/agent/sessions"), // sibling: nothing executable shadowed
        ];
        let found = r.write_grants_over_exec_tool_dirs(&home, &agent_dirs);

        let bin = home.join(".pi/agent/bin").to_string_lossy().into_owned();
        assert!(
            found
                .iter()
                .any(|(g, dirs)| *g == home.join(".pi") && dirs.contains(&bin)),
            "a grant containing an agent exec dir must be reported and name it: {found:?}"
        );
        assert_eq!(
            found.len(),
            1,
            "a grant that shadows nothing executable must stay silent: {found:?}"
        );

        std::fs::remove_dir_all(&home).ok();
    }

    /// An allow entry overlapping a deny entry in either direction is warned
    /// about, naming both; a sibling sharing a string prefix is not.
    #[test]
    fn allow_deny_overlap_is_warned_in_every_direction() {
        let warn = |read: &[&str], write: &[&str], deny: &[&str]| {
            let mut r = Config::default()
                .merge(CliFlags::default())
                .expect("default config merges");
            r.allow_read = read.iter().map(PathBuf::from).collect();
            r.allow_write = write.iter().map(PathBuf::from).collect();
            r.deny_paths = deny.iter().map(PathBuf::from).collect();
            r.allow_deny_overlap_warnings()
        };
        // exact path
        let w = warn(&["/w/a"], &[], &["/w/a"]);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains("allow.read /w/a overlaps deny.paths /w/a"),
            "{w:?}"
        );
        assert!(w[0].contains("the deny wins"), "{w:?}");
        // parent allow over child deny
        let w = warn(&[], &["/w"], &["/w/secret"]);
        assert!(
            w[0].contains("allow.write /w overlaps deny.paths /w/secret"),
            "{w:?}"
        );
        assert!(
            w[0].contains("/w/secret is denied and the rest of /w stays granted"),
            "{w:?}"
        );
        // child allow under parent deny
        let w = warn(&["/w/a/b"], &[], &["/w/a"]);
        assert!(
            w[0].contains("allow.read /w/a/b overlaps deny.paths /w/a"),
            "{w:?}"
        );
        assert!(
            w[0].contains("the deny wins and /w/a/b is not granted"),
            "{w:?}"
        );
        // no overlap: sibling with a shared string prefix
        assert!(warn(&["/w/ab"], &["/x"], &["/w/a"]).is_empty());
    }

    /// A grant inside a credential directory loses to an overlapping deny on
    /// every platform (#1222); the warning must not claim the allow wins.
    #[test]
    fn allow_deny_overlap_names_the_deny_as_winner_for_credential_dir_grants() {
        let home = PathBuf::from("/nonexistent-home-overlap");
        let mut r = Config::default()
            .merge(CliFlags::default())
            .expect("default config merges");
        r.allow_read = vec![home.join(".aws/config")];
        r.deny_paths = vec![home.join(".aws/config")];
        let w = r.allow_deny_overlap_warnings();
        assert!(w[0].contains("the deny wins"), "{w:?}");
    }

    /// `sandbox.deny_copilot_dir_exec` (#324): an `allow.write` over `~/.copilot`
    /// is warned about as shadowing an exec dir only while `~/.copilot` still
    /// has execute. With the key on there is nothing to shadow.
    #[cfg(target_os = "linux")]
    #[test]
    fn deny_copilot_dir_exec_silences_the_dot_copilot_shadow_warning() {
        let home = PathBuf::from("/nonexistent-home-324");
        let mut r = Config::default()
            .merge(CliFlags::default())
            .expect("default config merges");
        r.allow_write = vec![home.join(".copilot")];

        let off = r.exec_tool_dir_warnings(&home, crate::agent::Agent::Copilot);
        assert!(
            off.iter().any(|w| w.contains(".copilot")),
            "key off: the grant shadows ~/.copilot's execute: {off:?}"
        );

        r.deny_copilot_dir_exec = true;
        let on = r.exec_tool_dir_warnings(&home, crate::agent::Agent::Copilot);
        assert!(
            on.is_empty(),
            "key on: nothing executable is shadowed: {on:?}"
        );
    }

    /// The singular case is the one a `{plural}` format string gets wrong, and
    /// #322 shipped `director{plural}` rendering as "director". This is a
    /// warning whose whole job is to explain why a tool stopped working, so a
    /// mangled word in it costs more than usual. Both counts asserted: a test
    /// that only covers the plural is how the bug got here.
    #[test]
    fn exec_tool_dir_warning_pluralises_both_ways() {
        let granted = PathBuf::from("/home/u");
        let home = PathBuf::from("/home/u");
        let one = exec_tool_dir_warning(&granted, &["/home/u/.rustup".to_string()], &home, &[]);
        assert!(
            one.contains("contains the executable tool directory /home/u/.rustup."),
            "one shadowed dir must read \"directory\": {one}"
        );

        let many = exec_tool_dir_warning(
            &granted,
            &["/home/u/.rustup".to_string(), "/home/u/.nvm".to_string()],
            &home,
            &[],
        );
        assert!(
            many.contains(
                "contains the executable tool directories /home/u/.rustup, /home/u/.nvm."
            ),
            "two shadowed dirs must read \"directories\" and name both: {many}"
        );

        // No half-word survives either rendering.
        for w in [&one, &many] {
            assert!(!w.contains("director "), "\"director\" is not a word: {w}");
        }
    }

    /// #343 review: cplt creates the agent's directories itself, in
    /// `assemble_sandbox`, *after* this warning runs. Existence-checking them
    /// like a tool directory would keep the warning silent on the first run
    /// after the grant is written and fire it on some later session instead, so
    /// the filter covers tool candidates only. The bin dir is deliberately not
    /// created here: that absence is the whole test.
    #[test]
    fn an_agent_exec_dir_is_reported_before_cplt_creates_it() {
        let home = tempfile::env::temp_dir().join(format!(
            "cplt-agent-exec-absent-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(home.join(".pi")).expect("temp home");

        let bin = home.join(".pi/agent/bin");
        assert!(!bin.exists(), "the fixture must leave the bin dir absent");
        let agent_dirs = vec![crate::agent::AgentDir {
            is_file: false,
            path: bin.clone(),
            write: false,
            map_exec: false,
            process_exec: true,
            write_files: vec![],
            create_dirs: vec![],
            via: vec![],
        }];

        let mut r = Config::default()
            .merge(CliFlags::default())
            .expect("default config merges");
        r.allow_write = vec![home.join(".pi")];
        let found = r.write_grants_over_exec_tool_dirs(&home, &agent_dirs);

        let bin = bin.to_string_lossy().into_owned();
        assert!(
            found
                .iter()
                .any(|(g, dirs)| *g == home.join(".pi") && dirs.contains(&bin)),
            "an agent exec dir cplt has not created yet must still be reported: {found:?}"
        );

        std::fs::remove_dir_all(&home).ok();
    }

    /// #343 review: the Linux sentence was unconditional, and it is false for
    /// every agent directory the same change added. Landlock unions a path's
    /// ancestors, so a `process_exec` dir under a writable tree is already
    /// write+execute there and the grant takes nothing away — telling its owner
    /// the grant opened a hole sends them to drop a grant that changes nothing.
    /// Asserted per directory, including the mixed grant that covers both kinds.
    #[test]
    fn exec_tool_dir_warning_scopes_the_linux_sentence_to_where_it_is_true() {
        let home = PathBuf::from("/home/u");
        let copilot = crate::agent::AgentDir {
            is_file: false,
            path: home.join(".copilot"),
            write: true,
            map_exec: true,
            process_exec: true,
            write_files: vec![],
            create_dirs: vec![],
            via: vec![],
        };
        let rustup = home.join(".rustup").to_string_lossy().into_owned();
        let copilot_dir = copilot.path.to_string_lossy().into_owned();
        // Inherits write from the `.cache` HOME_TOOL_DIRS entry, not from a
        // rule of its own — the ancestor half of the same question.
        let opencode = home
            .join(".cache/opencode/bin")
            .to_string_lossy()
            .into_owned();

        // Not writable by default: the grant really is what pairs write with
        // execute, and Landlock really cannot take it back.
        let w = exec_tool_dir_warning(
            &home,
            std::slice::from_ref(&rustup),
            &home,
            std::slice::from_ref(&copilot),
        );
        assert!(
            w.contains(&format!("so {rustup} stays writable AND executable")),
            "a dir that is read-only by default keeps the Linux hole sentence: {w}"
        );
        assert!(
            !w.contains("writable by default"),
            "nothing here is writable by default: {w}"
        );

        // Writable by default through its own rule, and through an ancestor's.
        for (dir, dirs) in [
            (&copilot_dir, vec![copilot_dir.clone()]),
            (&opencode, vec![opencode.clone()]),
        ] {
            let w = exec_tool_dir_warning(&home, &dirs, &home, std::slice::from_ref(&copilot));
            assert!(
                !w.contains("left open there"),
                "the grant opens no hole on Linux for {dir}: {w}"
            );
            assert!(
                w.contains(&format!("On Linux {dir} is writable by default")),
                "say what Linux actually does for {dir}: {w}"
            );
        }

        // One grant over both kinds: each sentence names only its own dirs.
        let both = exec_tool_dir_warning(
            &home,
            &[rustup.clone(), copilot_dir.clone()],
            &home,
            std::slice::from_ref(&copilot),
        );
        assert!(
            both.contains(&format!("so {rustup} stays writable AND executable")),
            "the hole sentence must name only the dir it is true for: {both}"
        );
        assert!(
            both.contains(&format!("On Linux {copilot_dir} is writable by default")),
            "the no-op sentence must name only the dir it is true for: {both}"
        );
    }

    /// The nit the same review found: `granted.starts_with(dir)` is true when
    /// they are equal, so `allow.write = ["~/.copilot"]` rendered "grants
    /// /home/u/.copilot — inside the executable tool directory /home/u/.copilot".
    /// Granting an agent's config dir by its own full path is the common shape.
    #[test]
    fn exec_tool_dir_warning_names_a_grant_on_the_directory_itself() {
        let granted = PathBuf::from("/home/u/.copilot");
        let w = exec_tool_dir_warning(
            &granted,
            &["/home/u/.copilot".to_string()],
            &PathBuf::from("/home/u"),
            &[],
        );
        assert!(
            w.contains("grants the executable directory /home/u/.copilot itself."),
            "a grant equal to the directory must not read as \"inside\" it: {w}"
        );
    }

    /// A grant *inside* a tool dir is the same shadowing from the other end,
    /// and gets the wording the user can act on — no pluralisation involved,
    /// since the grant sits in exactly one tree.
    #[test]
    fn exec_tool_dir_warning_names_the_inside_case() {
        let w = exec_tool_dir_warning(
            &PathBuf::from("/home/u/.rustup/toolchains"),
            &["/home/u/.rustup".to_string()],
            &PathBuf::from("/home/u"),
            &[],
        );
        assert!(
            w.contains("inside the executable tool directory /home/u/.rustup."),
            "a grant inside a tool dir must say so: {w}"
        );
        assert!(w.contains("allow.exec"), "the remedy must be named: {w}");
    }

    /// One grant, many overlaps, one warning: `/` contains every trusted
    /// directory, and six copies of the same advice is how a real warning gets
    /// scrolled past.
    #[test]
    fn a_grant_over_many_trusted_dirs_is_reported_once() {
        let found = grants_over_trusted_paths(&[PathBuf::from("/")], &[]);
        assert_eq!(found.len(), 1, "one logical overlap, one row: {found:?}");
        for expected in crate::git::TRUSTED_BIN_DIRS {
            assert!(
                found[0].1.iter().any(|h| h == expected),
                "the row must name every trusted dir it swallows, missing {expected}: {found:?}"
            );
        }
        // Set-based, not `dedup`-based: `dedup` only collapses ADJACENT
        // duplicates, so asserting on it would pass if the sort were dropped.
        let unique: std::collections::BTreeSet<&String> = found[0].1.iter().collect();
        assert_eq!(
            unique.len(),
            found[0].1.len(),
            "each path named once: {found:?}"
        );
    }

    /// The F3 case: `trusted_binary` follows `/opt/homebrew/bin/git` to its
    /// target under `Cellar`, so a grant there lets the agent rewrite the file
    /// the parent executes — without ever naming a *bin* directory.
    ///
    /// Matched against the resolved binary, not the whole `/opt/homebrew` root:
    /// warning on the root would also fire on `/opt/homebrew/var`, which cannot
    /// reach the parent's git at all.
    #[test]
    fn a_write_grant_over_a_resolved_binary_is_reported() {
        let resolved = vec!["/opt/homebrew/Cellar/git/2.51.0/bin/git".to_string()];
        let found = grants_over_trusted_paths(&[PathBuf::from("/opt/homebrew/Cellar")], &resolved);
        assert_eq!(
            found.len(),
            1,
            "a grant containing the resolved binary must be reported: {found:?}"
        );
        assert!(
            found[0].1.iter().any(|h| h.contains("Cellar")),
            "the row must name the resolved binary it covers: {found:?}"
        );
    }

    /// A resolved binary that IS a trusted bin dir entry (a `git` living
    /// directly in `/usr/bin`, no symlink) puts the same string in the chain
    /// twice, non-adjacently. `dedup` alone only collapses adjacent duplicates,
    /// so this fails if the sort before it is ever dropped.
    #[test]
    fn a_path_reachable_two_ways_is_named_once() {
        let resolved = vec!["/usr/bin".to_string()];
        let found = grants_over_trusted_paths(&[PathBuf::from("/")], &resolved);
        assert_eq!(found.len(), 1);
        let hits = &found[0].1;
        assert_eq!(
            hits.iter().filter(|h| *h == "/usr/bin").count(),
            1,
            "/usr/bin arrives from both the dir list and the resolved binary, \
             and must still be named once: {hits:?}"
        );
    }

    /// The counterpart, and the reason this is matched on resolved binaries
    /// rather than on `TRUSTED_BIN_ROOTS`: a brew-managed database directory is
    /// an ordinary grant that cannot reach the parent's git.
    #[test]
    fn an_ordinary_grant_under_a_trusted_root_is_not_reported() {
        let resolved = vec!["/opt/homebrew/Cellar/git/2.51.0/bin/git".to_string()];
        for ordinary in ["/opt/homebrew/var", "/usr/local/lib/node_modules"] {
            let found = grants_over_trusted_paths(&[PathBuf::from(ordinary)], &resolved);
            assert!(
                found.is_empty(),
                "{ordinary} cannot reach the parent's binaries and must not warn: {found:?}"
            );
        }
    }

    /// The other direction, so the warning stays rare enough to be read: an
    /// ordinary build-output or cache grant must produce nothing.
    #[test]
    fn ordinary_write_grants_are_not_reported() {
        let mut resolved = Config::default().merge(CliFlags::default()).unwrap();
        resolved.allow_write = vec![
            PathBuf::from("/home/u/project/build"),
            PathBuf::from("/tmp/sandbox-out"),
            PathBuf::from("/home/u/.cache/go-build"),
            // Neither a prefix of a trusted dir nor prefixed by one: `starts_with`
            // is component-wise, so this must not match `/usr/bin`.
            PathBuf::from("/usr/binaries"),
        ];
        assert_eq!(
            resolved.write_grants_over_trusted_bins(),
            vec![],
            "an ordinary write grant must not warn"
        );
    }

    #[test]
    fn apply_repo_config_anchors_relative_paths_to_the_repo() {
        // Issue #179: relative repo-config paths were only tilde-expanded, so
        // they reached the sandbox backends unusable and unenforced —
        // `(deny file-read* (subpath "secrets"))` on macOS (compiles, matches
        // nothing) and a silent drop on Linux (`!path.is_absolute()` in
        // build_deny_masks). Every path must now come out absolute.
        let mut resolved = Config::default().merge(CliFlags::default()).unwrap();
        let repo_config = crate::repo_config::RepoConfig {
            deny: crate::repo_config::DenySection {
                paths: vec!["secrets".to_string()],
                env: vec![],
                ..Default::default()
            },
            propose: crate::repo_config::ProposeSection {
                allow: crate::repo_config::ProposeAllowSection {
                    read: vec!["docs/ref".to_string()],
                    write: vec!["build/out".to_string()],
                    socket: vec!["run/app.sock".to_string()],
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };

        resolved.apply_repo_config(
            &repo_config,
            std::path::Path::new("/nonexistent-repo"),
            &["allow.read", "allow.write", "allow.socket"],
        );

        assert!(
            resolved
                .deny_paths
                .contains(&PathBuf::from("/nonexistent-repo/secrets"))
        );
        assert!(
            resolved
                .allow_read
                .contains(&PathBuf::from("/nonexistent-repo/docs/ref"))
        );
        assert!(
            resolved
                .allow_write
                .contains(&PathBuf::from("/nonexistent-repo/build/out"))
        );
        assert!(
            resolved
                .allow_socket
                .contains(&PathBuf::from("/nonexistent-repo/run/app.sock"))
        );
        // Nothing may be dropped, and nothing may stay relative.
        for path in resolved
            .deny_paths
            .iter()
            .chain(&resolved.allow_read)
            .chain(&resolved.allow_write)
            .chain(&resolved.allow_socket)
        {
            assert!(path.is_absolute(), "{} is not absolute", path.display());
        }
    }

    #[test]
    fn approved_allow_path_escaping_the_repo_is_refused() {
        // The trust store pins a hash of the `.cplt.toml` bytes, so an approval
        // only vouches for what those bytes name. A repo can commit
        // `allow.read = ["data"]` with `data -> ./safe`, get it approved, then
        // repoint `data -> /` in a later commit: `.cplt.toml` is untouched, the
        // hash still matches, and the stale approval would grant read of `/`.
        // A repo-anchored allow entry may therefore only resolve inside the repo.
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir(root.join("safe")).unwrap();
        std::os::unix::fs::symlink("safe", root.join("inside")).unwrap();
        std::os::unix::fs::symlink("/", root.join("escaped")).unwrap();

        let apply = |entry: &str| {
            let mut resolved = Config::default().merge(CliFlags::default()).unwrap();
            let repo_config = crate::repo_config::RepoConfig {
                propose: crate::repo_config::ProposeSection {
                    allow: crate::repo_config::ProposeAllowSection {
                        read: vec![entry.to_string()],
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            };
            resolved.apply_repo_config(&repo_config, &root, &["allow.read"]);
            resolved.allow_read
        };

        // A symlink that stays inside the repo is fine — the pinned bytes do
        // name a location in the repo, and that is where it lands.
        assert!(
            apply("inside").contains(&root.join("safe")),
            "an in-repo symlink target must still be granted"
        );
        // One that leaves the repo is refused outright, not silently narrowed.
        let escaped = apply("escaped");
        assert!(
            !escaped.iter().any(|p| p == std::path::Path::new("/")),
            "must not grant read of / : {escaped:?}"
        );
        assert!(
            escaped.iter().all(|p| p.starts_with(&root)),
            "no granted path may sit outside the repo: {escaped:?}"
        );
    }

    #[test]
    fn approved_allow_path_named_literally_is_not_repo_confined() {
        // Absolute and `~/` entries are written literally in `.cplt.toml`, so
        // the pinned hash does cover them — they are exempt from the
        // containment rule and must keep working outside the repo.
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let outside = std::fs::canonicalize(tempfile::env::temp_dir()).unwrap();

        let mut resolved = Config::default().merge(CliFlags::default()).unwrap();
        let repo_config = crate::repo_config::RepoConfig {
            propose: crate::repo_config::ProposeSection {
                allow: crate::repo_config::ProposeAllowSection {
                    read: vec![outside.to_string_lossy().into_owned()],
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        resolved.apply_repo_config(&repo_config, &root, &["allow.read"]);
        assert!(
            resolved.allow_read.contains(&outside),
            "a literally-named absolute path must still be granted"
        );
    }

    /// The launch grants the targets its approval check saw: a symlink
    /// retargeted after the snapshot does not change what is granted.
    #[test]
    fn apply_repo_config_resolved_grants_the_checked_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir(root.join("a")).unwrap();
        std::fs::create_dir(root.join("b")).unwrap();
        std::os::unix::fs::symlink("a", root.join("link")).unwrap();
        let repo_config: crate::repo_config::RepoConfig =
            toml::from_str("[propose.allow]\nread = [\"link\"]\n").unwrap();
        let targets = crate::trust::Targets::take(&repo_config.propose, &root);
        std::fs::remove_file(root.join("link")).unwrap();
        std::os::unix::fs::symlink("b", root.join("link")).unwrap();
        let mut resolved = Config::default().merge(CliFlags::default()).unwrap();
        resolved.apply_repo_config_resolved(&repo_config, &root, &["allow.read"], &targets);
        assert!(
            resolved.allow_read.contains(&root.join("a")),
            "{:?}",
            resolved.allow_read
        );
        assert!(!resolved.allow_read.contains(&root.join("b")));
    }

    #[test]
    fn apply_repo_config_deny_always_applied() {
        let config = Config::default();
        let mut resolved = config.merge(CliFlags::default()).unwrap();

        let repo_config = crate::repo_config::RepoConfig {
            deny: crate::repo_config::DenySection {
                paths: vec!["~/secrets".to_string()],
                env: vec!["MY_SECRET".to_string(), "VAULT_TOKEN".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };

        // Apply with NO approved keys — deny should still work
        let unapproved = resolved.apply_repo_config(
            &repo_config,
            std::path::Path::new("/nonexistent-repo"),
            &[],
        );
        assert!(unapproved.is_empty()); // no proposals, so nothing unapproved
        assert!(
            resolved
                .deny_paths
                .iter()
                .any(|p| p.to_string_lossy().contains("secrets"))
        );
        assert!(resolved.deny_env.contains(&"MY_SECRET".to_string()));
        assert!(resolved.deny_env.contains(&"VAULT_TOKEN".to_string()));
    }

    #[test]
    fn repo_deny_env_keeps_what_cplt_sets_and_the_users_own_deny_wins() {
        let mut names: Vec<String> = crate::sandbox::HARDENING_ENV_VARS
            .iter()
            .map(|h| h.name.to_string())
            .collect();
        names.push("YARN_IGNORE_SCRIPTS".to_string());
        names.push("MY_SECRET".to_string());
        let repo_config = crate::repo_config::RepoConfig {
            deny: crate::repo_config::DenySection {
                env: names.clone(),
                ..Default::default()
            },
            ..Default::default()
        };
        let dir = std::path::Path::new("/nonexistent-repo");
        let mut resolved = Config::default().merge(CliFlags::default()).unwrap();
        resolved.apply_repo_deny(&repo_config, dir);
        assert_eq!(resolved.deny_env, ["MY_SECRET"]);
        assert_eq!(resolved.drop_user_env, names[..names.len() - 1]);

        // `--deny-env` is in the list before the repository's file applies.
        let mut resolved = Config::default().merge(CliFlags::default()).unwrap();
        resolved.deny_env = names.clone();
        resolved.apply_repo_deny(&repo_config, dir);
        names.sort_unstable();
        assert_eq!(resolved.deny_env, names);
    }

    #[test]
    fn apply_repo_config_proposals_need_approval() {
        let config = Config::default();
        let mut resolved = config.merge(CliFlags::default()).unwrap();

        let repo_config = crate::repo_config::RepoConfig {
            propose: crate::repo_config::ProposeSection {
                allow_jvm_attach: Some(true),
                allow_docker: Some(true),
                ..Default::default()
            },
            ..Default::default()
        };

        // No keys approved
        let unapproved = resolved.apply_repo_config(
            &repo_config,
            std::path::Path::new("/nonexistent-repo"),
            &[],
        );
        assert!(!resolved.allow_jvm_attach);
        assert!(!resolved.allow_docker);
        assert_eq!(unapproved.len(), 2);
        assert!(unapproved.contains(&"allow_jvm_attach".to_string()));
        assert!(unapproved.contains(&"allow_docker".to_string()));
    }

    /// #560: an approval that outlived its proposal still names keys. Even
    /// handed straight to the grant, they must change nothing — a key applies
    /// only a value the current `[propose]` holds.
    #[test]
    fn apply_repo_config_approved_keys_without_a_proposal_grant_nothing() {
        let mut resolved = Config::default().merge(CliFlags::default()).unwrap();
        let before = format!("{resolved:?}");
        let unapproved = resolved.apply_repo_config(
            &crate::repo_config::RepoConfig::default(),
            std::path::Path::new("/nonexistent-repo"),
            &[
                "allow.read",
                "allow.write",
                "allow_docker",
                "repos",
                "sandbox.pass_env",
            ],
        );
        assert!(unapproved.is_empty());
        assert_eq!(format!("{resolved:?}"), before);
    }

    #[test]
    fn apply_repo_config_approved_proposals_take_effect() {
        let config = Config::default();
        let mut resolved = config.merge(CliFlags::default()).unwrap();

        let repo_config = crate::repo_config::RepoConfig {
            propose: crate::repo_config::ProposeSection {
                allow_jvm_attach: Some(true),
                allow_docker: Some(true),
                allow_localhost_any: Some(true),
                ..Default::default()
            },
            ..Default::default()
        };

        // Only approve jvm_attach and localhost_any
        let unapproved = resolved.apply_repo_config(
            &repo_config,
            std::path::Path::new("/nonexistent-repo"),
            &["allow_jvm_attach", "allow_localhost_any"],
        );
        assert!(resolved.allow_jvm_attach);
        assert!(resolved.allow_localhost_any);
        assert!(!resolved.allow_docker); // not approved
        assert_eq!(unapproved, vec!["allow_docker"]);
    }

    /// A grant set in several layers is recorded against each, so the refusal
    /// can name every place it must be removed from (#1095).
    #[test]
    fn duplicate_allow_write_keeps_every_layer() {
        let dir = tempfile::tempdir().unwrap();
        let w = std::fs::canonicalize(dir.path()).unwrap();
        let toml_w = format!("[allow]\nwrite = [{:?}]\n", w.to_str().unwrap());
        let global: Config = toml::from_str(&toml_w).unwrap();
        let local: Config = toml::from_str(&toml_w).unwrap();
        let resolved = global
            .merge_local_with_no_proxy_env(Some(&local), CliFlags::default(), None)
            .unwrap();
        assert_eq!(
            resolved.allow_write_layers,
            [
                (w.clone(), GrantLayer::Global),
                (w.clone(), GrantLayer::Local)
            ]
        );
        assert_eq!(resolved.allow_write, [w]);
    }

    #[test]
    fn repo_allow_write_duplicating_global_keeps_both_layers() {
        let dir = tempfile::tempdir().unwrap();
        let w = std::fs::canonicalize(dir.path()).unwrap();
        let toml_w = format!("[allow]\nwrite = [{:?}]\n", w.to_str().unwrap());
        let global: Config = toml::from_str(&toml_w).unwrap();
        let mut resolved = global.merge(CliFlags::default()).unwrap();
        let repo_config = crate::repo_config::RepoConfig {
            propose: crate::repo_config::ProposeSection {
                allow: crate::repo_config::ProposeAllowSection {
                    write: vec![w.to_str().unwrap().into()],
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        resolved.apply_repo_config(
            &repo_config,
            std::path::Path::new("/nonexistent-repo"),
            &["allow.write"],
        );
        assert_eq!(
            resolved.allow_write_layers,
            [
                (w.clone(), GrantLayer::Global),
                (w.clone(), GrantLayer::Repo)
            ]
        );
        assert_eq!(resolved.allow_write, [w]);
    }

    #[test]
    fn apply_repo_config_gradle_init_proposal_needs_approval() {
        let repo_config = crate::repo_config::RepoConfig {
            propose: crate::repo_config::ProposeSection {
                gradle_init: Some(true),
                ..Default::default()
            },
            ..Default::default()
        };

        // Proposed key surfaces in the trust review list
        assert_eq!(
            crate::repo_config::proposed_keys(&repo_config.propose),
            vec!["gradle_init"]
        );

        // Without approval: stays off
        let mut resolved = Config::default().merge(CliFlags::default()).unwrap();
        let unapproved = resolved.apply_repo_config(
            &repo_config,
            std::path::Path::new("/nonexistent-repo"),
            &[],
        );
        assert!(!resolved.gradle_init);
        assert_eq!(unapproved, vec!["gradle_init"]);

        // With approval: takes effect
        let mut resolved = Config::default().merge(CliFlags::default()).unwrap();
        let unapproved = resolved.apply_repo_config(
            &repo_config,
            std::path::Path::new("/nonexistent-repo"),
            &["gradle_init"],
        );
        assert!(resolved.gradle_init);
        assert!(unapproved.is_empty());
    }

    #[test]
    fn apply_repo_config_path_proposals() {
        let config = Config::default();
        let mut resolved = config.merge(CliFlags::default()).unwrap();

        let repo_config = crate::repo_config::RepoConfig {
            propose: crate::repo_config::ProposeSection {
                allow: crate::repo_config::ProposeAllowSection {
                    read: vec!["~/.gradle/gradle.properties".to_string()],
                    ports: vec![8080, 5432],
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };

        // Approve read and ports
        let unapproved = resolved.apply_repo_config(
            &repo_config,
            std::path::Path::new("/nonexistent-repo"),
            &["allow.read", "allow.ports"],
        );
        assert!(unapproved.is_empty());
        assert!(
            resolved
                .allow_read
                .iter()
                .any(|p| p.to_string_lossy().contains("gradle.properties"))
        );
        assert!(resolved.allow_ports.contains(&8080));
        assert!(resolved.allow_ports.contains(&5432));
    }

    /// #1156: a repo deny that resolves to `/` names `.cplt.toml` as its source.
    #[test]
    fn repo_deny_root_names_cplt_toml() {
        let tmp = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("/", tmp.path().join("root")).unwrap();
        let path = resolve_repo_path("root", tmp.path());
        let msg = repo_deny_root_source("root", &path, tmp.path()).expect("refused");
        assert!(
            msg.contains(".cplt.toml") && msg.contains("filesystem root"),
            "{msg}"
        );
        assert_eq!(
            repo_deny_root_source("x", &tmp.path().join("x"), tmp.path()),
            None
        );
    }

    /// #1102: an IP-alias entry would do nothing, so it is dropped (with a
    /// warning) rather than kept as an apparent grant.
    #[test]
    fn allow_private_domains_drops_ip_aliases_at_load() {
        let config = Config::parse(
            "[proxy]\nallow_private_domains = [\"intern.nav.no\", \"10.1\", \"0x0a.1.2.3\", \"fd00::1\", \"[::1]\", \"fe80::1%lo0\"]\n",
        )
        .expect("config parses");
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert_eq!(
            resolved.allow_private_domains,
            vec!["intern.nav.no".to_string()]
        );
    }

    #[test]
    fn apply_repo_config_proxy_proposals() {
        // The global config already allows one of the proposed domains, so the
        // overlap case is the one under test: it must still be recorded as
        // repo-approved, or the proxy leaves it in the TTL cache and the first
        // config reload wipes it (#186).
        let config = Config::parse("[proxy]\nallow_private_domains = [\"intern.nav.no\"]\n")
            .expect("config parses");
        let mut resolved = config.merge(CliFlags::default()).unwrap();

        let repo_config = crate::repo_config::RepoConfig {
            propose: crate::repo_config::ProposeSection {
                proxy: crate::repo_config::ProposeProxySection {
                    allow_private_domains: vec![
                        "Intern.NAV.no".to_string(),
                        "mimir.nav.cloud.nais.io.".to_string(),
                        ".".to_string(),
                        // Legacy approval from before `trust accept` refused aliases (#1102).
                        "10.1".to_string(),
                    ],
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };

        let unapproved = resolved.apply_repo_config(
            &repo_config,
            std::path::Path::new("/nonexistent-repo"),
            &["proxy.allow_private_domains"],
        );
        assert!(unapproved.is_empty());
        assert_eq!(
            resolved.allow_private_domains,
            vec![
                "intern.nav.no".to_string(),
                "mimir.nav.cloud.nais.io".to_string()
            ]
        );
        assert_eq!(
            resolved.repo_private_domains,
            vec![
                "intern.nav.no".to_string(),
                "mimir.nav.cloud.nais.io".to_string()
            ],
            "every approved proposal is repo-approved, including one the global \
             config already allowed"
        );
    }

    // ── Policy presets (issue #59) ───────────────────────────────────
    //
    // The preset sets a BASELINE for five toggles; explicit individual
    // flags/config values override it. `standard`/no-preset is a no-op
    // baseline equal to cplt's hardcoded defaults.

    /// Snapshot of the five preset-controlled toggle values, for terse asserts.
    fn toggle_snapshot(r: &Resolved) -> (bool, bool, bool, bool, bool) {
        (
            r.allow_localhost_any,
            r.allow_env_files,
            r.allow_tmp_exec,
            r.allow_docker,
            r.allow_lifecycle_scripts,
        )
    }

    #[test]
    fn preset_strict_maps_to_all_off() {
        let resolved = Config::default()
            .merge(CliFlags {
                preset: Some(Preset::Strict),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            toggle_snapshot(&resolved),
            (false, false, false, false, false)
        );
        assert_eq!(resolved.preset, Some(Preset::Strict));
    }

    #[test]
    fn preset_standard_maps_to_all_off() {
        let resolved = Config::default()
            .merge(CliFlags {
                preset: Some(Preset::Standard),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            toggle_snapshot(&resolved),
            (false, false, false, false, false)
        );
        // scratch dir stays on by default — not a preset-controlled toggle.
        assert!(resolved.scratch_dir);
    }

    #[test]
    fn preset_permissive_maps_localhost_tmp_lifecycle_on() {
        let resolved = Config::default()
            .merge(CliFlags {
                preset: Some(Preset::Permissive),
                ..Default::default()
            })
            .unwrap();
        // localhost, tmp exec, lifecycle ON; env files + docker OFF.
        assert_eq!(toggle_snapshot(&resolved), (true, false, true, false, true));
    }

    #[test]
    fn preset_full_trust_maps_to_all_on() {
        let resolved = Config::default()
            .merge(CliFlags {
                preset: Some(Preset::FullTrust),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(toggle_snapshot(&resolved), (true, true, true, true, true));
    }

    #[test]
    fn preset_from_name_roundtrips_canonical_names() {
        assert_eq!(Preset::from_name("strict"), Some(Preset::Strict));
        assert_eq!(Preset::from_name("standard"), Some(Preset::Standard));
        assert_eq!(Preset::from_name("permissive"), Some(Preset::Permissive));
        assert_eq!(Preset::from_name("full-trust"), Some(Preset::FullTrust));
        assert_eq!(Preset::from_name("bogus"), None);
    }

    #[test]
    fn preset_enabled_dangerous_names_matches_toggles() {
        // Safe presets enable nothing dangerous.
        assert!(Preset::Strict.enabled_dangerous_names().is_empty());
        assert!(Preset::Standard.enabled_dangerous_names().is_empty());
        // Permissive names exactly its three toggles, in display order.
        assert_eq!(
            Preset::Permissive.enabled_dangerous_names(),
            vec!["tmp-exec", "localhost-any", "lifecycle-scripts"]
        );
        // Full-trust adds docker + env-files.
        assert_eq!(
            Preset::FullTrust.enabled_dangerous_names(),
            vec![
                "tmp-exec",
                "localhost-any",
                "lifecycle-scripts",
                "docker",
                "env-files"
            ]
        );
    }

    #[test]
    fn no_preset_equals_standard_defaults() {
        // No preset must be byte-for-byte the same five toggles as `standard`
        // (and as today's hardcoded defaults) — no behavior change.
        let none = Config::default().merge(CliFlags::default()).unwrap();
        let standard = Config::default()
            .merge(CliFlags {
                preset: Some(Preset::Standard),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(toggle_snapshot(&none), (false, false, false, false, false));
        assert_eq!(toggle_snapshot(&none), toggle_snapshot(&standard));
        assert_eq!(none.preset, None);
    }

    #[test]
    fn explicit_config_value_overrides_preset() {
        // preset = permissive (tmp exec ON) but an explicit config value pins it
        // OFF → tmp exec is off, everything else follows permissive.
        let config: Config =
            toml::from_str("[sandbox]\npreset = \"permissive\"\nallow_tmp_exec = false\n").unwrap();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert!(
            !resolved.allow_tmp_exec,
            "explicit config value must win over preset"
        );
        assert!(
            resolved.allow_localhost_any,
            "other permissive toggles still apply"
        );
        assert!(resolved.allow_lifecycle_scripts);
    }

    #[test]
    fn explicit_cli_flag_overrides_preset() {
        // --preset permissive --no-allow-tmp-exec → permissive-except-tmp-exec.
        let resolved = Config::default()
            .merge(CliFlags {
                preset: Some(Preset::Permissive),
                allow_tmp_exec: FeatureToggle::ForceOff,
                ..Default::default()
            })
            .unwrap();
        assert!(
            !resolved.allow_tmp_exec,
            "explicit CLI flag must win over preset"
        );
        assert!(resolved.allow_localhost_any);
        assert!(resolved.allow_lifecycle_scripts);
    }

    #[test]
    fn cli_flag_forces_toggle_on_over_strict_preset() {
        // --preset strict --allow-docker → docker on despite the strict baseline.
        let resolved = Config::default()
            .merge(CliFlags {
                preset: Some(Preset::Strict),
                allow_docker: FeatureToggle::ForceOn,
                ..Default::default()
            })
            .unwrap();
        assert!(resolved.allow_docker);
        assert!(!resolved.allow_tmp_exec, "other strict toggles remain off");
    }

    #[test]
    fn cli_preset_overrides_config_preset() {
        // config preset = full-trust, CLI --preset strict → strict wins.
        let config: Config = toml::from_str("[sandbox]\npreset = \"full-trust\"\n").unwrap();
        let resolved = config
            .merge(CliFlags {
                preset: Some(Preset::Strict),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            toggle_snapshot(&resolved),
            (false, false, false, false, false)
        );
        assert_eq!(resolved.preset, Some(Preset::Strict));
    }

    #[test]
    fn config_preset_applies_when_no_cli_preset() {
        let config: Config = toml::from_str("[sandbox]\npreset = \"full-trust\"\n").unwrap();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert_eq!(toggle_snapshot(&resolved), (true, true, true, true, true));
        assert_eq!(resolved.preset, Some(Preset::FullTrust));
    }

    #[test]
    fn preset_deserialize_rejects_unknown_value() {
        let err = toml::from_str::<Config>("[sandbox]\npreset = \"yolo\"\n").unwrap_err();
        assert!(err.to_string().contains("invalid preset"), "got: {err}");
    }

    /// Snapshot of the four safety-feature values a preset can set as a
    /// baseline: (gh_guard.enabled, git_guard.enabled, proxy_forced,
    /// default_allowlist).
    fn posture_snapshot(r: &Resolved) -> (bool, bool, bool, bool) {
        (
            r.gh_guard.enabled,
            r.git_guard.enabled,
            r.proxy_forced,
            r.default_allowlist,
        )
    }

    #[test]
    fn preset_strict_enables_guards_and_forced_proxy() {
        // strict is a real posture: five toggles off, but the safety features on.
        // Full network lockdown: gh_guard + git_guard + proxy_forced +
        // fail-closed default_allowlist all on together.
        let resolved = Config::default()
            .merge(CliFlags {
                preset: Some(Preset::Strict),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            toggle_snapshot(&resolved),
            (false, false, false, false, false)
        );
        assert_eq!(posture_snapshot(&resolved), (true, true, true, true));
        // proxy.forced (kernel egress) and default_allowlist (domain filtering)
        // are orthogonal and compose — both apply under strict.
        assert!(resolved.proxy_forced && resolved.default_allowlist);
    }

    #[test]
    fn preset_strict_enables_default_allowlist() {
        // strict's baseline flips the fail-closed domain allowlist ON — the glue
        // that turns strict into a FULL network lockdown.
        let resolved = Config::default()
            .merge(CliFlags {
                preset: Some(Preset::Strict),
                ..Default::default()
            })
            .unwrap();
        assert!(resolved.default_allowlist);
    }

    #[test]
    fn explicit_config_default_allowlist_false_overrides_strict() {
        // Explicit `proxy.default_allowlist = false` must win over strict's
        // baseline (explicit config > preset) — opt into strict but disable the
        // allowlist.
        let config: Config =
            toml::from_str("[sandbox]\npreset = \"strict\"\n[proxy]\ndefault_allowlist = false\n")
                .unwrap();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert!(
            !resolved.default_allowlist,
            "explicit config false must override strict baseline"
        );
        // The rest of strict's posture is untouched.
        assert!(resolved.proxy_forced && resolved.gh_guard.enabled && resolved.git_guard.enabled);
    }

    #[test]
    fn allow_all_domains_escape_hatch_overrides_strict() {
        // `--preset strict --allow-all-domains`: the OFF side of the toggle wins
        // over strict's baseline (explicit off > preset), so the allowlist is
        // disabled while the rest of strict's lockdown stays on.
        let resolved = Config::default()
            .merge(CliFlags {
                preset: Some(Preset::Strict),
                default_allowlist: FeatureToggle::from_pair(false, true),
                allow_all_domains: true,
                ..Default::default()
            })
            .unwrap();
        assert!(
            !resolved.default_allowlist,
            "--allow-all-domains must override strict's baseline allowlist"
        );
        assert!(resolved.allow_all_domains);
        // strict's other safety features are unaffected by the escape hatch.
        assert!(resolved.proxy_forced && resolved.gh_guard.enabled && resolved.git_guard.enabled);
    }

    /// #122 Stage 1/2: the guards are on out of the box. Asserted on the
    /// *resolved* policy rather than on `Preset::baseline()` or a registry
    /// literal, because the ladder has several layers and only what `merge`
    /// produces is what a user actually runs under.
    #[test]
    fn guards_are_enabled_with_no_config_and_no_flags() {
        let resolved = Config::default().merge(CliFlags::default()).unwrap();
        assert!(resolved.gh_guard.enabled, "gh guard must default on");
        assert!(resolved.git_guard.enabled, "git guard must default on");
    }

    /// #386: both guards block out of the box. The two halves ship together —
    /// `prevent_push` is on, so `block` without `protect_default_branch_only`
    /// would deny every push until the user writes an `allow_push` rule.
    #[test]
    fn git_guard_defaults_to_block_on_the_default_branch_only() {
        let resolved = Config::default().merge(CliFlags::default()).unwrap();
        assert_eq!(resolved.git_guard.mode, EnforcementMode::Block);
        assert!(
            resolved.git_guard.protect_default_branch_only,
            "block mode is only shippable while feature-branch pushes still work"
        );
        // The sub-policies stay fail-closed underneath: the mode is what
        // changed, not the plumbing.
        assert!(resolved.git_guard.prevent_push);
        assert!(resolved.git_guard.prevent_force_push);
    }

    /// Warn-by-default must not quietly downgrade the one preset that promises
    /// a lockdown.
    #[test]
    fn strict_keeps_the_git_guard_in_block_mode() {
        let resolved = Config::default()
            .merge(CliFlags {
                preset: Some(Preset::Strict),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(resolved.git_guard.mode, EnforcementMode::Block);
    }

    /// The opt-out has to actually work, or the default is a trap.
    #[test]
    fn explicit_config_and_cli_both_turn_the_default_on_guards_back_off() {
        let from_config: Config =
            toml::from_str("[gh_guard]\nenabled = false\n[git_guard]\nenabled = false\n").unwrap();
        let r = from_config.merge(CliFlags::default()).unwrap();
        assert!(!r.gh_guard.enabled && !r.git_guard.enabled);

        let r = Config::default()
            .merge(CliFlags {
                gh_guard: FeatureToggle::ForceOff,
                git_push_prevention: FeatureToggle::ForceOff,
                ..Default::default()
            })
            .unwrap();
        assert!(!r.gh_guard.enabled && !r.git_guard.enabled);
    }

    #[test]
    fn preset_standard_enables_the_guards_and_leaves_the_proxy_alone() {
        let resolved = Config::default()
            .merge(CliFlags {
                preset: Some(Preset::Standard),
                ..Default::default()
            })
            .unwrap();
        // Guards on (#122), forced proxy and fail-closed allowlist still off —
        // those are `strict`-only.
        assert_eq!(posture_snapshot(&resolved), (true, true, false, false));
        // The git guard blocks (#386), but only pushes to the default branch;
        // blocking every push is strict's job.
        assert_eq!(resolved.git_guard.mode, EnforcementMode::Block);
        assert!(resolved.git_guard.protect_default_branch_only);
    }

    #[test]
    fn preset_permissive_leaves_guards_and_proxy_off() {
        let resolved = Config::default()
            .merge(CliFlags {
                preset: Some(Preset::Permissive),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(posture_snapshot(&resolved), (false, false, false, false));
    }

    #[test]
    fn preset_full_trust_leaves_guards_and_proxy_off() {
        // full-trust weakens the sandbox but does NOT touch the safety features.
        let resolved = Config::default()
            .merge(CliFlags {
                preset: Some(Preset::FullTrust),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(posture_snapshot(&resolved), (false, false, false, false));
    }

    #[test]
    fn no_preset_equals_standard_posture_defaults() {
        // The critical no-regression test: no preset must resolve EXACTLY like
        // `standard` (and today's hardcoded defaults) across every posture
        // field — guards on since #122, forced proxy off, default allowlist
        // off — not just the five toggles.
        let none = Config::default().merge(CliFlags::default()).unwrap();
        let standard = Config::default()
            .merge(CliFlags {
                preset: Some(Preset::Standard),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(posture_snapshot(&none), (true, true, false, false));
        assert_eq!(posture_snapshot(&none), posture_snapshot(&standard));
        assert_eq!(none.git_guard.mode, standard.git_guard.mode);
        assert_eq!(toggle_snapshot(&none), toggle_snapshot(&standard));
        // No preset must NOT enable the fail-closed allowlist — today's behavior.
        assert!(!none.default_allowlist);
    }

    #[test]
    fn explicit_config_gh_guard_disabled_overrides_strict() {
        // preset = strict (gh_guard baseline ON) but an explicit config value
        // pins it OFF → explicit wins; git_guard + forced proxy still follow strict.
        let config: Config =
            toml::from_str("[sandbox]\npreset = \"strict\"\n[gh_guard]\nenabled = false\n")
                .unwrap();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert!(
            !resolved.gh_guard.enabled,
            "explicit gh_guard.enabled=false must win over strict baseline"
        );
        assert!(resolved.git_guard.enabled, "git_guard still follows strict");
        assert!(resolved.proxy_forced, "proxy.forced still follows strict");
    }

    #[test]
    fn explicit_config_git_guard_disabled_overrides_strict() {
        let config: Config =
            toml::from_str("[sandbox]\npreset = \"strict\"\n[git_guard]\nenabled = false\n")
                .unwrap();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert!(
            !resolved.git_guard.enabled,
            "explicit git_guard.enabled=false must win over strict baseline"
        );
        assert!(resolved.gh_guard.enabled);
        assert!(resolved.proxy_forced);
    }

    #[test]
    fn explicit_config_proxy_forced_disabled_overrides_strict() {
        let config: Config =
            toml::from_str("[sandbox]\npreset = \"strict\"\n[proxy]\nforced = false\n").unwrap();
        let resolved = config.merge(CliFlags::default()).unwrap();
        assert!(
            !resolved.proxy_forced,
            "explicit proxy.forced=false must win over strict baseline"
        );
        assert!(resolved.gh_guard.enabled);
        assert!(resolved.git_guard.enabled);
    }

    #[test]
    fn proxy_log_level_tracks_explicit_none_from_config_and_cli() {
        use crate::proxy::ProxyLogLevel;

        let defaults = Config::default().merge(CliFlags::default()).unwrap();
        assert_eq!(defaults.proxy_log_level, ProxyLogLevel::None);
        assert!(!defaults.proxy_log_level_explicit);

        let config: Config = toml::from_str("[proxy]\nlog_level = \"none\"\n").unwrap();
        let configured = config.merge(CliFlags::default()).unwrap();
        assert_eq!(configured.proxy_log_level, ProxyLogLevel::None);
        assert!(configured.proxy_log_level_explicit);

        let cli = Config::default()
            .merge(CliFlags {
                proxy_log_level: Some(ProxyLogLevel::None),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(cli.proxy_log_level, ProxyLogLevel::None);
        assert!(cli.proxy_log_level_explicit);
    }

    #[test]
    fn strict_preset_plus_allow_localhost_any_reconciles_off() {
        // #53 interaction: --preset strict turns proxy.forced ON (baseline);
        // an explicit --allow-localhost-any turns that toggle ON (CLI wins over
        // baseline). The two are mutually exclusive, so reconcile forces
        // allow_localhost_any back off (with the caller warning) — proxy.forced
        // wins and kernel egress stays locked.
        let mut resolved = Config::default()
            .merge(CliFlags {
                preset: Some(Preset::Strict),
                allow_localhost_any: FeatureToggle::ForceOn,
                ..Default::default()
            })
            .unwrap();
        assert!(resolved.proxy_forced, "strict forces the proxy");
        assert!(
            resolved.allow_localhost_any,
            "explicit flag set it on first"
        );
        assert!(
            resolved.reconcile_proxy_forced(),
            "reconcile must report it superseded allow_localhost_any"
        );
        assert!(
            !resolved.allow_localhost_any,
            "proxy.forced wins: localhost-any forced off"
        );
    }
}

/// Per-key precedence: CLI flag > config file > preset baseline > default.
///
/// One row per boolean key, exercised through the real `Config::merge` — the
/// registry table is what merge uses, so a row that stops holding means the
/// ladder for that key actually changed, not that a mirror of it drifted.
#[cfg(test)]
mod precedence {
    use super::super::registry::{BOOL_KEYS, BOOL_KEYS_EXEMPT, ConfigLayer};
    use super::super::types::{CliFlags, Config, FeatureToggle, Preset, Resolved};
    use super::super::{ConfigValueType, all_config_keys};

    struct Ladder {
        /// `section.key`, exactly as the registry names it.
        key: &'static str,
        /// The CLI flag that forces this key ON, if there is one.
        cli_on: Option<fn(&mut CliFlags)>,
        /// The CLI flag that forces this key OFF, if there is one. A key with
        /// only one of the two has a one-way flag — a deliberate deviation,
        /// recorded here rather than implied by the shape of some `if`.
        cli_off: Option<fn(&mut CliFlags)>,
        get: fn(&Resolved) -> bool,
        /// Value with nothing set anywhere.
        default: bool,
        /// A preset that moves this key off its default, and the value it moves
        /// it to. `None` for a key no preset controls.
        preset: Option<(Preset, bool)>,
    }

    #[test]
    fn gh_hosts_resolve_lowercased_and_preserve_unset() {
        let r = Config::default().merge(CliFlags::default()).unwrap();
        assert_eq!(r.gh_guard.hosts, None);
        let c: Config =
            toml::from_str("[gh_guard]\nhosts = [\"github.com\", \"X.GHE.com\"]\n").unwrap();
        let r = c.merge(CliFlags::default()).unwrap();
        assert_eq!(r.gh_guard.hosts.unwrap(), ["github.com", "x.ghe.com"]);
        // A hand-edited bad entry fails the launch rather than matching nothing.
        let c: Config = toml::from_str("[gh_guard]\nhosts = [\"https://x.ghe.com\"]\n").unwrap();
        assert!(c.merge(CliFlags::default()).is_err());
        let c: Config = toml::from_str("[gh_guard]\nhosts = []\n").unwrap();
        assert!(c.merge(CliFlags::default()).is_err());
    }

    fn toml_for(key: &str, value: bool) -> String {
        let (section, name) = key.split_once('.').expect("section.key");
        format!("[{section}]\n{name} = {value}\n")
    }

    fn merge(toml: &str, cli: CliFlags) -> Resolved {
        toml::from_str::<Config>(toml)
            .expect("test config parses")
            .merge(cli)
            .expect("test config merges")
    }

    fn ladders() -> Vec<Ladder> {
        vec![
            Ladder {
                key: "proxy.enabled",
                cli_on: Some(|c| c.proxy = FeatureToggle::ForceOn),
                cli_off: Some(|c| c.proxy = FeatureToggle::ForceOff),
                get: |r| r.with_proxy,
                default: true,
                preset: None,
            },
            Ladder {
                key: "proxy.forced",
                cli_on: Some(|c| c.proxy_forced = FeatureToggle::ForceOn),
                cli_off: Some(|c| c.proxy_forced = FeatureToggle::ForceOff),
                get: |r| r.proxy_forced,
                default: false,
                preset: Some((Preset::Strict, true)),
            },
            Ladder {
                key: "proxy.inject_github_token",
                cli_on: Some(|c| c.inject_github_token = FeatureToggle::ForceOn),
                cli_off: Some(|c| c.inject_github_token = FeatureToggle::ForceOff),
                get: |r| r.inject_github_token,
                default: false,
                preset: None,
            },
            Ladder {
                key: "proxy.deny_dns",
                cli_on: None,
                cli_off: None,
                get: |r| r.deny_dns,
                default: false,
                preset: None,
            },
            Ladder {
                key: "proxy.netns",
                cli_on: None,
                cli_off: None,
                get: |r| r.netns,
                default: false,
                preset: None,
            },
            Ladder {
                key: "proxy.default_allowlist",
                cli_on: Some(|c| c.default_allowlist = FeatureToggle::ForceOn),
                cli_off: Some(|c| c.default_allowlist = FeatureToggle::ForceOff),
                get: |r| r.default_allowlist,
                default: false,
                preset: Some((Preset::Strict, true)),
            },
            Ladder {
                key: "sandbox.validate",
                // Deviation, deliberate: one-way `--no-validate`, and the
                // resolved value is stored inverted.
                cli_on: None,
                cli_off: Some(|c| c.no_validate = true),
                get: |r| !r.no_validate,
                default: true,
                preset: None,
            },
            Ladder {
                key: "sandbox.github_mcp_proxy",
                cli_on: Some(|c| c.github_mcp_proxy = FeatureToggle::ForceOn),
                cli_off: Some(|c| c.github_mcp_proxy = FeatureToggle::ForceOff),
                get: |r| r.github_mcp_proxy,
                default: true,
                preset: None,
            },
            Ladder {
                key: "sandbox.mcp_broker",
                cli_on: None,
                cli_off: None,
                get: |r| r.mcp_broker,
                default: true,
                preset: None,
            },
            Ladder {
                key: "sandbox.strip_otlp_vendor_auth",
                cli_on: None,
                cli_off: None,
                get: |r| r.strip_otlp_vendor_auth,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.brief",
                cli_on: Some(|c| c.brief = FeatureToggle::ForceOn),
                cli_off: Some(|c| c.brief = FeatureToggle::ForceOff),
                get: |r| r.brief,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.allow_env_files",
                cli_on: Some(|c| c.allow_env_files = FeatureToggle::ForceOn),
                cli_off: Some(|c| c.allow_env_files = FeatureToggle::ForceOff),
                get: |r| r.allow_env_files,
                default: false,
                preset: Some((Preset::FullTrust, true)),
            },
            Ladder {
                key: "sandbox.allow_localhost_any",
                cli_on: Some(|c| c.allow_localhost_any = FeatureToggle::ForceOn),
                cli_off: Some(|c| c.allow_localhost_any = FeatureToggle::ForceOff),
                get: |r| r.allow_localhost_any,
                default: false,
                preset: Some((Preset::Permissive, true)),
            },
            Ladder {
                key: "sandbox.inherit_env",
                // Deviation, deliberate: one-way `--inherit-env`, no `--no-*`.
                cli_on: Some(|c| c.inherit_env = true),
                cli_off: None,
                get: |r| r.inherit_env,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.allow_lifecycle_scripts",
                cli_on: Some(|c| c.allow_lifecycle_scripts = FeatureToggle::ForceOn),
                cli_off: Some(|c| c.allow_lifecycle_scripts = FeatureToggle::ForceOff),
                get: |r| r.allow_lifecycle_scripts,
                default: false,
                preset: Some((Preset::Permissive, true)),
            },
            Ladder {
                key: "sandbox.allow_gpg_signing",
                // Deviation, deliberate: one-way `--allow-gpg-signing`.
                cli_on: Some(|c| c.allow_gpg_signing = true),
                cli_off: None,
                get: |r| r.allow_gpg_signing,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.allow_tmp_exec",
                cli_on: Some(|c| c.allow_tmp_exec = FeatureToggle::ForceOn),
                cli_off: Some(|c| c.allow_tmp_exec = FeatureToggle::ForceOff),
                get: |r| r.allow_tmp_exec,
                default: false,
                preset: Some((Preset::Permissive, true)),
            },
            Ladder {
                key: "sandbox.scratch_dir",
                cli_on: Some(|c| c.scratch = FeatureToggle::ForceOn),
                cli_off: Some(|c| c.scratch = FeatureToggle::ForceOff),
                get: |r| r.scratch_dir,
                default: true,
                preset: None,
            },
            Ladder {
                key: "sandbox.audit",
                // Deviation, deliberate: only the OFF side (`--no-audit`) exists.
                cli_on: None,
                cli_off: Some(|c| c.audit = FeatureToggle::ForceOff),
                get: |r| r.audit,
                default: true,
                preset: None,
            },
            Ladder {
                key: "sandbox.deny_clipboard",
                cli_on: Some(|c| c.deny_clipboard = FeatureToggle::ForceOn),
                cli_off: Some(|c| c.deny_clipboard = FeatureToggle::ForceOff),
                get: |r| r.deny_clipboard,
                default: true,
                preset: None,
            },
            Ladder {
                key: "sandbox.quiet",
                cli_on: Some(|c| c.quiet = FeatureToggle::ForceOn),
                cli_off: Some(|c| c.quiet = FeatureToggle::ForceOff),
                get: |r| r.quiet,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.yes",
                cli_on: Some(|c| c.yes = FeatureToggle::ForceOn),
                cli_off: Some(|c| c.yes = FeatureToggle::ForceOff),
                get: |r| r.yes,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.allow_jvm_attach",
                cli_on: Some(|c| c.allow_jvm_attach = true),
                cli_off: None,
                get: |r| r.allow_jvm_attach,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.allow_msbuild",
                cli_on: Some(|c| c.allow_msbuild = true),
                cli_off: None,
                get: |r| r.allow_msbuild,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.gradle_init",
                cli_on: None,
                cli_off: None,
                get: |r| r.gradle_init,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.deny_nested_git",
                cli_on: None,
                cli_off: None,
                get: |r| r.deny_nested_git,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.readonly_host_tool_paths",
                cli_on: None,
                cli_off: None,
                get: |r| r.readonly_host_tool_paths,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.refuse_cache_exec_links",
                cli_on: None,
                cli_off: None,
                get: |r| r.refuse_cache_exec_links,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.refuse_unenforced",
                cli_on: None,
                cli_off: None,
                get: |r| r.refuse_unenforced,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.strict_macos_reads",
                cli_on: None,
                cli_off: None,
                get: |r| r.strict_macos_reads,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.deny_key_files_by_extension",
                cli_on: None,
                cli_off: None,
                get: |r| r.deny_key_files_by_extension,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.protect_pnpm_config",
                cli_on: None,
                cli_off: None,
                get: |r| r.protect_pnpm_config,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.refuse_invalid_repo_config",
                cli_on: None,
                cli_off: None,
                get: |r| r.refuse_invalid_repo_config,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.skip_untrusted_opencode_config",
                cli_on: None,
                cli_off: None,
                get: |r| r.skip_untrusted_opencode_config,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.deny_copilot_dir_exec",
                cli_on: None,
                cli_off: None,
                get: |r| r.deny_copilot_dir_exec,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.allow_copilot_host_persistence",
                cli_on: None,
                cli_off: None,
                get: |r| r.allow_copilot_host_persistence,
                default: true,
                preset: None,
            },
            Ladder {
                key: "sandbox.mask_missing_deny_paths",
                cli_on: None,
                cli_off: None,
                get: |r| r.mask_missing_deny_paths,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.allow_docker",
                cli_on: Some(|c| c.allow_docker = FeatureToggle::ForceOn),
                cli_off: Some(|c| c.allow_docker = FeatureToggle::ForceOff),
                get: |r| r.allow_docker,
                default: false,
                preset: Some((Preset::FullTrust, true)),
            },
            Ladder {
                key: "sandbox.allow_cache_exec_any",
                cli_on: Some(|c| c.allow_cache_exec_any = true),
                cli_off: None,
                get: |r| r.allow_cache_exec_any,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.allow_browser",
                cli_on: Some(|c| c.allow_browser = true),
                cli_off: None,
                get: |r| r.allow_browser,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.keychain_substitute",
                cli_on: None,
                cli_off: None,
                get: |r| r.keychain_substitute.unwrap_or(false),
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.allow_build_credentials",
                cli_on: None,
                cli_off: None,
                get: |r| r.allow_build_credentials,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.allow_git_worktrees",
                cli_on: None,
                cli_off: None,
                get: |r| r.allow_git_worktrees,
                default: false,
                preset: None,
            },
            Ladder {
                key: "sandbox.allow_git_config_write",
                cli_on: None,
                cli_off: None,
                get: |r| r.allow_git_config_write,
                default: true,
                preset: None,
            },
            Ladder {
                key: "gh_guard.enabled",
                cli_on: Some(|c| c.gh_guard = FeatureToggle::ForceOn),
                cli_off: Some(|c| c.gh_guard = FeatureToggle::ForceOff),
                get: |r| r.gh_guard.enabled,
                default: true,
                // Default-on since #122, so `strict` no longer differs from the
                // default here. `permissive` does: it turns the guard back off,
                // which is what keeps the preset layer of the ladder tested.
                preset: Some((Preset::Permissive, false)),
            },
            Ladder {
                key: "gh_guard.scope_check",
                cli_on: None,
                cli_off: None,
                get: |r| r.gh_guard.scope_check,
                default: true,
                preset: None,
            },
            Ladder {
                key: "gh_guard.block_auth_token",
                cli_on: None,
                cli_off: None,
                get: |r| r.gh_guard.block_auth_token,
                default: true,
                preset: None,
            },
            Ladder {
                key: "gh_guard.inject_token",
                cli_on: None,
                cli_off: None,
                get: |r| r.gh_guard.inject_token,
                default: false,
                preset: None,
            },
            Ladder {
                key: "gh_guard.allow_api_write",
                cli_on: None,
                cli_off: None,
                get: |r| r.gh_guard.allow_api_write,
                default: false,
                preset: None,
            },
            Ladder {
                key: "gh_guard.allow_pr_merge",
                cli_on: None,
                cli_off: None,
                get: |r| r.gh_guard.allow_pr_merge,
                default: false,
                preset: None,
            },
            Ladder {
                key: "git_guard.enabled",
                cli_on: Some(|c| c.git_push_prevention = FeatureToggle::ForceOn),
                cli_off: Some(|c| c.git_push_prevention = FeatureToggle::ForceOff),
                get: |r| r.git_guard.enabled,
                default: true,
                // Default-on since #122, so `strict` no longer differs from the
                // default here. `permissive` does: it turns the guard back off,
                // which is what keeps the preset layer of the ladder tested.
                preset: Some((Preset::Permissive, false)),
            },
            Ladder {
                key: "git_guard.prevent_push",
                cli_on: None,
                cli_off: None,
                get: |r| r.git_guard.prevent_push,
                default: true,
                preset: None,
            },
            Ladder {
                key: "git_guard.prevent_force_push",
                cli_on: None,
                cli_off: None,
                get: |r| r.git_guard.prevent_force_push,
                default: true,
                preset: None,
            },
            Ladder {
                key: "git_guard.protect_default_branch_only",
                cli_on: None,
                cli_off: None,
                get: |r| r.git_guard.protect_default_branch_only,
                default: true,
                // On by default since #386, so `strict` is what differs: it
                // blocks every push, not only the default branch.
                preset: Some((Preset::Strict, false)),
            },
            // `sandbox.agents_md` is exercised separately: its resolved value is
            // additionally gated on `brief`, so it does not follow the plain
            // ladder.
        ]
    }

    #[test]
    fn nothing_set_gives_the_default() {
        for l in ladders() {
            let r = merge("", CliFlags::default());
            assert_eq!((l.get)(&r), l.default, "{} with nothing set", l.key);
        }
    }

    /// The clipboard holds whatever was last copied, which on a developer's
    /// machine is a password out of a password manager more often than not, and
    /// `pbpaste` reads it with no privileges at all. Asserted on the resolved
    /// value out of `merge`, not on the registry literal — the default has
    /// several layers and only this one is what runs.
    #[test]
    fn clipboard_is_denied_with_no_config_and_no_flags() {
        let resolved = Config::default().merge(CliFlags::default()).unwrap();
        assert!(resolved.deny_clipboard);
    }

    /// The default is only defensible if it is one flag to undo.
    #[test]
    fn allow_clipboard_turns_the_deny_back_off() {
        let from_cli = Config::default()
            .merge(CliFlags {
                deny_clipboard: FeatureToggle::ForceOff,
                ..Default::default()
            })
            .unwrap();
        assert!(!from_cli.deny_clipboard);

        let from_config: Config = toml::from_str("[sandbox]\ndeny_clipboard = false\n").unwrap();
        assert!(
            !from_config
                .merge(CliFlags::default())
                .unwrap()
                .deny_clipboard
        );
    }

    #[test]
    fn config_beats_the_default() {
        for l in ladders() {
            for value in [false, true] {
                let r = merge(&toml_for(l.key, value), CliFlags::default());
                assert_eq!((l.get)(&r), value, "{} = {value} in config", l.key);
            }
        }
    }

    #[test]
    fn preset_baseline_beats_the_default() {
        for l in ladders() {
            let Some((preset, value)) = l.preset else {
                continue;
            };
            let r = merge(
                "",
                CliFlags {
                    preset: Some(preset),
                    ..Default::default()
                },
            );
            assert_eq!((l.get)(&r), value, "{} under {preset}", l.key);
        }
    }

    #[test]
    fn config_beats_the_preset_baseline() {
        for l in ladders() {
            let Some((preset, value)) = l.preset else {
                continue;
            };
            // Config says the opposite of what the preset's baseline says.
            let r = merge(
                &toml_for(l.key, !value),
                CliFlags {
                    preset: Some(preset),
                    ..Default::default()
                },
            );
            assert_eq!(
                (l.get)(&r),
                !value,
                "{} = {} in config must override the {preset} baseline",
                l.key,
                !value
            );
        }
    }

    #[test]
    fn cli_beats_config_and_preset() {
        for l in ladders() {
            // ON side: config says off, CLI says on.
            if let Some(set_on) = l.cli_on {
                let mut cli = CliFlags::default();
                set_on(&mut cli);
                let r = merge(&toml_for(l.key, false), cli);
                assert!((l.get)(&r), "{}: CLI on must beat config off", l.key);
            }

            // OFF side: config says on, CLI says off. With the preset in play
            // too, so this pins CLI above both lower layers at once.
            if let Some(set_off) = l.cli_off {
                let mut cli = CliFlags::default();
                set_off(&mut cli);
                cli.preset = l.preset.map(|(preset, _)| preset);
                let r = merge(&toml_for(l.key, true), cli);
                assert!(
                    !(l.get)(&r),
                    "{}: CLI off must beat config on (and the preset)",
                    l.key
                );
            }
        }
    }

    #[test]
    fn one_way_cli_flags_are_declared_as_such() {
        // Every key must have at least one CLI flag or none at all; a key with
        // exactly one side is a deliberate one-way flag, and the list of those
        // is pinned here so growing one silently is not possible.
        let one_way: Vec<&str> = ladders()
            .iter()
            .filter(|l| l.cli_on.is_some() != l.cli_off.is_some())
            .map(|l| l.key)
            .collect();
        assert_eq!(
            one_way,
            [
                "sandbox.validate",
                "sandbox.inherit_env",
                "sandbox.allow_gpg_signing",
                "sandbox.audit",
                "sandbox.allow_jvm_attach",
                "sandbox.allow_msbuild",
                "sandbox.allow_cache_exec_any",
                "sandbox.allow_browser",
            ],
            "one-way CLI flags changed"
        );
    }

    #[test]
    fn agents_md_follows_the_ladder_but_stays_gated_on_brief() {
        // The gate is deliberate: writing into the user's AGENTS.md is a second
        // opt-in on top of the brief, so `--no-brief` suppresses it whichever
        // layer turned agents_md on.
        let r = merge(
            "[sandbox]\nbrief = true\nagents_md = true\n",
            CliFlags::default(),
        );
        assert!(r.agents_md, "config on + brief on");

        let r = merge("[sandbox]\nagents_md = true\n", CliFlags::default());
        assert!(!r.agents_md, "brief off must suppress agents_md");

        let r = merge(
            "[sandbox]\nbrief = true\nagents_md = true\n",
            CliFlags {
                brief: FeatureToggle::ForceOff,
                ..Default::default()
            },
        );
        assert!(!r.agents_md, "--no-brief must suppress agents_md");

        let r = merge(
            "[sandbox]\nbrief = true\nagents_md = true\n",
            CliFlags {
                agents_md: FeatureToggle::ForceOff,
                ..Default::default()
            },
        );
        assert!(!r.agents_md, "--no-agents-md must beat config on");
    }

    #[test]
    fn legacy_spellings_feed_the_guard_keys_config_layer() {
        let r = merge("[sandbox]\ngh_proxy = true\n", CliFlags::default());
        assert!(
            r.gh_guard.enabled,
            "sandbox.gh_proxy still enables gh_guard"
        );
        let r = merge(
            "[sandbox]\ngit_push_prevention = true\n",
            CliFlags::default(),
        );
        assert!(r.git_guard.enabled);

        // The modern key wins over the legacy one when both are set.
        let r = merge(
            "[sandbox]\ngh_proxy = true\n[gh_guard]\nenabled = false\n",
            CliFlags::default(),
        );
        assert!(!r.gh_guard.enabled);
    }

    #[test]
    fn every_ladder_row_is_a_real_registry_key() {
        for l in ladders() {
            let (section, key) = l.key.split_once('.').unwrap();
            assert!(
                super::super::registry::bool_key(section, key).is_some(),
                "{} has a precedence test but no registry row",
                l.key
            );
        }
    }

    #[test]
    fn every_registry_bool_is_on_the_ladder_or_exempt() {
        // The anti-drift net: a new boolean config key cannot be added without
        // either joining the one precedence ladder or being listed, with a
        // reason, in BOOL_KEYS_EXEMPT.
        for info in all_config_keys() {
            if info.value_type != ConfigValueType::Bool {
                continue;
            }
            let on_ladder = BOOL_KEYS
                .iter()
                .any(|row| row.section == info.section && row.key == info.key);
            let exempt = BOOL_KEYS_EXEMPT
                .iter()
                .any(|(section, key, _)| *section == info.section && *key == info.key);
            assert!(
                on_ladder != exempt,
                "{}.{} must be on the precedence ladder or exempt, exactly one",
                info.section,
                info.key
            );
        }
    }

    // ── The Local column (#340) ──────────────────────────────────────
    //
    // A case is (global toml, local toml, repo proposal + accepted keys, CLI)
    // → the expected value AND the expected layer. The layer is half the point:
    // a value that comes out right from the wrong rung is a `config show` that
    // lies about where a grant came from.

    /// A `[propose]` entry to write, and the keys `cplt trust accept` approved.
    type RepoCase = (
        fn(&mut crate::repo_config::ProposeSection),
        &'static [&'static str],
    );

    struct Case {
        name: &'static str,
        key: &'static str,
        global: &'static str,
        local: &'static str,
        /// A `.cplt.toml` `[propose]` entry plus the keys the user accepted.
        repo: Option<RepoCase>,
        cli: Option<fn(&mut CliFlags)>,
        expect: (bool, ConfigLayer),
    }

    fn parse_layer(toml: &str) -> Option<Config> {
        (!toml.is_empty()).then(|| toml::from_str::<Config>(toml).expect("test config parses"))
    }

    fn run(case: &Case) -> Resolved {
        let global = toml::from_str::<Config>(case.global).expect("global parses");
        let local = parse_layer(case.local);
        let mut cli = CliFlags::default();
        if let Some(set) = case.cli {
            set(&mut cli);
        }
        let mut resolved = global
            .merge_with_local(local.as_ref(), cli)
            .expect("test config merges");
        if let Some((propose, accepted)) = case.repo {
            let mut section = crate::repo_config::ProposeSection::default();
            propose(&mut section);
            let repo_config = crate::repo_config::RepoConfig {
                propose: section,
                ..Default::default()
            };
            resolved.apply_repo_config(
                &repo_config,
                std::path::Path::new("/nonexistent-repo"),
                accepted,
            );
        }
        resolved
    }

    #[test]
    fn localhost_any_decided_follows_every_explicit_layer() {
        let case =
            |local: &'static str, repo: Option<RepoCase>, cli: Option<fn(&mut CliFlags)>| Case {
                name: "",
                key: "sandbox.allow_localhost_any",
                global: "",
                local,
                repo,
                cli,
                expect: (false, ConfigLayer::Baseline),
            };
        assert!(
            !run(&case("", None, None)).localhost_any_decided(),
            "unset: hint"
        );
        assert!(
            run(&case(
                "[sandbox]\nallow_localhost_any = false\n",
                None,
                None
            ))
            .localhost_any_decided(),
            "explicit local false: quiet"
        );
        assert!(
            run(&case("[sandbox]\nallow_localhost_any = true\n", None, None))
                .localhost_any_decided(),
            "explicit true: quiet"
        );
        assert!(
            run(&case(
                "",
                None,
                Some(|c| c.allow_localhost_any = FeatureToggle::ForceOff)
            ))
            .localhost_any_decided(),
            "explicit CLI off: quiet"
        );
        assert!(
            run(&case(
                "",
                Some((
                    |p| p.allow_localhost_any = Some(true),
                    &["allow_localhost_any"]
                )),
                None
            ))
            .localhost_any_decided(),
            "approved repo proposal: quiet"
        );
        assert!(
            !run(&case(
                "",
                Some((|p| p.allow_localhost_any = Some(true), &[])),
                None
            ))
            .localhost_any_decided(),
            "unapproved proposal grants nothing: hint"
        );
    }

    fn cases() -> Vec<Case> {
        vec![
            Case {
                name: "local beats global",
                key: "sandbox.allow_docker",
                global: "[sandbox]\nallow_docker = false\n",
                local: "[sandbox]\nallow_docker = true\n",
                repo: None,
                cli: None,
                expect: (true, ConfigLayer::Local),
            },
            Case {
                name: "CLI beats local",
                key: "sandbox.allow_docker",
                global: "",
                local: "[sandbox]\nallow_docker = true\n",
                repo: None,
                cli: Some(|c| c.allow_docker = FeatureToggle::ForceOff),
                expect: (false, ConfigLayer::Cli),
            },
            Case {
                name: "a missing local file changes nothing",
                key: "sandbox.allow_docker",
                global: "[sandbox]\nallow_docker = true\n",
                local: "",
                repo: None,
                cli: None,
                expect: (true, ConfigLayer::Global),
            },
            Case {
                name: "an accepted repo proposal applies where nothing explicit said otherwise",
                key: "sandbox.allow_docker",
                global: "",
                local: "",
                repo: Some((|p| p.allow_docker = Some(true), &["allow_docker"])),
                cli: None,
                expect: (true, ConfigLayer::Repo),
            },
            Case {
                name: "an explicit global false beats an accepted repo true",
                key: "sandbox.allow_docker",
                global: "[sandbox]\nallow_docker = false\n",
                local: "",
                repo: Some((|p| p.allow_docker = Some(true), &["allow_docker"])),
                cli: None,
                expect: (false, ConfigLayer::Global),
            },
            Case {
                name: "an explicit local false beats an accepted repo true",
                key: "sandbox.allow_docker",
                global: "",
                local: "[sandbox]\nallow_docker = false\n",
                repo: Some((|p| p.allow_docker = Some(true), &["allow_docker"])),
                cli: None,
                expect: (false, ConfigLayer::Local),
            },
            Case {
                // The headline change of the local-config branch: acceptance
                // means "this repo may ask", not "this repo overrides me".
                name: "an explicit CLI off beats an accepted repo true",
                key: "sandbox.allow_docker",
                global: "",
                local: "",
                repo: Some((|p| p.allow_docker = Some(true), &["allow_docker"])),
                cli: Some(|c| c.allow_docker = FeatureToggle::ForceOff),
                expect: (false, ConfigLayer::Cli),
            },
            Case {
                // Same value from two layers: the higher one must own it, or
                // `config show` credits the repo for the user's own setting.
                name: "an explicit local true keeps its layer over an accepted repo true",
                key: "sandbox.allow_docker",
                global: "",
                local: "[sandbox]\nallow_docker = true\n",
                repo: Some((|p| p.allow_docker = Some(true), &["allow_docker"])),
                cli: None,
                expect: (true, ConfigLayer::Local),
            },
            Case {
                name: "an explicit global true keeps its layer over an accepted repo true",
                key: "sandbox.allow_docker",
                global: "[sandbox]\nallow_docker = true\n",
                local: "",
                repo: Some((|p| p.allow_docker = Some(true), &["allow_docker"])),
                cli: None,
                expect: (true, ConfigLayer::Global),
            },
            Case {
                // `agents_md` is the one bool the merge gates again after the
                // ladder (on `brief`), so the local layer has to reach BOTH or
                // the block never renders. That second gate is why the
                // every-key drift test skips this row.
                name: "agents_md comes through the local layer",
                key: "sandbox.agents_md",
                global: "",
                local: "[sandbox]\nbrief = true\nagents_md = true\n",
                repo: None,
                cli: None,
                expect: (true, ConfigLayer::Local),
            },
            Case {
                // The legacy spelling folds into `gh_guard.enabled` in the
                // `config` accessor, which IS the local accessor. If that fold
                // were ever copied into a separate local column, this is the
                // case that would catch the copy going stale.
                name: "the legacy sandbox.gh_proxy spelling works from a local file",
                key: "gh_guard.enabled",
                global: "",
                local: "[sandbox]\ngh_proxy = true\n",
                repo: None,
                cli: None,
                expect: (true, ConfigLayer::Local),
            },
            Case {
                name: "an unapproved repo proposal still does nothing",
                key: "sandbox.allow_docker",
                global: "",
                local: "",
                repo: Some((|p| p.allow_docker = Some(true), &[])),
                cli: None,
                expect: (false, ConfigLayer::Baseline),
            },
            Case {
                // Tighten-only: the repo is asking for LESS permission, so no
                // layer takes it back off. #427, finding 1.
                name: "an accepted repo gh_guard survives --no-gh-guard",
                key: "gh_guard.enabled",
                global: "",
                local: "",
                repo: Some((|p| p.gh_guard = Some(true), &["gh_guard"])),
                cli: Some(|c| c.gh_guard = FeatureToggle::ForceOff),
                expect: (true, ConfigLayer::Repo),
            },
            Case {
                name: "a repo gh_guard needs no acceptance",
                key: "gh_guard.enabled",
                global: "[gh_guard]\nenabled = false\n",
                local: "",
                repo: Some((|p| p.gh_guard = Some(true), &[])),
                cli: None,
                expect: (true, ConfigLayer::Repo),
            },
            Case {
                name: "a repo git_push_prevention survives --no-git-guard",
                key: "git_guard.enabled",
                global: "",
                local: "[git_guard]\nenabled = false\n",
                repo: Some((|p| p.git_push_prevention = Some(true), &[])),
                cli: Some(|c| c.git_push_prevention = FeatureToggle::ForceOff),
                expect: (true, ConfigLayer::Repo),
            },
        ]
    }

    #[test]
    fn the_local_layer_resolves_by_the_table() {
        for case in cases() {
            let resolved = run(&case);
            let (section, key) = case.key.split_once('.').unwrap();
            let row = super::super::registry::bool_key(section, key).expect("registry row");
            let (want_value, want_layer) = case.expect;
            assert_eq!(
                (row.resolved)(&resolved),
                want_value,
                "value: {}",
                case.name
            );
            assert_eq!(
                resolved.bool_layer(section, key),
                Some(want_layer),
                "layer: {}",
                case.name
            );
        }
    }

    /// Anti-drift for the ladder's LOCAL column, not for `Config::overlay` —
    /// booleans never get their answer from the overlay, they get it from
    /// `resolve_bool`'s `local` argument. (`overlay`'s own guard is the
    /// exhaustive destructure at the top of that function, which is a compile
    /// error rather than a test.) A key whose `config` accessor does not in
    /// fact read the local struct would silently fall back to global, which for
    /// a tightening key is a silent grant. Every row on the ladder is exercised
    /// from the local file alone, both ways.
    #[test]
    fn every_boolean_key_reads_from_the_local_layer() {
        for row in BOOL_KEYS {
            if (row.section, row.key) == ("sandbox", "agents_md") {
                // Gated on `brief` after the ladder; exercised separately.
                continue;
            }
            for value in [false, true] {
                let local: Config =
                    toml::from_str(&toml_for(&format!("{}.{}", row.section, row.key), value))
                        .expect("local config parses");
                let resolved = Config::default()
                    .merge_with_local(Some(&local), CliFlags::default())
                    .expect("merges");
                assert_eq!(
                    (row.resolved)(&resolved),
                    value,
                    "{}.{} = {value} in the local file",
                    row.section,
                    row.key
                );
                assert_eq!(
                    resolved.bool_layer(row.section, row.key),
                    Some(ConfigLayer::Local),
                    "{}.{} must report the local layer",
                    row.section,
                    row.key
                );
            }
        }
    }

    /// Every propose row must be able to stamp its provenance, or the
    /// explicit-false gate above silently stops gating that key.
    #[test]
    fn every_propose_row_names_a_ladder_key() {
        for row in super::super::repo::PROPOSE_BOOLS {
            let (section, key) = row.ladder_key;
            assert!(
                super::super::registry::bool_key(section, key).is_some(),
                "propose {} has no ladder row for {section}.{key}",
                row.key
            );
        }
    }

    /// The local file may also choose the preset, above global and below CLI.
    #[test]
    fn local_preset_beats_global_and_loses_to_cli() {
        let global: Config = toml::from_str("[sandbox]\npreset = \"standard\"\n").unwrap();
        let local: Config = toml::from_str("[sandbox]\npreset = \"strict\"\n").unwrap();
        let r = global
            .merge_with_local(Some(&local), CliFlags::default())
            .unwrap();
        assert!(r.proxy_forced, "the local preset must apply");

        let r = global
            .merge_with_local(
                Some(&local),
                CliFlags {
                    preset: Some(Preset::Permissive),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(!r.proxy_forced, "--preset must beat the local preset");
    }

    #[test]
    fn every_bool_key_row_names_a_registry_key() {
        for row in BOOL_KEYS {
            assert!(
                all_config_keys()
                    .iter()
                    .any(|info| info.section == row.section
                        && info.key == row.key
                        && info.value_type == ConfigValueType::Bool),
                "{}.{} is on the ladder but is not a boolean registry key",
                row.section,
                row.key
            );
        }
    }
}
