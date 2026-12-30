//! Environment variable construction for sandboxed processes.
//!
//! Filters the parent environment through an allowlist and injects
//! hardening variables (e.g. `TMPDIR`, `NODE_OPTIONS`).

use std::path::{Path, PathBuf};

use crate::agent::Agent;

use super::policy::{
    ENV_ALLOWLIST, ENV_ALWAYS_DENY, ENV_PREFIX_ALLOWLIST, HARDENING_ENV_VARS, HardeningCategory,
    SCRATCH_DIR_ENV_VARS, is_secret_suffix,
};

/// Environment configuration for the sandboxed process.
pub struct SandboxEnv {
    /// Variables to set (name, value).
    pub vars: Vec<(String, String)>,
    /// Variables to remove (only used when `clear_first` is false).
    pub remove: Vec<String>,
    /// Whether to clear all env vars before applying `vars`.
    pub clear_first: bool,
}

/// Environment variables that are Copilot-specific and should not be exposed
/// to other agents. These contain GitHub auth tokens that OpenCode doesn't need.
const COPILOT_ONLY_VARS: &[&str] = &["GH_TOKEN", "GITHUB_TOKEN", "COPILOT_GITHUB_TOKEN"];

/// Environment variable prefix that is Copilot-specific.
const COPILOT_ONLY_PREFIXES: &[&str] = &["COPILOT_"];

/// Environment variables hidden from Copilot only (#1029).
const COPILOT_SUPPRESSED_VARS: &[&str] = &["TMUX", "TMUX_PANE"];

/// Returns true if this env var should be suppressed for the given agent.
fn is_agent_suppressed(key: &str, agent: Agent) -> bool {
    if agent == Agent::Copilot {
        // Copilot CLI copies via the tmux socket when TMUX is set; the sandbox
        // blocks that socket (send-keys escape), so drop TMUX to fall back to pbcopy (#1029).
        return COPILOT_SUPPRESSED_VARS.contains(&key);
    }
    if COPILOT_ONLY_VARS.contains(&key) {
        return true;
    }
    if COPILOT_ONLY_PREFIXES
        .iter()
        .any(|prefix| key.starts_with(prefix))
    {
        return true;
    }
    false
}

/// Loopback spellings that must NEVER be sent to the CONNECT proxy.
///
/// This is deliberately the same set `crate::proxy::handle_connect` recognises
/// as loopback (`localhost`, `*.localhost` per RFC 6761, and any IP literal that
/// `is_loopback()`), plus `0.0.0.0` — the wildcard bind address a JVM dev server
/// or test container reports for itself. Keeping the two in step means the list
/// bypasses exactly what the proxy would refuse anyway (loopback is only
/// reachable through it under `--allow-localhost`), and nothing more: no public
/// host is silently exempted from logging or filtering.
///
/// Java's `nonProxyHosts` grammar is `|`-separated with `*` as the only
/// wildcard, and it is matched against the URI host — which for an IPv6 literal
/// keeps its brackets in some JDK paths and loses them in others, hence both
/// spellings of `::1`.
const JVM_NON_PROXY_HOSTS: &str = "localhost|*.localhost|127.*|[::1]|::1|0.0.0.0";

/// Build the `JAVA_TOOL_OPTIONS` value, or `None` when there is nothing to say.
///
/// `JAVA_TOOL_OPTIONS` is the standard way to inject flags into ALL JVM
/// processes, including Maven Surefire forks, the Kotlin compiler daemon and the
/// Gradle daemon (started by the launcher with an inherited environment).
///
/// Scratch-dir flags (only when a scratch dir exists):
/// - `java.io.tmpdir` — on macOS the JVM ignores `TMPDIR` and uses
///   `confstr(_CS_DARWIN_USER_TEMP_DIR)`, which returns `/var/folders/...` where
///   the sandbox blocks exec.
/// - `jansi.tmpdir` — where Jansi extracts its native library.
/// - `java.rmi.server.hostname` — forces RMI (used by the Kotlin daemon) to
///   localhost; otherwise `InetAddress.getLocalHost()` can resolve to a
///   non-loopback IP via mDNS, which the sandbox blocks on non-443 ports.
/// - `org.gradle.daemon.registry.base` — see [`gradle_registry_dir`]; here for
///   Tooling API clients, which do not read `GRADLE_OPTS`.
/// - `java.net.preferIPv4Stack` (macOS only) — keeps localhost connections on
///   AF_INET so SBPL's `localhost:*` filter matches; it cannot match the
///   IPv4-mapped `::ffff:127.0.0.1` a dual-stack socket produces. Linux Landlock
///   handles addresses differently.
///
/// Proxy flags (only when the proxy is running): the JVM has no `HTTP_PROXY`
/// support — it reads `http.proxyHost`/`https.proxyHost` system properties and
/// nothing else — so without these every Gradle and Maven dependency fetch goes
/// straight out through the kernel's `*:443` allowance, invisible to the proxy
/// log and unfiltered by the blocklist.
fn java_tool_options(scratch_dir: Option<&Path>, proxy_port: Option<u16>) -> Option<String> {
    let mut flags: Vec<String> = Vec::new();

    if let Some(scratch) = scratch_dir {
        let s = scratch.to_string_lossy();
        flags.push(format!("-Djava.io.tmpdir={s}"));
        flags.push(format!("-Djansi.tmpdir={s}"));
        flags.push("-Djava.rmi.server.hostname=localhost".to_string());
        flags.push(format!("-D{GRADLE_REGISTRY_PROPERTY}={s}/gradle-daemon"));
        #[cfg(target_os = "macos")]
        flags.push("-Djava.net.preferIPv4Stack=true".to_string());
    }

    if let Some(port) = proxy_port {
        // Both schemes: `mavenCentral()` and the Gradle plugin portal are HTTPS,
        // but plenty of repository declarations and redirects are still plain
        // HTTP, and an unproxied HTTP fetch is exactly the hole this closes.
        // `https.nonProxyHosts` is not read by the JDK's own ProxySelector, but
        // Gradle documents and honours it — setting both costs one flag.
        for scheme in ["http", "https"] {
            flags.push(format!("-D{scheme}.proxyHost=127.0.0.1"));
            flags.push(format!("-D{scheme}.proxyPort={port}"));
            flags.push(format!("-D{scheme}.nonProxyHosts={JVM_NON_PROXY_HOSTS}"));
        }
    }

    (!flags.is_empty()).then(|| flags.join(" "))
}

const GRADLE_REGISTRY_PROPERTY: &str = "org.gradle.daemon.registry.base";

/// Where Gradle in the sandbox registers its daemons. The default, `daemon/`
/// in the Gradle user home, belongs to the host
/// (`sandbox_policy::gradle_daemon_dirs`). With no scratch dir it goes in
/// Gradle's own temp dir, which every build can already write; the pid keeps
/// sessions apart.
fn gradle_registry_dir(vars: &[(String, String)], scratch_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(scratch) = scratch_dir {
        return Some(scratch.join("gradle-daemon"));
    }
    let var = |name: &str| {
        vars.iter()
            .find(|(k, v)| k == name && !v.is_empty())
            .map(|(_, v)| PathBuf::from(v))
    };
    let user_home = var("GRADLE_USER_HOME").or_else(|| var("HOME").map(|h| h.join(".gradle")))?;
    Some(user_home.join(format!(".tmp/cplt-daemon-{}", std::process::id())))
}

/// Build the environment variable map for the sandboxed process.
///
/// Pure function (takes parent env as input) for testability.
/// Returns (vars_to_set, vars_to_remove, should_clear).
///
/// - `should_clear`: if true, caller must `env_clear()` first, then set all vars from `vars_to_set`.
/// - `vars_to_remove`: only relevant when `should_clear` is false (inherit mode).
/// - `scratch_dir`: if Some, TMPDIR/TMP/TEMP/GOTMPDIR are redirected to this path
///   (unless explicitly overridden by user via `extra_pass_env`).
/// - `proxy_port`: if Some, JVM proxy system properties pointing at
///   `127.0.0.1:<port>` are injected into `JAVA_TOOL_OPTIONS`.
/// - `agent`: which agent is being sandboxed — Copilot-specific env vars are suppressed for other agents.
pub fn build_sandbox_env(
    parent_env: &[(String, String)],
    extra_pass_env: &[String],
    inherit_env: bool,
    disabled_categories: &[HardeningCategory],
    scratch_dir: Option<&Path>,
    proxy_port: Option<u16>,
    agent: Agent,
) -> SandboxEnv {
    let mut env = SandboxEnv {
        vars: Vec::new(),
        remove: Vec::new(),
        clear_first: !inherit_env,
    };

    if inherit_env {
        // Legacy mode: inherit everything, strip known-bad vars — except the
        // ones the user named explicitly.
        //
        // `--pass-env SSH_AUTH_SOCK` used to be cancelled by `--inherit-env`
        // without a word (#307): this branch never read `extra_pass_env`, so a
        // variable the user asked for was stripped anyway. The combination does
        // not have to appear on one command line — `sandbox.pass_env` lives in
        // config, so adding `--inherit-env` months later silently dropped an
        // earlier setting. The specific instruction outranks the blanket one,
        // which is also what the sanitized branch below already does.
        for var in ENV_ALWAYS_DENY {
            if extra_pass_env.iter().any(|p| p == var) {
                continue;
            }
            env.remove.push(var.to_string());
        }
        // Also strip agent-specific vars in inherit mode
        for (key, _) in parent_env {
            if is_agent_suppressed(key, agent) && !extra_pass_env.iter().any(|p| p == key) {
                env.remove.push(key.clone());
            }
        }
        // cplt adds its flags to these below, and a set value replaces the
        // inherited one.
        env.vars.extend(
            parent_env
                .iter()
                .filter(|(k, _)| k == "JAVA_TOOL_OPTIONS" || k == "GRADLE_OPTS")
                .cloned(),
        );
    } else {
        // Secure mode: only allowlisted vars, filtered by agent
        for &var in ENV_ALLOWLIST {
            if is_agent_suppressed(var, agent) {
                continue;
            }
            if let Some((_, val)) = parent_env.iter().find(|(k, _)| k == var) {
                env.vars.push((var.to_string(), val.clone()));
            }
        }
        for (key, val) in parent_env {
            if is_agent_suppressed(key, agent) {
                continue;
            }
            if ENV_PREFIX_ALLOWLIST
                .iter()
                .any(|prefix| key.starts_with(prefix))
                && !is_secret_suffix(key)
            {
                // Avoid duplicates from the explicit allowlist
                if !env.vars.iter().any(|(k, _)| k == key) {
                    let val = if extra_pass_env.iter().any(|p| p == key) {
                        val.clone()
                    } else {
                        redact_otlp_auth(
                            key,
                            val,
                            !disabled_categories.contains(&HardeningCategory::OtlpVendorAuth),
                        )
                    };
                    env.vars.push((key.clone(), val));
                }
            }
        }
        for var in extra_pass_env {
            if let Some((_, val)) = parent_env.iter().find(|(k, _)| k == var)
                && !env.vars.iter().any(|(k, _)| k == var)
            {
                env.vars.push((var.clone(), val.clone()));
            }
        }
    }

    // Apply security hardening: inject vars unless the category is disabled
    // or the user has explicitly set the var (via --pass-env or parent env in inherit mode).
    for hvar in HARDENING_ENV_VARS {
        if disabled_categories.contains(&hvar.category) {
            continue;
        }
        // Only skip hardening if the user *explicitly* requested it via --pass-env.
        // In sanitized mode, prefix-matched vars (e.g. YARN_ENABLE_SCRIPTS from
        // parent env via the YARN_ prefix) must NOT prevent hardening injection —
        // otherwise a parent env setting silently bypasses security controls.
        let user_has_set = extra_pass_env.iter().any(|v| v == hvar.name);
        if !user_has_set {
            // Remove any prefix-matched value before injecting the hardened one.
            // e.g. YARN_ENABLE_SCRIPTS=true from parent env must be replaced with false.
            env.vars.retain(|(k, _)| k != hvar.name);
            env.vars
                .push((hvar.name.to_string(), hvar.value.to_string()));
        }
    }

    // The oh-my-openagent OpenCode plugin implements Claude Code hooks and writes
    // transcripts to $CLAUDE_CONFIG_DIR/transcripts (default ~/.claude), which the
    // sandbox denies for non-Claude agents — the append fails with EACCES and the
    // OpenCode server aborts the prompt. Redirect the plugin's config dir into the
    // OpenCode state dir (write-allowed, auto-created at startup) so the hooks
    // feature works inside the sandbox. A user-set CLAUDE_CONFIG_DIR is respected;
    // they are expected to --allow-write that path themselves.
    if agent == Agent::OpenCode {
        // An empty CLAUDE_CONFIG_DIR is treated as unset: the plugin would resolve
        // it to a relative "transcripts/" path inside the project and hit EACCES.
        let user_set = extra_pass_env.iter().any(|v| v == "CLAUDE_CONFIG_DIR")
            || parent_env
                .iter()
                .any(|(k, v)| k == "CLAUDE_CONFIG_DIR" && !v.is_empty());
        if !user_set && let Some((_, home)) = parent_env.iter().find(|(k, _)| k == "HOME") {
            // Drop any empty entry the allowlist may have passed through.
            env.vars.retain(|(k, _)| k != "CLAUDE_CONFIG_DIR");
            let state_base = parent_env
                .iter()
                .find(|(k, _)| k == "XDG_STATE_HOME")
                .map(|(_, v)| v.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("{home}/.local/state"));
            env.vars.push((
                "CLAUDE_CONFIG_DIR".to_string(),
                format!("{state_base}/opencode/claude-config"),
            ));
        }
    }

    // Claude Code only loads `CLAUDE.md` and `.claude/rules/` from `--add-dir`
    // directories when `CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD=1` is set
    // in the environment. Inject it by default for Claude launches so linked
    // repositories (`--repo-dir` / `sandbox.repo_dirs`) get their instructions
    // loaded automatically unless the user explicitly set or denied the var.
    if agent == Agent::Claude {
        const VAR: &str = "CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD";
        let user_set = extra_pass_env.iter().any(|v| v == VAR)
            || parent_env.iter().any(|(k, v)| k == VAR && !v.is_empty());
        if !user_set {
            env.vars.retain(|(k, _)| k != VAR);
            env.vars.push((VAR.to_string(), "1".to_string()));
        }
    }

    // Redirect temp directories to scratch dir if provided.
    // --scratch-dir means "redirect TMPDIR to the scratch dir" — this overrides any
    // inherited or allowlisted TMPDIR value. The user can prevent this for a specific
    // var by passing --pass-env TMPDIR, which signals "use my value, not scratch".
    if let Some(scratch) = scratch_dir {
        let scratch_str = scratch.to_string_lossy().to_string();
        for var in SCRATCH_DIR_ENV_VARS {
            let user_override = extra_pass_env.iter().any(|v| v == var);
            if !user_override {
                // Remove any existing value (e.g., system TMPDIR from allowlist)
                env.vars.retain(|(k, _)| k != var);
                env.vars.push((var.to_string(), scratch_str.clone()));
            }
        }
    }

    // Inject JVM temp dir, RMI, IPv4-stack and proxy properties via JAVA_TOOL_OPTIONS.
    // JAVA_TOOL_OPTIONS is the standard way to inject flags into ALL JVM processes,
    // including Maven Surefire forks, the Kotlin compiler daemon and the Gradle daemon
    // (which inherits the launcher's environment). See `java_tool_options` for what
    // each flag is for. Deliberately NOT nested inside the scratch-dir branch: the
    // proxy flags must be injected whenever the proxy runs, with or without a scratch
    // dir.
    if !extra_pass_env.iter().any(|v| v == "JAVA_TOOL_OPTIONS")
        && let Some(jvm_flags) = java_tool_options(scratch_dir, proxy_port)
    {
        // Append to existing JAVA_TOOL_OPTIONS if present, otherwise create new
        if let Some(pos) = env.vars.iter().position(|(k, _)| k == "JAVA_TOOL_OPTIONS") {
            let existing = env.vars[pos].1.clone();
            if existing.is_empty() {
                env.vars[pos].1 = jvm_flags;
            } else {
                env.vars[pos].1 = format!("{existing} {jvm_flags}");
            }
        } else {
            env.vars.push(("JAVA_TOOL_OPTIONS".to_string(), jvm_flags));
        }
    }

    // The launcher scripts read GRADLE_OPTS, so a build keeps working when the
    // project or the user sets JAVA_TOOL_OPTIONS and drops the flags above.
    if let Some(dir) = gradle_registry_dir(&env.vars, scratch_dir) {
        let mut flag = format!("-D{GRADLE_REGISTRY_PROPERTY}={}", dir.display());
        if flag.contains(char::is_whitespace) {
            flag = format!("\"{flag}\"");
        }
        match env.vars.iter_mut().find(|(k, _)| k == "GRADLE_OPTS") {
            Some((_, v)) if v.contains(GRADLE_REGISTRY_PROPERTY) => {}
            Some((_, v)) if !v.is_empty() => *v = format!("{v} {flag}"),
            Some((_, v)) => *v = flag,
            None => env.vars.push(("GRADLE_OPTS".to_string(), flag)),
        }
    }

    // Disable Gradle's own macOS sandbox (Gradle 9+). Gradle uses sandbox-exec
    // internally, which conflicts with cplt's sandbox (nested sandboxes fail with
    // "Operation not permitted"). cplt already provides kernel-level sandboxing,
    // so Gradle's is redundant.
    #[cfg(target_os = "macos")]
    if !extra_pass_env.iter().any(|v| v == "GRADLE_MACOS_SANDBOX") {
        env.vars.retain(|(k, _)| k != "GRADLE_MACOS_SANDBOX");
        env.vars
            .push(("GRADLE_MACOS_SANDBOX".to_string(), "off".to_string()));
    }

    // Disable dotnet CLI / MSBuild persistent build server reuse. Without this,
    // `dotnet build` defaults to starting (or reusing) a long-lived MSBuild Server
    // process listening on a Unix domain socket named MSBuildServer-<hash> — a
    // predictable path that a sandboxed process could otherwise use to reach, or
    // be reached by, a server instance started outside the sandbox. cplt's
    // --allow-msbuild only ever opens the differently-named worker-node socket
    // (MSBuild<pid>), never the server one, but this env var removes the
    // persistent-server code path entirely rather than relying solely on the
    // socket-path allowlist to keep it unreachable.
    if !extra_pass_env
        .iter()
        .any(|v| v == "DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER")
    {
        env.vars
            .retain(|(k, _)| k != "DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER");
        env.vars.push((
            "DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER".to_string(),
            "1".to_string(),
        ));
    }

    // Sanitize NODE_OPTIONS: strip dangerous directives that allow preload injection.
    // NODE_OPTIONS passes through the allowlist for legitimate use (--max-old-space-size),
    // but --require/--loader/--import can inject code into all Node.js child processes.
    sanitize_node_options(&mut env.vars);

    // #1157: the summary path is the parent's alone. Stripped past --pass-env
    // and --inherit-env: an agent that knew it could aim the parent's write.
    for var in crate::session_summary::PARENT_ONLY_ENV {
        env.vars.retain(|(k, _)| k != var);
        env.remove.push((*var).to_string());
    }

    env
}

/// Whether to set `YARN_IGNORE_SCRIPTS=true`, yarn 1's only environment switch
/// for `ignore-scripts` (it ignores `npm_config_ignore_scripts` and
/// `YARN_ENABLE_SCRIPTS`).
///
/// Not in `HARDENING_ENV_VARS`: yarn 2+ rejects it as an unknown setting and
/// aborts every command, so it is set only on positive evidence of yarn 1 and
/// none of yarn 2+. The launch dir and its ancestors decide first (the nearest
/// one with a marker wins, as yarn itself resolves upwards); failing that, its
/// direct subdirectories (a `frontend/` below the repository root), all of
/// which must show yarn 1. yarn 2+ reads `YARN_ENABLE_SCRIPTS` instead.
///
/// ponytail: a yarn 1 project with no lockfile and no `packageManager`, or one
/// more than a level below the launch dir, still runs its scripts, as before
/// this variable existed. Guessing yarn 1 there would break yarn 2+ projects.
pub fn yarn1_ignore_scripts(
    launch_dir: &Path,
    extra_pass_env: &[String],
    disabled_categories: &[HardeningCategory],
) -> bool {
    if disabled_categories.contains(&HardeningCategory::LifecycleScripts)
        || extra_pass_env.iter().any(|v| v == "YARN_IGNORE_SCRIPTS")
    {
        return false;
    }
    if let Some(yarn1) = launch_dir.ancestors().find_map(yarn_major_is_1) {
        return yarn1;
    }
    let kids: Vec<bool> = std::fs::read_dir(launch_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| yarn_major_is_1(&e.path()))
        .collect();
    !kids.is_empty() && kids.iter().all(|&yarn1| yarn1)
}

/// The store to name in `pnpm_config_store_dir`, or `None` to leave pnpm alone
/// (#637).
///
/// With no store configured, pnpm probes for one by creating `_tmp_*` directly
/// in its home dir. cplt keeps the default `$PNPM_HOME` read-only (it is on
/// `PATH`) and grants write only on its `store/`, so the probe fails and pnpm
/// falls back to a `.pnpm-store` beside each project. Naming the store skips
/// the probe and lands on the one pnpm picks outside the sandbox, which is
/// already writable. No grant changes.
///
/// pnpm ranks the environment above every config file, so this backs off when
/// any store setting is in sight: in the environment, the global config, or a
/// `pnpm-workspace.yaml`/`.npmrc` in the launch dir, its ancestors or its
/// direct subdirectories. A file that exists but cannot be read counts as a
/// setting. Nothing is set unless the store already exists and no
/// `deny.paths` entry overlaps it.
///
/// ponytail: a store setting more than one level below the launch dir is not
/// seen and gets overridden. pnpm 10 reads `npm_config_store_dir` instead
/// (which npm warns about), so it keeps the per-project store.
pub fn pnpm_store_dir(
    home: &Path,
    launch_dir: &Path,
    parent_env: &[(String, String)],
    deny: &[PathBuf],
) -> Option<PathBuf> {
    let get = |k: &str| {
        parent_env
            .iter()
            .find(|(n, v)| n == k && !v.is_empty())
            .map(|(_, v)| PathBuf::from(v))
    };
    if parent_env
        .iter()
        .any(|(k, _)| k.to_ascii_lowercase().ends_with("config_store_dir"))
    {
        return None;
    }
    let default = if cfg!(target_os = "macos") {
        home.join("Library/pnpm")
    } else {
        home.join(".local/share/pnpm")
    };
    // `$PNPM_HOME` is a relocatable tool root: read-only itself, `store/`
    // writable, wherever it lives. Without it pnpm uses the default, except on
    // Linux with `XDG_DATA_HOME` set, where cplt grants nothing for the store.
    let pnpm_home = match get("PNPM_HOME") {
        Some(h) if h.is_absolute() => h,
        Some(_) => return None,
        None if !cfg!(target_os = "macos") && get("XDG_DATA_HOME").is_some() => return None,
        None => default,
    };
    let config_home = get("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
    let mut files = vec![
        home.join("Library/Preferences/pnpm/config.yaml"),
        config_home.join("pnpm/config.yaml"),
        config_home.join("pnpm/rc"),
    ];
    let kids = std::fs::read_dir(launch_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path());
    for dir in launch_dir.ancestors().map(Path::to_path_buf).chain(kids) {
        files.push(dir.join("pnpm-workspace.yaml"));
        files.push(dir.join(".npmrc"));
    }
    // The project and its subdirectories are agent-written: never follow a link
    // there; a link or non-regular file counts as setting the store.
    let sets_store = |f: &PathBuf| {
        let read = if f.starts_with(launch_dir) {
            crate::untrusted::read_untrusted
        } else {
            crate::untrusted::read_regular_following
        };
        f.symlink_metadata().is_ok()
            && read(f, 1024 * 1024)
                .ok()
                .flatten()
                .is_none_or(|s| s.contains("storeDir") || s.contains("store-dir"))
    };
    if files.iter().any(sets_store) {
        return None;
    }
    // Landlock cannot grant a missing store, and its parent is read-only, so
    // pnpm could not create it: leave pnpm to its per-project fallback.
    // A deny on or around the store withholds its write grant (#597), so pnpm
    // could not use it: keep the per-project fallback.
    let store = pnpm_home.join("store");
    let real = std::fs::canonicalize(&store).ok()?;
    let denied = deny
        .iter()
        .any(|d| real.starts_with(d) || d.starts_with(&real) || store.starts_with(d));
    (real.is_dir() && !denied).then_some(store)
}

/// `Some(true)` for a yarn 1 project, `Some(false)` for yarn 2+, `None` when
/// `dir` has no yarn marker: `.yarnrc.yml` (yarn 2+ only), a `packageManager`
/// naming yarn, or the lockfile's header.
fn yarn_major_is_1(dir: &Path) -> Option<bool> {
    if dir.join(".yarnrc.yml").exists() {
        return Some(false);
    }
    // Agent-writable project files: a planted FIFO must not hang launch.
    let package_manager = crate::untrusted::read_untrusted(&dir.join("package.json"), 1024 * 1024)
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| v.get("packageManager")?.as_str().map(str::to_owned));
    if let Some(pm) = package_manager.filter(|pm| pm.starts_with("yarn@")) {
        return Some(pm.starts_with("yarn@1."));
    }
    // yarn 1 writes `# yarn lockfile v1` in its header; yarn 2+ a YAML
    // `__metadata` block.
    let mut head = [0u8; 256];
    let n = std::io::Read::read(
        &mut crate::untrusted::open_untrusted(&dir.join("yarn.lock")).ok()??,
        &mut head,
    )
    .ok()?;
    Some(String::from_utf8_lossy(&head[..n]).contains("yarn lockfile v1"))
}

/// Whether the user explicitly re-allowed `$HOME/.npmrc` via `--allow-read` / `allow.read`.
///
/// Both entry points canonicalize before the path reaches `extra_read`
/// (`canonicalize_paths` in main.rs, `resolve_config_path` in config/path.rs), so a
/// stow/chezmoi `~/.npmrc -> ~/dotfiles/npmrc` is stored as the link *target*. Compare
/// canonicalized, or the flag reads false for exactly the users who opted in and the
/// `NPM_CONFIG_USERCONFIG` redirect silently ignores the token they asked for.
pub fn npmrc_explicitly_allowed(home_dir: &Path, extra_read: &[std::path::PathBuf]) -> bool {
    let npmrc = home_dir.join(".npmrc");
    let resolved = std::fs::canonicalize(&npmrc).unwrap_or(npmrc);
    extra_read.iter().any(|p| p == &resolved)
}

/// Where to point `NPM_CONFIG_USERCONFIG`, or `None` when the injection must be skipped.
///
/// The sandbox denies `~/.npmrc` (it holds registry auth tokens). npm, pnpm and bun
/// treat the resulting EACCES/EPERM as "no user config"; yarn 1 only tolerates
/// ENOENT/EISDIR and aborts the whole install (#180). Pointing the user-config path
/// at a file that does not exist inside the scratch dir turns the denial into ENOENT,
/// which every one of them handles. Semantically a no-op: the real `~/.npmrc` was
/// unreadable in the sandbox either way.
///
/// Skipped when:
/// - the user opted back into `~/.npmrc` via `allow.read` (`npmrc_allowed`) — they
///   want the token, and redirecting would silently break private-registry auth;
/// - the user set `NPM_CONFIG_USERCONFIG` themselves (it is on `ENV_ALLOWLIST`);
/// - there is no scratch dir — without one there is no session-scoped writable location
///   to point at, and leaving the denial in place is better than inventing a target.
pub fn npmrc_userconfig_override(
    parent_env: &[(String, String)],
    scratch_dir: Option<&Path>,
    npmrc_allowed: bool,
) -> Option<std::path::PathBuf> {
    if npmrc_allowed {
        return None;
    }
    // Case-insensitive: npm and yarn both lowercase `npm_config_*` env keys, so a user's
    // `npm_config_userconfig` (which `--inherit-env` passes through) is the same setting.
    // Injecting the uppercase form alongside it makes which one wins depend on env order.
    if parent_env
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("NPM_CONFIG_USERCONFIG") && !v.is_empty())
    {
        return None;
    }
    // "npmrc" (no dot) so it cannot collide with a real dotfile the agent creates.
    Some(scratch_dir?.join("npmrc"))
}

/// The cplt-owned Playwright socket base to inject, unless the caller overrides it.
///
/// An explicit `--pass-env PWTEST_SOCKETS_DIR` is an override signal even when
/// the parent has no value. Ambient values are not considered: callers apply
/// this after normal environment filtering so the short automatic value replaces
/// inherited or allowlisted values unless the user explicitly passed the key.
pub fn playwright_sockets_dir_override<'a>(
    extra_pass_env: &[String],
    playwright_socket_dir: Option<&'a Path>,
) -> Option<&'a Path> {
    if extra_pass_env.iter().any(|var| var == "PWTEST_SOCKETS_DIR") {
        return None;
    }
    playwright_socket_dir
}

/// Whether to turn off Playwright MCP's nested Chromium sandbox for the child.
///
/// Chromium cannot run its own sandbox inside cplt's: macOS rejects the second
/// Seatbelt initialization, and cplt's seccomp filter denies the namespace
/// syscalls Linux needs. Playwright as a library already launches without it,
/// but Playwright MCP turns it back on, so browser operations fail inside cplt
/// unless it is disabled. cplt is the enforcing kernel boundary either way, so
/// it disables the redundant inner sandbox the same way it does for Gradle,
/// rather than making every client's server configuration carry a cplt-only
/// flag. Requires the explicit `ms-playwright` opt-in, and an explicit
/// `--pass-env PLAYWRIGHT_MCP_SANDBOX` hands the choice back to the caller.
pub fn playwright_mcp_sandbox_disabled(
    extra_pass_env: &[String],
    playwright_runtime: bool,
) -> bool {
    playwright_runtime
        && !extra_pass_env
            .iter()
            .any(|var| var == "PLAYWRIGHT_MCP_SANDBOX")
}

/// Where Puppeteer should keep its browsers on macOS, or `None` (#742).
///
/// Puppeteer defaults to `~/.cache/puppeteer`, which cplt never makes
/// executable on macOS. Under the `ms-playwright` opt-in, the subdir
/// `ms-playwright/puppeteer` is executable and gets the Chromium runtime rules
/// already, so pointing Puppeteer there needs no new exec root. Playwright's
/// cache cleanup only removes `<browser>-<rev>` dirs, so it leaves this one
/// alone. `--pass-env PUPPETEER_CACHE_DIR` hands the choice back to the
/// caller, and a Puppeteer config file in the launch dir or above it (which
/// may pin `cacheDirectory`, outranked by the variable) makes cplt back off.
pub fn puppeteer_cache_dir(
    home: &Path,
    launch_dir: &Path,
    extra_pass_env: &[String],
    playwright_runtime: bool,
) -> Option<PathBuf> {
    (cfg!(target_os = "macos")
        && playwright_runtime
        && !extra_pass_env.iter().any(|v| v == "PUPPETEER_CACHE_DIR")
        && !launch_dir.ancestors().any(has_puppeteer_config))
    .then(|| home.join("Library/Caches/ms-playwright/puppeteer"))
}

/// Whether `dir` holds a Puppeteer config: cosmiconfig's names in `dir` or
/// `dir/.config`, or a `puppeteer` key in `package.json`.
fn has_puppeteer_config(dir: &Path) -> bool {
    let rc = |d: &Path, prefix: &str| {
        std::fs::read_dir(d)
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with(prefix))
    };
    if rc(dir, ".puppeteerrc")
        || rc(dir, "puppeteer.config.")
        || rc(&dir.join(".config"), "puppeteerrc")
    {
        return true;
    }
    // A manifest that exists but cannot be read safely (a symlink, a FIFO)
    // counts as config: Puppeteer may still load it.
    let pkg = dir.join("package.json");
    pkg.symlink_metadata().is_ok()
        && crate::untrusted::read_untrusted(&pkg, 1024 * 1024)
            .ok()
            .flatten()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .is_none_or(|v| v.get("puppeteer").is_some())
}

/// Whether to tell Copilot CLI that this host cannot sandbox commands.
///
/// Copilot CLI has had a command sandbox of its own since 1.0.83, and on Linux
/// it cannot start inside cplt's. Its changelog for 1.0.83-5 states the
/// requirement plainly — "Linux sandboxing now needs slirp4netns, nsenter,
/// iptables, ip6tables, iptables-restore and ip6tables-restore on PATH" — and
/// 1.0.83-2 adds that "Linux sandboxes now restrict network egress to the
/// configured proxy", which cplt walks straight into: it sets `HTTP_PROXY` and
/// `HTTPS_PROXY` for the child, so Copilot takes the proxy path whether or not
/// the user asked for it. That path builds a network namespace, and cplt's
/// seccomp filter denies `unshare` and `setns` with `EPERM` — the same wall
/// Chromium's sandbox, the Gradle daemon and DSH's inner runner hit.
///
/// `COPILOT_CLI_SANDBOX_SUPPORT_OVERRIDE=unsupported` is the CLI's own escape
/// hatch, read in its native runtime before the host-support probe is cached.
/// Two things follow: Copilot disables its sandbox for the session and says so
/// on stderr, leaving `sandbox.enabled` in the user's `settings.json`
/// untouched; and the probe itself never runs, which on Linux is a `bwrap`
/// subprocess spawned from inside cplt's sandbox.
///
/// Set for Copilot on every platform. macOS refuses a nested `sandbox-exec` the
/// same way, so a Copilot sandbox turned on there fails for the same reason —
/// it has simply not bitten yet, because `sandbox.enabled` defaults to off.
///
/// The trade is the one the Playwright and DSH entries already make: cplt is
/// then the only boundary. It is also the only boundary that works here, since
/// the inner one cannot start.
///
/// An explicit `--pass-env COPILOT_CLI_SANDBOX_SUPPORT_OVERRIDE` hands the
/// choice back to the caller, exactly as `PLAYWRIGHT_MCP_SANDBOX` does.
///
/// What this does NOT cover: an enterprise managed policy that requires the
/// sandbox. Copilot floors the setting on then, refuses `--no-sandbox`, and no
/// environment variable lifts the floor — including the fail-closed case where
/// the policy could not be read at all.
pub fn copilot_sandbox_support_overridden(extra_pass_env: &[String], agent: Agent) -> bool {
    agent == Agent::Copilot
        && !extra_pass_env
            .iter()
            .any(|var| var == "COPILOT_CLI_SANDBOX_SUPPORT_OVERRIDE")
}

/// Keys in `parent_env` that name the same npm setting as `NPM_CONFIG_USERCONFIG`
/// but are spelled differently, and so must be dropped when the override is injected.
///
/// npm and yarn both build their config by lowercasing every `npm_config_*` key
/// (yarn 1's `NpmRegistry.getConfigFromEnv`, npm's own `npm-conf`), so
/// `npm_config_userconfig` and `NPM_CONFIG_USERCONFIG` collapse to one entry and
/// the last one the environ happens to yield wins. `npmrc_userconfig_override`
/// deliberately treats an *empty* value as unset, so it can inject alongside an
/// empty lowercase variant — and if that variant survives, the merge may pick the
/// empty string, drop the redirect, and put `~/.npmrc` (and yarn 1's abort) back.
/// Removing the variants leaves exactly one value in play instead of relying on
/// iteration order.
pub fn npmrc_userconfig_stale_variants(parent_env: &[(String, String)]) -> Vec<&str> {
    parent_env
        .iter()
        .map(|(k, _)| k.as_str())
        .filter(|k| {
            k.eq_ignore_ascii_case("NPM_CONFIG_USERCONFIG") && *k != "NPM_CONFIG_USERCONFIG"
        })
        .collect()
}

/// Dangerous NODE_OPTIONS flags that allow code preloading, module interception,
/// env-file loading, OpenSSL engine loading, or debugger attachment. Node's
/// parser accepts both hyphen and underscore spellings for multi-word flags.
const NODE_OPTIONS_DANGEROUS: &[&str] = &[
    "--require",
    "-r",
    "--loader",
    "--experimental-loader",
    "--experimental_loader",
    "--import",
    "--experimental-vm-modules",
    "--experimental_vm_modules",
    "--experimental-policy",
    "--experimental_policy",
    "--conditions",
    "-C",
    "--input-type",
    "--input_type",
    "--env-file",
    "--env_file",
    "--env-file-if-exists",
    "--env_file_if_exists",
    "--openssl-config",
    "--openssl_config",
];

/// Strip dangerous directives from NODE_OPTIONS while preserving safe ones.
///
/// Dangerous flags (--require, --loader, --import, etc.) allow preload injection
/// across all Node.js child processes inside the sandbox. Safe flags like
/// --max-old-space-size and --openssl-legacy-provider are preserved.
fn sanitize_node_options(vars: &mut Vec<(String, String)>) {
    let Some(pos) = vars.iter().position(|(k, _)| k == "NODE_OPTIONS") else {
        return;
    };
    let original = vars[pos].1.clone();
    let sanitized = strip_dangerous_node_flags(&original);
    if sanitized.is_empty() {
        vars.remove(pos);
    } else {
        vars[pos].1 = sanitized;
    }
}

/// Split `NODE_OPTIONS` into `(raw_slice, unquoted_value, had_quotes)` tokens,
/// grouping `"..."` and `'...'` spans (including backslash-escaped characters
/// inside quotes) so a quoted value containing spaces is handled as a single
/// argument rather than leaving interior words behind.
fn tokenize_node_options(value: &str) -> Vec<(&str, String, bool)> {
    let mut tokens = Vec::new();
    let mut chars = value.char_indices().peekable();
    while let Some(&(start, _)) = chars.peek() {
        if value[start..].starts_with(char::is_whitespace) {
            chars.next();
            continue;
        }
        let mut unquoted = String::new();
        let mut had_quotes = false;
        let mut in_quote: Option<char> = None;
        let mut end = value.len();
        while let Some(&(idx, ch)) = chars.peek() {
            if let Some(q) = in_quote {
                chars.next();
                if ch == '\\'
                    && let Some(&(_, escaped)) = chars.peek()
                {
                    chars.next();
                    unquoted.push(escaped);
                } else if ch == q {
                    in_quote = None;
                } else {
                    unquoted.push(ch);
                }
            } else if ch == '"' || ch == '\'' {
                chars.next();
                had_quotes = true;
                in_quote = Some(ch);
            } else if ch.is_whitespace() {
                end = idx;
                break;
            } else {
                chars.next();
                unquoted.push(ch);
            }
        }
        if in_quote.is_some() {
            had_quotes = true;
        }
        tokens.push((&value[start..end], unquoted, had_quotes));
    }
    tokens
}

/// Parse NODE_OPTIONS and remove dangerous flags (and their arguments).
fn strip_dangerous_node_flags(value: &str) -> String {
    // Node's NODE_OPTIONS parser handles double-quoted strings with backslash
    // escapes, which can hide spaces or flags from naive whitespace splitting.
    // Legitimate safe flags (--max-old-space-size=4096, --no-warnings, etc.)
    // never require quotes; group quoted spans first and drop quoted tokens.
    let parts = tokenize_node_options(value);
    let mut result = Vec::new();
    let mut i = 0;
    while i < parts.len() {
        let (raw, ref part, had_quotes) = parts[i];
        // Check if this flag (or its --flag=value form) is dangerous, including
        // attached short forms (`-r./evil.js`, `-Cdevelopment`) and `--inspect*`
        // / `--debug*` debugger flags.
        let flag_name = part.split('=').next().unwrap_or(part.as_str());
        let is_attached_short = (part.starts_with("-r") && part.len() > 2)
            || (part.starts_with("-C") && part.len() > 2);
        let is_debugger = flag_name == "--inspect"
            || flag_name.starts_with("--inspect-")
            || flag_name.starts_with("--inspect_")
            || flag_name == "--debug"
            || flag_name.starts_with("--debug-")
            || flag_name.starts_with("--debug_");
        if is_attached_short || is_debugger || NODE_OPTIONS_DANGEROUS.contains(&flag_name) {
            // Skip this flag and its argument (if separate, not --flag=value or -r<mod>)
            if !is_attached_short
                && !part.contains('=')
                && i + 1 < parts.len()
                && !parts[i + 1].1.starts_with('-')
            {
                i += 1; // skip the argument too
            }
        } else if !had_quotes {
            result.push(raw);
        }
        i += 1;
    }
    result.join(" ")
}

/// Drop the `Authorization` pair from an OTLP headers value (#878). The other
/// headers pass through so the exporter keeps working; the bearer token does not
/// reach the sandbox. Never fails: a value without the pair is returned as is.
/// `vendor` also drops the known vendor auth headers
/// (`sandbox.strip_otlp_vendor_auth`, on for new configs).
fn redact_otlp_auth(key: &str, val: &str, vendor: bool) -> String {
    let is_headers = key == "OTEL_EXPORTER_OTLP_HEADERS"
        || ["TRACES", "METRICS", "LOGS"]
            .iter()
            .any(|s| key == format!("OTEL_EXPORTER_OTLP_{s}_HEADERS"));
    if !is_headers {
        return val.to_string();
    }
    val.split(',')
        .filter(|pair| {
            !pair
                .split('=')
                .next()
                .map(|k| crate::agent::percent_decode(k.trim()))
                .is_some_and(|k| {
                    let k = k.trim();
                    k.eq_ignore_ascii_case("authorization")
                        || (vendor
                            && ["x-honeycomb-team", "api-key", "x-api-key", "dd-api-key"]
                                .iter()
                                .any(|v| k.eq_ignore_ascii_case(v)))
                })
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Whether `parent_env` has an OTLP vendor auth header that only
/// `sandbox.strip_otlp_vendor_auth` would strip (#878), for the nudge.
pub fn otlp_vendor_auth_present(parent_env: &[(String, String)]) -> bool {
    parent_env
        .iter()
        .any(|(k, v)| redact_otlp_auth(k, v, true) != redact_otlp_auth(k, v, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn otlp_vendor_headers_stripped_only_when_on() {
        let key = "OTEL_EXPORTER_OTLP_HEADERS";
        let raw = "x-honeycomb-team=h, API-KEY=a,%78-api-key=b,dd-api-key=d,x=y";
        assert_eq!(redact_otlp_auth(key, raw, false), raw);
        assert_eq!(redact_otlp_auth(key, raw, true), "x=y");
        let parent = vec![(key.to_string(), raw.to_string())];
        assert!(otlp_vendor_auth_present(&parent));
        assert!(!otlp_vendor_auth_present(&[(
            key.to_string(),
            "x=y".to_string()
        )]));
        let get = |e: &SandboxEnv| e.vars.iter().find(|(k, _)| k == key).unwrap().1.clone();
        let env = build_sandbox_env(&parent, &[], false, &[], None, None, Agent::Shell);
        assert_eq!(get(&env), "x=y");
        let off = [HardeningCategory::OtlpVendorAuth];
        let env = build_sandbox_env(&parent, &[], false, &off, None, None, Agent::Shell);
        assert_eq!(get(&env), raw, "off keeps vendor headers");
        let pass = [key.to_string()];
        let env = build_sandbox_env(&parent, &pass, false, &[], None, None, Agent::Shell);
        assert_eq!(get(&env), raw, "--pass-env keeps the raw value");
    }

    #[test]
    fn otlp_headers_drop_only_authorization() {
        assert_eq!(
            redact_otlp_auth(
                "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
                "x-team=a, authorization=Bearer t,b=c",
                false
            ),
            "x-team=a,b=c"
        );
        assert_eq!(
            redact_otlp_auth("OTEL_EXPORTER_OTLP_HEADERS", "%41uthorization=t,x=y", false),
            "x=y"
        );
        assert_eq!(
            redact_otlp_auth("OTEL_EXPORTER_OTLP_HEADERS", "Authorization=x", false),
            ""
        );
        assert_eq!(
            redact_otlp_auth("OTEL_SERVICE_NAME", "Authorization=x", false),
            "Authorization=x"
        );

        let key = "OTEL_EXPORTER_OTLP_HEADERS";
        let raw = "Authorization=Bearer t,x=y";
        let parent = vec![(key.to_string(), raw.to_string())];
        let get = |e: &SandboxEnv| e.vars.iter().find(|(k, _)| k == key).unwrap().1.clone();
        let env = build_sandbox_env(&parent, &[], false, &[], None, None, Agent::Shell);
        assert_eq!(get(&env), "x=y");
        let pass = [key.to_string()];
        let env = build_sandbox_env(&parent, &pass, false, &[], None, None, Agent::Shell);
        assert_eq!(get(&env), raw, "--pass-env keeps the full value");
    }

    /// Agent-planted package.json / yarn.lock: no hang, no read through a
    /// symlink, no unbounded read.
    #[test]
    fn yarn_probe_refuses_fifo_symlink_and_huge_package_json() {
        use crate::untrusted::tests::{bounded, mkfifo};
        let d = tempfile::tempdir().unwrap();
        let p = d.path().to_path_buf();
        mkfifo(&p.join("package.json"));
        mkfifo(&p.join("yarn.lock"));
        let q = p.clone();
        assert_eq!(bounded(move || yarn_major_is_1(&q)), None);

        let e = tempfile::tempdir().unwrap();
        let outside = e.path().join("pkg.json");
        std::fs::write(&outside, r#"{"packageManager":"yarn@1.22.0"}"#).unwrap();
        let link = e.path().join("proj");
        std::fs::create_dir(&link).unwrap();
        std::os::unix::fs::symlink(&outside, link.join("package.json")).unwrap();
        assert_eq!(yarn_major_is_1(&link), None, "read through symlink");

        let huge = e.path().join("huge");
        std::fs::create_dir(&huge).unwrap();
        let mut body = r#"{"packageManager":"yarn@1.22.0","x":""#.to_string();
        body.push_str(&"x".repeat(2 * 1024 * 1024));
        body.push_str(r#""}"#);
        std::fs::write(huge.join("package.json"), body).unwrap();
        assert_eq!(yarn_major_is_1(&huge), None, "oversize must not be read");
    }

    /// #1157: the summary path and host list never reach the sandbox, not
    /// even when named in `--pass-env` or under `--inherit-env`.
    #[test]
    fn session_summary_env_is_parent_only() {
        let parent = vec![
            ("CPLT_SESSION_SUMMARY".to_string(), "/x/s.json".to_string()),
            (
                "CPLT_SESSION_SUMMARY_HOSTS".to_string(),
                "nav.no".to_string(),
            ),
        ];
        let pass: Vec<String> = parent.iter().map(|(k, _)| k.clone()).collect();
        for inherit in [false, true] {
            let env = build_sandbox_env(&parent, &pass, inherit, &[], None, None, Agent::Shell);
            for (k, _) in &parent {
                assert!(!env.vars.iter().any(|(v, _)| v == k), "{k} passed");
                assert!(env.remove.contains(k), "{k} not removed");
            }
        }
    }

    /// #307: `--inherit-env` silently cancelled `--pass-env`. The inherit
    /// branch stripped every `ENV_ALWAYS_DENY` entry without consulting the
    /// list the user had named, so `--pass-env SSH_AUTH_SOCK` — the supported
    /// way to reach an SSH agent from inside the sandbox — did nothing.
    ///
    /// It bites without both appearing on one command line: `sandbox.pass_env`
    /// lives in config, so adding `--inherit-env` months later dropped the
    /// earlier setting with no message.
    #[test]
    fn inherit_env_no_longer_cancels_an_explicit_pass_env() {
        // Both are in `ENV_ALWAYS_DENY`, which is what inherit mode strips.
        // (Secrets are NOT on that list — `--inherit-env` passes them on
        // purpose, which is why it is documented as dangerous.)
        let parent = vec![
            ("SSH_AUTH_SOCK".to_string(), "/tmp/agent.sock".to_string()),
            ("SSH_AGENT_PID".to_string(), "1234".to_string()),
        ];

        let asked = build_sandbox_env(
            &parent,
            &["SSH_AUTH_SOCK".to_string()],
            true,
            &[],
            None,
            None,
            Agent::Shell,
        );
        assert!(
            !asked.remove.iter().any(|v| v == "SSH_AUTH_SOCK"),
            "a variable the user named explicitly must survive: {:?}",
            asked.remove
        );
        assert!(
            asked.remove.iter().any(|v| v == "SSH_AGENT_PID"),
            "and everything they did not name is still stripped: {:?}",
            asked.remove
        );

        // Without the explicit ask, inherit mode strips it exactly as before.
        let not_asked = build_sandbox_env(&parent, &[], true, &[], None, None, Agent::Shell);
        assert!(
            not_asked.remove.iter().any(|v| v == "SSH_AUTH_SOCK"),
            "the default is unchanged: {:?}",
            not_asked.remove
        );
    }

    /// #637: name pnpm's default store unless a store setting is in sight.
    #[test]
    fn pnpm_store_dir_backs_off_for_any_store_setting() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        let proj = h.join("src/app");
        std::fs::create_dir_all(proj.join("web")).unwrap();
        std::fs::create_dir_all(h.join(".config/pnpm")).unwrap();
        let env = |kv: &[(&str, &str)]| -> Vec<(String, String)> {
            kv.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let default = if cfg!(target_os = "macos") {
            h.join("Library/pnpm")
        } else {
            h.join(".local/share/pnpm")
        };
        let at = |e: &[(String, String)]| pnpm_store_dir(h, &proj, e, &[]);
        assert_eq!(at(&[]), None, "no store yet");
        std::fs::create_dir_all(default.join("store")).unwrap();
        assert_eq!(at(&[]), Some(default.join("store")));
        let pnpm_home = default.to_str().unwrap();
        assert_eq!(
            at(&env(&[("PNPM_HOME", pnpm_home)])),
            Some(default.join("store"))
        );
        let other = h.join("opt/pnpm");
        assert_eq!(
            at(&env(&[("PNPM_HOME", other.to_str().unwrap())])),
            None,
            "no store"
        );
        std::fs::create_dir_all(other.join("store")).unwrap();
        assert_eq!(
            at(&env(&[("PNPM_HOME", other.to_str().unwrap())])),
            Some(other.join("store")),
            "relocated PNPM_HOME"
        );
        assert_eq!(at(&env(&[("PNPM_HOME", "rel/pnpm")])), None);
        let real_default = std::fs::canonicalize(&default).unwrap();
        assert_eq!(
            pnpm_store_dir(h, &proj, &[], &[real_default]),
            None,
            "denied"
        );
        assert_eq!(at(&env(&[("pnpm_config_store_dir", "/x")])), None);
        assert_eq!(at(&env(&[("NPM_CONFIG_STORE_DIR", "/x")])), None);

        for f in [
            proj.join("web/pnpm-workspace.yaml"),
            proj.join("pnpm-workspace.yaml"),
            h.join("src/.npmrc"),
            h.join(".config/pnpm/config.yaml"),
        ] {
            std::fs::write(&f, "packages: []\n").unwrap();
            assert!(at(&[]).is_some(), "{f:?} without a store setting");
            std::fs::write(&f, "storeDir: /Volumes/x\n").unwrap();
            assert_eq!(at(&[]), None, "{f:?}");
            std::fs::remove_file(&f).unwrap();
        }
        // Unreadable counts as a setting.
        std::fs::create_dir(proj.join(".npmrc")).unwrap();
        assert_eq!(at(&[]), None);
        std::fs::remove_dir(proj.join(".npmrc")).unwrap();
        // A link in the project is not followed: it counts as a setting even
        // when its target has none. Outside the project a link is followed.
        let plain = h.join("plain");
        std::fs::write(&plain, "packages: []\n").unwrap();
        std::os::unix::fs::symlink(&plain, proj.join("web/.npmrc")).unwrap();
        assert_eq!(at(&[]), None, "symlink in project");
        std::fs::remove_file(proj.join("web/.npmrc")).unwrap();
        std::os::unix::fs::symlink(&plain, h.join("src/.npmrc")).unwrap();
        assert!(at(&[]).is_some(), "symlink above project");
        std::fs::remove_file(h.join("src/.npmrc")).unwrap();
        nix_mkfifo(&proj.join(".npmrc"));
        assert_eq!(at(&[]), None, "fifo in project");
    }

    fn nix_mkfifo(p: &Path) {
        let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    }

    #[test]
    fn puppeteer_cache_dir_needs_playwright_intent_on_macos() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        let h = Path::new("/h");
        let puppeteer_cache_dir = |h, e: &[String], on| puppeteer_cache_dir(h, p, e, on);
        assert_eq!(puppeteer_cache_dir(h, &[], false), None);
        let want =
            cfg!(target_os = "macos").then(|| h.join("Library/Caches/ms-playwright/puppeteer"));
        assert_eq!(puppeteer_cache_dir(h, &[], true), want);
        let own = vec!["PUPPETEER_CACHE_DIR".to_string()];
        assert_eq!(puppeteer_cache_dir(h, &own, true), None);
        std::fs::write(
            p.join("package.json"),
            r#"{"devDependencies":{"puppeteer":"1"}}"#,
        )
        .unwrap();
        assert_eq!(
            puppeteer_cache_dir(h, &[], true),
            want,
            "a dependency is not config"
        );
        std::fs::write(
            p.join("package.json"),
            r#"{"puppeteer":{"cacheDirectory":"x"}}"#,
        )
        .unwrap();
        assert_eq!(puppeteer_cache_dir(h, &[], true), None);
        std::fs::remove_file(p.join("package.json")).unwrap();
        std::fs::write(p.join(".puppeteerrc.cjs"), "").unwrap();
        assert_eq!(puppeteer_cache_dir(h, &[], true), None);
        std::fs::remove_file(p.join(".puppeteerrc.cjs")).unwrap();
        std::fs::create_dir(p.join(".config")).unwrap();
        std::fs::write(p.join(".config/puppeteerrc.json"), "{}").unwrap();
        assert_eq!(
            puppeteer_cache_dir(h, &[], true),
            None,
            ".config/puppeteerrc"
        );
        std::fs::remove_file(p.join(".config/puppeteerrc.json")).unwrap();
        std::fs::write(p.join("real.json"), "{}").unwrap();
        std::os::unix::fs::symlink(p.join("real.json"), p.join("package.json")).unwrap();
        assert_eq!(
            puppeteer_cache_dir(h, &[], true),
            None,
            "unreadable manifest"
        );
    }

    /// yarn 1 reads `ignore-scripts` only from `YARN_IGNORE_SCRIPTS`; yarn 2+
    /// aborts on it, so it is set only where yarn 1 shows and yarn 2+ does not.
    #[test]
    fn yarn1_ignore_scripts_needs_yarn1_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        let on = |p: &Path| yarn1_ignore_scripts(p, &[], &[]);
        let pkg = |d: &Path, pm: &str| {
            std::fs::write(
                d.join("package.json"),
                format!(r#"{{"packageManager":"{pm}"}}"#),
            )
            .unwrap();
        };
        const V1: &str = "# THIS IS AN AUTOGENERATED FILE.\n# yarn lockfile v1\n";
        assert!(!on(p), "no evidence");
        std::fs::write(p.join("yarn.lock"), V1).unwrap();
        assert!(on(p), "yarn 1 lockfile");
        pkg(p, "yarn@4.9.2");
        assert!(!on(p), "packageManager outranks the lockfile");
        pkg(p, "yarn@1.22.22");
        assert!(on(p), "yarn 1 packageManager");
        std::fs::write(p.join(".yarnrc.yml"), "").unwrap();
        assert!(!on(p), ".yarnrc.yml");
        std::fs::remove_file(p.join(".yarnrc.yml")).unwrap();
        assert!(!yarn1_ignore_scripts(
            p,
            &[],
            &[HardeningCategory::LifecycleScripts]
        ));
        assert!(!yarn1_ignore_scripts(
            p,
            &["YARN_IGNORE_SCRIPTS".into()],
            &[]
        ));

        // A berry monorepo root above the launch dir wins over nothing below.
        let root = tempfile::tempdir().unwrap();
        let member = root.path().join("packages/app");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(root.path().join("yarn.lock"), "__metadata:\n  version: 8\n").unwrap();
        assert!(!on(&member), "berry lockfile above");
        std::fs::write(root.path().join("yarn.lock"), V1).unwrap();
        assert!(on(&member), "yarn 1 lockfile above");

        // Subdirectories: all must show yarn 1.
        let repo = tempfile::tempdir().unwrap();
        let (a, b) = (repo.path().join("web"), repo.path().join("admin"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(a.join("yarn.lock"), V1).unwrap();
        assert!(on(repo.path()), "yarn 1 subproject");
        std::fs::write(b.join(".yarnrc.yml"), "").unwrap();
        assert!(!on(repo.path()), "a yarn 2+ subproject next to it");
    }

    #[test]
    fn strip_dangerous_node_flags_blocks_attached_and_loader_variants() {
        let raw = "-r/tmp/evil.js -Ccustom --experimental_loader=/tmp/x.mjs \
                   --openssl-config=/tmp/o.cnf --env-file=.env --input-type=module \
                   --inspect=0.0.0.0:9229 \"--require=/tmp/q.js\" --max-old-space-size=4096";
        assert_eq!(strip_dangerous_node_flags(raw), "--max-old-space-size=4096");
        assert_eq!(
            strip_dangerous_node_flags(
                "--openssl-config /tmp/o.cnf --env-file-if-exists .env --trace-warnings"
            ),
            "--trace-warnings"
        );
        assert_eq!(
            strip_dangerous_node_flags(
                "--diagnostic-dir=\"/tmp/node diagnostic reports\" --no-warnings"
            ),
            "--no-warnings"
        );
        assert_eq!(
            strip_dangerous_node_flags(
                "--require \"/tmp/evil preload.js\" \"--require\" /tmp/other.js --no-warnings"
            ),
            "--no-warnings"
        );
    }

    #[test]
    fn claude_injects_additional_directories_claude_md_unless_overridden_or_denied() {
        const VAR: &str = "CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD";
        let env = build_sandbox_env(&[], &[], false, &[], None, None, Agent::Claude);
        assert_eq!(
            env.vars
                .iter()
                .find(|(k, _)| k == VAR)
                .map(|(_, v)| v.as_str()),
            Some("1")
        );

        // Non-Claude agents do not get the variable injected.
        let copilot_env = build_sandbox_env(&[], &[], false, &[], None, None, Agent::Copilot);
        assert!(!copilot_env.vars.iter().any(|(k, _)| k == VAR));

        // Explicit user value (e.g. "0") is preserved.
        let parent = vec![(VAR.to_string(), "0".to_string())];
        let env_override = build_sandbox_env(&parent, &[], false, &[], None, None, Agent::Claude);
        assert_eq!(
            env_override
                .vars
                .iter()
                .find(|(k, _)| k == VAR)
                .map(|(_, v)| v.as_str()),
            Some("0")
        );
    }

    #[test]
    fn tmux_vars_are_hidden_from_copilot_only() {
        let parent = vec![
            ("TMUX".to_string(), "/tmp/tmux-501/default,1,0".to_string()),
            ("TMUX_PANE".to_string(), "%0".to_string()),
        ];
        let has = |e: &SandboxEnv, k: &str| e.vars.iter().any(|(n, _)| n == k);
        let copilot = build_sandbox_env(&parent, &[], false, &[], None, None, Agent::Copilot);
        assert!(!has(&copilot, "TMUX") && !has(&copilot, "TMUX_PANE"));
        let inherit = build_sandbox_env(&parent, &[], true, &[], None, None, Agent::Copilot);
        assert!(inherit.remove.iter().any(|k| k == "TMUX"));
        assert!(inherit.remove.iter().any(|k| k == "TMUX_PANE"));
        let pass = vec!["TMUX".to_string(), "TMUX_PANE".to_string()];
        let kept = build_sandbox_env(&parent, &pass, true, &[], None, None, Agent::Copilot);
        assert!(!kept.remove.iter().any(|k| k == "TMUX" || k == "TMUX_PANE"));
        let claude = build_sandbox_env(&parent, &[], false, &[], None, None, Agent::Claude);
        assert!(has(&claude, "TMUX") && has(&claude, "TMUX_PANE"));
    }
}
