//! Human-readable config display and `cplt config explain`.

use super::path::config_path;
use super::registry::{ConfigKeyInfo, ConfigLayer, ConfigValueType, ResolvedBools, type_label};
use super::types::{CliFlags, Config, EnforcementMode, LoadedConfig, Preset, UnknownCommandPolicy};
use crate::ui;

/// Print explanation of a single config key, showing type and current value inline.
pub fn explain_key(
    key_info: &ConfigKeyInfo,
    loaded: Option<&LoadedConfig>,
    local: Option<&LoadedConfig>,
) {
    let blue = ui::stdout_color(ui::BLUE);
    let bold = ui::stdout_color(ui::BOLD);
    let dim = ui::stdout_color(ui::DIM);
    let yellow = ui::stdout_color(ui::YELLOW);
    let nc = ui::stdout_color(ui::RESET);

    let default_display = if key_info.default_display.is_empty() {
        "(unset)"
    } else {
        key_info.default_display
    };

    let (current_value, layer) = get_config_value(key_info, loaded, local);
    let preset = active_preset(loaded, local);
    let from_preset = layer == ConfigLayer::Baseline && current_value != key_info.default_display;
    let from_file = layer != ConfigLayer::Baseline;
    let current_value = redact_sensitive_value(key_info, current_value);
    let type_str = type_label(key_info.value_type);

    println!("{bold}{}.{}{nc}", key_info.section, key_info.key);
    println!("  {}", key_info.description);

    // Type and value on one line: "  bool  false" or "  bool  true  (default: false)"
    if from_file || from_preset {
        // Highlight dangerous keys set to true in yellow so the risk is visible.
        let value_color = if key_info.dangerous && current_value == "true" {
            yellow
        } else {
            bold
        };
        let source = if from_preset {
            format!("set by preset {preset}")
        } else {
            layer.to_string()
        };
        println!(
            "  {dim}{type_str}{nc}  {value_color}{current_value}{nc}  {dim}({source}, default: {default_display}){nc}"
        );
    } else {
        println!("  {dim}{type_str}  {current_value}{nc}");
    }

    let editable_by_set = key_info.value_type != ConfigValueType::ArrayOfTables;
    if key_info.dangerous && editable_by_set {
        println!("  {yellow}Requires --force to enable{nc}");
    }
    let label = if editable_by_set { "Set:" } else { "Edit:" };
    println!("  {blue}{label}{nc}  {}", set_hint(key_info));
}

/// How to change a key, as `explain` prints it.
///
/// The layer this key actually accepts, not a generic invocation: for a
/// local- or repo-only key the plain form is refused, so printing it sent the
/// reader to a dead end (#438). An array of tables has no `config set`
/// spelling at all, so the hint names the file block instead.
#[must_use]
fn set_hint(key_info: &ConfigKeyInfo) -> String {
    let dotted = format!("{}.{}", key_info.section, key_info.key);
    if key_info.value_type == ConfigValueType::ArrayOfTables {
        return format!(
            "add a [[{dotted}]] block to {} (config set cannot write an array of tables)",
            config_path().map_or_else(
                || "your config file".to_string(),
                |p| super::path::collapse_tilde(&p.display().to_string())
            )
        );
    }
    let flag = super::registry::layer_only_flag(key_info)
        .map(|flag| format!("{flag} "))
        .unwrap_or_default();
    format!("cplt config set {flag}{dotted} <value>")
}

/// Print explanation of all config keys, grouped by section.
/// Shows the effective value inline: dim for default, bold for config-file or preset override.
pub fn explain_all(loaded: Option<&LoadedConfig>, local: Option<&LoadedConfig>) {
    use super::registry::CONFIG_KEYS;

    let blue = ui::stdout_color(ui::BLUE);
    let bold = ui::stdout_color(ui::BOLD);
    let dim = ui::stdout_color(ui::DIM);
    let yellow = ui::stdout_color(ui::YELLOW);
    let nc = ui::stdout_color(ui::RESET);

    let mut current_section = "";
    for key in CONFIG_KEYS {
        if key.section != current_section {
            if !current_section.is_empty() {
                println!();
            }
            println!("{blue}[{bold}{}{nc}{blue}]{nc}", key.section);
            current_section = key.section;
        }
        let danger = if key.dangerous {
            format!(" {yellow}⚠{nc}")
        } else {
            String::new()
        };
        let (current_value, layer) = get_config_value(key, loaded, local);
        let overridden = layer != ConfigLayer::Baseline || current_value != key.default_display;
        let current_value = redact_sensitive_value(key, current_value);
        // Dim for default value, bold for override; yellow if dangerous key is enabled.
        let value_color = if !overridden {
            dim
        } else if key.dangerous && current_value == "true" {
            yellow
        } else {
            bold
        };
        let display_value = if current_value.is_empty() {
            "(unset)".to_string()
        } else {
            current_value
        };
        println!(
            "  {bold}{:<25}{nc} {dim}{:<20}{nc} {value_color}{:<14}{nc} {}{danger}",
            format!("{}.{}", key.section, key.key),
            format!("({})", type_label(key.value_type)),
            display_value,
            key.description.trim_start_matches("⚠️  DANGEROUS: "),
        );
    }
}

fn active_preset(loaded: Option<&LoadedConfig>, local: Option<&LoadedConfig>) -> Preset {
    local
        .and_then(|l| l.config.sandbox.preset)
        .or_else(|| loaded.and_then(|l| l.config.sandbox.preset))
        .unwrap_or(Preset::Standard)
}

fn legacy_guard_alias<'a>(
    root: &'a toml::Table,
    key_info: &ConfigKeyInfo,
) -> Option<&'a toml::Value> {
    let legacy_key = match (key_info.section, key_info.key) {
        ("gh_guard", "enabled") => "gh_proxy",
        ("git_guard", "enabled") => "git_push_prevention",
        _ => return None,
    };
    root.get("sandbox").and_then(|s| s.get(legacy_key))
}

/// Get the effective value of a config key, and the layer it came from.
///
/// A bool cannot say which of two files a value came from, which is why this
/// returns the layer: local, global, or `Baseline` for "no file set it".
/// The order is the resolver's own — local above global — read off the raw
/// documents, because this reports what the FILES say and there is no merge to
/// consult. Within each file layer, modern guard keys take precedence over
/// their legacy `[sandbox]` aliases (`gh_proxy`, `git_push_prevention`). When
/// no file explicitly sets the key, `ConfigLayer::Baseline` reflects the active
/// preset's baseline for preset-controlled keys, or `default_display` otherwise
/// (#684).
pub fn get_config_value(
    key_info: &ConfigKeyInfo,
    loaded: Option<&LoadedConfig>,
    local: Option<&LoadedConfig>,
) -> (String, ConfigLayer) {
    if let Some((val, layer)) = file_value(key_info, loaded, local) {
        return (format_toml_value(&val), layer);
    }

    let baseline = active_preset(loaded, local)
        .baseline()
        .value_for_key(key_info.section, key_info.key)
        .unwrap_or_else(|| key_info.default_display.to_string());
    (baseline, ConfigLayer::Baseline)
}

/// The value a config FILE sets for the key, local above global.
fn file_value(
    key_info: &ConfigKeyInfo,
    loaded: Option<&LoadedConfig>,
    local: Option<&LoadedConfig>,
) -> Option<(toml::Value, ConfigLayer)> {
    for (file, layer) in [(local, ConfigLayer::Local), (loaded, ConfigLayer::Global)] {
        if let Some(file) = file
            && let Ok(root) = file.raw.parse::<toml::Table>()
            && let Some(val) = root
                .get(key_info.section)
                .and_then(|section| section.get(key_info.key))
                .or_else(|| legacy_guard_alias(&root, key_info))
        {
            return Some((val.clone(), layer));
        }
    }
    None
}

/// An approved-or-not `.cplt.toml` as `config get --json` needs it: the
/// proposal plus the keys the launch gate (`trust::granted_keys`) approved.
pub struct RepoLayer<'a> {
    loaded: Option<&'a crate::repo_config::LoadedRepoConfig>,
    approved: Vec<String>,
    recorded: Option<crate::trust::RecordedDeny>,
}

impl<'a> RepoLayer<'a> {
    pub fn new(
        loaded: Option<&'a crate::repo_config::LoadedRepoConfig>,
        dir: &std::path::Path,
    ) -> Self {
        use crate::trust;
        let approved = loaded.map_or_else(Vec::new, |l| {
            let entry = trust::load_trust(dir);
            let verdict = trust::verdict(entry.as_ref(), dir, l);
            trust::granted_keys_targets(entry.as_ref(), verdict, &l.config.propose, &l.targets)
        });
        Self {
            loaded,
            approved,
            recorded: trust::RecordedDeny::load(dir),
        }
    }

    pub(crate) fn apply(&self, resolved: &mut super::types::Resolved) {
        if let Some(l) = self.loaded {
            let approved: Vec<&str> = self.approved.iter().map(String::as_str).collect();
            resolved.apply_repo_config_resolved(&l.config, &l.dir, &approved, &l.targets);
        }
        if let Some(recorded) = &self.recorded {
            recorded.apply(resolved);
        }
    }
}

/// `cplt config get --json KEY`: the typed effective value, the layer that
/// supplied it and whether any layer set it (nav-pilot contract, add-only).
///
/// Only keys whose value can be read off the [`Resolved`] the launch builds
/// are supported: the registry booleans and the lists the resolver holds.
/// Everything else is `Ok(None)`, because a value guessed from the files can
/// differ from launch, which is worse for a launcher than no value. The value
/// comes from the launch's own merge with the managed layer and
/// `apply_repo_config_resolved` on top (an unapproved widening proposal sets nothing, a repo
/// `[deny]` applies without approval, an entry launch drops is not reported).
/// The source comes from re-resolving with layers added one at a time
/// (default, user, local, managed, repo); booleans use the resolver's own
/// provenance. `Err` is a config the launch refuses.
pub fn key_json(
    key_info: &ConfigKeyInfo,
    loaded: Option<&LoadedConfig>,
    local: Option<&LoadedConfig>,
    repo: Option<&RepoLayer<'_>>,
    managed: Option<&super::managed::ManagedConfig>,
) -> Result<Option<serde_json::Value>, String> {
    use serde_json::{Value, json};
    let dotted = format!("{}.{}", key_info.section, key_info.key);
    let bool_row = super::registry::bool_key(key_info.section, key_info.key);
    if bool_row.is_none() && !is_json_list(&dotted) {
        return Ok(None);
    }
    let resolve = |user: bool, loc: bool, mg: bool, rp: bool| {
        let global = if user {
            loaded.map(|l| l.config.clone()).unwrap_or_default()
        } else {
            Config::default()
        };
        let mut r = global
            .merge_with_local(
                local.filter(|_| loc).map(|l| &l.config),
                CliFlags::default(),
            )
            .map_err(|e| e.to_string())?;
        // Launch order: the repo's proposal, then the managed layer.
        if let Some(x) = repo.filter(|_| rp) {
            x.apply(&mut r);
        }
        if let Some(m) = managed.filter(|_| mg) {
            r.apply_managed(m);
        }
        Ok::<_, String>(r)
    };
    let layer_name = |l: ConfigLayer| match l {
        ConfigLayer::Local => "local",
        ConfigLayer::Cli => "cli",
        ConfigLayer::Repo => "repo",
        ConfigLayer::Global => "user",
        ConfigLayer::Baseline => "default",
    };
    let mut managed_by = None;
    let mut via_preset = None;

    // The per-layer passes only compare; the final one may warn, once.
    use std::sync::atomic::Ordering::Relaxed;
    let stages = if bool_row.is_some() {
        None
    } else {
        ui::MUTE_WARN.store(true, Relaxed);
        let st = (|| {
            Ok::<_, String>([
                (resolve(false, false, false, false)?, "default"),
                (resolve(true, false, false, false)?, "user"),
                (resolve(true, true, false, false)?, "local"),
                (resolve(true, true, false, true)?, "repo"),
            ])
        })();
        ui::MUTE_WARN.store(false, Relaxed);
        Some(st?)
    };
    let full = resolve(true, true, true, true)?;
    let (value, source, set): (Value, &str, bool) = if let Some(row) = bool_row {
        let layer = full
            .bool_layer(key_info.section, key_info.key)
            .filter(|l| *l != ConfigLayer::Baseline);
        // A preset moves the baseline: the value is decided, by the layer that
        // chose the preset, so `set` is true and `preset` names it.
        let preset = active_preset(loaded, local);
        let moved = preset
            .baseline()
            .value_for_key(key_info.section, key_info.key)
            != Preset::Standard
                .baseline()
                .value_for_key(key_info.section, key_info.key);
        if layer.is_none() && moved {
            via_preset = Some(preset.to_string());
            let by = if local.is_some_and(|l| l.config.sandbox.preset.is_some()) {
                "local"
            } else {
                "user"
            };
            (Value::Bool((row.resolved)(&full)), by, true)
        } else {
            (
                Value::Bool((row.resolved)(&full)),
                layer.map_or("default", layer_name),
                layer.is_some(),
            )
        }
    } else {
        let final_list = list_of(&full, &dotted).unwrap_or_default();
        let mut source = "default";
        let mut prev = None;
        for (r, name) in stages.iter().flatten() {
            let cur = list_of(r, &dotted);
            if prev.is_some() && cur != prev {
                source = name;
            }
            prev = cur;
        }
        if prev.as_ref() != Some(&final_list) {
            source = "managed";
        }
        if source == "managed" {
            managed_by = managed.map(|m| m.managed_by.clone());
        }
        // An explicit file entry that changes nothing is still a set key.
        let from_file = file_value(key_info, loaded, local).map(|(_, l)| layer_name(l));
        let set = source != "default" || from_file.is_some();
        if source == "default" {
            source = from_file.unwrap_or("default");
        }
        (Value::Array(final_list), source, set)
    };
    let mut out = json!({"schema": 1, "key": dotted, "value": value, "source": source, "set": set});
    if let Some(name) = managed_by {
        out["managed_by"] = json!(name);
    }
    if let Some(name) = via_preset {
        out["preset"] = json!(name);
    }
    Ok(Some(out))
}

/// The lists [`list_of`] reads off the resolved config.
fn is_json_list(dotted: &str) -> bool {
    matches!(
        dotted,
        "allow.read"
            | "allow.write"
            | "allow.socket"
            | "allow.exec"
            | "allow.domains"
            | "allow.ports"
            | "allow.localhost"
            | "deny.paths"
            | "deny.env"
            | "sandbox.pass_env"
            | "sandbox.allow_cache_exec"
            | "proxy.upstream_no_proxy"
            | "proxy.allow_private_domains"
    )
}

/// The resolved list a managed or repo layer can extend, as JSON.
fn list_of(r: &super::types::Resolved, dotted: &str) -> Option<Vec<serde_json::Value>> {
    use serde_json::json;
    let paths = |v: &[std::path::PathBuf]| v.iter().map(|p| json!(p.to_string_lossy())).collect();
    let strs = |v: &[String]| v.iter().map(|s| json!(s)).collect();
    let ports = |v: &[u16]| v.iter().map(|p| json!(p)).collect();
    Some(match dotted {
        "allow.read" => paths(&r.allow_read),
        "allow.write" => paths(&r.allow_write),
        "allow.socket" => paths(&r.allow_socket),
        "allow.exec" => paths(&r.allow_exec),
        "sandbox.allow_cache_exec" => strs(&r.allow_cache_exec),
        "proxy.upstream_no_proxy" => strs(&r.proxy_upstream_no_proxy),
        "deny.paths" => paths(&r.deny_paths),
        "deny.env" => strs(&r.deny_env),
        "allow.domains" => strs(&r.allow_domains),
        "sandbox.pass_env" => strs(&r.pass_env),
        "proxy.allow_private_domains" => strs(&r.allow_private_domains),
        "allow.ports" => ports(&r.allow_ports),
        "allow.localhost" => ports(&r.allow_localhost),
        _ => return None,
    })
}

fn format_toml_value(val: &toml::Value) -> String {
    match val {
        toml::Value::Boolean(b) => b.to_string(),
        toml::Value::Integer(i) => i.to_string(),
        toml::Value::String(s) => s.clone(),
        toml::Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(format_toml_value).collect();
            format!("[{}]", items.join(", "))
        }
        other => other.to_string(),
    }
}

/// Redact credential-bearing values before they are printed in a summary
/// (`config show` / `config explain`). Currently only `proxy.upstream` can
/// carry a `user:pass@` secret. `config get <key>` deliberately does NOT go
/// through this — asking for a single key by name returns the raw value the
/// user themselves stored.
fn redact_sensitive_value(key_info: &ConfigKeyInfo, value: String) -> String {
    if key_info.section == "proxy" && key_info.key == "upstream" {
        crate::proxy::redact_upstream_url(&value)
    } else {
        value
    }
}

// ── Config display (effective config) ────────────────────────────────

/// Display the effective configuration from a config file merged with defaults.
/// Shows what cplt would use at runtime (without CLI flag overrides).
pub fn display_config(loaded: Option<&LoadedConfig>, local: Option<&LoadedConfig>) {
    let blue = ui::stdout_color(ui::BLUE);
    let dim = ui::stdout_color(ui::DIM);
    let green = ui::stdout_color(ui::GREEN);
    let yellow = ui::stdout_color(ui::YELLOW);
    let nc = ui::stdout_color(ui::RESET);

    let global = loaded.map(|l| l.config.clone()).unwrap_or_default();
    let local_config = local.map(|l| &l.config);
    // Values come from the same overlay the launch uses, not a second ladder
    // written here: a local `Some` wins, lists union.
    let c = match local_config {
        Some(l) => global.overlay(l),
        None => global.clone(),
    };
    // Which layer each key came from. Booleans get the answer from the
    // resolver itself (`ResolvedBools::layer`), which is the whole point of it
    // returning the layer — a private ladder here is what #410 was. Everything
    // else is not on the ladder, so the local file's own document answers
    // "did local set this key", and the caller passes the global answer in.
    // The baseline comes off the overlay, not a hand-rolled `or_else` ladder:
    // local beats global for every scalar, `preset` included, and the ladder
    // here had it backwards. `guard_lines` reads `c.sandbox.preset` for the
    // same reason — one merge decides, in both places.
    let bools = ResolvedBools::resolve(
        &CliFlags::default(),
        local_config,
        &global,
        c.sandbox.preset.unwrap_or(Preset::Standard).baseline(),
    );
    let local_doc = local.and_then(|l| l.raw.parse::<toml::Table>().ok());
    let local_sets = |section: &str, key: &str| {
        local_doc
            .as_ref()
            .is_some_and(|root| root.get(section).and_then(|table| table.get(key)).is_some())
    };
    let src = |section: &str, key: &str, has_file_value: bool| -> &'static str {
        match bools.layer(section, key) {
            Some(ConfigLayer::Local) => " (local)",
            Some(ConfigLayer::Baseline) => " (default)",
            Some(_) => "",
            None if local_sets(section, key) => " (local)",
            None if has_file_value => "",
            None => " (default)",
        }
    };

    println!("{blue}[cplt]{nc} ── Effective Configuration ──────────────────────");
    println!();

    // Config file path
    if let Some(l) = loaded {
        println!("{blue}[cplt]{nc}  {dim}File:{nc}  {}", l.path.display());
    } else if let Some(p) = config_path() {
        println!(
            "{blue}[cplt]{nc}  {dim}File:{nc}  {dim}(not found: {}){nc}",
            p.display()
        );
    } else {
        println!("{blue}[cplt]{nc}  {dim}File:{nc}  {dim}(no config path, $HOME not set){nc}");
    }
    // Only when a local file was actually APPLIED — a missing one, or one the
    // remote tripwire stopped, leaves `local` None and must not claim a layer
    // that did nothing. `cplt config path --local` prints the path either way.
    if let Some(l) = local {
        println!("{blue}[cplt]{nc}  {dim}Local:{nc} {}", l.path.display());
    }
    println!();

    // [proxy]
    println!("{blue}[cplt]{nc}  {dim}[proxy]{nc}");
    let proxy_enabled = c.proxy.enabled.unwrap_or(true);
    println!(
        "{blue}[cplt]{nc}    enabled          = {}{}{nc}{}",
        if proxy_enabled { green } else { yellow },
        proxy_enabled,
        src("proxy", "enabled", c.proxy.enabled.is_some())
    );
    // The resolver's value, so a preset (`strict`) counts, as it does at launch.
    let proxy_forced = bools.proxy_forced;
    println!(
        "{blue}[cplt]{nc}    forced           = {}{}{nc}{}",
        if proxy_forced { yellow } else { green },
        proxy_forced,
        preset_label(
            proxy_forced,
            src("proxy", "forced", c.proxy.forced.is_some())
        )
    );
    println!(
        "{blue}[cplt]{nc}    port             = {}{}",
        c.proxy.port.unwrap_or(0),
        src("proxy", "port", c.proxy.port.is_some())
    );
    if let Some(ref bd) = c.proxy.blocked_domains {
        println!("{blue}[cplt]{nc}    blocked_domains  = \"{bd}\"");
    }
    if let Some(ref ad) = c.proxy.allowed_domains {
        println!("{blue}[cplt]{nc}    allowed_domains  = \"{ad}\"");
    }
    let default_allowlist = bools.default_allowlist;
    println!(
        "{blue}[cplt]{nc}    default_allowlist = {}{}{nc}{}",
        if default_allowlist { green } else { yellow },
        default_allowlist,
        preset_label(
            default_allowlist,
            src(
                "proxy",
                "default_allowlist",
                c.proxy.default_allowlist.is_some()
            )
        )
    );
    if let Some(ref lf) = c.proxy.log_file {
        println!("{blue}[cplt]{nc}    log_file         = \"{lf}\"");
    }
    if let Some(ref up) = c.proxy.upstream {
        // Redact `user:pass@` userinfo — this summary is routinely pasted into
        // issues/CI logs. The real Proxy-Authorization sent upstream is derived
        // from the untouched URL at parse time and is unaffected.
        println!(
            "{blue}[cplt]{nc}    upstream         = \"{}\"",
            crate::proxy::redact_upstream_url(up)
        );
    }
    // No-proxy bypass list — plain hostnames, no secrets to redact.
    if let Some(ref np) = c.proxy.upstream_no_proxy
        && !np.is_empty()
    {
        println!("{blue}[cplt]{nc}    upstream_no_proxy = {np:?}");
    }
    println!(
        "{blue}[cplt]{nc}    log_level        = \"{}\"{}",
        c.proxy.log_level.as_deref().unwrap_or("none"),
        src("proxy", "log_level", c.proxy.log_level.is_some())
    );
    println!(
        "{blue}[cplt]{nc}    timeout          = {}{}",
        c.proxy.timeout.unwrap_or(60),
        src("proxy", "timeout", c.proxy.timeout.is_some())
    );
    // [proxy.subscriptions] — blocklist subscriptions (issue #144, Phase 1).
    // Global-only, tighten-only. Shown only when configured.
    if !c.proxy.subscriptions.blocklists.is_empty() {
        println!(
            "{blue}[cplt]{nc}    subscriptions.refresh   = \"{}\"",
            c.proxy.subscriptions.refresh.as_deref().unwrap_or("manual")
        );
        println!(
            "{blue}[cplt]{nc}    subscriptions.blocklists = ({} list(s))",
            c.proxy.subscriptions.blocklists.len()
        );
        for source in &c.proxy.subscriptions.blocklists {
            let pin = if source.sha256().is_some() {
                " (sha256 pinned)"
            } else {
                ""
            };
            println!("{blue}[cplt]{nc}      - {}{pin}", source.url());
        }
    }
    println!();

    // [allow]
    println!("{blue}[cplt]{nc}  {dim}[allow]{nc}");
    if c.allow.read.is_empty() {
        println!("{blue}[cplt]{nc}    read             = {dim}[]{nc}");
    } else {
        println!("{blue}[cplt]{nc}    read             = {:?}", c.allow.read);
    }
    if c.allow.write.is_empty() {
        println!("{blue}[cplt]{nc}    write            = {dim}[]{nc}");
    } else {
        println!(
            "{blue}[cplt]{nc}    write            = {yellow}{:?}{nc}",
            c.allow.write
        );
    }
    if c.allow.exec.is_empty() {
        println!("{blue}[cplt]{nc}    exec             = {dim}[]{nc}");
    } else {
        let red = ui::color(ui::RED);
        println!(
            "{blue}[cplt]{nc}    exec             = {red}{:?}{nc} \u{26a0} DANGEROUS",
            c.allow.exec
        );
    }
    if c.allow.ports.is_empty() {
        println!("{blue}[cplt]{nc}    ports            = {dim}[]{nc}");
    } else {
        println!("{blue}[cplt]{nc}    ports            = {:?}", c.allow.ports);
    }
    if c.allow.localhost.is_empty() {
        println!("{blue}[cplt]{nc}    localhost         = {dim}[]{nc}");
    } else {
        println!(
            "{blue}[cplt]{nc}    localhost         = {:?}",
            c.allow.localhost
        );
    }
    if c.allow.domains.is_empty() {
        println!("{blue}[cplt]{nc}    domains          = {dim}[]{nc}");
    } else {
        // Says when the key is inert. It widens an allowlist already in force
        // and turns none on, so with no allowlist active these entries change
        // nothing — and a list sitting there looking effective is exactly the
        // kind of thing that sends someone debugging the wrong layer.
        let inert = if default_allowlist || c.proxy.allowed_domains.is_some() {
            String::new()
        } else {
            format!(" {dim}(no allowlist in force, so these add nothing yet){nc}")
        };
        println!(
            "{blue}[cplt]{nc}    domains          = {:?}{inert}",
            c.allow.domains
        );
    }
    println!();

    // [deny]
    println!("{blue}[cplt]{nc}  {dim}[deny]{nc}");
    if c.deny.paths.is_empty() {
        println!("{blue}[cplt]{nc}    paths            = {dim}[]{nc}");
    } else {
        println!("{blue}[cplt]{nc}    paths            = {:?}", c.deny.paths);
    }
    println!();

    // [sandbox]
    println!("{blue}[cplt]{nc}  {dim}[sandbox]{nc}");
    match c.sandbox.preset {
        Some(preset) => println!(
            "{blue}[cplt]{nc}    preset                = {preset}{}",
            src("sandbox", "preset", true)
        ),
        None => println!("{blue}[cplt]{nc}    preset                = {dim}standard (default){nc}"),
    }
    // The local layer is the only one that can set this — the global loader
    // drops it — and it is the one key whose whole job is to name a repository
    // the user has stopped thinking about. Leaving it off this screen made the
    // effective config silent about exactly that.
    if c.sandbox.repo_dirs.is_empty() {
        println!("{blue}[cplt]{nc}    repo_dirs             = {dim}[]{nc}");
    } else {
        println!(
            "{blue}[cplt]{nc}    repo_dirs             = {:?}{}",
            c.sandbox.repo_dirs,
            src("sandbox", "repo_dirs", false)
        );
    }
    let validate = c.sandbox.validate.unwrap_or(true);
    println!(
        "{blue}[cplt]{nc}    validate              = {}{}",
        validate,
        src("sandbox", "validate", c.sandbox.validate.is_some())
    );
    let allow_env_files = bools.allow_env_files;
    println!(
        "{blue}[cplt]{nc}    allow_env_files       = {}{}",
        allow_env_files,
        preset_label(
            allow_env_files,
            src(
                "sandbox",
                "allow_env_files",
                c.sandbox.allow_env_files.is_some()
            )
        )
    );
    let allow_localhost_any = bools.allow_localhost_any;
    println!(
        "{blue}[cplt]{nc}    allow_localhost_any    = {}{}{}",
        allow_localhost_any,
        preset_label(
            allow_localhost_any,
            src(
                "sandbox",
                "allow_localhost_any",
                c.sandbox.allow_localhost_any.is_some()
            )
        ),
        localhost_any_ignored_suffix(allow_localhost_any && proxy_forced)
    );
    if !c.sandbox.pass_env.is_empty() {
        println!(
            "{blue}[cplt]{nc}    pass_env              = {:?}",
            c.sandbox.pass_env
        );
    }
    let inherit_env = c.sandbox.inherit_env.unwrap_or(false);
    if inherit_env {
        let red = ui::stdout_color(ui::RED);
        println!(
            "{blue}[cplt]{nc}    inherit_env           = {red}true{nc} ⚠ DANGEROUS{}",
            src("sandbox", "inherit_env", c.sandbox.inherit_env.is_some())
        );
    } else {
        println!(
            "{blue}[cplt]{nc}    inherit_env           = false{}",
            src("sandbox", "inherit_env", c.sandbox.inherit_env.is_some())
        );
    }
    let allow_lifecycle = bools.allow_lifecycle_scripts;
    if allow_lifecycle {
        let red = ui::stdout_color(ui::RED);
        println!(
            "{blue}[cplt]{nc}    allow_lifecycle_scripts = {red}true{nc} ⚠ DANGEROUS{}",
            preset_label(
                true,
                src(
                    "sandbox",
                    "allow_lifecycle_scripts",
                    c.sandbox.allow_lifecycle_scripts.is_some()
                )
            )
        );
    } else {
        println!(
            "{blue}[cplt]{nc}    allow_lifecycle_scripts = false{}",
            src(
                "sandbox",
                "allow_lifecycle_scripts",
                c.sandbox.allow_lifecycle_scripts.is_some()
            )
        );
    }
    let allow_gpg = c.sandbox.allow_gpg_signing.unwrap_or(false);
    if allow_gpg {
        let red = ui::stdout_color(ui::RED);
        println!(
            "{blue}[cplt]{nc}    allow_gpg_signing     = {red}true{nc} ⚠ DANGEROUS{}",
            src(
                "sandbox",
                "allow_gpg_signing",
                c.sandbox.allow_gpg_signing.is_some()
            )
        );
    } else {
        println!(
            "{blue}[cplt]{nc}    allow_gpg_signing     = false{}",
            src(
                "sandbox",
                "allow_gpg_signing",
                c.sandbox.allow_gpg_signing.is_some()
            )
        );
    }
    let allow_docker = bools.allow_docker;
    if allow_docker {
        let red = ui::stdout_color(ui::RED);
        println!(
            "{blue}[cplt]{nc}    allow_docker          = {red}true{nc} ⚠ DANGEROUS{}",
            preset_label(
                true,
                src("sandbox", "allow_docker", c.sandbox.allow_docker.is_some())
            )
        );
    } else {
        println!(
            "{blue}[cplt]{nc}    allow_docker          = false{}",
            src("sandbox", "allow_docker", c.sandbox.allow_docker.is_some())
        );
    }
    if bools.allow_rootless_docker {
        let red = ui::stdout_color(ui::RED);
        println!(
            "{blue}[cplt]{nc}    allow_rootless_docker = {red}true{nc} ⚠ DANGEROUS{}",
            src(
                "sandbox",
                "allow_rootless_docker",
                c.sandbox.allow_rootless_docker.is_some()
            )
        );
    }
    let allow_tmp = bools.allow_tmp_exec;
    if allow_tmp {
        let red = ui::stdout_color(ui::RED);
        println!(
            "{blue}[cplt]{nc}    allow_tmp_exec        = {red}true{nc} ⚠ DANGEROUS{}",
            preset_label(
                true,
                src(
                    "sandbox",
                    "allow_tmp_exec",
                    c.sandbox.allow_tmp_exec.is_some()
                )
            )
        );
    } else {
        println!(
            "{blue}[cplt]{nc}    allow_tmp_exec        = false{}",
            src(
                "sandbox",
                "allow_tmp_exec",
                c.sandbox.allow_tmp_exec.is_some()
            )
        );
    }
    if !c.sandbox.allow_cache_exec.is_empty() {
        println!(
            "{blue}[cplt]{nc}    allow_cache_exec      = {:?}",
            c.sandbox.allow_cache_exec
        );
    }
    let allow_cache_exec_any = c.sandbox.allow_cache_exec_any.unwrap_or(false);
    if allow_cache_exec_any {
        let red = ui::stdout_color(ui::RED);
        println!(
            "{blue}[cplt]{nc}    allow_cache_exec_any  = {red}true{nc} ⚠ DANGEROUS{}",
            src(
                "sandbox",
                "allow_cache_exec_any",
                c.sandbox.allow_cache_exec_any.is_some()
            )
        );
    } else {
        println!(
            "{blue}[cplt]{nc}    allow_cache_exec_any  = false{}",
            src(
                "sandbox",
                "allow_cache_exec_any",
                c.sandbox.allow_cache_exec_any.is_some()
            )
        );
    }
    let allow_browser = c.sandbox.allow_browser.unwrap_or(false);
    if allow_browser {
        let red = ui::stdout_color(ui::RED);
        println!(
            "{blue}[cplt]{nc}    allow_browser         = {red}true{nc} ⚠ DANGEROUS{}",
            src(
                "sandbox",
                "allow_browser",
                c.sandbox.allow_browser.is_some()
            )
        );
    } else {
        println!(
            "{blue}[cplt]{nc}    allow_browser         = false{}",
            src(
                "sandbox",
                "allow_browser",
                c.sandbox.allow_browser.is_some()
            )
        );
    }
    let keychain_substitute = match c.sandbox.keychain_substitute {
        Some(true) => "true",
        Some(false) => "false",
        None => "agent default (Copilot, Claude: on)",
    };
    println!(
        "{blue}[cplt]{nc}    keychain_substitute   = {}{}",
        keychain_substitute,
        src(
            "sandbox",
            "keychain_substitute",
            c.sandbox.keychain_substitute.is_some()
        )
    );
    let build_credentials = c.sandbox.allow_build_credentials.is_some();
    if c.sandbox.allow_build_credentials == Some(true) {
        let red = ui::stdout_color(ui::RED);
        println!(
            "{blue}[cplt]{nc}    allow_build_credentials = {red}true{nc} ⚠ DANGEROUS{}",
            src("sandbox", "allow_build_credentials", build_credentials)
        );
    } else {
        println!(
            "{blue}[cplt]{nc}    allow_build_credentials = false{}",
            src("sandbox", "allow_build_credentials", build_credentials)
        );
    }
    let allow_git_worktrees = c.sandbox.allow_git_worktrees.unwrap_or(false);
    println!(
        "{blue}[cplt]{nc}    allow_git_worktrees   = {}{}",
        allow_git_worktrees,
        src(
            "sandbox",
            "allow_git_worktrees",
            c.sandbox.allow_git_worktrees.is_some()
        )
    );
    println!(
        "{blue}[cplt]{nc}    worktree_walk_max_dirs = {}{}",
        c.sandbox
            .worktree_walk_max_dirs
            .unwrap_or(crate::worktrees::DEFAULT_WALK_MAX_DIRS as u64),
        src(
            "sandbox",
            "worktree_walk_max_dirs",
            c.sandbox.worktree_walk_max_dirs.is_some()
        )
    );
    // The brief and its AGENTS.md layer had no rows at all, so a user who set
    // `sandbox.brief = true` saw nothing here and had to reach for
    // `config get` to confirm it. A key that changes behaviour and is absent
    // from the command whose job is to report effective configuration is the
    // same defect as a key that reports the wrong value.
    let brief = c.sandbox.brief.unwrap_or(false);
    println!(
        "{blue}[cplt]{nc}    brief                 = {}{}",
        brief,
        src("sandbox", "brief", c.sandbox.brief.is_some())
    );
    // Gated on the brief, so say when it is set and inert rather than printing
    // a `true` the launch will not act on.
    let agents_md = c.sandbox.agents_md.unwrap_or(false);
    println!(
        "{blue}[cplt]{nc}    agents_md             = {}{}{} {dim}(experimental){nc}",
        agents_md,
        if agents_md && !brief {
            " (inert: needs brief)"
        } else {
            ""
        },
        src("sandbox", "agents_md", c.sandbox.agents_md.is_some())
    );
    let scratch = c.sandbox.scratch_dir.unwrap_or(true);
    println!(
        "{blue}[cplt]{nc}    scratch_dir           = {}{}",
        scratch,
        src("sandbox", "scratch_dir", c.sandbox.scratch_dir.is_some())
    );
    let audit = c.sandbox.audit.unwrap_or(true);
    println!(
        "{blue}[cplt]{nc}    audit                 = {}{}",
        audit,
        src("sandbox", "audit", c.sandbox.audit.is_some())
    );
    match c.sandbox.use_bubblewrap {
        Some(v) => println!(
            "{blue}[cplt]{nc}    use_bubblewrap        = {v}{}",
            src("sandbox", "use_bubblewrap", true)
        ),
        None => println!("{blue}[cplt]{nc}    use_bubblewrap        = auto-detect"),
    }
    let quiet = c.sandbox.quiet.unwrap_or(false);
    println!(
        "{blue}[cplt]{nc}    quiet                 = {}{}",
        quiet,
        src("sandbox", "quiet", c.sandbox.quiet.is_some())
    );
    let gh_proxy_deprecated = c.sandbox.gh_proxy.unwrap_or(false);
    println!(
        "{blue}[cplt]{nc}    gh_proxy              = {}{} {dim}(deprecated, use [gh_guard]){nc}",
        gh_proxy_deprecated,
        src("sandbox", "gh_proxy", c.sandbox.gh_proxy.is_some())
    );
    let git_push_prevention = c.sandbox.git_push_prevention.unwrap_or(false);
    println!(
        "{blue}[cplt]{nc}    git_push_prevention   = {}{} {dim}(deprecated, use [git_guard]){nc}",
        git_push_prevention,
        src(
            "sandbox",
            "git_push_prevention",
            c.sandbox.git_push_prevention.is_some()
        )
    );

    for line in guard_lines(&global, local_config) {
        println!("{blue}[cplt]{nc}{line}");
    }

    println!("{blue}[cplt]{nc} ──────────────────────────────────────────────────────");
}

/// Whether a local config sets one of the two enum-valued guard keys that the
/// boolean ladder does not cover.
fn local_mode_is_set(local: &Config, section: &str, key: &str) -> bool {
    match (section, key) {
        ("gh_guard", "mode") => local.gh_guard.mode.is_some(),
        ("gh_guard", "unknown_command") => local.gh_guard.unknown_command.is_some(),
        ("git_guard", "mode") => local.git_guard.mode.is_some(),
        _ => false,
    }
}

/// The `[gh_guard]` / `[git_guard]` block of `config show`, without the
/// `[cplt]` prefix so a test can compare it against the resolver's own output.
///
/// Every effective value here comes from [`ResolvedBools`] with an empty
/// [`CliFlags`] — the same table the resolver uses — rather than a hand-written
/// `unwrap_or(<literal>)`. `config show` reports what is in force; a private
/// fallback ladder here is free to drift from the real one, and did: both
/// guards have defaulted ON since #335 while this screen kept printing
/// `false`. Reusing the table makes that class of bug unrepresentable, and
/// picks up the deprecated `sandbox.gh_proxy` / `sandbox.git_push_prevention`
/// spellings for free, since the registry folds them in at the config layer.
/// The `⚠ DANGEROUS` suffix for a key that is on and that `config set` refuses
/// without `--force`. Plain text, not coloured: these rows are built as strings
/// and coloured by the caller, and a marker that only appears in a terminal is
/// not one a user can paste into a support thread.
/// Every preset-controlled key defaults to off, so a baseline `true` came
/// from a preset.
fn preset_label(on: bool, label: &'static str) -> &'static str {
    if on && label == " (default)" {
        " (preset)"
    } else {
        label
    }
}

/// The launch forces `allow_localhost_any` off under `proxy.forced` (#53), so
/// `config show` says so next to the key instead of implying it applies (#674).
#[must_use]
pub fn localhost_any_ignored_suffix(ignored: bool) -> String {
    if ignored {
        format!(
            "  {}(no effect: proxy.forced is on){}",
            ui::stdout_color(ui::YELLOW),
            ui::stdout_color(ui::RESET)
        )
    } else {
        String::new()
    }
}

fn danger_suffix(on: bool) -> &'static str {
    if on { " ⚠ DANGEROUS" } else { "" }
}

fn guard_lines(global: &Config, local: Option<&Config>) -> Vec<String> {
    let c = match local {
        Some(l) => global.overlay(l),
        None => global.clone(),
    };
    let c = &c;
    let baseline = c.sandbox.preset.unwrap_or(Preset::Standard).baseline();
    let b = ResolvedBools::resolve(&CliFlags::default(), local, global, baseline);
    // Booleans read their layer straight off the resolver. The two enum-valued
    // keys here (`mode`) are not on the ladder, so they ask the local config
    // directly — one `is_some()`, not a fallback chain.
    let src = |section: &str, key: &str, has_file_value: bool| -> &'static str {
        match b.layer(section, key) {
            Some(ConfigLayer::Local) => " (local)",
            Some(ConfigLayer::Baseline) => " (default)",
            Some(_) => "",
            None if local.is_some_and(|l| local_mode_is_set(l, section, key)) => " (local)",
            None if has_file_value => "",
            None => " (default)",
        }
    };

    vec![
        String::new(),
        "  [gh_guard]".to_string(),
        format!(
            "    enabled               = {}{}",
            b.gh_guard_enabled,
            // The deprecated spelling is a file value too: the registry reads
            // `enabled.or(sandbox.gh_proxy)`, so "(default)" must follow it.
            src(
                "gh_guard",
                "enabled",
                c.gh_guard.enabled.is_some() || c.sandbox.gh_proxy.is_some(),
            )
        ),
        format!(
            // Literal, not a baseline: no preset varies the gh guard's mode, so
            // the resolver hardcodes `Block` for it. The git guard's mode two
            // sections below IS preset-controlled and reads the baseline. The
            // asymmetry is real, not an oversight — mirror whatever the
            // resolver does for each key.
            "    mode                  = {}{}",
            c.gh_guard.mode.unwrap_or(EnforcementMode::Block),
            src("gh_guard", "mode", c.gh_guard.mode.is_some())
        ),
        format!(
            "    scope_check           = {}{}",
            b.gh_scope_check,
            src("gh_guard", "scope_check", c.gh_guard.scope_check.is_some())
        ),
        format!(
            "    block_auth_token      = {}{}",
            b.gh_block_auth_token,
            src(
                "gh_guard",
                "block_auth_token",
                c.gh_guard.block_auth_token.is_some()
            )
        ),
        // Marked when on, because `config set` refuses both of these without
        // `--force`. A tool that demands a force-confirm to enable something
        // and then lists it as unremarkable is telling the reader two things.
        format!(
            "    inject_token          = {}{}{}",
            b.gh_inject_token,
            danger_suffix(b.gh_inject_token),
            src(
                "gh_guard",
                "inject_token",
                c.gh_guard.inject_token.is_some()
            )
        ),
        format!(
            "    unknown_command       = {}{}",
            c.gh_guard
                .unknown_command
                .unwrap_or(UnknownCommandPolicy::Block),
            src(
                "gh_guard",
                "unknown_command",
                c.gh_guard.unknown_command.is_some()
            )
        ),
        format!(
            "    allow_api_write       = {}{}{}",
            b.gh_allow_api_write,
            danger_suffix(b.gh_allow_api_write),
            src(
                "gh_guard",
                "allow_api_write",
                c.gh_guard.allow_api_write.is_some()
            )
        ),
        format!(
            "    allow_pr_merge        = {}{}{}",
            b.gh_allow_pr_merge,
            danger_suffix(b.gh_allow_pr_merge),
            src(
                "gh_guard",
                "allow_pr_merge",
                c.gh_guard.allow_pr_merge.is_some()
            )
        ),
        format!(
            "    hosts                 = {:?}{}",
            c.gh_guard
                .hosts
                .clone()
                .unwrap_or_else(|| vec![crate::gh_proxy::DEFAULT_GH_HOST.to_string()]),
            src("gh_guard", "hosts", c.gh_guard.hosts.is_some())
        ),
        format!(
            "    allow_extensions      = {:?}{}",
            c.gh_guard.allow_extensions.clone().unwrap_or_default(),
            src(
                "gh_guard",
                "allow_extensions",
                c.gh_guard.allow_extensions.is_some()
            )
        ),
        String::new(),
        "  [git_guard]".to_string(),
        format!(
            "    enabled               = {}{}",
            b.git_guard_enabled,
            src(
                "git_guard",
                "enabled",
                c.git_guard.enabled.is_some() || c.sandbox.git_push_prevention.is_some(),
            )
        ),
        format!(
            "    mode                  = {}{}",
            c.git_guard.mode.unwrap_or(baseline.git_guard_mode),
            src("git_guard", "mode", c.git_guard.mode.is_some())
        ),
        format!(
            "    prevent_push          = {}{}",
            b.git_prevent_push,
            src(
                "git_guard",
                "prevent_push",
                c.git_guard.prevent_push.is_some()
            )
        ),
        format!(
            "    prevent_force_push    = {}{}",
            b.git_prevent_force_push,
            src(
                "git_guard",
                "prevent_force_push",
                c.git_guard.prevent_force_push.is_some()
            )
        ),
        format!(
            "    protect_default_branch_only = {}{}",
            b.git_protect_default_branch_only,
            src(
                "git_guard",
                "protect_default_branch_only",
                c.git_guard.protect_default_branch_only.is_some()
            )
        ),
    ]
    .into_iter()
    .chain((!c.git_guard.allow_push.is_empty()).then(|| {
        format!(
            "    allow_push            = [{} rules]",
            c.git_guard.allow_push.len()
        )
    }))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loaded(raw: &str) -> LoadedConfig {
        LoadedConfig {
            config: toml::from_str(raw).unwrap(),
            path: "/dev/null/cfg".into(),
            raw: raw.to_string(),
        }
    }

    /// `config get --json` answers from the launch's resolved config, or says
    /// the key is unsupported: for every registry key, a bool is a bool, a
    /// supported list is a list, anything else is `None`, never a guess.
    #[test]
    fn get_json_reports_the_launch_value_or_declines_for_every_key() {
        let user = loaded(
            "[sandbox]\nbrief = false\nagents_md = true\npass_env = [\"A\"]\n\
             allow_cache_exec = [\"c1\"]\n[allow]\nexec = [\"/usr/bin/true\"]\n\
             domains = [\"user.example\"]\n[proxy]\nallow_private_domains = [\"10.1\"]\n\
             upstream = \"http://u:pw@proxy.example:3128\"\n[gh_guard]\nhosts = [\"ghe.example\"]\n",
        );
        let local = loaded(
            "[sandbox]\npass_env = [\"B\"]\nallow_cache_exec = [\"c2\"]\n\
             [allow]\nexec = [\"/usr/bin/false\"]\n",
        );
        let full = user
            .config
            .clone()
            .merge_with_local(Some(&local.config), CliFlags::default())
            .unwrap();
        for key in crate::config::all_config_keys() {
            let name = format!("{}.{}", key.section, key.key);
            let v = key_json(key, Some(&user), Some(&local), None, None).unwrap();
            if let Some(row) = crate::config::bool_key(key.section, key.key) {
                assert_eq!(v.unwrap()["value"], (row.resolved)(&full), "{name}");
            } else if let Some(want) = list_of(&full, &name) {
                assert_eq!(
                    v.unwrap()["value"],
                    serde_json::Value::Array(want),
                    "{name}"
                );
            } else {
                assert!(
                    v.is_none(),
                    "{name} has no resolved source and must decline"
                );
            }
        }
        let get = |k: &str| {
            key_json(
                crate::config::lookup_key(k).unwrap(),
                Some(&user),
                Some(&local),
                None,
                None,
            )
            .unwrap()
            .unwrap()
        };
        assert_eq!(get("allow.exec")["value"].as_array().unwrap().len(), 2);
        assert_eq!(
            get("sandbox.allow_cache_exec")["value"],
            serde_json::json!(["c1", "c2"])
        );
        assert_eq!(get("sandbox.pass_env")["source"], "local");
        // an entry the launch drops (an IP alias) is not reported
        assert_eq!(
            get("proxy.allow_private_domains")["value"],
            serde_json::json!([])
        );
        // brief = false beats agents_md = true, as the resolver says
        assert_eq!(get("sandbox.agents_md")["value"], false);
        // a bool a preset moved is decided: set, attributed to the layer that chose it
        for (preset, key, want) in [
            ("strict", "proxy.forced", true),
            ("permissive", "sandbox.allow_tmp_exec", true),
            ("permissive", "gh_guard.enabled", false),
        ] {
            let u = loaded(&format!("[sandbox]\npreset = \"{preset}\"\n"));
            let v = key_json(
                crate::config::lookup_key(key).unwrap(),
                Some(&u),
                None,
                None,
                None,
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                (&v["value"], &v["source"], &v["set"], &v["preset"]),
                (
                    &serde_json::json!(want),
                    &serde_json::json!("user"),
                    &serde_json::json!(true),
                    &serde_json::json!(preset)
                ),
                "{preset} {key}: {v}"
            );
        }
        // scalars, tri-state bools and global-only lists are declined
        for k in [
            "proxy.upstream",
            "proxy.port",
            "sandbox.use_bubblewrap",
            "gh_guard.hosts",
            "gh_guard.allow_extensions",
        ] {
            let info = crate::config::lookup_key(k).unwrap();
            assert!(
                key_json(info, Some(&user), Some(&local), None, None)
                    .unwrap()
                    .is_none(),
                "{k}"
            );
        }
    }

    /// Every key's `explain` hint must work: a `cplt config set` line is one
    /// that `config set` accepts at the layer it names, and anything else is
    /// a key `config set` really refuses. `git_guard.allow_push` printed a
    /// plain `config set` line that `config set` then rejected.
    #[test]
    fn explain_hint_is_accepted_by_config_set_for_every_key() {
        use crate::config::{
            all_config_keys, append_value_in_doc, repo_key_target, set_repo_value_in_doc,
            set_value_in_doc, validate_global_document, validate_local_document,
        };
        // The writer `config set` picks: arrays always append (main.rs).
        let write = |doc: &mut toml_edit::DocumentMut, key: &ConfigKeyInfo, sample: &str| {
            if key.value_type.is_array() {
                append_value_in_doc(doc, key, sample)
            } else {
                set_value_in_doc(doc, key, sample)
            }
        };
        for key in all_config_keys() {
            let dotted = format!("{}.{}", key.section, key.key);
            let hint = set_hint(key);
            let sample = match (dotted.as_str(), key.value_type) {
                // Values whose shape is checked beyond their type.
                ("proxy.upstream", _) => "proxy.example.com:3128",
                ("shell.skip", _) => "goose",
                ("deny.env", _) => "MY_SECRET",
                ("gh_guard.hosts", _) => "example.ghe.com",
                ("gh_guard.allow_extensions", _) => "dash",
                (_, ConfigValueType::Bool) => "false",
                (_, ConfigValueType::U16 | ConfigValueType::U16Array) => "8080",
                (_, ConfigValueType::U64) => "1",
                (_, ConfigValueType::Str) if !key.default_display.is_empty() => key.default_display,
                _ => "/tmp",
            };
            let mut doc = toml_edit::DocumentMut::new();
            let Some(rest) = hint.strip_prefix("cplt config set ") else {
                assert!(
                    write(&mut doc, key, sample).is_err(),
                    "{dotted}: explain says config set cannot write it, but it can: {hint}"
                );
                continue;
            };
            let flag = rest
                .strip_suffix(&format!("{dotted} <value>"))
                .map(str::trim);
            match flag {
                Some("--repo") => {
                    let target = repo_key_target(key)
                        .unwrap_or_else(|| panic!("{dotted}: hint says --repo, repo refuses"));
                    set_repo_value_in_doc(&mut doc, key, target, sample, false)
                        .unwrap_or_else(|e| panic!("{dotted}: --repo set refused: {e}"));
                    crate::repo_config::parse_and_validate(&doc.to_string())
                        .unwrap_or_else(|e| panic!("{dotted}: .cplt.toml refused: {e}"));
                }
                Some(flag) => {
                    assert_eq!(
                        (!flag.is_empty()).then_some(flag),
                        crate::config::layer_only_flag(key),
                        "{dotted}: hint names a layer config set does not require: {hint}"
                    );
                    write(&mut doc, key, sample)
                        .unwrap_or_else(|e| panic!("{dotted}: config set refused: {e}"));
                    let valid = if flag == "--local" {
                        validate_local_document(&doc)
                    } else {
                        validate_global_document(&doc)
                    };
                    valid.unwrap_or_else(|e| panic!("{dotted}: {flag} config refused: {e}"));
                }
                None => panic!("{dotted}: unexpected hint shape: {hint}"),
            }
        }
    }

    #[test]
    fn get_config_value_returns_default_when_no_file() {
        let info = crate::config::lookup_key("sandbox.quiet").unwrap();
        let (val, layer) = get_config_value(info, None, None);
        assert_eq!(val, "false");
        assert_eq!(layer, ConfigLayer::Baseline);
    }

    #[test]
    fn get_config_value_returns_file_value() {
        let info = crate::config::lookup_key("sandbox.quiet").unwrap();
        let loaded = LoadedConfig {
            config: Config::parse("[sandbox]\nquiet = true\n").unwrap(),
            raw: "[sandbox]\nquiet = true\n".to_string(),
            path: std::path::PathBuf::from("/tmp/fake"),
        };
        let (val, layer) = get_config_value(info, Some(&loaded), None);
        assert_eq!(val, "true");
        assert_eq!(layer, ConfigLayer::Global);
    }

    #[test]
    fn get_config_value_returns_array_from_file() {
        let info = crate::config::lookup_key("allow.ports").unwrap();
        let raw = "[allow]\nports = [8080, 9090]\n";
        let loaded = LoadedConfig {
            config: Config::parse(raw).unwrap(),
            raw: raw.to_string(),
            path: std::path::PathBuf::from("/tmp/fake"),
        };
        let (val, layer) = get_config_value(info, Some(&loaded), None);
        assert_eq!(layer, ConfigLayer::Global);
        assert!(val.contains("8080"));
        assert!(val.contains("9090"));
    }

    #[test]
    fn get_config_value_renders_upstream_no_proxy_list() {
        // `config show` / `explain` render proxy.upstream_no_proxy as a plain
        // list of hostnames (no secrets to redact).
        let info = crate::config::lookup_key("proxy.upstream_no_proxy").unwrap();
        let raw = "[proxy]\nupstream_no_proxy = [\"internal.example.com\", \"corp.example\"]\n";
        let loaded = LoadedConfig {
            config: Config::parse(raw).unwrap(),
            raw: raw.to_string(),
            path: std::path::PathBuf::from("/tmp/fake"),
        };
        let (val, layer) = get_config_value(info, Some(&loaded), None);
        assert_eq!(layer, ConfigLayer::Global);
        assert!(val.contains("internal.example.com"), "got: {val}");
        assert!(val.contains("corp.example"), "got: {val}");
    }

    /// `config show` is the screen an operator reads to check whether their
    /// machine is enforcing, so a wrong answer here is the worst kind. #410:
    /// both guards have defaulted ON since #335 while this screen printed
    /// `false`, because it carried its own `unwrap_or(false)` instead of the
    /// preset baseline the resolver uses. Pin every guard line against the
    /// real resolver, under every preset, so the two cannot drift again.
    #[test]
    fn guard_lines_match_the_resolved_policy() {
        for toml in [
            "",
            "[sandbox]\npreset = \"standard\"\n",
            "[sandbox]\npreset = \"strict\"\n",
            "[sandbox]\npreset = \"permissive\"\n",
            "[sandbox]\npreset = \"full-trust\"\n",
            // Deprecated spellings: the registry folds them into `enabled`.
            "[sandbox]\ngh_proxy = true\ngit_push_prevention = true\n",
            // Explicit values must still win over the baseline.
            "[gh_guard]\nenabled = false\nmode = \"warn\"\n\n[git_guard]\nenabled = false\nmode = \"audit\"\n",
        ] {
            let c = Config::parse(toml).unwrap();
            let r = c.merge(CliFlags::default()).unwrap();
            let lines = guard_lines(&c, None);
            let gh = section(&lines, "[gh_guard]");
            let git = section(&lines, "[git_guard]");

            for (key, shown, resolved) in [
                (
                    "gh_guard.enabled",
                    &gh["enabled"],
                    r.gh_guard.enabled.to_string(),
                ),
                ("gh_guard.mode", &gh["mode"], r.gh_guard.mode.to_string()),
                (
                    "gh_guard.scope_check",
                    &gh["scope_check"],
                    r.gh_guard.scope_check.to_string(),
                ),
                (
                    "gh_guard.block_auth_token",
                    &gh["block_auth_token"],
                    r.gh_guard.block_auth_token.to_string(),
                ),
                (
                    "gh_guard.inject_token",
                    &gh["inject_token"],
                    r.gh_guard.inject_token.to_string(),
                ),
                (
                    "gh_guard.unknown_command",
                    &gh["unknown_command"],
                    r.gh_guard.unknown_command.to_string(),
                ),
                (
                    "gh_guard.allow_api_write",
                    &gh["allow_api_write"],
                    r.gh_guard.allow_api_write.to_string(),
                ),
                (
                    "gh_guard.allow_pr_merge",
                    &gh["allow_pr_merge"],
                    r.gh_guard.allow_pr_merge.to_string(),
                ),
                (
                    "git_guard.enabled",
                    &git["enabled"],
                    r.git_guard.enabled.to_string(),
                ),
                ("git_guard.mode", &git["mode"], r.git_guard.mode.to_string()),
                (
                    "git_guard.prevent_push",
                    &git["prevent_push"],
                    r.git_guard.prevent_push.to_string(),
                ),
                (
                    "git_guard.prevent_force_push",
                    &git["prevent_force_push"],
                    r.git_guard.prevent_force_push.to_string(),
                ),
                (
                    "git_guard.protect_default_branch_only",
                    &git["protect_default_branch_only"],
                    r.git_guard.protect_default_branch_only.to_string(),
                ),
            ] {
                assert_eq!(
                    *shown, resolved,
                    "{key}: `config show` says {shown}, the resolver enforces {resolved} \
                     (config: {toml:?})"
                );
            }
        }
    }

    /// The literal the #410 report named: an empty user config enforces both
    /// guards, so the screen must say `true`, marked as coming from the default.
    #[test]
    fn empty_config_shows_both_guards_enabled_by_default() {
        let lines = guard_lines(&Config::default(), None);
        assert!(
            lines.contains(&"    enabled               = true (default)".to_string()),
            "expected an enabled=true (default) line in {lines:#?}"
        );
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.trim_start().starts_with("enabled "))
                .count(),
            2,
            "both guard sections must render an `enabled` line"
        );
    }

    /// A deprecated spelling is a value from the file, not a default: it turns
    /// the guard on, so the line must not be annotated `(default)`.
    #[test]
    fn deprecated_spellings_are_not_labelled_default() {
        let c = Config::parse("[sandbox]\ngh_proxy = true\ngit_push_prevention = true\n").unwrap();
        let lines = guard_lines(&c, None);
        for l in lines
            .iter()
            .filter(|l| l.trim_start().starts_with("enabled "))
        {
            assert_eq!(l.trim(), "enabled               = true", "line: {l:?}");
        }
    }

    /// `key = value` pairs of one rendered guard section, `(default)` stripped.
    fn section(lines: &[String], header: &str) -> std::collections::HashMap<String, String> {
        lines
            .iter()
            .skip_while(|l| l.trim() != header)
            .skip(1)
            .take_while(|l| l.contains('='))
            .map(|l| {
                let (k, v) = l.split_once('=').unwrap();
                (
                    k.trim().to_string(),
                    v.replace("(default)", "").trim().to_string(),
                )
            })
            .collect()
    }

    #[test]
    fn get_config_value_reflects_active_preset_baseline() {
        use super::super::registry::lookup_key;

        let loaded_from = |raw: &str| LoadedConfig {
            config: Config::parse(raw).unwrap(),
            raw: raw.to_string(),
            path: std::path::PathBuf::from("/tmp/config.toml"),
        };

        let strict = loaded_from("[sandbox]\npreset = \"strict\"\n");
        let full_trust = loaded_from("[sandbox]\npreset = \"full-trust\"\n");
        let explicit_false =
            loaded_from("[sandbox]\npreset = \"strict\"\n[proxy]\nforced = false\n");

        let proxy_forced = lookup_key("proxy.forced").unwrap();
        let allow_docker = lookup_key("sandbox.allow_docker").unwrap();
        let gh_enabled = lookup_key("gh_guard.enabled").unwrap();

        assert_eq!(
            get_config_value(proxy_forced, Some(&strict), None),
            ("true".to_string(), ConfigLayer::Baseline)
        );
        assert_eq!(
            get_config_value(proxy_forced, Some(&explicit_false), None),
            ("false".to_string(), ConfigLayer::Global)
        );
        assert_eq!(
            get_config_value(allow_docker, Some(&full_trust), None),
            ("true".to_string(), ConfigLayer::Baseline)
        );
        assert_eq!(
            get_config_value(gh_enabled, Some(&full_trust), None),
            ("false".to_string(), ConfigLayer::Baseline)
        );
        // Local preset overrides global preset.
        assert_eq!(
            get_config_value(proxy_forced, Some(&strict), Some(&full_trust)),
            ("false".to_string(), ConfigLayer::Baseline)
        );

        // Legacy guard aliases beat preset baseline, modern keys win within a
        // file, and local values win over global values.
        let git_enabled = lookup_key("git_guard.enabled").unwrap();
        let permissive_with_legacy = loaded_from(
            "[sandbox]\npreset = \"permissive\"\ngh_proxy = true\ngit_push_prevention = true\n",
        );
        assert_eq!(
            get_config_value(gh_enabled, Some(&permissive_with_legacy), None),
            ("true".to_string(), ConfigLayer::Global)
        );
        assert_eq!(
            get_config_value(git_enabled, Some(&permissive_with_legacy), None),
            ("true".to_string(), ConfigLayer::Global)
        );

        let modern_beats_legacy = loaded_from(
            "[sandbox]\ngh_proxy = true\ngit_push_prevention = true\n\
             [gh_guard]\nenabled = false\n\
             [git_guard]\nenabled = false\n",
        );
        assert_eq!(
            get_config_value(gh_enabled, Some(&modern_beats_legacy), None),
            ("false".to_string(), ConfigLayer::Global)
        );
        assert_eq!(
            get_config_value(git_enabled, Some(&modern_beats_legacy), None),
            ("false".to_string(), ConfigLayer::Global)
        );

        let local_legacy = loaded_from("[sandbox]\ngh_proxy = true\ngit_push_prevention = true\n");
        let global_modern_off =
            loaded_from("[gh_guard]\nenabled = false\n[git_guard]\nenabled = false\n");
        assert_eq!(
            get_config_value(gh_enabled, Some(&global_modern_off), Some(&local_legacy)),
            ("true".to_string(), ConfigLayer::Local)
        );
        assert_eq!(
            get_config_value(git_enabled, Some(&global_modern_off), Some(&local_legacy)),
            ("true".to_string(), ConfigLayer::Local)
        );
    }
}
