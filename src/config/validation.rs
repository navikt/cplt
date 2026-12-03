//! Unknown-key detection and typo suggestions.
//!
//! Valid key names are **derived from the serde structs** (via [`serde_ignored`])
//! rather than hand-maintained string arrays: any key that does not map to a
//! `Config` struct field is reported as unknown. Adding a new config option
//! therefore only requires touching the struct definition — typos of it are
//! flagged automatically, with no parallel list to keep in sync.
//!
//! Runtime loading stays forward-compatible: unknown keys are ignored (not a
//! hard error) so configs can be shared across cplt versions, but they are
//! surfaced as a warning at load time and as diagnostics in `cplt config validate`.

use super::registry::CONFIG_KEYS;
use super::types::{Config, Preset};

/// Refuse a `gh_guard.hosts` entry that is not a bare hostname.
///
/// The host is compared against remote URLs and `--hostname`, passed to `gh`
/// and to git's credential config: a scheme, path, port, wildcard or space
/// would match nothing, or something other than what the user wrote.
pub fn validate_gh_host(host: &str) -> Result<(), super::error::ConfigError> {
    let bare = !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if bare {
        return Ok(());
    }
    Err(super::error::ConfigError::Validation(format!(
        "gh_guard.hosts entry '{host}' is not a bare hostname. Give the host alone, \
         with no scheme, path, port, wildcard or whitespace, e.g. \
         `example.ghe.com` for `https://example.ghe.com/owner/repo`"
    )))
}

/// Refuse a `gh_guard.allow_extensions` entry that is not an extension name.
/// It is matched exactly against the word after `gh`, so a built-in or alias
/// of one would never reach the extension, and `co` is a user alias.
pub fn validate_gh_extension(name: &str) -> Result<(), super::error::ConfigError> {
    let plain = !name.is_empty()
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !plain {
        return Err(super::error::ConfigError::Validation(format!(
            "gh_guard.allow_extensions entry '{name}' is not an extension name. Give the \
             word you type after `gh`, e.g. `dash` for `gh dash` (from gh-dash)"
        )));
    }
    if name == "co" || crate::gh_proxy::is_gh_builtin(name) {
        return Err(super::error::ConfigError::Validation(format!(
            "gh_guard.allow_extensions entry '{name}' is a gh built-in command or alias, \
             not an extension. Built-ins are decided by the guard's policy table"
        )));
    }
    Ok(())
}

/// Refuse a `gh_guard.hosts` list that names no host or an invalid one. An
/// empty list would read as "unset" downstream and quietly mean github.com.
pub fn validate_gh_hosts(hosts: &[String]) -> Result<(), super::error::ConfigError> {
    if hosts.is_empty() {
        return Err(super::error::ConfigError::Validation(
            "gh_guard.hosts is empty. Name at least one host, or unset the key \
             for the default [\"github.com\"]"
                .to_string(),
        ));
    }
    hosts.iter().try_for_each(|h| validate_gh_host(h))
}

// ── Config validation (unknown key detection) ────────────────────────

/// Top-level scalar keys that are valid but not TOML sections.
const TOP_LEVEL_SCALARS: &[&str] = &["config_version"];

/// Deserialize a user `Config` from TOML while collecting the dotted paths of
/// any keys that do not correspond to a struct field (unknown/misspelled keys).
///
/// This is the single source of truth for "is this key known?": validity is
/// derived from the `#[derive(Deserialize)]` structs, so there is no key list
/// to keep in sync. Unknown keys are collected, **not** rejected — callers
/// decide whether to warn (forward-compatible load) or error (`config validate`).
pub(super) fn deserialize_collecting_unknowns(
    toml_text: &str,
) -> Result<(Config, Vec<String>), toml::de::Error> {
    let de = toml::Deserializer::parse(toml_text)?;
    let mut ignored = Vec::new();
    let config = serde_ignored::deserialize(de, |path| {
        ignored.push(path.to_string());
    })?;
    Ok((config, ignored))
}

/// The distinct `[section]` names known to the config, derived from the registry.
fn known_sections() -> Vec<&'static str> {
    let mut sections = Vec::new();
    for info in CONFIG_KEYS {
        if !sections.contains(&info.section) {
            sections.push(info.section);
        }
    }
    sections
}

/// Valid keys within a given section, derived from the registry.
fn section_keys(section: &str) -> Vec<&'static str> {
    CONFIG_KEYS
        .iter()
        .filter(|info| info.section == section)
        .map(|info| info.key)
        .collect()
}

/// Valid top-level keys (section names plus top-level scalars like `config_version`).
fn top_level_keys() -> Vec<&'static str> {
    let mut keys = known_sections();
    keys.extend_from_slice(TOP_LEVEL_SCALARS);
    keys
}

/// Build a human-readable message for an unknown key path (e.g. `sandbox.inherit_evn`),
/// including a "did you mean 'x'?" suggestion derived from the registry.
///
/// Candidate keys for the suggestion come from `CONFIG_KEYS`, so suggestions
/// automatically cover any option present in the registry.
pub(super) fn describe_unknown_key(path: &str) -> String {
    // A section that was removed, rather than mistyped, gets the removal
    // message: "unknown key" would leave someone who once set it none the
    // wiser about why it stopped existing, or what actually works.
    let section = path.split('.').next().unwrap_or(path);
    if let Some(message) = super::registry::removed_section(section) {
        return message.to_string();
    }
    // Split off the LAST segment: everything before it is the enclosing table
    // path. Nested tables exist ([proxy.subscriptions], [[git_guard.allow_push]]),
    // and splitting on the FIRST dot would report `proxy.subscriptions.allow` as
    // key `subscriptions.allow` in [proxy] — missing the scoping diagnosis below
    // and suggesting typo candidates from the wrong section.
    if let Some((section, key)) = path.rsplit_once('.') {
        // A section name showing up as a key inside another section is a dotted
        // key written below the wrong header: TOML scopes `allow.read = [...]`
        // under the preceding `[git_guard]` header as `git_guard.allow.read`,
        // so the grant is silently dropped (#228). Same under a nested header.
        if known_sections().contains(&key) {
            let example = section_keys(key).first().copied().unwrap_or("x");
            // Repeating the section name under its own header (`[allow]` +
            // `allow.read = ...`) needs the opposite advice: drop the prefix.
            if section == key {
                return format!(
                    "unknown key '{key}' in [{section}]: the [{section}] header already \
                     scopes its keys, so '{key}.{example} = ...' reads as \
                     '{section}.{key}.{example}', which is not applied — drop the \
                     '{key}.' prefix and write '{example} = ...'"
                );
            }
            return format!(
                "unknown key '{key}' in [{section}]: '{key}' is a top-level section; TOML \
                 scopes '{key}.{example} = ...' written under [{section}] as \
                 '{section}.{key}.{example}', which is not applied — move it under its \
                 own [{key}] header, or above the first [section] header"
            );
        }
        // Same silent drop, scalar flavour: `config_version = 1` written below
        // any header binds as `<section>.config_version` and is discarded.
        if TOP_LEVEL_SCALARS.contains(&key) {
            return format!(
                "unknown key '{key}' in [{section}]: '{key}' is a top-level key; written \
                 under [{section}] it reads as '{section}.{key}' and is not applied — \
                 move it above the first [section] header"
            );
        }
        // Exclude the reported key itself from the suggestion candidates. The
        // candidates come from CONFIG_KEYS (a superset that includes repo-only
        // keys like `deny.env`), so a key that is valid in the registry but not
        // on the user-config struct would otherwise suggest itself
        // ("did you mean 'env'?"), which is nonsense.
        let candidates: Vec<&str> = section_keys(section)
            .into_iter()
            .filter(|c| *c != key)
            .collect();
        let hint = suggest_key(key, &candidates)
            .map(|s| format!(" (did you mean '{s}'?)"))
            .unwrap_or_default();
        format!("unknown key '{key}' in [{section}]{hint}")
    } else {
        let candidates: Vec<&str> = top_level_keys()
            .into_iter()
            .filter(|c| *c != path)
            .collect();
        let hint = suggest_key(path, &candidates)
            .map(|s| format!(" (did you mean '{s}'?)"))
            .unwrap_or_default();
        format!("unknown top-level key '{path}'{hint}")
    }
}

/// A single validation diagnostic.
#[derive(Debug)]
pub struct ConfigDiagnostic {
    pub level: DiagnosticLevel,
    pub message: String,
}

#[derive(Debug, PartialEq)]
#[non_exhaustive]
pub enum DiagnosticLevel {
    Error,
    Warning,
}

impl std::fmt::Display for ConfigDiagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let prefix = match self.level {
            DiagnosticLevel::Error => "error",
            DiagnosticLevel::Warning => "warning",
        };
        write!(f, "{prefix}: {}", self.message)
    }
}

/// `allow.read`/`allow.write` entries in `table` that the launch would
/// refuse under `sandbox.strict_macos_reads` (on in `table`, or `strict_elsewhere`
/// when another layer turns it on). Checked at write and validate time, so a
/// grant the next launch refuses is never accepted silently (#306).
pub fn strict_cache_grant_refusals(table: &toml::Table, strict_elsewhere: bool) -> Vec<String> {
    let strict = strict_elsewhere
        || table
            .get("sandbox")
            .and_then(|s| s.get("strict_macos_reads"))
            .and_then(toml::Value::as_bool)
            .unwrap_or(false);
    let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from) else {
        return Vec::new();
    };
    if !strict {
        return Vec::new();
    }
    let allow = table.get("allow");
    ["read", "write"]
        .into_iter()
        .filter_map(|k| allow.and_then(|a| a.get(k)).and_then(toml::Value::as_array))
        .flatten()
        .filter_map(toml::Value::as_str)
        .filter_map(|v| {
            let p = super::path::expand_tilde(v);
            let p = super::path::canonicalize_strict(&p).unwrap_or(p);
            crate::sandbox::strict_cache_refusal(&home, &p)
        })
        .collect()
}

/// Validate a TOML config string for unknown keys and dangerous settings.
///
/// This is stricter than runtime loading — runtime silently ignores unknown keys
/// for forward compatibility, but `config validate` reports them so typos like
/// `inherit_evn = true` don't silently fail.
pub fn validate_config(toml_text: &str) -> Vec<ConfigDiagnostic> {
    let mut diagnostics = Vec::new();

    // First check: is it valid TOML at all?
    let table: toml::Table = match toml_text.parse() {
        Ok(t) => t,
        Err(e) => {
            diagnostics.push(ConfigDiagnostic {
                level: DiagnosticLevel::Error,
                message: format!("invalid TOML syntax: {e}"),
            });
            return diagnostics;
        }
    };

    // Structural check: a known section must be a table, not a scalar.
    // This gives a clearer message than the raw serde type error below.
    for section in known_sections() {
        if let Some(value) = table.get(section)
            && !value.is_table()
        {
            diagnostics.push(ConfigDiagnostic {
                level: DiagnosticLevel::Error,
                message: format!(
                    "[{section}] must be a table, not a {}",
                    value_type_name(value)
                ),
            });
        }
    }

    // Unknown/misspelled keys and type errors: derive validity from the structs
    // via serde_ignored. Unknown keys are collected (not fatal); a type error
    // aborts deserialization and is reported as such.
    match deserialize_collecting_unknowns(toml_text) {
        Ok((_config, unknown_keys)) => {
            for path in unknown_keys {
                diagnostics.push(ConfigDiagnostic {
                    level: DiagnosticLevel::Error,
                    message: describe_unknown_key(&path),
                });
            }
        }
        Err(e) => {
            // A section-as-scalar error is already reported above with a nicer
            // message — don't double-report it as a generic type error.
            if diagnostics
                .iter()
                .all(|d| d.level != DiagnosticLevel::Error)
            {
                diagnostics.push(ConfigDiagnostic {
                    level: DiagnosticLevel::Error,
                    message: format!("type error: {e}"),
                });
            }
        }
    }

    for message in strict_cache_grant_refusals(&table, false) {
        diagnostics.push(ConfigDiagnostic {
            level: DiagnosticLevel::Error,
            message,
        });
    }

    // Warn about dangerous settings
    if let Some(sandbox) = table.get("sandbox").and_then(|v| v.as_table()) {
        // A preset is dangerous when its baseline enables any of the guarded
        // toggles — `permissive` and `full-trust` do, `strict`/`standard` do
        // not. Derive the enabled toggles from `Preset::baseline()` (via
        // `enabled_dangerous_names`) so this warning names exactly what the
        // preset turns on and cannot drift from the preset definitions.
        if let Some(preset_str) = sandbox.get("preset").and_then(toml::Value::as_str)
            && let Some(preset) = Preset::from_name(preset_str)
        {
            let enabled = preset.enabled_dangerous_names();
            if !enabled.is_empty() {
                diagnostics.push(ConfigDiagnostic {
                    level: DiagnosticLevel::Warning,
                    message: format!(
                        "sandbox.preset = \"{preset}\": enables {} (DANGEROUS)",
                        enabled.join(", ")
                    ),
                });
            }
        }
        if sandbox.get("inherit_env").and_then(toml::Value::as_bool) == Some(true) {
            diagnostics.push(ConfigDiagnostic {
                level: DiagnosticLevel::Warning,
                message: "sandbox.inherit_env = true: all env vars will be exposed (DANGEROUS)"
                    .to_string(),
            });
        }
        if sandbox.get("allow_tmp_exec").and_then(toml::Value::as_bool) == Some(true) {
            diagnostics.push(ConfigDiagnostic {
                level: DiagnosticLevel::Warning,
                message: "sandbox.allow_tmp_exec = true: exec from temp dirs enabled (DANGEROUS)"
                    .to_string(),
            });
        }
        if sandbox
            .get("allow_cache_exec_any")
            .and_then(toml::Value::as_bool)
            == Some(true)
        {
            diagnostics.push(ConfigDiagnostic {
                level: DiagnosticLevel::Warning,
                message: "sandbox.allow_cache_exec_any = true: exec from all ~/Library/Caches enabled (DANGEROUS)"
                    .to_string(),
            });
        }
        if sandbox
            .get("allow_gpg_signing")
            .and_then(toml::Value::as_bool)
            == Some(true)
        {
            diagnostics.push(ConfigDiagnostic {
                level: DiagnosticLevel::Warning,
                message: "sandbox.allow_gpg_signing = true exposes the GPG agent socket, which makes signing requests possible (DANGEROUS)"
                    .to_string(),
            });
        }
        if sandbox
            .get("allow_build_credentials")
            .and_then(toml::Value::as_bool)
            == Some(true)
        {
            diagnostics.push(ConfigDiagnostic {
                level: DiagnosticLevel::Warning,
                message: "sandbox.allow_build_credentials = true lets the agent read every registry token in ~/.npmrc, ~/.gradle/gradle.properties and ~/.m2/settings.xml (DANGEROUS)"
                    .to_string(),
            });
        }
        if sandbox.get("allow_docker").and_then(toml::Value::as_bool) == Some(true) {
            diagnostics.push(ConfigDiagnostic {
                level: DiagnosticLevel::Warning,
                message: "sandbox.allow_docker = true exposes the Docker socket, and container mounts bypass the sandbox (DANGEROUS)"
                    .to_string(),
            });
        }
        if sandbox
            .get("allow_rootless_docker")
            .and_then(toml::Value::as_bool)
            == Some(true)
        {
            diagnostics.push(ConfigDiagnostic {
                level: DiagnosticLevel::Warning,
                message: "sandbox.allow_rootless_docker = true exposes the rootless Docker/Podman sockets; a container runs as you and its mounts bypass the sandbox (DANGEROUS)"
                    .to_string(),
            });
        }
        if sandbox
            .get("allow_lifecycle_scripts")
            .and_then(toml::Value::as_bool)
            == Some(true)
        {
            diagnostics.push(ConfigDiagnostic {
                level: DiagnosticLevel::Warning,
                message: "sandbox.allow_lifecycle_scripts = true lets npm/yarn/pnpm lifecycle scripts run (DANGEROUS)"
                    .to_string(),
            });
        }
        if sandbox
            .get("allow_copilot_host_persistence")
            .and_then(toml::Value::as_bool)
            == Some(true)
        {
            diagnostics.push(ConfigDiagnostic {
                level: DiagnosticLevel::Warning,
                message: "sandbox.allow_copilot_host_persistence = true lets the agent write Copilot custom agents and saved tool approvals that later host sessions load (DANGEROUS)"
                    .to_string(),
            });
        }
        if sandbox.get("allow_browser").and_then(toml::Value::as_bool) == Some(true) {
            diagnostics.push(ConfigDiagnostic {
                level: DiagnosticLevel::Warning,
                message: "sandbox.allow_browser = true lets the agent launch applications outside the sandbox via Launch Services (DANGEROUS)"
                    .to_string(),
            });
        }
    }

    if let Some(gh_guard) = table.get("gh_guard").and_then(|v| v.as_table()) {
        if gh_guard
            .get("allow_extensions")
            .and_then(toml::Value::as_array)
            .is_some_and(|a| !a.is_empty())
        {
            diagnostics.push(ConfigDiagnostic {
                level: DiagnosticLevel::Warning,
                message: "gh_guard.allow_extensions lets the listed gh extensions run with the gh token, unchecked by the guard (DANGEROUS)"
                    .to_string(),
            });
        }
        if gh_guard.get("inject_token").and_then(toml::Value::as_bool) == Some(true) {
            diagnostics.push(ConfigDiagnostic {
                level: DiagnosticLevel::Warning,
                message: "gh_guard.inject_token = true injects GH_TOKEN into the agent environment on Linux (DANGEROUS); no effect on macOS"
                    .to_string(),
            });
        }
        if gh_guard
            .get("allow_api_write")
            .and_then(toml::Value::as_bool)
            == Some(true)
        {
            diagnostics.push(ConfigDiagnostic {
                level: DiagnosticLevel::Warning,
                message: "gh_guard.allow_api_write = true allows 'gh api' write requests in the current repo (DANGEROUS)"
                    .to_string(),
            });
        }
        if gh_guard
            .get("allow_pr_merge")
            .and_then(toml::Value::as_bool)
            == Some(true)
        {
            diagnostics.push(ConfigDiagnostic {
                level: DiagnosticLevel::Warning,
                message: "gh_guard.allow_pr_merge = true allows 'gh pr merge' on protected branches (DANGEROUS)"
                    .to_string(),
            });
        }
    }

    if let Some(allow_push) = table
        .get("git_guard")
        .and_then(|v| v.as_table())
        .and_then(|t| t.get("allow_push"))
        .and_then(toml::Value::as_array)
        && !allow_push.is_empty()
    {
        diagnostics.push(ConfigDiagnostic {
            level: DiagnosticLevel::Warning,
            message: "git_guard.allow_push defines push exceptions that let the agent push from inside the sandbox (DANGEROUS)"
                .to_string(),
        });
    }

    if let Some(exec) = table
        .get("allow")
        .and_then(|v| v.as_table())
        .and_then(|t| t.get("exec"))
        .and_then(toml::Value::as_array)
        && !exec.is_empty()
    {
        diagnostics.push(ConfigDiagnostic {
            level: DiagnosticLevel::Warning,
            message: "allow.exec grants the agent execute rights outside the default tool dirs (DANGEROUS)"
                .to_string(),
        });
    }

    diagnostics
}

/// Suggest the closest valid key using simple edit distance.
pub(super) fn suggest_key<'a>(input: &str, valid: &[&'a str]) -> Option<&'a str> {
    let input_lower = input.to_lowercase();
    valid
        .iter()
        .filter_map(|&candidate| {
            let dist = edit_distance(&input_lower, candidate);
            // Only suggest if reasonably close (at most 3 edits and less than half the key length)
            if dist <= 3 && dist < candidate.len() / 2 + 1 {
                Some((candidate, dist))
            } else {
                None
            }
        })
        .min_by_key(|(_, d)| *d)
        .map(|(s, _)| s)
}

/// Simple Levenshtein edit distance.
fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut matrix = vec![vec![0usize; b.len() + 1]; a.len() + 1];

    for (i, row) in matrix.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, val) in matrix[0].iter_mut().enumerate() {
        *val = j;
    }
    for (i, a_char) in a.iter().enumerate() {
        for (j, b_char) in b.iter().enumerate() {
            let cost = usize::from(a_char != b_char);
            matrix[i + 1][j + 1] = (matrix[i][j + 1] + 1)
                .min(matrix[i + 1][j] + 1)
                .min(matrix[i][j] + cost);
        }
    }
    matrix[a.len()][b.len()]
}

fn value_type_name(v: &toml::Value) -> &'static str {
    match v {
        toml::Value::String(_) => "string",
        toml::Value::Integer(_) => "integer",
        toml::Value::Float(_) => "float",
        toml::Value::Boolean(_) => "boolean",
        toml::Value::Datetime(_) => "datetime",
        toml::Value::Array(_) => "array",
        toml::Value::Table(_) => "table",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::path::default_config_contents;

    #[test]
    fn gh_extension_names_refuse_builtins_and_junk() {
        for ok in ["dash", "copilot-x", "my_ext.v2", "stack"] {
            assert!(validate_gh_extension(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-x", "a b", "a/b", "pr", "cs", "co", "help", "ext"] {
            assert!(validate_gh_extension(bad).is_err(), "{bad}");
        }
        let key = crate::config::lookup_key("gh_guard.allow_extensions").unwrap();
        let mut doc = toml_edit::DocumentMut::new();
        assert!(crate::config::append_value_in_doc(&mut doc, key, "pr").is_err());
        assert!(crate::config::append_value_in_doc(&mut doc, key, "dash").is_ok());
    }

    #[test]
    fn gh_hosts_accept_bare_hostnames_only() {
        for ok in [
            "github.com",
            "example.ghe.com",
            "GHES.Corp.example",
            "a-b.example",
        ] {
            assert!(validate_gh_host(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "https://example.ghe.com",
            "example.ghe.com/owner",
            "example.ghe.com:443",
            "*.ghe.com",
            "example .ghe.com",
            " example.ghe.com",
            "example..com",
            "-x.example",
            "git@example.ghe.com",
        ] {
            let err = validate_gh_host(bad).unwrap_err().to_string();
            assert!(err.contains("not a bare hostname"), "{bad}: {err}");
        }
        assert!(
            validate_gh_hosts(&[]).is_err(),
            "an empty list would mean github.com"
        );
    }

    /// The same refusal reaches `cplt config set`, both the plain and the
    /// `--append` writer.
    #[test]
    fn config_set_refuses_a_bad_gh_host() {
        let key = crate::config::lookup_key("gh_guard.hosts").unwrap();
        let mut doc = toml_edit::DocumentMut::new();
        assert!(crate::config::set_value_in_doc(&mut doc, key, "https://x.ghe.com").is_err());
        assert!(crate::config::append_value_in_doc(&mut doc, key, "x.ghe.com:443").is_err());
        crate::config::set_value_in_doc(&mut doc, key, "github.com,x.ghe.com").unwrap();
        assert!(
            doc.to_string()
                .contains(r#"hosts = ["github.com", "x.ghe.com"]"#),
            "{doc}"
        );
    }

    #[test]
    fn validate_valid_config_no_diagnostics() {
        let toml = r#"
[proxy]
enabled = true
port = 9090

[allow]
read = ["/opt/homebrew"]
ports = [8080]

[deny]
paths = ["~/.config/gcloud"]

[sandbox]
validate = true
quiet = false
"#;
        let diagnostics = validate_config(toml);
        assert!(
            diagnostics.is_empty(),
            "valid config should have no diagnostics: {diagnostics:?}"
        );
    }

    #[test]
    fn validate_empty_config_no_diagnostics() {
        let diagnostics = validate_config("");
        assert!(diagnostics.is_empty());
    }

    #[test]
    fn validate_detects_unknown_top_level_section() {
        let toml = "[proxxy]\nenabled = true\n";
        let diagnostics = validate_config(toml);
        assert!(
            diagnostics.iter().any(|d| {
                d.level == DiagnosticLevel::Error
                    && d.message.contains("unknown top-level key 'proxxy'")
            }),
            "should detect unknown top-level key: {diagnostics:?}"
        );
    }

    #[test]
    fn validate_suggests_similar_section() {
        let toml = "[sandox]\nquiet = true\n";
        let diagnostics = validate_config(toml);
        let msg = diagnostics
            .iter()
            .find(|d| d.message.contains("sandox"))
            .unwrap();
        assert!(
            msg.message.contains("did you mean 'sandbox'?"),
            "should suggest: {}",
            msg.message
        );
    }

    #[test]
    fn validate_detects_unknown_key_in_section() {
        let toml = "[sandbox]\ninherit_evn = true\n";
        let diagnostics = validate_config(toml);
        assert!(
            diagnostics.iter().any(|d| {
                d.level == DiagnosticLevel::Error && d.message.contains("unknown key 'inherit_evn'")
            }),
            "should detect typo: {diagnostics:?}"
        );
    }

    #[test]
    fn validate_suggests_similar_key() {
        let toml = "[sandbox]\ninherit_evn = true\n";
        let diagnostics = validate_config(toml);
        let msg = diagnostics
            .iter()
            .find(|d| d.message.contains("inherit_evn"))
            .unwrap();
        assert!(
            msg.message.contains("did you mean 'inherit_env'?"),
            "should suggest: {}",
            msg.message
        );
    }

    #[test]
    fn validate_detects_invalid_toml_syntax() {
        let toml = "[sandbox\nquiet = true\n";
        let diagnostics = validate_config(toml);
        assert!(diagnostics.iter().any(|d| {
            d.level == DiagnosticLevel::Error && d.message.contains("invalid TOML syntax")
        }));
    }

    #[test]
    fn validate_warns_about_dangerous_inherit_env() {
        let toml = "[sandbox]\ninherit_env = true\n";
        let diagnostics = validate_config(toml);
        assert!(
            diagnostics.iter().any(|d| {
                d.level == DiagnosticLevel::Warning && d.message.contains("DANGEROUS")
            }),
            "should warn about dangerous: {diagnostics:?}"
        );
    }

    #[test]
    fn validate_warns_about_dangerous_tmp_exec() {
        let toml = "[sandbox]\nallow_tmp_exec = true\n";
        let diagnostics = validate_config(toml);
        assert!(
            diagnostics.iter().any(|d| {
                d.level == DiagnosticLevel::Warning && d.message.contains("DANGEROUS")
            })
        );
    }

    #[test]
    fn validate_warns_about_build_credentials() {
        let diagnostics = validate_config("[sandbox]\nallow_build_credentials = true\n");
        assert!(diagnostics.iter().any(|d| {
            d.level == DiagnosticLevel::Warning
                && d.message.contains("allow_build_credentials")
                && d.message.contains("DANGEROUS")
        }));
        assert!(validate_config("[sandbox]\nallow_build_credentials = false\n").is_empty());
    }

    #[test]
    fn validate_warns_about_dangerous_preset_permissive() {
        let toml = "[sandbox]\npreset = \"permissive\"\n";
        let diagnostics = validate_config(toml);
        let warning = diagnostics
            .iter()
            .find(|d| d.level == DiagnosticLevel::Warning && d.message.contains("preset"))
            .unwrap_or_else(|| panic!("should warn about permissive preset: {diagnostics:?}"));
        assert!(warning.message.contains("DANGEROUS"), "{}", warning.message);
        // Names exactly the toggles permissive enables (and none it doesn't).
        assert!(warning.message.contains("tmp-exec"), "{}", warning.message);
        assert!(
            warning.message.contains("localhost-any"),
            "{}",
            warning.message
        );
        assert!(
            warning.message.contains("lifecycle-scripts"),
            "{}",
            warning.message
        );
        assert!(!warning.message.contains("docker"), "{}", warning.message);
        assert!(
            !warning.message.contains("env-files"),
            "{}",
            warning.message
        );
    }

    #[test]
    fn validate_warns_about_dangerous_preset_full_trust() {
        let toml = "[sandbox]\npreset = \"full-trust\"\n";
        let diagnostics = validate_config(toml);
        let warning = diagnostics
            .iter()
            .find(|d| d.level == DiagnosticLevel::Warning && d.message.contains("preset"))
            .unwrap_or_else(|| panic!("should warn about full-trust preset: {diagnostics:?}"));
        assert!(warning.message.contains("DANGEROUS"), "{}", warning.message);
        // full-trust enables all five toggles, including docker + env-files.
        for name in [
            "tmp-exec",
            "localhost-any",
            "lifecycle-scripts",
            "docker",
            "env-files",
        ] {
            assert!(warning.message.contains(name), "{}", warning.message);
        }
    }

    #[test]
    fn validate_no_warning_for_safe_presets() {
        for preset in ["strict", "standard"] {
            let toml = format!("[sandbox]\npreset = \"{preset}\"\n");
            let diagnostics = validate_config(&toml);
            assert!(
                !diagnostics
                    .iter()
                    .any(|d| d.level == DiagnosticLevel::Warning),
                "preset={preset} should not warn: {diagnostics:?}"
            );
        }
    }

    #[test]
    fn validate_no_warning_for_safe_settings() {
        let toml = "[sandbox]\nquiet = true\nscratch_dir = true\n";
        let diagnostics = validate_config(toml);
        assert!(
            diagnostics.is_empty(),
            "safe settings should have no diagnostics: {diagnostics:?}"
        );
    }

    #[test]
    fn validate_detects_type_error() {
        let toml = "[proxy]\nport = \"not a number\"\n";
        let diagnostics = validate_config(toml);
        assert!(
            diagnostics
                .iter()
                .any(|d| { d.level == DiagnosticLevel::Error && d.message.contains("type error") }),
            "should catch type errors: {diagnostics:?}"
        );
    }

    #[test]
    fn validate_detects_section_used_as_scalar() {
        let toml = "proxy = true\n";
        let diagnostics = validate_config(toml);
        assert!(
            diagnostics.iter().any(|d| {
                d.level == DiagnosticLevel::Error && d.message.contains("must be a table")
            }),
            "should detect section as scalar: {diagnostics:?}"
        );
    }

    #[test]
    fn validate_default_config_template() {
        let contents = default_config_contents();
        let diagnostics = validate_config(&contents);
        assert!(
            diagnostics.is_empty(),
            "default template should validate clean: {diagnostics:?}"
        );
    }

    /// Forward compatibility: a config using a section/key that this cplt
    /// version does not know about must still LOAD successfully (unknown keys
    /// are ignored, not fatal) — users share configs across cplt versions.
    #[test]
    fn future_unknown_section_still_loads() {
        let toml = "
[sandbox]
quiet = true

[future_feature]
some_new_option = true
";
        // Deserialization must succeed and yield the known values...
        let (config, unknown) = deserialize_collecting_unknowns(toml).unwrap();
        assert_eq!(config.sandbox.quiet, Some(true));
        // ...while still surfacing the unknown top-level section.
        assert!(
            unknown.iter().any(|p| p == "future_feature"),
            "unknown section should be collected: {unknown:?}"
        );
    }

    /// A brand-new struct field is auto-covered: because validity is derived
    /// from the structs, a real field (`sandbox.yes`) is never flagged even
    /// though no hand-maintained key list mentions it. This is the regression
    /// the old VALID_*_KEYS arrays were prone to (they omitted `yes`).
    #[test]
    fn valid_struct_field_not_flagged_as_unknown() {
        let toml = "[sandbox]\nyes = true\n";
        let diagnostics = validate_config(toml);
        assert!(
            diagnostics.is_empty(),
            "a real struct field must not be flagged: {diagnostics:?}"
        );
    }

    /// Unknown nested key is reported with its `section.key` context.
    #[test]
    fn validate_detects_unknown_nested_key() {
        let toml = "[gh_guard]\nenabled = true\nbogus_option = true\n";
        let diagnostics = validate_config(toml);
        assert!(
            diagnostics.iter().any(|d| {
                d.level == DiagnosticLevel::Error
                    && d.message.contains("unknown key 'bogus_option'")
                    && d.message.contains("[gh_guard]")
            }),
            "should detect unknown nested key with section context: {diagnostics:?}"
        );
    }

    #[test]
    fn validate_multiple_unknown_keys_reported() {
        let toml = "[sandbox]\nquiet_mode = true\nfast = true\n";
        let diagnostics = validate_config(toml);
        let errors: Vec<_> = diagnostics
            .iter()
            .filter(|d| d.level == DiagnosticLevel::Error)
            .collect();
        assert_eq!(
            errors.len(),
            2,
            "should report both unknown keys: {diagnostics:?}"
        );
    }

    #[test]
    fn edit_distance_identical() {
        assert_eq!(edit_distance("hello", "hello"), 0);
    }

    #[test]
    fn edit_distance_one_char_diff() {
        assert_eq!(edit_distance("inherit_env", "inherit_evn"), 2);
    }

    #[test]
    fn edit_distance_empty_strings() {
        assert_eq!(edit_distance("", "abc"), 3);
        assert_eq!(edit_distance("abc", ""), 3);
    }

    #[test]
    fn unknown_key_valid_in_registry_but_not_struct_does_not_self_suggest() {
        // `deny.env` is a repo-only registry key with no field on the user
        // DenyConfig struct, so serde_ignored flags it as unknown. The
        // suggestion must NOT be the same key ("did you mean 'env'?").
        let msg = describe_unknown_key("deny.env");
        assert!(msg.contains("unknown key 'env' in [deny]"), "got: {msg}");
        assert!(
            !msg.contains("did you mean 'env'"),
            "self-suggestion leaked: {msg}"
        );
    }

    #[test]
    fn unknown_key_still_suggests_a_genuine_typo() {
        // A real typo of a user-struct key still gets a suggestion.
        let msg = describe_unknown_key("sandbox.inherit_evn");
        assert!(msg.contains("did you mean 'inherit_env'"), "got: {msg}");
    }

    /// #228: a dotted key like `allow.read = [...]` written below another
    /// section's header is scoped INTO that section by TOML, so the grant is
    /// silently dropped. The message must explain that, not just "unknown key".
    #[test]
    fn section_name_used_as_key_explains_toml_scoping() {
        let toml =
            "[git_guard]\nenabled = true\n\nallow.read = [\"~/.gradle/gradle.properties\"]\n";
        let diagnostics = validate_config(toml);
        let diagnostic = diagnostics
            .iter()
            .find(|d| d.message.contains("unknown key 'allow' in [git_guard]"))
            .unwrap_or_else(|| panic!("should flag allow under git_guard: {diagnostics:?}"));
        // The example subkey comes from the registry, so assert the shape of the
        // hint rather than pinning whichever key happens to be listed first.
        assert!(
            diagnostic.message.contains("allow.") && diagnostic.message.contains("= ..."),
            "got: {}",
            diagnostic.message
        );
        assert!(
            diagnostic.message.contains("[allow]"),
            "got: {}",
            diagnostic.message
        );
        // The point of the message: the grant the user wrote is being discarded.
        assert!(
            diagnostic.message.contains("is not applied"),
            "message must say the value is dropped, got: {}",
            diagnostic.message
        );
    }

    /// The same silent drop happens under a NESTED header: `[proxy.subscriptions]`
    /// scopes a following `allow.read = [...]` as `proxy.subscriptions.allow.read`.
    /// The diagnosis must name the enclosing table it actually landed in, and the
    /// key must be the last segment — not `subscriptions.allow` in [proxy].
    #[test]
    fn section_name_used_as_key_under_a_nested_header() {
        let toml = "[proxy.subscriptions]\nrefresh = \"daily\"\n\nallow.read = [\"~/x\"]\n";
        let diagnostics = validate_config(toml);
        let diagnostic = diagnostics
            .iter()
            .find(|d| {
                d.message
                    .contains("unknown key 'allow' in [proxy.subscriptions]")
            })
            .unwrap_or_else(|| {
                panic!("should flag allow under proxy.subscriptions: {diagnostics:?}")
            });
        assert!(
            diagnostic.message.contains("[allow]"),
            "got: {}",
            diagnostic.message
        );
    }

    /// The scalar flavour of the same drop: `config_version` is a top-level key,
    /// so writing it below a header scopes it into that header and discards it.
    #[test]
    fn top_level_scalar_below_a_header_explains_the_drop() {
        let toml = "[sandbox]\npreset = \"standard\"\n\nconfig_version = 1\n";
        let diagnostic = validate_config(toml)
            .into_iter()
            .find(|d| {
                d.message
                    .contains("unknown key 'config_version' in [sandbox]")
            })
            .expect("should flag config_version under sandbox");
        assert!(
            diagnostic.message.contains("is not applied")
                && diagnostic
                    .message
                    .contains("above the first [section] header"),
            "got: {}",
            diagnostic.message
        );
    }

    /// A plain typo inside a nested table must be reported against that table,
    /// not against its parent with the subtable name glued onto the key.
    #[test]
    fn typo_in_nested_table_names_the_nested_table() {
        let msg = describe_unknown_key("proxy.subscriptions.refrsh");
        assert!(
            msg.contains("unknown key 'refrsh' in [proxy.subscriptions]"),
            "got: {msg}"
        );
    }

    /// Line-continuation (`\` at end of line) in the scoping messages must not
    /// leak the source indentation into the rendered warning.
    #[test]
    fn scoping_messages_render_without_runs_of_whitespace() {
        for msg in [
            describe_unknown_key("git_guard.allow"),
            describe_unknown_key("allow.allow"),
        ] {
            assert!(
                !msg.contains("  "),
                "double space in rendered message: {msg}"
            );
        }
    }

    /// The scoping warning names the fully-qualified path TOML actually builds.
    #[test]
    fn scoping_message_shows_the_fully_qualified_path() {
        let msg = describe_unknown_key("git_guard.allow");
        assert!(msg.contains("'git_guard.allow."), "got: {msg}");
    }

    /// The same detection must give the opposite advice when the section name is
    /// repeated under its own header: the prefix is redundant, not misplaced.
    #[test]
    fn section_name_repeated_under_its_own_header_says_drop_the_prefix() {
        let msg = describe_unknown_key("allow.allow");
        assert!(msg.contains("drop the 'allow.' prefix"), "got: {msg}");
        assert!(!msg.contains("move it"), "got: {msg}");
    }

    #[test]
    fn validate_warns_for_every_dangerous_registry_key() {
        for key in crate::config::all_config_keys()
            .iter()
            .filter(|k| k.dangerous)
        {
            let toml = match (key.section, key.key) {
                ("allow", "exec") => "[allow]\nexec = [\"/usr/local/bin\"]\n".to_string(),
                ("gh_guard", "allow_extensions") => {
                    "[gh_guard]\nallow_extensions = [\"dash\"]\n".to_string()
                }
                ("git_guard", "allow_push") => {
                    "[[git_guard.allow_push]]\nremote = \"origin\"\nbranches = [\"feat/*\"]\n"
                        .to_string()
                }
                (sec, k) => format!("[{sec}]\n{k} = true\n"),
            };
            let diagnostics = validate_config(&toml);
            assert!(
                diagnostics
                    .iter()
                    .any(|d| d.level == DiagnosticLevel::Warning && d.message.contains("DANGEROUS")),
                "{}.{} is marked dangerous in registry but validate_config emitted no DANGEROUS warning: {diagnostics:?}",
                key.section,
                key.key
            );
        }
    }
}
